//! The listening master.

use std::fs::File;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

use super::{
    Error, Exit, KIND_FILE, KIND_REQUEST, KIND_WINCH, MAX_MESSAGE, PASSED_FDS, Request,
    SOCKET_MODE, decode_record, decode_winch, protocol, read_record,
};
use crate::cancel::Cancel;
use crate::channel::Winch;
use crate::mux::Channel;
use crate::session::{Blocking, EXIT_NO_STATUS, Stdio};
use crate::{sys, unixsock};

/// The master's view of a socket ownership failure.
pub(super) fn from_unixsock(e: unixsock::Error) -> Error {
    match e {
        unixsock::Error::InUse => Error::InUse,
        unixsock::Error::ForeignPeer(uid) => Error::ForeignMaster(uid),
        unixsock::Error::Io(e) => Error::Io(e),
        other => Error::Io(io::Error::other(other.to_string())),
    }
}

/// How often a passed stdin's reader looks at its stop flag.
const POLL_TICK: Duration = Duration::from_millis(200);

/// Runs one passed-in session and returns its exit code and, if it
/// failed, why. `cancel` fires when the thin client goes away.
pub type Handler = Arc<dyn Fn(Request, Stdio, Receiver<Winch>, &Cancel) -> Exit + Send + Sync>;

/// Opens a file channel on the master's connection for a thin client's
/// [`KIND_FILE`] request.
pub type FileOpener = Arc<dyn Fn() -> Result<Channel, crate::mux::Error> + Send + Sync>;

/// The exit error of a file request to a master that serves none.
pub const NO_FILE_CHANNEL: &str = "master: file channels are not available on this connection";

/// A listening master. [`MasterServer::serve`] runs on a thread of its
/// own; [`MasterServer::close`] ends it.
pub struct MasterServer {
    path: PathBuf,
    /// A second handle on the listening socket, for accepting.
    listener: UnixListener,
    /// The owned socket; dropping it removes the socket and the lock file
    /// and releases the lock.
    owned: Mutex<Option<unixsock::Listener>>,
    wake: (OwnedFd, Mutex<Option<OwnedFd>>),
    active: Mutex<usize>,
    idle: Condvar,
    /// Serves [`KIND_FILE`] requests; none refuses them.
    files: Option<FileOpener>,
}

impl std::fmt::Debug for MasterServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterServer")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl MasterServer {
    /// Becomes the master for `path` through [`unixsock::Listener`]: the
    /// owner lock ([`Error::InUse`] if another master holds it), a stale
    /// socket file removed only after a connect to it fails, the socket
    /// bound with mode 0600.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InUse`] and the operating system's errors.
    pub fn listen(path: &Path) -> Result<MasterServer, Error> {
        let owned = unixsock::Listener::bind(path, SOCKET_MODE).map_err(from_unixsock)?;
        let listener = owned.listener().try_clone()?;
        listener.set_nonblocking(true)?;
        let (wake_read, wake_write) = rustix::pipe::pipe().map_err(io::Error::from)?;
        Ok(MasterServer {
            path: path.to_path_buf(),
            listener,
            owned: Mutex::new(Some(owned)),
            wake: (wake_read, Mutex::new(Some(wake_write))),
            active: Mutex::new(0),
            idle: Condvar::new(),
            files: None,
        })
    }

    /// Serves thin clients' file requests with `opener`; set before
    /// [`MasterServer::serve`].
    #[must_use]
    pub fn with_files(mut self, opener: FileOpener) -> MasterServer {
        self.files = Some(opener);
        self
    }

    /// The socket's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn closed(&self) -> bool {
        self.wake.1.lock().map_or(true, |w| w.is_none())
    }

    /// Accepts thin clients until [`MasterServer::close`] and runs
    /// `handler` for each on a thread of its own.
    pub fn serve(self: &Arc<Self>, handler: &Handler) {
        loop {
            if self.closed() {
                return;
            }
            let woken = {
                let mut fds = [
                    PollFd::new(&self.listener, PollFlags::IN),
                    PollFd::new(&self.wake.0, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => !fds[1].revents().is_empty(),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => return,
                }
            };
            if woken || self.closed() {
                return;
            }
            let socket = match self.listener.accept() {
                Ok((s, _)) => s,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return,
            };
            *self.active.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            let server = Arc::clone(self);
            let handler = Arc::clone(handler);
            thread::spawn(move || {
                let _ = serve_one(socket, &handler, server.files.as_ref());
                let mut active = server.active.lock().unwrap_or_else(PoisonError::into_inner);
                *active -= 1;
                if *active == 0 {
                    server.idle.notify_all();
                }
            });
        }
    }

    /// Returns once no passed-in session is running (at once if none is).
    pub fn wait_idle(&self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        while *active > 0 {
            active = self
                .idle
                .wait(active)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stops listening, removes the socket and the lock file, and then
    /// releases the owner lock.
    pub fn close(&self) {
        let writer = self.wake.1.lock().ok().and_then(|mut w| w.take());
        if writer.is_none() {
            return;
        }
        drop(writer);
        drop(self.owned.lock().ok().and_then(|mut o| o.take()));
    }
}

impl Drop for MasterServer {
    fn drop(&mut self) {
        self.close();
    }
}

/// The master's end of one thin client: receive the request and its
/// descriptors, run the session, send the exit record; a file request
/// instead bridges the socket to a file channel.
fn serve_one(
    mut socket: UnixStream,
    handler: &Handler,
    files: Option<&FileOpener>,
) -> Result<(), Error> {
    socket.set_nonblocking(false)?;
    unixsock::check_peer(&socket, sys::uid()).map_err(from_unixsock)?;
    let (request, fds, rest) = match receive_request(&socket)? {
        First::Session(request, fds, rest) => (request, fds, rest),
        First::File(rest) => return bridge_file(socket, &rest, files),
    };
    let [stdin, stdout, stderr]: [OwnedFd; PASSED_FDS] =
        fds.try_into().map_err(|_| protocol("descriptor count"))?;
    let cancel = Cancel::new();
    let (resize_tx, resize) = mpsc::channel();
    {
        // Bytes after the request in the first read start the winch
        // stream; its end, or anything but a winch, ends the session.
        let mut stream = io::Cursor::new(rest).chain(socket.try_clone()?);
        let cancel = cancel.clone();
        thread::spawn(move || {
            loop {
                let next = read_record(&mut stream)
                    .ok()
                    .and_then(|r| decode_record(&r).ok())
                    .filter(|(kind, _)| *kind == KIND_WINCH)
                    .and_then(|(_, body)| decode_winch(body).ok());
                match next {
                    Some(w) => {
                        if resize_tx.send(w).is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            cancel.cancel();
        });
    }
    let stdin = PassedStdin::new(stdin);
    let stop = stdin.stopper();
    let stdio = Stdio {
        stdin: Some(Box::new(stdin)),
        stdout: Box::new(Blocking(File::from(stdout))),
        stderr: Box::new(Blocking(File::from(stderr))),
    };
    let exit = handler(request, stdio, resize, &cancel);
    stop.store(true, Ordering::Release);
    let record = exit.encode()?;
    socket.write_all(&record)?;
    Ok(())
}

/// A thin client's first message.
enum First {
    /// A session request, its descriptors, and the bytes that followed it
    /// in the same read.
    Session(Request, Vec<OwnedFd>, Vec<u8>),
    /// A file channel request (no descriptors), and the bytes after it.
    File(Vec<u8>),
}

/// Reads the first record with its ancillary descriptors.
fn receive_request(socket: &UnixStream) -> Result<First, Error> {
    let mut buf = vec![0u8; MAX_MESSAGE + 2];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        let mut iov = [IoSliceMut::new(&mut buf)];
        match recvmsg(socket, &mut iov, &mut control, RecvFlags::empty()) {
            Ok(r) => break r,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(Error::Io(e.into())),
        }
    };
    let mut fds = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            fds.extend(rights);
        }
    }
    for fd in &fds {
        let _ = fcntl_setfd(fd, FdFlags::CLOEXEC);
    }
    let mut n = received.bytes;
    if n < 2 {
        return Err(protocol("short first message"));
    }
    let size = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let mut reader = socket;
    while n - 2 < size {
        let m = reader.read(&mut buf[n..])?;
        if m == 0 {
            return Err(protocol("short first message"));
        }
        n += m;
    }
    let (kind, body) = decode_record(&buf[2..2 + size])?;
    let rest = buf[2 + size..n].to_vec();
    if kind == KIND_FILE && fds.is_empty() {
        return Ok(First::File(rest));
    }
    if kind != KIND_REQUEST {
        return Err(protocol(format!("first message is kind {kind}")));
    }
    if fds.len() != PASSED_FDS {
        return Err(protocol(format!(
            "{} descriptors, want {PASSED_FDS}",
            fds.len()
        )));
    }
    let request = Request::decode(body)?;
    Ok(First::Session(request, fds, rest))
}

/// A passed-in stdin: reads wait in `poll` so the master can stop them
/// when the session ends, as Go does by closing the non-blocking file.
pub struct PassedStdin {
    file: File,
    stop: Arc<AtomicBool>,
}

impl PassedStdin {
    /// Wraps a descriptor.
    #[must_use]
    pub fn new(fd: OwnedFd) -> PassedStdin {
        PassedStdin {
            file: File::from(fd),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Setting the flag ends the next read with end of file.
    #[must_use]
    pub fn stopper(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }
}

impl Read for PassedStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Ok(0);
            }
            let ready = {
                let mut fds = [PollFd::new(&self.file, PollFlags::IN)];
                let tick = rustix::event::Timespec::try_from(POLL_TICK).ok();
                match poll(&mut fds, tick.as_ref()) {
                    Ok(n) => n > 0,
                    Err(rustix::io::Errno::INTR) => false,
                    Err(e) => return Err(e.into()),
                }
            };
            if ready {
                match self.file.read(buf) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    other => return other,
                }
            }
        }
    }
}

impl AsFd for PassedStdin {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// Answers a file request: an exit record with code 0 and then the file
/// protocol bytes between the socket and a new file channel until either
/// side ends, or an exit record with the error.
fn bridge_file(
    mut socket: UnixStream,
    rest: &[u8],
    files: Option<&FileOpener>,
) -> Result<(), Error> {
    let fail = |mut socket: UnixStream, error: String| -> Result<(), Error> {
        let exit = Exit {
            code: EXIT_NO_STATUS,
            error,
        };
        socket.write_all(&exit.encode()?)?;
        Ok(())
    };
    let Some(open) = files else {
        return fail(socket, NO_FILE_CHANNEL.to_string());
    };
    let ch = match open() {
        Ok(ch) => ch,
        Err(e) => return fail(socket, e.to_string()),
    };
    socket.write_all(&Exit::default().encode()?)?;
    if !rest.is_empty() {
        (&ch).write_all(rest)?;
    }
    // Either direction's end ends both, as Go's bridge returns at the
    // first copy to finish.
    let end = |socket: &UnixStream, ch: &Channel| {
        let _ = socket.shutdown(std::net::Shutdown::Both);
        let _ = ch.close();
    };
    thread::scope(|s| {
        s.spawn(|| {
            let _ = io::copy(&mut &socket, &mut &ch);
            end(&socket, &ch);
        });
        let _ = io::copy(&mut &ch, &mut &socket);
        end(&socket, &ch);
    });
    Ok(())
}

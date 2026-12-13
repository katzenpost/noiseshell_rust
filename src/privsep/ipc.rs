//! The typed, length-bounded message protocol between the server's role
//! processes (PLAN section 4), as noiseshell_go's `privsep/ipc`: sshd's
//! monitor protocol, kept where it is good and tightened where it is not.
//!
//! Framing on a socketpair: `u32be length || u8 type || CBOR body`, where
//! the length counts the type byte and the body and may not exceed
//! [`MAX_MESSAGE`]. A message may carry one file descriptor as
//! `SCM_RIGHTS` ancillary data on the same `sendmsg`. Bodies are strict
//! CBOR ([`super::proto`]).
//!
//! Requests are answered by exactly one reply whose type the requester
//! names ([`Conn::expect`]); any other type is a protocol violation and
//! ends the connection. The serving side runs a [`Table`]: every request
//! type has [`PERMIT`] and [`ONCE`] flags, a request whose type is unknown
//! or not permitted is fatal ([`Error::Violation`], connection closed),
//! and a once type loses its permit after one dispatch. A handler may
//! permit further types, which is how a role's state machine advances
//! (sshd's `MON_PERMIT` and `MON_ONCE`). Logging never travels on this
//! channel: each child has its own log descriptor.

use std::collections::BTreeMap;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType, recvmsg, sendmsg,
};
use zeroize::Zeroizing;

use crate::cbor::{self, Limits};
use crate::log::Logger;
use crate::noise;

/// A message type. Values are per role protocol ([`super::proto`]).
pub type Type = u8;

/// The u32be length plus the type byte.
pub const HEADER_SIZE: usize = 5;
/// The hard bound on the type byte plus body of one message, both ways.
/// The largest legitimate messages carry a static public key (the
/// broker's config, the key role's info reply, an authorize request):
/// 1357856 bytes for mceliece8192128-X25519, and in general no more than a
/// Noise handshake message.
pub const MAX_MESSAGE: usize = noise::MAX_MESSAGE_SIZE + (64 << 10);
/// How many descriptors one message may carry.
pub const MAX_FDS: usize = 1;

/// The CBOR decoding limits of a body: one map whose values are scalars,
/// byte strings, one nested struct or a short array of them.
pub(crate) const LIMITS: Limits = Limits {
    max_depth: 6,
    max_array_len: 64,
    max_map_pairs: 64,
};

/// [`Flags`]: the request is allowed now; without it the request is fatal.
pub const PERMIT: Flags = 1;
/// [`Flags`]: the permit is cleared after one dispatch.
pub const ONCE: Flags = 2;

/// A table entry's flags, [`PERMIT`] and [`ONCE`].
pub type Flags = u8;

/// Why a message could not be sent, received or served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message over [`MAX_MESSAGE`], or of length zero; fatal.
    #[error("ipc: message exceeds MaxMessage: {0} bytes")]
    TooLarge(usize),
    /// A reply of another type than expected; fatal.
    #[error("ipc: unexpected message type: got {got}, want {want}")]
    UnexpectedType {
        /// The type that arrived.
        got: Type,
        /// The type the requester named.
        want: Type,
    },
    /// A body that does not decode as the expected message.
    #[error("ipc: malformed message body: {0}")]
    Body(#[from] cbor::Error),
    /// A descriptor that is not a unix stream socket.
    #[error("ipc: descriptor is not a unix socket")]
    NotSocket,
    /// More descriptors in one message than [`MAX_FDS`].
    #[error("ipc: {0} descriptors in one message, at most {MAX_FDS}")]
    Descriptors(usize),
    /// The peer closed the connection.
    #[error("ipc: connection closed")]
    Closed,
    /// An unknown or unpermitted request, or a failed handler: the
    /// connection is closed.
    #[error("ipc: protocol violation: {0}")]
    Violation(String),
    /// The socket failed.
    #[error("ipc: {0}")]
    Io(#[from] io::Error),
}

/// A received message: its type, its body (wiped on drop) and the
/// descriptor it carried, if any.
pub type Message = (Type, Zeroizing<Vec<u8>>, Option<OwnedFd>);

/// A reply's body and descriptor.
pub type Reply = (Zeroizing<Vec<u8>>, Option<OwnedFd>);

/// One end of a socketpair between two roles.
#[derive(Debug)]
pub struct Conn {
    stream: UnixStream,
    /// Serialises [`Conn::request`]: one request and its reply at a time.
    request: Mutex<()>,
    /// Serialises writes.
    write: Mutex<()>,
    /// Serialises reads.
    read: Mutex<()>,
}

fn lock(m: &Mutex<()>) -> MutexGuard<'_, ()> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connected unix stream socketpair; both ends are close-on-exec.
///
/// # Errors
///
/// Returns the system's error.
pub fn raw_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (a, b) = UnixStream::pair()?;
    Ok((a.into(), b.into()))
}

/// A connected socketpair: a [`Conn`] for this process and the raw end to
/// hand to a child.
///
/// # Errors
///
/// Returns the system's error.
pub fn pair() -> io::Result<(Conn, OwnedFd)> {
    let (ours, theirs) = UnixStream::pair()?;
    Ok((Conn::from_stream(ours), theirs.into()))
}

impl Conn {
    /// Wraps a unix stream socket descriptor (inherited or from a pair).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotSocket`] for any other descriptor.
    pub fn new(fd: OwnedFd) -> Result<Conn, Error> {
        let unix_stream = rustix::net::sockopt::socket_type(&fd)
            .is_ok_and(|t| t == SocketType::STREAM)
            && rustix::net::getsockname(&fd)
                .is_ok_and(|a| a.address_family() == AddressFamily::UNIX);
        if !unix_stream {
            return Err(Error::NotSocket);
        }
        Ok(Conn::from_stream(UnixStream::from(fd)))
    }

    fn from_stream(stream: UnixStream) -> Conn {
        Conn {
            stream,
            request: Mutex::new(()),
            write: Mutex::new(()),
            read: Mutex::new(()),
        }
    }

    /// The connection's descriptor, for the sandbox to limit its rights;
    /// the connection keeps owning it.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    /// Ends the connection in both directions, which wakes a blocked
    /// receive on either end.
    pub fn close(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Writes one message; an empty body is sent as none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] or the socket's error.
    pub fn send(&self, t: Type, body: &[u8]) -> Result<(), Error> {
        self.send_fd(t, body, None)
    }

    /// Writes one message carrying `fd` as ancillary data.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] or the socket's error.
    pub fn send_fd(&self, t: Type, body: &[u8], fd: Option<BorrowedFd<'_>>) -> Result<(), Error> {
        if body.len() + 1 > MAX_MESSAGE {
            return Err(Error::TooLarge(body.len() + 1));
        }
        let length = u32::try_from(body.len() + 1).map_err(|_| Error::TooLarge(body.len() + 1))?;
        let mut header = [0u8; HEADER_SIZE];
        header[..4].copy_from_slice(&length.to_be_bytes());
        header[4] = t;
        let _guard = lock(&self.write);
        let mut stream = &self.stream;
        let Some(fd) = fd else {
            stream.write_all(&header)?;
            stream.write_all(body)?;
            return Ok(());
        };
        // The header and the start of the body go with the rights; the
        // rest follows on the stream.
        let fds = [fd];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(Error::Descriptors(fds.len()));
        }
        let sent = loop {
            match sendmsg(
                &self.stream,
                &[IoSlice::new(&header), IoSlice::new(body)],
                &mut control,
                SendFlags::empty(),
            ) {
                Ok(n) => break n,
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(Error::Io(e.into())),
            }
        };
        if sent < HEADER_SIZE {
            stream.write_all(&header[sent..])?;
            stream.write_all(body)?;
        } else {
            stream.write_all(&body[sent - HEADER_SIZE..])?;
        }
        Ok(())
    }

    /// Reads one message: its type, its body (wiped on drop, since a body
    /// may carry a shared secret or session keys) and the descriptor it
    /// carried, if any, which the caller then owns.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] once the peer has closed,
    /// [`Error::TooLarge`] for a bad length and [`Error::Descriptors`] for
    /// too many descriptors; each ends the conversation.
    pub fn recv(&self) -> Result<Message, Error> {
        let _guard = lock(&self.read);
        let mut header = [0u8; HEADER_SIZE];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let received = loop {
            let mut iov = [IoSliceMut::new(&mut header)];
            match recvmsg(&self.stream, &mut iov, &mut control, RecvFlags::empty()) {
                Ok(r) => break r,
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(closed_or(e.into())),
            }
        };
        let mut fds: Vec<OwnedFd> = Vec::new();
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(rights) = message {
                fds.extend(rights);
            }
        }
        if fds.len() > MAX_FDS {
            return Err(Error::Descriptors(fds.len()));
        }
        let fd = fds.pop();
        if let Some(fd) = &fd {
            fcntl_setfd(fd, FdFlags::CLOEXEC).map_err(io::Error::from)?;
        }
        if received.bytes == 0 {
            return Err(Error::Closed);
        }
        let mut stream = &self.stream;
        if received.bytes < HEADER_SIZE {
            stream
                .read_exact(&mut header[received.bytes..])
                .map_err(closed_or)?;
        }
        let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if size == 0 || size > MAX_MESSAGE {
            return Err(Error::TooLarge(size));
        }
        let mut body = Zeroizing::new(vec![0u8; size - 1]);
        stream.read_exact(&mut body).map_err(closed_or)?;
        Ok((header[4], body, fd))
    }

    /// Reads the next message, which must be of type `want`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnexpectedType`] for another type, which the caller
    /// treats as fatal, and [`Conn::recv`]'s errors.
    pub fn expect(&self, want: Type) -> Result<Reply, Error> {
        let (got, body, fd) = self.recv()?;
        if got != want {
            return Err(Error::UnexpectedType { got, want });
        }
        Ok((body, fd))
    }

    /// Sends one request and waits for its reply of type `reply`. Requests
    /// on one connection are serialised.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Conn::send`] and [`Conn::expect`].
    pub fn request(&self, t: Type, body: &[u8], reply: Type) -> Result<Reply, Error> {
        let _guard = lock(&self.request);
        self.send(t, body)?;
        self.expect(reply)
    }
}

/// A read that ended because the peer went is [`Error::Closed`].
fn closed_or(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => Error::Closed,
        _ => Error::Io(e),
    }
}

/// Serves one request: the connection to reply on, the body, the
/// descriptor it carried, and the table's permits to advance. A returned
/// error is fatal for the connection.
pub type Handler<'a> =
    Box<dyn FnMut(&Conn, &[u8], Option<OwnedFd>, &mut Permits) -> Result<(), Error> + 'a>;

/// The flags of every request type of a [`Table`], which a handler may
/// change.
#[derive(Debug, Default)]
pub struct Permits {
    flags: BTreeMap<Type, Flags>,
}

impl Permits {
    /// Sets [`PERMIT`] on the given types (a handler advancing the state);
    /// types the table does not know are ignored.
    pub fn permit(&mut self, types: &[Type]) {
        for t in types {
            if let Some(f) = self.flags.get_mut(t) {
                *f |= PERMIT;
            }
        }
    }
}

/// The permitted-request state machine of one serving side.
#[derive(Default)]
pub struct Table<'a> {
    permits: Permits,
    handlers: BTreeMap<Type, Handler<'a>>,
}

impl<'a> Table<'a> {
    /// An empty table: every request is a violation.
    #[must_use]
    pub fn new() -> Table<'a> {
        Table::default()
    }

    /// Adds request type `t` with its flags and handler.
    pub fn insert(&mut self, t: Type, flags: Flags, handler: Handler<'a>) {
        self.permits.flags.insert(t, flags);
        self.handlers.insert(t, handler);
    }
}

/// Dispatches requests on `conn` until the peer closes (`Ok`) or a
/// violation happens ([`Error::Violation`], logged, connection closed).
///
/// # Errors
///
/// Returns [`Error::Violation`].
pub fn serve(conn: &Conn, table: &mut Table<'_>, log: &Logger) -> Result<(), Error> {
    let fatal = |what: String| {
        conn.close();
        Err(Error::Violation(what))
    };
    loop {
        let (t, body, fd) = match conn.recv() {
            Ok(m) => m,
            Err(Error::Closed) => return Ok(()),
            Err(e) => {
                log.error("ipc: fatal", &[("err", &e)]);
                return fatal(e.to_string());
            }
        };
        let flags = table.permits.flags.get(&t).copied();
        let Some(flags) = flags.filter(|f| f & PERMIT != 0) else {
            log.error(
                "ipc: unpermitted request",
                &[("type", &t), ("known", &flags.is_some())],
            );
            return fatal(format!("unpermitted request type {t}"));
        };
        if flags & ONCE != 0
            && let Some(f) = table.permits.flags.get_mut(&t)
        {
            *f &= !PERMIT;
        }
        let Some(handler) = table.handlers.get_mut(&t) else {
            return fatal(format!("unpermitted request type {t}"));
        };
        if let Err(e) = handler(conn, &body, fd, &mut table.permits) {
            log.error("ipc: request failed", &[("type", &t), ("err", &e)]);
            return fatal(format!("type {t}: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn messages_and_descriptors_cross() {
        let (a, b) = pair().unwrap();
        let b = Conn::new(b).unwrap();
        let (x, y) = raw_pair().unwrap();
        a.send_fd(7, b"body", Some(x.as_fd())).unwrap();
        a.send(8, b"").unwrap();
        let (t, body, fd) = b.recv().unwrap();
        assert_eq!((t, body.as_slice()), (7, &b"body"[..]));
        let mut passed = UnixStream::from(fd.unwrap());
        passed.write_all(b"via fd").unwrap();
        let mut got = [0; 6];
        UnixStream::from(y).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"via fd");
        let (body, fd) = b.expect(8).unwrap();
        assert!(body.is_empty() && fd.is_none());
        a.send(9, b"x").unwrap();
        assert!(matches!(
            b.expect(10),
            Err(Error::UnexpectedType { got: 9, want: 10 })
        ));
        drop(a);
        assert!(matches!(b.recv(), Err(Error::Closed)));
    }

    #[test]
    fn oversize_and_zero_lengths_are_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let b = Conn::new(b.into()).unwrap();
        let mut w = &a;
        w.write_all(&((MAX_MESSAGE as u32) + 1).to_be_bytes())
            .unwrap();
        w.write_all(&[1]).unwrap();
        assert!(matches!(b.recv(), Err(Error::TooLarge(_))));
        let (a, b) = UnixStream::pair().unwrap();
        let b = Conn::new(b.into()).unwrap();
        (&a).write_all(&[0, 0, 0, 0, 1]).unwrap();
        assert!(matches!(b.recv(), Err(Error::TooLarge(0))));
        let big = vec![0u8; MAX_MESSAGE];
        let (c, _) = pair().unwrap();
        assert!(matches!(c.send(1, &big), Err(Error::TooLarge(_))));
    }

    #[test]
    fn a_split_header_is_reassembled() {
        let (a, b) = UnixStream::pair().unwrap();
        let b = Conn::new(b.into()).unwrap();
        let writer = thread::spawn(move || {
            let mut w = &a;
            w.write_all(&[0, 0]).unwrap();
            thread::sleep(std::time::Duration::from_millis(50));
            w.write_all(&[0, 3, 4, b'h', b'i']).unwrap();
            a
        });
        let (t, body, _) = b.recv().unwrap();
        assert_eq!((t, body.as_slice()), (4, &b"hi"[..]));
        drop(writer.join());
    }

    #[test]
    fn only_unix_stream_sockets_are_connections() {
        let file = tempfile::tempfile().unwrap();
        assert!(matches!(Conn::new(file.into()), Err(Error::NotSocket)));
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(matches!(Conn::new(udp.into()), Err(Error::NotSocket)));
    }

    #[test]
    fn the_table_enforces_permits_and_once() {
        let (client, server) = pair().unwrap();
        let server = Conn::new(server).unwrap();
        let log = Logger::discard();
        let served = thread::spawn(move || {
            let mut table = Table::new();
            table.insert(
                1,
                PERMIT | ONCE,
                Box::new(|c: &Conn, body: &[u8], _, p: &mut Permits| {
                    p.permit(&[2]);
                    c.send(11, body)
                }),
            );
            table.insert(
                2,
                0,
                Box::new(|c: &Conn, _: &[u8], _, _: &mut Permits| c.send(12, b"")),
            );
            serve(&server, &mut table, &log)
        });
        // Type 2 needs type 1 first; type 1 is once.
        assert_eq!(
            client.request(1, b"hello", 11).unwrap().0.as_slice(),
            b"hello"
        );
        client.request(2, b"", 12).unwrap();
        client.request(2, b"", 12).unwrap();
        client.send(1, b"again").unwrap();
        assert!(matches!(client.recv(), Err(Error::Closed)));
        assert!(matches!(served.join().unwrap(), Err(Error::Violation(_))));
    }

    #[test]
    fn an_unknown_or_unpermitted_type_is_fatal() {
        for t in [3, 2] {
            let (client, server) = pair().unwrap();
            let server = Conn::new(server).unwrap();
            let served = thread::spawn(move || {
                let mut table = Table::new();
                table.insert(
                    2,
                    0,
                    Box::new(|_: &Conn, _: &[u8], _, _: &mut Permits| Ok(())),
                );
                serve(&server, &mut table, &Logger::discard())
            });
            client.send(t, b"").unwrap();
            assert!(matches!(served.join().unwrap(), Err(Error::Violation(_))));
        }
    }

    #[test]
    fn a_peer_closing_ends_serve_cleanly() {
        let (client, server) = pair().unwrap();
        let server = Conn::new(server).unwrap();
        drop(client);
        assert!(serve(&server, &mut Table::new(), &Logger::discard()).is_ok());
    }
}

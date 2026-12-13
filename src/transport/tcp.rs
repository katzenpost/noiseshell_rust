//! The plain TCP transport, for networks where UDP is blocked, and the
//! server side of `socks` (a listener on loopback or a unix socket that
//! tord forwards onion streams into). It is a bare stream: no binding,
//! channels multiplexed in band.
//!
//! Listen addresses are `tcp:host:port` or `unix:/path`; dial addresses
//! are those or a bare `host:port`.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};

use super::{Caps, Conn, Error, Listener, Options, Transport, listener_closed};
use crate::mux;

/// The prefix of a TCP listen (or dial) address.
pub const SCHEME_TCP: &str = "tcp:";
/// The prefix of a unix socket address.
pub const SCHEME_UNIX: &str = "unix:";
/// The RTT hint of a direct TCP path.
pub const RTT_HINT: Duration = Duration::from_millis(10);

/// Where an address points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A TCP `host:port`.
    Tcp(String),
    /// A unix socket path.
    Unix(PathBuf),
}

/// Maps an address to its network: `tcp:` and `unix:` prefixes, and TCP
/// for a bare `host:port` (the dial addresses of `[[host]]` entries).
///
/// # Errors
///
/// Returns [`Error::Address`] for an empty address after the prefix.
pub fn split_address(address: &str) -> Result<Address, Error> {
    let parsed = if let Some(rest) = address.strip_prefix(SCHEME_TCP) {
        Address::Tcp(rest.to_string())
    } else if let Some(rest) = address.strip_prefix(SCHEME_UNIX) {
        Address::Unix(PathBuf::from(rest))
    } else {
        Address::Tcp(address.to_string())
    };
    let empty = match &parsed {
        Address::Tcp(a) => a.is_empty(),
        Address::Unix(p) => p.as_os_str().is_empty(),
    };
    if empty {
        return Err(Error::Address(format!(
            "tcp: address must be tcp:host:port or unix:/path: {address:?}"
        )));
    }
    Ok(parsed)
}

/// The registered constructor; the options are unused.
///
/// # Errors
///
/// Never fails.
pub fn new(_options: &Options) -> Result<Box<dyn Transport>, Error> {
    Ok(Box::new(Tcp))
}

/// Dials and listens on TCP and unix sockets.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tcp;

/// Connects to a TCP `host:port`, trying each resolved address in turn.
pub(crate) fn connect_tcp(address: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{address}: no addresses"));
    for addr in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout).and_then(connected) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Checks that a connect std reported done reached a peer. Under load,
/// FreeBSD can wake std's `poll` for a refused connect with the socket
/// writable and no error pending, so `connect_timeout` returns a socket
/// that never connected.
fn connected(stream: TcpStream) -> io::Result<TcpStream> {
    match stream.peer_addr() {
        Ok(_) => Ok(stream),
        Err(_) => Err(stream
            .take_error()
            .ok()
            .flatten()
            .unwrap_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))),
    }
}

impl Transport for Tcp {
    fn dial(&self, address: &str, timeout: Duration) -> Result<Conn, Error> {
        let socket = match split_address(address)? {
            Address::Tcp(a) => Socket::Tcp(connect_tcp(&a, timeout)?),
            Address::Unix(p) => Socket::Unix(UnixStream::connect(p)?),
        };
        Ok(Conn::Stream(Stream::new(
            socket,
            Caps {
                rtt_hint: RTT_HINT,
                record_size_hint: 0,
            },
        )?))
    }

    fn listen(&self, address: &str) -> Result<Box<dyn Listener>, Error> {
        let path = match split_address(address)? {
            Address::Unix(p) => Some(p),
            Address::Tcp(_) => None,
        };
        let socket = bind_socket(address)?;
        let mut listener = stream_listener(socket)?;
        // A listener of this process removes its socket file on close.
        listener.path = path;
        Ok(Box::new(listener))
    }

    /// Binds and listens on a TCP or unix stream socket.
    fn bind(&self, address: &str) -> Result<Option<OwnedFd>, Error> {
        bind_socket(address).map(Some)
    }

    /// Serves on a bound TCP or unix stream socket. A unix socket's file is
    /// left in place on close: the process that bound it owns it.
    fn listen_fd(&self, socket: OwnedFd) -> Result<Box<dyn Listener>, Error> {
        Ok(Box::new(stream_listener(socket)?))
    }
}

/// A listening TCP or unix stream socket for a listen address.
fn bind_socket(address: &str) -> Result<OwnedFd, Error> {
    Ok(match split_address(address)? {
        Address::Tcp(a) => TcpListener::bind(a)?.into(),
        Address::Unix(p) => UnixListener::bind(&p)?.into(),
    })
}

/// Wraps a listening stream socket, TCP or unix by its address family.
fn stream_listener(socket: OwnedFd) -> Result<StreamListener, Error> {
    let not_stream = || Error::Address("tcp: descriptor is not a listening stream socket".into());
    let kind = rustix::net::sockopt::socket_type(&socket).map_err(io::Error::from)?;
    if kind != rustix::net::SocketType::STREAM {
        return Err(not_stream());
    }
    let family = rustix::net::getsockname(&socket)
        .map_err(io::Error::from)?
        .address_family();
    let socket = match family {
        rustix::net::AddressFamily::UNIX => ListenSocket::Unix(UnixListener::from(socket)),
        rustix::net::AddressFamily::INET | rustix::net::AddressFamily::INET6 => {
            ListenSocket::Tcp(TcpListener::from(socket))
        }
        _ => return Err(not_stream()),
    };
    match &socket {
        ListenSocket::Tcp(l) => l.set_nonblocking(true)?,
        ListenSocket::Unix(l) => l.set_nonblocking(true)?,
    }
    let (wake_read, wake_write) = rustix::pipe::pipe().map_err(io::Error::from)?;
    Ok(StreamListener {
        socket,
        path: None,
        wake_read,
        wake_write: Mutex::new(Some(wake_write)),
    })
}

/// A connected socket.
#[derive(Debug)]
pub enum Socket {
    /// TCP.
    Tcp(TcpStream),
    /// A unix stream socket.
    Unix(UnixStream),
}

impl Socket {
    fn try_clone(&self) -> io::Result<Socket> {
        Ok(match self {
            Socket::Tcp(s) => Socket::Tcp(s.try_clone()?),
            Socket::Unix(s) => Socket::Unix(s.try_clone()?),
        })
    }
}

/// A bare stream with its caps: what `tcp` and `socks` connections are.
#[derive(Debug)]
pub struct Stream {
    socket: Socket,
    caps: Caps,
    remote: String,
}

impl Stream {
    /// Wraps a connected socket, in blocking mode.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    pub fn new(socket: Socket, caps: Caps) -> io::Result<Stream> {
        let remote = match &socket {
            Socket::Tcp(s) => {
                set_blocking(s)?;
                s.set_nodelay(true)?;
                s.peer_addr().map(|a| a.to_string()).unwrap_or_default()
            }
            Socket::Unix(s) => {
                set_blocking(s)?;
                s.peer_addr()
                    .ok()
                    .and_then(|a| a.as_pathname().map(|p| p.display().to_string()))
                    .unwrap_or_else(|| "unix".to_string())
            }
        };
        Ok(Stream {
            socket,
            caps,
            remote,
        })
    }

    /// The peer's address.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        self.remote.clone()
    }

    /// Bounds reads and writes; none clears the bound.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match &self.socket {
            Socket::Tcp(s) => {
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)
            }
            Socket::Unix(s) => {
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)
            }
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.socket {
            Socket::Tcp(s) => s.read(buf),
            Socket::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.socket {
            Socket::Tcp(s) => s.write(buf),
            Socket::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl mux::Conn for Stream {
    fn try_clone(&self) -> io::Result<Box<dyn mux::Conn>> {
        Ok(Box::new(Stream {
            socket: self.socket.try_clone()?,
            caps: self.caps,
            remote: self.remote.clone(),
        }))
    }

    fn shutdown(&self) -> io::Result<()> {
        match &self.socket {
            Socket::Tcp(s) => s.shutdown(Shutdown::Both),
            Socket::Unix(s) => s.shutdown(Shutdown::Both),
        }
    }

    fn caps(&self) -> Caps {
        self.caps
    }
}

#[derive(Debug)]
enum ListenSocket {
    Tcp(TcpListener),
    Unix(UnixListener),
}

/// A TCP or unix listener whose `accept` waits in `poll` on the socket and
/// a wake pipe, so `close` from another thread ends it on every platform.
#[derive(Debug)]
struct StreamListener {
    socket: ListenSocket,
    path: Option<PathBuf>,
    wake_read: OwnedFd,
    wake_write: Mutex<Option<OwnedFd>>,
}

impl StreamListener {
    fn closed(&self) -> bool {
        self.wake_write.lock().map_or(true, |w| w.is_none())
    }

    fn try_accept(&self) -> io::Result<Socket> {
        Ok(match &self.socket {
            ListenSocket::Tcp(l) => Socket::Tcp(l.accept()?.0),
            ListenSocket::Unix(l) => Socket::Unix(l.accept()?.0),
        })
    }
}

impl Listener for StreamListener {
    fn accept(&self) -> Result<Conn, Error> {
        loop {
            if self.closed() {
                return Err(listener_closed());
            }
            let ready = {
                let socket_fd = match &self.socket {
                    ListenSocket::Tcp(l) => l.as_fd(),
                    ListenSocket::Unix(l) => l.as_fd(),
                };
                let mut fds = [
                    PollFd::new(&socket_fd, PollFlags::IN),
                    PollFd::new(&self.wake_read, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(Error::Io(e.into())),
                }
                !fds[1].revents().is_empty()
            };
            if ready || self.closed() {
                return Err(listener_closed());
            }
            match self.try_accept() {
                Ok(socket) => {
                    return Ok(Conn::Stream(Stream::new(
                        socket,
                        Caps {
                            rtt_hint: RTT_HINT,
                            record_size_hint: 0,
                        },
                    )?));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }

    fn addr(&self) -> String {
        match &self.socket {
            ListenSocket::Tcp(l) => l
                .local_addr()
                .map(|a| format!("{SCHEME_TCP}{a}"))
                .unwrap_or_default(),
            ListenSocket::Unix(l) => l
                .local_addr()
                .ok()
                .and_then(|a| {
                    a.as_pathname()
                        .map(|p| format!("{SCHEME_UNIX}{}", p.display()))
                })
                .unwrap_or_default(),
        }
    }

    fn socket(&self) -> Option<BorrowedFd<'_>> {
        Some(match &self.socket {
            ListenSocket::Tcp(l) => l.as_fd(),
            ListenSocket::Unix(l) => l.as_fd(),
        })
    }

    fn close(&self) {
        let writer = self.wake_write.lock().ok().and_then(|mut w| w.take());
        if writer.is_some()
            && let Some(path) = &self.path
        {
            let _ = std::fs::remove_file(path);
        }
        // Dropping the write end makes the read end readable (EOF).
        drop(writer);
    }
}

impl Drop for StreamListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// Clears `O_NONBLOCK`, which an accepted socket inherits from its
/// listener on the BSDs, with `fcntl`: the standard library's
/// `set_nonblocking` is an `ioctl`, which a Capsicum-limited descriptor in
/// the sandboxed transport role may not make.
fn set_blocking(socket: impl AsFd) -> io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let flags = fcntl_getfl(&socket)?;
    if flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&socket, flags - OFlags::NONBLOCK)?;
    }
    Ok(())
}

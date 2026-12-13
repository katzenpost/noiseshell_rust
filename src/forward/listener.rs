//! A TCP listener for forwards: bound as Go's `net.Listen("tcp", ...)`
//! binds, with an accept that another thread can end on every platform.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::net::{AddressFamily, SocketType, sockopt};

use crate::netaddr::split_host_port;

/// The listen backlog, std's.
const BACKLOG: i32 = 128;

/// A listening TCP socket whose [`Listener::accept`] waits in `poll` on
/// the socket and a wake pipe, so a [`Closer`] on another thread ends it
/// (closing a socket does not wake `accept` on the BSDs).
#[derive(Debug)]
pub struct Listener {
    socket: TcpListener,
    wake_read: OwnedFd,
    closer: Closer,
}

/// Ends a [`Listener`]'s accept from another thread; clones share it.
#[derive(Debug, Clone)]
pub struct Closer {
    wake_write: Arc<Mutex<Option<OwnedFd>>>,
}

impl Closer {
    /// Stops the listener: a blocked [`Listener::accept`] returns `None`,
    /// and so does every later one.
    pub fn close(&self) {
        // Dropping the write end makes the read end readable (EOF).
        drop(self.wake_write.lock().ok().and_then(|mut w| w.take()));
    }

    /// Whether [`Closer::close`] has run.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.wake_write.lock().map_or(true, |w| w.is_none())
    }
}

impl Listener {
    /// Listens on `address` (`host:port`) as Go does: a wildcard host
    /// (empty, `0.0.0.0` or `::`) is every interface of both families;
    /// a name is its first IPv4 address, or its first address if it has
    /// none.
    ///
    /// # Errors
    ///
    /// Returns the resolver's and the operating system's errors.
    pub fn bind(address: &str) -> io::Result<Listener> {
        let (host, port) = split_host_port(address)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let port: u16 = port.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("bad port {port:?}"))
        })?;
        let socket = if host.is_empty() {
            listen_wildcard(port)?
        } else {
            let addrs: Vec<SocketAddr> = (host.as_str(), port).to_socket_addrs()?.collect();
            let addr = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .copied()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("{address}: no addresses"))
                })?;
            if addr.ip().is_unspecified() {
                listen_wildcard(port)?
            } else {
                TcpListener::bind(addr)?
            }
        };
        Listener::from_std(socket)
    }

    /// Wraps a listener the caller bound (tests, and port 0).
    ///
    /// # Errors
    ///
    /// Returns the operating system's errors.
    pub fn from_std(socket: TcpListener) -> io::Result<Listener> {
        socket.set_nonblocking(true)?;
        let (wake_read, wake_write) = rustix::pipe::pipe().map_err(io::Error::from)?;
        Ok(Listener {
            socket,
            wake_read,
            closer: Closer {
                wake_write: Arc::new(Mutex::new(Some(wake_write))),
            },
        })
    }

    /// The bound address.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Whether the listener is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closer.is_closed()
    }

    /// A handle that closes the listener from another thread.
    #[must_use]
    pub fn closer(&self) -> Closer {
        self.closer.clone()
    }

    /// Stops accepting; a blocked [`Listener::accept`] returns `None`.
    /// The socket itself closes when the listener is dropped.
    pub fn close(&self) {
        self.closer.close();
    }

    /// Waits for the next connection, blocking. Returns `None` once the
    /// listener is closed; an error is the operating system's (EMFILE,
    /// say), after which accepting may be retried.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    pub fn accept(&self) -> io::Result<Option<(TcpStream, SocketAddr)>> {
        loop {
            if self.is_closed() {
                return Ok(None);
            }
            let woken = {
                let mut fds = [
                    PollFd::new(&self.socket, PollFlags::IN),
                    PollFd::new(&self.wake_read, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                !fds[1].revents().is_empty()
            };
            if woken || self.is_closed() {
                return Ok(None);
            }
            match self.socket.accept() {
                Ok((stream, peer)) => {
                    stream.set_nonblocking(false)?;
                    return Ok(Some((stream, peer)));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// A socket on every interface: IPv6 with `IPV6_V6ONLY` off where the
/// system has IPv6, as Go's dual-stack listen, else IPv4.
fn listen_wildcard(port: u16) -> io::Result<TcpListener> {
    match listen_dual_stack(port) {
        Ok(l) => Ok(l),
        Err(e)
            if matches!(
                rustix::io::Errno::from_io_error(&e),
                Some(rustix::io::Errno::AFNOSUPPORT | rustix::io::Errno::ADDRNOTAVAIL)
            ) =>
        {
            TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        }
        Err(e) => Err(e),
    }
}

fn listen_dual_stack(port: u16) -> io::Result<TcpListener> {
    let fd = new_socket(AddressFamily::INET6)?;
    sockopt::set_ipv6_v6only(&fd, false)?;
    sockopt::set_socket_reuseaddr(&fd, true)?;
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    rustix::net::bind(&fd, &addr)?;
    rustix::net::listen(&fd, BACKLOG)?;
    Ok(TcpListener::from(fd))
}

#[cfg(not(target_vendor = "apple"))]
fn new_socket(family: AddressFamily) -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        family,
        SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?)
}

/// macOS has no `SOCK_CLOEXEC`; the flag is set right after, as std
/// does there.
#[cfg(target_vendor = "apple")]
fn new_socket(family: AddressFamily) -> io::Result<OwnedFd> {
    let fd = rustix::net::socket(family, SocketType::STREAM, None)?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(fd)
}

/// The host and port of a peer as Go's `net.SplitHostPort` of its address
/// gives them: an IPv4-mapped IPv6 address as IPv4.
#[must_use]
pub(super) fn origin(peer: SocketAddr) -> (String, u32) {
    let ip = match peer.ip() {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        v4 => v4,
    };
    (ip.to_string(), u32::from(peer.port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn localhost_is_ipv4_and_wildcard_takes_both() {
        let l = Listener::bind("localhost:0").unwrap();
        assert_eq!(l.local_addr().unwrap().ip(), std::net::Ipv4Addr::LOCALHOST);
        let any = Listener::bind(":0").unwrap();
        let port = any.local_addr().unwrap().port();
        TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_, peer) = any.accept().unwrap().unwrap();
        assert_eq!(origin(peer).0, "127.0.0.1");
    }

    #[test]
    fn close_ends_a_blocked_accept() {
        let l = Listener::bind("127.0.0.1:0").unwrap();
        let closer = l.closer();
        let t = thread::spawn(move || l.accept().unwrap().is_none());
        thread::sleep(std::time::Duration::from_millis(50));
        closer.close();
        assert!(t.join().unwrap());
        assert!(closer.is_closed());
    }
}

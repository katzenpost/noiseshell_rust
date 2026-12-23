//! Transports: one reliable, ordered byte stream to a peer (spec section
//! 2, PLAN section 3.1), as noiseshell_go's `transport` defines them.
//!
//! Three are built in, chosen by name from a [`Registry`]:
//!
//! - [`tcp`]: plain TCP, and unix sockets; a bare stream with no channel
//!   binding, multiplexed in band.
//! - [`socks`]: a TCP stream through a SOCKS5 proxy (Tor); the server side
//!   is a `tcp` listener behind the proxy.
//! - [`quic`]: QUIC with a throwaway certificate, one native stream per
//!   channel and the TLS exporter as the channel binding.
//!
//! A build with the `pigeonhole` feature adds the experimental
//! `pigeonhole` transport over a Katzenpost mixnet; naming it in a build
//! without the feature fails with [`Error::NotBuilt`].
//!
//! Everything here blocks and runs on std threads; the QUIC transport and
//! the pigeonhole transport's thin client keep their async runtimes to
//! themselves.

mod cert;
#[cfg(feature = "pigeonhole")]
pub mod pigeonhole;
pub mod quic;
pub mod socks;
pub mod tcp;

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::Duration;

pub use crate::mux::Caps;
use crate::mux::{self, inband, native};
use crate::noise::Session;

/// The `quic` transport name.
pub const NAME_QUIC: &str = "quic";
/// The `tcp` transport name.
pub const NAME_TCP: &str = "tcp";
/// The `socks` transport name.
pub const NAME_SOCKS: &str = "socks";
/// The experimental `pigeonhole` transport name, in every build.
pub const NAME_PIGEONHOLE: &str = "pigeonhole";
/// The cargo feature that builds the `pigeonhole` transport.
pub const FEATURE_PIGEONHOLE: &str = "pigeonhole";
/// Transports built only with a cargo feature, and the feature.
const OPTIONAL: &[(&str, &str)] = &[(NAME_PIGEONHOLE, FEATURE_PIGEONHOLE)];
/// The transport of a `[[host]]` entry that names none.
pub const DEFAULT_NAME: &str = NAME_QUIC;

/// Why a transport operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No transport of that name.
    #[error("transport: unknown transport {name:?}; valid: {valid}")]
    Unknown {
        /// The name asked for.
        name: String,
        /// The registered names.
        valid: String,
    },
    /// A transport that exists but is not in this build.
    #[error(
        "transport: not in this build: transport {name:?} is experimental and built only with \
         --features {feature} (valid here: {valid})"
    )]
    NotBuilt {
        /// The name asked for.
        name: String,
        /// The cargo feature that builds it.
        feature: String,
        /// The registered names.
        valid: String,
    },
    /// The pigeonhole transport failed.
    #[cfg(feature = "pigeonhole")]
    #[error(transparent)]
    Pigeonhole(#[from] pigeonhole::Error),
    /// A malformed listen or dial address.
    #[error("{0}")]
    Address(String),
    /// A missing or malformed proxy URL.
    #[error("socks: proxy must be socks5://host:port; got {0:?}")]
    Proxy(String),
    /// The transport cannot listen.
    #[error("socks: cannot listen; use the tcp transport behind the proxy")]
    NoListener,
    /// The QUIC connection has no usable TLS exporter.
    #[error("quic: TLS exporter unavailable: {0}")]
    NoBinding(String),
    /// The SOCKS5 proxy refused or broke the protocol.
    #[error("socks: via {proxy}: {reason}")]
    Socks {
        /// The proxy's address.
        proxy: String,
        /// What went wrong.
        reason: String,
    },
    /// The QUIC stack failed.
    #[error("quic: {0}")]
    Quic(String),
    /// The operating system's error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        match e {
            Error::Io(e) => e,
            #[cfg(feature = "pigeonhole")]
            Error::Pigeonhole(e) => e.into(),
            other => io::Error::other(other),
        }
    }
}

/// The settings a `[[host]]` or `[[listener]]` entry can carry: `socks`
/// uses the proxy; `pigeonhole` the daemon and, on a listener, the state
/// directory; `quic` the idle timeout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// A SOCKS5 proxy URL such as `socks5://127.0.0.1:9050`.
    pub proxy: String,
    /// The kpclientd socket: `unix:path` or a path, `tcp:host:port`, or
    /// `@name` for an abstract socket.
    pub daemon: String,
    /// A pigeonhole listener's service key and database, per label.
    pub state_dir: String,
    /// How long a quic connection may go without a packet from the peer
    /// before it is closed; zero is the transport's default.
    pub idle_timeout: Duration,
}

/// A transport: it dials and listens.
pub trait Transport: Send + Sync {
    /// Connects to `address`, giving up after `timeout`.
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error.
    fn dial(&self, address: &str, timeout: Duration) -> Result<Conn, Error>;

    /// Listens on `address`: [`Transport::bind`] then
    /// [`Transport::listen_fd`].
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error.
    fn listen(&self, address: &str) -> Result<Box<dyn Listener>, Error>;

    /// Opens the listening socket for `address` without serving on it, so
    /// that a privileged process can hand it to an unprivileged one as a
    /// descriptor (PLAN section 4); none for a transport without a socket
    /// (pigeonhole), which the unprivileged process opens with
    /// [`Transport::listen`] instead.
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error.
    fn bind(&self, address: &str) -> Result<Option<OwnedFd>, Error>;

    /// Serves on a socket from [`Transport::bind`], bound in this process
    /// or inherited, and owns it from then on.
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error, or
    /// [`Error::Address`] for a descriptor of the wrong kind.
    fn listen_fd(&self, socket: OwnedFd) -> Result<Box<dyn Listener>, Error>;
}

/// A listening transport. `close` from another thread ends a blocked
/// `accept`.
pub trait Listener: Send + Sync {
    /// Waits for the next connection.
    ///
    /// # Errors
    ///
    /// Returns an error of kind `NotConnected` once the listener is
    /// closed, and the operating system's errors.
    fn accept(&self) -> Result<Conn, Error>;

    /// The listening address, with the port resolved and the transport's
    /// scheme prefix where it has one (`tcp:`, `unix:`).
    fn addr(&self) -> String;

    /// Stops listening.
    fn close(&self);

    /// The listening stream socket, for the sandbox to limit its rights;
    /// none for a connectionless one.
    fn socket(&self) -> Option<BorrowedFd<'_>> {
        None
    }
}

/// The error a closed listener's `accept` returns.
#[must_use]
pub fn listener_closed() -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::NotConnected,
        "transport: listener closed",
    ))
}

/// Builds a transport from its options.
pub type Constructor = fn(&Options) -> Result<Box<dyn Transport>, Error>;

/// Transport names to constructors; there is no plugin mechanism beyond
/// this map.
#[derive(Clone)]
pub struct Registry {
    constructors: BTreeMap<String, Constructor>,
}

impl Default for Registry {
    /// `quic`, `tcp` and `socks`, and `pigeonhole` in a build with its
    /// feature.
    fn default() -> Registry {
        let mut constructors: BTreeMap<String, Constructor> = BTreeMap::new();
        constructors.insert(NAME_QUIC.to_string(), quic::new);
        constructors.insert(NAME_TCP.to_string(), tcp::new);
        constructors.insert(NAME_SOCKS.to_string(), socks::new);
        #[cfg(feature = "pigeonhole")]
        constructors.insert(NAME_PIGEONHOLE.to_string(), pigeonhole::new);
        Registry { constructors }
    }
}

impl Registry {
    /// The constructor for `name`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotBuilt`] for a transport this build leaves out,
    /// naming the feature that builds it, and [`Error::Unknown`] for any
    /// other name; both list the registered names.
    pub fn lookup(&self, name: &str) -> Result<Constructor, Error> {
        if let Some(c) = self.constructors.get(name) {
            return Ok(*c);
        }
        let valid = self.names().join(", ");
        match OPTIONAL.iter().find(|(n, _)| *n == name) {
            Some((_, feature)) => Err(Error::NotBuilt {
                name: name.to_string(),
                feature: (*feature).to_string(),
                valid,
            }),
            None => Err(Error::Unknown {
                name: name.to_string(),
                valid,
            }),
        }
    }

    /// Registers `constructor` under `name`, replacing any there; for
    /// transports a program or a test builds over its own backend.
    pub fn register(&mut self, name: &str, constructor: Constructor) {
        self.constructors.insert(name.to_string(), constructor);
    }

    /// The registered names, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.constructors.keys().cloned().collect()
    }
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("names", &self.names())
            .finish()
    }
}

/// One connection to a peer: a bare stream, a QUIC connection with native
/// streams, or (with the `pigeonhole` feature) a pigeonhole connection, a
/// bare stream too. `Read` and `Write` are the stream (on QUIC, its
/// control stream), which the handshake runs on.
#[derive(Debug)]
pub enum Conn {
    /// A TCP or unix stream, direct or through a proxy.
    Stream(tcp::Stream),
    /// A QUIC connection.
    Quic(Box<quic::Conn>),
    /// A connection over a Katzenpost pigeonhole service.
    #[cfg(feature = "pigeonhole")]
    Pigeonhole(pigeonhole::Conn),
}

impl Conn {
    /// The transport's characteristics.
    #[must_use]
    pub fn caps(&self) -> Caps {
        match self {
            Conn::Stream(s) => mux::Conn::caps(s),
            Conn::Quic(q) => q.caps(),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.caps(),
        }
    }

    /// The channel-binding bytes for the Noise prologue: the TLS exporter
    /// on QUIC, empty on bare streams.
    #[must_use]
    pub fn binding(&self) -> &[u8] {
        match self {
            Conn::Stream(_) => &[],
            Conn::Quic(q) => q.binding(),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(_) => &[],
        }
    }

    /// The peer's address, for logs.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        match self {
            Conn::Stream(s) => s.remote_addr(),
            Conn::Quic(q) => q.remote_addr(),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.remote_addr(),
        }
    }

    /// Bounds every read and write from now on (none to clear), as a
    /// deadline does for the handshake.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Conn::Stream(s) => s.set_timeout(timeout),
            Conn::Quic(q) => {
                q.set_timeout(timeout);
                Ok(())
            }
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => {
                p.set_timeout(timeout);
                Ok(())
            }
        }
    }

    /// Ends the connection.
    pub fn close(&self) {
        match self {
            Conn::Stream(s) => {
                let _ = mux::Conn::shutdown(s);
            }
            Conn::Quic(q) => q.close(),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.close(),
        }
    }

    /// The handle that moves a dialed QUIC connection to a new socket
    /// (roaming, phase 5c); none for streams and accepted connections.
    #[must_use]
    pub fn migrator(&self) -> Option<quic::Migrator> {
        match self {
            Conn::Quic(q) => q.migrator(),
            _ => None,
        }
    }

    /// Starts the multiplexer for a connection whose handshake produced
    /// `session`: the native one on QUIC, the in-band one otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if the mux's threads cannot start.
    pub fn into_mux(self, session: Session) -> io::Result<mux::Mux> {
        match self {
            Conn::Stream(s) => Ok(mux::Mux::Inband(inband::Mux::new(Box::new(s), session)?)),
            Conn::Quic(q) => Ok(mux::Mux::Native(native::Mux::new(q, session)?)),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => Ok(mux::Mux::Inband(inband::Mux::new(Box::new(p), session)?)),
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Stream(s) => s.read(buf),
            Conn::Quic(q) => q.read(buf),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Stream(s) => s.write(buf),
            Conn::Quic(q) => q.write(buf),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Stream(s) => s.flush(),
            Conn::Quic(q) => q.flush(),
            #[cfg(feature = "pigeonhole")]
            Conn::Pigeonhole(p) => p.flush(),
        }
    }
}

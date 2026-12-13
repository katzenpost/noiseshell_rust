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
//! Everything here blocks and runs on std threads; the QUIC transport
//! keeps its async runtime to itself.

mod cert;
pub mod quic;
pub mod socks;
pub mod tcp;

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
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
            other => io::Error::other(other),
        }
    }
}

/// The settings a `[[host]]` or `[[listener]]` entry can carry; only
/// `socks` uses the proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// A SOCKS5 proxy URL such as `socks5://127.0.0.1:9050`.
    pub proxy: String,
}

/// A transport: it dials and listens.
pub trait Transport: Send + Sync {
    /// Connects to `address`, giving up after `timeout`.
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error.
    fn dial(&self, address: &str, timeout: Duration) -> Result<Conn, Error>;

    /// Listens on `address`.
    ///
    /// # Errors
    ///
    /// Returns the transport's or the operating system's error.
    fn listen(&self, address: &str) -> Result<Box<dyn Listener>, Error>;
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
    /// `quic`, `tcp` and `socks`.
    fn default() -> Registry {
        let mut constructors: BTreeMap<String, Constructor> = BTreeMap::new();
        constructors.insert(NAME_QUIC.to_string(), quic::new);
        constructors.insert(NAME_TCP.to_string(), tcp::new);
        constructors.insert(NAME_SOCKS.to_string(), socks::new);
        Registry { constructors }
    }
}

impl Registry {
    /// The constructor for `name`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unknown`] listing the registered names.
    pub fn lookup(&self, name: &str) -> Result<Constructor, Error> {
        self.constructors
            .get(name)
            .copied()
            .ok_or_else(|| Error::Unknown {
                name: name.to_string(),
                valid: self.names().join(", "),
            })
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

/// One connection to a peer: a bare stream, or a QUIC connection with
/// native streams. `Read` and `Write` are the stream (on QUIC, its control
/// stream), which the handshake runs on.
#[derive(Debug)]
pub enum Conn {
    /// A TCP or unix stream, direct or through a proxy.
    Stream(tcp::Stream),
    /// A QUIC connection.
    Quic(Box<quic::Conn>),
}

impl Conn {
    /// The transport's characteristics.
    #[must_use]
    pub fn caps(&self) -> Caps {
        match self {
            Conn::Stream(s) => mux::Conn::caps(s),
            Conn::Quic(q) => q.caps(),
        }
    }

    /// The channel-binding bytes for the Noise prologue: the TLS exporter
    /// on QUIC, empty on bare streams.
    #[must_use]
    pub fn binding(&self) -> &[u8] {
        match self {
            Conn::Stream(_) => &[],
            Conn::Quic(q) => q.binding(),
        }
    }

    /// The peer's address, for logs.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        match self {
            Conn::Stream(s) => s.remote_addr(),
            Conn::Quic(q) => q.remote_addr(),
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
        }
    }

    /// Ends the connection.
    pub fn close(&self) {
        match self {
            Conn::Stream(s) => {
                let _ = mux::Conn::shutdown(s);
            }
            Conn::Quic(q) => q.close(),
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
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Stream(s) => s.read(buf),
            Conn::Quic(q) => q.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Stream(s) => s.write(buf),
            Conn::Quic(q) => q.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Stream(s) => s.flush(),
            Conn::Quic(q) => q.flush(),
        }
    }
}

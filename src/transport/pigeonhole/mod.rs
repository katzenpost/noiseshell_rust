//! The experimental transport over Katzenpost Pigeonhole, built only with
//! the `pigeonhole` cargo feature: noiseshd is a pigeonhole service and
//! noisesh its client, on katzenpost's service framework
//! (`pigeonhole_protocols::pigeonservice`, layer 0 version 0, what the
//! voucher router and service directory plugins speak today), as
//! noiseshell_go's transport is on the framework's Go side. A [`Conn`] is
//! a byte stream; the boxes beneath are hidden.
//!
//! A listener is a `pigeonservice::Service`: its key, made on first use,
//! lives in the listener's directory under the state directory
//! (`state_dir/<listen label>`) with the framework's database; it links
//! with every voucher router in the PKI, advertises its descriptor in
//! every service directory, and accepts the sessions clients open. Its
//! service ID, the BLAKE2b-256 of its public key, is the address clients
//! dial (`pigeonhole:<64 hex digits>`, [`Listener::address`]): noisesh
//! looks the descriptor up in the directories, mints a contact voucher,
//! routes it sealed to the service through one of its routers and waits
//! for the service to induct it (`clients::dial`). Each connection is one
//! framework session, and the session ends when the connection closes.
//!
//! Over a session each box is in the form of `protocols::stream`, as the
//! `ph` tool and noiseshell_go carry a byte stream: a flags byte, bit 0
//! set on the sender's last box, then data. The record size hint is one
//! box of data; the RTT hint is 30 s.
//!
//! Every blocking call takes a [`Ctx`] where Go takes a context. The
//! framework is async; its tokio runtime is confined to this module.

mod conn;
mod ctx;
mod listener;
mod messages;
mod rt;
mod transport;

use std::io;
use std::time::Duration;

pub use conn::Conn;
pub use ctx::Ctx;
pub use listener::Listener;
pub use pigeonhole_protocols::pigeonservice::ServiceId;
pub use transport::{Transport, daemon_address, new, open, service_address};

/// The transport's name in config.
pub const NAME: &str = "pigeonhole";
/// The prefix of an address: a host's is `pigeonhole:` and the service
/// ID; a listener's listen string is a label, and its address the scheme
/// and the service ID.
pub const ADDR_SCHEME: &str = "pigeonhole:";
/// The label of a listener with an empty listen string.
pub const DEFAULT_LISTENER_NAME: &str = "default";
/// The longest listener label, which names a directory.
pub const MAX_LABEL_LENGTH: usize = 64;
/// The length of a service ID; its text form is twice as many hex digits.
pub const SERVICE_ID_SIZE: usize = 32;

/// The RTT hint: one box write or read across the mixnet (about 25 s
/// each). Timers that scale from it stretch to minutes.
pub const RTT_HINT: Duration = Duration::from_secs(30);
/// How often a reader asks for a box that is not there yet.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// How long connecting to kpclientd and its handshake may take.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the end box a close sends may take, in RTT hints: a write or
/// two across the mixnet.
pub const END_TIMEOUT_RTTS: u32 = 2;
/// How long closing a listener waits for the service to withdraw from
/// the directories.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Every this many boxes sent, a connection forgets the boxes it sent
/// before (the framework would rewrite them for a week, for a peer that is
/// offline; a noisesh connection's peer is online).
pub const TRIM_EVERY: u64 = 64;

/// The stream box's flags byte, before the data.
pub const FLAGS_SIZE: usize = 1;
/// The random part of a service connection's remote address, which tells
/// one session from another in logs.
pub const REMOTE_ID_SIZE: usize = 4;
/// The start of a service connection's remote address.
pub const REMOTE_PREFIX: &str = "pigeonhole:session-";

/// The name noiseshd gives itself to clients.
pub const SERVER_DISPLAY_NAME: &str = "noiseshd";
/// The name noisesh gives itself to services.
pub const CLIENT_DISPLAY_NAME: &str = "noisesh";
/// The service's key files' name in its directory
/// (`service.private.pem`, `service.public.pem`, as Go's framework names
/// them).
pub const SERVICE_KEY_NAME: &str = "service";
/// The mode of the directories the transport creates: they hold the
/// service's private key and its sessions' capabilities.
pub const STATE_DIR_MODE: u32 = 0o700;

/// Why a pigeonhole operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The options name no kpclientd socket.
    #[error("pigeonhole: no kpclientd socket configured (daemon)")]
    NoDaemon,
    /// A listener's options name no state directory.
    #[error("pigeonhole: no state directory configured (state_dir)")]
    NoStateDir,
    /// A listener label that is not one.
    #[error(
        "pigeonhole: a listener label is 1 to 64 of A-Z a-z 0-9 . _ -, not starting with . or -: \
         {0:?}"
    )]
    Label(String),
    /// A host address that does not name a service.
    #[error(
        "pigeonhole: a host address is pigeonhole: and the service id, 64 hex digits (noiseshd \
         pigeonhole id prints it), not {0:?}"
    )]
    Address(String),
    /// The mixnet's PKI lists no service directory.
    #[error("pigeonhole: the mixnet lists no service directory ({0})")]
    NoDirectory(String),
    /// No service directory has the service's descriptor.
    #[error("pigeonhole: looking up service {id}: {reason}")]
    Lookup {
        /// The service's address.
        id: String,
        /// The last directory's answer.
        reason: String,
    },
    /// The peer sent a box that is not of the stream form.
    #[error("pigeonhole: peer sent a box that is not a stream box")]
    NotStreamBox,
    /// The service framework or the daemon failed.
    #[error("pigeonhole: {0}")]
    Service(String),
    /// The listener is closed.
    #[error("pigeonhole: listener closed")]
    ListenerClosed,
    /// The connection is closed.
    #[error("pigeonhole: connection closed")]
    Closed,
    /// The operation's deadline passed.
    #[error("pigeonhole: i/o timeout")]
    TimedOut,
    /// The operation was cancelled.
    #[error("pigeonhole: cancelled")]
    Cancelled,
    /// The operating system's error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Error {
    /// Whether the error is a cancellation or a passed deadline.
    #[must_use]
    pub fn is_done(&self) -> bool {
        matches!(self, Error::Cancelled | Error::TimedOut)
    }
}

impl From<pigeonhole_protocols::pigeonservice::Error> for Error {
    fn from(e: pigeonhole_protocols::pigeonservice::Error) -> Error {
        Error::Service(e.to_string())
    }
}

impl From<pigeonhole_protocols::transport::Error> for Error {
    fn from(e: pigeonhole_protocols::transport::Error) -> Error {
        Error::Service(e.to_string())
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        if let Error::Io(inner) = e {
            return inner;
        }
        let kind = match &e {
            Error::TimedOut => io::ErrorKind::TimedOut,
            Error::Closed => io::ErrorKind::BrokenPipe,
            Error::Cancelled => io::ErrorKind::Interrupted,
            Error::ListenerClosed => io::ErrorKind::NotConnected,
            Error::NotStreamBox => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}

/// Checks a listener label: it becomes a directory name.
///
/// # Errors
///
/// Returns [`Error::Label`].
pub fn valid_label(s: &str) -> Result<(), Error> {
    let ok = !s.is_empty()
        && s.len() <= MAX_LABEL_LENGTH
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::Label(s.to_string()))
    }
}

/// A listener's label: `listen` without the scheme, or
/// [`DEFAULT_LISTENER_NAME`] when that is empty.
///
/// # Errors
///
/// Returns [`Error::Label`].
pub fn label(listen: &str) -> Result<&str, Error> {
    let l = listen.strip_prefix(ADDR_SCHEME).unwrap_or(listen);
    let l = if l.is_empty() {
        DEFAULT_LISTENER_NAME
    } else {
        l
    };
    valid_label(l).map_err(|_| Error::Label(listen.to_string()))?;
    Ok(l)
}

/// The service a host address names: `pigeonhole:` and 64 hex digits, or
/// the digits alone.
///
/// # Errors
///
/// Returns [`Error::Address`].
pub fn parse_address(address: &str) -> Result<ServiceId, Error> {
    let id = address.strip_prefix(ADDR_SCHEME).unwrap_or(address);
    if id.len() != 2 * SERVICE_ID_SIZE {
        return Err(Error::Address(address.to_string()));
    }
    id.parse().map_err(|_| Error::Address(address.to_string()))
}

/// A service ID as a host's address.
#[must_use]
pub fn format_address(id: &ServiceId) -> String {
    format!("{ADDR_SCHEME}{id}")
}

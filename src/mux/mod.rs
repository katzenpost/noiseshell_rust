//! Channels over one authenticated connection (spec section 4).
//!
//! [`inband`] is the multiplexer for bare byte streams (tcp, socks): every
//! channel's frames travel in Noise records on one stream, with credit
//! windows and half-close frames. [`native`] is the multiplexer for
//! transports with their own streams (QUIC): one transport stream per
//! channel, each with its own cipher states. [`Mux`], [`Channel`],
//! [`Incoming`] and [`Request`] are either, so the channel layer does not
//! know which it is on. [`GlobalRequest`] is a peer's connection-wide
//! request on either.

mod any;
mod echo;
mod global;
pub mod inband;
pub mod native;

pub use any::{Channel, Incoming, Mux, Pinger, Request, Stderr};
pub use echo::{EchoMarks, MAX_ECHO_MARKS};
pub use global::GlobalRequest;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// A channel's receive window at open, per direction (OpenSSH's number).
pub const INITIAL_WINDOW: u32 = 2 * 1024 * 1024;
/// A reader sends credit once it has consumed window / this many bytes.
pub const CREDIT_THRESHOLD_DIVISOR: u32 = 2;
/// The send clock is the RTT times this numerator ...
pub const FLUSH_RTT_NUMERATOR: u32 = 1;
/// ... divided by this denominator (mosh's RTT/2) ...
pub const FLUSH_RTT_DENOMINATOR: u32 = 2;
/// ... and at least this long ...
pub const FLUSH_FLOOR: Duration = Duration::from_millis(20);
/// ... and at most this long, unless the RTT is slower.
pub const FLUSH_CEILING_BASE: Duration = Duration::from_millis(250);
/// How long the coalescer collects after the first new frame.
pub const COLLECTION_DELAY: Duration = Duration::from_millis(8);
/// The channel type whose frames an in-band coalescer sends ahead of every
/// other channel's (phase 5a): the interactive session, so a keystroke or
/// a shell's output never queues behind a file transfer's bulk data.
pub const PRIORITY_TYPE: &str = "session";
/// Opens awaiting accept; beyond it the mux answers [`OPEN_ERR_RESOURCE`].
pub const INCOMING_QUEUE: usize = 64;
/// Unanswered requests per channel, and unanswered global requests per
/// connection; beyond it the mux answers `false`.
pub const REQUEST_QUEUE: usize = 16;
/// The plaintext a send cipher state encrypts before the mux rekeys it.
pub const REKEY_AFTER_BYTES: usize = 1 << 30;
/// A stream that has sent anything rekeys at least this often.
pub const REKEY_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// `open_err` code: the channel type is unknown.
pub const OPEN_ERR_UNKNOWN_TYPE: u32 = 1;
/// `open_err` code: the open was refused.
pub const OPEN_ERR_REFUSED: u32 = 2;
/// `open_err` code: out of resources.
pub const OPEN_ERR_RESOURCE: u32 = 3;

/// A transport's advisory characteristics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    /// The round trip time to expect: about 1 ms for QUIC, seconds over Tor.
    pub rtt_hint: Duration,
    /// The preferred record size on the wire; 0 means no preference.
    pub record_size_hint: usize,
}

/// A reliable, ordered byte stream to the peer, such as a TCP connection.
pub trait Conn: Read + Write + Send + Sync {
    /// Another handle to the same connection, for a second thread.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    fn try_clone(&self) -> io::Result<Box<dyn Conn>>;

    /// Shuts the connection down in both directions, which wakes a thread
    /// blocked reading it.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error.
    fn shutdown(&self) -> io::Result<()>;

    /// The transport's characteristics.
    fn caps(&self) -> Caps {
        Caps::default()
    }
}

impl Conn for TcpStream {
    fn try_clone(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(TcpStream::try_clone(self)?))
    }

    fn shutdown(&self) -> io::Result<()> {
        TcpStream::shutdown(self, Shutdown::Both)
    }
}

impl Conn for UnixStream {
    fn try_clone(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(UnixStream::try_clone(self)?))
    }

    fn shutdown(&self) -> io::Result<()> {
        UnixStream::shutdown(self, Shutdown::Both)
    }
}

/// Why a mux or channel operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The channel or the mux is closed.
    #[error("mux: closed")]
    Closed,
    /// The server sent `refused`: it did not authorize this client.
    #[error("mux: authentication refused by the server")]
    Refused,
    /// The peer sent `eor`: it reads no more.
    #[error("mux: peer will read no more (eor)")]
    PeerStoppedReading,
    /// The peer broke the protocol; the connection is closed.
    #[error("mux: protocol violation: {0}")]
    Protocol(String),
    /// The peer refused an open.
    #[error("mux: channel open refused (code {code}): {message}")]
    OpenRefused {
        /// The `open_err` code.
        code: u32,
        /// The peer's reason.
        message: String,
    },
    /// The operation's timeout passed.
    #[error("mux: timed out")]
    TimedOut,
    /// The transport failed; the connection is closed.
    #[error("mux: connection failed: {0}")]
    Connection(String),
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        io::Error::other(e)
    }
}

/// Whether a frame of this kind makes a coalescer send what it holds at
/// once instead of on the send clock (phase 5a, spec 4.1). The control
/// frames do: each is a round trip some caller waits on, and on a
/// high-latency transport whose clock is seconds, waiting for it would turn
/// a small exec into many clock ticks. `data`, `stderr`, `credit` and
/// `echo_ack` wait for the clock, which is what batches keystrokes and
/// bulk bytes into records. The data queued before a control frame leaves
/// with it.
#[must_use]
pub fn flushes_now(kind: crate::frame::Kind) -> bool {
    use crate::frame::Kind;
    matches!(
        kind,
        Kind::Open
            | Kind::OpenOk
            | Kind::OpenErr
            | Kind::Request
            | Kind::Reply
            | Kind::Global
            | Kind::GlobalReply
            | Kind::Eof
            | Kind::Eor
            | Kind::Close
            | Kind::Ping
            | Kind::Pong
    )
}

/// The coalescer's send clock: mosh's RTT/2 clamped to [`FLUSH_FLOOR`] and
/// [`FLUSH_CEILING_BASE`], except that on slow transports (RTT/2 above the
/// ceiling) it is simply RTT/2.
#[must_use]
pub fn send_interval(caps: Caps) -> Duration {
    let half_rtt = caps.rtt_hint * FLUSH_RTT_NUMERATOR / FLUSH_RTT_DENOMINATOR;
    let ceiling = FLUSH_CEILING_BASE.max(half_rtt);
    half_rtt.clamp(FLUSH_FLOOR, ceiling)
}

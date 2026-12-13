//! TCP port forwarding over channels (spec section 5.2, PLAN 3.3 phase
//! 4b), as noiseshell_go's `forward`: RFC 4254 section 7 semantics
//! reduced to our frames.
//!
//! A `direct_tcp` channel (client to server, ssh's `-L` and `-D`) asks the
//! server to connect to `host:port` and carries the bytes; a
//! `forwarded_tcp` channel (server to client, ssh's `-R`) carries a
//! connection the server accepted on a listener the client asked for with
//! the `tcpip_forward` global request. Both multiplexers carry them
//! unchanged. On the server the forwards run in the session role as the
//! user, so an outbound connect carries the user's authority, and the
//! `[forwarding]` table ([`Policy`]) decides what is allowed: sshd's
//! AllowTcpForwarding and GatewayPorts, minimal. The client side has
//! [`local`], [`dynamic`] (a SOCKS5 listener) and [`remote`] with the
//! [`Forwards`] table. Unix socket forwarding (streamlocal) is not
//! implemented.
//!
//! Every connection runs on threads of its own: [`bridge`] copies each
//! direction on one and propagates half-closes.

mod bridge;
mod client;
mod listener;
mod server;
mod socks;
mod wire;

use std::time::Duration;

pub use bridge::bridge;
pub use client::{Forwards, cancel_remote, dynamic, listen_local, local, remote, serve_forwarded};
pub use listener::{Closer, Listener};
pub use server::{Policy, Server};
pub use wire::{
    DirectTcp, ForwardedTcp, Spec, TcpipForward, TcpipForwardReply, dial_addr, is_wildcard,
    listen_addr, parse_dynamic, parse_local,
};

use crate::mux;

/// The global request that asks the server to listen (RFC 4254 7.1
/// "tcpip-forward", our spelling).
pub const REQUEST_TCPIP_FORWARD: &str = "tcpip_forward";
/// The global request that stops a listener.
pub const REQUEST_CANCEL_TCPIP_FORWARD: &str = "cancel_tcpip_forward";

/// Where a `-L`, `-D` or `-R` listener binds when the spec names no
/// address (ssh's default; GatewayPorts off).
pub const LOOPBACK_BIND: &str = "localhost";
/// Most `tcpip_forward` listeners per connection.
pub const MAX_REMOTE_FORWARDS: usize = 64;
/// The largest TCP port.
pub const MAX_PORT: u32 = 65535;
/// Bounds the server's connect for a `direct_tcp` open, the client's for
/// a `forwarded_tcp` open, and the wait for either open's answer.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The shortest pause before a `-R` listener retries a failed accept ...
pub const ACCEPT_RETRY_MIN: Duration = Duration::from_millis(5);
/// ... and the longest.
pub const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(1);
/// How long a global request waits for the server's answer.
pub const GLOBAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Separates the fields of `-L`, `-R` and `-D` arguments ...
const SPEC_SEPARATOR: &str = ":";
/// ... or this one, as ssh also accepts.
const SPEC_SEPARATOR_ALT: &str = "/";
/// Bind addresses that mean every interface in a spec.
const BIND_ANY: &str = "*";
const BIND_ANY4: &str = "0.0.0.0";
const BIND_ANY6: &str = "::";
const BIND_EMPTY: &str = "";

/// The `open_err` message of a `direct_tcp` the policy refuses.
pub const REJECT_NOT_ALLOWED: &str = "port forwarding is not allowed on this server";
/// The prefix of the `open_err` message of a connect that failed.
pub const REJECT_CONNECT: &str = "connect failed";
/// The `open_err` message of a `forwarded_tcp` for no requested forward.
pub const REJECT_NO_FORWARD: &str = "no such remote forward";
/// The `open_err` message of params that do not decode.
pub const REJECT_BAD_PARAMS: &str = "malformed forwarding parameters";

/// Why forwarding failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A malformed `-L`, `-R` or `-D` argument.
    #[error("forward: bad forwarding specification: {0}")]
    Spec(String),
    /// Params that do not decode.
    #[error("forward: decode {what}: {message}")]
    Params {
        /// What was being decoded.
        what: &'static str,
        /// Why it failed.
        message: String,
    },
    /// Params that are absent where some are required.
    #[error("forward: empty params")]
    EmptyParams,
    /// The server answered `tcpip_forward` or its cancel with failure.
    #[error("forward: remote port forwarding refused by the server: {0}")]
    RemoteRefused(String),
    /// A `forwarded_tcp` open for an address the client never asked for.
    #[error("forward: forwarded_tcp for an address not requested")]
    UnknownForward,
    /// A malformed or unsupported SOCKS5 exchange.
    #[error("forward: socks5: {0}")]
    Socks(String),
    /// The multiplexer's error.
    #[error(transparent)]
    Mux(#[from] mux::Error),
    /// The operating system's error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

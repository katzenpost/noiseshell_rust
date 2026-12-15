//! noisesh: a remote shell over a post-quantum Noise handshake.
//!
//! This crate is the Rust implementation of the noisesh protocol. Its wire
//! and on-disk formats are those of the Go reference implementation,
//! `noiseshell_go`, whose `docs/spec` is the source of truth; the test
//! vectors in `testdata/` come from it.
//!
//! The layers, bottom up:
//!
//! - [`protocol`]: the `[protocol]` TOML table and its canonical Noise
//!   protocol string.
//! - [`keyfile`]: passphrase-protected private key files and fingerprints.
//! - [`agent`]: the static key behind a small trait, and noisesh-agent's
//!   protocol, identity store, server and client, over [`unixsock`] and
//!   [`sys`].
//! - [`noise`]: the XX and pqXX handshakes, transport cipher states and
//!   per-stream keys.
//! - [`frame`] and [`channel`]: the CBOR frames and channel request bodies.
//! - [`mux`]: channels over one Noise stream (the in-band multiplexer).
//! - [`filemode`]: the file transfer protocol on a `file` channel.
//! - [`forward`]: TCP port forwarding on `direct_tcp` and `forwarded_tcp`
//!   channels.
//!
//! noisesh runs on Unix only (Linux, FreeBSD, macOS; other BSDs best
//! effort): key files, sockets and `--passphrase-fd` use Unix interfaces.

#[cfg(not(unix))]
compile_error!(
    "noisesh supports Unix only (Linux, FreeBSD, macOS; other BSDs best effort); \
     Windows and other non-Unix targets are not supported"
);

pub mod agent;
pub mod cancel;
pub mod cbor;
pub mod chanfsm;
pub mod channel;
pub mod config;
pub mod conn;
pub mod filemode;
pub mod fingerprint;
pub mod forward;
pub mod frame;
pub mod hostline;
pub mod keyfile;
pub mod log;
pub mod loginshell;
pub mod master;
pub mod mux;
pub mod netaddr;
pub mod noise;
pub mod osc7577;
pub mod predict;
pub mod privsep;
pub mod protocol;
mod random;
pub mod sandbox;
pub mod schemes;
pub mod session;
pub mod sessionfsm;
pub mod sshcompat;
pub mod sys;
pub mod term;
pub mod transport;
pub mod unixsock;
pub mod user;

/// Compiles only if `T` wipes itself on drop: the tests pass each field
/// that holds a secret, so a field changed to a plain buffer fails to
/// build.
#[cfg(test)]
pub(crate) fn assert_wiped_on_drop<T: zeroize::ZeroizeOnDrop + ?Sized>(_: &T) {}

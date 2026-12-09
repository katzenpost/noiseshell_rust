//! The two handshake patterns noisesh uses, as token sequences.
//!
//! ```text
//! XX:    -> e              pqXX:  -> e
//!        <- e, ee, s, es          <- ekem, s
//!        -> s, se                 -> skem, s
//!                                 <- skem
//! ```
//!
//! XX is Noise revision 34 section 7.5; pqXX is from the PQNoise paper
//! (Angel et al., CCS 2022) as nyquist implements it.

use crate::protocol::{Protocol, Scheme};

/// One handshake token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Token {
    /// The sender's ephemeral public key, in the clear.
    E,
    /// The sender's static public key, encrypted once a key is set.
    S,
    /// DH between the two ephemeral keys.
    Ee,
    /// DH between the initiator's ephemeral and the responder's static key.
    Es,
    /// DH between the initiator's static and the responder's ephemeral key.
    Se,
    /// Encapsulation to the peer's ephemeral KEM key.
    Ekem,
    /// Encapsulation to the peer's static KEM key, encrypted.
    Skem,
}

use Token::{E, Ee, Ekem, Es, S, Se, Skem};

const XX: &[&[Token]] = &[&[E], &[E, Ee, S, Es], &[S, Se]];

const PQ_XX: &[&[Token]] = &[&[E], &[Ekem, S], &[Skem, S], &[Skem]];

/// The messages of the protocol's pattern: pqXX for a KEM, XX for a NIKE.
pub(crate) fn messages(protocol: &Protocol) -> &'static [&'static [Token]] {
    match protocol.scheme {
        Scheme::Kem(_) => PQ_XX,
        Scheme::Nike(_) => XX,
    }
}

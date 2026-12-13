//! The Noise handshake and transport (spec sections 2 and 3).
//!
//! A protocol of kind `noise` runs Noise XX with an hpqc NIKE as the DH
//! function; kind `pqnoise` runs PQNoise pqXX with an hpqc KEM. No Rust
//! Noise library implements KEM patterns, so the `HandshakeState`,
//! `SymmetricState` and `CipherState` are implemented here, following the
//! Noise specification (revision 34) and nyquist, the Go library the
//! reference implementation uses. The prologue is
//! BLAKE2b-256(protocol string) || binding, so peers that differ in either
//! fail on the first encrypted token with [`Error::ProtocolMismatch`].
//!
//! The local static key is a [`StaticKey`](crate::agent::StaticKey): the
//! handshake asks it for DH or decapsulation and never holds the private
//! key. The result is a [`Session`] with the stream-0 cipher states; other
//! streams' keys come from [`Session::stream_cipher`]. The initiator's
//! first encrypted payload is the [`Hello`].

mod cipher;
mod cipher_state;
mod handshake;
mod hash;
mod hello;
mod material;
mod pattern;
mod record;
mod session;
mod symmetric_state;

use blake2::{Blake2b256, Digest};

use crate::agent::BackendError;
use crate::protocol::Protocol;

pub use cipher_state::CipherState;
pub use handshake::Handshake;
pub use hello::{HELLO_MESSAGE_INDEX, Hello, HelloError, MAX_USER_LEN};
pub use material::{Material, import};
pub use record::{read_record, run, write_record};
pub use session::{Direction, Session, derive_stream_key};

/// The largest handshake or transport message, instead of Noise's 65535,
/// so that every hpqc KEM fits: the largest pqXX message of
/// mceliece8192128-X25519 is about 1.3 MiB.
pub const MAX_MESSAGE_SIZE: usize = 4 << 20;
/// The u32be length prefix of a handshake message or record.
pub const LENGTH_PREFIX_SIZE: usize = 4;
/// The record size senders aim for when batching; a target, not a limit.
pub const DEFAULT_RECORD_SIZE: usize = 65535;
/// The AEAD tag size of both ciphers.
pub const TAG_SIZE: usize = 16;
/// The plaintext that fills a [`DEFAULT_RECORD_SIZE`] record.
pub const DEFAULT_RECORD_PLAINTEXT: usize = DEFAULT_RECORD_SIZE - TAG_SIZE;
/// A Noise cipher key.
pub const KEY_SIZE: usize = 32;
/// The nonce REKEY encrypts under, 2^64-1; it is never used for data.
pub const REKEY_NONCE: u64 = u64::MAX;
/// The domain separation label of per-stream keys.
pub const STREAM_LABEL: &str = "noisesh-stream-v1";
/// The stream that uses the Split keys directly.
pub const CONTROL_STREAM_ID: u64 = 0;

/// Why a handshake or transport operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The peer's bytes did not fit: a different protocol instance or
    /// binding, or a tampered message.
    #[error(
        "noise: protocol mismatch: the peer uses a different protocol instance or \
         transport binding, or the message was tampered with ({0})"
    )]
    ProtocolMismatch(String),
    /// The peer revealed a static key other than the pinned one.
    #[error("noise: peer static key does not match the pinned key")]
    PeerStatic,
    /// The local static key is not of the protocol's kind or scheme.
    #[error("noise: static key does not match the protocol instance: {0}")]
    KeyMismatch(String),
    /// The KEM's handshake messages exceed [`MAX_MESSAGE_SIZE`].
    #[error("noise: scheme's handshake messages exceed the maximum message size: {0}")]
    SchemeTooLarge(String),
    /// A message out of turn or after the handshake ended.
    #[error("noise: handshake operation out of order or after completion")]
    HandshakeState,
    /// The static key's holder failed.
    #[error("noise: static key backend: {0}")]
    Backend(#[from] BackendError),
    /// Writing a handshake message failed on this side.
    #[error("noise: writing handshake message: {0}")]
    Write(String),
    /// A message over [`MAX_MESSAGE_SIZE`].
    #[error("noise: message exceeds the maximum message size")]
    MessageSize,
    /// A transport message did not authenticate.
    #[error("noise: decryption failed")]
    Decrypt,
    /// The nonce is used up; a rekey was due.
    #[error("noise: nonce exhausted; rekey was due")]
    NonceExhausted,
    /// A session export after stream 0 carried a record.
    #[error("noise: session already used; its material cannot be exported")]
    MaterialUsed,
    /// A Split key of the wrong size in exported material.
    #[error("noise: key is not 32 bytes")]
    KeySize,
    /// Exported material whose protocol instance does not fit.
    #[error("noise: material: {0}")]
    Material(String),
    /// The transport failed.
    #[error("noise: {0}")]
    Io(#[from] std::io::Error),
}

/// The prologue: BLAKE2b-256(canonical protocol string) || binding.
#[must_use]
pub fn prologue(protocol: &Protocol, binding: &[u8]) -> Vec<u8> {
    let mut prologue = Blake2b256::digest(protocol.to_string().as_bytes()).to_vec();
    prologue.extend_from_slice(binding);
    prologue
}

/// The largest pqXX message with an empty payload: the third, with the
/// encrypted ciphertext, the encrypted static key and the payload tag.
#[must_use]
pub fn max_kem_handshake_message(public_key_size: usize, ciphertext_size: usize) -> usize {
    ciphertext_size + public_key_size + 3 * TAG_SIZE
}

/// The largest XX message with an empty payload: the second, with the
/// ephemeral key, the encrypted static key and the payload tag.
#[must_use]
pub fn max_nike_handshake_message(public_key_size: usize) -> usize {
    2 * public_key_size + 2 * TAG_SIZE
}

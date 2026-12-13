//! The result of a handshake and the per-stream keys derived from it
//! (spec section 3).

use secrecy::{ExposeSecret, SecretBox};

use super::cipher_state::{self, CipherState};
use super::{CONTROL_STREAM_ID, KEY_SIZE, STREAM_LABEL};
use crate::protocol::Protocol;

/// A direction relative to this side of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// What this side writes.
    Send,
    /// What the peer writes.
    Recv,
}

/// A completed handshake: the handshake hash, the peer's static key and
/// the transport cipher states of stream 0.
pub struct Session {
    /// The protocol both sides used.
    pub protocol: Protocol,
    /// Whether this side was the initiator.
    pub initiator: bool,
    /// The handshake hash h.
    pub handshake_hash: Vec<u8>,
    /// The peer's static public key.
    pub peer_static: Vec<u8>,
    /// Encrypts what this side sends on stream 0.
    pub send: CipherState,
    /// Decrypts what the peer sends on stream 0.
    pub recv: CipherState,
    initiator_to_responder: SecretBox<[u8; KEY_SIZE]>,
    responder_to_initiator: SecretBox<[u8; KEY_SIZE]>,
}

impl Session {
    pub(crate) fn new(
        protocol: Protocol,
        initiator: bool,
        handshake_hash: Vec<u8>,
        peer_static: Vec<u8>,
        split: (SecretBox<[u8; KEY_SIZE]>, SecretBox<[u8; KEY_SIZE]>),
    ) -> Session {
        let (k1, k2) = split;
        let send = stream_cipher_for(
            &protocol,
            initiator,
            k1.expose_secret(),
            k2.expose_secret(),
            CONTROL_STREAM_ID,
            Direction::Send,
        );
        let recv = stream_cipher_for(
            &protocol,
            initiator,
            k1.expose_secret(),
            k2.expose_secret(),
            CONTROL_STREAM_ID,
            Direction::Recv,
        );
        Session {
            protocol,
            initiator,
            handshake_hash,
            peer_static,
            send,
            recv,
            initiator_to_responder: k1,
            responder_to_initiator: k2,
        }
    }

    /// Gives up the session for its stream-0 cipher states, send first, as
    /// a record layer that owns them does.
    #[must_use]
    pub fn into_cipher_states(self) -> (CipherState, CipherState) {
        (self.send, self.recv)
    }

    /// The Split keys: k1 (initiator to responder) and k2 (responder to
    /// initiator).
    #[must_use]
    pub fn split_keys(&self) -> (&[u8; KEY_SIZE], &[u8; KEY_SIZE]) {
        (
            self.initiator_to_responder.expose_secret(),
            self.responder_to_initiator.expose_secret(),
        )
    }

    /// A fresh cipher state for one direction of one stream. Stream
    /// [`CONTROL_STREAM_ID`] uses the Split keys; every other stream uses
    /// [`derive_stream_key`] with the Split key of the same wire direction.
    #[must_use]
    pub fn stream_cipher(&self, stream_id: u64, direction: Direction) -> CipherState {
        stream_cipher_for(
            &self.protocol,
            self.initiator,
            self.initiator_to_responder.expose_secret(),
            self.responder_to_initiator.expose_secret(),
            stream_id,
            direction,
        )
    }
}

fn stream_cipher_for(
    protocol: &Protocol,
    initiator: bool,
    k1: &[u8; KEY_SIZE],
    k2: &[u8; KEY_SIZE],
    stream_id: u64,
    direction: Direction,
) -> CipherState {
    let initiator_to_responder = initiator == (direction == Direction::Send);
    let split_key = if initiator_to_responder { k1 } else { k2 };
    if stream_id == CONTROL_STREAM_ID {
        return CipherState::new(protocol.cipher, split_key);
    }
    CipherState::keyed(protocol.cipher, derive_stream_key(split_key, stream_id))
}

/// The key of a stream other than stream 0:
/// BLAKE2b-256(key = split key, msg = [`STREAM_LABEL`] || u64be(stream id)),
/// BLAKE2b in keyed mode with a 32-byte output (RFC 7693).
#[must_use]
pub fn derive_stream_key(split_key: &[u8; KEY_SIZE], stream_id: u64) -> SecretBox<[u8; KEY_SIZE]> {
    let hash = blake2b_simd::Params::new()
        .hash_length(KEY_SIZE)
        .key(split_key)
        .to_state()
        .update(STREAM_LABEL.as_bytes())
        .update(&stream_id.to_be_bytes())
        .finalize();
    cipher_state::secret_key(hash.as_bytes())
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("protocol", &self.protocol)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_wiped_on_drop;

    #[test]
    fn split_and_stream_keys_are_wiped_on_drop() {
        let session = Session::new(
            crate::protocol::Instance::parse("test", "Noise_XX_x25519_ChaChaPoly_BLAKE2b")
                .unwrap()
                .validate()
                .unwrap(),
            true,
            Vec::new(),
            Vec::new(),
            (
                cipher_state::secret_key(&[1; KEY_SIZE]),
                cipher_state::secret_key(&[2; KEY_SIZE]),
            ),
        );
        assert_wiped_on_drop(&session.initiator_to_responder);
        assert_wiped_on_drop(&session.responder_to_initiator);
        assert_wiped_on_drop(&derive_stream_key(&[1; KEY_SIZE], 1));
        let debug = format!("{session:?}");
        assert!(!debug.contains("[1, 1"), "{debug}");
    }
}

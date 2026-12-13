//! The Noise `SymmetricState`: the chaining key, the handshake hash and a
//! `CipherState` (Noise section 5.2).

use zeroize::Zeroizing;

use super::cipher_state::CipherState;
use super::{Error, KEY_SIZE};
use crate::protocol::{Cipher, Hash};

pub(crate) struct SymmetricState {
    hash: Hash,
    cipher: Cipher,
    cipher_state: CipherState,
    chaining_key: Zeroizing<Vec<u8>>,
    handshake_hash: Vec<u8>,
}

impl SymmetricState {
    /// `InitializeSymmetric(protocol_name)`.
    pub(crate) fn new(protocol_name: &str, hash: Hash, cipher: Cipher) -> SymmetricState {
        let name = protocol_name.as_bytes();
        let handshake_hash = if name.len() <= hash.output_len() {
            let mut padded = name.to_vec();
            padded.resize(hash.output_len(), 0);
            padded
        } else {
            hash.digest(&[name])
        };
        SymmetricState {
            hash,
            cipher,
            cipher_state: CipherState::empty(cipher),
            chaining_key: Zeroizing::new(handshake_hash.clone()),
            handshake_hash,
        }
    }

    /// `MixKey(input_key_material)`.
    pub(crate) fn mix_key(&mut self, input_key_material: &[u8]) {
        let (chaining_key, temp_key) = self.hash.hkdf2(&self.chaining_key, input_key_material);
        self.chaining_key = chaining_key;
        self.cipher_state = CipherState::new(self.cipher, &truncate(&temp_key));
    }

    /// `MixHash(data)`.
    pub(crate) fn mix_hash(&mut self, data: &[u8]) {
        self.handshake_hash = self.hash.digest(&[&self.handshake_hash, data]);
    }

    /// `MixKeyAndHash(input_key_material)`.
    pub(crate) fn mix_key_and_hash(&mut self, input_key_material: &[u8]) {
        let (chaining_key, temp_hash, temp_key) =
            self.hash.hkdf3(&self.chaining_key, input_key_material);
        self.chaining_key = chaining_key;
        self.mix_hash(&temp_hash);
        self.cipher_state = CipherState::new(self.cipher, &truncate(&temp_key));
    }

    /// `EncryptAndHash(plaintext)`.
    pub(crate) fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let ciphertext = self.cipher_state.encrypt(&self.handshake_hash, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    /// `DecryptAndHash(ciphertext)`.
    pub(crate) fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let plaintext = self
            .cipher_state
            .decrypt(&self.handshake_hash, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// Whether k is set, which adds a tag to encrypted tokens.
    pub(crate) fn has_key(&self) -> bool {
        self.cipher_state.has_key()
    }

    /// `Split()`: the two transport keys, initiator to responder first.
    pub(crate) fn split(&self) -> (Zeroizing<[u8; KEY_SIZE]>, Zeroizing<[u8; KEY_SIZE]>) {
        let (k1, k2) = self.hash.hkdf2(&self.chaining_key, &[]);
        (truncate(&k1), truncate(&k2))
    }

    /// The handshake hash h.
    pub(crate) fn handshake_hash(&self) -> &[u8] {
        &self.handshake_hash
    }
}

/// The first 32 bytes of a HASHLEN output, as Noise does for 64-byte
/// hashes.
fn truncate(output: &[u8]) -> Zeroizing<[u8; KEY_SIZE]> {
    let mut key = Zeroizing::new([0; KEY_SIZE]);
    key.copy_from_slice(&output[..KEY_SIZE]);
    key
}

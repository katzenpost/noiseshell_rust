//! The Noise `CipherState`: a key and a 64-bit nonce (Noise section 5.1).

use zeroize::Zeroizing;

use super::{Error, KEY_SIZE, MAX_MESSAGE_SIZE, REKEY_NONCE, TAG_SIZE};
use crate::protocol::Cipher;

/// A key `k`, possibly empty, and a nonce `n` that increments on every
/// successful operation. Each direction of each stream has its own.
pub struct CipherState {
    cipher: Cipher,
    key: Option<Zeroizing<[u8; KEY_SIZE]>>,
    nonce: u64,
}

impl CipherState {
    /// A state with no key yet: encryption is the identity, as Noise
    /// specifies for the start of a handshake.
    pub(crate) fn empty(cipher: Cipher) -> CipherState {
        CipherState {
            cipher,
            key: None,
            nonce: 0,
        }
    }

    /// A state keyed with `key`, nonce 0.
    pub(crate) fn new(cipher: Cipher, key: &[u8; KEY_SIZE]) -> CipherState {
        CipherState {
            cipher,
            key: Some(Zeroizing::new(*key)),
            nonce: 0,
        }
    }

    pub(crate) fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// ENCRYPT(k, n, ad, plaintext), then n += 1. Without a key the
    /// plaintext comes back unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MessageSize`] if the ciphertext would exceed
    /// [`MAX_MESSAGE_SIZE`] and [`Error::NonceExhausted`] if the nonce is
    /// used up.
    pub fn encrypt(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(key) = &self.key else {
            return Ok(plaintext.to_vec());
        };
        if plaintext.len() + TAG_SIZE > MAX_MESSAGE_SIZE {
            return Err(Error::MessageSize);
        }
        if self.nonce == REKEY_NONCE {
            return Err(Error::NonceExhausted);
        }
        let ciphertext = self.cipher.encrypt(key, self.nonce, ad, plaintext)?;
        self.nonce += 1;
        Ok(ciphertext)
    }

    /// DECRYPT(k, n, ad, ciphertext), then n += 1. On failure n is
    /// unchanged. Without a key the ciphertext comes back unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decrypt`] if authentication fails,
    /// [`Error::MessageSize`] for an oversize ciphertext and
    /// [`Error::NonceExhausted`] if the nonce is used up.
    pub fn decrypt(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(key) = &self.key else {
            return Ok(ciphertext.to_vec());
        };
        if ciphertext.len() > MAX_MESSAGE_SIZE {
            return Err(Error::MessageSize);
        }
        if self.nonce == REKEY_NONCE {
            return Err(Error::NonceExhausted);
        }
        let plaintext = self.cipher.decrypt(key, self.nonce, ad, ciphertext)?;
        self.nonce += 1;
        Ok(plaintext)
    }

    /// Replaces k with REKEY(k) = ENCRYPT(k, 2^64-1, empty, zeros)[..32] and
    /// sets n back to 0, as the Go implementation does.
    pub fn rekey(&mut self) {
        let Some(key) = &self.key else {
            return;
        };
        let zeros = [0; KEY_SIZE];
        // The ciphertext's first 32 bytes are the new key: wipe it too.
        if let Ok(sealed) = self.cipher.encrypt(key, REKEY_NONCE, &[], &zeros) {
            let sealed = Zeroizing::new(sealed);
            let mut next = Zeroizing::new([0; KEY_SIZE]);
            next.copy_from_slice(&sealed[..KEY_SIZE]);
            self.key = Some(next);
            self.nonce = 0;
        }
    }

    /// The next nonce.
    #[must_use]
    pub fn nonce(&self) -> u64 {
        self.nonce
    }
}

impl std::fmt::Debug for CipherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherState")
            .field("cipher", &self.cipher)
            .field("nonce", &self.nonce)
            .finish_non_exhaustive()
    }
}

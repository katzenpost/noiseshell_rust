//! The Noise cipher functions: ENCRYPT and DECRYPT with a 64-bit nonce
//! (Noise section 12).

use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};

use super::{Error, KEY_SIZE};
use crate::protocol::Cipher;

impl Cipher {
    /// ENCRYPT(k, n, ad, plaintext).
    pub(crate) fn encrypt(
        self,
        key: &[u8; KEY_SIZE],
        nonce: u64,
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let payload = Payload {
            msg: plaintext,
            aad: ad,
        };
        let nonce = self.nonce_bytes(nonce);
        let sealed = match self {
            Cipher::ChaChaPoly => ChaCha20Poly1305::new(key.into()).encrypt(&nonce.into(), payload),
            Cipher::AesGcm => Aes256Gcm::new(key.into()).encrypt(&nonce.into(), payload),
        };
        sealed.map_err(|_| Error::MessageSize)
    }

    /// DECRYPT(k, n, ad, ciphertext).
    pub(crate) fn decrypt(
        self,
        key: &[u8; KEY_SIZE],
        nonce: u64,
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let payload = Payload {
            msg: ciphertext,
            aad: ad,
        };
        let nonce = self.nonce_bytes(nonce);
        let opened = match self {
            Cipher::ChaChaPoly => ChaCha20Poly1305::new(key.into()).decrypt(&nonce.into(), payload),
            Cipher::AesGcm => Aes256Gcm::new(key.into()).decrypt(&nonce.into(), payload),
        };
        opened.map_err(|_| Error::Decrypt)
    }

    /// The 96-bit AEAD nonce: 32 zero bits, then the counter little-endian
    /// for ChaChaPoly and big-endian for AESGCM.
    fn nonce_bytes(self, nonce: u64) -> [u8; 12] {
        let counter = match self {
            Cipher::ChaChaPoly => nonce.to_le_bytes(),
            Cipher::AesGcm => nonce.to_be_bytes(),
        };
        let mut bytes = [0; 12];
        bytes[4..].copy_from_slice(&counter);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_wiped_on_drop;

    /// The AEAD crates' "zeroize" features are on: their key schedules
    /// wipe themselves.
    #[test]
    fn aead_instances_are_wiped_on_drop() {
        let key = [0; KEY_SIZE];
        assert_wiped_on_drop(&ChaCha20Poly1305::new(&key.into()));
        assert_wiped_on_drop(&Aes256Gcm::new(&key.into()));
    }
}

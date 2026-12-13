//! The Noise hash functions: HASH, HMAC-HASH and HKDF (Noise section 4.3).

use blake2::{Blake2b512, Blake2s256, Digest};
use secrecy::{ExposeSecret, SecretSlice};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::protocol::Hash;

/// Key material, zeroed on drop.
pub(crate) type Secret = SecretSlice<u8>;

impl Hash {
    /// HASHLEN: the output size in bytes.
    #[must_use]
    pub fn output_len(self) -> usize {
        match self {
            Hash::Blake2s | Hash::Sha256 => 32,
            Hash::Blake2b | Hash::Sha512 => 64,
        }
    }

    /// BLOCKLEN: the HMAC block size in bytes.
    fn block_len(self) -> usize {
        match self {
            Hash::Blake2s | Hash::Sha256 => 64,
            Hash::Blake2b | Hash::Sha512 => 128,
        }
    }

    /// HASH over the concatenation of `parts`.
    pub(crate) fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Hash::Blake2b => digest_with::<Blake2b512>(parts),
            Hash::Blake2s => digest_with::<Blake2s256>(parts),
            Hash::Sha256 => digest_with::<Sha256>(parts),
            Hash::Sha512 => digest_with::<Sha512>(parts),
        }
    }

    /// HMAC-HASH (RFC 2104) of the concatenation of `parts`. Noise keys are
    /// never longer than HASHLEN, so always fit one block.
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Secret {
        let mut block = Zeroizing::new(vec![0; self.block_len()]);
        block[..key.len()].copy_from_slice(key);
        let inner_pad: Zeroizing<Vec<u8>> =
            Zeroizing::new(block.iter().map(|b| b ^ 0x36).collect());
        let outer_pad: Zeroizing<Vec<u8>> =
            Zeroizing::new(block.iter().map(|b| b ^ 0x5c).collect());

        let mut inner_input: Vec<&[u8]> = vec![&inner_pad];
        inner_input.extend_from_slice(parts);
        let inner = Zeroizing::new(self.digest(&inner_input));
        // digest's Vec has no spare capacity, so boxing it does not copy.
        Secret::from(self.digest(&[&outer_pad, &inner]))
    }

    /// `HKDF(chaining_key, input_key_material, 2)`.
    pub(crate) fn hkdf2(self, chaining_key: &[u8], input_key_material: &[u8]) -> (Secret, Secret) {
        let temp_key = self.hmac(chaining_key, &[input_key_material]);
        let temp_key = temp_key.expose_secret();
        let output1 = self.hmac(temp_key, &[&[1]]);
        let output2 = self.hmac(temp_key, &[output1.expose_secret(), &[2]]);
        (output1, output2)
    }

    /// `HKDF(chaining_key, input_key_material, 3)`.
    pub(crate) fn hkdf3(
        self,
        chaining_key: &[u8],
        input_key_material: &[u8],
    ) -> (Secret, Secret, Secret) {
        let temp_key = self.hmac(chaining_key, &[input_key_material]);
        let temp_key = temp_key.expose_secret();
        let output1 = self.hmac(temp_key, &[&[1]]);
        let output2 = self.hmac(temp_key, &[output1.expose_secret(), &[2]]);
        let output3 = self.hmac(temp_key, &[output2.expose_secret(), &[3]]);
        (output1, output2, output3)
    }
}

fn digest_with<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = D::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

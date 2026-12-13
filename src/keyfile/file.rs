//! The private key file format: a CBOR header, the ciphertext, and PEM.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use zeroize::Zeroizing;

use super::{
    AEAD_NAME, Error, FORMAT_VERSION, KDF_NAME, KEY_SIZE, KdfParams, Key, KeyKind,
    MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_THREADS, MAX_ARGON2_TIME, NONCE_SIZE, PEM_LABEL, SALT_SIZE,
};
use crate::cbor::{self, Limits, TextMap, Value};
use crate::random;

const FILE_FIELDS: [&str; 9] = [
    "v", "kind", "scheme", "pub", "comment", "kdf", "aead", "nonce", "ct",
];
const KDF_FIELDS: [&str; 5] = ["name", "salt", "t", "m_kib", "p"];

/// The cleartext fields; their deterministic CBOR encoding is the AEAD's
/// associated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The format version, [`FORMAT_VERSION`].
    pub v: u64,
    /// NIKE or KEM.
    pub kind: KeyKind,
    /// The canonical hpqc scheme name.
    pub scheme: String,
    /// The public key (`pub` in the file).
    pub public: Vec<u8>,
    /// A free-form comment.
    pub comment: String,
    /// The KDF and its parameters.
    pub kdf: Kdf,
    /// The AEAD name, [`AEAD_NAME`].
    pub aead: String,
    /// The AEAD nonce.
    pub nonce: Vec<u8>,
}

/// The `kdf` map of the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kdf {
    /// The KDF name, [`KDF_NAME`].
    pub name: String,
    /// The Argon2id salt.
    pub salt: Vec<u8>,
    /// Passes.
    pub t: u32,
    /// Memory in KiB.
    pub m_kib: u32,
    /// Lanes.
    pub p: u32,
}

/// A whole private key file: the header and the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// The cleartext header.
    pub header: Header,
    /// The encrypted private key (`ct` in the file).
    pub ciphertext: Vec<u8>,
}

impl Key {
    /// Encrypts the key under a passphrase with a random salt and nonce. An
    /// empty passphrase is accepted here; the CLI asks for
    /// `--no-passphrase`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for KDF parameters over the caps.
    pub fn encrypt(&self, passphrase: &[u8], kdf: KdfParams) -> Result<File, Error> {
        self.encrypt_with(passphrase, kdf, random::bytes(), random::bytes())
    }

    /// Encrypts the key with a fixed salt and nonce; the test vectors use
    /// it, nothing else should.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for KDF parameters over the caps or a key
    /// that does not rebuild.
    pub fn encrypt_with(
        &self,
        passphrase: &[u8],
        kdf: KdfParams,
        salt: [u8; SALT_SIZE],
        nonce: [u8; NONCE_SIZE],
    ) -> Result<File, Error> {
        let kdf = kdf.with_defaults();
        check_kdf(kdf)?;
        let canonical = Key::from_private(self.kind, &self.scheme, self.private.expose_secret())?;
        let header = Header {
            v: FORMAT_VERSION,
            kind: canonical.kind,
            scheme: canonical.scheme,
            public: canonical.public,
            comment: self.comment.clone(),
            kdf: Kdf {
                name: KDF_NAME.to_string(),
                salt: salt.to_vec(),
                t: kdf.time,
                m_kib: kdf.memory_kib,
                p: kdf.threads,
            },
            aead: AEAD_NAME.to_string(),
            nonce: nonce.to_vec(),
        };
        let cipher = header.cipher(passphrase)?;
        let payload = Payload {
            msg: self.private.expose_secret(),
            aad: &header.associated_data(),
        };
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| Error::Format("encryption failed".to_string()))?;
        Ok(File { header, ciphertext })
    }
}

impl File {
    /// Checks the header against the caps, derives the key and decrypts.
    /// The public key is re-derived and must match the header's.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for an unsupported or over-cap header and
    /// [`Error::Passphrase`] when the AEAD does not open.
    pub fn decrypt(&self, passphrase: &[u8]) -> Result<Key, Error> {
        let h = &self.header;
        if h.v != FORMAT_VERSION {
            return Err(Error::Format(format!(
                "version {}, want {FORMAT_VERSION}",
                h.v
            )));
        }
        if h.kdf.name != KDF_NAME || h.aead != AEAD_NAME {
            return Err(Error::Format(format!(
                "kdf {:?} aead {:?}; want {KDF_NAME} and {AEAD_NAME}",
                h.kdf.name, h.aead
            )));
        }
        let nonce: [u8; NONCE_SIZE] = h
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| Error::Format("nonce size".to_string()))?;
        if h.kdf.salt.len() != SALT_SIZE {
            return Err(Error::Format("salt size".to_string()));
        }
        check_kdf(h.kdf.params())?;
        let payload = Payload {
            msg: &self.ciphertext,
            aad: &h.associated_data(),
        };
        let private = Zeroizing::new(
            h.cipher(passphrase)?
                .decrypt(&XNonce::from(nonce), payload)
                .map_err(|_| Error::Passphrase)?,
        );
        let mut key = Key::from_private(h.kind, &h.scheme, &private)?;
        if key.public != h.public {
            return Err(Error::Format(
                "public key does not match the private key".to_string(),
            ));
        }
        key.comment.clone_from(&h.comment);
        Ok(key)
    }

    /// Renders the file as PEM.
    #[must_use]
    pub fn to_pem(&self) -> String {
        let mut fields = self.header.fields();
        fields.push(("ct", Value::Bytes(self.ciphertext.clone())));
        super::encode_pem(PEM_LABEL, &cbor::encode(&TextMap::build(fields)))
    }

    /// Parses PEM with label [`PEM_LABEL`]; nothing is decrypted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for anything but a strict key file body.
    pub fn from_pem(bytes: &[u8]) -> Result<File, Error> {
        let block = pem::parse(bytes).map_err(|e| Error::Format(format!("no PEM block: {e}")))?;
        if block.tag() != PEM_LABEL {
            return Err(Error::Format(format!(
                "PEM label {:?}, want {PEM_LABEL:?}",
                block.tag()
            )));
        }
        let value = cbor::decode(block.contents(), &Limits::DEFAULT).map_err(cbor_format)?;
        File::from_value(value).map_err(cbor_format)
    }

    fn from_value(value: Value) -> Result<File, cbor::Error> {
        let mut f = TextMap::new(value, &FILE_FIELDS)?;
        let kind_name = f.text("kind")?;
        let kind = KeyKind::from_name(&kind_name)
            .ok_or_else(|| cbor::Error::Malformed(format!("unknown kind {kind_name:?}")))?;
        let mut kdf = TextMap::new(f.value("kdf"), &KDF_FIELDS)?;
        let header = Header {
            v: f.u64("v")?,
            kind,
            scheme: f.text("scheme")?,
            public: f.bytes("pub")?,
            comment: f.text("comment")?,
            kdf: Kdf {
                name: kdf.text("name")?,
                salt: kdf.bytes("salt")?,
                t: kdf.u32("t")?,
                m_kib: kdf.u32("m_kib")?,
                p: kdf.u32("p")?,
            },
            aead: f.text("aead")?,
            nonce: f.bytes("nonce")?,
        };
        Ok(File {
            header,
            ciphertext: f.bytes("ct")?,
        })
    }
}

impl Header {
    /// The fingerprint of the header's public key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        super::fingerprint(&self.scheme, &self.public)
    }

    /// The header's public key in hpqc's PEM format.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] if the scheme does not accept the key.
    pub fn public_pem(&self) -> Result<String, Error> {
        let public = super::parse_public(self.kind, &self.scheme, &self.public)?
            .ok_or_else(|| Error::Format(format!("unknown scheme {:?}", self.scheme)))?;
        Ok(super::public_pem(&public.scheme, &public.public))
    }

    fn fields(&self) -> Vec<(&'static str, Value)> {
        let kdf = TextMap::build(vec![
            ("name", Value::Text(self.kdf.name.clone())),
            ("salt", Value::Bytes(self.kdf.salt.clone())),
            ("t", Value::Integer(i128::from(self.kdf.t))),
            ("m_kib", Value::Integer(i128::from(self.kdf.m_kib))),
            ("p", Value::Integer(i128::from(self.kdf.p))),
        ]);
        vec![
            ("v", Value::Integer(i128::from(self.v))),
            ("kind", Value::Text(self.kind.name().to_string())),
            ("scheme", Value::Text(self.scheme.clone())),
            ("pub", Value::Bytes(self.public.clone())),
            ("comment", Value::Text(self.comment.clone())),
            ("kdf", kdf),
            ("aead", Value::Text(self.aead.clone())),
            ("nonce", Value::Bytes(self.nonce.clone())),
        ]
    }

    fn associated_data(&self) -> Vec<u8> {
        cbor::encode(&TextMap::build(self.fields()))
    }

    fn cipher(&self, passphrase: &[u8]) -> Result<XChaCha20Poly1305, Error> {
        let key = derive_key(passphrase, &self.kdf)?;
        XChaCha20Poly1305::new_from_slice(key.expose_secret())
            .map_err(|_| Error::Format("key size".to_string()))
    }
}

impl Kdf {
    fn params(&self) -> KdfParams {
        KdfParams {
            time: self.t,
            memory_kib: self.m_kib,
            threads: self.p,
        }
    }
}

/// Refuses parameters over the caps before any KDF work. RFC 9106 also
/// requires at least 8 KiB per lane; Go's argon2 silently raises the memory
/// instead, so a Go file below that bound is refused here.
fn check_kdf(p: KdfParams) -> Result<(), Error> {
    let in_range = |name: &str, value: u32, max: u32| {
        if value == 0 || value > max {
            return Err(Error::Format(format!(
                "argon2id {name}={value} outside 1..{max}"
            )));
        }
        Ok(())
    };
    in_range("t", p.time, MAX_ARGON2_TIME)?;
    in_range("m_kib", p.memory_kib, MAX_ARGON2_MEMORY_KIB)?;
    in_range("p", p.threads, MAX_ARGON2_THREADS)?;
    if p.memory_kib < 8 * p.threads {
        return Err(Error::Format(format!(
            "argon2id m_kib={} is below 8 KiB per lane (p={})",
            p.memory_kib, p.threads
        )));
    }
    Ok(())
}

fn derive_key(passphrase: &[u8], kdf: &Kdf) -> Result<SecretBox<[u8; KEY_SIZE]>, Error> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KEY_SIZE))
        .map_err(|e| Error::Format(format!("argon2id: {e}")))?;
    let mut key = SecretBox::new(Box::new([0; KEY_SIZE]));
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, &kdf.salt, key.expose_secret_mut())
        .map_err(|e| Error::Format(format!("argon2id: {e}")))?;
    Ok(key)
}

fn cbor_format(e: cbor::Error) -> Error {
    Error::Format(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_wiped_on_drop;

    #[test]
    fn the_passphrase_key_and_its_cipher_are_wiped_on_drop() {
        let kdf = Kdf {
            name: KDF_NAME.to_string(),
            salt: vec![0; SALT_SIZE],
            t: 1,
            m_kib: 8,
            p: 1,
        };
        let key = derive_key(b"passphrase", &kdf).unwrap();
        assert_wiped_on_drop(&key);
        assert_wiped_on_drop(&XChaCha20Poly1305::new_from_slice(key.expose_secret()).unwrap());
    }
}

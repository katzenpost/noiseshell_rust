//! Private key files, public key files and fingerprints (spec section 7).
//!
//! A private key file is PEM with label [`PEM_LABEL`] around deterministic
//! CBOR: a cleartext header (scheme, public key, comment, KDF parameters)
//! and the private key encrypted with XChaCha20-Poly1305 under an Argon2id
//! key, with the header as associated data. Files are interchangeable with
//! the Go implementation's. Public key files are hpqc's PEM format.

mod file;
mod io;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use blake2::{Blake2b256, Digest};
use hpqc::{kem, nike};
use secrecy::SecretSlice;
use zeroize::Zeroizing;

use crate::{random, schemes};

pub use file::{File, Header, Kdf};
pub use io::{load, save, save_public, write_new};

/// The PEM label of a private key file.
pub const PEM_LABEL: &str = "NOISESH PRIVATE KEY";
/// The `v` field of the CBOR body.
pub const FORMAT_VERSION: u64 = 1;
/// The KDF name stored in the header.
pub const KDF_NAME: &str = "argon2id";
/// The AEAD name stored in the header.
pub const AEAD_NAME: &str = "xchacha20poly1305";

/// Argon2id passes by default (RFC 9106 second recommended set).
pub const DEFAULT_ARGON2_TIME: u32 = 3;
/// Argon2id memory in KiB by default.
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 64 * 1024;
/// Argon2id lanes by default.
pub const DEFAULT_ARGON2_THREADS: u32 = 4;
/// The most passes a file may ask for (16 times the default).
pub const MAX_ARGON2_TIME: u32 = 48;
/// The most memory a file may ask for.
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
/// The most lanes a file may ask for.
pub const MAX_ARGON2_THREADS: u32 = 64;

/// The Argon2id salt size.
pub const SALT_SIZE: usize = 16;
/// The XChaCha20-Poly1305 nonce size.
pub const NONCE_SIZE: usize = 24;
/// The AEAD key size the KDF produces.
pub const KEY_SIZE: usize = 32;

/// The prefix of a fingerprint.
pub const FINGERPRINT_PREFIX: &str = "BLAKE2b:";
/// The permissions of a private key file.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// The permissions of a public key or protocol file.
pub const PUBLIC_FILE_MODE: u32 = 0o644;
/// The permissions of directories created for key files.
pub const DIR_MODE: u32 = 0o700;
/// Appended to a private key path for its public key file.
pub const PUBLIC_SUFFIX: &str = ".pub";
/// The largest key file read from disk: the largest public key
/// (mceliece8192128-X25519) is about 1.8 MB in base64.
pub const MAX_PEM_SIZE: u64 = 8 << 20;

const PUBLIC_LABEL_SUFFIX: &str = " PUBLIC KEY";

/// Why a key file operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The AEAD did not open: a wrong passphrase or a tampered file.
    #[error("keyfile: wrong passphrase or corrupted key file")]
    Passphrase,
    /// The file is malformed, unsupported or over the KDF caps.
    #[error("keyfile: malformed key file: {0}")]
    Format(String),
    /// Reading or writing the file failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The message of a public key whose scheme name is both a NIKE and a KEM.
pub const AMBIGUOUS: &str = "keyfile: scheme is registered as both a NIKE and a KEM";

/// Whether a key is for a NIKE or a KEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// A NIKE key; the private part is the raw private key.
    Nike,
    /// A KEM key; the private part is the `DeriveKeyPair` seed.
    Kem,
}

impl KeyKind {
    /// The name stored in the `kind` field.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::Nike => "nike",
            KeyKind::Kem => "kem",
        }
    }

    /// Looks a kind up by its exact name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<KeyKind> {
        [KeyKind::Nike, KeyKind::Kem]
            .into_iter()
            .find(|k| k.name() == name)
    }
}

/// A decrypted key pair. The private part is wiped on drop and left out of
/// `Debug`.
#[derive(Debug, Clone)]
pub struct Key {
    /// NIKE or KEM.
    pub kind: KeyKind,
    /// The canonical hpqc scheme name.
    pub scheme: String,
    /// The public key bytes.
    pub public: Vec<u8>,
    /// The raw NIKE private key or the KEM seed.
    pub private: SecretSlice<u8>,
    /// A free-form comment, such as `user@host`.
    pub comment: String,
}

/// The tunable Argon2id parameters. A zero field means its default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KdfParams {
    /// Passes.
    pub time: u32,
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Lanes.
    pub threads: u32,
}

/// A parsed public key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// NIKE or KEM.
    pub kind: KeyKind,
    /// The canonical hpqc scheme name.
    pub scheme: String,
    /// The public key bytes.
    pub public: Vec<u8>,
}

impl Key {
    /// Generates a fresh key pair for an hpqc scheme.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for an unknown scheme.
    pub fn generate(kind: KeyKind, scheme: &str) -> Result<Key, Error> {
        let mut rng = random::system_rng();
        let private = match kind {
            KeyKind::Nike => nike_scheme(scheme)?.generate_key(&mut rng).to_bytes(),
            KeyKind::Kem => {
                let mut seed = Zeroizing::new(vec![0; kem_scheme(scheme)?.seed_size()]);
                hpqc::rand_core::Rng::fill_bytes(&mut rng, &mut seed);
                seed
            }
        };
        Key::from_private(kind, scheme, &private)
    }

    /// Rebuilds a key pair from its private part, deriving the public key
    /// through hpqc and spelling the scheme name canonically.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for an unknown scheme or private bytes of
    /// the wrong size.
    pub fn from_private(kind: KeyKind, scheme: &str, private: &[u8]) -> Result<Key, Error> {
        let (name, public) = match kind {
            KeyKind::Nike => {
                let scheme = nike_scheme(scheme)?;
                let key = scheme.private_key_from_bytes(private).map_err(format)?;
                (scheme.name().to_string(), key.public_key().to_bytes())
            }
            KeyKind::Kem => {
                let scheme = kem_scheme(scheme)?;
                let key = scheme.derive_key(private).map_err(format)?;
                (scheme.name().to_string(), key.public_key().to_bytes())
            }
        };
        Ok(Key {
            kind,
            scheme: name,
            public,
            // to_vec allocates exactly, so boxing it does not copy.
            private: SecretSlice::from(private.to_vec()),
            comment: String::new(),
        })
    }
}

impl KdfParams {
    /// The parameters with zero fields replaced by the defaults.
    #[must_use]
    pub fn with_defaults(self) -> KdfParams {
        let or = |value: u32, default: u32| if value == 0 { default } else { value };
        KdfParams {
            time: or(self.time, DEFAULT_ARGON2_TIME),
            memory_kib: or(self.memory_kib, DEFAULT_ARGON2_MEMORY_KIB),
            threads: or(self.threads, DEFAULT_ARGON2_THREADS),
        }
    }
}

/// The fingerprint of a public key: [`FINGERPRINT_PREFIX`] and the unpadded
/// base64 of BLAKE2b-256(scheme || public), as OpenSSH's `SHA256:`.
#[must_use]
pub fn fingerprint(scheme: &str, public: &[u8]) -> String {
    let digest = Blake2b256::new()
        .chain_update(scheme.as_bytes())
        .chain_update(public)
        .finalize();
    format!("{FINGERPRINT_PREFIX}{}", STANDARD_NO_PAD.encode(digest))
}

/// Renders a public key in hpqc's PEM format: label `<SCHEME> PUBLIC KEY`,
/// body the raw key.
#[must_use]
pub fn public_pem(scheme: &str, public: &[u8]) -> String {
    let label = format!("{}{PUBLIC_LABEL_SUFFIX}", scheme.to_uppercase());
    encode_pem(&label, public)
}

/// Reads an hpqc public key PEM as a key of the given kind; the label names
/// only the scheme, and some names are both a NIKE and a KEM.
///
/// # Errors
///
/// Returns [`Error::Format`] for a file that is not such a PEM or a scheme
/// that is not of that kind.
pub fn parse_public_pem(bytes: &[u8], kind: KeyKind) -> Result<PublicKey, Error> {
    let (name, body) = public_pem_block(bytes)?;
    parse_public(kind, &name, &body)?
        .ok_or_else(|| Error::Format(format!("{name:?} is not a {}", kind.name())))
}

/// Returns every reading of a public key PEM: one, or two (NIKE first) when
/// the scheme name is both a NIKE and a KEM, which callers should report as
/// [`AMBIGUOUS`] rather than pick one.
///
/// # Errors
///
/// Returns [`Error::Format`] for a file that is not such a PEM or names an
/// unknown scheme.
pub fn parse_public_pem_any_kind(bytes: &[u8]) -> Result<Vec<PublicKey>, Error> {
    let (name, body) = public_pem_block(bytes)?;
    let mut readings = Vec::new();
    for kind in [KeyKind::Nike, KeyKind::Kem] {
        if let Some(public) = parse_public(kind, &name, &body)? {
            readings.push(public);
        }
    }
    if readings.is_empty() {
        return Err(Error::Format(format!("unknown scheme {name:?}")));
    }
    Ok(readings)
}

fn public_pem_block(bytes: &[u8]) -> Result<(String, Vec<u8>), Error> {
    let block = pem::parse(bytes).map_err(|e| Error::Format(format!("no PEM block: {e}")))?;
    let name = block
        .tag()
        .strip_suffix(PUBLIC_LABEL_SUFFIX)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            Error::Format(format!(
                "PEM label {:?} is not an hpqc public key",
                block.tag()
            ))
        })?
        .to_string();
    Ok((name, block.into_contents()))
}

/// Parses a public key of one kind; `None` if the name is not of that kind.
fn parse_public(kind: KeyKind, name: &str, body: &[u8]) -> Result<Option<PublicKey>, Error> {
    let (scheme, public) = match kind {
        KeyKind::Nike => match schemes::nike(name) {
            None => return Ok(None),
            Some(s) => (
                s.name().to_string(),
                s.public_key_from_bytes(body).map_err(format)?.to_bytes(),
            ),
        },
        KeyKind::Kem => match schemes::kem(name) {
            None => return Ok(None),
            Some(s) => (
                s.name().to_string(),
                s.public_key_from_bytes(body).map_err(format)?.to_bytes(),
            ),
        },
    };
    Ok(Some(PublicKey {
        kind,
        scheme,
        public,
    }))
}

fn encode_pem(label: &str, body: &[u8]) -> String {
    let config = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
    pem::encode_config(&pem::Pem::new(label, body), config)
}

fn nike_scheme(name: &str) -> Result<Arc<dyn nike::Scheme>, Error> {
    schemes::nike(name).ok_or_else(|| Error::Format(format!("unknown NIKE scheme {name:?}")))
}

fn kem_scheme(name: &str) -> Result<Arc<dyn kem::Scheme>, Error> {
    schemes::kem(name).ok_or_else(|| Error::Format(format!("unknown KEM scheme {name:?}")))
}

fn format(e: hpqc::Error) -> Error {
    Error::Format(e.to_string())
}

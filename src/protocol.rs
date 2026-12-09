//! Protocol instances: the `[protocol]` TOML table and its canonical Noise
//! protocol string (spec section 1).
//!
//! ```toml
//! [protocol]
//! name   = "pq-default"
//! kind   = "pqnoise"
//! kem    = "MLKEM768-X25519"
//! cipher = "ChaChaPoly"
//! hash   = "BLAKE2b"
//! ```
//!
//! An [`Instance`] is the table as written. [`Instance::validate`] checks it
//! against hpqc's registries and returns a [`Protocol`], which knows its
//! scheme, cipher and hash and displays as the canonical string, for example
//! `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b`. The handshake pattern is
//! not configurable: kind `pqnoise` means [`PQ_PATTERN`], kind `noise` means
//! [`CLASSICAL_PATTERN`].

use std::fmt;
use std::sync::Arc;

use hpqc::{kem, nike};
use serde::{Deserialize, Serialize};

use crate::schemes;

/// The Noise pattern of kind `pqnoise`.
pub const PQ_PATTERN: &str = "pqXX";
/// The Noise pattern of kind `noise`.
pub const CLASSICAL_PATTERN: &str = "XX";
/// The kind that selects a KEM and [`PQ_PATTERN`].
pub const KIND_PQNOISE: &str = "pqnoise";
/// The kind that selects a NIKE and [`CLASSICAL_PATTERN`].
pub const KIND_NOISE: &str = "noise";

const STRING_PREFIX: &str = "Noise";
const STRING_SEPARATOR: &str = "_";
const STRING_FIELDS: usize = 5;

/// Why a protocol instance or string is invalid.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kind needs a scheme field that is empty.
    #[error("invalid protocol instance: kind {kind:?} requires {field}")]
    MissingScheme {
        /// The instance's kind.
        kind: String,
        /// `kem` or `nike`.
        field: &'static str,
    },
    /// The kind does not use a scheme field that is set.
    #[error("invalid protocol instance: kind {kind:?} does not take {field}")]
    UnexpectedScheme {
        /// The instance's kind.
        kind: String,
        /// `kem` or `nike`.
        field: &'static str,
    },
    /// A field holds a value that is not one of the valid ones.
    #[error("invalid protocol instance: unknown {field} {value:?}; valid: {valid}")]
    Unknown {
        /// The field name.
        field: &'static str,
        /// The value found.
        value: String,
        /// The valid values, comma separated.
        valid: String,
    },
    /// The scheme exists in hpqc's Go registry but not yet in its Rust port.
    #[error(
        "invalid protocol instance: {field} {name:?} is registered in hpqc's Go \
         implementation but not yet in its Rust port"
    )]
    NotInRustPort {
        /// `kem` or `nike`.
        field: &'static str,
        /// The scheme name.
        name: String,
    },
    /// The string is not `Noise_<pattern>_<scheme>_<cipher>_<hash>`.
    #[error("invalid protocol instance: {0:?} is not Noise_<pattern>_<scheme>_<cipher>_<hash>")]
    Malformed(String),
    /// A protocol file is not valid TOML or has unknown keys.
    #[error("invalid protocol file: {0}")]
    Toml(String),
}

/// The `[protocol]` table as written in a protocol file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Instance {
    /// The human label that `[[host]]` and `[[listener]]` entries use.
    pub name: String,
    /// [`KIND_PQNOISE`] or [`KIND_NOISE`].
    pub kind: String,
    /// An hpqc KEM name; required for kind `pqnoise`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kem: String,
    /// An hpqc NIKE name; required for kind `noise`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nike: String,
    /// A [`Cipher`] name.
    pub cipher: String,
    /// A [`Hash`](enum@Hash) name.
    pub hash: String,
}

/// A whole protocol file: one `[protocol]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolFile {
    /// The `[protocol]` table.
    pub protocol: Instance,
}

/// A validated protocol instance.
#[derive(Clone)]
pub struct Protocol {
    /// The KEM or NIKE.
    pub scheme: Scheme,
    /// The Noise cipher function.
    pub cipher: Cipher,
    /// The Noise hash function.
    pub hash: Hash,
}

/// The key exchange scheme of a protocol: a KEM for pqXX or a NIKE for XX.
#[derive(Clone)]
pub enum Scheme {
    /// An hpqc KEM, used by the pqXX pattern.
    Kem(Arc<dyn kem::Scheme>),
    /// An hpqc NIKE, used as the Noise DH function of the XX pattern.
    Nike(Arc<dyn nike::Scheme>),
}

/// A Noise cipher function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// ChaCha20-Poly1305.
    ChaChaPoly,
    /// AES-256-GCM.
    AesGcm,
}

/// A Noise hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// BLAKE2b with a 64-byte output.
    Blake2b,
    /// BLAKE2s with a 32-byte output.
    Blake2s,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl Instance {
    /// Checks the instance and returns the protocol it describes: the kind
    /// requires a KEM (`pqnoise`) or a NIKE (`noise`), the scheme must be in
    /// hpqc's registry, and cipher and hash must be Noise names.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] that names the offending field and, where there
    /// is a list, the valid values.
    pub fn validate(&self) -> Result<Protocol, Error> {
        let scheme = match self.kind.as_str() {
            KIND_PQNOISE => {
                self.require_only("kem", &self.kem, "nike", &self.nike)?;
                Scheme::Kem(lookup_kem(&self.kem)?)
            }
            KIND_NOISE => {
                self.require_only("nike", &self.nike, "kem", &self.kem)?;
                Scheme::Nike(lookup_nike(&self.nike)?)
            }
            _ => return Err(unknown("kind", &self.kind, [KIND_PQNOISE, KIND_NOISE])),
        };
        let cipher = Cipher::from_name(&self.cipher)
            .ok_or_else(|| unknown("cipher", &self.cipher, Cipher::ALL.map(Cipher::name)))?;
        let hash = Hash::from_name(&self.hash)
            .ok_or_else(|| unknown("hash", &self.hash, Hash::ALL.map(Hash::name)))?;
        Ok(Protocol {
            scheme,
            cipher,
            hash,
        })
    }

    /// Returns the canonical protocol string.
    ///
    /// # Errors
    ///
    /// Fails as [`Instance::validate`] does.
    pub fn protocol_string(&self) -> Result<String, Error> {
        Ok(self.validate()?.to_string())
    }

    /// Turns a canonical protocol string back into an instance with the
    /// given name. Only [`PQ_PATTERN`] and [`CLASSICAL_PATTERN`] are
    /// accepted, and scheme names come back in their canonical spelling.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] for a string of the wrong shape and the
    /// errors of [`Instance::validate`] otherwise.
    pub fn parse(name: &str, protocol_string: &str) -> Result<Instance, Error> {
        let fields: Vec<&str> = protocol_string.split(STRING_SEPARATOR).collect();
        if fields.len() != STRING_FIELDS || fields[0] != STRING_PREFIX {
            return Err(Error::Malformed(protocol_string.to_string()));
        }
        let mut instance = Instance {
            name: name.to_string(),
            cipher: fields[3].to_string(),
            hash: fields[4].to_string(),
            ..Instance::default()
        };
        match fields[1] {
            PQ_PATTERN => {
                instance.kind = KIND_PQNOISE.to_string();
                instance.kem = fields[2].to_string();
            }
            CLASSICAL_PATTERN => {
                instance.kind = KIND_NOISE.to_string();
                instance.nike = fields[2].to_string();
            }
            other => return Err(unknown("pattern", other, [PQ_PATTERN, CLASSICAL_PATTERN])),
        }
        let protocol = instance.validate()?;
        match protocol.scheme {
            Scheme::Kem(_) => instance.kem = protocol.scheme_name().to_string(),
            Scheme::Nike(_) => instance.nike = protocol.scheme_name().to_string(),
        }
        Ok(instance)
    }

    fn require_only(
        &self,
        wanted: &'static str,
        wanted_value: &str,
        unwanted: &'static str,
        unwanted_value: &str,
    ) -> Result<(), Error> {
        if wanted_value.is_empty() {
            return Err(Error::MissingScheme {
                kind: self.kind.clone(),
                field: wanted,
            });
        }
        if !unwanted_value.is_empty() {
            return Err(Error::UnexpectedScheme {
                kind: self.kind.clone(),
                field: unwanted,
            });
        }
        Ok(())
    }
}

impl ProtocolFile {
    /// Parses a protocol file, rejecting unknown keys, and validates its
    /// instance.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Toml`] for bad TOML and the validation errors of
    /// [`Instance::validate`].
    pub fn from_toml(text: &str) -> Result<ProtocolFile, Error> {
        let file: ProtocolFile = toml::from_str(text).map_err(|e| Error::Toml(e.to_string()))?;
        file.protocol.validate()?;
        Ok(file)
    }

    /// Renders the file as TOML.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Toml`] if serialization fails.
    pub fn to_toml(&self) -> Result<String, Error> {
        toml::to_string(self).map_err(|e| Error::Toml(e.to_string()))
    }
}

impl Protocol {
    /// The Noise pattern, fixed by the scheme's kind.
    #[must_use]
    pub fn pattern(&self) -> &'static str {
        match self.scheme {
            Scheme::Kem(_) => PQ_PATTERN,
            Scheme::Nike(_) => CLASSICAL_PATTERN,
        }
    }

    /// The scheme's canonical hpqc name.
    #[must_use]
    pub fn scheme_name(&self) -> &str {
        match &self.scheme {
            Scheme::Kem(kem) => kem.name(),
            Scheme::Nike(nike) => nike.name(),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = [
            STRING_PREFIX,
            self.pattern(),
            self.scheme_name(),
            self.cipher.name(),
            self.hash.name(),
        ];
        f.write_str(&fields.join(STRING_SEPARATOR))
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Protocol({self})")
    }
}

impl Cipher {
    /// Every cipher, in the order error messages list them.
    pub const ALL: [Cipher; 2] = [Cipher::ChaChaPoly, Cipher::AesGcm];

    /// The Noise name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Cipher::ChaChaPoly => "ChaChaPoly",
            Cipher::AesGcm => "AESGCM",
        }
    }

    /// Looks a cipher up by its exact Noise name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Cipher> {
        Cipher::ALL.into_iter().find(|c| c.name() == name)
    }
}

impl Hash {
    /// Every hash, in the order error messages list them.
    pub const ALL: [Hash; 4] = [Hash::Blake2b, Hash::Blake2s, Hash::Sha256, Hash::Sha512];

    /// The Noise name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Hash::Blake2b => "BLAKE2b",
            Hash::Blake2s => "BLAKE2s",
            Hash::Sha256 => "SHA256",
            Hash::Sha512 => "SHA512",
        }
    }

    /// Looks a hash up by its exact Noise name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Hash> {
        Hash::ALL.into_iter().find(|h| h.name() == name)
    }
}

fn lookup_kem(name: &str) -> Result<Arc<dyn kem::Scheme>, Error> {
    if let Some(scheme) = schemes::kem(name) {
        return Ok(scheme);
    }
    if schemes::is_go_only_kem(name) {
        return Err(Error::NotInRustPort {
            field: "kem",
            name: name.to_string(),
        });
    }
    Err(unknown("kem", name, schemes::kem_names()))
}

fn lookup_nike(name: &str) -> Result<Arc<dyn nike::Scheme>, Error> {
    if let Some(scheme) = schemes::nike(name) {
        return Ok(scheme);
    }
    if schemes::is_go_only_nike(name) {
        return Err(Error::NotInRustPort {
            field: "nike",
            name: name.to_string(),
        });
    }
    Err(unknown("nike", name, schemes::nike_names()))
}

fn unknown<S: AsRef<str>>(
    field: &'static str,
    value: &str,
    valid: impl IntoIterator<Item = S>,
) -> Error {
    let valid: Vec<String> = valid.into_iter().map(|s| s.as_ref().to_string()).collect();
    Error::Unknown {
        field,
        value: value.to_string(),
        valid: valid.join(", "),
    }
}

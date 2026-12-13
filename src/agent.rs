//! The local static key, behind a small trait so that an agent process can
//! hold it (spec section 2, "nyquist delegation").
//!
//! The handshake never sees private key bytes: it asks a [`NikeBackend`] for
//! a shared secret or a [`KemBackend`] to decapsulate. [`soft_key`] makes
//! in-process backends from a decrypted key file; phase 3 adds an agent
//! socket behind the same traits.

use std::sync::Arc;

use hpqc::{SecretBytes, kem, nike};
use secrecy::ExposeSecret;

use crate::keyfile::{Key, KeyKind};
use crate::schemes;

/// A failure of a static key operation.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// The key holder failed or refused, such as an agent that has gone
    /// away.
    #[error("{0}")]
    Failed(String),
    /// The peer's public key or ciphertext was rejected: the peer's fault,
    /// not the key holder's.
    #[error("peer input rejected: {0}")]
    PeerInput(String),
}

impl BackendError {
    /// A [`BackendError::Failed`] with the given message.
    #[must_use]
    pub fn new(message: &str) -> BackendError {
        BackendError::Failed(message.to_string())
    }
}

/// Raw agreement with one static NIKE private key.
pub trait NikeBackend: Send + Sync {
    /// The canonical hpqc scheme name.
    fn scheme(&self) -> &str;
    /// The public key bytes.
    fn public_key(&self) -> &[u8];
    /// The scheme's shared secret with a peer public key.
    ///
    /// # Errors
    ///
    /// Returns a [`BackendError`] if the key holder fails or refuses.
    fn shared_secret(&self, peer_public: &[u8]) -> Result<SecretBytes, BackendError>;
}

/// Decapsulation with one static KEM private key.
pub trait KemBackend: Send + Sync {
    /// The canonical hpqc scheme name.
    fn scheme(&self) -> &str;
    /// The public key bytes.
    fn public_key(&self) -> &[u8];
    /// Decapsulates a ciphertext to this key.
    ///
    /// # Errors
    ///
    /// Returns a [`BackendError`] if the key holder fails or refuses.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, BackendError>;
}

/// The local static key of a handshake: a NIKE key for XX or a KEM key for
/// pqXX.
pub enum StaticKey {
    /// For kind `noise`.
    Nike(Box<dyn NikeBackend>),
    /// For kind `pqnoise`.
    Kem(Box<dyn KemBackend>),
}

impl StaticKey {
    /// The canonical hpqc scheme name.
    #[must_use]
    pub fn scheme(&self) -> &str {
        match self {
            StaticKey::Nike(backend) => backend.scheme(),
            StaticKey::Kem(backend) => backend.scheme(),
        }
    }

    /// The public key bytes.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        match self {
            StaticKey::Nike(backend) => backend.public_key(),
            StaticKey::Kem(backend) => backend.public_key(),
        }
    }
}

/// Makes an in-process backend from a decrypted key: the key lives in this
/// process's memory.
///
/// # Errors
///
/// Returns a [`BackendError`] if the key's scheme is unknown or its private
/// part does not load.
pub fn soft_key(key: &Key) -> Result<StaticKey, BackendError> {
    let static_key = match key.kind {
        KeyKind::Nike => {
            let scheme = schemes::nike(&key.scheme).ok_or_else(|| unknown(key))?;
            let private = scheme
                .private_key_from_bytes(key.private.expose_secret())
                .map_err(load_failed)?;
            StaticKey::Nike(Box::new(SoftNike {
                public: private.public_key().to_bytes(),
                scheme,
                private,
            }))
        }
        KeyKind::Kem => {
            let scheme = schemes::kem(&key.scheme).ok_or_else(|| unknown(key))?;
            let private = scheme
                .derive_key(key.private.expose_secret())
                .map_err(load_failed)?;
            StaticKey::Kem(Box::new(SoftKem {
                public: private.public_key().to_bytes(),
                scheme,
                private,
            }))
        }
    };
    Ok(static_key)
}

struct SoftNike {
    scheme: Arc<dyn nike::Scheme>,
    private: Box<dyn nike::PrivateKey>,
    public: Vec<u8>,
}

impl NikeBackend for SoftNike {
    fn scheme(&self) -> &str {
        self.scheme.name()
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<SecretBytes, BackendError> {
        let peer = self
            .scheme
            .public_key_from_bytes(peer_public)
            .map_err(peer_input)?;
        self.scheme
            .shared_secret(&*self.private, &*peer)
            .map_err(peer_input)
    }
}

struct SoftKem {
    scheme: Arc<dyn kem::Scheme>,
    private: Box<dyn kem::PrivateKey>,
    public: Vec<u8>,
}

impl KemBackend for SoftKem {
    fn scheme(&self) -> &str {
        self.scheme.name()
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, BackendError> {
        self.scheme
            .decapsulate(&*self.private, ciphertext)
            .map_err(peer_input)
    }
}

fn unknown(key: &Key) -> BackendError {
    BackendError::Failed(format!(
        "unknown {} scheme {:?}",
        key.kind.name(),
        key.scheme
    ))
}

fn peer_input(e: hpqc::Error) -> BackendError {
    BackendError::PeerInput(e.to_string())
}

fn load_failed(e: hpqc::Error) -> BackendError {
    BackendError::Failed(e.to_string())
}

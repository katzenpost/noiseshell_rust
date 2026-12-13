//! The client side of the agent protocol: the management operations
//! `noisesh-agent` needs, and a handshake static key whose every DH or
//! decapsulation is a request to the agent, bound to the session (PLAN
//! D4).

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use hpqc::SecretBytes;
use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

use super::wire::{self, Binding, Constraints, IdentityInfo, Request, Response};
use super::{BackendError, ENV_AUTH_SOCK, KemBackend, NikeBackend, SOCKET_NAME, StaticKey};
use crate::config::{self, RuntimeDirError};
use crate::keyfile::KeyKind;
use crate::sys;
use crate::unixsock;

/// Why a client operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The agent socket is absent or nothing listens on it.
    #[error("agent: no agent socket")]
    NoAgent,
    /// The process at the other end of the socket runs as another user,
    /// or its credentials cannot be read.
    #[error("agent: socket peer runs as another user: {0}")]
    ForeignAgent(unixsock::Error),
    /// The agent answered with an error.
    #[error("{0}")]
    Agent(String),
    /// The exchange with the agent failed.
    #[error(transparent)]
    Wire(#[from] wire::Error),
    /// The system does not report the agent's pid.
    #[error("agent: the kernel reports no pid for the agent socket's peer")]
    NoPid,
}

/// The agent socket: `NOISESH_AUTH_SOCK` if set, else
/// `$XDG_RUNTIME_DIR/noisesh/agent.sock` ([`config::runtime_dir`], which
/// falls back to a private `$TMPDIR/noisesh-<uid>`).
///
/// # Errors
///
/// Returns the runtime directory's error.
pub fn socket_path() -> Result<PathBuf, RuntimeDirError> {
    if let Some(path) = std::env::var_os(ENV_AUTH_SOCK).filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    Ok(config::runtime_dir()?.join(SOCKET_NAME))
}

/// Connects and checks that the agent runs as this uid.
fn connect(path: &Path) -> Result<UnixStream, Error> {
    let stream = UnixStream::connect(path).map_err(|_| Error::NoAgent)?;
    match unixsock::check_peer(&stream, sys::uid()) {
        Ok(()) => Ok(stream),
        Err(e) => Err(Error::ForeignAgent(e)),
    }
}

/// A connection to the agent. It is safe for concurrent use: requests on
/// one connection are serialised.
pub struct Client {
    stream: Mutex<UnixStream>,
}

impl Client {
    /// Connects to the agent at `path`. An agent whose process runs as
    /// another uid is [`Error::ForeignAgent`] and never used.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoAgent`] if nothing answers at `path`.
    pub fn dial(path: &Path) -> Result<Client, Error> {
        Ok(Client {
            stream: Mutex::new(connect(path)?),
        })
    }

    fn call(&self, request: &Request) -> Result<Response, Error> {
        let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        wire::write_message(&mut *stream, &request.encode())?;
        let body = wire::read_message(&mut *stream)?;
        let response = Response::decode(&body)?;
        if !response.ok {
            return Err(Error::Agent(response.err));
        }
        Ok(response)
    }

    /// The agent's identities.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn list(&self) -> Result<Vec<IdentityInfo>, Error> {
        Ok(self.call(&Request::List)?.identities)
    }

    /// Stores a decrypted key with constraints.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn add(
        &self,
        kind: KeyKind,
        scheme: &str,
        comment: &str,
        private: &[u8],
        constraints: Constraints,
    ) -> Result<(), Error> {
        self.call(&Request::Add {
            kind: kind.name().to_string(),
            scheme: scheme.to_string(),
            comment: comment.to_string(),
            private: SecretSlice::from(private.to_vec()),
            constraints,
        })?;
        Ok(())
    }

    /// Removes one identity by fingerprint.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn remove(&self, fingerprint: &str) -> Result<(), Error> {
        self.call(&Request::Remove {
            fingerprint: fingerprint.to_string(),
        })?;
        Ok(())
    }

    /// Removes every identity.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn remove_all(&self) -> Result<(), Error> {
        self.call(&Request::RemoveAll)?;
        Ok(())
    }

    /// Locks the agent with a passphrase.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn lock(&self, passphrase: &[u8]) -> Result<(), Error> {
        self.call(&Request::Lock {
            passphrase: SecretSlice::from(passphrase.to_vec()),
        })?;
        Ok(())
    }

    /// Unlocks the agent.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<(), Error> {
        self.call(&Request::Unlock {
            passphrase: SecretSlice::from(passphrase.to_vec()),
        })?;
        Ok(())
    }

    /// A NIKE agreement with the identity `fingerprint`, bound to `dest`
    /// and `binding`.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn dh(
        &self,
        fingerprint: &str,
        peer: &[u8],
        dest: &str,
        binding: &Binding,
    ) -> Result<SecretBytes, Error> {
        let response = self.call(&Request::Dh {
            fingerprint: fingerprint.to_string(),
            peer: peer.to_vec(),
            dest: dest.to_string(),
            binding: binding.clone(),
        })?;
        Ok(secret(&response))
    }

    /// A KEM decapsulation with the identity `fingerprint`, bound to `dest`
    /// and `binding`.
    ///
    /// # Errors
    ///
    /// Returns the agent's or the exchange's error.
    pub fn decapsulate(
        &self,
        fingerprint: &str,
        ciphertext: &[u8],
        dest: &str,
        binding: &Binding,
    ) -> Result<SecretBytes, Error> {
        let response = self.call(&Request::Decapsulate {
            fingerprint: fingerprint.to_string(),
            ciphertext: ciphertext.to_vec(),
            dest: dest.to_string(),
            binding: binding.clone(),
        })?;
        Ok(secret(&response))
    }
}

fn secret(response: &Response) -> SecretBytes {
    Zeroizing::new(
        response
            .secret
            .as_ref()
            .map(|s| s.expose_secret().to_vec())
            .unwrap_or_default(),
    )
}

/// A handshake static key backed by the agent identity `info`: every DH or
/// decapsulation is a request to the agent bound to `dest` and `binding`
/// (PLAN D4). The kind of `info` selects a NIKE (XX) or a KEM (pqXX) key.
#[must_use]
pub fn static_key(
    client: Arc<Client>,
    info: &IdentityInfo,
    dest: &str,
    binding: Binding,
) -> StaticKey {
    let key = AgentKey {
        client,
        fingerprint: info.fingerprint.clone(),
        scheme: info.scheme.clone(),
        public: info.public.clone(),
        dest: dest.to_string(),
        binding,
    };
    if info.kind == KeyKind::Kem.name() {
        StaticKey::Kem(Box::new(key))
    } else {
        StaticKey::Nike(Box::new(key))
    }
}

struct AgentKey {
    client: Arc<Client>,
    fingerprint: String,
    scheme: String,
    public: Vec<u8>,
    dest: String,
    binding: Binding,
}

fn failed(e: Error) -> BackendError {
    BackendError::Failed(e.to_string())
}

impl NikeBackend for AgentKey {
    fn scheme(&self) -> &str {
        &self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<SecretBytes, BackendError> {
        self.client
            .dh(&self.fingerprint, peer_public, &self.dest, &self.binding)
            .map_err(failed)
    }
}

impl KemBackend for AgentKey {
    fn scheme(&self) -> &str {
        &self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, BackendError> {
        self.client
            .decapsulate(&self.fingerprint, ciphertext, &self.dest, &self.binding)
            .map_err(failed)
    }
}

/// The pid of the agent serving `path`, from the kernel's record of the
/// socket's peer, after the same uid check as [`Client::dial`].
/// `noisesh-agent -k` uses it so that `NOISESH_AGENT_PID`, which may name
/// an unrelated process once the agent is gone, is signalled only while it
/// is the agent on the socket.
///
/// # Errors
///
/// Returns [`Error::NoAgent`], [`Error::ForeignAgent`] or [`Error::NoPid`].
pub fn agent_pid(path: &Path) -> Result<i32, Error> {
    let stream = connect(path)?;
    let cred = unixsock::peer_cred(&stream).map_err(Error::ForeignAgent)?;
    cred.pid.ok_or(Error::NoPid)
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Wire(wire::Error::Io(e))
    }
}

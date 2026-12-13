//! The agent's identity store: decrypted keys in memory with ssh-agent's
//! constraints (spec section 12).
//!
//! Locking hides the identities and refuses every operation but unlock, as
//! ssh-agent's lock does; the decrypted keys stay in memory while locked.
//! The lock passphrase is kept only as an Argon2id output (the key file KDF
//! and its default parameters) under a random salt, compared in constant
//! time, and the nth failed unlock since the last good one is answered
//! after n steps of [`UNLOCK_BACKOFF_STEP`], n capped at
//! [`MAX_UNLOCK_FAILURES`].
//!
//! A key is wiped when it is removed, replaced or expires, or when the
//! store is dropped: its private material lives in types that zero
//! themselves on drop, and removal drops it as soon as the operations in
//! flight on it have ended (they hold the identity's key lock shared;
//! removal takes it exclusively).

use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use hpqc::SecretBytes;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice};
use zeroize::{Zeroize, Zeroizing};

use super::confirm::Confirmer;
use super::constraints::{self, BadConstraint};
use super::wire::{Binding, Constraints, IdentityInfo};
use super::{BackendError, StaticKey, soft_key};
use crate::keyfile::{self, KdfParams, Key, KeyKind, SALT_SIZE};
use crate::{random, sys};

/// How long a confirm prompt may stay unanswered before the operation is
/// refused, so a stalled prompt cannot hold a handshake open forever.
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);
/// One step of the failed-unlock delay.
pub const UNLOCK_BACKOFF_STEP: Duration = Duration::from_millis(100);
/// The failed unlocks counted toward the delay (10 seconds at most).
pub const MAX_UNLOCK_FAILURES: u32 = 100;
/// The length of the lock passphrase's Argon2id output.
const VERIFIER_SIZE: usize = 32;

/// Why a store operation failed. The messages are those of Go's agent,
/// since they travel to the client as the response's error text.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The agent is locked.
    #[error("agent: locked")]
    Locked,
    /// No identity has the fingerprint.
    #[error("agent: no such key")]
    NoKey,
    /// A destination constraint forbids this use.
    #[error("agent: key is not allowed for this destination: {0}")]
    Constraint(String),
    /// A confirm key was used with no terminal, or the prompt was declined
    /// or not answered in time.
    #[error("agent: use not confirmed{}", .0.as_ref().map(|r| format!(": {r}")).unwrap_or_default())]
    Confirm(Option<String>),
    /// An add whose kind or scheme does not resolve.
    #[error("agent: key kind or scheme is unknown: {0}")]
    BadScheme(String),
    /// An add whose host constraints are bad.
    #[error(transparent)]
    BadConstraint(#[from] BadConstraint),
    /// A lock while already locked.
    #[error("agent: already locked")]
    AlreadyLocked,
    /// An unlock while not locked.
    #[error("agent: not locked")]
    NotLocked,
    /// An unlock with the wrong passphrase.
    #[error("agent: wrong passphrase")]
    WrongPassphrase,
    /// A DH with a KEM key or a decapsulation with a NIKE key.
    #[error("agent: key {fingerprint} is not a {kind} key")]
    WrongKind {
        /// The key's fingerprint.
        fingerprint: String,
        /// `NIKE` or `KEM`.
        kind: &'static str,
    },
    /// The key operation failed, such as for a malformed peer key.
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// The lock passphrase could not be hashed.
    #[error("agent: lock: {0}")]
    Kdf(String),
}

/// The store's tunables; [`StoreConfig::default`] is what the agent uses.
#[derive(Debug, Clone, Copy)]
pub struct StoreConfig {
    /// The Argon2id parameters of the lock passphrase.
    pub lock_kdf: KdfParams,
    /// One step of the failed-unlock delay.
    pub unlock_step: Duration,
    /// How long a confirm prompt may stay unanswered.
    pub confirm_timeout: Duration,
}

impl Default for StoreConfig {
    fn default() -> StoreConfig {
        StoreConfig {
            lock_kdf: KdfParams::default().with_defaults(),
            unlock_step: UNLOCK_BACKOFF_STEP,
            confirm_timeout: CONFIRM_TIMEOUT,
        }
    }
}

/// Bytes pinned into RAM (best effort), wiped and unpinned on drop.
struct LockedSecret(SecretSlice<u8>);

impl LockedSecret {
    fn new(bytes: &[u8]) -> LockedSecret {
        // to_vec allocates exactly, so boxing it does not copy.
        let secret = SecretSlice::from(bytes.to_vec());
        sys::mlock(secret.expose_secret());
        LockedSecret(secret)
    }
}

impl Drop for LockedSecret {
    fn drop(&mut self) {
        self.0.expose_secret_mut().zeroize();
        sys::munlock(self.0.expose_secret());
    }
}

/// A stored key's private side: the backend and the private bytes it was
/// made from, both wiped when this drops.
struct HeldKey {
    backend: StaticKey,
    _private: LockedSecret,
}

/// One stored key.
struct Identity {
    info: IdentityInfo,
    constraints: Constraints,
    expiry: Option<Instant>,
    /// `None` once the key is wiped. Operations hold it shared; wiping
    /// takes it exclusively, so it waits for the operations in flight.
    key: RwLock<Option<HeldKey>>,
}

impl Identity {
    fn wipe(&self) {
        let mut key = self.key.write().unwrap_or_else(PoisonError::into_inner);
        *key = None;
    }

    fn expired(&self, now: Instant) -> bool {
        self.expiry.is_some_and(|e| now > e)
    }
}

fn wipe_all(ids: Vec<Arc<Identity>>) {
    for id in ids {
        id.wipe();
    }
}

struct LockState {
    salt: [u8; SALT_SIZE],
    verifier: LockedSecret,
}

struct State {
    /// Oldest first.
    ids: Vec<Arc<Identity>>,
    lock: Option<LockState>,
    unlock_failures: u32,
}

impl State {
    /// Takes the expired identities out, for the caller to wipe after
    /// releasing the state.
    fn reap(&mut self) -> Vec<Arc<Identity>> {
        let now = Instant::now();
        let (expired, kept) = std::mem::take(&mut self.ids)
            .into_iter()
            .partition(|id| id.expired(now));
        self.ids = kept;
        expired
    }

    fn find(&self, fingerprint: &str) -> Option<&Arc<Identity>> {
        self.ids
            .iter()
            .find(|id| id.info.fingerprint == fingerprint)
    }
}

/// Holds decrypted identity keys with ssh-agent's constraints. It is safe
/// for concurrent use.
pub struct Store {
    state: Mutex<State>,
    /// Serialises unlock attempts so the failure delay cannot be sidestepped
    /// by guessing on several connections at once.
    unlock_turn: Mutex<()>,
    confirmer: Option<Arc<dyn Confirmer>>,
    config: StoreConfig,
}

impl Store {
    /// An empty store. `confirmer` is asked about confirm keys; `None`
    /// refuses them (no terminal).
    #[must_use]
    pub fn new(confirmer: Option<Arc<dyn Confirmer>>, config: StoreConfig) -> Store {
        Store {
            state: Mutex::new(State {
                ids: Vec::new(),
                lock: None,
                unlock_failures: 0,
            }),
            unlock_turn: Mutex::new(()),
            confirmer,
            config,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores a decrypted key under its fingerprint with the given
    /// constraints, pinning its private bytes into RAM (best effort). A key
    /// already stored under the fingerprint is replaced and wiped. The
    /// store keeps its own copy of `private`. Returns the fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadScheme`] for an unknown kind or scheme or bad
    /// private bytes, and [`Error::BadConstraint`] for bad host
    /// constraints.
    pub fn add(
        &self,
        kind: &str,
        scheme: &str,
        comment: &str,
        private: &[u8],
        constraints: Constraints,
    ) -> Result<String, Error> {
        let private = LockedSecret::new(private);
        let key_kind = KeyKind::from_name(kind)
            .ok_or_else(|| Error::BadScheme(format!("keyfile: unknown key kind {kind:?}")))?;
        let mut key = Key::from_private(key_kind, scheme, private.0.expose_secret())
            .map_err(|e| Error::BadScheme(e.to_string()))?;
        key.comment = comment.to_string();
        let backend = soft_key(&key)?;
        drop(key);
        constraints::check_hosts(&constraints.hosts, key_kind, backend.scheme())?;
        let fingerprint = keyfile::fingerprint(backend.scheme(), backend.public_key());
        let added = Instant::now();
        let expiry = (constraints.lifetime_seconds > 0)
            .then(|| {
                added.checked_add(Duration::from_secs(u64::from(constraints.lifetime_seconds)))
            })
            .flatten();
        let id = Arc::new(Identity {
            info: IdentityInfo {
                fingerprint: fingerprint.clone(),
                scheme: backend.scheme().to_string(),
                kind: kind.to_string(),
                comment: comment.to_string(),
                public: backend.public_key().to_vec(),
            },
            constraints,
            expiry,
            key: RwLock::new(Some(HeldKey {
                backend,
                _private: private,
            })),
        });
        let replaced = {
            let mut state = self.state();
            let old = state
                .ids
                .iter()
                .position(|i| i.info.fingerprint == fingerprint)
                .map(|at| state.ids.remove(at));
            state.ids.push(id);
            old
        };
        if let Some(old) = replaced {
            old.wipe();
        }
        Ok(fingerprint)
    }

    /// The stored identities, oldest first, or none while locked.
    #[must_use]
    pub fn list(&self) -> Vec<IdentityInfo> {
        let (out, expired) = {
            let mut state = self.state();
            let expired = state.reap();
            let out = if state.lock.is_some() {
                Vec::new()
            } else {
                state.ids.iter().map(|id| id.info.clone()).collect()
            };
            (out, expired)
        };
        wipe_all(expired);
        out
    }

    /// Removes one identity and wipes its key once the operations in flight
    /// on it have ended.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoKey`] if there is no such identity.
    pub fn remove(&self, fingerprint: &str) -> Result<(), Error> {
        let removed = {
            let mut state = self.state();
            let at = state
                .ids
                .iter()
                .position(|id| id.info.fingerprint == fingerprint);
            at.map(|at| state.ids.remove(at))
        };
        removed.ok_or(Error::NoKey)?.wipe();
        Ok(())
    }

    /// Removes every identity, wiping each key once the operations in
    /// flight on it have ended.
    pub fn remove_all(&self) {
        let all = std::mem::take(&mut self.state().ids);
        wipe_all(all);
    }

    /// Removes expired identities; the server calls it on a timer.
    pub fn reap(&self) {
        let expired = self.state().reap();
        wipe_all(expired);
    }

    /// Locks the store until [`Store::unlock`] with the same passphrase.
    /// The keys stay in memory (ssh-agent semantics).
    ///
    /// # Errors
    ///
    /// Returns [`Error::AlreadyLocked`], or [`Error::Kdf`] if hashing
    /// fails.
    pub fn lock(&self, passphrase: &[u8]) -> Result<(), Error> {
        let salt = random::bytes::<SALT_SIZE>();
        let verifier = self.derive(passphrase, &salt)?;
        let mut state = self.state();
        if state.lock.is_some() {
            return Err(Error::AlreadyLocked);
        }
        state.lock = Some(LockState { salt, verifier });
        Ok(())
    }

    /// Unlocks the store if the passphrase matches. Attempts are
    /// serialised, and a failure is answered only after a delay that grows
    /// by one step per failure since the last good unlock.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotLocked`] or [`Error::WrongPassphrase`].
    pub fn unlock(&self, passphrase: &[u8]) -> Result<(), Error> {
        let _turn = self
            .unlock_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let salt = match &self.state().lock {
            Some(lock) => lock.salt,
            None => return Err(Error::NotLocked),
        };
        let got = self.derive(passphrase, &salt)?;
        let delay = {
            let mut state = self.state();
            let matches = state.lock.as_ref().is_some_and(|lock| {
                constant_time_eq(got.0.expose_secret(), lock.verifier.0.expose_secret())
            });
            if matches {
                state.lock = None;
                state.unlock_failures = 0;
                return Ok(());
            }
            if state.unlock_failures < MAX_UNLOCK_FAILURES {
                state.unlock_failures += 1;
            }
            self.config.unlock_step * state.unlock_failures.min(MAX_UNLOCK_FAILURES)
        };
        thread::sleep(delay);
        Err(Error::WrongPassphrase)
    }

    /// The failed unlocks counted since the last good one.
    #[must_use]
    pub fn unlock_failures(&self) -> u32 {
        self.state().unlock_failures
    }

    /// Whether the store is locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.state().lock.is_some()
    }

    /// Argon2id(passphrase, salt) with the lock parameters.
    fn derive(&self, passphrase: &[u8], salt: &[u8]) -> Result<LockedSecret, Error> {
        let kdf = self.config.lock_kdf;
        let params = Params::new(kdf.memory_kib, kdf.time, kdf.threads, Some(VERIFIER_SIZE))
            .map_err(|e| Error::Kdf(e.to_string()))?;
        let mut out = Zeroizing::new([0; VERIFIER_SIZE]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, salt, &mut out[..])
            .map_err(|e| Error::Kdf(e.to_string()))?;
        Ok(LockedSecret::new(&out[..]))
    }

    /// A NIKE agreement with the named key, after the lock, lifetime,
    /// destination and confirm checks.
    ///
    /// # Errors
    ///
    /// Returns the check that failed, [`Error::WrongKind`] for a KEM key,
    /// or the backend's error.
    pub fn dh(
        &self,
        fingerprint: &str,
        peer: &[u8],
        dest: &str,
        binding: &Binding,
    ) -> Result<SecretBytes, Error> {
        self.with_key(fingerprint, dest, binding, "dh", |key| match key {
            StaticKey::Nike(backend) => Ok(backend.shared_secret(peer)?),
            StaticKey::Kem(_) => Err(Error::WrongKind {
                fingerprint: fingerprint.to_string(),
                kind: "NIKE",
            }),
        })
    }

    /// A KEM decapsulation with the named key, after the lock, lifetime,
    /// destination and confirm checks.
    ///
    /// # Errors
    ///
    /// Returns the check that failed, [`Error::WrongKind`] for a NIKE key,
    /// or the backend's error.
    pub fn decapsulate(
        &self,
        fingerprint: &str,
        ciphertext: &[u8],
        dest: &str,
        binding: &Binding,
    ) -> Result<SecretBytes, Error> {
        self.with_key(fingerprint, dest, binding, "decapsulate", |key| match key {
            StaticKey::Kem(backend) => Ok(backend.decapsulate(ciphertext)?),
            StaticKey::Nike(_) => Err(Error::WrongKind {
                fingerprint: fingerprint.to_string(),
                kind: "KEM",
            }),
        })
    }

    /// Runs `op` with the named key once the checks pass. The confirm
    /// prompt runs with no lock held; afterwards the checks are repeated,
    /// so a key removed, replaced, expired or locked away while the prompt
    /// was open is refused.
    fn with_key<R>(
        &self,
        fingerprint: &str,
        dest: &str,
        binding: &Binding,
        op_name: &str,
        op: impl FnOnce(&StaticKey) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let id = self.admit(fingerprint, None, dest, binding)?;
        if id.constraints.confirm {
            let confirmer = self
                .confirmer
                .as_ref()
                .ok_or_else(|| Error::Confirm(Some("no terminal".to_string())))?;
            if !self.ask(confirmer, dest, fingerprint, op_name)? {
                return Err(Error::Confirm(None));
            }
            self.admit(fingerprint, Some(&id), dest, binding)?;
        }
        let key = id.key.read().unwrap_or_else(PoisonError::into_inner);
        let held = key.as_ref().ok_or(Error::NoKey)?;
        op(&held.backend)
    }

    /// Checks that `fingerprint` names a usable identity (the same one as
    /// `want`, if given).
    fn admit(
        &self,
        fingerprint: &str,
        want: Option<&Arc<Identity>>,
        dest: &str,
        binding: &Binding,
    ) -> Result<Arc<Identity>, Error> {
        let (result, expired) = {
            let mut state = self.state();
            let expired = state.reap();
            let result = check(&state, fingerprint, want, dest, binding);
            (result, expired)
        };
        wipe_all(expired);
        result
    }

    /// Runs the confirm prompt for at most the confirm timeout.
    fn ask(
        &self,
        confirmer: &Arc<dyn Confirmer>,
        dest: &str,
        fingerprint: &str,
        op: &str,
    ) -> Result<bool, Error> {
        let timeout = self.config.confirm_timeout;
        let deadline = Instant::now() + timeout;
        let (tx, rx) = mpsc::channel();
        let confirmer = Arc::clone(confirmer);
        let (dest, fingerprint, op) = (dest.to_string(), fingerprint.to_string(), op.to_string());
        thread::Builder::new()
            .name("confirm".to_string())
            .spawn(move || {
                let _ = tx.send(confirmer.confirm(&dest, &fingerprint, &op, deadline));
            })
            .map_err(|e| Error::Confirm(Some(e.to_string())))?;
        match rx.recv_timeout(timeout) {
            Ok(Ok(answer)) => Ok(answer),
            // Its read ended at the deadline, or the terminal failed.
            Ok(Err(e)) => Err(Error::Confirm(Some(e.to_string()))),
            Err(_) => Err(Error::Confirm(Some(format!(
                "no answer within {timeout:?}"
            )))),
        }
    }
}

fn check(
    state: &State,
    fingerprint: &str,
    want: Option<&Arc<Identity>>,
    dest: &str,
    binding: &Binding,
) -> Result<Arc<Identity>, Error> {
    if state.lock.is_some() {
        return Err(Error::Locked);
    }
    let id = state.find(fingerprint).ok_or(Error::NoKey)?;
    if want.is_some_and(|want| !Arc::ptr_eq(want, id)) {
        return Err(Error::NoKey);
    }
    if !constraints::allowed(&id.constraints.hosts, dest, &binding.protocol_hash) {
        return Err(Error::Constraint(dest.to_string()));
    }
    Ok(Arc::clone(id))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Drop for Store {
    fn drop(&mut self) {
        self.remove_all();
    }
}

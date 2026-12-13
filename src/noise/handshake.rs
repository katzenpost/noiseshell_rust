//! The Noise `HandshakeState` for the XX and pqXX patterns (Noise section
//! 5.3), with the static key behind [`StaticKey`].

use std::sync::Arc;

use hpqc::rand_core::{CryptoRng, Rng};
use hpqc::{SecretBytes, kem, nike};
use zeroize::Zeroizing;

use super::pattern::{self, Token};
use super::session::Session;
use super::symmetric_state::SymmetricState;
use super::{Error, MAX_MESSAGE_SIZE, TAG_SIZE, max_kem_handshake_message, prologue};
use crate::agent::{BackendError, StaticKey};
use crate::protocol::{Protocol, Scheme};
use crate::random;

/// One side of a handshake in progress.
pub struct Handshake {
    protocol: Protocol,
    initiator: bool,
    symmetric: SymmetricState,
    local_static: StaticKey,
    pinned_peer_static: Option<Vec<u8>>,
    rng: Box<dyn CryptoRng + Send>,
    local_ephemeral: Option<Ephemeral>,
    remote_ephemeral: Option<Vec<u8>>,
    remote_static: Option<Vec<u8>>,
    next_message: usize,
    state: State,
}

enum State {
    InProgress,
    Done(Box<Session>),
    Failed,
}

enum Ephemeral {
    Nike(Box<dyn nike::PrivateKey>),
    Kem(Box<dyn kem::PrivateKey>),
}

/// A failed step, before it is attributed to this side or the peer.
enum StepError {
    /// The static key's holder failed.
    Backend(BackendError),
    /// The peer revealed a static key other than the pinned one.
    PeerStatic,
    /// Anything else: on a read the peer's bytes caused it, on a write this
    /// side did.
    Other(String),
}

impl Handshake {
    /// Starts a handshake as the initiator. `pinned_peer_static`, if set,
    /// is the responder's expected static public key; the handshake fails
    /// with [`Error::PeerStatic`] if another is revealed. `binding` is the
    /// transport's channel-binding bytes, empty if it has none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeyMismatch`] if the static key is not of the
    /// protocol's scheme and [`Error::SchemeTooLarge`] for a KEM whose
    /// messages exceed [`MAX_MESSAGE_SIZE`].
    pub fn initiator(
        protocol: &Protocol,
        local_static: StaticKey,
        pinned_peer_static: Option<&[u8]>,
        binding: &[u8],
    ) -> Result<Handshake, Error> {
        let mut handshake = Handshake::new(protocol, local_static, binding, true)?;
        handshake.pinned_peer_static = pinned_peer_static.map(<[u8]>::to_vec);
        Ok(handshake)
    }

    /// Starts a handshake as the responder.
    ///
    /// # Errors
    ///
    /// As [`Handshake::initiator`].
    pub fn responder(
        protocol: &Protocol,
        local_static: StaticKey,
        binding: &[u8],
    ) -> Result<Handshake, Error> {
        Handshake::new(protocol, local_static, binding, false)
    }

    /// Replaces the system RNG, which ephemeral keys and encapsulation draw
    /// from; the test vectors use a fixed one.
    #[must_use]
    pub fn with_rng(mut self, rng: Box<dyn CryptoRng + Send>) -> Handshake {
        self.rng = rng;
        self
    }

    fn new(
        protocol: &Protocol,
        local_static: StaticKey,
        binding: &[u8],
        initiator: bool,
    ) -> Result<Handshake, Error> {
        check_static_key(protocol, &local_static)?;
        let mut symmetric =
            SymmetricState::new(&protocol.to_string(), protocol.hash, protocol.cipher);
        symmetric.mix_hash(&prologue(protocol, binding));
        Ok(Handshake {
            protocol: protocol.clone(),
            initiator,
            symmetric,
            local_static,
            pinned_peer_static: None,
            rng: Box::new(random::system_rng()),
            local_ephemeral: None,
            remote_ephemeral: None,
            remote_static: None,
            next_message: 0,
            state: State::InProgress,
        })
    }

    /// Whether this side is the initiator.
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Whether the handshake has completed successfully.
    #[must_use]
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done(_))
    }

    /// The session, once the handshake is done.
    #[must_use]
    pub fn into_session(self) -> Option<Session> {
        match self.state {
            State::Done(session) => Some(*session),
            State::InProgress | State::Failed => None,
        }
    }

    /// Writes the next handshake message, carrying `payload`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::HandshakeState`] out of turn or after the end,
    /// [`Error::Backend`] if the static key's holder fails, and
    /// [`Error::Write`] or [`Error::MessageSize`] for other failures, which
    /// are this side's. Any error ends the handshake.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.begin_turn(true)?;
        let result = self.write_tokens(payload).map_err(StepError::on_write);
        self.end_turn(result)
    }

    /// Reads the peer's next handshake message and returns its payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error::HandshakeState`] out of turn or after the end,
    /// [`Error::Backend`] if the static key's holder fails,
    /// [`Error::PeerStatic`] if a pinned key does not match, and
    /// [`Error::ProtocolMismatch`] for anything the peer's bytes caused.
    /// Any error ends the handshake.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.begin_turn(false)?;
        let result = self.read_tokens(message).map_err(StepError::on_read);
        self.end_turn(result)
    }

    fn begin_turn(&mut self, writing: bool) -> Result<(), Error> {
        if !matches!(self.state, State::InProgress) {
            return Err(Error::HandshakeState);
        }
        let initiators_turn = self.next_message.is_multiple_of(2);
        if writing != (initiators_turn == self.initiator) {
            self.state = State::Failed;
            return Err(Error::HandshakeState);
        }
        Ok(())
    }

    /// Ends a turn: a failure ends the handshake, and the last message
    /// completes it.
    fn end_turn(&mut self, result: Result<Vec<u8>, Error>) -> Result<Vec<u8>, Error> {
        let outcome = result.and_then(|bytes| {
            self.next_message += 1;
            if self.next_message == pattern::messages(&self.protocol).len() {
                self.state = State::Done(Box::new(self.finish()?));
            }
            Ok(bytes)
        });
        if outcome.is_err() {
            self.state = State::Failed;
        }
        outcome
    }

    fn write_tokens(&mut self, payload: &[u8]) -> Result<Vec<u8>, StepError> {
        let mut message = Vec::new();
        for &token in pattern::messages(&self.protocol)[self.next_message] {
            self.write_token(token, &mut message)?;
        }
        message.extend(self.symmetric.encrypt_and_hash(payload)?);
        if message.len() > MAX_MESSAGE_SIZE {
            return Err(StepError::Other(Error::MessageSize.to_string()));
        }
        Ok(message)
    }

    fn read_tokens(&mut self, message: &[u8]) -> Result<Vec<u8>, StepError> {
        if message.len() > MAX_MESSAGE_SIZE {
            return Err(StepError::Other(Error::MessageSize.to_string()));
        }
        let mut rest = message;
        for &token in pattern::messages(&self.protocol)[self.next_message] {
            self.read_token(token, &mut rest)?;
        }
        Ok(self.symmetric.decrypt_and_hash(rest)?)
    }

    fn write_token(&mut self, token: Token, message: &mut Vec<u8>) -> Result<(), StepError> {
        match token {
            Token::E => {
                let public = self.generate_ephemeral()?;
                self.symmetric.mix_hash(&public);
                message.extend(public);
            }
            Token::S => {
                let public = self.local_static.public_key().to_vec();
                message.extend(self.symmetric.encrypt_and_hash(&public)?);
            }
            Token::Ee | Token::Es | Token::Se => {
                let secret = self.dh(token)?;
                self.symmetric.mix_key(&secret);
            }
            Token::Ekem => {
                let remote = self.remote_kem_key(self.remote_ephemeral.as_deref())?;
                let (ciphertext, secret) = self.encapsulate(&*remote)?;
                self.symmetric.mix_hash(&ciphertext);
                self.symmetric.mix_key(&secret);
                message.extend(ciphertext);
            }
            Token::Skem => {
                let remote = self.remote_kem_key(self.remote_static.as_deref())?;
                let (ciphertext, secret) = self.encapsulate(&*remote)?;
                message.extend(self.symmetric.encrypt_and_hash(&ciphertext)?);
                self.symmetric.mix_key_and_hash(&secret);
            }
        }
        Ok(())
    }

    fn read_token(&mut self, token: Token, rest: &mut &[u8]) -> Result<(), StepError> {
        match token {
            Token::E => {
                let public = take(rest, self.public_key_size())?.to_vec();
                self.check_public_key(&public)?;
                self.symmetric.mix_hash(&public);
                self.remote_ephemeral = Some(public);
            }
            Token::S => {
                let encrypted = take(rest, self.public_key_size() + self.tag_size())?;
                let public = self.symmetric.decrypt_and_hash(encrypted)?;
                self.check_public_key(&public)?;
                // Checked here, not at the end, so that an initiator facing
                // the wrong responder stops before message 3 reveals its own
                // static key.
                if let Some(pinned) = &self.pinned_peer_static
                    && *pinned != public
                {
                    return Err(StepError::PeerStatic);
                }
                self.remote_static = Some(public);
            }
            Token::Ee | Token::Es | Token::Se => {
                let secret = self.dh(token)?;
                self.symmetric.mix_key(&secret);
            }
            Token::Ekem => {
                let ciphertext = take(rest, self.kem()?.ciphertext_size())?;
                self.symmetric.mix_hash(ciphertext);
                let secret = self.decapsulate_ephemeral(ciphertext)?;
                self.symmetric.mix_key(&secret);
            }
            Token::Skem => {
                let encrypted = take(rest, self.kem()?.ciphertext_size() + self.tag_size())?;
                let ciphertext = self.symmetric.decrypt_and_hash(encrypted)?;
                let secret = self.decapsulate_static(&ciphertext)?;
                self.symmetric.mix_key_and_hash(&secret);
            }
        }
        Ok(())
    }

    /// The DH of an `ee`, `es` or `se` token, with this side's ephemeral or
    /// static key as the token and role say.
    fn dh(&self, token: Token) -> Result<SecretBytes, StepError> {
        let remote_ephemeral = self.remote_ephemeral.as_deref();
        let remote_static = self.remote_static.as_deref();
        match (token, self.initiator) {
            (Token::Ee, _) => self.ephemeral_dh(remote_ephemeral),
            (Token::Es, true) | (Token::Se, false) => self.ephemeral_dh(remote_static),
            (Token::Es, false) | (Token::Se, true) => self.static_dh(remote_ephemeral),
            _ => Err(StepError::Other(format!("{token:?} is not a DH token"))),
        }
    }

    fn ephemeral_dh(&self, remote: Option<&[u8]>) -> Result<SecretBytes, StepError> {
        let nike = self.nike()?;
        let Some(Ephemeral::Nike(private)) = &self.local_ephemeral else {
            return Err(missing("local ephemeral key"));
        };
        let remote = nike.public_key_from_bytes(remote.ok_or_else(|| missing("peer key"))?)?;
        Ok(nike.shared_secret(&**private, &*remote)?)
    }

    fn static_dh(&self, remote: Option<&[u8]>) -> Result<SecretBytes, StepError> {
        let StaticKey::Nike(backend) = &self.local_static else {
            return Err(missing("static NIKE key"));
        };
        Ok(backend.shared_secret(remote.ok_or_else(|| missing("peer key"))?)?)
    }

    fn remote_kem_key(&self, remote: Option<&[u8]>) -> Result<Box<dyn kem::PublicKey>, StepError> {
        let remote = remote.ok_or_else(|| missing("peer key"))?;
        Ok(self.kem()?.public_key_from_bytes(remote)?)
    }

    fn encapsulate(
        &mut self,
        remote: &dyn kem::PublicKey,
    ) -> Result<(Vec<u8>, SecretBytes), StepError> {
        let kem = Arc::clone(self.kem()?);
        Ok(kem.encapsulate(remote, &mut *self.rng)?)
    }

    fn decapsulate_ephemeral(&self, ciphertext: &[u8]) -> Result<SecretBytes, StepError> {
        let Some(Ephemeral::Kem(private)) = &self.local_ephemeral else {
            return Err(missing("local ephemeral key"));
        };
        Ok(self.kem()?.decapsulate(&**private, ciphertext)?)
    }

    fn decapsulate_static(&self, ciphertext: &[u8]) -> Result<SecretBytes, StepError> {
        let StaticKey::Kem(backend) = &self.local_static else {
            return Err(missing("static KEM key"));
        };
        Ok(backend.decapsulate(ciphertext)?)
    }

    /// Generates the ephemeral key pair and returns its public key. A KEM
    /// key is derived from a seed, as nyquist does.
    fn generate_ephemeral(&mut self) -> Result<Vec<u8>, StepError> {
        let (ephemeral, public) = match &self.protocol.scheme {
            Scheme::Nike(nike) => {
                let private = nike.generate_key(&mut *self.rng);
                let public = private.public_key().to_bytes();
                (Ephemeral::Nike(private), public)
            }
            Scheme::Kem(kem) => {
                let mut seed = Zeroizing::new(vec![0; kem.seed_size()]);
                self.rng.fill_bytes(&mut seed);
                let private = kem.derive_key(&seed)?;
                let public = private.public_key().to_bytes();
                (Ephemeral::Kem(private), public)
            }
        };
        self.local_ephemeral = Some(ephemeral);
        Ok(public)
    }

    fn finish(&mut self) -> Result<Session, Error> {
        let split = self.symmetric.split();
        let peer_static = self.remote_static.take().ok_or_else(|| {
            Error::ProtocolMismatch("handshake completed without a peer static key".to_string())
        })?;
        Ok(Session::new(
            self.protocol.clone(),
            self.initiator,
            self.symmetric.handshake_hash().to_vec(),
            peer_static,
            split,
        ))
    }

    fn nike(&self) -> Result<&Arc<dyn nike::Scheme>, StepError> {
        match &self.protocol.scheme {
            Scheme::Nike(nike) => Ok(nike),
            Scheme::Kem(_) => Err(missing("NIKE")),
        }
    }

    fn kem(&self) -> Result<&Arc<dyn kem::Scheme>, StepError> {
        match &self.protocol.scheme {
            Scheme::Kem(kem) => Ok(kem),
            Scheme::Nike(_) => Err(missing("KEM")),
        }
    }

    fn public_key_size(&self) -> usize {
        match &self.protocol.scheme {
            Scheme::Nike(nike) => nike.public_key_size(),
            Scheme::Kem(kem) => kem.public_key_size(),
        }
    }

    fn check_public_key(&self, public: &[u8]) -> Result<(), StepError> {
        match &self.protocol.scheme {
            Scheme::Nike(nike) => nike.public_key_from_bytes(public).map(drop)?,
            Scheme::Kem(kem) => kem.public_key_from_bytes(public).map(drop)?,
        }
        Ok(())
    }

    /// The tag an encrypted token carries once a key is set.
    fn tag_size(&self) -> usize {
        if self.symmetric.has_key() {
            TAG_SIZE
        } else {
            0
        }
    }
}

/// Checks that the static key is of the protocol's kind and scheme, and
/// that a KEM's messages fit [`MAX_MESSAGE_SIZE`].
fn check_static_key(protocol: &Protocol, key: &StaticKey) -> Result<(), Error> {
    let fits = match (&protocol.scheme, key) {
        (Scheme::Nike(nike), StaticKey::Nike(backend)) => {
            nike.name().eq_ignore_ascii_case(backend.scheme())
                && nike.public_key_from_bytes(backend.public_key()).is_ok()
        }
        (Scheme::Kem(kem), StaticKey::Kem(backend)) => {
            kem.name().eq_ignore_ascii_case(backend.scheme())
                && kem.public_key_from_bytes(backend.public_key()).is_ok()
        }
        _ => false,
    };
    if !fits {
        return Err(Error::KeyMismatch(format!(
            "the protocol needs a {} key, the key is {}",
            protocol.scheme_name(),
            key.scheme()
        )));
    }
    if let Scheme::Kem(kem) = &protocol.scheme {
        let largest = max_kem_handshake_message(kem.public_key_size(), kem.ciphertext_size());
        if largest > MAX_MESSAGE_SIZE {
            return Err(Error::SchemeTooLarge(format!(
                "{} needs {largest}-byte messages",
                kem.name()
            )));
        }
    }
    Ok(())
}

/// Takes the next `len` bytes of a message.
fn take<'m>(rest: &mut &'m [u8], len: usize) -> Result<&'m [u8], StepError> {
    if rest.len() < len {
        return Err(StepError::Other("truncated message".to_string()));
    }
    let (token, tail) = rest.split_at(len);
    *rest = tail;
    Ok(token)
}

fn missing(what: &str) -> StepError {
    StepError::Other(format!("{what} is not available at this step"))
}

impl StepError {
    fn on_write(self) -> Error {
        match self {
            StepError::Backend(e) => Error::Backend(e),
            StepError::PeerStatic => Error::PeerStatic,
            StepError::Other(detail) => Error::Write(detail),
        }
    }

    fn on_read(self) -> Error {
        match self {
            StepError::Backend(e) => Error::Backend(e),
            StepError::PeerStatic => Error::PeerStatic,
            StepError::Other(detail) => Error::ProtocolMismatch(detail),
        }
    }
}

impl From<BackendError> for StepError {
    fn from(e: BackendError) -> StepError {
        match e {
            BackendError::Failed(_) => StepError::Backend(e),
            BackendError::PeerInput(detail) => StepError::Other(detail),
        }
    }
}

impl From<hpqc::Error> for StepError {
    fn from(e: hpqc::Error) -> StepError {
        StepError::Other(e.to_string())
    }
}

impl From<Error> for StepError {
    fn from(e: Error) -> StepError {
        StepError::Other(e.to_string())
    }
}

impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handshake")
            .field("protocol", &self.protocol)
            .field("initiator", &self.initiator)
            .field("next_message", &self.next_message)
            .finish_non_exhaustive()
    }
}

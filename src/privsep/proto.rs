//! The messages between the role processes (PLAN section 4), as
//! noiseshell_go's `privsep/roleproto.go` defines them: the broker serves
//! authorizations to the transport and sends it one [`Config`] first; the
//! key serves static operations to the transport; each sandboxed role
//! reports its [`SandboxStatus`] to the broker once.
//!
//! Bodies are Go's `keyasint` structs, encoded as `CoreDetEncOptions`
//! does: integer keys in order, every field written unless Go marks it
//! `omitempty`, and a nil Go slice as null. A protocol instance inside a
//! message is Go's `protocol.Instance` without CBOR tags, so a map keyed
//! by its field names. Decoding refuses unknown keys, as Go's role decoder
//! does. The messages that carry secrets ([`KeyResult`], [`Handoff`]) are
//! encoded into buffers wiped on drop and decoded without leaving copies.

use std::io::{self, Read, Write};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

use super::ipc::{self, LIMITS, Type};
use crate::cbor::fields::{Fields, MapWriter, wipe, wrong};
use crate::cbor::{self, Value};
use crate::noise::Material;
use crate::protocol::Instance;

/// broker -> transport, once, before serving: [`Config`].
pub const T_CONFIG: Type = 1;
/// transport -> broker request: [`Authorize`].
pub const T_AUTHORIZE: Type = 2;
/// broker -> transport reply, carries the transport's end of a socketpair
/// to the new session.
pub const T_AUTHORIZE_OK: Type = 3;
/// broker -> transport reply: refused.
pub const T_AUTHORIZE_NO: Type = 4;
/// key or transport -> broker, once, right after the role restricts
/// itself: [`SandboxStatus`]. The broker permits nothing else from the
/// transport until it has accepted that report.
pub const T_SANDBOX_STATUS: Type = 5;
/// transport -> key request, empty.
pub const T_KEY_INFO: Type = 10;
/// key -> transport reply: [`KeyInfoReply`].
pub const T_KEY_INFO_REPLY: Type = 11;
/// transport -> key request (NIKE): [`KeyDh`].
pub const T_KEY_DH: Type = 12;
/// transport -> key request (KEM): [`KeyDecap`].
pub const T_KEY_DECAP: Type = 13;
/// key -> transport reply to DH and decapsulate: [`KeyResult`].
pub const T_KEY_RESULT: Type = 14;

/// [`ListenerSpec::fd`] when the transport role listens itself.
pub const NO_FD: i64 = -1;

/// The bound on the hand-off the session reads before the relay: it
/// carries the client's static public key, up to 1357856 bytes for
/// Classic McEliece.
pub const HANDOFF_MAX: usize = ipc::MAX_MESSAGE;

const NULL: u8 = 0xf6;

/// The field names of Go's `protocol.Instance`, which has no CBOR tags.
const INSTANCE_FIELDS: [&str; 6] = ["Name", "Kind", "KEM", "NIKE", "Cipher", "Hash"];

/// The broker's one message to the transport: the host key's identity (so
/// the transport can build the delegating static key) and the listeners
/// it was handed, each naming the descriptor of its socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// The host key's hpqc scheme.
    pub scheme: String,
    /// The host public key.
    pub public: Vec<u8>,
    /// `nike` or `kem`.
    pub kind: String,
    /// The listeners, in configuration order.
    pub listeners: Vec<ListenerSpec>,
}

/// One listener: an inherited socket, or ([`NO_FD`]) one the transport
/// role opens itself from `listen`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerSpec {
    /// The inherited descriptor number of the listening socket, or
    /// [`NO_FD`].
    pub fd: i64,
    /// The transport name.
    pub transport: String,
    /// The listener's protocol instance.
    pub protocol: Instance,
    /// A multiplexed transport (quic): the relay to the session frames
    /// streams; otherwise a plain byte relay.
    pub framed: bool,
    /// The configured address, for a listener the transport role opens
    /// itself.
    pub listen: String,
    /// The pigeonhole daemon socket (Go only; empty here).
    pub daemon: String,
    /// The pigeonhole state directory (Go only; empty here).
    pub state_dir: String,
    /// The config entry's `idle_timeout`, zero for the transport's
    /// default; on the wire an integer of nanoseconds, as Go writes a
    /// `time.Duration`.
    pub idle_timeout: Duration,
}

/// The transport's question to the broker after a handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authorize {
    /// The requested account.
    pub user: String,
    /// The client key's scheme.
    pub scheme: String,
    /// The client's static public key.
    pub key: Vec<u8>,
}

/// The host key's identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyInfoReply {
    /// The hpqc scheme.
    pub scheme: String,
    /// The public key.
    pub public: Vec<u8>,
    /// `nike` or `kem`.
    pub kind: String,
}

/// A NIKE agreement with the static key and the peer public key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyDh {
    /// The peer's public key.
    pub peer: Vec<u8>,
}

/// A KEM decapsulation of the ciphertext.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyDecap {
    /// The ciphertext.
    pub ciphertext: Vec<u8>,
}

/// A static operation's output. `ok` is false (with `err` for the log)
/// when the operation failed on valid-sized input, for example a
/// low-order peer point: one client's bad handshake, not a reason to tear
/// the shared key process down.
#[derive(Default)]
pub struct KeyResult {
    /// The shared secret; none on failure (Go's nil, encoded as null).
    pub secret: Option<SecretSlice<u8>>,
    /// Whether the operation succeeded.
    pub ok: bool,
    /// The failure, for the log.
    pub err: String,
}

impl std::fmt::Debug for KeyResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyResult")
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("ok", &self.ok)
            .field("err", &self.err)
            .finish()
    }
}

/// The transport's first bytes to a session over their socketpair, before
/// the relay: the session's cipher material and the transport
/// characteristics the multiplexer needs. The keys travel here, directly
/// between the two unprivileged processes, never through the broker (PLAN
/// section 4 step 4).
#[derive(Debug)]
pub struct Handoff {
    /// The session.
    pub material: Material,
    /// The transport's round trip time hint, in nanoseconds (Go's
    /// `time.Duration`).
    pub rtt_hint: i64,
    /// Whether the relay is framed (a multiplexed transport).
    pub framed: bool,
}

/// A sandboxed role's report of its own confinement, sent once to the
/// broker right after the role restricts itself and before it serves
/// anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxStatus {
    /// The reporting role.
    pub role: String,
    /// The mechanism ([`crate::sandbox::Status::mechanism`]).
    pub mechanism: String,
    /// `full`, `partial` or `none`.
    pub mode: String,
    /// The detail for the log.
    pub reason: String,
    /// The code an operator acknowledges for a partial mode.
    pub partial: String,
}

/// Go's encoding of a `[]byte` field without `omitempty`: null when nil.
/// The messages here hold no nil slices but empty ones, which Go never
/// sends as anything but nil.
fn put_slice(m: &mut MapWriter<'_>, key: u64, value: &[u8]) {
    m.put_nullable_bytes(key, (!value.is_empty()).then_some(value));
}

fn decode_fields(body: &[u8], key_count: u64) -> Result<Fields, cbor::Error> {
    Fields::decode(body, &LIMITS, key_count)
}

/// Go's encoding of a `protocol.Instance`.
fn instance_value(instance: &Instance) -> Value {
    let fields = [
        &instance.name,
        &instance.kind,
        &instance.kem,
        &instance.nike,
        &instance.cipher,
        &instance.hash,
    ];
    Value::Map(
        INSTANCE_FIELDS
            .iter()
            .zip(fields)
            .map(|(k, v)| (Value::Text((*k).to_string()), Value::Text(v.clone())))
            .collect(),
    )
}

/// Decodes a `protocol.Instance`, matching field names case-insensitively
/// as Go's decoder does; any other key is refused.
fn decode_instance(value: Option<Value>) -> Result<Instance, cbor::Error> {
    let mut instance = Instance::default();
    let pairs = match value {
        None => return Ok(instance),
        Some(Value::Map(pairs)) => pairs,
        Some(mut other) => {
            wipe(&mut other);
            return Err(wrong("protocol", "map"));
        }
    };
    for (key, value) in pairs {
        let Value::Text(name) = key else {
            return Err(cbor::Error::UnknownField(
                "a non-text key in protocol".into(),
            ));
        };
        let text = match value {
            Value::Text(t) => t,
            Value::Null => String::new(),
            _ => return Err(wrong(&name, "text")),
        };
        let slot = match INSTANCE_FIELDS
            .iter()
            .position(|f| f.eq_ignore_ascii_case(&name))
        {
            Some(0) => &mut instance.name,
            Some(1) => &mut instance.kind,
            Some(2) => &mut instance.kem,
            Some(3) => &mut instance.nike,
            Some(4) => &mut instance.cipher,
            Some(5) => &mut instance.hash,
            _ => return Err(cbor::Error::UnknownField(format!("{name} in protocol"))),
        };
        *slot = text;
    }
    Ok(instance)
}

/// The longest duration Go's int64 of nanoseconds holds.
const GO_DURATION_MAX: u64 = i64::MAX as u64;

/// `d` in nanoseconds, as Go's `time.Duration` holds it.
fn duration_nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).map_or(GO_DURATION_MAX, |n| n.min(GO_DURATION_MAX))
}

fn decode_listener(value: Value) -> Result<ListenerSpec, cbor::Error> {
    let mut f = Fields::new(value, 8, "listener")?;
    Ok(ListenerSpec {
        fd: f.int(0)?,
        transport: f.text(1)?,
        protocol: decode_instance(f.take(2))?,
        framed: f.bool(3)?,
        listen: f.text(4)?,
        daemon: f.text(5)?,
        state_dir: f.text(6)?,
        idle_timeout: Duration::from_nanos(f.uint(7, GO_DURATION_MAX)?),
    })
}

fn listener_bytes(l: &ListenerSpec) -> Vec<u8> {
    let mut m = MapWriter::new();
    m.put_int(0, l.fd);
    m.put_text(1, &l.transport);
    m.plain(2, cbor::encode(&instance_value(&l.protocol)));
    m.put_bool(3, l.framed);
    m.text(4, &l.listen);
    m.text(5, &l.daemon);
    m.text(6, &l.state_dir);
    m.uint(7, duration_nanos(l.idle_timeout));
    m.finish().to_vec()
}

impl Config {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        m.put_text(0, &self.scheme);
        put_slice(&mut m, 1, &self.public);
        m.put_text(2, &self.kind);
        if self.listeners.is_empty() {
            m.plain(3, vec![NULL]);
        } else {
            let mut items = Vec::new();
            cbor::write_head(&mut items, 4, self.listeners.len() as u64);
            for l in &self.listeners {
                items.extend(listener_bytes(l));
            }
            m.plain(3, items);
        }
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<Config, cbor::Error> {
        let mut f = decode_fields(body, 4)?;
        let scheme = f.text(0)?;
        let public = f.bytes(1)?;
        let kind = f.text(2)?;
        let listeners = f
            .array(3)?
            .into_iter()
            .map(decode_listener)
            .collect::<Result<_, _>>()?;
        Ok(Config {
            scheme,
            public,
            kind,
            listeners,
        })
    }
}

impl Authorize {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        m.put_text(0, &self.user);
        m.put_text(1, &self.scheme);
        put_slice(&mut m, 2, &self.key);
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<Authorize, cbor::Error> {
        let mut f = decode_fields(body, 3)?;
        Ok(Authorize {
            user: f.text(0)?,
            scheme: f.text(1)?,
            key: f.bytes(2)?,
        })
    }
}

impl KeyInfoReply {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        m.put_text(0, &self.scheme);
        put_slice(&mut m, 1, &self.public);
        m.put_text(2, &self.kind);
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<KeyInfoReply, cbor::Error> {
        let mut f = decode_fields(body, 3)?;
        Ok(KeyInfoReply {
            scheme: f.text(0)?,
            public: f.bytes(1)?,
            kind: f.text(2)?,
        })
    }
}

impl KeyDh {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        put_slice(&mut m, 0, &self.peer);
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<KeyDh, cbor::Error> {
        let mut f = decode_fields(body, 1)?;
        Ok(KeyDh { peer: f.bytes(0)? })
    }
}

impl KeyDecap {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        put_slice(&mut m, 0, &self.ciphertext);
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<KeyDecap, cbor::Error> {
        let mut f = decode_fields(body, 1)?;
        Ok(KeyDecap {
            ciphertext: f.bytes(0)?,
        })
    }
}

impl KeyResult {
    /// A successful result.
    #[must_use]
    pub fn secret(secret: SecretSlice<u8>) -> KeyResult {
        KeyResult {
            secret: Some(secret),
            ok: true,
            err: String::new(),
        }
    }

    /// A failed result.
    #[must_use]
    pub fn failed(err: impl Into<String>) -> KeyResult {
        KeyResult {
            secret: None,
            ok: false,
            err: err.into(),
        }
    }

    /// The body, wiped on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        match &self.secret {
            Some(s) => m.put_secret(0, s.expose_secret()),
            None => m.plain(0, vec![NULL]),
        }
        m.put_bool(1, self.ok);
        m.text(2, &self.err);
        m.finish()
    }

    /// Decodes a body; the secret is moved into a box wiped on drop.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<KeyResult, cbor::Error> {
        let mut f = decode_fields(body, 3)?;
        let secret = f.secret(0)?;
        Ok(KeyResult {
            secret: (!secret.expose_secret().is_empty()).then_some(secret),
            ok: f.bool(1)?,
            err: f.text(2)?,
        })
    }
}

impl SandboxStatus {
    /// The body.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        m.put_text(0, &self.role);
        m.put_text(1, &self.mechanism);
        m.put_text(2, &self.mode);
        m.put_text(3, &self.reason);
        m.text(4, &self.partial);
        m.finish()
    }

    /// Decodes a body.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a body Go's decoder would refuse.
    pub fn decode(body: &[u8]) -> Result<SandboxStatus, cbor::Error> {
        let mut f = decode_fields(body, 5)?;
        Ok(SandboxStatus {
            role: f.text(0)?,
            mechanism: f.text(1)?,
            mode: f.text(2)?,
            reason: f.text(3)?,
            partial: f.text(4)?,
        })
    }
}

fn material_bytes(material: &Material) -> Zeroizing<Vec<u8>> {
    let (k1, k2) = material.keys();
    let mut m = MapWriter::new();
    m.plain(0, cbor::encode(&instance_value(&material.instance)));
    m.put_bool(1, material.initiator);
    put_slice(&mut m, 2, &material.handshake_hash);
    put_slice(&mut m, 3, &material.peer_static);
    m.put_secret(4, k1);
    m.put_secret(5, k2);
    m.finish()
}

impl Handoff {
    /// The CBOR encoding, wiped on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let material = material_bytes(&self.material);
        let mut m = MapWriter::new();
        m.put_encoded_secret(0, &material);
        m.put_int(1, self.rtt_hint);
        m.put_bool(2, self.framed);
        m.finish()
    }

    /// Decodes the CBOR encoding; the keys go straight into the material's
    /// wiped boxes.
    ///
    /// # Errors
    ///
    /// Returns the CBOR error for a malformed hand-off.
    pub fn decode(bytes: &[u8]) -> Result<Handoff, cbor::Error> {
        let mut f = decode_fields(bytes, 3)?;
        let Some(mut m) = f.map(0, 6)? else {
            return Err(wrong("material", "map"));
        };
        let instance = decode_instance(m.take(0))?;
        let initiator = m.bool(1)?;
        let handshake_hash = m.bytes(2)?;
        let peer_static = m.bytes(3)?;
        let k1 = m.secret(4)?;
        let k2 = m.secret(5)?;
        let material = Material::new(
            instance,
            initiator,
            handshake_hash,
            peer_static,
            k1.expose_secret(),
            k2.expose_secret(),
        )
        .map_err(|_| wrong("material keys", "32 bytes"))?;
        Ok(Handoff {
            material,
            rtt_hint: f.int(1)?,
            framed: f.bool(2)?,
        })
    }
}

/// Writes a u32be-length-prefixed CBOR hand-off; the relay's bytes follow
/// it on the same socket.
///
/// # Errors
///
/// Returns the socket's error, or `InvalidData` for a hand-off over
/// [`HANDOFF_MAX`].
pub fn write_handoff(w: &mut impl Write, handoff: &Handoff) -> io::Result<()> {
    let body = handoff.encode();
    if body.len() > HANDOFF_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("privsep: handoff of {} bytes", body.len()),
        ));
    }
    let length =
        u32::try_from(body.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    w.write_all(&length.to_be_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Reads exactly the hand-off off the raw socket, leaving the relay bytes
/// for the relay: it must not buffer past the message.
///
/// # Errors
///
/// Returns the socket's error, or `InvalidData` for a bad length or body.
pub fn read_handoff(r: &mut impl Read) -> io::Result<Handoff> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    if n == 0 || n > HANDOFF_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("privsep: handoff length {n}"),
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut body)?;
    Handoff::decode(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

//! The agent protocol's messages (spec section 12): `u32be length || CBOR`,
//! requests `{0: op, ...}` and responses `{0: ok, 1: err, 2: secret, 3:
//! identities}`.
//!
//! Encoding is deterministic and omits empty fields, as Go's
//! `CoreDetEncOptions` with `omitempty` does, so both implementations put
//! the same bytes on the socket. Decoding is as strict as Go's agent
//! decoder: unknown fields, duplicate keys, indefinite lengths and tags are
//! refused, and at most 8 levels, 64 map pairs and 256 array elements are
//! read.
//!
//! A request may carry a private key or a passphrase and a response a
//! shared secret. Those are written straight into a buffer allocated once
//! at its final size and wiped on drop, decoded into a [`SecretSlice`],
//! and the rest of a decoded message is wiped when it is dropped.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{self, Limits, Value};

/// The largest request or response: room for a list reply carrying about
/// twenty Classic McEliece public keys.
pub const MAX_MESSAGE: usize = 32 << 20;
/// The first buffer a message body is read into; it doubles as bytes
/// arrive, up to the announced length, so a length prefix alone pins no
/// memory.
const READ_CHUNK: usize = 64 << 10;

/// The decoder bounds of Go's agent (`MaxNestedLevels`, `MaxArrayElements`,
/// `MaxMapPairs`).
const LIMITS: Limits = Limits {
    max_depth: 8,
    max_array_len: 256,
    max_map_pairs: 64,
};

const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const TRUE: u8 = 0xf5;
const FALSE: u8 = 0xf4;

/// Operation codes.
mod op {
    pub const LIST: u8 = 1;
    pub const ADD: u8 = 2;
    pub const REMOVE: u8 = 3;
    pub const REMOVE_ALL: u8 = 4;
    pub const LOCK: u8 = 5;
    pub const UNLOCK: u8 = 6;
    pub const DH: u8 = 7;
    pub const DECAPSULATE: u8 = 8;
}

/// Request field keys.
mod req {
    pub const OP: u64 = 0;
    pub const FINGERPRINT: u64 = 1;
    pub const SCHEME: u64 = 2;
    pub const KIND: u64 = 3;
    pub const COMMENT: u64 = 4;
    pub const PRIVATE: u64 = 5;
    pub const PEER: u64 = 6;
    pub const CIPHERTEXT: u64 = 7;
    pub const DEST: u64 = 8;
    pub const BINDING: u64 = 9;
    pub const CONSTRAINTS: u64 = 10;
    pub const PASSPHRASE: u64 = 11;
    pub const COUNT: u64 = 12;
}

/// Response field keys.
mod resp {
    pub const OK: u64 = 0;
    pub const ERR: u64 = 1;
    pub const SECRET: u64 = 2;
    pub const IDENTITIES: u64 = 3;
    pub const COUNT: u64 = 4;
}

/// Why a message could not be read or decoded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A length prefix of zero or over [`MAX_MESSAGE`].
    #[error("agent: message length {0}")]
    Length(usize),
    /// The body is not a valid message.
    #[error("agent: {0}")]
    Cbor(#[from] cbor::Error),
    /// Reading or writing the socket failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The session binding every DH and decapsulate request carries (PLAN
/// D4): the protocol instance hash (BLAKE2b-256 of the canonical protocol
/// string, the Noise prologue's first half), the peer's static public key,
/// and the handshake hash so far. The agent logs it and may enforce
/// destination constraints from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding {
    /// BLAKE2b-256 of the canonical protocol string.
    pub protocol_hash: Vec<u8>,
    /// The peer's static public key, when known.
    pub peer_static: Vec<u8>,
    /// The handshake hash so far; empty when not available.
    pub handshake_hash: Vec<u8>,
}

/// How a stored key may be used, as ssh-add's constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Constraints {
    /// The allowed destinations: a dialed `host:port` or a canonical
    /// protocol string (matched against [`Binding::protocol_hash`]). Empty
    /// allows any.
    pub hosts: Vec<String>,
    /// Prompt on the agent's controlling terminal before each use; with no
    /// terminal the use is refused.
    pub confirm: bool,
    /// Remove the key this long after it is added; 0 keeps it.
    pub lifetime_seconds: u32,
}

/// One stored key in a list reply; never the private half.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The key's fingerprint (spec section 7).
    pub fingerprint: String,
    /// The canonical hpqc scheme name.
    pub scheme: String,
    /// `nike` or `kem`.
    pub kind: String,
    /// The key file's comment.
    pub comment: String,
    /// The public key bytes.
    pub public: Vec<u8>,
}

/// One agent request.
#[derive(Debug)]
pub enum Request {
    /// List the identities.
    List,
    /// Store a decrypted key.
    Add {
        /// `nike` or `kem`.
        kind: String,
        /// The hpqc scheme name.
        scheme: String,
        /// The key file's comment.
        comment: String,
        /// The raw NIKE private key or the KEM seed.
        private: SecretSlice<u8>,
        /// How the key may be used.
        constraints: Constraints,
    },
    /// Remove one identity.
    Remove {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// Remove every identity.
    RemoveAll,
    /// Lock the agent.
    Lock {
        /// The lock passphrase.
        passphrase: SecretSlice<u8>,
    },
    /// Unlock the agent.
    Unlock {
        /// The lock passphrase.
        passphrase: SecretSlice<u8>,
    },
    /// A NIKE agreement with a stored key.
    Dh {
        /// The key's fingerprint.
        fingerprint: String,
        /// The peer's public key.
        peer: Vec<u8>,
        /// The dialed `host:port`.
        dest: String,
        /// The session binding.
        binding: Binding,
    },
    /// A KEM decapsulation with a stored key.
    Decapsulate {
        /// The key's fingerprint.
        fingerprint: String,
        /// The ciphertext.
        ciphertext: Vec<u8>,
        /// The dialed `host:port`.
        dest: String,
        /// The session binding.
        binding: Binding,
    },
    /// An operation code this implementation does not know; answered with
    /// an error, as Go does.
    Unknown(u8),
}

/// One agent reply. A reply never carries private key material; `secret`
/// is a DH or decapsulation output.
#[derive(Default)]
pub struct Response {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// The error when it did not.
    pub err: String,
    /// The shared secret of a DH or decapsulation.
    pub secret: Option<SecretSlice<u8>>,
    /// The identities of a list.
    pub identities: Vec<IdentityInfo>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("ok", &self.ok)
            .field("err", &self.err)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("identities", &self.identities)
            .finish()
    }
}

impl Response {
    /// A successful reply with nothing in it.
    #[must_use]
    pub fn ok() -> Response {
        Response {
            ok: true,
            ..Response::default()
        }
    }

    /// A failed reply.
    #[must_use]
    pub fn error(message: impl Into<String>) -> Response {
        Response {
            ok: false,
            err: message.into(),
            ..Response::default()
        }
    }
}

// --- Encoding -------------------------------------------------------------

/// One map value already encoded, or secret bytes to be written as a byte
/// string straight into the output.
enum Part<'a> {
    Plain(Vec<u8>),
    Secret(&'a [u8]),
}

/// Builds a map with small integer keys in ascending order, which is the
/// deterministic order for keys below 24 (one-byte encodings). Empty
/// values are left out by the callers, as `omitempty` does.
struct MapWriter<'a> {
    parts: Vec<(u64, Part<'a>)>,
}

impl<'a> MapWriter<'a> {
    fn new() -> MapWriter<'a> {
        MapWriter { parts: Vec::new() }
    }

    fn plain(&mut self, key: u64, encoded: Vec<u8>) {
        self.parts.push((key, Part::Plain(encoded)));
    }

    fn uint(&mut self, key: u64, value: u64) {
        if value != 0 {
            self.plain(key, cbor::encode(&Value::Integer(i128::from(value))));
        }
    }

    fn text(&mut self, key: u64, value: &str) {
        if !value.is_empty() {
            self.plain(key, encode_text(value));
        }
    }

    fn bytes(&mut self, key: u64, value: &[u8]) {
        if !value.is_empty() {
            self.plain(key, encode_bytes(value));
        }
    }

    fn secret(&mut self, key: u64, value: &'a [u8]) {
        if !value.is_empty() {
            self.parts.push((key, Part::Secret(value)));
        }
    }

    fn bool(&mut self, key: u64, value: bool) {
        if value {
            self.plain(key, vec![TRUE]);
        }
    }

    /// A nested map, left out if it has no fields.
    fn map(&mut self, key: u64, map: MapWriter<'_>) {
        if !map.parts.is_empty() {
            self.plain(key, map.finish().to_vec());
        }
    }

    /// The encoding, in one allocation of exactly its size.
    fn finish(self) -> Zeroizing<Vec<u8>> {
        let mut head = Vec::new();
        cbor::write_head(&mut head, MAJOR_MAP, self.parts.len() as u64);
        let size = head.len()
            + self
                .parts
                .iter()
                .map(|(key, part)| {
                    key_len(*key)
                        + match part {
                            Part::Plain(b) => b.len(),
                            Part::Secret(s) => head_len(s.len()) + s.len(),
                        }
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(&head);
        for (key, part) in &self.parts {
            cbor::write_head(&mut out, 0, *key);
            match part {
                Part::Plain(b) => out.extend_from_slice(b),
                Part::Secret(s) => {
                    cbor::write_head(&mut out, MAJOR_BYTES, s.len() as u64);
                    out.extend_from_slice(s);
                }
            }
        }
        out
    }
}

fn head_len(argument: usize) -> usize {
    match argument {
        0..24 => 1,
        24..0x100 => 2,
        0x100..0x1_0000 => 3,
        0x1_0000..0x1_0000_0000 => 5,
        _ => 9,
    }
}

fn key_len(key: u64) -> usize {
    usize::try_from(key).map_or(9, head_len)
}

fn encode_text(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(head_len(value.len()) + value.len());
    cbor::write_head(&mut out, MAJOR_TEXT, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
    out
}

fn encode_bytes(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head_len(value.len()) + value.len());
    cbor::write_head(&mut out, MAJOR_BYTES, value.len() as u64);
    out.extend_from_slice(value);
    out
}

fn binding_map(binding: &Binding) -> MapWriter<'_> {
    let mut m = MapWriter::new();
    m.bytes(0, &binding.protocol_hash);
    m.bytes(1, &binding.peer_static);
    m.bytes(2, &binding.handshake_hash);
    m
}

fn constraints_map(constraints: &Constraints) -> MapWriter<'_> {
    let mut m = MapWriter::new();
    if !constraints.hosts.is_empty() {
        let mut hosts = Vec::new();
        cbor::write_head(&mut hosts, MAJOR_ARRAY, constraints.hosts.len() as u64);
        for host in &constraints.hosts {
            hosts.extend(encode_text(host));
        }
        m.plain(0, hosts);
    }
    m.bool(1, constraints.confirm);
    m.uint(2, u64::from(constraints.lifetime_seconds));
    m
}

fn identity_map(id: &IdentityInfo) -> Vec<u8> {
    // Only the comment is omitempty in Go's IdentityInfo.
    let mut m = MapWriter::new();
    m.plain(0, encode_text(&id.fingerprint));
    m.plain(1, encode_text(&id.scheme));
    m.plain(2, encode_text(&id.kind));
    m.text(3, &id.comment);
    m.plain(4, encode_bytes(&id.public));
    m.finish().to_vec()
}

impl Request {
    /// The operation code.
    #[must_use]
    pub fn op(&self) -> u8 {
        match self {
            Request::List => op::LIST,
            Request::Add { .. } => op::ADD,
            Request::Remove { .. } => op::REMOVE,
            Request::RemoveAll => op::REMOVE_ALL,
            Request::Lock { .. } => op::LOCK,
            Request::Unlock { .. } => op::UNLOCK,
            Request::Dh { .. } => op::DH,
            Request::Decapsulate { .. } => op::DECAPSULATE,
            Request::Unknown(op) => *op,
        }
    }

    /// The deterministic CBOR encoding, wiped on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        // Op is not omitempty in Go: an op of 0 is still written.
        m.plain(
            req::OP,
            cbor::encode(&Value::Integer(i128::from(self.op()))),
        );
        match self {
            Request::List | Request::RemoveAll | Request::Unknown(_) => {}
            Request::Add {
                kind,
                scheme,
                comment,
                private,
                constraints,
            } => {
                m.text(req::SCHEME, scheme);
                m.text(req::KIND, kind);
                m.text(req::COMMENT, comment);
                m.secret(req::PRIVATE, private.expose_secret());
                m.map(req::CONSTRAINTS, constraints_map(constraints));
            }
            Request::Remove { fingerprint } => m.text(req::FINGERPRINT, fingerprint),
            Request::Lock { passphrase } | Request::Unlock { passphrase } => {
                m.secret(req::PASSPHRASE, passphrase.expose_secret());
            }
            Request::Dh {
                fingerprint,
                peer,
                dest,
                binding,
            } => {
                m.text(req::FINGERPRINT, fingerprint);
                m.bytes(req::PEER, peer);
                m.text(req::DEST, dest);
                m.map(req::BINDING, binding_map(binding));
            }
            Request::Decapsulate {
                fingerprint,
                ciphertext,
                dest,
                binding,
            } => {
                m.text(req::FINGERPRINT, fingerprint);
                m.bytes(req::CIPHERTEXT, ciphertext);
                m.text(req::DEST, dest);
                m.map(req::BINDING, binding_map(binding));
            }
        }
        m.finish()
    }

    /// Decodes a request. Every field is accepted with every operation, as
    /// Go's decoder does; the fields the operation does not use are
    /// dropped (and wiped).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cbor`] for input Go's agent would refuse to decode.
    pub fn decode(bytes: &[u8]) -> Result<Request, Error> {
        let mut f = Fields::decode(bytes, req::COUNT)?;
        let op = f.u8(req::OP)?;
        let fingerprint = f.text(req::FINGERPRINT)?;
        let scheme = f.text(req::SCHEME)?;
        let kind = f.text(req::KIND)?;
        let comment = f.text(req::COMMENT)?;
        let private = f.secret(req::PRIVATE)?;
        let peer = f.bytes(req::PEER)?;
        let ciphertext = f.bytes(req::CIPHERTEXT)?;
        let dest = f.text(req::DEST)?;
        let binding = decode_binding(f.map(req::BINDING, 3)?)?;
        let constraints = decode_constraints(f.map(req::CONSTRAINTS, 3)?)?;
        let passphrase = f.secret(req::PASSPHRASE)?;
        Ok(match op {
            op::LIST => Request::List,
            op::ADD => Request::Add {
                kind,
                scheme,
                comment,
                private,
                constraints,
            },
            op::REMOVE => Request::Remove { fingerprint },
            op::REMOVE_ALL => Request::RemoveAll,
            op::LOCK => Request::Lock { passphrase },
            op::UNLOCK => Request::Unlock { passphrase },
            op::DH => Request::Dh {
                fingerprint,
                peer,
                dest,
                binding,
            },
            op::DECAPSULATE => Request::Decapsulate {
                fingerprint,
                ciphertext,
                dest,
                binding,
            },
            other => Request::Unknown(other),
        })
    }
}

impl Response {
    /// The deterministic CBOR encoding, wiped on drop.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut m = MapWriter::new();
        // OK is not omitempty in Go.
        m.plain(resp::OK, vec![if self.ok { TRUE } else { FALSE }]);
        m.text(resp::ERR, &self.err);
        if let Some(secret) = &self.secret {
            m.secret(resp::SECRET, secret.expose_secret());
        }
        if !self.identities.is_empty() {
            let mut ids = Vec::new();
            cbor::write_head(&mut ids, MAJOR_ARRAY, self.identities.len() as u64);
            for id in &self.identities {
                ids.extend(identity_map(id));
            }
            m.plain(resp::IDENTITIES, ids);
        }
        m.finish()
    }

    /// Decodes a response.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cbor`] for input Go's client would refuse to
    /// decode.
    pub fn decode(bytes: &[u8]) -> Result<Response, Error> {
        let mut f = Fields::decode(bytes, resp::COUNT)?;
        let ok = f.bool(resp::OK)?;
        let err = f.text(resp::ERR)?;
        let secret = f.secret(resp::SECRET)?;
        let secret = (!secret.expose_secret().is_empty()).then_some(secret);
        let mut identities = Vec::new();
        for item in f.array(resp::IDENTITIES)? {
            let mut id = Fields::new(item, 5, "identity")?;
            identities.push(IdentityInfo {
                fingerprint: id.text(0)?,
                scheme: id.text(1)?,
                kind: id.text(2)?,
                comment: id.text(3)?,
                public: id.bytes(4)?,
            });
        }
        Ok(Response {
            ok,
            err,
            secret,
            identities,
        })
    }
}

fn decode_binding(f: Option<Fields>) -> Result<Binding, Error> {
    let Some(mut f) = f else {
        return Ok(Binding::default());
    };
    Ok(Binding {
        protocol_hash: f.bytes(0)?,
        peer_static: f.bytes(1)?,
        handshake_hash: f.bytes(2)?,
    })
}

fn decode_constraints(f: Option<Fields>) -> Result<Constraints, Error> {
    let Some(mut f) = f else {
        return Ok(Constraints::default());
    };
    let mut hosts = Vec::new();
    for item in f.array(0)? {
        match item {
            Value::Text(host) => hosts.push(host),
            _ => return Err(wrong("0", "text").into()),
        }
    }
    Ok(Constraints {
        hosts,
        confirm: f.bool(1)?,
        lifetime_seconds: f.u32(2)?,
    })
}

// --- Decoding -------------------------------------------------------------

/// The fields of a decoded map with small integer keys, taken one by one.
/// Whatever is left, and every value taken out of it by a type check that
/// failed, is wiped on drop.
struct Fields {
    fields: BTreeMap<u64, Value>,
    name: &'static str,
}

impl Drop for Fields {
    fn drop(&mut self) {
        for value in self.fields.values_mut() {
            wipe(value);
        }
    }
}

/// Zeroes every byte and text string in a value.
fn wipe(value: &mut Value) {
    match value {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(t) => t.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(pairs) => pairs.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        Value::Integer(_) | Value::Bool(_) | Value::Null => {}
    }
}

/// A value wiped on drop unless taken.
struct Wiped(Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wrong(field: &str, expected: &'static str) -> cbor::Error {
    cbor::Error::WrongType {
        field: field.to_string(),
        expected,
    }
}

impl Fields {
    fn decode(bytes: &[u8], key_count: u64) -> Result<Fields, Error> {
        let value = cbor::decode(bytes, &LIMITS)?;
        Fields::new(value, key_count, "message")
    }

    /// Views a map whose keys are all integers below `key_count`; a null
    /// is an empty map.
    fn new(value: Value, key_count: u64, name: &'static str) -> Result<Fields, Error> {
        // On an error return the whole value is wiped as it drops.
        let mut value = Wiped(value);
        let index = |key: &Value| match key {
            Value::Integer(k) => u64::try_from(*k).ok().filter(|k| *k < key_count),
            _ => None,
        };
        let pairs = match &mut value.0 {
            Value::Map(pairs) => {
                if let Some((key, _)) = pairs.iter().find(|(k, _)| index(k).is_none()) {
                    let shown = match key {
                        Value::Integer(k) => k.to_string(),
                        _ => "a non-integer key".to_string(),
                    };
                    return Err(cbor::Error::UnknownField(format!("{shown} in {name}")).into());
                }
                std::mem::take(pairs)
            }
            Value::Null => Vec::new(),
            _ => return Err(wrong(name, "map").into()),
        };
        let mut fields = Fields {
            fields: BTreeMap::new(),
            name,
        };
        for (key, val) in pairs {
            if let Some(i) = index(&key) {
                fields.fields.insert(i, val);
            }
        }
        Ok(fields)
    }

    fn take(&mut self, key: u64) -> Option<Value> {
        match self.fields.remove(&key) {
            None | Some(Value::Null) => None,
            Some(value) => Some(value),
        }
    }

    fn field(&self, key: u64) -> String {
        format!("{} {key}", self.name)
    }

    fn uint(&mut self, key: u64, max: u64) -> Result<u64, Error> {
        match self.take(key) {
            None => Ok(0),
            Some(Value::Integer(n)) => u64::try_from(n)
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(|| cbor::Error::OutOfRange(self.field(key)).into()),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "unsigned integer").into())
            }
        }
    }

    fn u8(&mut self, key: u64) -> Result<u8, Error> {
        let n = self.uint(key, u64::from(u8::MAX))?;
        u8::try_from(n).map_err(|_| cbor::Error::OutOfRange(self.field(key)).into())
    }

    fn u32(&mut self, key: u64) -> Result<u32, Error> {
        let n = self.uint(key, u64::from(u32::MAX))?;
        u32::try_from(n).map_err(|_| cbor::Error::OutOfRange(self.field(key)).into())
    }

    fn bool(&mut self, key: u64) -> Result<bool, Error> {
        match self.take(key) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(b),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "bool").into())
            }
        }
    }

    fn text(&mut self, key: u64) -> Result<String, Error> {
        match self.take(key) {
            None => Ok(String::new()),
            Some(Value::Text(t)) => Ok(t),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "text").into())
            }
        }
    }

    fn bytes(&mut self, key: u64) -> Result<Vec<u8>, Error> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Value::Bytes(b)) => Ok(b),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "bytes").into())
            }
        }
    }

    /// A byte string moved, without a copy, into a box wiped on drop.
    fn secret(&mut self, key: u64) -> Result<SecretSlice<u8>, Error> {
        let mut bytes = self.bytes(key)?;
        // The decoder allocates byte strings exactly, so boxing does not
        // reallocate; should it not have, the bytes are copied to an exact
        // allocation and the original wiped, rather than left behind by a
        // reallocation.
        if bytes.capacity() != bytes.len() {
            let exact = bytes.to_vec();
            bytes.zeroize();
            bytes = exact;
        }
        Ok(SecretSlice::from(bytes))
    }

    fn map(&mut self, key: u64, key_count: u64) -> Result<Option<Fields>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(value @ Value::Map(_)) => Ok(Some(Fields::new(value, key_count, "map")?)),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "map").into())
            }
        }
    }

    fn array(&mut self, key: u64) -> Result<Vec<Value>, Error> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => Ok(items),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "array").into())
            }
        }
    }
}

// --- Framing --------------------------------------------------------------

/// Writes one length-prefixed message.
///
/// # Errors
///
/// Returns [`Error::Length`] for a body over [`MAX_MESSAGE`], or the write
/// error.
pub fn write_message(w: &mut impl Write, body: &[u8]) -> Result<(), Error> {
    if body.is_empty() || body.len() > MAX_MESSAGE {
        return Err(Error::Length(body.len()));
    }
    let len = u32::try_from(body.len()).map_err(|_| Error::Length(body.len()))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// Reads one length-prefixed message body. The buffer grows with the
/// bytes that actually arrive, and every buffer it outgrows is wiped, since
/// a request may carry a private key or a passphrase.
///
/// # Errors
///
/// Returns [`Error::Length`] for a length of zero or over [`MAX_MESSAGE`],
/// or the read error (`UnexpectedEof` for a stream that ends early).
pub fn read_message(r: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut head = [0; 4];
    r.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    if n == 0 || n > MAX_MESSAGE {
        return Err(Error::Length(n));
    }
    let mut body = Zeroizing::new(Vec::with_capacity(n.min(READ_CHUNK)));
    while body.len() < n {
        if body.len() == body.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(n.min(2 * body.capacity())));
            grown.extend_from_slice(&body);
            body = grown;
        }
        // Within capacity, so resizing does not reallocate.
        let start = body.len();
        let end = body.capacity().min(n);
        body.resize(end, 0);
        match r.read(&mut body[start..end]) {
            Ok(0) => {
                body.truncate(start);
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            Ok(got) => body.truncate(start + got),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => body.truncate(start),
            Err(e) => {
                body.truncate(start);
                return Err(e.into());
            }
        }
    }
    Ok(body)
}

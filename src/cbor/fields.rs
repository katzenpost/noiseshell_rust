//! Maps with small integer keys, as Go's `keyasint` structs encode them,
//! for messages that may carry secrets: [`MapWriter`] writes secret byte
//! strings straight into one output buffer that is wiped on drop, and
//! [`Fields`] reads a decoded map field by field, wiping whatever is not
//! taken. The agent protocol and the server's role protocol use them.

use std::collections::BTreeMap;

use secrecy::SecretSlice;
use zeroize::{Zeroize, Zeroizing};

use super::{Error, Limits, Value, write_head};

const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_MAP: u8 = 5;
const TRUE: u8 = 0xf5;
const FALSE: u8 = 0xf4;
const NULL: u8 = 0xf6;

/// One map value already encoded, or secret bytes to be written as a byte
/// string straight into the output.
enum Part<'a> {
    Plain(Vec<u8>),
    Secret(&'a [u8]),
    /// An item already encoded that holds secrets, copied as is.
    EncodedSecret(&'a [u8]),
}

/// Builds a map with small integer keys, written in ascending key order,
/// which is the deterministic order for keys below 24 (one-byte
/// encodings). The plain setters leave empty values out, as Go's
/// `omitempty` does; the `put_` setters always write the field, as a Go
/// field without `omitempty` is.
pub(crate) struct MapWriter<'a> {
    parts: Vec<(u64, Part<'a>)>,
}

impl<'a> MapWriter<'a> {
    pub(crate) fn new() -> MapWriter<'a> {
        MapWriter { parts: Vec::new() }
    }

    /// A value given as its encoding.
    pub(crate) fn plain(&mut self, key: u64, encoded: Vec<u8>) {
        self.parts.push((key, Part::Plain(encoded)));
    }

    pub(crate) fn uint(&mut self, key: u64, value: u64) {
        if value != 0 {
            self.put_uint(key, value);
        }
    }

    pub(crate) fn text(&mut self, key: u64, value: &str) {
        if !value.is_empty() {
            self.put_text(key, value);
        }
    }

    pub(crate) fn bytes(&mut self, key: u64, value: &[u8]) {
        if !value.is_empty() {
            self.put_bytes(key, value);
        }
    }

    pub(crate) fn secret(&mut self, key: u64, value: &'a [u8]) {
        if !value.is_empty() {
            self.put_secret(key, value);
        }
    }

    pub(crate) fn bool(&mut self, key: u64, value: bool) {
        if value {
            self.put_bool(key, true);
        }
    }

    /// A nested map, left out if it has no fields.
    pub(crate) fn map(&mut self, key: u64, map: MapWriter<'_>) {
        if !map.parts.is_empty() {
            self.plain(key, map.finish().to_vec());
        }
    }

    pub(crate) fn put_uint(&mut self, key: u64, value: u64) {
        self.plain(key, super::encode(&Value::Integer(i128::from(value))));
    }

    pub(crate) fn put_int(&mut self, key: u64, value: i64) {
        self.plain(key, super::encode(&Value::Integer(i128::from(value))));
    }

    pub(crate) fn put_text(&mut self, key: u64, value: &str) {
        self.plain(key, encode_text(value));
    }

    pub(crate) fn put_bytes(&mut self, key: u64, value: &[u8]) {
        self.plain(key, encode_bytes(value));
    }

    /// A byte string, or null for none: how Go writes a nil `[]byte`
    /// field without `omitempty`.
    pub(crate) fn put_nullable_bytes(&mut self, key: u64, value: Option<&[u8]>) {
        match value {
            Some(b) => self.put_bytes(key, b),
            None => self.plain(key, vec![NULL]),
        }
    }

    pub(crate) fn put_secret(&mut self, key: u64, value: &'a [u8]) {
        self.parts.push((key, Part::Secret(value)));
    }

    /// A value given as its encoding, which holds secrets: it is copied
    /// straight into the output, never into a buffer of its own.
    pub(crate) fn put_encoded_secret(&mut self, key: u64, encoded: &'a [u8]) {
        self.parts.push((key, Part::EncodedSecret(encoded)));
    }

    pub(crate) fn put_bool(&mut self, key: u64, value: bool) {
        self.plain(key, vec![if value { TRUE } else { FALSE }]);
    }

    /// The encoding, in one allocation of exactly its size.
    pub(crate) fn finish(mut self) -> Zeroizing<Vec<u8>> {
        self.parts.sort_by_key(|(key, _)| *key);
        let mut head = Vec::new();
        write_head(&mut head, MAJOR_MAP, self.parts.len() as u64);
        let size = head.len()
            + self
                .parts
                .iter()
                .map(|(key, part)| {
                    key_len(*key)
                        + match part {
                            Part::Plain(b) => b.len(),
                            Part::EncodedSecret(b) => b.len(),
                            Part::Secret(s) => head_len(s.len()) + s.len(),
                        }
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(&head);
        for (key, part) in &self.parts {
            write_head(&mut out, 0, *key);
            match part {
                Part::Plain(b) => out.extend_from_slice(b),
                Part::EncodedSecret(b) => out.extend_from_slice(b),
                Part::Secret(s) => {
                    write_head(&mut out, MAJOR_BYTES, s.len() as u64);
                    out.extend_from_slice(s);
                }
            }
        }
        out
    }
}

/// The encoded size of a head with this argument.
pub(crate) fn head_len(argument: usize) -> usize {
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

/// A text string's encoding.
pub(crate) fn encode_text(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(head_len(value.len()) + value.len());
    write_head(&mut out, MAJOR_TEXT, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
    out
}

/// A byte string's encoding.
pub(crate) fn encode_bytes(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head_len(value.len()) + value.len());
    write_head(&mut out, MAJOR_BYTES, value.len() as u64);
    out.extend_from_slice(value);
    out
}

/// The fields of a decoded map with small integer keys, taken one by one.
/// Whatever is left, and every value taken out of it by a type check that
/// failed, is wiped on drop. An absent or null field reads as its zero
/// value, as Go's decoder leaves it.
pub(crate) struct Fields {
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
pub(crate) fn wipe(value: &mut Value) {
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

pub(crate) fn wrong(field: &str, expected: &'static str) -> Error {
    Error::WrongType {
        field: field.to_string(),
        expected,
    }
}

impl Fields {
    /// Decodes `bytes` as one map whose keys are all integers below
    /// `key_count`.
    pub(crate) fn decode(bytes: &[u8], limits: &Limits, key_count: u64) -> Result<Fields, Error> {
        let value = super::decode(bytes, limits)?;
        Fields::new(value, key_count, "message")
    }

    /// Views a map whose keys are all integers below `key_count`; a null
    /// is an empty map.
    pub(crate) fn new(value: Value, key_count: u64, name: &'static str) -> Result<Fields, Error> {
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
                    return Err(Error::UnknownField(format!("{shown} in {name}")));
                }
                std::mem::take(pairs)
            }
            Value::Null => Vec::new(),
            _ => return Err(wrong(name, "map")),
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

    /// Takes a field as decoded; absent and null are none.
    pub(crate) fn take(&mut self, key: u64) -> Option<Value> {
        match self.fields.remove(&key) {
            None | Some(Value::Null) => None,
            Some(value) => Some(value),
        }
    }

    fn field(&self, key: u64) -> String {
        format!("{} {key}", self.name)
    }

    pub(crate) fn uint(&mut self, key: u64, max: u64) -> Result<u64, Error> {
        match self.take(key) {
            None => Ok(0),
            Some(Value::Integer(n)) => u64::try_from(n)
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(|| Error::OutOfRange(self.field(key))),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "unsigned integer"))
            }
        }
    }

    /// A signed integer field, as a Go `int` or `int64` reads it.
    pub(crate) fn int(&mut self, key: u64) -> Result<i64, Error> {
        match self.take(key) {
            None => Ok(0),
            Some(Value::Integer(n)) => {
                i64::try_from(n).map_err(|_| Error::OutOfRange(self.field(key)))
            }
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "integer"))
            }
        }
    }

    pub(crate) fn u8(&mut self, key: u64) -> Result<u8, Error> {
        let n = self.uint(key, u64::from(u8::MAX))?;
        u8::try_from(n).map_err(|_| Error::OutOfRange(self.field(key)))
    }

    pub(crate) fn u32(&mut self, key: u64) -> Result<u32, Error> {
        let n = self.uint(key, u64::from(u32::MAX))?;
        u32::try_from(n).map_err(|_| Error::OutOfRange(self.field(key)))
    }

    pub(crate) fn bool(&mut self, key: u64) -> Result<bool, Error> {
        match self.take(key) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(b),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "bool"))
            }
        }
    }

    pub(crate) fn text(&mut self, key: u64) -> Result<String, Error> {
        match self.take(key) {
            None => Ok(String::new()),
            Some(Value::Text(t)) => Ok(t),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "text"))
            }
        }
    }

    pub(crate) fn bytes(&mut self, key: u64) -> Result<Vec<u8>, Error> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Value::Bytes(b)) => Ok(b),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "bytes"))
            }
        }
    }

    /// A byte string moved, without a copy, into a box wiped on drop.
    pub(crate) fn secret(&mut self, key: u64) -> Result<SecretSlice<u8>, Error> {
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

    pub(crate) fn map(&mut self, key: u64, key_count: u64) -> Result<Option<Fields>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(value @ Value::Map(_)) => Ok(Some(Fields::new(value, key_count, "map")?)),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "map"))
            }
        }
    }

    pub(crate) fn array(&mut self, key: u64) -> Result<Vec<Value>, Error> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => Ok(items),
            Some(mut other) => {
                wipe(&mut other);
                Err(wrong(&self.field(key), "array"))
            }
        }
    }
}

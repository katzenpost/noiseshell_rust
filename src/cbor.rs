//! The CBOR subset noisesh uses, encoded deterministically and decoded
//! strictly (spec conventions).
//!
//! Output is RFC 8949 core deterministic encoding: shortest-form heads,
//! definite lengths, and map keys sorted by their encoded bytes, which is
//! what Go's `fxamacker/cbor` `CoreDetEncOptions` produces. Input is
//! rejected if it has indefinite lengths, tags, floats or simple values,
//! duplicate map keys, invalid UTF-8, trailing bytes, or exceeds the
//! [`Limits`]. minicbor tokenizes the input.
//!
//! Frames and key files read their maps through [`IntMap`] and [`TextMap`],
//! which reject unknown keys and treat an absent or null field as its zero
//! value, as Go's decoder does.

use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod fields;

use minicbor::Decoder;
use minicbor::data::Type;

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const FALSE: u8 = 0xf4;
const TRUE: u8 = 0xf5;
const NULL: u8 = 0xf6;
/// The additional information that says how many argument bytes follow the
/// head byte.
const FOLLOWS_1_BYTE: u8 = 24;
const FOLLOWS_2_BYTES: u8 = 25;
const FOLLOWS_4_BYTES: u8 = 26;
const FOLLOWS_8_BYTES: u8 = 27;

/// A decoded CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    /// An unsigned or negative integer (major types 0 and 1).
    Integer(i128),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A UTF-8 text string.
    Text(String),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
    /// An array.
    Array(Vec<Value>),
    /// A map, in the order its pairs were decoded or built.
    Map(Vec<(Value, Value)>),
}

/// Decoder bounds, after `fxamacker/cbor`'s `DecOptions`.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most nested arrays and maps; the outermost one is level 1.
    pub max_depth: usize,
    /// Most elements in one array.
    pub max_array_len: u64,
    /// Most pairs in one map.
    pub max_map_pairs: u64,
}

impl Limits {
    /// `fxamacker/cbor`'s defaults.
    pub const DEFAULT: Limits = Limits {
        max_depth: 32,
        max_array_len: 131_072,
        max_map_pairs: 131_072,
    };
}

/// Why CBOR input was rejected.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The input is not well-formed CBOR.
    #[error("cbor: malformed input: {0}")]
    Malformed(String),
    /// An indefinite-length string, array or map.
    #[error("cbor: indefinite-length items are not allowed")]
    Indefinite,
    /// A tag.
    #[error("cbor: tags are not allowed")]
    Tag,
    /// A float, `undefined` or another simple value.
    #[error("cbor: {0} items are not allowed")]
    Unsupported(String),
    /// A map key that appears twice.
    #[error("cbor: duplicate map key")]
    DuplicateKey,
    /// Bytes left after the top-level item.
    #[error("cbor: {0} bytes of trailing data")]
    TrailingBytes(usize),
    /// More nesting than [`Limits::max_depth`].
    #[error("cbor: nested deeper than {0} levels")]
    TooDeep(usize),
    /// An array or map longer than the limits allow.
    #[error("cbor: {0} has more than {1} elements")]
    TooLong(&'static str, u64),
    /// An item of the wrong type for a field.
    #[error("cbor: field {field}: expected {expected}")]
    WrongType {
        /// The field's key.
        field: String,
        /// The expected type.
        expected: &'static str,
    },
    /// An integer that does not fit its field.
    #[error("cbor: field {0}: integer out of range")]
    OutOfRange(String),
    /// A map key that the receiving type does not define.
    #[error("cbor: unknown field {0}")]
    UnknownField(String),
}

/// Encodes a value deterministically.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, value);
    out
}

/// Decodes exactly one value that fills `bytes`.
///
/// # Errors
///
/// Returns an [`Error`] for input that is malformed, not strict or over the
/// limits.
pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Value, Error> {
    let mut reader = Reader::new(bytes);
    let value = reader.value(limits)?;
    reader.finish()?;
    Ok(value)
}

/// Writes the head of an item: its major type and argument, shortest form
/// (in the head byte, or in 1, 2, 4 or 8 more bytes).
pub fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    let bytes = argument.to_be_bytes();
    match argument {
        0..24 => out.push(major | bytes[7]),
        24..0x100 => out.extend([major | FOLLOWS_1_BYTE, bytes[7]]),
        0x100..0x1_0000 => {
            out.push(major | FOLLOWS_2_BYTES);
            out.extend(&bytes[6..]);
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(major | FOLLOWS_4_BYTES);
            out.extend(&bytes[4..]);
        }
        _ => {
            out.push(major | FOLLOWS_8_BYTES);
            out.extend(bytes);
        }
    }
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Integer(n) => match u64::try_from(*n) {
            Ok(unsigned) => write_head(out, MAJOR_UNSIGNED, unsigned),
            Err(_) => write_head(out, MAJOR_NEGATIVE, negative_argument(*n)),
        },
        Value::Bytes(bytes) => {
            write_head(out, MAJOR_BYTES, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            write_head(out, MAJOR_TEXT, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Bool(b) => out.push(if *b { TRUE } else { FALSE }),
        Value::Null => out.push(NULL),
        Value::Array(items) => {
            write_head(out, MAJOR_ARRAY, items.len() as u64);
            for item in items {
                write_value(out, item);
            }
        }
        Value::Map(pairs) => {
            let mut encoded: Vec<(Vec<u8>, &Value)> =
                pairs.iter().map(|(k, v)| (encode(k), v)).collect();
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            write_head(out, MAJOR_MAP, encoded.len() as u64);
            for (key, value) in encoded {
                out.extend_from_slice(&key);
                write_value(out, value);
            }
        }
    }
}

/// The argument of a negative integer n, which CBOR encodes as -1 - n.
fn negative_argument(n: i128) -> u64 {
    u64::try_from(-1 - n).unwrap_or(u64::MAX)
}

/// A strict reader over a sequence of CBOR items.
pub struct Reader<'b> {
    decoder: Decoder<'b>,
    input_len: usize,
}

impl<'b> Reader<'b> {
    /// Starts reading at the beginning of `bytes`.
    #[must_use]
    pub fn new(bytes: &'b [u8]) -> Reader<'b> {
        Reader {
            decoder: Decoder::new(bytes),
            input_len: bytes.len(),
        }
    }

    /// The offset of the next item.
    #[must_use]
    pub fn position(&self) -> usize {
        self.decoder.position()
    }

    /// Reads the head of a definite-length array and returns its length.
    ///
    /// # Errors
    ///
    /// Fails if the next item is not a definite-length array of at most
    /// `max_len` elements.
    pub fn array_len(&mut self, max_len: u64) -> Result<u64, Error> {
        match self.decoder.datatype().map_err(malformed)? {
            Type::Array => {}
            Type::ArrayIndef => return Err(Error::Indefinite),
            other => {
                return Err(Error::Malformed(format!(
                    "expected an array, found {other}"
                )));
            }
        }
        let len = self
            .decoder
            .array()
            .map_err(malformed)?
            .ok_or(Error::Indefinite)?;
        if len > max_len {
            return Err(Error::TooLong("array", max_len));
        }
        Ok(len)
    }

    /// Reads one complete value.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] for input that is malformed, not strict or over
    /// the limits.
    pub fn value(&mut self, limits: &Limits) -> Result<Value, Error> {
        self.value_at(limits, 1)
    }

    /// Checks that the input has been read to its end.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TrailingBytes`] if anything is left.
    pub fn finish(&self) -> Result<(), Error> {
        match self.input_len - self.position() {
            0 => Ok(()),
            left => Err(Error::TrailingBytes(left)),
        }
    }

    fn value_at(&mut self, limits: &Limits, depth: usize) -> Result<Value, Error> {
        let d = &mut self.decoder;
        let value = match d.datatype().map_err(malformed)? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                Value::Integer(i128::from(d.u64().map_err(malformed)?))
            }
            Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
                Value::Integer(i128::from(d.int().map_err(malformed)?))
            }
            Type::Bytes => Value::Bytes(d.bytes().map_err(malformed)?.to_vec()),
            Type::String => Value::Text(d.str().map_err(malformed)?.to_string()),
            Type::Bool => Value::Bool(d.bool().map_err(malformed)?),
            Type::Null => {
                d.null().map_err(malformed)?;
                Value::Null
            }
            Type::Array => self.array_at(limits, depth)?,
            Type::Map => self.map_at(limits, depth)?,
            Type::BytesIndef | Type::StringIndef | Type::ArrayIndef | Type::MapIndef => {
                return Err(Error::Indefinite);
            }
            Type::Tag => return Err(Error::Tag),
            other => return Err(Error::Unsupported(other.to_string())),
        };
        Ok(value)
    }

    fn array_at(&mut self, limits: &Limits, depth: usize) -> Result<Value, Error> {
        check_depth(limits, depth)?;
        let len = self.array_len(limits.max_array_len)?;
        let mut items = Vec::new();
        for _ in 0..len {
            items.push(self.value_at(limits, depth + 1)?);
        }
        Ok(Value::Array(items))
    }

    fn map_at(&mut self, limits: &Limits, depth: usize) -> Result<Value, Error> {
        check_depth(limits, depth)?;
        let len = self
            .decoder
            .map()
            .map_err(malformed)?
            .ok_or(Error::Indefinite)?;
        if len > limits.max_map_pairs {
            return Err(Error::TooLong("map", limits.max_map_pairs));
        }
        let mut pairs = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..len {
            let key = self.value_at(limits, depth + 1)?;
            if !seen.insert(key.clone()) {
                return Err(Error::DuplicateKey);
            }
            let value = self.value_at(limits, depth + 1)?;
            pairs.push((key, value));
        }
        Ok(Value::Map(pairs))
    }
}

fn check_depth(limits: &Limits, depth: usize) -> Result<(), Error> {
    if depth > limits.max_depth {
        return Err(Error::TooDeep(limits.max_depth));
    }
    Ok(())
}

fn malformed(e: minicbor::decode::Error) -> Error {
    Error::Malformed(e.to_string())
}

/// A map with small unsigned integer keys, read field by field.
#[derive(Debug)]
pub struct IntMap {
    fields: BTreeMap<u64, Value>,
}

impl IntMap {
    /// Views `value` as a map whose keys are all below `key_count`.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not a map or has another key.
    pub fn new(value: Value, key_count: u64) -> Result<IntMap, Error> {
        let mut fields = BTreeMap::new();
        for (key, value) in into_pairs(value)? {
            let index = match &key {
                Value::Integer(k) => u64::try_from(*k).ok().filter(|k| *k < key_count),
                _ => None,
            };
            let Some(index) = index else {
                return Err(Error::UnknownField(format!("{key:?}")));
            };
            fields.insert(index, value);
        }
        Ok(IntMap { fields })
    }

    /// Builds a map for encoding from `(key, value)` pairs.
    #[must_use]
    pub fn build(pairs: Vec<(u64, Value)>) -> Value {
        Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (Value::Integer(i128::from(k)), v))
                .collect(),
        )
    }

    /// Takes a `u32` field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not an integer in range.
    pub fn u32(&mut self, key: u64) -> Result<u32, Error> {
        to_u32(&key.to_string(), self.fields.remove(&key))
    }

    /// Takes a `u64` field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not an integer in range.
    pub fn u64(&mut self, key: u64) -> Result<u64, Error> {
        to_u64(&key.to_string(), self.fields.remove(&key))
    }

    /// Takes a text field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not text.
    pub fn text(&mut self, key: u64) -> Result<String, Error> {
        to_text(&key.to_string(), self.fields.remove(&key))
    }

    /// Takes a byte string field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not a byte string.
    pub fn bytes(&mut self, key: u64) -> Result<Vec<u8>, Error> {
        to_bytes(&key.to_string(), self.fields.remove(&key))
    }

    /// Takes a boolean field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not a boolean.
    pub fn bool(&mut self, key: u64) -> Result<bool, Error> {
        to_bool(&key.to_string(), self.fields.remove(&key))
    }

    /// Takes a field as it was decoded, if present.
    #[must_use]
    pub fn take(&mut self, key: u64) -> Option<Value> {
        self.fields.remove(&key)
    }

    /// Takes a field of any type as its encoding; absent is empty.
    #[must_use]
    pub fn raw(&mut self, key: u64) -> Vec<u8> {
        self.fields
            .remove(&key)
            .map(|v| encode(&v))
            .unwrap_or_default()
    }
}

/// A map with text keys, read field by field.
#[derive(Debug)]
pub struct TextMap {
    fields: BTreeMap<String, Value>,
}

impl TextMap {
    /// Views `value` as a map whose keys are all in `known`.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not a map or has another key.
    pub fn new(value: Value, known: &[&str]) -> Result<TextMap, Error> {
        let mut fields = BTreeMap::new();
        for (key, value) in into_pairs(value)? {
            match key {
                Value::Text(k) if known.contains(&k.as_str()) => {
                    fields.insert(k, value);
                }
                other => return Err(Error::UnknownField(format!("{other:?}"))),
            }
        }
        Ok(TextMap { fields })
    }

    /// Builds a map for encoding from `(key, value)` pairs.
    #[must_use]
    pub fn build(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (Value::Text(k.to_string()), v))
                .collect(),
        )
    }

    /// Takes a `u32` field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not an integer in range.
    pub fn u32(&mut self, key: &str) -> Result<u32, Error> {
        to_u32(key, self.fields.remove(key))
    }

    /// Takes a `u64` field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not an integer in range.
    pub fn u64(&mut self, key: &str) -> Result<u64, Error> {
        to_u64(key, self.fields.remove(key))
    }

    /// Takes a text field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not text.
    pub fn text(&mut self, key: &str) -> Result<String, Error> {
        to_text(key, self.fields.remove(key))
    }

    /// Takes a byte string field.
    ///
    /// # Errors
    ///
    /// Fails if the field is not a byte string.
    pub fn bytes(&mut self, key: &str) -> Result<Vec<u8>, Error> {
        to_bytes(key, self.fields.remove(key))
    }

    /// Takes a field holding a nested map; absent or null is an empty map.
    #[must_use]
    pub fn value(&mut self, key: &str) -> Value {
        match self.fields.remove(key) {
            None | Some(Value::Null) => Value::Map(Vec::new()),
            Some(value) => value,
        }
    }
}

fn into_pairs(value: Value) -> Result<Vec<(Value, Value)>, Error> {
    match value {
        Value::Map(pairs) => Ok(pairs),
        _ => Err(Error::WrongType {
            field: "(top)".to_string(),
            expected: "map",
        }),
    }
}

fn wrong(field: &str, expected: &'static str) -> Error {
    Error::WrongType {
        field: field.to_string(),
        expected,
    }
}

fn to_u64(field: &str, value: Option<Value>) -> Result<u64, Error> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Integer(n)) => {
            u64::try_from(n).map_err(|_| Error::OutOfRange(field.to_string()))
        }
        Some(_) => Err(wrong(field, "unsigned integer")),
    }
}

fn to_u32(field: &str, value: Option<Value>) -> Result<u32, Error> {
    u32::try_from(to_u64(field, value)?).map_err(|_| Error::OutOfRange(field.to_string()))
}

fn to_text(field: &str, value: Option<Value>) -> Result<String, Error> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Text(text)) => Ok(text),
        Some(_) => Err(wrong(field, "text string")),
    }
}

fn to_bytes(field: &str, value: Option<Value>) -> Result<Vec<u8>, Error> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Bytes(bytes)) => Ok(bytes),
        Some(_) => Err(wrong(field, "byte string")),
    }
}

fn to_bool(field: &str, value: Option<Value>) -> Result<bool, Error> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(b),
        Some(_) => Err(wrong(field, "boolean")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &Value) -> String {
        encode(value).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn heads_are_shortest_form() {
        assert_eq!(hex(&Value::Integer(23)), "17");
        assert_eq!(hex(&Value::Integer(24)), "1818");
        assert_eq!(hex(&Value::Integer(256)), "190100");
        assert_eq!(hex(&Value::Integer(65536)), "1a00010000");
        assert_eq!(hex(&Value::Integer(1 << 40)), "1b0000010000000000");
        assert_eq!(hex(&Value::Integer(-1)), "20");
        assert_eq!(hex(&Value::Integer(-25)), "3818");
    }

    #[test]
    fn map_keys_sort_by_encoded_bytes() {
        let map = TextMap::build(vec![
            ("scheme", Value::Null),
            ("v", Value::Integer(1)),
            ("kdf", Value::Null),
            ("ct", Value::Null),
        ]);
        let encoded = encode(&map);
        let decoded = decode(&encoded, &Limits::DEFAULT).unwrap();
        let Value::Map(pairs) = decoded else { panic!() };
        let keys: Vec<Value> = pairs.into_iter().map(|(k, _)| k).collect();
        let texts: Vec<&str> = keys
            .iter()
            .map(|k| match k {
                Value::Text(t) => t.as_str(),
                _ => panic!(),
            })
            .collect();
        assert_eq!(texts, ["v", "ct", "kdf", "scheme"]);
    }

    #[test]
    fn decoding_is_strict() {
        let rejects = [
            "5f4100ff",     // indefinite byte string
            "9fff",         // indefinite array
            "c100",         // tag
            "f93c00",       // half float
            "f7",           // undefined
            "a2000000",     // duplicate key 0
            "a20000180000", // duplicate key 0, second in two-byte form
            "6",            // not even a byte
            "61",           // truncated text
            "0000",         // trailing data
        ];
        for h in rejects {
            let bytes: Vec<u8> = (0..h.len() / 2)
                .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            assert!(decode(&bytes, &Limits::DEFAULT).is_err(), "{h} accepted");
        }
    }

    #[test]
    fn fields_default_to_zero_and_reject_unknown_keys() {
        let mut map = IntMap::new(IntMap::build(vec![(1, Value::Null)]), 2).unwrap();
        assert_eq!(map.u32(0).unwrap(), 0);
        assert_eq!(map.text(1).unwrap(), "");
        assert!(IntMap::new(IntMap::build(vec![(2, Value::Null)]), 2).is_err());
        let mut map = IntMap::new(IntMap::build(vec![(0, Value::Integer(1 << 32))]), 1).unwrap();
        assert!(map.u32(0).is_err());
    }
}

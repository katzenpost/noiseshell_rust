//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::path::PathBuf;

pub mod filemode;

/// Reads a file under `testdata/`.
pub fn testdata(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Decodes hex, panicking on bad input.
pub fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// Looks a named vector up in a `[{"name": .., "hex": ..}]` list.
pub fn named_hex(list: &serde_json::Value, name: &str) -> Vec<u8> {
    let entry = list
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector named {name}"));
    hex(entry["hex"].as_str().unwrap())
}

use std::convert::Infallible;

use hpqc::rand_core::{TryCryptoRng, TryRng};
use noisesh::agent::{self, StaticKey};
use noisesh::keyfile::{Key, KeyKind};
use noisesh::protocol::{Instance, Protocol, Scheme};

/// An RNG that hands out exactly the given bytes, so a test vector records
/// every random byte a handshake side consumed.
pub struct FixedRng {
    bytes: Vec<u8>,
    position: usize,
}

impl FixedRng {
    /// An RNG over `bytes`; reading past them panics.
    pub fn new(bytes: Vec<u8>) -> FixedRng {
        FixedRng { bytes, position: 0 }
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.position + dst.len();
        assert!(end <= self.bytes.len(), "fixed RNG exhausted");
        dst.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

/// Parses and validates a protocol string.
pub fn protocol(protocol_string: &str) -> Protocol {
    Instance::parse("test", protocol_string)
        .unwrap()
        .validate()
        .unwrap()
}

/// The key kind a protocol's static keys have.
pub fn key_kind(protocol: &Protocol) -> KeyKind {
    match protocol.scheme {
        Scheme::Kem(_) => KeyKind::Kem,
        Scheme::Nike(_) => KeyKind::Nike,
    }
}

/// A fresh in-process static key for the protocol.
pub fn static_key(protocol: &Protocol) -> StaticKey {
    let key = Key::generate(key_kind(protocol), protocol.scheme_name()).unwrap();
    agent::soft_key(&key).unwrap()
}

/// The static key whose private part is `private`.
pub fn static_key_from(protocol: &Protocol, private: &[u8]) -> StaticKey {
    let key = Key::from_private(key_kind(protocol), protocol.scheme_name(), private).unwrap();
    agent::soft_key(&key).unwrap()
}

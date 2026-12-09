//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::path::PathBuf;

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

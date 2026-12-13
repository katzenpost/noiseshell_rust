//! The agent wire format against Go's encoder and decoder:
//! `testdata/agent_vectors.json`, written by
//! `interop/go/agentvectors/rust_vectors_test.go` in a noiseshell_go
//! checkout (see `testdata/README.md`).

mod common;

use noisesh::agent::wire::{Binding, Constraints, IdentityInfo, Request, Response};
use secrecy::SecretSlice;

const FP: &str = "BLAKE2b:UOc9CuxhvPMgUTRtNvTFAiSjFvCJs7loTPhPmr657tw";
const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";

/// Decode cases where this implementation is deliberately stricter than
/// Go (docs/README.md): Go's decoder takes a CBOR array of small integers
/// where a byte string belongs; Go's encoder never writes one.
const STRICTER: &[&str] = &["peer_as_array"];

/// `n` bytes counting up from `start`, as the Go generator makes them.
fn counting(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(i as u8)).collect()
}

fn secret(bytes: Vec<u8>) -> SecretSlice<u8> {
    SecretSlice::from(bytes)
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(&common::testdata("agent_vectors.json")).unwrap()
}

fn binding() -> Binding {
    Binding {
        protocol_hash: counting(0x10, 32),
        peer_static: counting(0x40, 32),
        handshake_hash: Vec::new(),
    }
}

fn add(kind: &str, scheme: &str, private: Vec<u8>, constraints: Constraints) -> Request {
    Request::Add {
        kind: kind.to_string(),
        scheme: scheme.to_string(),
        comment: String::new(),
        private: secret(private),
        constraints,
    }
}

fn request(name: &str) -> Request {
    match name {
        "list" => Request::List,
        "add" => add("nike", "x25519", counting(1, 32), Constraints::default()),
        "add_constrained" => Request::Add {
            kind: "kem".to_string(),
            scheme: "MLKEM768-X25519".to_string(),
            comment: "me@host".to_string(),
            private: secret(counting(1, 64)),
            constraints: Constraints {
                hosts: vec!["a.example:22".to_string(), XX.to_string()],
                confirm: true,
                lifetime_seconds: 3600,
            },
        },
        "add_confirm_only" => add(
            "nike",
            "x25519",
            counting(1, 32),
            Constraints {
                confirm: true,
                ..Constraints::default()
            },
        ),
        "add_longest_lifetime" => add(
            "nike",
            "x25519",
            counting(1, 32),
            Constraints {
                lifetime_seconds: u32::MAX,
                ..Constraints::default()
            },
        ),
        "remove" => Request::Remove {
            fingerprint: FP.to_string(),
        },
        "remove_all" => Request::RemoveAll,
        "lock" => Request::Lock {
            passphrase: secret(b"hunter2".to_vec()),
        },
        "unlock" => Request::Unlock {
            passphrase: secret(b"hunter2".to_vec()),
        },
        "dh" => Request::Dh {
            fingerprint: FP.to_string(),
            peer: counting(0x80, 32),
            dest: "h.example:22".to_string(),
            binding: Binding::default(),
        },
        "dh_bound" => Request::Dh {
            fingerprint: FP.to_string(),
            peer: counting(0x80, 32),
            dest: "h.example:22".to_string(),
            binding: binding(),
        },
        "dh_full_binding" => Request::Dh {
            fingerprint: FP.to_string(),
            peer: counting(0x80, 56),
            dest: String::new(),
            binding: Binding {
                protocol_hash: counting(0x10, 32),
                peer_static: counting(0x40, 56),
                handshake_hash: counting(0x70, 64),
            },
        },
        "decapsulate" => Request::Decapsulate {
            fingerprint: FP.to_string(),
            ciphertext: counting(0, 1120),
            dest: "[::1]:7447".to_string(),
            binding: binding(),
        },
        "decapsulate_large" => Request::Decapsulate {
            fingerprint: FP.to_string(),
            ciphertext: counting(0, 70000),
            dest: String::new(),
            binding: Binding::default(),
        },
        other => panic!("no Rust request for vector {other}"),
    }
}

fn response(name: &str) -> Response {
    match name {
        "ok" => Response::ok(),
        "error" => Response::error("agent: locked"),
        "failed_empty" => Response::default(),
        "secret" | "secret_64" => Response {
            ok: true,
            secret: Some(secret(counting(
                0x20,
                if name == "secret" { 32 } else { 64 },
            ))),
            ..Response::default()
        },
        "list" => Response {
            ok: true,
            identities: vec![
                IdentityInfo {
                    fingerprint: FP.to_string(),
                    scheme: "x25519".to_string(),
                    kind: "nike".to_string(),
                    comment: String::new(),
                    public: counting(0x30, 32),
                },
                IdentityInfo {
                    fingerprint: "BLAKE2b:other".to_string(),
                    scheme: "MLKEM768-X25519".to_string(),
                    kind: "kem".to_string(),
                    comment: "me@host".to_string(),
                    public: counting(0, 1216),
                },
            ],
            ..Response::default()
        },
        "list_empty_public" => Response {
            ok: true,
            identities: vec![IdentityInfo {
                fingerprint: FP.to_string(),
                scheme: "x25519".to_string(),
                kind: "nike".to_string(),
                comment: String::new(),
                public: Vec::new(),
            }],
            ..Response::default()
        },
        other => panic!("no Rust response for vector {other}"),
    }
}

fn each(list: &serde_json::Value) -> impl Iterator<Item = (&str, Vec<u8>)> {
    list.as_array().unwrap().iter().map(|v| {
        (
            v["name"].as_str().unwrap(),
            common::hex(v["hex"].as_str().unwrap()),
        )
    })
}

/// Every request encodes to Go's bytes, and Go's bytes decode and encode
/// back to themselves.
#[test]
fn requests_match_go() {
    let v = vectors();
    let mut count = 0;
    for (name, go) in each(&v["requests"]) {
        let rust = request(name);
        assert_eq!(hex::encode(&*rust.encode()), hex::encode(&go), "{name}");
        let decoded = Request::decode(&go).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.op(), rust.op(), "{name}");
        assert_eq!(*decoded.encode(), go, "{name}: re-encoded");
        count += 1;
    }
    assert_eq!(count, 14);
}

#[test]
fn responses_match_go() {
    let v = vectors();
    let mut count = 0;
    for (name, go) in each(&v["responses"]) {
        let rust = response(name);
        assert_eq!(hex::encode(&*rust.encode()), hex::encode(&go), "{name}");
        let decoded = Response::decode(&go).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.ok, rust.ok, "{name}");
        assert_eq!(decoded.err, rust.err, "{name}");
        assert_eq!(decoded.identities, rust.identities, "{name}");
        assert_eq!(*decoded.encode(), go, "{name}: re-encoded");
        count += 1;
    }
    assert_eq!(count, 7);
}

/// The decoder accepts exactly what Go's agent decoder accepts, but for
/// the documented stricter cases.
#[test]
fn decoder_agrees_with_go() {
    let v = vectors();
    let cases = v["decode"].as_array().unwrap();
    assert!(cases.len() > 30);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes = common::hex(case["hex"].as_str().unwrap());
        let go_accepts = case["accepted"].as_bool().unwrap();
        let rust = if case["response"].as_bool().unwrap() {
            Response::decode(&bytes).map(drop)
        } else {
            Request::decode(&bytes).map(drop)
        };
        if STRICTER.contains(&name) {
            assert!(go_accepts, "{name}: Go no longer accepts it");
            assert!(rust.is_err(), "{name}: accepted");
            continue;
        }
        assert_eq!(rust.is_ok(), go_accepts, "{name}: {rust:?}");
    }
}

/// An empty map is a request with op 0, which the agent answers as an
/// unknown operation, as Go does.
#[test]
fn empty_request_is_op_zero() {
    assert!(matches!(
        Request::decode(&[0xa0]).unwrap(),
        Request::Unknown(0)
    ));
}

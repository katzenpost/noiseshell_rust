//! The Go handshake transcripts (testdata/handshake.json), byte for byte:
//! messages, handshake hash, Split keys and per-stream keys.

mod common;

use common::FixedRng;
use noisesh::noise::{self, Handshake};
use secrecy::ExposeSecret;

fn field<'a>(v: &'a serde_json::Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or_else(|| panic!("missing {name}"))
}

#[test]
fn transcripts_match_go() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("handshake.json")).unwrap();
    let mut xx_checked = 0;
    for v in vectors.as_array().unwrap() {
        let protocol = common::protocol(field(v, "protocol"));
        let binding = common::hex(field(v, "binding_hex"));
        let initiator_private = common::hex(field(v, "initiator_static_private_hex"));
        let responder_private = common::hex(field(v, "responder_static_private_hex"));
        let initiator_static = common::static_key_from(&protocol, &initiator_private);
        let responder_static = common::static_key_from(&protocol, &responder_private);

        assert_eq!(
            hex::encode(initiator_static.public_key()),
            field(v, "initiator_static_public_hex")
        );
        assert_eq!(
            hex::encode(responder_static.public_key()),
            field(v, "responder_static_public_hex")
        );
        assert_eq!(
            hex::encode(noise::prologue(&protocol, &binding)),
            field(v, "prologue_hex")
        );
        if v.get("messages_hex").is_none() {
            // pqXX: Go's KEM encapsulation is not seedable, so there is no
            // transcript; tests/handshake.rs runs pqXX round trips.
            continue;
        }

        let mut initiator = Handshake::initiator(&protocol, initiator_static, None, &binding)
            .unwrap()
            .with_rng(Box::new(FixedRng::new(common::hex(field(
                v,
                "initiator_rng_hex",
            )))));
        let mut responder = Handshake::responder(&protocol, responder_static, &binding)
            .unwrap()
            .with_rng(Box::new(FixedRng::new(common::hex(field(
                v,
                "responder_rng_hex",
            )))));
        let want: Vec<&str> = v["messages_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        for (i, want_message) in want.iter().enumerate() {
            let (writer, reader) = if i % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let message = writer.write_message(&[]).unwrap();
            assert_eq!(hex::encode(&message), *want_message, "message {i}");
            assert!(reader.read_message(&message).unwrap().is_empty());
        }
        let initiator = initiator.into_session().unwrap();
        let responder = responder.into_session().unwrap();
        assert_eq!(
            hex::encode(&initiator.handshake_hash),
            field(v, "handshake_hash_hex")
        );
        assert_eq!(initiator.handshake_hash, responder.handshake_hash);
        let (k1, k2) = initiator.split_keys();
        assert_eq!(hex::encode(k1), field(v, "k1_hex"));
        assert_eq!(hex::encode(k2), field(v, "k2_hex"));
        assert_eq!(responder.split_keys(), (k1, k2));

        for stream in v["stream_keys"].as_array().unwrap() {
            let id = stream["stream_id"].as_u64().unwrap();
            assert_eq!(
                hex::encode(noise::derive_stream_key(k1, id).expose_secret()),
                field(stream, "initiator_to_responder_hex")
            );
            assert_eq!(
                hex::encode(noise::derive_stream_key(k2, id).expose_secret()),
                field(stream, "responder_to_initiator_hex")
            );
        }
        xx_checked += 1;
    }
    assert_eq!(xx_checked, 2);
}

#[test]
fn stream_key_fixed_input_from_the_spec() {
    let key = noise::derive_stream_key(&[1; 32], 1);
    assert_eq!(
        hex::encode(key.expose_secret()),
        "56afb36214e6c119386e9ff08ec2afc615ed7ca2c7a63372d8674b9645ecff80"
    );
    assert_ne!(
        noise::derive_stream_key(&[1; 32], 2).expose_secret(),
        key.expose_secret()
    );
    assert_ne!(
        noise::derive_stream_key(&[2; 32], 1).expose_secret(),
        key.expose_secret()
    );
}

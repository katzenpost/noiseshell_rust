//! Frames: byte-for-byte agreement with the Go encoder (testdata/frames.json)
//! and strict decoding. Mirrors `frame/codec_test.go`.

mod common;

use noisesh::frame::{Error, Frame, MAX_FRAME_SIZE, MAX_PAYLOAD};

fn params() -> Vec<u8> {
    vec![0xa1, 0x00, 0x01]
}

/// The frames `interop/go/framevectors` encodes, by vector name.
fn go_frames() -> Vec<(&'static str, Frame)> {
    vec![
        (
            "open",
            Frame::Open {
                ch: 1,
                channel_type: "session".into(),
                window: 2 << 20,
                params: params(),
            },
        ),
        (
            "open_no_params",
            Frame::Open {
                ch: 70000,
                channel_type: "file".into(),
                window: 65536,
                params: vec![],
            },
        ),
        (
            "open_ok",
            Frame::OpenOk {
                ch: 1,
                peer_ch: 7,
                window: 2 << 20,
            },
        ),
        (
            "open_err",
            Frame::OpenErr {
                ch: 1,
                code: 2,
                message: "no".into(),
            },
        ),
        (
            "data",
            Frame::Data {
                ch: 1,
                bytes: b"hello".to_vec(),
            },
        ),
        (
            "data_empty",
            Frame::Data {
                ch: 1,
                bytes: vec![],
            },
        ),
        (
            "stderr",
            Frame::Stderr {
                ch: 1,
                bytes: b"warn".to_vec(),
            },
        ),
        (
            "credit",
            Frame::Credit {
                ch: 1,
                bytes: 32768,
            },
        ),
        ("eof", Frame::Eof { ch: 1 }),
        ("eor", Frame::Eor { ch: 1 }),
        ("close", Frame::Close { ch: u32::MAX }),
        (
            "request",
            Frame::Request {
                ch: 1,
                id: 9,
                kind: "exec".into(),
                params: params(),
            },
        ),
        (
            "reply",
            Frame::Reply {
                ch: 1,
                id: 9,
                ok: true,
                params: vec![],
            },
        ),
        (
            "reply_params",
            Frame::Reply {
                ch: 1,
                id: 10,
                ok: false,
                params: params(),
            },
        ),
        (
            "global",
            Frame::Global {
                id: 3,
                kind: "keepalive".into(),
                params: vec![],
            },
        ),
        (
            "global_reply",
            Frame::GlobalReply {
                id: 3,
                ok: false,
                params: params(),
            },
        ),
        ("rekey", Frame::Rekey),
        ("ping", Frame::Ping),
        ("pong", Frame::Pong),
        (
            "echo_ack",
            Frame::EchoAck {
                ch: 1,
                input_seq: 1 << 40,
                output_offset: 1 << 33,
            },
        ),
    ]
}

#[test]
fn encodings_match_go_byte_for_byte() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("frames.json")).unwrap();
    for (name, frame) in go_frames() {
        let want = common::named_hex(&vectors["frames"], name);
        assert_eq!(
            hex::encode(frame.encode().unwrap()),
            hex::encode(&want),
            "{name}"
        );
        assert_eq!(Frame::decode(&want).unwrap(), frame, "{name}");
    }
}

#[test]
fn every_kind_is_covered() {
    let mut kinds: Vec<u8> = go_frames().iter().map(|(_, f)| f.kind() as u8).collect();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds, (1..=17).collect::<Vec<u8>>());
}

#[test]
fn ping_vector_from_the_spec() {
    assert_eq!(hex::encode(Frame::Ping.encode().unwrap()), "a2000f01a0");
}

/// Spec 4.1: `echo_ack{ch 9, input_seq 5, output_offset 2}`, and Go's
/// `TestEchoAckVector`.
#[test]
fn echo_ack_vector_from_the_spec() {
    let ack = Frame::EchoAck {
        ch: 9,
        input_seq: 5,
        output_offset: 2,
    };
    assert_eq!(hex::encode(ack.encode().unwrap()), "a2001101a3000901050202");
    assert_eq!(
        Frame::decode(&common::hex("a2001101a3000901050202")).unwrap(),
        ack
    );
    // The phase 2 form without the offset still decodes, as offset 0.
    assert_eq!(
        Frame::decode(&common::hex("a2001101a200090105")).unwrap(),
        Frame::EchoAck {
            ch: 9,
            input_seq: 5,
            output_offset: 0
        }
    );
}

#[test]
fn strict_decoding_rejects() {
    let cases = [
        ("indefinite-length envelope", "bf000f01a0ff"),
        ("duplicate key", "a3000f000f01a0"),
        ("unknown kind", "a200187b01a0"),
        ("unknown field in body", "a2000f01a10900"),
        ("tagged kind", "a200c10f01a0"),
        ("body not a map", "a2000f0100"),
        ("trailing bytes", "a2000f01a000"),
        ("kind over a byte", "a200190f0001a0"),
        ("channel over 32 bits", "a2000901a1001b0000000100000000"),
        ("text where bytes belong", "a2000401a2000101626869"),
        ("invalid utf-8", "a2000301a3000101020261ff"),
    ];
    for (name, hex) in cases {
        assert!(Frame::decode(&common::hex(hex)).is_err(), "{name} accepted");
    }
    assert!(matches!(
        Frame::decode(&common::hex("a200187b01a0")),
        Err(Error::UnknownKind(123))
    ));
}

#[test]
fn absent_and_null_fields_are_zero_as_in_go() {
    let open = Frame::decode(&common::hex("a2000101a0")).unwrap();
    assert_eq!(
        open,
        Frame::Open {
            ch: 0,
            channel_type: String::new(),
            window: 0,
            params: vec![]
        }
    );
    let data = Frame::decode(&common::hex("a2000401a2000101f6")).unwrap();
    assert_eq!(
        data,
        Frame::Data {
            ch: 1,
            bytes: vec![]
        }
    );
}

#[test]
fn size_limits() {
    assert!(matches!(
        Frame::decode(&vec![0; MAX_FRAME_SIZE + 1]),
        Err(Error::TooLarge)
    ));
    let too_big = Frame::Data {
        ch: 1,
        bytes: vec![0; MAX_PAYLOAD + 1],
    };
    assert!(matches!(too_big.encode(), Err(Error::Payload)));
    let full = Frame::Data {
        ch: 1,
        bytes: vec![0; MAX_PAYLOAD],
    };
    let encoded = full.encode().unwrap();
    assert!(encoded.len() <= MAX_FRAME_SIZE);
    assert_eq!(Frame::decode(&encoded).unwrap(), full);
}

#[test]
fn decoder_limits_match_go() {
    // A request whose params nest `levels` maps deep: with the envelope and
    // the body that is levels + 2, and Go allows 8.
    let nested = |levels: usize| {
        let mut bytes = common::hex("a2000a01a2000003");
        for _ in 1..levels {
            bytes.extend_from_slice(&[0xa1, 0x00]);
        }
        bytes.push(0xa0);
        bytes
    };
    assert!(Frame::decode(&nested(6)).is_ok());
    assert!(Frame::decode(&nested(7)).is_err());

    let array = |len: u8| {
        let mut bytes = common::hex("a2000a01a2000003");
        bytes.push(0x80 + len);
        bytes.extend(std::iter::repeat_n(0, usize::from(len)));
        bytes
    };
    assert!(Frame::decode(&array(16)).is_ok());
    assert!(Frame::decode(&array(17)).is_err());
}

#[test]
fn hello_matches_go_byte_for_byte() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("frames.json")).unwrap();
    for user in ["d", "user-with-a-long-name"] {
        let want = common::named_hex(&vectors["hello"], user);
        let hello = noisesh::noise::Hello {
            user: user.to_string(),
        };
        assert_eq!(hex::encode(hello.encode().unwrap()), hex::encode(&want));
        assert_eq!(noisesh::noise::Hello::decode(&want).unwrap(), hello);
    }
    // The spec's own vector.
    assert_eq!(
        noisesh::noise::Hello {
            user: "d".to_string()
        }
        .encode()
        .unwrap(),
        [0xa1, 0x00, 0x61, 0x64]
    );
}

#[test]
fn hello_is_strict() {
    use noisesh::noise::{Hello, MAX_USER_LEN};
    for bad in [
        &b""[..],
        &[0xa0],                               // no user
        &[0xa1, 0x00, 0x60],                   // empty user
        &[0xa1, 0x01, 0x61, 0x64],             // unknown key
        &[0xa2, 0x00, 0x61, 0x64, 0x01, 0x00], // extra key
        &[0xa1, 0x00, 0x41, 0x64],             // bytes, not text
        &[0xa1, 0x00, 0x61, 0x64, 0x00],       // trailing byte
    ] {
        assert!(Hello::decode(bad).is_err(), "{bad:02x?}");
    }
    let long = Hello {
        user: "x".repeat(MAX_USER_LEN + 1),
    };
    assert!(long.encode().is_err());
    let max = Hello {
        user: "x".repeat(MAX_USER_LEN),
    };
    assert_eq!(Hello::decode(&max.encode().unwrap()).unwrap(), max);
    assert_eq!(
        Hello { user: "d".into() }.payloads().unwrap()[0],
        Vec::<u8>::new()
    );
}

/// Go's `TestRefusedVectorAndBatch`: an envelope of kind refused with an
/// empty body, and a batch of one.
#[test]
fn refused_vector_and_batch() {
    let refused = Frame::Refused.encode().unwrap();
    assert_eq!(hex::encode(&refused), "a2001201a0");
    assert_eq!(Frame::decode(&refused).unwrap(), Frame::Refused);
    assert_eq!(
        Frame::decode(&common::hex("a2001201a0")).unwrap().kind() as u8,
        18
    );
    // A body with a field is not a refused frame.
    assert!(Frame::decode(&common::hex("a2001201a10000")).is_err());
}

//! The file mode wire format against Go's vectors
//! (`filemode/testdata/vectors.json`), the codec's limits, and decoding of
//! hostile input. Mirrors `TestVectors`, `TestCodecLimits` and
//! `FuzzReadFrame` of `filemode`.

mod common;

use noisesh::cbor::{self, Value};
use noisesh::filemode::wire::{
    self, Attrs, AttrsResult, CopyDataParams, DataResult, EntriesResult, Entry, Hello, Message,
    OpenatParams, ReadParams, Reply, Request, SymlinkatParams, Time, TwoNamesParams, WalkParams,
    WriteParams,
};
use noisesh::filemode::{
    ACCESS_CREATE, ACCESS_TRUNCATE, ACCESS_WRITE, ATTR_KEYS, CODE_NO_SUCH_FILE,
    DEFAULT_MAX_HANDLES, DEFAULT_MAX_READ, DEFAULT_MAX_WRITE, Error, MAX_FRAME, OP_COPY_DATA,
    OP_OPENAT, OP_READ, OP_RENAMEAT, OP_SYMLINKAT, OP_WALK, OP_WRITE, OPS, ROOT_HANDLE,
    TYPE_DIRECTORY, TYPE_REGULAR, TYPE_SYMLINK, VERSION,
};

enum Frame {
    Request(Request),
    Reply(Reply),
}

impl Frame {
    fn to_value(&self) -> Value {
        match self {
            Frame::Request(r) => r.to_value(),
            Frame::Reply(r) => r.to_value(),
        }
    }
}

fn request(id: u32, op: &str, params: &impl Message) -> Frame {
    Frame::Request(Request {
        id,
        op: op.to_string(),
        params: Some(params.to_value()),
    })
}

fn reply(id: u32, result: &impl Message) -> Frame {
    Frame::Reply(Reply::ok(id, result))
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// The frames of Go's `TestVectors`, built field for field.
fn frames() -> Vec<(&'static str, Frame)> {
    vec![
        (
            "hello",
            reply(
                0,
                &Hello {
                    version: VERSION,
                    max_read: DEFAULT_MAX_READ,
                    max_write: DEFAULT_MAX_WRITE,
                    max_handles: DEFAULT_MAX_HANDLES,
                    ops: strings(&OPS),
                    attrs: ATTR_KEYS.to_vec(),
                    read_only: false,
                },
            ),
        ),
        (
            "walk",
            request(
                1,
                OP_WALK,
                &WalkParams {
                    dir: ROOT_HANDLE,
                    names: strings(&["src", "main.go"]),
                    handle: Some(7),
                },
            ),
        ),
        (
            "openat",
            request(
                2,
                OP_OPENAT,
                &OpenatParams {
                    dir: 7,
                    name: "out.bin".to_string(),
                    access: ACCESS_WRITE | ACCESS_CREATE | ACCESS_TRUNCATE,
                    mode: Some(0o644),
                    handle: Some(8),
                },
            ),
        ),
        (
            "read",
            request(
                3,
                OP_READ,
                &ReadParams {
                    handle: 8,
                    offset: 65536,
                    len: 65536,
                },
            ),
        ),
        (
            "write",
            request(
                4,
                OP_WRITE,
                &WriteParams {
                    handle: 8,
                    offset: 0,
                    data: b"hi".to_vec(),
                },
            ),
        ),
        (
            "stat_reply",
            reply(
                5,
                &AttrsResult {
                    attrs: Attrs {
                        kind: TYPE_REGULAR,
                        size: Some(2),
                        mode: Some(0o644),
                        mtime: Some(Time {
                            sec: 1_700_000_000,
                            nsec: 5,
                        }),
                        owner: Some("d".to_string()),
                        group: Some("wheel".to_string()),
                        nlink: Some(1),
                        ..Attrs::default()
                    },
                },
            ),
        ),
        (
            "readdir_reply",
            reply(
                6,
                &EntriesResult {
                    entries: vec![Entry {
                        name: "a".to_string(),
                        components: Vec::new(),
                        attrs: Attrs {
                            kind: TYPE_DIRECTORY,
                            ..Attrs::default()
                        },
                    }],
                    end_of_list: true,
                },
            ),
        ),
        (
            "tree_page",
            reply(
                7,
                &EntriesResult {
                    entries: vec![Entry {
                        name: String::new(),
                        components: strings(&["a", "b"]),
                        attrs: Attrs {
                            kind: TYPE_SYMLINK,
                            ..Attrs::default()
                        },
                    }],
                    end_of_list: false,
                },
            ),
        ),
        (
            "renameat",
            request(
                8,
                OP_RENAMEAT,
                &TwoNamesParams {
                    old_dir: 0,
                    old_name: "x.part".to_string(),
                    new_dir: 0,
                    new_name: "x".to_string(),
                },
            ),
        ),
        (
            "symlinkat",
            request(
                9,
                OP_SYMLINKAT,
                &SymlinkatParams {
                    dir: 0,
                    name: "l".to_string(),
                    target: "../t".to_string(),
                },
            ),
        ),
        (
            "copy_data",
            request(
                10,
                OP_COPY_DATA,
                &CopyDataParams {
                    src: 1,
                    src_off: 0,
                    len: 0,
                    dst: 2,
                    dst_off: 10,
                },
            ),
        ),
        (
            "error",
            Frame::Reply(Reply {
                id: 11,
                code: CODE_NO_SUCH_FILE,
                msg: "no such file or directory".to_string(),
                result: None,
            }),
        ),
        (
            "empty_ok",
            Frame::Reply(Reply {
                id: 12,
                ..Reply::default()
            }),
        ),
    ]
}

#[test]
fn frames_match_go_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("filemode_vectors.json")).unwrap();
    let frames = frames();
    assert_eq!(vectors.as_array().unwrap().len(), frames.len());
    for (name, frame) in &frames {
        let want = common::named_hex(&vectors, name);
        let got = wire::encode_frame(&frame.to_value()).unwrap();
        assert_eq!(hex::encode(&got), hex::encode(&want), "{name}");

        // Every vector decodes back to the same frame.
        let decoded = wire::read_frame(&mut want.as_slice()).unwrap().unwrap();
        let again = match frame {
            Frame::Request(_) => Request::from_value(decoded).unwrap().to_value(),
            Frame::Reply(_) => Reply::from_value(decoded).unwrap().to_value(),
        };
        assert_eq!(
            wire::encode_frame(&again).unwrap(),
            want,
            "{name} round trip"
        );
    }
    // The spec quotes the empty reply.
    assert_eq!(
        hex::encode(wire::encode_frame(&frames[12].1.to_value()).unwrap()),
        "00000005a2000c0100"
    );
}

#[test]
fn typed_results_round_trip() {
    let frames = frames();
    let Frame::Reply(stat) = &frames[5].1 else {
        panic!()
    };
    let attrs: AttrsResult = wire::unmarshal(stat.result.clone()).unwrap();
    assert_eq!(attrs.attrs.owner.as_deref(), Some("d"));
    assert_eq!(
        attrs.attrs.mtime,
        Some(Time {
            sec: 1_700_000_000,
            nsec: 5
        })
    );
    assert_eq!(attrs.attrs.atime, None);
    let Frame::Reply(hello) = &frames[0].1 else {
        panic!()
    };
    let hello: Hello = wire::unmarshal(hello.result.clone()).unwrap();
    assert_eq!(hello.ops, strings(&OPS));
    assert_eq!(hello.attrs, ATTR_KEYS);
    // Go's []uint8 decoder also takes an array of integers.
    let as_array = cbor::IntMap::build(vec![(
        5,
        Value::Array(vec![Value::Integer(1), Value::Integer(2)]),
    )]);
    assert_eq!(
        wire::unmarshal::<Hello>(Some(as_array)).unwrap().attrs,
        [1, 2]
    );
    // Absent and null params are the zero message, as in Go.
    assert_eq!(
        wire::unmarshal::<ReadParams>(None).unwrap(),
        ReadParams::default()
    );
    assert_eq!(
        wire::unmarshal::<ReadParams>(Some(Value::Null)).unwrap(),
        ReadParams::default()
    );
    // An empty read result keeps its (empty) byte string.
    let empty = DataResult {
        data: Vec::new(),
        eof: true,
    };
    assert_eq!(hex::encode(cbor::encode(&empty.to_value())), "a2004001f5");
    // A time is exactly [sec, nsec]; a negative second is fine.
    let t = |v: Value| wire::unmarshal::<AttrsResult>(Some(cbor::IntMap::build(vec![(0, v)])));
    let attrs_with = |time: Value| cbor::IntMap::build(vec![(1, Value::Integer(1)), (8, time)]);
    let neg = t(attrs_with(Value::Array(vec![
        Value::Integer(-5),
        Value::Integer(7),
    ])))
    .unwrap();
    assert_eq!(neg.attrs.mtime, Some(Time { sec: -5, nsec: 7 }));
    for bad in [
        Value::Array(vec![Value::Integer(1)]),
        Value::Array(vec![
            Value::Integer(1),
            Value::Integer(2),
            Value::Integer(3),
        ]),
        Value::Array(vec![Value::Integer(1), Value::Integer(-2)]),
        Value::Integer(1),
    ] {
        assert!(t(attrs_with(bad.clone())).is_err(), "{bad:?} accepted");
    }
    // Attribute key 0 is unknown, and the type must fit a byte.
    assert!(t(cbor::IntMap::build(vec![(0, Value::Integer(1))])).is_err());
    assert!(t(cbor::IntMap::build(vec![(1, Value::Integer(256))])).is_err());
}

#[test]
fn codec_limits() {
    let oversized = Request {
        id: 1,
        op: OP_WRITE.to_string(),
        params: Some(
            WriteParams {
                handle: 0,
                offset: 0,
                data: vec![0; MAX_FRAME],
            }
            .to_value(),
        ),
    };
    assert!(matches!(
        wire::encode_frame(&oversized.to_value()),
        Err(Error::FrameTooLarge)
    ));
    // An unknown key, trailing data and an indefinite length are refused.
    for bad in [
        "a3000001600299",
        "a2000001006000",
        "bf0000016000ff",
        "a10300",
    ] {
        let raw = common::hex(bad);
        let decoded = cbor::decode(&raw, &wire::LIMITS).and_then(Request::from_value);
        assert!(decoded.is_err(), "{bad} accepted");
    }
    let huge = [0xff, 0xff, 0xff, 0xff];
    assert!(matches!(
        wire::read_frame(&mut huge.as_slice()),
        Err(Error::FrameTooLarge)
    ));
    // The end of the stream before a frame is a clean end; inside one it
    // is an error.
    assert!(wire::read_frame(&mut [].as_slice()).unwrap().is_none());
    assert!(wire::read_frame(&mut [0, 0].as_slice()).is_err());
    assert!(wire::read_frame(&mut [0, 0, 0, 5, 0xa2].as_slice()).is_err());
}

/// A small deterministic generator for the fuzz loop.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Requests come from the client and replies from the server, each the
/// other's adversary: reading either must never panic.
#[test]
fn decoding_hostile_frames_never_panics() {
    let seeds: Vec<Vec<u8>> = frames()
        .iter()
        .map(|(_, f)| wire::encode_frame(&f.to_value()).unwrap())
        .collect();
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for round in 0..20_000 {
        let mut input = seeds[round % seeds.len()].clone();
        match rng.next() % 4 {
            0 => {
                let at = usize::try_from(rng.next()).unwrap() % input.len();
                input[at] = rng.byte();
            }
            1 => {
                let at = 4 + usize::try_from(rng.next()).unwrap() % (input.len() - 4);
                input.truncate(at);
                let len = u32::try_from(input.len() - 4).unwrap();
                input[..4].copy_from_slice(&len.to_be_bytes());
            }
            2 => {
                let extra = usize::try_from(rng.next() % 16).unwrap();
                input.extend((0..extra).map(|_| rng.byte()));
                let len = u32::try_from(input.len() - 4).unwrap();
                input[..4].copy_from_slice(&len.to_be_bytes());
            }
            _ => {
                let len = usize::try_from(rng.next() % 64).unwrap();
                input = (0..len).map(|_| rng.byte()).collect();
            }
        }
        let Ok(Some(value)) = wire::read_frame(&mut input.as_slice()) else {
            continue;
        };
        if let Ok(req) = Request::from_value(value.clone()) {
            let _ = wire::unmarshal::<WalkParams>(req.params.clone());
            let _ = wire::unmarshal::<OpenatParams>(req.params.clone());
            let _ = wire::unmarshal::<ReadParams>(req.params);
        }
        if let Ok(rep) = Reply::from_value(value) {
            let _ = wire::unmarshal::<Hello>(rep.result.clone());
            let _ = wire::unmarshal::<EntriesResult>(rep.result.clone());
            let _ = wire::unmarshal::<DataResult>(rep.result.clone());
            let _ = wire::unmarshal::<AttrsResult>(rep.result);
        }
    }
}

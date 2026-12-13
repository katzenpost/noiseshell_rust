//! Session request bodies and the channel registry. Mirrors
//! `channel/channel_test.go`, with every body checked against the Go
//! encoder (testdata/frames.json).

mod common;

use noisesh::channel::{
    Body, Env, Exec, ExitSignal, ExitStatus, Pty, REQUESTS, Shell, Signal, Subsystem, Winch,
    decode_request, encode_request,
};

fn go_bodies() -> Vec<(&'static str, Body)> {
    vec![
        (
            "pty",
            Body::Pty(Pty {
                term: "xterm-256color".into(),
                cols: 80,
                rows: 24,
                x_pixels: 640,
                y_pixels: 480,
                modes: Default::default(),
                echo_ack: false,
            }),
        ),
        (
            "pty_no_pixels",
            Body::Pty(Pty {
                term: "vt100".into(),
                cols: 80,
                rows: 24,
                x_pixels: 0,
                y_pixels: 0,
                modes: Default::default(),
                echo_ack: false,
            }),
        ),
        (
            "pty_modes",
            Body::Pty(Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
                x_pixels: 0,
                y_pixels: 0,
                modes: [
                    (1, 3),
                    (3, 127),
                    (53, 1),
                    (72, 0),
                    (128, 38400),
                    (129, 38400),
                ]
                .into_iter()
                .collect(),
                echo_ack: false,
            }),
        ),
        (
            "pty_echo_ack",
            Body::Pty(Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
                echo_ack: true,
                ..Pty::default()
            }),
        ),
        (
            "env",
            Body::Env(Env {
                name: "GIT_PROTOCOL".into(),
                value: "version=2".into(),
            }),
        ),
        ("shell", Body::Shell(Shell)),
        (
            "exec",
            Body::Exec(Exec {
                command: "rsync --server --sender . /src".into(),
            }),
        ),
        (
            "subsystem",
            Body::Subsystem(Subsystem {
                name: "file".into(),
            }),
        ),
        (
            "winch",
            Body::Winch(Winch {
                cols: 132,
                rows: 43,
                x_pixels: 0,
                y_pixels: 0,
            }),
        ),
        ("signal", Body::Signal(Signal { name: "INT".into() })),
        ("exit_status", Body::ExitStatus(ExitStatus { status: 3 })),
        (
            "exit_signal",
            Body::ExitSignal(ExitSignal {
                signal: "SEGV".into(),
                core_dumped: true,
                message: "boom".into(),
            }),
        ),
        (
            "exit_signal_bare",
            Body::ExitSignal(ExitSignal {
                signal: "KILL".into(),
                core_dumped: false,
                message: String::new(),
            }),
        ),
    ]
}

#[test]
fn bodies_match_go_byte_for_byte() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("frames.json")).unwrap();
    for (name, body) in go_bodies() {
        let want = common::named_hex(&vectors["requests"], name);
        assert_eq!(
            hex::encode(encode_request(&body)),
            hex::encode(&want),
            "{name}"
        );
        assert_eq!(
            decode_request(body.request_kind(), &want).unwrap(),
            body,
            "{name}"
        );
    }
}

#[test]
fn every_request_kind_has_a_body() {
    let mut kinds: Vec<&str> = go_bodies().iter().map(|(_, b)| b.request_kind()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let mut all = REQUESTS.to_vec();
    all.sort_unstable();
    assert_eq!(kinds, all);
}

#[test]
fn spec_vectors_and_errors() {
    let exec = encode_request(&Body::Exec(Exec {
        command: "ls".into(),
    }));
    assert_eq!(hex::encode(&exec), "a100626c73");
    let status = encode_request(&Body::ExitStatus(ExitStatus { status: 0 }));
    assert_eq!(hex::encode(&status), "a10000");

    assert!(decode_request("x11", &status).is_err());
    assert!(
        decode_request("exec", &[0xa1, 0x05, 0x00]).is_err(),
        "unknown field"
    );
    assert!(
        decode_request("exec", &[0xa1, 0x00, 0x00]).is_err(),
        "int for string"
    );
    assert_eq!(decode_request("shell", &[]).unwrap(), Body::Shell(Shell));
    assert_eq!(
        decode_request("exec", &[]).unwrap(),
        Body::Exec(Exec {
            command: String::new()
        })
    );
}

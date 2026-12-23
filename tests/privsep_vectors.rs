//! The privilege-separated server's role protocol against Go's encoder and
//! decoder: `testdata/privsep_vectors.json`, written by
//! `interop/go/privsepvectors/rust_vectors_test.go` in a noiseshell_go
//! checkout (see `testdata/README.md`). Each role message as framed on
//! the socketpair, the session hand-off, the relay's frames, and which
//! malformed bodies the decoder accepts.

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use noisesh::mux::Caps;
use noisesh::mux::native::Multiplexed;
use noisesh::noise::Material;
use noisesh::privsep::proto::{
    self, Authorize, Config, Handoff, KeyDecap, KeyDh, KeyInfoReply, KeyResult, ListenerSpec,
    NO_FD, SandboxStatus,
};
use noisesh::privsep::relay::{self, FLAG_FIN, FLAG_OPEN, FLAG_OPEN_REPLY, FLAG_RESET, Framed};
use noisesh::protocol::Instance;
use secrecy::{ExposeSecret, SecretSlice};

/// `n` bytes counting up from `start`, as the Go generator makes them.
fn counting(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(i as u8)).collect()
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(&common::testdata("privsep_vectors.json")).unwrap()
}

fn xx() -> Instance {
    Instance {
        name: "test".into(),
        kind: "noise".into(),
        nike: "x25519".into(),
        cipher: "ChaChaPoly".into(),
        hash: "BLAKE2b".into(),
        ..Instance::default()
    }
}

fn pq() -> Instance {
    Instance {
        name: "pq".into(),
        kind: "pqnoise".into(),
        kem: "MLKEM768-X25519".into(),
        cipher: "ChaChaPoly".into(),
        hash: "BLAKE2b".into(),
        ..Instance::default()
    }
}

fn config() -> Config {
    Config {
        scheme: "x25519".into(),
        public: counting(1, 32),
        kind: "nike".into(),
        listeners: vec![
            ListenerSpec {
                fd: 6,
                transport: "tcp".into(),
                protocol: xx(),
                framed: false,
                listen: "tcp:127.0.0.1:0".into(),
                ..ListenerSpec::default()
            },
            ListenerSpec {
                fd: 7,
                transport: "quic".into(),
                protocol: pq(),
                framed: true,
                listen: "127.0.0.1:0".into(),
                ..ListenerSpec::default()
            },
        ],
    }
}

/// The body of the named message, as this implementation encodes it.
fn body(name: &str) -> Vec<u8> {
    match name {
        "config" => config().encode().to_vec(),
        "config_socketless" => Config {
            listeners: vec![ListenerSpec {
                fd: NO_FD,
                transport: "pigeonhole".into(),
                protocol: xx(),
                framed: false,
                listen: "label".into(),
                daemon: "/run/kpclientd.sock".into(),
                state_dir: "/var/db/noisesh".into(),
                idle_timeout: Duration::ZERO,
            }],
            ..config()
        }
        .encode()
        .to_vec(),
        "authorize" => Authorize {
            user: "d".into(),
            scheme: "x25519".into(),
            key: counting(0x40, 32),
        }
        .encode()
        .to_vec(),
        "authorize_ok" | "authorize_no" | "key_info" => Vec::new(),
        "sandbox_full" => SandboxStatus {
            role: "key".into(),
            mechanism: "capsicum".into(),
            mode: "full".into(),
            reason: "cap_getmode=1; path open refused".into(),
            partial: String::new(),
        }
        .encode()
        .to_vec(),
        "sandbox_partial" => SandboxStatus {
            role: "transport".into(),
            mechanism: "capsicum".into(),
            mode: "partial".into(),
            reason:
                "no capability mode for a datagram (UDP/QUIC) listener; descriptor rights limited"
                    .into(),
            partial: "quic".into(),
        }
        .encode()
        .to_vec(),
        "key_info_reply" => KeyInfoReply {
            scheme: "MLKEM768-X25519".into(),
            public: counting(0, 1216),
            kind: "kem".into(),
        }
        .encode()
        .to_vec(),
        "key_dh" => KeyDh {
            peer: counting(0x80, 32),
        }
        .encode()
        .to_vec(),
        "key_decap" => KeyDecap {
            ciphertext: counting(0, 1120),
        }
        .encode()
        .to_vec(),
        "key_result" => KeyResult::secret(SecretSlice::from(counting(0x20, 32)))
            .encode()
            .to_vec(),
        "key_result_failed" => KeyResult::failed("nike: low order point").encode().to_vec(),
        other => panic!("no message {other}"),
    }
}

/// A body decodes into what encodes back to it.
fn round_trip(name: &str, body: &[u8]) -> Vec<u8> {
    match name {
        "config" | "config_socketless" => Config::decode(body).unwrap().encode().to_vec(),
        "authorize" => Authorize::decode(body).unwrap().encode().to_vec(),
        "sandbox_full" | "sandbox_partial" => {
            SandboxStatus::decode(body).unwrap().encode().to_vec()
        }
        "key_info_reply" => KeyInfoReply::decode(body).unwrap().encode().to_vec(),
        "key_dh" => KeyDh::decode(body).unwrap().encode().to_vec(),
        "key_decap" => KeyDecap::decode(body).unwrap().encode().to_vec(),
        "key_result" | "key_result_failed" => KeyResult::decode(body).unwrap().encode().to_vec(),
        _ => body.to_vec(),
    }
}

#[test]
fn role_messages_match_go_byte_for_byte() {
    let v = vectors();
    let messages = v["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 13);
    for m in messages {
        let name = m["name"].as_str().unwrap();
        let t = u8::try_from(m["type"].as_u64().unwrap()).unwrap();
        let want = common::hex(m["hex"].as_str().unwrap());
        // Send through a real connection: the framing is part of it.
        let (a, b) = noisesh::privsep::ipc::pair().unwrap();
        let b = noisesh::privsep::ipc::Conn::new(b).unwrap();
        a.send(t, &body(name)).unwrap();
        let (got_t, got_body, _) = b.recv().unwrap();
        let mut framed = ((got_body.len() + 1) as u32).to_be_bytes().to_vec();
        framed.push(got_t);
        framed.extend_from_slice(&got_body);
        assert_eq!(hex::encode(&framed), hex::encode(&want), "{name}");
        assert_eq!(round_trip(name, &want[5..]), want[5..], "{name} round trip");
    }
}

#[test]
fn the_decoded_config_is_the_encoded_one() {
    let v = vectors();
    let want = common::hex(v["messages"][0]["hex"].as_str().unwrap());
    assert_eq!(Config::decode(&want[5..]).unwrap(), config());
    let socketless = common::hex(v["messages"][1]["hex"].as_str().unwrap());
    let cfg = Config::decode(&socketless[5..]).unwrap();
    assert_eq!(cfg.listeners[0].fd, NO_FD);
    assert_eq!(cfg.listeners[0].state_dir, "/var/db/noisesh");
    let failed = common::hex(v["messages"][12]["hex"].as_str().unwrap());
    let r = KeyResult::decode(&failed[5..]).unwrap();
    assert!(!r.ok && r.secret.is_none() && r.err == "nike: low order point");
    let ok = common::hex(v["messages"][11]["hex"].as_str().unwrap());
    let r = KeyResult::decode(&ok[5..]).unwrap();
    assert_eq!(
        r.secret.unwrap().expose_secret(),
        counting(0x20, 32).as_slice()
    );
}

fn handoff(name: &str) -> Handoff {
    match name {
        "handoff_quic" => Handoff {
            material: Material::new(
                xx(),
                false,
                counting(0x70, 64),
                counting(0x40, 32),
                &counting(1, 32),
                &counting(0x21, 32),
            )
            .unwrap(),
            rtt_hint: 1_000_000,
            framed: true,
        },
        "handoff_tcp" => Handoff {
            material: Material::new(
                pq(),
                true,
                counting(0x70, 64),
                counting(0, 1216),
                &counting(1, 32),
                &counting(0x21, 32),
            )
            .unwrap(),
            rtt_hint: 10_000_000,
            framed: false,
        },
        other => panic!("no hand-off {other}"),
    }
}

#[test]
fn handoffs_match_go_byte_for_byte() {
    for h in vectors()["handoffs"].as_array().unwrap() {
        let name = h["name"].as_str().unwrap();
        let want = common::hex(h["hex"].as_str().unwrap());
        let mut got = Vec::new();
        proto::write_handoff(&mut got, &handoff(name)).unwrap();
        assert_eq!(hex::encode(&got), hex::encode(&want), "{name}");
        let back = proto::read_handoff(&mut want.as_slice()).unwrap();
        let mine = handoff(name);
        assert_eq!(back.material.instance, mine.material.instance, "{name}");
        assert_eq!(back.material.keys(), mine.material.keys(), "{name}");
        assert_eq!(
            back.material.peer_static, mine.material.peer_static,
            "{name}"
        );
        assert_eq!(
            (back.rtt_hint, back.framed),
            (mine.rtt_hint, mine.framed),
            "{name}"
        );
    }
}

fn relay_vector(name: &str) -> Vec<u8> {
    let v = vectors();
    let r = v["relay"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("no relay vector {name}"));
    common::hex(r["hex"].as_str().unwrap())
}

fn read_n(r: &mut UnixStream, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    r.read_exact(&mut b).unwrap();
    b
}

/// The session side of the framed relay writes Go's frames, and reads
/// Go's: control data, an open request answered with a stream id, a
/// stream the transport opened, its data and fin.
#[test]
fn relay_frames_match_go() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let framed = std::sync::Arc::new(Framed::new(ours, Caps::default()).unwrap());
    let (mut ctrl, _ctrl_recv) = framed.take_control().unwrap();
    ctrl.write_all(b"hello").unwrap();
    assert_eq!(read_n(&mut theirs, 18), relay_vector("control_data"));
    let opener = {
        let framed = std::sync::Arc::clone(&framed);
        thread::spawn(move || framed.open_stream(Duration::from_secs(10)).map(|s| s.id))
    };
    assert_eq!(read_n(&mut theirs, 13), relay_vector("open_request"));
    let mut reply = relay::frame_header(1, FLAG_OPEN_REPLY, 8).to_vec();
    reply.extend_from_slice(&4u64.to_be_bytes());
    theirs.write_all(&reply).unwrap();
    assert_eq!(opener.join().unwrap().unwrap(), 4);
    theirs
        .write_all(&relay::frame_header(8, FLAG_OPEN, 0))
        .unwrap();
    let mut stream = framed.accept_stream().unwrap();
    assert_eq!(stream.id, 8);
    stream.send.write_all(&[0, 1, 2]).unwrap();
    assert_eq!(read_n(&mut theirs, 16), relay_vector("stream_data"));
    stream.send.finish();
    assert_eq!(read_n(&mut theirs, 13), relay_vector("stream_fin"));
    assert_eq!(
        relay::frame_header(8, FLAG_RESET, 0).to_vec(),
        relay_vector("stream_reset")
    );
    assert_eq!(
        relay::frame_header(8, FLAG_FIN, 0).to_vec(),
        relay_vector("stream_fin")
    );
    // Go's reset of a stream the session reads ends its reads.
    theirs.write_all(&relay_vector("stream_reset")).unwrap();
    let mut buf = [0u8; 4];
    assert!(stream.recv.read(&mut buf).is_err());
}

#[test]
fn the_decoder_accepts_what_go_accepts() {
    for d in vectors()["decode"].as_array().unwrap() {
        let name = d["name"].as_str().unwrap();
        let body = common::hex(d["hex"].as_str().unwrap());
        let accepted = match d["message"].as_str().unwrap() {
            "authorize" => Authorize::decode(&body).is_ok(),
            "key_result" => KeyResult::decode(&body).is_ok(),
            "config" => Config::decode(&body).is_ok(),
            "sandbox_status" => SandboxStatus::decode(&body).is_ok(),
            other => panic!("no message {other}"),
        };
        assert_eq!(accepted, d["accepted"].as_bool().unwrap(), "{name}");
    }
}

/// A listener's idle_timeout reaches the transport role, which builds the
/// transport from the spec (Go's `TestListenerSpecCarriesIdleTimeout`);
/// unset, it is left off the wire, so the Go vectors above still match.
#[test]
fn listener_spec_carries_idle_timeout() {
    let mut cfg = config();
    cfg.listeners[1].idle_timeout = Duration::from_secs(7 * 24 * 3600);
    let back = Config::decode(&cfg.encode()).unwrap();
    assert_eq!(
        back.listeners[1].idle_timeout,
        cfg.listeners[1].idle_timeout
    );
    assert_eq!(back, cfg);
}

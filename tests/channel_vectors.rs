//! noiseshell_go's channel interop vectors (`testdata/interop/channel.json`,
//! see its README) replayed against the in-band mux at the wire, as
//! `mux/inbandmux/vectors_test.go` does: a raw peer holding the other end
//! of the Noise session sends the "in" frames as records and decrypts what
//! the mux sends, which must be the "out" frames, in order.

mod common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use noisesh::cancel::Cancel;
use noisesh::cbor::{self, Reader};
use noisesh::frame::{self, Frame};
use noisesh::log::Logger;
use noisesh::mux::{self, Channel, Error, INITIAL_WINDOW, inband};
use noisesh::noise::{self, CipherState, Handshake};
use noisesh::session::{self, ServerOptions};
use serde_json::Value;

const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
const WAIT: Duration = Duration::from_secs(5);
/// The timeout of an open or request the vector cancels.
const SHORT: Duration = Duration::from_millis(300);

fn unhex(v: &Value, key: &str) -> Vec<u8> {
    v[key].as_str().map(common::hex).unwrap_or_default()
}

fn num(v: &Value, key: &str) -> u32 {
    u32::try_from(v[key].as_u64().unwrap_or(0)).unwrap()
}

fn num64(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or(0)
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_string()
}

fn frame_of(v: &Value) -> Frame {
    let ch = num(v, "ch");
    match v["kind"].as_str().unwrap() {
        "open" => Frame::Open {
            ch,
            channel_type: text(v, "type"),
            window: num(v, "window"),
            params: unhex(v, "params"),
        },
        "open_ok" => Frame::OpenOk {
            ch,
            peer_ch: num(v, "peer_ch"),
            window: num(v, "window"),
        },
        "open_err" => Frame::OpenErr {
            ch,
            code: num(v, "code"),
            message: text(v, "msg"),
        },
        "data" => Frame::Data {
            ch,
            bytes: unhex(v, "data"),
        },
        "stderr" => Frame::Stderr {
            ch,
            bytes: unhex(v, "data"),
        },
        "credit" => Frame::Credit {
            ch,
            bytes: num(v, "n"),
        },
        "eof" => Frame::Eof { ch },
        "eor" => Frame::Eor { ch },
        "close" => Frame::Close { ch },
        "request" => Frame::Request {
            ch,
            id: num(v, "id"),
            kind: text(v, "req"),
            params: unhex(v, "params"),
        },
        "reply" => Frame::Reply {
            ch,
            id: num(v, "id"),
            ok: v["ok"].as_bool().unwrap_or(false),
            params: unhex(v, "params"),
        },
        "echo_ack" => Frame::EchoAck {
            ch,
            input_seq: num64(v, "input_seq"),
            output_offset: num64(v, "output_offset"),
        },
        other => panic!("vector frame kind {other:?}"),
    }
}

/// The far end of the mux: it speaks records directly.
struct RawPeer {
    conn: UnixStream,
    send: CipherState,
    frames: Receiver<Option<Frame>>,
}

impl RawPeer {
    fn send(&mut self, frames: &[Frame]) {
        let mut batch = Vec::new();
        cbor::write_head(&mut batch, 4, frames.len() as u64);
        for f in frames {
            batch.extend(f.encode().unwrap());
        }
        let ct = self.send.encrypt(&[], &batch).unwrap();
        noise::write_record(&mut self.conn, &ct).unwrap();
    }

    /// The mux's next frame; `None` when the connection ended.
    fn next(&self) -> Option<Frame> {
        self.frames
            .recv_timeout(WAIT)
            .expect("no frame from the mux")
    }

    /// Nothing is pending: a ping's pong is the next frame.
    fn quiet(&mut self) {
        self.send(&[Frame::Ping]);
        assert_eq!(self.next(), Some(Frame::Pong), "frames before pong");
    }
}

fn read_loop(mut conn: UnixStream, mut recv: CipherState, out: &Sender<Option<Frame>>) {
    loop {
        let Ok(ct) = noise::read_record(&mut conn) else {
            let _ = out.send(None);
            return;
        };
        let Ok(pt) = recv.decrypt(&[], &ct) else {
            let _ = out.send(None);
            return;
        };
        let mut reader = Reader::new(&pt);
        let count = reader.array_len(16384).unwrap();
        for _ in 0..count {
            let value = reader.value(&frame::LIMITS).unwrap();
            let f = Frame::from_value(value).unwrap();
            if f == Frame::Rekey {
                recv.rekey();
            } else if out.send(Some(f)).is_err() {
                return;
            }
        }
    }
}

fn raw_pair() -> (Arc<inband::Mux>, RawPeer) {
    let protocol = common::protocol(XX);
    let (mut a, b) = UnixStream::pair().unwrap();
    let (ka, kb) = (common::static_key(&protocol), common::static_key(&protocol));
    let p = protocol.clone();
    let mut hb = b.try_clone().unwrap();
    let peer = thread::spawn(move || {
        let h = Handshake::responder(&p, kb, &[]).unwrap();
        noise::run(h, &mut hb, &[]).unwrap().0.into_cipher_states()
    });
    let h = Handshake::initiator(&protocol, ka, None, &[]).unwrap();
    let session = noise::run(h, &mut a, &[]).unwrap().0;
    let (send, recv) = peer.join().unwrap();
    let mux = Arc::new(inband::Mux::new(Box::new(a), session).unwrap());
    let (tx, frames) = mpsc::channel();
    let reader = b.try_clone().unwrap();
    thread::spawn(move || read_loop(reader, recv, &tx));
    (
        mux,
        RawPeer {
            conn: b,
            send,
            frames,
        },
    )
}

#[test]
fn channel_vectors() {
    let file: Value = serde_json::from_str(&common::testdata("interop/channel.json")).unwrap();
    assert_eq!(file["window"].as_u64(), Some(u64::from(INITIAL_WINDOW)));
    for vector in file["vectors"].as_array().unwrap() {
        replay(vector);
    }
}

fn replay(vector: &Value) {
    let name = vector["name"].as_str().unwrap();
    eprintln!("vector: {name}");
    let steps = vector["steps"].as_array().unwrap();
    let cancels = |act: &str| steps.iter().any(|s| s["act"] == act);
    let open_timeout = if cancels("cancel_open") { SHORT } else { WAIT };
    let request_timeout = if cancels("cancel_request") {
        SHORT
    } else {
        WAIT
    };
    let (mux, mut peer) = raw_pair();
    let cancel = Cancel::new();
    let (opened_tx, opened) = mpsc::channel::<Result<Channel, Error>>();
    let (replied_tx, replied) = mpsc::channel::<Result<bool, Error>>();
    let mut ch: Option<Arc<Channel>> = None;
    let mut incoming: Option<inband::Incoming> = None;
    let mut peer_request: Option<mux::Request> = None;
    let mut violated = false;
    for (i, s) in steps.iter().enumerate() {
        let at = format!("{name}: step {i}");
        if !s["in"].is_null() {
            peer.send(&[frame_of(&s["in"])]);
        } else if !s["out"].is_null() {
            assert_eq!(peer.next(), Some(frame_of(&s["out"])), "{at}");
        } else if let Some(act) = s["act"].as_str() {
            match act {
                "open" => {
                    let (mux, tx, t) = (Arc::clone(&mux), opened_tx.clone(), text(s, "type"));
                    thread::spawn(move || {
                        let _ =
                            tx.send(mux.open(&t, Vec::new(), open_timeout).map(Channel::Inband));
                    });
                }
                "cancel_open" => {
                    let err = opened.recv().unwrap().unwrap_err();
                    assert_eq!(err, Error::TimedOut, "{at}");
                }
                "accept" | "serve_session" => {
                    let i = incoming.take().unwrap_or_else(|| mux.accept(WAIT).unwrap());
                    if act == "serve_session" {
                        let cancel = cancel.clone();
                        thread::spawn(move || {
                            let opts = ServerOptions {
                                user: "u".into(),
                                home: String::new(),
                                shell: "/bin/sh".into(),
                                accept_env: Arc::new(|_| false),
                                log: Logger::discard(),
                            };
                            let _ = session::serve(i.into(), &opts, &cancel);
                        });
                    } else {
                        ch = Some(Arc::new(Channel::Inband(i.accept().unwrap())));
                    }
                }
                "reject" => incoming
                    .take()
                    .unwrap()
                    .reject(num(s, "code"), &text(s, "msg"))
                    .unwrap(),
                "write" | "write_stderr" => {
                    let c = ch.as_ref().unwrap();
                    let data = unhex(s, "data");
                    let result = if act == "write" {
                        c.send(&data)
                    } else {
                        c.stderr().send(&data)
                    };
                    match s["error"].as_str() {
                        None => assert!(result.is_ok(), "{at}: {result:?}"),
                        Some("closed") => assert_eq!(result, Err(Error::Closed), "{at}"),
                        Some("peer_stopped_reading") => {
                            assert_eq!(result, Err(Error::PeerStoppedReading), "{at}");
                        }
                        Some(other) => panic!("{at}: error {other:?}"),
                    }
                }
                "echo_ack" => ch
                    .as_ref()
                    .unwrap()
                    .echo_ack(num64(s, "input_seq"))
                    .unwrap_or_else(|e| panic!("{at}: echo_ack: {e}")),
                "close_write" => ch.as_ref().unwrap().close_write().unwrap(),
                "close_read" => ch.as_ref().unwrap().close_read().unwrap(),
                "close" => ch.as_ref().unwrap().close().unwrap(),
                "request" => {
                    let (c, tx) = (Arc::clone(ch.as_ref().unwrap()), replied_tx.clone());
                    let (kind, params) = (text(s, "req"), unhex(s, "params"));
                    thread::spawn(move || {
                        let _ = tx.send(c.request(&kind, params, request_timeout).map(|r| r.0));
                    });
                }
                "cancel_request" => {
                    let err = replied.recv().unwrap().unwrap_err();
                    assert_eq!(err, Error::TimedOut, "{at}");
                }
                "reply" => peer_request
                    .take()
                    .unwrap()
                    .reply(s["ok"].as_bool().unwrap_or(false), Vec::new())
                    .unwrap(),
                other => panic!("{at}: unknown act {other:?}"),
            }
        } else if let Some(expect) = s["expect"].as_str() {
            match expect {
                "open_ok" => {
                    ch = Some(Arc::new(
                        opened
                            .recv()
                            .unwrap()
                            .unwrap_or_else(|e| panic!("{at}: open: {e}")),
                    ));
                }
                "open_err" => match opened.recv().unwrap() {
                    Err(Error::OpenRefused { code, .. }) => assert_eq!(code, num(s, "code")),
                    other => panic!("{at}: {other:?}"),
                },
                "incoming" => {
                    let i = mux.accept(WAIT).unwrap();
                    assert_eq!(i.channel_type(), text(s, "type"), "{at}");
                    incoming = Some(i);
                }
                "read" => {
                    let want = unhex(s, "data");
                    let mut got = vec![0u8; want.len()];
                    let mut r: &Channel = ch.as_ref().unwrap();
                    r.read_exact(&mut got).unwrap();
                    assert_eq!(got, want, "{at}");
                }
                "read_echo" => {
                    // The data, then the marker at exactly that position.
                    let want = unhex(s, "data");
                    let mut got = Vec::new();
                    let mut buf = vec![0u8; want.len() + 1];
                    let c = ch.as_ref().unwrap();
                    loop {
                        let (n, ack) = c
                            .receive_echo(&mut buf)
                            .unwrap_or_else(|e| panic!("{at}: read_echo: {e}"));
                        got.extend_from_slice(&buf[..n]);
                        if ack != 0 {
                            assert_eq!((ack, &got), (num64(s, "input_seq"), &want), "{at}");
                            break;
                        }
                    }
                }
                "read_eof" => {
                    let mut rest = Vec::new();
                    let mut r: &Channel = ch.as_ref().unwrap();
                    r.read_to_end(&mut rest).unwrap();
                    assert!(rest.is_empty(), "{at}: {rest:?}");
                }
                "reply" => {
                    let ok = replied.recv_timeout(WAIT).unwrap().unwrap();
                    assert_eq!(ok, s["ok"].as_bool().unwrap_or(false), "{at}");
                }
                "request" => {
                    let r = ch.as_ref().unwrap().next_request().unwrap();
                    assert_eq!(r.kind(), text(s, "req"), "{at}");
                    peer_request = Some(r);
                }
                "quiet" => peer.quiet(),
                "violation" => {
                    assert_eq!(peer.next(), None, "{at}: want the connection closed");
                    violated = true;
                }
                other => panic!("{at}: unknown expectation {other:?}"),
            }
        }
    }
    if !violated {
        peer.quiet();
    }
    let _ = peer.conn.flush();
}

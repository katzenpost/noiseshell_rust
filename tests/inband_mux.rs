//! The in-band multiplexer. Mirrors `mux/inbandmux/inbandmux_test.go` and
//! the close and late-reply cases of its `stress_test.go`.

mod common;

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::channel::Registry;
use noisesh::mux::inband::{Channel, Mux, Policy};
use noisesh::mux::{Caps, Conn, Error, OPEN_ERR_REFUSED, OPEN_ERR_UNKNOWN_TYPE};
use noisesh::noise::{self, Handshake};

const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
const WAIT: Duration = Duration::from_secs(10);

/// A socket that counts the records (writes) it sends.
struct CountingConn {
    socket: UnixStream,
    writes: Arc<AtomicUsize>,
    caps: Caps,
}

impl Read for CountingConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buf)
    }
}

impl Write for CountingConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Conn for CountingConn {
    fn try_clone(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(CountingConn {
            socket: self.socket.try_clone()?,
            writes: Arc::clone(&self.writes),
            caps: self.caps,
        }))
    }
    fn shutdown(&self) -> io::Result<()> {
        self.socket.shutdown(std::net::Shutdown::Both)
    }
    fn caps(&self) -> Caps {
        self.caps
    }
}

struct Pair {
    a: Mux,
    b: Mux,
    a_writes: Arc<AtomicUsize>,
}

/// Runs a real XX handshake over a socket pair and starts a mux on each
/// end; `tune` adjusts both policies.
fn pair_with(caps: Caps, tune: impl Fn(&mut Policy)) -> Pair {
    let protocol = common::protocol(XX);
    let (a, b) = UnixStream::pair().unwrap();
    let a_writes = Arc::new(AtomicUsize::new(0));
    let mut a = CountingConn {
        socket: a,
        writes: Arc::clone(&a_writes),
        caps,
    };
    let mut b = CountingConn {
        socket: b,
        writes: Arc::new(AtomicUsize::new(0)),
        caps,
    };
    let responder = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
    let responder = thread::spawn(move || (noise::run(responder, &mut b, &[]).unwrap().0, b));
    let initiator =
        Handshake::initiator(&protocol, common::static_key(&protocol), None, &[]).unwrap();
    let a_session = noise::run(initiator, &mut a, &[]).unwrap().0;
    let (b_session, b) = responder.join().unwrap();
    a_writes.store(0, Ordering::SeqCst);

    let mut policy = Policy::for_caps(caps);
    tune(&mut policy);
    Pair {
        a: Mux::with_policy(Box::new(a), a_session, policy.clone()).unwrap(),
        b: Mux::with_policy(Box::new(b), b_session, policy).unwrap(),
        a_writes,
    }
}

fn pair(caps: Caps) -> Pair {
    pair_with(caps, |_| {})
}

/// Opens a channel from `from` and accepts it on `to`.
fn open_pair(from: &Mux, to: &Mux, channel_type: &str) -> (Channel, Channel) {
    thread::scope(|s| {
        let acceptor = s.spawn(|| {
            let incoming = to.accept(WAIT).unwrap();
            assert_eq!(incoming.channel_type(), channel_type);
            incoming.accept().unwrap()
        });
        let opened = from.open(channel_type, vec![], WAIT).unwrap();
        (opened, acceptor.join().unwrap())
    })
}

fn read_exactly(mut reader: impl Read, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).unwrap();
    buf
}

fn read_to_end(mut reader: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).unwrap();
    buf
}

#[test]
fn open_both_directions_and_interleave() {
    let p = pair(Caps {
        rtt_hint: Duration::from_millis(1),
        record_size_hint: 0,
    });
    let (a1, b1) = open_pair(&p.a, &p.b, "session");
    let (b2, a2) = open_pair(&p.b, &p.a, "file");
    assert_eq!((a1.channel_type(), b2.channel_type()), ("session", "file"));

    let writers: [(&Channel, &[u8]); 4] =
        [(&a1, b"one"), (&b1, b"uno"), (&b2, b"two"), (&a2, b"dos")];
    for _ in 0..20 {
        for (mut writer, message) in writers {
            writer.write_all(message).unwrap();
        }
    }
    for (reader, message) in [(&b1, b"one"), (&a1, b"uno"), (&a2, b"two"), (&b2, b"dos")] {
        assert_eq!(read_exactly(reader, 60), message.repeat(20));
    }

    b1.stderr().write_all(b"warn").unwrap();
    assert_eq!(read_exactly(a1.stderr(), 4), b"warn");
}

#[test]
fn open_rejected_with_params() {
    let p = pair(Caps::default());
    let params = vec![0xa1, 0x00, 0x01];
    thread::scope(|s| {
        s.spawn(|| {
            let incoming = p.b.accept(WAIT).unwrap();
            assert_eq!(incoming.params(), [0xa1, 0x00, 0x01]);
            incoming
                .reject(OPEN_ERR_UNKNOWN_TYPE, "no such type")
                .unwrap();
        });
        let err = p.a.open("bogus", params.clone(), WAIT).unwrap_err();
        assert!(
            matches!(err, Error::OpenRefused { code: OPEN_ERR_UNKNOWN_TYPE, ref message } if message == "no such type"),
            "{err}"
        );
    });
}

#[test]
fn request_and_reply() {
    let p = pair(Caps::default());
    let (a, b) = open_pair(&p.a, &p.b, "session");
    thread::scope(|s| {
        s.spawn(|| {
            let request = b.next_request().unwrap();
            assert_eq!((request.kind(), request.params()), ("exec", &[0xa0][..]));
            request.reply(true, vec![0xa1, 0x01, 0x02]).unwrap();
            b.next_request().unwrap().reply(false, vec![]).unwrap();
        });
        assert_eq!(
            a.request("exec", vec![0xa0], WAIT).unwrap(),
            (true, vec![0xa1, 0x01, 0x02])
        );
        assert_eq!(a.request("pty", vec![], WAIT).unwrap(), (false, vec![]));
    });
}

#[test]
fn half_close() {
    let p = pair(Caps::default());
    let (a, b) = open_pair(&p.a, &p.b, "session");
    (&a).write_all(b"last words").unwrap();
    a.close_write().unwrap();
    assert_eq!(read_to_end(&b), b"last words");

    (&b).write_all(b"still here").unwrap();
    assert_eq!(read_exactly(&a, 10), b"still here");
    assert!(matches!(a.send(b"x"), Err(Error::Closed)));

    a.close_read().unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        match b.send(b"into the void") {
            Err(Error::PeerStoppedReading) => break,
            Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            other => panic!("want PeerStoppedReading, got {other:?}"),
        }
    }

    b.close().unwrap();
    assert!(read_to_end(&a).is_empty());
    let deadline = Instant::now() + WAIT;
    loop {
        match a.request("exit_status", vec![], WAIT) {
            Err(Error::Closed) => break,
            _ if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            other => panic!("want Closed, got {other:?}"),
        }
    }
}

#[test]
fn window_exhaustion_blocks_until_credit() {
    const WINDOW: usize = 64 * 1024;
    let p = pair_with(Caps::default(), |policy| policy.window = WINDOW as u32);
    let (a, b) = open_pair(&p.a, &p.b, "file");
    let payload = vec![7; WINDOW];
    (&a).write_all(&payload).unwrap();
    thread::scope(|s| {
        let blocked = s.spawn(|| (&a).write_all(&[8]));
        thread::sleep(Duration::from_millis(300));
        assert!(
            !blocked.is_finished(),
            "a write beyond the window returned early"
        );
        let got = read_exactly(&b, WINDOW + 1);
        blocked.join().unwrap().unwrap();
        assert_eq!(&got[..WINDOW], &payload[..]);
        assert_eq!(got[WINDOW], 8);
    });
}

#[test]
fn many_small_writes_make_one_record() {
    let p = pair_with(
        Caps {
            rtt_hint: Duration::from_millis(400),
            record_size_hint: 0,
        },
        |policy| policy.collection_delay = Duration::from_millis(100),
    );
    let (a, b) = open_pair(&p.a, &p.b, "session");
    let before = p.a_writes.load(Ordering::SeqCst);
    for i in 0..50u8 {
        (&a).write_all(&[i]).unwrap();
    }
    assert_eq!(read_exactly(&b, 50), (0..50).collect::<Vec<u8>>());
    assert_eq!(
        p.a_writes.load(Ordering::SeqCst) - before,
        1,
        "50 small writes, one record"
    );

    let before = p.a_writes.load(Ordering::SeqCst);
    (&a).write_all(b"now").unwrap();
    let start = Instant::now();
    p.a.flush().unwrap();
    assert_eq!(read_exactly(&b, 3), b"now");
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "flush took {:?}",
        start.elapsed()
    );
    assert_eq!(p.a_writes.load(Ordering::SeqCst) - before, 1);
}

/// On a transport whose send clock is seconds, control frames leave at
/// once and take the data queued before them (phase 5a, spec 4.1): an
/// open, a request and its reply cost one round trip each, not a clock
/// tick, and a keystroke alone still waits for the clock.
#[test]
fn control_frames_skip_a_slow_clock() {
    let p = pair(Caps {
        rtt_hint: Duration::from_secs(20),
        record_size_hint: 0,
    });
    let start = Instant::now();
    let (a, b) = open_pair(&p.a, &p.b, "session");
    (&a).write_all(b"abc").unwrap();
    let mut probe = [0u8; 3];
    thread::sleep(Duration::from_millis(300));
    thread::scope(|s| {
        let server = s.spawn(|| {
            let request = b.next_request().unwrap();
            // The data queued before the request arrived with it.
            assert_eq!(read_exactly(&b, 3), b"abc");
            request.reply(true, vec![0xa0]).unwrap();
        });
        let (ok, params) = a.request("exec", vec![0xa0], WAIT).unwrap();
        assert!(ok);
        assert_eq!(params, [0xa0]);
        server.join().unwrap();
    });
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "open, request and reply took {:?} on a 10 s clock",
        start.elapsed()
    );
    // Data alone waits for the clock.
    (&b).write_all(b"xyz").unwrap();
    let waited = Instant::now();
    (&a).read_exact(&mut probe).unwrap();
    assert_eq!(&probe, b"xyz");
    assert!(
        waited.elapsed() >= Duration::from_secs(5),
        "data left before the clock ({:?})",
        waited.elapsed()
    );
}

#[test]
fn large_write_splits_into_frames() {
    let p = pair(Caps::default());
    let (a, b) = open_pair(&p.a, &p.b, "file");
    let big = b"abcdefgh".repeat(100 * 1024 / 8);
    thread::scope(|s| {
        s.spawn(|| {
            (&a).write_all(&big).unwrap();
            a.close_write().unwrap();
        });
        assert_eq!(read_to_end(&b), big);
    });
}

#[test]
fn remainder_after_a_full_record_is_sent_on_the_clock() {
    let p = pair_with(Caps::default(), |policy| {
        policy.collection_delay = Duration::from_millis(500)
    });
    let (a, b) = open_pair(&p.a, &p.b, "session");
    let part = vec![9; 30_000];
    for _ in 0..3 {
        (&a).write_all(&part).unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    let start = Instant::now();
    assert_eq!(
        read_exactly(&b, 90_000),
        [part.clone(), part.clone(), part].concat()
    );
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn closing_the_mux_fails_everything() {
    let p = pair(Caps::default());
    let (a, _b) = open_pair(&p.a, &p.b, "session");
    p.a.close();
    assert!(matches!(a.send(b"x"), Err(Error::Closed)));
    assert!(matches!(
        p.a.open("session", vec![], WAIT),
        Err(Error::Closed)
    ));
    assert!(
        p.b.accept(WAIT).is_err(),
        "the peer sees the connection go away"
    );
}

#[test]
fn ping_pong() {
    let p = pair(Caps::default());
    p.a.ping(WAIT).unwrap();
    p.b.ping(WAIT).unwrap();
}

#[test]
fn rekey_keeps_the_stream_going() {
    let p = pair_with(Caps::default(), |policy| policy.rekey_after_bytes = 1000);
    let (a, b) = open_pair(&p.a, &p.b, "session");
    thread::scope(|s| {
        s.spawn(|| {
            for i in 0..200u32 {
                (&a).write_all(&i.to_be_bytes().repeat(100)).unwrap();
                p.a.flush().unwrap();
            }
        });
        for i in 0..200u32 {
            assert_eq!(read_exactly(&b, 400), i.to_be_bytes().repeat(100));
        }
    });
    (&b).write_all(b"back").unwrap();
    assert_eq!(read_exactly(&a, 4), b"back");
}

#[test]
fn frames_after_a_local_close_do_not_fail_the_connection() {
    for _ in 0..20 {
        let p = pair(Caps {
            rtt_hint: Duration::from_millis(50),
            record_size_hint: 0,
        });
        let (a, b) = open_pair(&p.a, &p.b, "session");
        thread::scope(|s| {
            s.spawn(|| {
                let _ = b.send(b"late data");
                let _ = b.stderr().send(b"late err");
                let _ = b.request("exit_status", vec![], Duration::from_millis(200));
                let _ = b.close_write();
            });
            a.close().unwrap();
        });
        let (c, d) = open_pair(&p.a, &p.b, "session");
        (&c).write_all(b"alive").unwrap();
        assert_eq!(read_exactly(&d, 5), b"alive");
    }
}

#[test]
fn an_abandoned_open_is_closed() {
    let p = pair(Caps::default());
    assert!(matches!(
        p.a.open("session", vec![], Duration::ZERO),
        Err(Error::TimedOut)
    ));
    let incoming = p.b.accept(WAIT).unwrap();
    let channel = incoming.accept().unwrap();
    assert!(
        read_to_end(&channel).is_empty(),
        "the abandoned channel ends with EOF"
    );

    let (c, d) = open_pair(&p.a, &p.b, "session");
    (&c).write_all(b"ok").unwrap();
    assert_eq!(read_exactly(&d, 2), b"ok");
}

#[test]
fn both_sides_closing_at_once_leaves_no_channels() {
    let p = pair(Caps::default());
    for _ in 0..50 {
        let (a, b) = open_pair(&p.a, &p.b, "session");
        thread::scope(|s| {
            s.spawn(|| a.close().unwrap());
            s.spawn(|| b.close().unwrap());
        });
    }
    assert_healthy(&p);
}

#[test]
fn late_replies_to_abandoned_requests_are_dropped() {
    let p = pair(Caps::default());
    let (a, b) = open_pair(&p.a, &p.b, "session");
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..10 {
                let request = b.next_request().unwrap();
                thread::sleep(Duration::from_millis(20));
                request.reply(true, vec![]).unwrap();
            }
        });
        for _ in 0..10 {
            assert!(matches!(
                a.request("exec", vec![], Duration::from_millis(1)),
                Err(Error::TimedOut)
            ));
        }
    });
    drop((a, b));
    assert_healthy(&p);
}

#[test]
fn registry_rejects_stub_and_unknown_types() {
    let p = pair(Caps::default());
    let registry = Registry::default();
    for (channel_type, code) in [
        ("session", OPEN_ERR_REFUSED),
        ("file", OPEN_ERR_REFUSED),
        ("agent", OPEN_ERR_UNKNOWN_TYPE),
    ] {
        thread::scope(|s| {
            s.spawn(|| assert!(registry.serve(p.b.accept(WAIT).unwrap()).is_err()));
            let err = p.a.open(channel_type, vec![], WAIT).unwrap_err();
            assert!(
                matches!(err, Error::OpenRefused { code: c, .. } if c == code),
                "{channel_type}: {err}"
            );
        });
    }
}

/// Both muxes answer a ping and, once close handshakes settle, hold no
/// channels.
fn assert_healthy(p: &Pair) {
    p.a.ping(WAIT).unwrap();
    p.b.ping(WAIT).unwrap();
    let deadline = Instant::now() + WAIT;
    while p.a.open_channels() + p.b.open_channels() > 0 {
        assert!(
            Instant::now() < deadline,
            "channels leaked: {} and {}",
            p.a.open_channels(),
            p.b.open_channels()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn send_interval_follows_the_rtt() {
    for (rtt, want) in [(0, 20), (1, 20), (100, 50), (500, 250), (30_000, 15_000)] {
        let caps = Caps {
            rtt_hint: Duration::from_millis(rtt),
            record_size_hint: 0,
        };
        assert_eq!(
            noisesh::mux::send_interval(caps),
            Duration::from_millis(want),
            "rtt {rtt}ms"
        );
    }
}

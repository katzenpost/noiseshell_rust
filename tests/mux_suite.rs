//! One suite for both multiplexers, as noiseshell_go's `mux/muxtest`: the
//! channel layer must not be able to tell them apart.

mod common;

use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use noisesh::mux::{Channel, Error, Mux, OPEN_ERR_UNKNOWN_TYPE};

const WAIT: Duration = Duration::from_secs(10);
const BULK: usize = 10 << 20;

type Factory = fn() -> (Mux, Mux);

fn open_pair(a: &Mux, b: &Mux, channel_type: &str) -> (Channel, Channel) {
    thread::scope(|s| {
        let accepted = s.spawn(|| {
            let incoming = b.accept(WAIT).unwrap();
            assert_eq!(incoming.channel_type(), channel_type);
            incoming.accept().unwrap()
        });
        let opened = a.open(channel_type, Vec::new(), WAIT).unwrap();
        (opened, accepted.join().unwrap())
    })
}

fn read_exactly(mut r: impl Read, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).unwrap();
    buf
}

fn read_all(mut r: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    r.read_to_end(&mut buf).unwrap();
    buf
}

fn interleave(f: Factory) {
    let (ma, mb) = f();
    let (a1, b1) = open_pair(&ma, &mb, "session");
    let (b2, a2) = open_pair(&mb, &ma, "file");
    assert_eq!(
        [
            a1.channel_type(),
            b1.channel_type(),
            b2.channel_type(),
            a2.channel_type()
        ],
        ["session", "session", "file", "file"]
    );
    let pairs: [(&Channel, &Channel, &[u8]); 4] = [
        (&a1, &b1, b"one"),
        (&b1, &a1, b"uno"),
        (&b2, &a2, b"two"),
        (&a2, &b2, b"dos"),
    ];
    for _ in 0..20 {
        for (w, _, m) in pairs {
            let mut w = w;
            w.write_all(m).unwrap();
        }
    }
    for (_, r, m) in pairs {
        assert_eq!(read_exactly(r, m.len() * 20), m.repeat(20));
    }
    b1.stderr().write_all(b"warn").unwrap();
    a1.stderr().write_all(b"back").unwrap();
    assert_eq!(read_exactly(a1.stderr(), 4), b"warn");
    assert_eq!(read_exactly(b1.stderr(), 4), b"back");
    assert!(a1.id() != 0 || b1.id() != 0, "not both the control id");
}

fn open_rejected_and_params(f: Factory) {
    let (ma, mb) = f();
    let params = vec![0xa1, 0x00, 0x01];
    thread::scope(|s| {
        s.spawn(|| {
            let incoming = mb.accept(WAIT).unwrap();
            assert_eq!(incoming.params(), [0xa1, 0x00, 0x01]);
            incoming
                .reject(OPEN_ERR_UNKNOWN_TYPE, "no such type")
                .unwrap();
        });
        let err = ma.open("bogus", params, WAIT).unwrap_err();
        assert_eq!(
            err,
            Error::OpenRefused {
                code: OPEN_ERR_UNKNOWN_TYPE,
                message: "no such type".into()
            }
        );
    });
    let (c, d) = open_pair(&ma, &mb, "session");
    (&c).write_all(b"ok").unwrap();
    assert_eq!(read_exactly(&d, 2), b"ok");
}

fn request_reply(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "session");
    thread::scope(|s| {
        s.spawn(|| {
            let req = b.next_request().unwrap();
            assert_eq!((req.kind(), req.params()), ("exec", &[0xa0][..]));
            req.reply(true, vec![0xa1, 0x01, 0x02]).unwrap();
            b.next_request().unwrap().reply(false, Vec::new()).unwrap();
        });
        assert_eq!(
            a.request("exec", vec![0xa0], WAIT).unwrap(),
            (true, vec![0xa1, 0x01, 0x02])
        );
        assert!(!a.request("pty", Vec::new(), WAIT).unwrap().0);
    });
    thread::scope(|s| {
        s.spawn(|| a.next_request().unwrap().reply(true, Vec::new()).unwrap());
        assert!(b.request("exit_status", Vec::new(), WAIT).unwrap().0);
    });
}

fn half_close(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "session");
    (&a).write_all(b"last words").unwrap();
    a.close_write().unwrap();
    assert_eq!(read_all(&b), b"last words");
    (&b).write_all(b"still here").unwrap();
    assert_eq!(read_exactly(&a, 10), b"still here");
    assert_eq!(a.send(b"x"), Err(Error::Closed));
    thread::scope(|s| {
        s.spawn(|| b.next_request().unwrap().reply(true, Vec::new()).unwrap());
        assert!(a.request("signal", Vec::new(), WAIT).unwrap().0);
    });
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
    read_all(&a);
    let deadline = Instant::now() + WAIT;
    loop {
        match a.request("exit_status", Vec::new(), WAIT) {
            Err(Error::Closed) => break,
            other if Instant::now() > deadline => panic!("want Closed, got {other:?}"),
            _ => thread::sleep(Duration::from_millis(5)),
        }
    }
    assert!(b.next_request().is_none(), "requests end with the channel");
}

fn request_ordered_after_data(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "session");
    let payload = b"output line\n".repeat(1000);
    thread::scope(|s| {
        s.spawn(|| {
            (&b).write_all(&payload).unwrap();
            b.stderr().write_all(b"diag").unwrap();
            b.close_write().unwrap();
            let _ = b.request("exit_status", vec![0xa1, 0x00, 0x07], WAIT);
            b.close().unwrap();
        });
        let mut status = None;
        while let Some(req) = a.next_request() {
            if req.kind() == "exit_status" {
                status = Some(req.params().to_vec());
                req.reply(true, Vec::new()).unwrap();
            }
        }
        assert_eq!(read_all(&a), payload);
        assert_eq!(read_all(a.stderr()), b"diag");
        assert_eq!(status, Some(vec![0xa1, 0x00, 0x07]));
    });
}

fn large_write(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "file");
    let big = b"abcdefgh".repeat(100 * 1024 / 8);
    thread::scope(|s| {
        s.spawn(|| {
            (&a).write_all(&big).unwrap();
            a.close_write().unwrap();
        });
        assert_eq!(read_all(&b), big);
    });
}

fn bulk_round_trip(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "file");
    let data: Vec<u8> = (0..BULK).map(|i| (i * 7 + i / 251) as u8).collect();
    thread::scope(|s| {
        for w in [&a, &b] {
            let data = &data;
            s.spawn(move || {
                (&*w).write_all(data).unwrap();
                w.close_write().unwrap();
            });
        }
        for r in [&a, &b] {
            let data = &data;
            s.spawn(move || assert!(read_all(r) == *data));
        }
    });
}

fn many_channels(f: Factory) {
    let (ma, mb) = f();
    let mb = Arc::new(mb);
    const N: usize = 32;
    let server = {
        let mb = Arc::clone(&mb);
        thread::spawn(move || {
            for _ in 0..N {
                let ch = mb.accept(WAIT).unwrap().accept().unwrap();
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match ch.receive(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if (&ch).write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = ch.close();
                });
            }
        })
    };
    thread::scope(|s| {
        for i in 0..N {
            let ma = &ma;
            s.spawn(move || {
                let ch = ma.open("session", Vec::new(), WAIT).unwrap();
                let msg = vec![u8::try_from(i).unwrap(); 1000 + i];
                (&ch).write_all(&msg).unwrap();
                ch.close_write().unwrap();
                assert_eq!(read_all(&ch), msg, "channel {i}");
            });
        }
    });
    server.join().unwrap();
}

fn close_fails_everything(f: Factory) {
    let (ma, mb) = f();
    let (a, _b) = open_pair(&ma, &mb, "session");
    ma.close();
    assert_eq!(a.send(b"x"), Err(Error::Closed));
    assert_eq!(
        ma.open("session", Vec::new(), WAIT).unwrap_err(),
        Error::Closed
    );
    assert!(mb.accept(WAIT).is_err(), "the peer sees the connection go");
}

fn frames_after_local_close(f: Factory) {
    for _ in 0..10 {
        let (ma, mb) = f();
        let (a, b) = open_pair(&ma, &mb, "session");
        let late = thread::spawn(move || {
            let _ = (&b).write_all(b"late data");
            let _ = b.stderr().write_all(b"late err");
            let _ = b.request("exit_status", Vec::new(), Duration::from_secs(2));
            let _ = b.close_write();
        });
        a.close().unwrap();
        let (c, d) = open_pair(&ma, &mb, "session");
        (&c).write_all(b"alive").unwrap();
        assert_eq!(read_exactly(&d, 5), b"alive");
        ma.close();
        mb.close();
        late.join().unwrap();
    }
}

fn open_abandoned(f: Factory) {
    let (ma, mb) = f();
    thread::scope(|s| {
        let accepted = s.spawn(|| {
            let incoming = mb.accept(WAIT).unwrap();
            thread::sleep(Duration::from_millis(300));
            incoming.accept().unwrap()
        });
        let err = ma.open("session", Vec::new(), Duration::from_millis(100));
        assert_eq!(err.unwrap_err(), Error::TimedOut);
        let ch = accepted.join().unwrap();
        assert!(read_all(&ch).is_empty(), "the abandoned channel ends");
    });
    let (c, d) = open_pair(&ma, &mb, "session");
    (&c).write_all(b"ok").unwrap();
    assert_eq!(read_exactly(&d, 2), b"ok");
}

fn healthy(f: Factory) {
    let (ma, mb) = f();
    ma.ping(WAIT).unwrap();
    mb.ping(WAIT).unwrap();
    {
        let _ = open_pair(&ma, &mb, "session");
    }
    let deadline = Instant::now() + WAIT;
    while ma.open_channels() + mb.open_channels() > 0 {
        assert!(Instant::now() < deadline, "channels leaked");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ma.closed().is_none());
    ma.close();
    assert_eq!(ma.closed(), Some(Error::Closed));
}

fn global_requests(f: Factory) {
    let (ma, mb) = f();
    thread::scope(|s| {
        s.spawn(|| {
            let req = mb.accept_global(WAIT).unwrap();
            assert_eq!((req.kind(), req.params()), ("tcpip_forward", &[0xa0][..]));
            req.reply(true, vec![0xa1, 0x00, 0x01]).unwrap();
            // Dropping a request unanswered answers false.
            drop(mb.accept_global(WAIT).unwrap());
        });
        assert_eq!(
            ma.global("tcpip_forward", vec![0xa0], WAIT).unwrap(),
            (true, vec![0xa1, 0x00, 0x01])
        );
        assert!(!ma.global("other", Vec::new(), WAIT).unwrap().0);
    });
    // Unanswered within the timeout, then answered late: the late reply
    // is dropped and the connection stays healthy.
    assert_eq!(
        ma.global("slow", Vec::new(), Duration::from_millis(50)),
        Err(Error::TimedOut)
    );
    mb.accept_global(WAIT)
        .unwrap()
        .reply(true, Vec::new())
        .unwrap();
    ma.ping(WAIT).unwrap();
    assert!(ma.closed().is_none() && mb.closed().is_none());
    // Both directions.
    thread::scope(|s| {
        s.spawn(|| {
            ma.accept_global(WAIT)
                .unwrap()
                .reply(true, Vec::new())
                .unwrap()
        });
        assert!(mb.global("back", Vec::new(), WAIT).unwrap().0);
    });
    assert_eq!(
        ma.accept_global(Duration::from_millis(10)).unwrap_err(),
        Error::TimedOut
    );
    ma.close();
    assert_eq!(ma.global("x", Vec::new(), WAIT), Err(Error::Closed));
    assert_eq!(ma.accept_global(WAIT).unwrap_err(), Error::Closed);
}

/// echo_ack markers reach a marked read at their place in the data
/// stream, one with no data after it included, and a plain read skips
/// them (phase 5b).
fn echo_ack_in_stream_order(f: Factory) {
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "session");
    a.send(b"ab").unwrap();
    a.echo_ack(5).unwrap();
    a.send(b"cd").unwrap();
    a.echo_ack(7).unwrap();
    ma.flush().unwrap();
    let mut buf = [0u8; 64];
    let mut got: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut total = 0;
    while total < 4 || got.last().is_none_or(|(_, ack)| *ack != 7) {
        let (n, ack) = b.receive_echo(&mut buf).unwrap();
        total += n;
        got.push((buf[..n].to_vec(), ack));
    }
    // Reads may split the data further, but never across a marker.
    let mut data = Vec::new();
    let mut acks = Vec::new();
    for (bytes, ack) in &got {
        data.extend_from_slice(bytes);
        if *ack != 0 {
            acks.push(*ack);
            let want: &[u8] = if *ack == 5 { b"ab" } else { b"abcd" };
            assert_eq!(data, want, "ack {ack}: {got:?}");
        }
    }
    assert_eq!(
        (data.as_slice(), acks.as_slice()),
        (&b"abcd"[..], &[5, 7][..])
    );
    a.send(b"e").unwrap();
    a.echo_ack(9).unwrap();
    a.send(b"f").unwrap();
    ma.flush().unwrap();
    assert_eq!(read_exactly(&b, 2), b"ef");
}

/// Echo stress parameters: writes of up to one and a half frames, so one
/// write is several frames, and reads of up to three.
const ECHO_STRESS_WRITES: usize = 300;
const ECHO_STRESS_MAX_WRITE: usize = noisesh::frame::MAX_PAYLOAD * 3 / 2;
const ECHO_STRESS_MAX_READ: usize = 3 * noisesh::frame::MAX_PAYLOAD;

/// A small generator for the stress test's sizes and pauses.
struct Rng(u64);

impl Rng {
    fn seeded(stream: u64) -> Rng {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64);
        Rng((seed ^ stream.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n as u64) as usize
    }
}

/// An echo_ack is positioned exactly after the data written before it.
/// A writer and an acker run concurrently with random sizes and pauses,
/// and the reader checks each acknowledgement against the sender's count
/// of bytes written when it was sent. `serialized` is the session
/// server's discipline (writes and acks under one lock): the position
/// must be exact. Without it an ack may fall inside a write in progress,
/// and its position must lie between the bytes whose write had returned
/// when the ack began and those whose write had begun when it returned.
fn echo_ack_stress(f: Factory, serialized: bool) {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct Counts {
        begun: u64,
        completed: u64,
        pos: HashMap<u64, (u64, u64)>,
        last_seq: u64,
    }
    let (ma, mb) = f();
    let (a, b) = open_pair(&ma, &mb, "session");
    let serial = Mutex::new(());
    let counts = Mutex::new(Counts::default());
    let writing_done = AtomicBool::new(false);
    let mut r = Rng::seeded(1);
    let sizes: Vec<usize> = (0..ECHO_STRESS_WRITES)
        .map(|_| 1 + r.below(ECHO_STRESS_MAX_WRITE))
        .collect();
    let total: u64 = sizes.iter().map(|n| *n as u64).sum();
    thread::scope(|s| {
        let writer = s.spawn(|| {
            let buf = vec![7u8; ECHO_STRESS_MAX_WRITE];
            let mut wr = Rng::seeded(2);
            for n in &sizes {
                let guard = serialized.then(|| serial.lock().unwrap());
                counts.lock().unwrap().begun += *n as u64;
                let written = a.send(&buf[..*n]);
                counts.lock().unwrap().completed += *n as u64;
                drop(guard);
                written.unwrap();
                if wr.below(4) == 0 {
                    thread::yield_now();
                }
            }
            writing_done.store(true, Ordering::Release);
        });
        let acker = s.spawn(|| {
            let mut ar = Rng::seeded(3);
            for seq in 1u64.. {
                if writing_done.load(Ordering::Acquire) {
                    // A last one after everything.
                    {
                        let mut c = counts.lock().unwrap();
                        let done = c.completed;
                        c.pos.insert(seq, (done, done));
                        c.last_seq = seq;
                    }
                    a.echo_ack(seq).unwrap();
                    ma.flush().unwrap();
                    return;
                }
                let guard = serialized.then(|| serial.lock().unwrap());
                let lo = counts.lock().unwrap().completed;
                a.echo_ack(seq).unwrap();
                {
                    let mut c = counts.lock().unwrap();
                    let hi = c.begun;
                    c.pos.insert(seq, (lo, hi));
                }
                drop(guard);
                if ar.below(4) != 0 {
                    thread::yield_now();
                } else {
                    thread::sleep(Duration::from_micros(ar.below(1000) as u64));
                }
            }
        });
        let mut rr = Rng::seeded(4);
        let mut buf = vec![0u8; ECHO_STRESS_MAX_READ];
        let (mut read, mut last, mut acks) = (0u64, 0u64, 0usize);
        loop {
            let finished = {
                let c = counts.lock().unwrap();
                read >= total && c.last_seq != 0 && last == c.last_seq
            };
            if finished {
                break;
            }
            let len = 1 + rr.below(ECHO_STRESS_MAX_READ);
            let (n, ack) = b.receive_echo(&mut buf[..len]).unwrap();
            read += n as u64;
            if ack == 0 {
                continue;
            }
            acks += 1;
            assert!(ack > last, "ack {ack} after {last}");
            last = ack;
            // The acker records the bounds just after echo_ack returns;
            // the reader can be faster.
            let (lo, hi) = loop {
                if let Some(p) = counts.lock().unwrap().pos.get(&ack) {
                    break *p;
                }
                thread::yield_now();
            };
            if serialized {
                assert_eq!(lo, hi, "serialised ack {ack}");
            }
            assert!(
                (lo..=hi).contains(&read),
                "ack {ack} reported after {read} bytes, sent between {lo} and {hi}"
            );
        }
        writer.join().unwrap();
        acker.join().unwrap();
        assert_eq!(read, total);
        assert!(acks > 0);
    });
}

macro_rules! suite {
    ($module:ident, $factory:path) => {
        mod $module {
            use super::*;
            #[test]
            fn echo_ack_in_stream_order() {
                super::echo_ack_in_stream_order($factory);
            }
            #[test]
            fn echo_ack_position_serialized() {
                super::echo_ack_stress($factory, true);
            }
            #[test]
            fn echo_ack_position_concurrent() {
                super::echo_ack_stress($factory, false);
            }
            #[test]
            fn interleave() {
                super::interleave($factory);
            }
            #[test]
            fn open_rejected_and_params() {
                super::open_rejected_and_params($factory);
            }
            #[test]
            fn request_reply() {
                super::request_reply($factory);
            }
            #[test]
            fn half_close() {
                super::half_close($factory);
            }
            #[test]
            fn request_ordered_after_data() {
                super::request_ordered_after_data($factory);
            }
            #[test]
            fn large_write() {
                super::large_write($factory);
            }
            #[test]
            fn bulk_round_trip() {
                super::bulk_round_trip($factory);
            }
            #[test]
            fn many_channels() {
                super::many_channels($factory);
            }
            #[test]
            fn close_fails_everything() {
                super::close_fails_everything($factory);
            }
            #[test]
            fn frames_after_local_close() {
                super::frames_after_local_close($factory);
            }
            #[test]
            fn open_abandoned() {
                super::open_abandoned($factory);
            }
            #[test]
            fn healthy() {
                super::healthy($factory);
            }
            #[test]
            fn global_requests() {
                super::global_requests($factory);
            }
        }
    };
}

suite!(inband, common::inband_pair);
suite!(native, common::native_pair);

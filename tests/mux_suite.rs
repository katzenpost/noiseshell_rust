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

macro_rules! suite {
    ($module:ident, $factory:path) => {
        mod $module {
            use super::*;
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

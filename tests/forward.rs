//! Port forwarding over both multiplexers, as noiseshell_go's
//! `forward/forward_test.go` and `robustness_test.go`: `-L`, `-D` and `-R`
//! against a local echo server with half-close propagation, the policy's
//! refusals, cancel, and a slow connect or a dead connection that must not
//! stall anything else.

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use noisesh::cancel::Cancel;
use noisesh::channel::{TYPE_DIRECT_TCP, TYPE_FORWARDED_TCP};
use noisesh::forward::{
    self, DirectTcp, Error, ForwardedTcp, Forwards, Listener, Policy, REJECT_NOT_ALLOWED, Server,
    Spec, TcpipForward, TcpipForwardReply, dial_addr, listen_addr, parse_dynamic, parse_local,
};
use noisesh::log::Logger;
use noisesh::mux::{self, Mux, OPEN_ERR_REFUSED, OPEN_ERR_UNKNOWN_TYPE};
use noisesh::transport::{self, Options};

const WAIT: Duration = Duration::from_secs(20);
/// TEST-NET-1 (RFC 5737): a connect there never answers.
const BLACKHOLE: &str = "192.0.2.1";
/// Bounds an open that must not wait behind another's connect.
const PROMPT: Duration = Duration::from_secs(5);

type Factory = fn() -> (Mux, Mux);

/// A client and a server mux, the server serving direct_tcp opens and
/// globals under `policy`; the returned token stops the server.
struct Pair {
    client: Arc<Mux>,
    server: Arc<Mux>,
    stop: Cancel,
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.stop.cancel();
        self.client.close();
        self.server.close();
    }
}

fn serve(f: Factory, policy: Policy) -> Pair {
    let (client, server) = f();
    let (client, server) = (Arc::new(client), Arc::new(server));
    let stop = Cancel::new();
    let fw = Arc::new(Server::new(policy, Logger::discard()));
    {
        let (server, fw, stop) = (Arc::clone(&server), Arc::clone(&fw), stop.clone());
        thread::spawn(move || fw.serve_globals(&server, &stop));
    }
    {
        let server = Arc::clone(&server);
        thread::spawn(move || {
            loop {
                let incoming = match server.accept(Duration::from_millis(200)) {
                    Ok(i) => i,
                    Err(mux::Error::TimedOut) => continue,
                    Err(_) => return,
                };
                if incoming.channel_type() == TYPE_DIRECT_TCP {
                    let _ = fw.open_direct(incoming);
                } else {
                    let t = incoming.channel_type().to_string();
                    let _ = incoming.reject(OPEN_ERR_UNKNOWN_TYPE, &t);
                }
            }
        });
    }
    Pair {
        client,
        server,
        stop,
    }
}

/// Accepts the server's forwarded_tcp opens on the client.
fn serve_client(p: &Pair, table: &Arc<Forwards>) {
    let (client, table, stop) = (Arc::clone(&p.client), Arc::clone(table), p.stop.clone());
    thread::spawn(move || forward::serve_forwarded(&client, &table, &stop, &Logger::discard()));
}

/// Echoes until the client half-closes, then half-closes too.
fn echo_server() -> (String, u32) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = u32::from(l.local_addr().unwrap().port());
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            thread::spawn(move || {
                let mut r = c.try_clone().unwrap();
                let _ = std::io::copy(&mut r, &mut c);
                let _ = c.shutdown(Shutdown::Write);
                thread::sleep(Duration::from_millis(50));
            });
        }
    });
    ("127.0.0.1".to_string(), port)
}

/// A -L or -D listener on a loopback port, served until the pair drops.
fn listen(p: &Pair, spec: Spec) -> String {
    let l = Listener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (client, stop) = (Arc::clone(&p.client), p.stop.clone());
    thread::spawn(move || forward::listen_local(&client, l, &spec, &stop, &Logger::discard()));
    addr
}

fn dial(addr: &str) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match TcpStream::connect(addr) {
            Ok(c) => {
                c.set_read_timeout(Some(WAIT)).unwrap();
                c.set_write_timeout(Some(WAIT)).unwrap();
                return c;
            }
            Err(e) if Instant::now() > deadline => panic!("dial {addr}: {e}"),
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Writes `payload`, half-closes, and expects the echo and then EOF: the
/// half-close propagates in both directions.
fn round_trip(addr: &str, payload: &[u8]) {
    let c = dial(addr);
    let echoed = echo_through(c, payload);
    assert!(
        echoed == payload,
        "echo: {} of {} bytes",
        echoed.len(),
        payload.len()
    );
}

fn echo_through(c: TcpStream, payload: &[u8]) -> Vec<u8> {
    let mut w = c.try_clone().unwrap();
    let payload = payload.to_vec();
    let writer = thread::spawn(move || {
        w.write_all(&payload).unwrap();
        w.shutdown(Shutdown::Write).unwrap();
    });
    let mut got = Vec::new();
    (&c).read_to_end(&mut got).unwrap();
    writer.join().unwrap();
    got
}

/// Reads one byte: none must arrive, the connection must end.
fn assert_closed_without_data(addr: &str) {
    let mut c = dial(addr);
    let mut b = [0u8; 1];
    match c.read(&mut b) {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("{n} bytes through a refused forward"),
    }
}

/// A no-auth SOCKS5 CONNECT to `host:port` through `proxy`.
fn socks_connect(proxy: &str, host: &str, port: u32) -> TcpStream {
    let mut c = dial(proxy);
    c.write_all(&[5, 1, 0]).unwrap();
    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr, [5, 0]);
    let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    req.extend(host.as_bytes());
    req.extend(u16::try_from(port).unwrap().to_be_bytes());
    c.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "connect reply {rep:?}");
    c
}

fn local_forward(f: Factory) {
    let p = serve(f, allow(true, false));
    let (host, port) = echo_server();
    let addr = listen(
        &p,
        Spec {
            host,
            port,
            ..Spec::default()
        },
    );
    round_trip(&addr, &b"local forward ".repeat(100_000));
    round_trip(&addr, b"again");
    // Two connections at once share the mux.
    thread::scope(|s| {
        for i in 0..2u8 {
            let addr = &addr;
            s.spawn(move || round_trip(addr, &[i; 300_000]));
        }
    });
    // A destination that refuses: the local connection closes, no data.
    let refused = listen(
        &p,
        Spec {
            host: "127.0.0.1".into(),
            port: 1,
            ..Spec::default()
        },
    );
    assert_closed_without_data(&refused);
}

fn allow(local: bool, remote: bool) -> Policy {
    Policy {
        allow_local: local,
        allow_remote: remote,
        gateway_ports: false,
    }
}

fn local_forward_denied(f: Factory) {
    let p = serve(f, allow(false, true));
    let (host, port) = echo_server();
    let addr = listen(
        &p,
        Spec {
            host: host.clone(),
            port,
            ..Spec::default()
        },
    );
    assert_closed_without_data(&addr);
    // The open itself is refused with OPEN_ERR_REFUSED.
    let params = DirectTcp {
        host,
        port,
        ..DirectTcp::default()
    }
    .encode();
    assert_eq!(
        p.client.open(TYPE_DIRECT_TCP, params, WAIT).unwrap_err(),
        mux::Error::OpenRefused {
            code: OPEN_ERR_REFUSED,
            message: REJECT_NOT_ALLOWED.into()
        }
    );
}

fn dynamic_forward(f: Factory) {
    let p = serve(f, allow(true, false));
    let (host, port) = echo_server();
    let proxy = listen(
        &p,
        Spec {
            dynamic: true,
            ..Spec::default()
        },
    );
    let c = socks_connect(&proxy, &host, port);
    let payload = b"dynamic ".repeat(50_000);
    assert!(echo_through(c, &payload) == payload);
    // The socks transport is a SOCKS5 client too: a refused destination
    // fails its dial, a working one connects.
    let tr = transport::socks::new(&Options {
        proxy: format!("socks5://{proxy}"),
        ..Options::default()
    })
    .unwrap();
    tr.dial(&dial_addr(&host, port), WAIT).unwrap();
    assert!(tr.dial("127.0.0.1:1", WAIT).is_err());
    // SOCKS4 is not spoken: the connection closes.
    let mut raw = dial(&proxy);
    raw.write_all(&[4, 1, 0]).unwrap();
    let mut b = [0u8; 2];
    assert!(matches!(raw.read(&mut b), Ok(0) | Err(_)));
}

/// -D keeps TCP half-close: after the target sends and closes its side,
/// the SOCKS client can still send, as with -L.
fn socks_keeps_half_close(f: Factory) {
    let p = serve(f, allow(true, false));
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = u32::from(target.local_addr().unwrap().port());
    let got = thread::spawn(move || {
        let (mut c, _) = target.accept().unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut b = Vec::new();
        c.read_to_end(&mut b).unwrap();
        b
    });
    let proxy = listen(
        &p,
        Spec {
            dynamic: true,
            ..Spec::default()
        },
    );
    let mut c = socks_connect(&proxy, "127.0.0.1", port);
    let mut greeting = Vec::new();
    c.read_to_end(&mut greeting).unwrap();
    assert_eq!(greeting, b"hello");
    c.write_all(b"upload").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    assert_eq!(got.join().unwrap(), b"upload");
}

fn remote_forward(f: Factory) {
    let p = serve(f, allow(true, true));
    let (host, port) = echo_server();
    let table = Arc::new(Forwards::new());
    serve_client(&p, &table);
    // Port 0: the server allocates and reports it.
    let spec = Spec {
        host: host.clone(),
        port,
        ..Spec::default()
    };
    let got = forward::remote(&p.client, &spec).unwrap();
    assert_ne!(got, 0);
    table.add(&spec.bind_addr, got, spec.clone());
    round_trip(
        &dial_addr("127.0.0.1", got),
        &b"remote forward ".repeat(100_000),
    );
    // A forwarded_tcp for an address the client did not ask for.
    let params = ForwardedTcp {
        bind_addr: "nope".into(),
        bind_port: 1,
        ..ForwardedTcp::default()
    }
    .encode();
    assert!(p.server.open(TYPE_FORWARDED_TCP, params, WAIT).is_err());
    // Cancel: the listener closes; a second cancel fails.
    forward::cancel_remote(&p.client, &spec.bind_addr, got).unwrap();
    assert!(TcpStream::connect(dial_addr("127.0.0.1", got)).is_err());
    assert!(matches!(
        forward::cancel_remote(&p.client, &spec.bind_addr, got),
        Err(Error::RemoteRefused(_))
    ));
    // A fixed port, then the same port again (in use) fails.
    let fixed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        u32::from(l.local_addr().unwrap().port())
    };
    let fixed_spec = Spec {
        bind_addr: "localhost".into(),
        bind_port: fixed,
        ..spec.clone()
    };
    assert_eq!(forward::remote(&p.client, &fixed_spec).unwrap(), fixed);
    assert!(matches!(
        forward::remote(&p.client, &fixed_spec),
        Err(Error::RemoteRefused(_))
    ));
    // GatewayPorts off: a wildcard bind lands on loopback.
    let wild = Spec {
        bind_addr: "*".into(),
        ..spec
    };
    let got = forward::remote(&p.client, &wild).unwrap();
    table.add(&wild.bind_addr.clone(), got, wild);
    round_trip(&dial_addr("127.0.0.1", got), b"via loopback");
}

fn remote_forward_denied(f: Factory) {
    let p = serve(f, allow(true, false));
    let spec = Spec {
        host: "h".into(),
        port: 1,
        ..Spec::default()
    };
    assert!(matches!(
        forward::remote(&p.client, &spec),
        Err(Error::RemoteRefused(_))
    ));
    // Unknown globals are answered false, not ignored.
    assert!(!p.client.global("bogus", Vec::new(), WAIT).unwrap().0);
}

/// A forward whose connection dies while its local side is idle ends,
/// and listen_local returns on cancel.
fn bridge_ends_when_mux_dies(f: Factory) {
    let p = serve(f, allow(true, false));
    let (host, port) = echo_server();
    let l = Listener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let spec = Spec {
        host,
        port,
        ..Spec::default()
    };
    let stop = Cancel::new();
    let done = {
        let (client, stop) = (Arc::clone(&p.client), stop.clone());
        thread::spawn(move || forward::listen_local(&client, l, &spec, &stop, &Logger::discard()))
    };
    let mut c = dial(&addr);
    c.write_all(b"x").unwrap();
    let mut b = [0u8; 1];
    c.read_exact(&mut b).unwrap();
    p.server.close();
    // The bridge ends: the local connection sees EOF.
    let mut rest = Vec::new();
    let _ = c.read_to_end(&mut rest);
    stop.cancel();
    let deadline = Instant::now() + PROMPT;
    while !done.is_finished() {
        assert!(Instant::now() < deadline, "listen_local still running");
        thread::sleep(Duration::from_millis(20));
    }
    done.join().unwrap().unwrap();
}

/// A direct_tcp connect that hangs does not hold up other opens.
fn slow_connect_does_not_stall_opens(f: Factory) {
    let p = serve(f, allow(true, false));
    let (host, port) = echo_server();
    let hanging = DirectTcp {
        host: BLACKHOLE.into(),
        port: 9,
        ..DirectTcp::default()
    }
    .encode();
    let client = Arc::clone(&p.client);
    thread::spawn(move || client.open(TYPE_DIRECT_TCP, hanging, WAIT));
    thread::sleep(Duration::from_millis(200));
    let ok = DirectTcp {
        host,
        port,
        ..DirectTcp::default()
    }
    .encode();
    let ch = p.client.open(TYPE_DIRECT_TCP, ok, PROMPT).unwrap();
    ch.close().unwrap();
}

macro_rules! suite {
    ($module:ident, $factory:path) => {
        mod $module {
            #[test]
            fn local_forward() {
                super::local_forward($factory);
            }
            #[test]
            fn local_forward_denied() {
                super::local_forward_denied($factory);
            }
            #[test]
            fn dynamic_forward() {
                super::dynamic_forward($factory);
            }
            #[test]
            fn socks_keeps_half_close() {
                super::socks_keeps_half_close($factory);
            }
            #[test]
            fn remote_forward() {
                super::remote_forward($factory);
            }
            #[test]
            fn remote_forward_denied() {
                super::remote_forward_denied($factory);
            }
            #[test]
            fn bridge_ends_when_mux_dies() {
                super::bridge_ends_when_mux_dies($factory);
            }
            #[test]
            fn slow_connect_does_not_stall_opens() {
                super::slow_connect_does_not_stall_opens($factory);
            }
        }
    };
}

suite!(inband, super::common::inband_pair);
suite!(native, super::common::native_pair);

#[test]
fn specs() {
    let cases = [
        ("8080:localhost:80", "", 8080, "localhost", 80),
        (
            "127.0.0.1:8080:localhost:80",
            "127.0.0.1",
            8080,
            "localhost",
            80,
        ),
        ("*:8080:db:5432", "*", 8080, "db", 5432),
        ("[::1]:9000:[fe80::1]:22", "::1", 9000, "fe80::1", 22),
        ("0:localhost:22", "", 0, "localhost", 22),
        ("8080/localhost/80", "", 8080, "localhost", 80),
    ];
    for (input, bind, bind_port, host, port) in cases {
        let want = Spec {
            bind_addr: bind.into(),
            bind_port,
            host: host.into(),
            port,
            dynamic: false,
        };
        assert_eq!(parse_local(input).unwrap(), want, "{input}");
    }
    for bad in [
        "",
        "80",
        "a:b:c:d",
        "8080:localhost",
        "8080:localhost:0",
        "8080::80",
        "70000:h:1",
        "8080:h:1:extra",
    ] {
        assert!(
            matches!(parse_local(bad), Err(Error::Spec(_))),
            "{bad:?} accepted"
        );
    }
    for (input, bind, bind_port) in [
        ("1080", "", 1080),
        ("127.0.0.1:1080", "127.0.0.1", 1080),
        ("[::1]:1080", "::1", 1080),
    ] {
        let want = Spec {
            bind_addr: bind.into(),
            bind_port,
            dynamic: true,
            ..Spec::default()
        };
        assert_eq!(parse_dynamic(input).unwrap(), want, "{input}");
    }
    for bad in ["", "x", "1:2:3"] {
        assert!(
            matches!(parse_dynamic(bad), Err(Error::Spec(_))),
            "{bad:?} accepted"
        );
    }
    assert_eq!(listen_addr("", 80), "localhost:80");
    assert_eq!(listen_addr("*", 80), ":80");
    assert_eq!(listen_addr("::1", 80), "[::1]:80");
}

#[test]
fn wire_round_trip_and_vector() {
    let d = DirectTcp {
        host: "h".into(),
        port: 80,
        orig_host: "10.0.0.1".into(),
        orig_port: 4000,
    };
    assert_eq!(DirectTcp::decode(&d.encode()).unwrap(), d);
    let fwd = ForwardedTcp {
        bind_addr: String::new(),
        bind_port: 8080,
        ..ForwardedTcp::default()
    };
    assert_eq!(ForwardedTcp::decode(&fwd.encode()).unwrap(), fwd);
    let t = TcpipForward {
        addr: "localhost".into(),
        port: 0,
    };
    assert_eq!(TcpipForward::decode(&t.encode()).unwrap(), t);
    let r = TcpipForwardReply { port: 40000 };
    assert_eq!(TcpipForwardReply::decode(&r.encode()).unwrap(), r);
    assert!(matches!(DirectTcp::decode(&[]), Err(Error::EmptyParams)));
    // An unknown key is refused, as Go's decoder refuses it.
    assert!(matches!(
        TcpipForwardReply::decode(&[0xa1, 0x01, 0x00]),
        Err(Error::Params { .. })
    ));
    // The spec's vector: direct_tcp{"localhost", 80}.
    let v = DirectTcp {
        host: "localhost".into(),
        port: 80,
        ..DirectTcp::default()
    };
    assert_eq!(v.encode(), common::hex("a200696c6f63616c686f7374011850"));
}

//! The tcp, socks and quic transports, as noiseshell_go's transport tests
//! check them: round trips, addresses, bindings, native streams and
//! closing.

mod common;

use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

use noisesh::mux::native::Multiplexed;
use noisesh::transport::{self, Conn, Options, Registry, quic, socks, tcp};

const WAIT: Duration = Duration::from_secs(10);

/// Dials `address`; on failure closes `listener` first, so a scoped thread
/// blocked in its accept ends and the test fails instead of hanging.
fn dial(tr: &dyn transport::Transport, address: &str, listener: &dyn transport::Listener) -> Conn {
    match tr.dial(address, WAIT) {
        Ok(conn) => conn,
        Err(e) => {
            listener.close();
            panic!("dial {address}: {e}");
        }
    }
}

fn round_trip(listen: &str) {
    let tr = tcp::new(&Options::default()).unwrap();
    let listener = tr.listen(listen).unwrap();
    let addr = listener.addr();
    thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        let mut client = dial(tr.as_ref(), &addr, listener.as_ref());
        let mut server = server.join().unwrap();
        assert!(client.binding().is_empty() && server.binding().is_empty());
        assert_eq!(client.caps().rtt_hint, tcp::RTT_HINT);
        assert!(
            matches!(client, Conn::Stream(_)),
            "tcp has no native streams"
        );
        client.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        server.write_all(b"world").unwrap();
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"world");
    });
    listener.close();
}

#[test]
fn tcp_loopback() {
    round_trip("tcp:127.0.0.1:0");
}

#[test]
fn unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s");
    round_trip(&format!("unix:{}", path.display()));
    assert!(!path.exists(), "closing the listener removes its socket");
}

#[test]
fn listen_addr_carries_the_scheme_and_port() {
    let tr = tcp::new(&Options::default()).unwrap();
    let listener = tr.listen("tcp:127.0.0.1:0").unwrap();
    let addr = listener.addr();
    assert!(
        addr.starts_with("tcp:127.0.0.1:") && !addr.ends_with(":0"),
        "{addr}"
    );
}

#[test]
fn bad_addresses() {
    let tr = tcp::new(&Options::default()).unwrap();
    assert!(tr.listen("unix:").is_err());
    assert!(tr.listen("tcp:").is_err());
    assert_eq!(
        tcp::split_address("h:1").unwrap(),
        tcp::Address::Tcp("h:1".into())
    );
}

#[test]
fn close_ends_a_blocked_accept() {
    let tr = tcp::new(&Options::default()).unwrap();
    let listener = tr.listen("tcp:127.0.0.1:0").unwrap();
    thread::scope(|s| {
        let waiting = s.spawn(|| listener.accept());
        thread::sleep(Duration::from_millis(50));
        listener.close();
        assert!(waiting.join().unwrap().is_err());
    });
    assert!(listener.accept().is_err(), "accept on a closed listener");
}

#[test]
fn registry_names_and_unknown() {
    let registry = Registry::default();
    let names: &[&str] = if cfg!(feature = "pigeonhole") {
        &["pigeonhole", "quic", "socks", "tcp"]
    } else {
        &["quic", "socks", "tcp"]
    };
    assert_eq!(registry.names(), names);
    let err = registry.lookup("carrier-pigeon").err().unwrap().to_string();
    assert!(err.contains(&names.join(", ")), "{err}");
    assert_eq!(transport::DEFAULT_NAME, "quic");
}

fn echo_listener() -> (Box<dyn transport::Listener>, String) {
    let tr = tcp::new(&Options::default()).unwrap();
    let listener = tr.listen("tcp:127.0.0.1:0").unwrap();
    let addr = listener.addr().trim_start_matches("tcp:").to_string();
    (listener, addr)
}

fn echo_through(conn: &mut Conn) {
    conn.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    conn.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
}

fn serve_echo(listener: &dyn transport::Listener) {
    let mut c = listener.accept().unwrap();
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).unwrap();
    c.write_all(&buf).unwrap();
}

#[test]
fn socks_dials_through_the_proxy_by_host_name() {
    let proxy = common::socks5::Server::start();
    let (listener, addr) = echo_listener();
    let port = addr.rsplit(':').next().unwrap();
    let tr = socks::new(&Options {
        proxy: proxy.url(),
        ..Options::default()
    })
    .unwrap();
    thread::scope(|s| {
        s.spawn(|| serve_echo(listener.as_ref()));
        let destination = format!("localhost:{port}");
        let mut conn = dial(tr.as_ref(), &destination, listener.as_ref());
        assert_eq!(conn.caps().rtt_hint, socks::RTT_HINT);
        assert!(conn.binding().is_empty());
        echo_through(&mut conn);
        assert_eq!(
            proxy.destinations(),
            [destination],
            "host name not resolved locally"
        );
    });
}

#[test]
fn socks_with_username_and_password() {
    let proxy = common::socks5::Server::start_with(Some(("u ser", "p@ss")));
    let (listener, addr) = echo_listener();
    let url = format!("socks5://u%20ser:p%40ss@{}", proxy.addr());
    let tr = socks::new(&Options {
        proxy: url,
        ..Options::default()
    })
    .unwrap();
    thread::scope(|s| {
        s.spawn(|| serve_echo(listener.as_ref()));
        echo_through(&mut dial(tr.as_ref(), &addr, listener.as_ref()));
    });
    let wrong = format!("socks5://u%20ser:nope@{}", proxy.addr());
    let tr = socks::new(&Options {
        proxy: wrong,
        ..Options::default()
    })
    .unwrap();
    let err = tr.dial(&addr, WAIT).err().unwrap().to_string();
    assert!(err.contains("authentication failed"), "{err}");
}

#[test]
fn socks_bad_proxy_and_no_listen() {
    for bad in [
        "",
        "127.0.0.1:9050",
        "http://127.0.0.1:9050",
        "socks5://",
        "socks5://127.0.0.1:9050/x",
        "socks5://nohost",
    ] {
        assert!(
            socks::new(&Options {
                proxy: bad.into(),
                ..Options::default()
            })
            .is_err(),
            "{bad:?}"
        );
    }
    let tr = socks::new(&Options {
        proxy: "socks5://127.0.0.1:9".into(),
        ..Options::default()
    })
    .unwrap();
    assert!(matches!(
        tr.listen("tcp:127.0.0.1:0"),
        Err(transport::Error::NoListener)
    ));
    assert!(tr.dial("no-port", WAIT).is_err());
}

#[test]
fn socks_refused_destination() {
    let proxy = common::socks5::Server::start();
    let (listener, addr) = echo_listener();
    listener.close();
    drop(listener);
    let tr = socks::new(&Options {
        proxy: proxy.url(),
        ..Options::default()
    })
    .unwrap();
    let err = tr.dial(&addr, WAIT).err().unwrap().to_string();
    assert!(err.contains("connection refused"), "{err}");
}

/// Tor, when one runs on the usual port: an onion destination resolves
/// inside the proxy. Skipped when nothing listens there.
#[test]
fn socks_through_tor_if_running() {
    if std::net::TcpStream::connect("127.0.0.1:9050").is_err() {
        eprintln!("no Tor on 127.0.0.1:9050; skipping");
        return;
    }
    let tr = socks::new(&Options {
        proxy: "socks5://127.0.0.1:9050".into(),
        ..Options::default()
    })
    .unwrap();
    // The Tor Project's onion service; only the CONNECT matters.
    let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:80";
    if let Ok(mut c) = tr.dial(onion, Duration::from_secs(60)) {
        c.write_all(b"HEAD / HTTP/1.0\r\n\r\n").unwrap();
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"HTTP");
    }
}

/// A connected QUIC pair. Closing a QUIC listener closes its connections
/// (its UDP socket goes), so the listener is leaked for the test.
fn quic_pair() -> (Conn, Conn) {
    let tr = quic::new(&Options::default()).unwrap();
    let listener: &'static dyn transport::Listener = Box::leak(tr.listen("127.0.0.1:0").unwrap());
    let addr = listener.addr();
    thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        let client = dial(tr.as_ref(), &addr, listener);
        (client, server.join().unwrap())
    })
}

/// A host name resolves as Go resolves it for quic-go: IPv4 first, so a
/// listener on 127.0.0.1 is reached even where `localhost` is ::1 first.
#[test]
fn quic_dials_localhost_over_ipv4() {
    let tr = quic::new(&Options::default()).unwrap();
    let listener = tr.listen("127.0.0.1:0").unwrap();
    let addr = listener.addr();
    let port = addr.rsplit(':').next().unwrap();
    thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        let _client = dial(tr.as_ref(), &format!("localhost:{port}"), listener.as_ref());
        let _server = server.join().unwrap();
    });
}

fn quic_parts(conn: Conn) -> Box<quic::Conn> {
    match conn {
        Conn::Quic(q) => q,
        other => panic!("quic gave another kind of connection: {other:?}"),
    }
}

/// A build without the pigeonhole feature leaves the transport out, and
/// naming it says which feature builds it.
#[cfg(not(feature = "pigeonhole"))]
#[test]
fn pigeonhole_not_built() {
    let registry = transport::Registry::default();
    assert_eq!(registry.names(), ["quic", "socks", "tcp"]);
    let err = registry.lookup(transport::NAME_PIGEONHOLE).err().unwrap();
    assert!(matches!(err, transport::Error::NotBuilt { .. }), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("--features pigeonhole") && text.contains("quic, socks, tcp"),
        "{text}"
    );
    assert!(matches!(
        registry.lookup("carrier-pigeon"),
        Err(transport::Error::Unknown { .. })
    ));
}

#[test]
fn quic_control_stream_and_binding() {
    let (mut client, mut server) = quic_pair();
    assert_eq!(client.binding().len(), quic::EXPORTER_LENGTH);
    assert_eq!(
        client.binding(),
        server.binding(),
        "both ends export the same binding"
    );
    assert_eq!(client.caps().rtt_hint, quic::RTT_HINT);
    client.write_all(b"hello").unwrap();
    let mut buf = [0u8; 5];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    server.write_all(b"world").unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"world");
}

#[test]
fn quic_bindings_differ_per_connection() {
    let (a, _a) = quic_pair();
    let (b, _b) = quic_pair();
    assert_ne!(a.binding(), b.binding());
}

#[test]
fn quic_native_streams_half_close_and_ids() {
    let (mut client, mut server) = quic_pair();
    // The control stream first, as the handshake would.
    client.write_all(b"c").unwrap();
    let mut one = [0u8; 1];
    server.read_exact(&mut one).unwrap();
    let client = quic_parts(client);
    let server = quic_parts(server);
    thread::scope(|s| {
        let accepted = s.spawn(|| {
            let mut stream = server.accept_stream().unwrap();
            let mut got = Vec::new();
            stream.recv.read_to_end(&mut got).unwrap();
            stream.send.write_all(&got).unwrap();
            stream.send.finish();
            stream.id
        });
        let mut stream = client.open_stream(WAIT).unwrap();
        assert_ne!(stream.id, quic::CONTROL_STREAM_ID);
        assert_eq!(stream.id % 4, 0, "client-initiated bidirectional");
        stream.send.write_all(b"half-closed").unwrap();
        stream.send.finish();
        let mut back = Vec::new();
        stream.recv.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"half-closed");
        assert_eq!(accepted.join().unwrap(), stream.id, "ids agree");
    });
}

#[test]
fn quic_close_unblocks_the_peer() {
    let (mut client, mut server) = quic_pair();
    client.write_all(b"c").unwrap();
    let mut one = [0u8; 1];
    server.read_exact(&mut one).unwrap();
    thread::scope(|s| {
        let reader = s.spawn(move || server.read(&mut one));
        thread::sleep(Duration::from_millis(50));
        client.close();
        assert!(matches!(reader.join().unwrap(), Ok(0) | Err(_)));
    });
}

#[test]
fn quic_timeout_before_the_control_stream() {
    let tr = quic::new(&Options::default()).unwrap();
    let listener = tr.listen("127.0.0.1:0").unwrap();
    let addr = listener.addr();
    thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        let _client = dial(tr.as_ref(), &addr, listener.as_ref());
        let mut server = server.join().unwrap();
        // The client never opens the control stream.
        server
            .set_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 1];
        let err = server.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    });
}

#[test]
fn quic_dial_nobody_times_out() {
    let tr = quic::new(&Options::default()).unwrap();
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap().to_string();
    assert!(tr.dial(&addr, Duration::from_millis(300)).is_err());
}

/// A Classic McEliece handshake message is about 1.3 MiB; it must cross
/// the control stream well within the handshake deadline.
#[test]
fn quic_large_messages_cross_quickly() {
    let (mut client, mut server) = quic_pair();
    let big = vec![7u8; 2 << 20];
    let start = std::time::Instant::now();
    thread::scope(|s| {
        s.spawn(|| client.write_all(&big).unwrap());
        let mut got = vec![0u8; big.len()];
        server.read_exact(&mut got).unwrap();
        assert!(got == big);
    });
    thread::scope(|s| {
        s.spawn(|| server.write_all(&big).unwrap());
        let mut back = vec![0u8; big.len()];
        client.read_exact(&mut back).unwrap();
        assert!(back == big);
    });
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "4 MiB took {:?}",
        start.elapsed()
    );
}

/// Migrating between loopback sockets in the middle of a transfer (phase
/// 5c, Go's `TestMigrateMidTransfer`): every byte arrives, in order, and
/// the server sees the client's new address; an accepted connection has
/// no migrator, as only a client migrates.
#[test]
fn quic_migrate_mid_transfer() {
    const TOTAL: usize = 8 << 20;
    const CHUNK: usize = 64 << 10;
    let (mut client, mut server) = quic_pair();
    client.write_all(b"c").unwrap();
    let mut one = [0u8; 1];
    server.read_exact(&mut one).unwrap();
    let migrator = client.migrator().expect("a dialed connection migrates");
    assert!(
        server.migrator().is_none(),
        "an accepted connection migrated"
    );
    let client = quic_parts(client);
    let server = quic_parts(server);
    let src: Vec<u8> = (0..TOTAL).map(|i| (i * 31 + i / 977) as u8).collect();
    let before = migrator.local_addr().unwrap();
    let mut seen = vec![before];
    thread::scope(|s| {
        let received = s.spawn(|| {
            let mut stream = server.accept_stream().unwrap();
            let mut got = Vec::new();
            stream.recv.read_to_end(&mut got).unwrap();
            got
        });
        let mut stream = client.open_stream(WAIT).unwrap();
        for off in (0..TOTAL).step_by(CHUNK) {
            stream.send.write_all(&src[off..off + CHUNK]).unwrap();
            if off == TOTAL / 4 || off == TOTAL / 2 {
                migrator
                    .migrate(Some("127.0.0.1:0".parse().unwrap()), WAIT)
                    .unwrap_or_else(|e| panic!("migrate at {off}: {e}"));
                seen.push(migrator.local_addr().unwrap());
            }
        }
        stream.send.finish();
        assert!(received.join().unwrap() == src, "bytes lost or reordered");
    });
    seen.dedup();
    assert_eq!(seen.len(), 3, "local addresses {seen:?}");
    let now = migrator.local_addr().unwrap().to_string();
    assert_eq!(server.remote_addr(), now, "the server follows the client");
}

/// A migration after the connection closed opens no socket.
#[test]
fn quic_migrate_after_close_fails() {
    let (client, _server) = quic_pair();
    let migrator = client.migrator().unwrap();
    client.close();
    let err = migrator
        .migrate(Some("127.0.0.1:0".parse().unwrap()), WAIT)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
}

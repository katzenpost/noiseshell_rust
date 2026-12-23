//! Long outages over QUIC, as noiseshell_go's
//! `transport/quic/idle_test.go` and `session/roam_test.go`: through a
//! relay that can drop every packet, a connection outlives an outage
//! while the client keeps trying to roam, a failed migration leaves it
//! up, and a short configured idle timeout ends it.

mod common;

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use common::udprelay::Relay;
use noisesh::cancel::Cancel;
use noisesh::channel::Pty;
use noisesh::log::Logger;
use noisesh::mux::Mux;
use noisesh::predict::Mode;
use noisesh::session::{self, Request, ServerOptions, Stdio};
use noisesh::transport::{self, Conn, Options, quic};

/// The simulated outage: longer than the time every keepalive and
/// retransmission gets lost, with many failed migrations in it.
const OUTAGE: Duration = Duration::from_secs(4);
/// The client's 10 s port hop, scaled down to test time.
const OUTAGE_HOP: Duration = Duration::from_millis(200);
/// The terminal modes of the test pty (RFC 4254 opcodes).
const OP_ICANON: u8 = 51;
const OP_ECHO: u8 = 53;
const OP_ONLCR: u8 = 72;

fn loopback() -> Option<SocketAddr> {
    Some("127.0.0.1:0".parse().unwrap())
}

fn quic_conn(conn: Conn) -> Box<quic::Conn> {
    match conn {
        Conn::Quic(q) => q,
        other => panic!("quic gave another kind of connection: {other:?}"),
    }
}

/// A dialed and an accepted connection whose packets all pass through a
/// relay, the server built with `server_options`. The listener is leaked:
/// closing it would close the connection.
fn relayed_pair(server_options: &Options) -> (Conn, Conn, Relay) {
    let server_tr = quic::new(server_options).unwrap();
    let client_tr = quic::new(&Options::default()).unwrap();
    let listener: &'static dyn transport::Listener =
        Box::leak(server_tr.listen("127.0.0.1:0").unwrap());
    let relay = Relay::new(&listener.addr());
    let (client, server) = thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        let client = client_tr
            .dial(&relay.addr(), Duration::from_secs(10))
            .unwrap();
        (client, server.join().unwrap())
    });
    (client, server, relay)
}

/// Writes `msg` on the client's control stream and reads it back from
/// the server's, then the other way, within `d`.
fn echo_once(c: &mut quic::Conn, s: &mut quic::Conn, msg: &[u8], d: Duration) {
    c.set_timeout(Some(d));
    s.set_timeout(Some(d));
    c.write_all(msg).expect("client write");
    let mut got = vec![0u8; msg.len()];
    s.read_exact(&mut got).expect("server read");
    assert_eq!(got, msg);
    s.write_all(msg).expect("server write");
    c.read_exact(&mut got).expect("client read");
    assert_eq!(got, msg);
    c.set_timeout(None);
    s.set_timeout(None);
}

/// Migrates the way the client's heartbeat does, each try bounded by
/// `each`, until one succeeds or `until` passes; returns the failed tries.
fn roam_until(m: &quic::Migrator, until: Instant, each: Duration) -> io::Result<u32> {
    let mut failed = 0;
    loop {
        match m.migrate(loopback(), each) {
            Ok(()) => return Ok(failed),
            Err(e) if Instant::now() >= until => return Err(e),
            Err(_) => failed += 1,
        }
    }
}

/// With the default idle timeout, a connection whose every packet is
/// dropped for [`OUTAGE`] while the client keeps trying to roam is still
/// there when the network comes back: the next migration succeeds and the
/// control stream carries data both ways. Under the old 2-minute idle
/// timeout an outage that long (scaled) would have closed it;
/// `idle_timeout_ends_connection` shows a short configured limit does.
#[test]
fn survives_outage() {
    let (c, s, relay) = relayed_pair(&Options::default());
    let migrator = c.migrator().unwrap();
    let (mut c, mut s) = (quic_conn(c), quic_conn(s));
    echo_once(&mut c, &mut s, b"before", Duration::from_secs(5));

    relay.down(true);
    let mut tries = 0;
    let end = Instant::now() + OUTAGE;
    while Instant::now() < end {
        assert!(migrator.migrate(loopback(), OUTAGE_HOP).is_err());
        tries += 1;
    }
    assert!(
        tries >= 8,
        "only {tries} migrations tried during the outage"
    );
    relay.down(false);

    roam_until(
        &migrator,
        Instant::now() + Duration::from_secs(20),
        Duration::from_secs(1),
    )
    .expect("migrating after the outage");
    echo_once(&mut c, &mut s, b"after", Duration::from_secs(10));
    assert_eq!(s.close_reason(), None, "server connection ended");
    assert_eq!(c.close_reason(), None, "client connection ended");
}

/// A migration whose probe never gets an answer leaves the connection as
/// it was, and the connection carries on on its old path once packets
/// flow again.
#[test]
fn failed_migrate_keeps_connection() {
    let (c, s, relay) = relayed_pair(&Options::default());
    let migrator = c.migrator().unwrap();
    let (mut c, mut s) = (quic_conn(c), quic_conn(s));
    echo_once(&mut c, &mut s, b"before", Duration::from_secs(5));
    relay.down(true);
    let before = migrator.local_addr();
    assert!(
        migrator
            .migrate(loopback(), Duration::from_millis(300))
            .is_err(),
        "migrate succeeded with every packet dropped"
    );
    assert_eq!(migrator.local_addr(), before, "a failed migration moved");
    assert_eq!(
        c.close_reason(),
        None,
        "client connection ended by a failed migration"
    );
    relay.down(false);
    echo_once(&mut c, &mut s, b"after", Duration::from_secs(10));
}

/// A server configured with a short idle timeout closes the connection
/// after that long without a packet from the vanished client: not much
/// sooner, and long before the year of the default.
#[test]
fn idle_timeout_ends_connection() {
    const LIMIT: Duration = Duration::from_secs(1);
    // The idle deadline runs from the last packet on quinn's own clock.
    const SLACK: Duration = Duration::from_millis(100);
    let (c, s, relay) = relayed_pair(&Options {
        idle_timeout: LIMIT,
        ..Options::default()
    });
    let (mut c, mut s) = (quic_conn(c), quic_conn(s));
    echo_once(&mut c, &mut s, b"before", Duration::from_secs(5));
    relay.down(true);
    let start = Instant::now();
    while s.close_reason().is_none() {
        assert!(
            start.elapsed() < 10 * LIMIT,
            "server connection outlived its idle timeout"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= LIMIT - SLACK,
        "server connection ended after {elapsed:?}, before its idle timeout of {LIMIT:?}"
    );
    assert_eq!(s.close_reason().as_deref(), Some("timed out"));
}

/// The idle timeout option: zero is the default, a year at most.
#[test]
fn idle_timeout_option() {
    for (given, want) in [
        (Duration::ZERO, Some(quic::DEFAULT_IDLE_TIMEOUT)),
        (Duration::from_secs(60), Some(Duration::from_secs(60))),
        (quic::MAX_IDLE_TIMEOUT, Some(quic::MAX_IDLE_TIMEOUT)),
        (quic::MAX_IDLE_TIMEOUT + Duration::from_secs(1), None),
    ] {
        let options = Options {
            idle_timeout: given,
            ..Options::default()
        };
        match (quic::Quic::new(&options), want) {
            (Ok(q), Some(want)) => assert_eq!(q.idle_timeout(), want, "{given:?}"),
            (Err(e), None) => assert!(e.to_string().contains("idle timeout out of range"), "{e}"),
            (got, want) => panic!("{given:?}: {got:?}, want {want:?}"),
        }
    }
    assert_eq!(
        quic::DEFAULT_IDLE_TIMEOUT,
        Duration::from_secs(365 * 24 * 3600)
    );
}

/// The user's terminal: what the client writes to stdout.
#[derive(Clone)]
struct ScreenWriter(Arc<Mutex<Vec<u8>>>);

impl Write for ScreenWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ScreenWriter {
    fn count(&self, needle: &[u8]) -> usize {
        self.0
            .lock()
            .unwrap()
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }
}

fn wait_for(bound: Duration, what: &str, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() <= bound, "{what}: not within {bound:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Serves sessions on the server's mux.
fn serve(server: Mux) {
    thread::spawn(move || {
        let opts = ServerOptions {
            user: "u".into(),
            home: String::new(),
            shell: "/bin/sh".into(),
            accept_env: Arc::new(|_| false),
            log: Logger::discard(),
        };
        let cancel = Cancel::new();
        while let Ok(incoming) = server.accept(Duration::from_secs(3600)) {
            let (opts, cancel) = (opts.clone(), cancel.clone());
            thread::spawn(move || {
                let _ = session::serve(incoming, &opts, &cancel);
            });
        }
    });
}

/// A session's terminal, keyboard, roam count and result.
type Cat = (
    ScreenWriter,
    io::PipeWriter,
    Arc<AtomicU32>,
    mpsc::Receiver<Result<i32, String>>,
);

/// Runs cat on a pty over the relayed pair with the heartbeat roaming
/// every [`OUTAGE_HOP`] of silence.
fn start_roaming_cat(server_options: &Options) -> (Cat, Relay) {
    let (c, s, relay) = relayed_pair(server_options);
    let migrator = c.migrator().unwrap();
    let (mux, server) = common::handshake_muxes(c, s);
    serve(server);
    let (input, keys) = io::pipe().unwrap();
    let screen = ScreenWriter(Arc::new(Mutex::new(Vec::new())));
    let roams = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&roams);
    let roam: session::Roam = Arc::new(move |timeout| {
        counted.fetch_add(1, Ordering::Relaxed);
        migrator.migrate(loopback(), timeout)
    });
    let pty = Pty {
        term: "xterm".into(),
        cols: 40,
        rows: 10,
        modes: [(OP_ECHO, 1), (OP_ICANON, 1), (OP_ONLCR, 1)]
            .into_iter()
            .collect(),
        ..Pty::default()
    };
    let (done_tx, done) = mpsc::channel();
    let out = screen.clone();
    thread::spawn(move || {
        let request = Request {
            command: "cat".into(),
            pty: Some(pty),
            predict: Some(Mode::Never),
            roam: Some(roam),
            port_hop: Some(OUTAGE_HOP),
            ..Request::default()
        };
        let stdio = Stdio {
            stdin: Some(Box::new(input)),
            stdout: Box::new(out),
            stderr: Box::new(io::sink()),
        };
        let result = session::run(&mux, request, stdio, &Cancel::new(), &Logger::discard());
        let _ = done_tx.send(result.map_err(|e| e.to_string()));
    });
    ((screen, keys, roams, done), relay)
}

/// An interactive session over QUIC whose every packet is dropped for
/// many port hops is still there when the network comes back: the
/// heartbeat has kept roaming, a line typed during the outage reaches
/// cat, cat's output comes back, and the session exits normally.
#[test]
fn session_survives_outage() {
    let ((screen, mut keys, roams, done), relay) = start_roaming_cat(&Options::default());
    keys.write_all(b"before\n").unwrap();
    wait_for(
        Duration::from_secs(10),
        "cat's output before the outage",
        || screen.count(b"before") == 2,
    );

    relay.down(true);
    keys.write_all(b"during\n").unwrap();
    thread::sleep(OUTAGE);
    let n = roams.load(Ordering::Relaxed);
    assert!(
        n >= (OUTAGE.as_millis() / OUTAGE_HOP.as_millis() / 2) as u32,
        "the heartbeat roamed {n} times in an outage of {OUTAGE:?}"
    );
    relay.down(false);

    wait_for(
        Duration::from_secs(30),
        "cat's output after the outage",
        || screen.count(b"during") == 2,
    );
    keys.write_all(b"\x04").unwrap();
    match done.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => panic!("session ended with {e}"),
        Err(_) => panic!("session did not exit after ^D"),
    }
}

/// With a server idle timeout shorter than the outage, the server closes
/// the connection, and the session ends instead of resuming once the
/// network is back.
#[test]
fn session_idle_limit_ends() {
    let ((screen, mut keys, _, done), relay) = start_roaming_cat(&Options {
        idle_timeout: Duration::from_secs(1),
        ..Options::default()
    });
    keys.write_all(b"before\n").unwrap();
    wait_for(
        Duration::from_secs(10),
        "cat's output before the outage",
        || screen.count(b"before") == 2,
    );

    relay.down(true);
    thread::sleep(Duration::from_secs(3));
    relay.down(false);
    let _ = keys.write_all(b"after\n");
    match done.recv_timeout(Duration::from_secs(30)) {
        Ok(Err(_)) => {}
        Ok(Ok(code)) => panic!("session ended without an error (exit {code})"),
        Err(_) => panic!("session outlived the server's idle timeout"),
    }
    assert_eq!(
        screen.count(b"after\r\nafter"),
        0,
        "cat answered after the server's idle timeout"
    );
}

//! The opt-in live test of the pigeonhole transport, as noiseshell_go's
//! `TestLiveKPClientd`: noiseshd's service and a noisesh client through
//! real thin clients and a real kpclientd, on a mixnet whose service nodes
//! run katzenpost's voucher router and service directory plugins. The
//! service advertises itself, the client dials it by its service ID, and
//! the Noise handshake and a channel echo run over the framework session.
//! It takes many minutes; docs/README.md says how to run it.

#![cfg(feature = "pigeonhole")]

mod common;

use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::transport::Options;
use noisesh::transport::pigeonhole::{self, Ctx, Error};

/// Names a running kpclientd's socket (`unix:path`, `tcp:host:port` or a
/// path); unset, the test is skipped.
const ENV_LIVE_DAEMON: &str = "NOISESH_TEST_KPCLIENTD";
/// Bounds the test: registering, advertising and a dial are each a few
/// mixnet round trips of about half a minute.
const LIVE_TIMEOUT: Duration = Duration::from_secs(45 * 60);
/// How long a dial waits before asking the directories again while the
/// service is not listed yet.
const LOOKUP_RETRY: Duration = Duration::from_secs(30);
/// The echo's size: a few boxes.
const ECHO_BYTES: usize = 3000;

#[test]
fn live_kpclientd() {
    let Ok(daemon) = std::env::var(ENV_LIVE_DAEMON) else {
        eprintln!("{ENV_LIVE_DAEMON} unset; skipping the live pigeonhole test");
        return;
    };
    let deadline = Instant::now() + LIVE_TIMEOUT;
    let dir = tempfile::tempdir().unwrap();
    let server = pigeonhole::open(&Options {
        daemon: daemon.clone(),
        state_dir: dir.path().join("server").display().to_string(),
        ..Options::default()
    })
    .unwrap();
    let listener = server.listen_label("live").unwrap();
    let address = listener.address();
    eprintln!("service {address}");
    let client = pigeonhole::open(&Options {
        daemon,
        ..Options::default()
    })
    .unwrap();
    let ctx = Ctx::background().with_deadline(Some(deadline));
    // The directories list the service once it has linked with a router.
    let conn = loop {
        match client.dial_ctx(&ctx, &address) {
            Ok(c) => break c,
            Err(e @ Error::Lookup { .. }) if Instant::now() + LOOKUP_RETRY < deadline => {
                eprintln!("{e}; retrying");
                thread::sleep(LOOKUP_RETRY);
            }
            Err(e) => panic!("dial: {e}"),
        }
    };
    let (client_mux, server_mux) = common::pigeonhole::muxes(conn, &listener);
    let echo = thread::spawn(move || {
        let incoming = server_mux.accept(LIVE_TIMEOUT).unwrap();
        let ch = incoming.accept().unwrap();
        let mut data = Vec::new();
        (&ch).read_to_end(&mut data).unwrap();
        (&ch).write_all(&data).unwrap();
        ch.close_write().unwrap();
        server_mux
    });
    let ch = client_mux
        .open("session", Vec::new(), LIVE_TIMEOUT)
        .unwrap();
    let data: Vec<u8> = (0..ECHO_BYTES).map(|i| (i % 251) as u8).collect();
    (&ch).write_all(&data).unwrap();
    ch.close_write().unwrap();
    let mut got = Vec::new();
    (&ch).read_to_end(&mut got).unwrap();
    assert_eq!(got, data);
    drop(echo.join().unwrap());
}

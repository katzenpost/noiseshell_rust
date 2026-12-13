//! End to end with this crate's binaries on both sides, as noiseshell_go's
//! `e2e/` package: noisesh against the privilege-separated noiseshd (or
//! --no-privsep where that cannot run, as `start` decides) over quic, tcp
//! and socks, rsync and git as ssh replacements, a pty session and the
//! connection master.

mod common;

use common::e2e::{CLASSICAL, MCELIECE, PQ, rust, start};
use common::scenarios;

fn each(test: fn(&common::e2e::Fixture)) {
    for transport in ["quic", "tcp", "socks"] {
        test(&start(&rust(), &rust(), transport, CLASSICAL));
    }
}

#[test]
fn exec() {
    each(scenarios::exec);
}

#[test]
fn stdin_round_trip() {
    each(scenarios::stdin_round_trip);
}

#[test]
fn env_and_connection_failures() {
    scenarios::env_and_connection_failures(&start(&rust(), &rust(), "quic", CLASSICAL));
}

#[test]
fn pq_protocol_and_passphrase() {
    scenarios::passphrase(&start(&rust(), &rust(), "quic", PQ));
}

/// pqXX with the largest Classic McEliece KEM, whose handshake messages
/// (about 1.3 MiB) need the u32 framing.
#[test]
fn mceliece() {
    for transport in ["quic", "tcp"] {
        let f = start(&rust(), &rust(), transport, MCELIECE);
        let r = f.noisesh(None, &[&f.dest(), "echo", "mceliece"]);
        assert_eq!((r.code, r.out().as_str()), (0, "mceliece\n"), "{}", r.err());
    }
}

#[test]
fn nonblocking_stdout_with_a_slow_reader() {
    each(scenarios::nonblocking_stdout);
}

#[test]
fn rsync() {
    each(scenarios::rsync);
}

#[test]
fn git_clone_and_push() {
    scenarios::git(&start(&rust(), &rust(), "quic", CLASSICAL));
}

#[test]
fn pty_session() {
    each(scenarios::pty_session);
}

#[test]
fn connection_master() {
    let f = start(&rust(), &rust(), "quic", CLASSICAL);
    scenarios::connection_master(&f, &rust());
}

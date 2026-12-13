//! Live interoperability with noiseshell_go: the end-to-end scenarios
//! with a Go noiseshd and the Rust noisesh, and a Rust noiseshd and the
//! Go noisesh, over quic, tcp and socks, plus connection sharing between
//! the two noisesh implementations in both roles. Each side's keygen
//! writes its own key and protocol files, so the files cross too.
//!
//! Skipped unless `NOISESH_GO_BIN` names a directory with noiseshell_go's
//! `noisesh`, `noiseshd` and `noisesh-keygen`; `interop/e2e-interop.sh`
//! builds them from a pinned checkout and runs this.

mod common;

use common::e2e::{Bins, CLASSICAL, PQ, go, rust, start};
use common::scenarios;

/// (server, client) pairings across the implementations.
fn pairings() -> Vec<(Bins, Bins)> {
    match go() {
        Some(go) => vec![(go.clone(), rust()), (rust(), go)],
        None => {
            eprintln!("NOISESH_GO_BIN is not set; skipping the Go interop tests");
            Vec::new()
        }
    }
}

fn each_transport(test: fn(&common::e2e::Fixture)) {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp", "socks"] {
            eprintln!(
                "{} noiseshd, {} noisesh, {transport}",
                server.label, client.label
            );
            test(&start(&server, &client, transport, CLASSICAL));
        }
    }
}

#[test]
fn exec_exit_status_and_signals() {
    each_transport(scenarios::exec);
}

#[test]
fn stdin_round_trip() {
    each_transport(scenarios::stdin_round_trip);
}

#[test]
fn nonblocking_stdout_with_a_slow_reader() {
    each_transport(scenarios::nonblocking_stdout);
}

#[test]
fn rsync() {
    each_transport(scenarios::rsync);
}

#[test]
fn pty_session() {
    each_transport(scenarios::pty_session);
}

#[test]
fn env_and_connection_failures() {
    for (server, client) in pairings() {
        scenarios::env_and_connection_failures(&start(&server, &client, "quic", CLASSICAL));
    }
}

#[test]
fn git_clone_and_push() {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp"] {
            scenarios::git(&start(&server, &client, transport, CLASSICAL));
        }
    }
}

#[test]
fn pq_protocol_and_passphrase() {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp"] {
            scenarios::passphrase(&start(&server, &client, transport, PQ));
        }
    }
}

/// The first noisesh becomes the master; the second, of the other
/// implementation, hands it its descriptors: both roles each way.
#[test]
fn connection_master_across_implementations() {
    let Some(go) = go() else {
        eprintln!("NOISESH_GO_BIN is not set; skipping");
        return;
    };
    for (master, thin) in [(rust(), go.clone()), (go.clone(), rust())] {
        for server in [rust(), go.clone()] {
            eprintln!(
                "{} noiseshd, {} master, {} thin client",
                server.label, master.label, thin.label
            );
            let f = start(&server, &master, "quic", CLASSICAL);
            scenarios::connection_master(&f, &thin);
        }
    }
}

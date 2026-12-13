//! Live interoperability of phase 4 with noiseshell_go: port forwarding
//! (`-L`, `-R`, `-D` and the `[forwarding]` policy) and file mode
//! (`noisesh file` against the server's `[file]` table, and through a
//! connection master of the other implementation), with a Go noiseshd and
//! the Rust noisesh and the other way round, over quic and tcp.
//!
//! Skipped unless `NOISESH_GO_BIN` names a directory with noiseshell_go's
//! `noisesh`, `noiseshd` and `noisesh-keygen` from a commit with phase 4;
//! `interop/forward-interop.sh` builds them from the pinned checkout and
//! runs this.

mod common;

use common::e2e::{Bins, CLASSICAL, go, rust, start, start_with};
use common::phase4;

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

#[test]
fn forwarding() {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp"] {
            eprintln!(
                "{} noiseshd, {} noisesh, {transport}",
                server.label, client.label
            );
            phase4::forwarding(&start(&server, &client, transport, CLASSICAL));
        }
    }
}

#[test]
fn forwarding_policy() {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp"] {
            phase4::forwarding_policy(&server, &client, transport);
        }
    }
}

#[test]
fn file_transfers() {
    for (server, client) in pairings() {
        for transport in ["quic", "tcp"] {
            eprintln!(
                "{} noiseshd, {} noisesh, {transport}",
                server.label, client.label
            );
            phase4::file_transfers(&start_with(
                &server,
                &client,
                transport,
                CLASSICAL,
                Some(""),
            ));
        }
    }
}

#[test]
fn file_escapes_and_policy() {
    for (server, client) in pairings() {
        phase4::file_escapes_and_policy(&server, &client);
    }
}

/// A master of one implementation lends its connection to the file
/// commands of the other, both ways, against both servers.
#[test]
fn file_via_master_across_implementations() {
    let Some(go) = go() else {
        eprintln!("NOISESH_GO_BIN is not set; skipping");
        return;
    };
    for (master, thin) in [(rust(), go.clone()), (go.clone(), rust())] {
        for server in [rust(), go.clone()] {
            eprintln!(
                "{} noiseshd, {} master, {} file client",
                server.label, master.label, thin.label
            );
            let f = start_with(&server, &master, "quic", CLASSICAL, Some(""));
            phase4::file_via_master(&f, &thin);
        }
    }
}

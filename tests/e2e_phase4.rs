//! Phase 4 end to end with this crate's binaries on both sides, as
//! noiseshell_go's `e2e/forward_test.go` and `e2e/file_test.go`: port
//! forwarding and its policy, file mode transfers and policy, file
//! commands through the connection master, and `noiseshd fingerprint`.
//! A binary of its own, so its bulk transfers do not run alongside
//! `tests/e2e.rs`'s Classic McEliece handshakes.

mod common;

use common::e2e::{CLASSICAL, rust, start, start_with};
use common::phase4;
#[test]
fn forwarding() {
    for transport in ["quic", "tcp"] {
        phase4::forwarding(&start(&rust(), &rust(), transport, CLASSICAL));
    }
}

#[test]
fn forwarding_policy() {
    phase4::forwarding_policy(&rust(), &rust(), "tcp");
}

#[test]
fn file_transfers() {
    for transport in ["quic", "tcp", "socks"] {
        phase4::file_transfers(&start_with(
            &rust(),
            &rust(),
            transport,
            CLASSICAL,
            Some(""),
        ));
    }
}

#[test]
fn file_escapes_and_policy() {
    phase4::file_escapes_and_policy(&rust(), &rust());
}

#[test]
fn file_via_master() {
    let f = start_with(&rust(), &rust(), "quic", CLASSICAL, Some(""));
    phase4::file_via_master(&f, &rust());
}

/// `noiseshd fingerprint` shows what the host key prompt shows: the
/// identicon, the fingerprint with its scheme, and the words.
#[test]
fn noiseshd_fingerprint() {
    let f = start(&rust(), &rust(), "tcp", CLASSICAL);
    let server_dir = f.server_cfg.join("noisesh");
    let config = server_dir.join("noiseshd.toml");
    let r = f.run(
        &[],
        &rust().noiseshd,
        &["fingerprint", "--config", config.to_str().unwrap()],
    );
    let key = noisesh::keyfile::load(&server_dir.join("host_key")).unwrap();
    let want = noisesh::fingerprint::show(&key.header.fingerprint(), &key.header.scheme, false);
    assert_eq!((r.code, r.out()), (0, want.unwrap()), "{}", r.err());
}

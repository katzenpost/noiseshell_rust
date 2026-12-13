//! Drives a noisesh agent (the Rust or the Go one) through this crate's
//! agent client: add with constraints, list, bound DH and decapsulation
//! checked against the result computed here, a refused destination, lock
//! and unlock, remove and remove-all. Prints `client ok` when every step
//! behaved as specified. `interop/go/agentclient` is the same scenario in
//! Go; `interop/agent-interop.sh` runs both against both agents.
//!
//! Usage: `agent_client <socket> <nike key file> <kem key file>`

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use blake2::{Blake2b256, Digest};
use hpqc::rand_core::UnwrapErr;
use noisesh::agent::StaticKey;
use noisesh::agent::client::{self, Client};
use noisesh::agent::wire::{Binding, Constraints, IdentityInfo};
use noisesh::keyfile::{self, Key};
use noisesh::schemes;
use secrecy::ExposeSecret;

const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
const ALLOWED: &str = "allowed.example:22";
const REFUSED: &str = "other.example:22";

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [socket, nike, kem] => run(Path::new(socket), Path::new(nike), Path::new(kem)),
        _ => Err("usage: agent_client <socket> <nike key file> <kem key file>".to_string()),
    };
    match result {
        Ok(()) => {
            println!("client ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL {e}");
            ExitCode::FAILURE
        }
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn expect(ok: bool, what: impl FnOnce() -> String) -> Result<()> {
    if ok { Ok(()) } else { Err(what()) }
}

fn expect_err<T>(result: std::result::Result<T, impl std::fmt::Display>, want: &str) -> Result<()> {
    match result {
        Err(e) if e.to_string() == want => Ok(()),
        Err(e) => Err(format!("error \"{e}\", want {want:?}")),
        Ok(_) => Err(format!("no error, want {want:?}")),
    }
}

/// A key's private part.
fn private(key: &Key) -> &[u8] {
    key.private.expose_secret()
}

fn load(path: &Path) -> Result<Key> {
    keyfile::load(path)
        .and_then(|f| f.decrypt(b""))
        .map_err(err)
}

fn run(socket: &Path, nike_path: &Path, kem_path: &Path) -> Result<()> {
    let c = Arc::new(Client::dial(socket).map_err(err)?);
    let nike_key = load(nike_path)?;
    let kem_key = load(kem_path)?;
    let nike_fp = keyfile::fingerprint(&nike_key.scheme, &nike_key.public);
    let kem_fp = keyfile::fingerprint(&kem_key.scheme, &kem_key.public);

    let ids = c.list().map_err(err)?;
    expect(ids.is_empty(), || {
        format!("a fresh agent lists {} identities", ids.len())
    })?;
    let hosts = vec![ALLOWED.to_string(), XX.to_string()];
    c.add(
        nike_key.kind,
        &nike_key.scheme,
        &nike_key.comment,
        private(&nike_key),
        Constraints {
            hosts,
            ..Constraints::default()
        },
    )
    .map_err(err)?;
    c.add(
        kem_key.kind,
        &kem_key.scheme,
        &kem_key.comment,
        private(&kem_key),
        Constraints {
            lifetime_seconds: 3600,
            ..Constraints::default()
        },
    )
    .map_err(err)?;
    // Go's agent lists in map order, Rust's oldest first.
    let by_fp: BTreeMap<String, IdentityInfo> = c
        .list()
        .map_err(err)?
        .into_iter()
        .map(|id| (id.fingerprint.clone(), id))
        .collect();
    expect(by_fp.len() == 2, || {
        format!("lists {} identities, want 2", by_fp.len())
    })?;
    for key in [&nike_key, &kem_key] {
        let fp = keyfile::fingerprint(&key.scheme, &key.public);
        let id = by_fp.get(&fp).ok_or_else(|| format!("{fp} not listed"))?;
        expect(
            id.scheme == key.scheme
                && id.kind == key.kind.name()
                && id.comment == key.comment
                && id.public == key.public,
            || format!("identity {id:?}"),
        )?;
    }
    let (nike_id, kem_id) = (&by_fp[&nike_fp], &by_fp[&kem_fp]);
    println!("ok   add and list");

    // A bound DH, checked against the peer's side of the agreement.
    let nike = schemes::nike(&nike_key.scheme).ok_or("unknown NIKE")?;
    let peer = nike.generate_key(&mut UnwrapErr(getrandom::SysRng));
    let peer_public = peer.public_key().to_bytes();
    let agent_public = nike.public_key_from_bytes(&nike_key.public).map_err(err)?;
    let want = nike.shared_secret(&*peer, &*agent_public).map_err(err)?;
    let bound = Binding {
        protocol_hash: Blake2b256::digest(XX.as_bytes()).to_vec(),
        peer_static: peer_public.clone(),
        ..Binding::default()
    };
    let dh = |dest: &str, binding: Binding| match client::static_key(
        Arc::clone(&c),
        nike_id,
        dest,
        binding,
    ) {
        StaticKey::Nike(k) => k.shared_secret(&peer_public).map_err(err),
        StaticKey::Kem(_) => Err("a NIKE identity made a KEM key".to_string()),
    };
    let unbound = Binding {
        peer_static: peer_public.clone(),
        ..Binding::default()
    };
    expect(*dh(ALLOWED, unbound.clone())? == *want, || {
        "DH through the agent differs".to_string()
    })?;
    // The protocol-string constraint admits any destination for XX.
    expect(*dh(REFUSED, bound.clone())? == *want, || {
        "DH bound to the protocol differs".to_string()
    })?;
    let refused = c.dh(&nike_fp, &peer_public, REFUSED, &Binding::default());
    expect_err(
        refused,
        &format!("agent: key is not allowed for this destination: {REFUSED}"),
    )?;
    println!("ok   dh, bound and refused");

    // A decapsulation, checked against the encapsulation made here.
    let kem = schemes::kem(&kem_key.scheme).ok_or("unknown KEM")?;
    let public = kem.public_key_from_bytes(&kem_key.public).map_err(err)?;
    let (ct, ss) = kem
        .encapsulate(&*public, &mut UnwrapErr(getrandom::SysRng))
        .map_err(err)?;
    let got = match client::static_key(Arc::clone(&c), kem_id, ALLOWED, bound) {
        StaticKey::Kem(k) => k.decapsulate(&ct).map_err(err)?,
        StaticKey::Nike(_) => return Err("a KEM identity made a NIKE key".to_string()),
    };
    expect(*got == *ss, || {
        "decapsulation through the agent differs".to_string()
    })?;
    println!("ok   decapsulate");

    c.lock(b"lock passphrase").map_err(err)?;
    let ids = c.list().map_err(err)?;
    expect(ids.is_empty(), || {
        format!("a locked agent lists {} identities", ids.len())
    })?;
    expect_err(dh(ALLOWED, unbound.clone()), "agent: locked")?;
    expect_err(c.unlock(b"wrong"), "agent: wrong passphrase")?;
    c.unlock(b"lock passphrase").map_err(err)?;
    dh(ALLOWED, unbound)?;
    println!("ok   lock and unlock");

    c.remove(&nike_fp).map_err(err)?;
    expect_err(c.remove(&nike_fp), "agent: no such key")?;
    let ids = c.list().map_err(err)?;
    expect(ids.len() == 1 && ids[0].fingerprint == kem_fp, || {
        format!("after remove: {ids:?}")
    })?;
    c.remove_all().map_err(err)?;
    let ids = c.list().map_err(err)?;
    expect(ids.is_empty(), || {
        format!("after remove-all: {} identities", ids.len())
    })?;
    println!("ok   remove and remove-all");
    Ok(())
}

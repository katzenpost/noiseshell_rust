//! noisesh-agent's store, server and client. Mirrors Go's
//! `agent/agent_test.go`, `store_test.go`, `lock_test.go`,
//! `constraints_test.go`, `confirm_test.go` and `server_test.go`.

mod common;

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blake2::{Blake2b256, Digest};
use hpqc::rand_core::UnwrapErr;
use noisesh::agent::StaticKey;
use noisesh::agent::client::{self, Client};
use noisesh::agent::confirm::{Confirmer, Terminal, TtyConfirmer};
use noisesh::agent::server::{Log, MAX_CONNS, Server, Stopper};
use noisesh::agent::store::{Error, MAX_UNLOCK_FAILURES, Store, StoreConfig};
use noisesh::agent::wire::{self, Binding, Constraints, Request, Response};
use noisesh::keyfile::{self, KdfParams, Key, KeyKind};
use noisesh::noise::{self, Handshake};
use noisesh::schemes;
use secrecy::{ExposeSecret, SecretSlice};

/// Fast Argon2id for the lock tests; the agent uses the key file default.
const TEST_KDF: KdfParams = KdfParams {
    time: 1,
    memory_kib: 8,
    threads: 1,
};

fn config() -> StoreConfig {
    StoreConfig {
        lock_kdf: TEST_KDF,
        ..StoreConfig::default()
    }
}

fn store() -> Store {
    Store::new(None, config())
}

fn generate(kind: KeyKind, scheme: &str) -> Key {
    Key::generate(kind, scheme).unwrap()
}

/// A key's private part.
fn private(key: &Key) -> &[u8] {
    key.private.expose_secret()
}

fn add(store: &Store, key: &Key, constraints: Constraints) -> Result<String, Error> {
    store.add(
        key.kind.name(),
        &key.scheme,
        &key.comment,
        private(key),
        constraints,
    )
}

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// The DH a peer computes with its own private key and `public`.
fn peer_dh(scheme: &str, peer: &Key, public: &[u8]) -> Vec<u8> {
    let s = schemes::nike(scheme).unwrap();
    let private = s.private_key_from_bytes(private(peer)).unwrap();
    let public = s.public_key_from_bytes(public).unwrap();
    s.shared_secret(&*private, &*public).unwrap().to_vec()
}

/// An encapsulation to `public`: the ciphertext and the shared secret.
fn encapsulate(scheme: &str, public: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let s = schemes::kem(scheme).unwrap();
    let public = s.public_key_from_bytes(public).unwrap();
    let (ct, ss) = s.encapsulate(&*public, &mut rng()).unwrap();
    (ct, ss.to_vec())
}

/// A short directory: unix socket paths are limited to about 100 bytes.
fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("nsa")
        .tempdir_in("/tmp")
        .unwrap()
}

/// An agent serving on its own socket in this process.
struct Agent {
    path: PathBuf,
    stopper: Stopper,
    serving: Option<JoinHandle<io::Result<()>>>,
    _dir: tempfile::TempDir,
}

impl Agent {
    fn start(store: Store) -> Agent {
        Agent::start_with(store, |server| server)
    }

    fn start_with(store: Store, f: impl FnOnce(Server) -> Server) -> Agent {
        let dir = short_dir();
        let path = dir.path().join("agent.sock");
        let server = f(Server::listen(&path, Arc::new(store), Log::discard()).unwrap());
        let stopper = server.stopper().unwrap();
        let serving = Some(thread::spawn(move || server.serve()));
        Agent {
            path,
            stopper,
            serving,
            _dir: dir,
        }
    }

    fn client(&self) -> Client {
        Client::dial(&self.path).unwrap()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stopper.stop();
        if let Some(serving) = self.serving.take() {
            serving.join().unwrap().unwrap();
        }
    }
}

#[test]
fn add_list_remove_and_dh() {
    let agent = Agent::start(store());
    let c = agent.client();
    assert!(c.list().unwrap().is_empty());

    let mut key = generate(KeyKind::Nike, "x25519");
    key.comment = "me@host".to_string();
    c.add(
        key.kind,
        &key.scheme,
        &key.comment,
        private(&key),
        Constraints::default(),
    )
    .unwrap();
    let ids = c.list().unwrap();
    assert_eq!(ids.len(), 1);
    let fp = keyfile::fingerprint(&key.scheme, &key.public);
    assert_eq!(ids[0].fingerprint, fp);
    assert_eq!(ids[0].scheme, "x25519");
    assert_eq!(ids[0].kind, "nike");
    assert_eq!(ids[0].comment, "me@host");
    assert_eq!(ids[0].public, key.public);

    let peer = generate(KeyKind::Nike, "x25519");
    let secret = c
        .dh(&fp, &peer.public, "h:22", &Binding::default())
        .unwrap();
    assert_eq!(*secret, peer_dh("x25519", &peer, &key.public));
    // A NIKE key does not decapsulate.
    let err = c.decapsulate(&fp, &peer.public, "h:22", &Binding::default());
    assert!(err.unwrap_err().to_string().contains("is not a KEM key"));

    c.remove(&fp).unwrap();
    assert!(c.list().unwrap().is_empty());
    let err = c
        .dh(&fp, &peer.public, "h:22", &Binding::default())
        .unwrap_err();
    assert_eq!(err.to_string(), "agent: no such key");
    assert_eq!(c.remove(&fp).unwrap_err().to_string(), "agent: no such key");
}

fn decapsulate_through_agent(scheme: &str) {
    let agent = Agent::start(store());
    let c = agent.client();
    let key = generate(KeyKind::Kem, scheme);
    c.add(
        key.kind,
        &key.scheme,
        "",
        private(&key),
        Constraints::default(),
    )
    .unwrap();
    let ids = c.list().unwrap();
    assert_eq!(ids[0].public, key.public, "{scheme}: list reply public key");
    let (ct, want) = encapsulate(scheme, &key.public);
    let got = c
        .decapsulate(&ids[0].fingerprint, &ct, "h:22", &Binding::default())
        .unwrap();
    assert_eq!(*got, want, "{scheme}");
}

#[test]
fn decapsulate_mlkem() {
    decapsulate_through_agent("MLKEM768-X25519");
}

/// A Classic McEliece public key (in the list reply and the add) is far
/// past the first read buffer, so the body is read in growing chunks.
#[test]
fn decapsulate_mceliece() {
    decapsulate_through_agent("mceliece8192128-X25519");
}

#[test]
fn many_identities_in_one_list() {
    let agent = Agent::start(store());
    let c = agent.client();
    let mut want = Vec::new();
    for _ in 0..5 {
        let key = generate(KeyKind::Kem, "MLKEM768-X25519");
        c.add(
            key.kind,
            &key.scheme,
            "",
            private(&key),
            Constraints::default(),
        )
        .unwrap();
        want.push(keyfile::fingerprint(&key.scheme, &key.public));
    }
    let got: Vec<String> = c
        .list()
        .unwrap()
        .into_iter()
        .map(|i| i.fingerprint)
        .collect();
    assert_eq!(got, want, "oldest first");
}

#[test]
fn replace_keeps_one_identity() {
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(&s, &key, Constraints::default()).unwrap();
    assert_eq!(add(&s, &key, Constraints::default()).unwrap(), fp);
    assert_eq!(s.list().len(), 1);
}

#[test]
fn lock_hides_and_refuses() {
    let agent = Agent::start(store());
    let c = agent.client();
    let key = generate(KeyKind::Nike, "x25519");
    c.add(
        key.kind,
        &key.scheme,
        "",
        private(&key),
        Constraints::default(),
    )
    .unwrap();
    let fp = keyfile::fingerprint(&key.scheme, &key.public);
    c.lock(b"secret").unwrap();
    assert!(c.list().unwrap().is_empty(), "locked agent lists keys");
    let peer = generate(KeyKind::Nike, "x25519");
    let err = c.dh(&fp, &peer.public, "h:1", &Binding::default());
    assert_eq!(err.unwrap_err().to_string(), "agent: locked");
    assert_eq!(
        c.lock(b"again").unwrap_err().to_string(),
        "agent: already locked"
    );
    assert_eq!(
        c.unlock(b"wrong").unwrap_err().to_string(),
        "agent: wrong passphrase"
    );
    c.unlock(b"secret").unwrap();
    assert_eq!(c.list().unwrap().len(), 1);
    assert_eq!(
        c.unlock(b"secret").unwrap_err().to_string(),
        "agent: not locked"
    );
    c.dh(&fp, &peer.public, "h:1", &Binding::default()).unwrap();
}

/// The lock passphrase is checked through Argon2id with the configured
/// parameters; the default configuration is the key file default.
#[test]
fn lock_uses_the_key_file_kdf() {
    let defaults = StoreConfig::default();
    assert_eq!(defaults.lock_kdf, KdfParams::default().with_defaults());
    assert_eq!(
        defaults.lock_kdf.memory_kib,
        keyfile::DEFAULT_ARGON2_MEMORY_KIB
    );
    // Parameters Argon2id refuses fail the lock rather than storing a
    // weaker verifier.
    let bad = Store::new(
        None,
        StoreConfig {
            lock_kdf: KdfParams {
                time: 1,
                memory_kib: 1,
                threads: 1,
            },
            ..config()
        },
    );
    assert!(bad.lock(b"p").is_err());
    assert!(!bad.is_locked());
}

#[test]
fn unlock_backoff() {
    let step = Duration::from_millis(40);
    let s = Store::new(
        None,
        StoreConfig {
            unlock_step: step,
            ..config()
        },
    );
    s.lock(b"pass").unwrap();
    for n in 1..=3 {
        let start = Instant::now();
        assert!(s.unlock(b"wrong").is_err());
        assert!(
            start.elapsed() >= step * n,
            "failure {n} answered after {:?}",
            start.elapsed()
        );
    }
    s.unlock(b"pass").unwrap();
    assert_eq!(s.unlock_failures(), 0, "a good unlock resets the count");
}

#[test]
fn unlock_backoff_capped() {
    let s = Store::new(
        None,
        StoreConfig {
            unlock_step: Duration::ZERO,
            ..config()
        },
    );
    s.lock(b"pass").unwrap();
    for _ in 0..MAX_UNLOCK_FAILURES + 5 {
        assert!(s.unlock(b"wrong").is_err());
    }
    assert_eq!(s.unlock_failures(), MAX_UNLOCK_FAILURES);
}

/// Unlock attempts on several connections at once are serialised, so the
/// delay applies to each.
#[test]
fn unlock_attempts_serialised() {
    let step = Duration::from_millis(30);
    let s = Arc::new(Store::new(
        None,
        StoreConfig {
            unlock_step: step,
            ..config()
        },
    ));
    s.lock(b"pass").unwrap();
    let start = Instant::now();
    let threads: Vec<_> = (0..3)
        .map(|_| {
            let s = Arc::clone(&s);
            thread::spawn(move || assert!(s.unlock(b"wrong").is_err()))
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    // 1 + 2 + 3 steps, one after another.
    assert!(start.elapsed() >= step * 6, "{:?}", start.elapsed());
}

#[test]
fn lifetime_expiry() {
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            lifetime_seconds: 1,
            ..Constraints::default()
        },
    )
    .unwrap();
    assert_eq!(s.list().len(), 1);
    thread::sleep(Duration::from_millis(1100));
    assert!(s.list().is_empty(), "expired key still listed");
    let peer = generate(KeyKind::Nike, "x25519");
    assert!(matches!(
        s.dh(&fp, &peer.public, "", &Binding::default()),
        Err(Error::NoKey)
    ));
}

/// The longest lifetime does not overflow, and 0 means none.
#[test]
fn longest_lifetime() {
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    add(
        &s,
        &key,
        Constraints {
            lifetime_seconds: u32::MAX,
            ..Constraints::default()
        },
    )
    .unwrap();
    s.reap();
    assert_eq!(s.list().len(), 1);
}

#[test]
fn confirm_refused_without_terminal() {
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            confirm: true,
            ..Constraints::default()
        },
    )
    .unwrap();
    let peer = generate(KeyKind::Nike, "x25519");
    let err = s
        .dh(&fp, &peer.public, "h:1", &Binding::default())
        .unwrap_err();
    assert_eq!(err.to_string(), "agent: use not confirmed: no terminal");
}

#[test]
fn destination_constraint() {
    const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            hosts: vec!["allowed.example:22".to_string(), XX.to_string()],
            ..Constraints::default()
        },
    )
    .unwrap();
    let peer = generate(KeyKind::Nike, "x25519");
    let none = Binding::default();
    s.dh(&fp, &peer.public, "allowed.example:22", &none)
        .unwrap();
    let err = s
        .dh(&fp, &peer.public, "other.example:22", &none)
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "agent: key is not allowed for this destination: other.example:22"
    );
    // The protocol-string constraint matches the binding's protocol hash
    // whatever the destination.
    let bound = Binding {
        protocol_hash: Blake2b256::digest(XX.as_bytes()).to_vec(),
        ..Binding::default()
    };
    s.dh(&fp, &peer.public, "other.example:22", &bound).unwrap();
    let other = Binding {
        protocol_hash: Blake2b256::digest(b"Noise_XX_x25519_AESGCM_SHA256").to_vec(),
        ..Binding::default()
    };
    assert!(s.dh(&fp, &peer.public, "other.example:22", &other).is_err());
}

#[test]
fn host_constraints_validated() {
    const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
    const XX2: &str = "Noise_XX_x25519_AESGCM_SHA256";
    const PQ: &str = "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b";
    const XX_X448: &str = "Noise_XX_x448_ChaChaPoly_BLAKE2b";
    let nike = generate(KeyKind::Nike, "x25519");
    let bad: [(&str, &[&str]); 13] = [
        ("duplicate host", &["a.example:22", "a.example:22"]),
        ("same host, other case", &["A.example:22", "a.example:22"]),
        (
            "same port, other digits",
            &["a.example:22", "a.example:022"],
        ),
        ("duplicate protocol", &[XX, XX]),
        ("empty entry", &[""]),
        ("padded entry", &[" a.example:22"]),
        ("no port", &["a.example"]),
        ("port out of range", &["a.example:65536"]),
        ("port zero", &["a.example:0"]),
        ("kem protocol, nike key", &[PQ]),
        ("other nike scheme", &[XX_X448]),
        (
            "non-canonical protocol",
            &["Noise_XX_X25519_ChaChaPoly_BLAKE2b"],
        ),
        ("malformed protocol", &["Noise_XX_x25519"]),
    ];
    for (name, hosts) in bad {
        let constraints = Constraints {
            hosts: hosts.iter().map(ToString::to_string).collect(),
            ..Constraints::default()
        };
        let err = add(&store(), &nike, constraints).unwrap_err();
        assert!(matches!(err, Error::BadConstraint(_)), "{name}: {err}");
    }
    let good = [
        "a.example:22",
        "b.example:22",
        "a.example:7447",
        "[::1]:22",
        XX,
        XX2,
    ];
    let constraints = Constraints {
        hosts: good.iter().map(ToString::to_string).collect(),
        ..Constraints::default()
    };
    add(&store(), &nike, constraints).unwrap();
    let kem = generate(KeyKind::Kem, "MLKEM768-X25519");
    let constraints = Constraints {
        hosts: vec![PQ.to_string()],
        ..Constraints::default()
    };
    add(&store(), &kem, constraints).unwrap();
}

#[test]
fn bad_adds_refused() {
    let s = store();
    let key = generate(KeyKind::Nike, "x25519");
    let unknown_kind = s.add("dsa", "x25519", "", private(&key), Constraints::default());
    assert!(matches!(unknown_kind, Err(Error::BadScheme(_))));
    let unknown_scheme = s.add("nike", "x99999", "", private(&key), Constraints::default());
    assert!(matches!(unknown_scheme, Err(Error::BadScheme(_))));
    let short = s.add("nike", "x25519", "", &[1, 2, 3], Constraints::default());
    assert!(matches!(short, Err(Error::BadScheme(_))));
    assert!(s.list().is_empty());
}

/// Neither the list reply nor a DH reply carries private key bytes; a
/// list reply is exactly the identities' public data.
#[test]
fn no_private_material_on_the_wire() {
    let agent = Agent::start(store());
    let key = generate(KeyKind::Nike, "x25519");
    agent
        .client()
        .add(
            key.kind,
            &key.scheme,
            "c",
            private(&key),
            Constraints::default(),
        )
        .unwrap();
    let mut raw = UnixStream::connect(&agent.path).unwrap();
    let mut replies = Vec::new();
    let peer = generate(KeyKind::Nike, "x25519");
    for request in [
        Request::List,
        Request::Dh {
            fingerprint: keyfile::fingerprint(&key.scheme, &key.public),
            peer: peer.public.clone(),
            dest: String::new(),
            binding: Binding::default(),
        },
    ] {
        wire::write_message(&mut raw, &request.encode()).unwrap();
        replies.push(wire::read_message(&mut raw).unwrap().to_vec());
    }
    for reply in &replies {
        assert!(
            !reply
                .windows(private(&key).len())
                .any(|w| w == private(&key)),
            "private key on the wire"
        );
    }
    let list = Response::decode(&replies[0]).unwrap();
    assert_eq!(list.identities[0].public, key.public);
}

/// A key removed while its confirm prompt is open is not used once the
/// prompt is answered.
#[test]
fn remove_during_confirm() {
    struct Gate {
        asked: Mutex<Option<mpsc::Sender<()>>>,
        answer: Mutex<mpsc::Receiver<bool>>,
    }
    impl Confirmer for Gate {
        fn confirm(&self, _: &str, _: &str, _: &str, _: Instant) -> io::Result<bool> {
            if let Some(asked) = self.asked.lock().unwrap().take() {
                asked.send(()).unwrap();
            }
            Ok(self.answer.lock().unwrap().recv().unwrap())
        }
    }
    let (asked_tx, asked_rx) = mpsc::channel();
    let (answer_tx, answer_rx) = mpsc::channel();
    let gate = Gate {
        asked: Mutex::new(Some(asked_tx)),
        answer: Mutex::new(answer_rx),
    };
    let s = Arc::new(Store::new(Some(Arc::new(gate)), config()));
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            confirm: true,
            ..Constraints::default()
        },
    )
    .unwrap();
    let peer = generate(KeyKind::Nike, "x25519").public;
    let dh = {
        let (s, fp) = (Arc::clone(&s), fp.clone());
        thread::spawn(move || s.dh(&fp, &peer, "h:1", &Binding::default()))
    };
    asked_rx.recv().unwrap();
    s.remove(&fp).unwrap();
    answer_tx.send(true).unwrap();
    assert!(matches!(dh.join().unwrap(), Err(Error::NoKey)));
}

/// A key re-added (a new identity under the same fingerprint) while its
/// confirm prompt is open is not used for the old prompt's answer.
#[test]
fn replace_during_confirm() {
    struct Replace(Mutex<Option<Box<dyn FnOnce() + Send>>>);
    impl Confirmer for Replace {
        fn confirm(&self, _: &str, _: &str, _: &str, _: Instant) -> io::Result<bool> {
            if let Some(f) = self.0.lock().unwrap().take() {
                f();
            }
            Ok(true)
        }
    }
    let key = generate(KeyKind::Nike, "x25519");
    let confirm = Constraints {
        confirm: true,
        ..Constraints::default()
    };
    let s = Arc::new_cyclic(|weak: &std::sync::Weak<Store>| {
        let (weak, key, confirm) = (weak.clone(), key.clone(), confirm.clone());
        let replace: Box<dyn FnOnce() + Send> = Box::new(move || {
            add(&weak.upgrade().unwrap(), &key, confirm).unwrap();
        });
        Store::new(Some(Arc::new(Replace(Mutex::new(Some(replace))))), config())
    });
    let fp = add(&s, &key, confirm).unwrap();
    let peer = generate(KeyKind::Nike, "x25519");
    assert!(matches!(
        s.dh(&fp, &peer.public, "h:1", &Binding::default()),
        Err(Error::NoKey)
    ));
    // The new identity is usable.
    s.dh(&fp, &peer.public, "h:1", &Binding::default()).unwrap();
}

/// Remove does not return, and so does not wipe, while an operation on the
/// key is in flight; the operation completes with the key.
#[test]
fn remove_waits_for_in_flight() {
    // The in-flight operation is a decapsulation of a slow scheme, timed
    // against a remove started while it runs.
    let s = Arc::new(store());
    let key = generate(KeyKind::Kem, "mceliece8192128-X25519");
    let fp = add(&s, &key, Constraints::default()).unwrap();
    let (ct, want) = encapsulate(&key.scheme, &key.public);
    let started = Arc::new(AtomicBool::new(false));
    let op = {
        let (s, fp, started) = (Arc::clone(&s), fp.clone(), Arc::clone(&started));
        thread::spawn(move || {
            started.store(true, Ordering::SeqCst);
            s.decapsulate(&fp, &ct, "", &Binding::default())
        })
    };
    while !started.load(Ordering::SeqCst) {
        thread::yield_now();
    }
    let removed = s.remove(&fp);
    // Whichever came first, the operation either completed with the key or
    // was refused; it never ran on a wiped key.
    match op.join().unwrap() {
        Ok(secret) => assert_eq!(*secret, want),
        Err(e) => assert!(matches!(e, Error::NoKey), "{e}"),
    }
    removed.unwrap();
    assert!(s.list().is_empty());
}

/// Operations, removes and re-adds of one key at once.
#[test]
fn store_race() {
    let s = Arc::new(store());
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(&s, &key, Constraints::default()).unwrap();
    let peer = generate(KeyKind::Nike, "x25519");
    let want = peer_dh("x25519", &peer, &key.public);
    let mut threads = Vec::new();
    for i in 0..8 {
        let (s, fp, key, peer, want) = (
            Arc::clone(&s),
            fp.clone(),
            key.clone(),
            peer.public.clone(),
            want.clone(),
        );
        threads.push(thread::spawn(move || {
            for _ in 0..50 {
                match i % 3 {
                    0 => {
                        let _ = s.remove(&fp);
                    }
                    1 => {
                        add(&s, &key, Constraints::default()).unwrap();
                    }
                    _ => match s.dh(&fp, &peer, "", &Binding::default()) {
                        Ok(secret) => assert_eq!(*secret, want),
                        Err(Error::NoKey) => {}
                        Err(e) => panic!("{e}"),
                    },
                }
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
}

/// A prompt never answered fails the operation at the timeout.
#[test]
fn confirm_timeout() {
    struct Never;
    impl Confirmer for Never {
        fn confirm(&self, _: &str, _: &str, _: &str, deadline: Instant) -> io::Result<bool> {
            thread::sleep(deadline.saturating_duration_since(Instant::now()) * 2);
            Ok(true)
        }
    }
    let timeout = Duration::from_millis(100);
    let s = Store::new(
        Some(Arc::new(Never)),
        StoreConfig {
            confirm_timeout: timeout,
            ..config()
        },
    );
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            confirm: true,
            ..Constraints::default()
        },
    )
    .unwrap();
    let peer = generate(KeyKind::Nike, "x25519");
    let start = Instant::now();
    let err = s
        .dh(&fp, &peer.public, "h:1", &Binding::default())
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("agent: use not confirmed: no answer within"),
        "{err}"
    );
    assert!(start.elapsed() < timeout * 5);
}

// --- The terminal prompt ------------------------------------------------

/// A terminal whose input queue the test types into. Reads wait until a
/// line is queued or the deadline passes; discarding empties the queue as
/// TCIFLUSH does.
#[derive(Default)]
struct FakeTty {
    state: Mutex<FakeState>,
    changed: Condvar,
}

#[derive(Default)]
struct FakeState {
    input: Vec<u8>,
    prompts: Vec<String>,
    /// If set, the first open waits for it: a terminal slow to come up
    /// holds the prompt turn.
    hold: Option<mpsc::Receiver<()>>,
}

impl FakeTty {
    fn type_line(&self, line: &str) {
        let mut state = self.state.lock().unwrap();
        state.input.extend_from_slice(line.as_bytes());
        state.input.push(b'\n');
        self.changed.notify_all();
    }

    fn prompts(&self) -> Vec<String> {
        self.state.lock().unwrap().prompts.clone()
    }
}

struct FakeConn(Arc<FakeTty>);

impl Write for FakeConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        if text.contains("allow use of key") {
            self.0.state.lock().unwrap().prompts.push(text.into_owned());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Terminal for FakeConn {
    fn discard_input(&mut self) -> io::Result<()> {
        self.0.state.lock().unwrap().input.clear();
        Ok(())
    }

    fn read_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        let mut state = self.0.state.lock().unwrap();
        loop {
            if !state.input.is_empty() {
                let n = buf.len().min(state.input.len());
                buf[..n].copy_from_slice(&state.input[..n]);
                state.input.drain(..n);
                return Ok(n);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            state = self.0.changed.wait_timeout(state, left).unwrap().0;
        }
    }
}

fn confirm_store(tty: &Arc<FakeTty>, timeout: Duration) -> (Arc<Store>, String, Vec<u8>) {
    let open_tty = Arc::clone(tty);
    let confirmer = TtyConfirmer::new(Box::new(move || {
        let hold = open_tty.state.lock().unwrap().hold.take();
        if let Some(hold) = hold {
            let _ = hold.recv();
        }
        Ok(Box::new(FakeConn(Arc::clone(&open_tty))) as Box<dyn Terminal>)
    }));
    let s = Store::new(
        Some(Arc::new(confirmer)),
        StoreConfig {
            confirm_timeout: timeout,
            ..config()
        },
    );
    let key = generate(KeyKind::Nike, "x25519");
    let fp = add(
        &s,
        &key,
        Constraints {
            confirm: true,
            ..Constraints::default()
        },
    )
    .unwrap();
    (Arc::new(s), fp, generate(KeyKind::Nike, "x25519").public)
}

/// A yes typed after the prompt approves the use, and the prompt names
/// the key, the destination and the operation.
#[test]
fn confirm_answered() {
    let tty = Arc::new(FakeTty::default());
    let (s, fp, peer) = confirm_store(&tty, Duration::from_secs(10));
    let typist = {
        let tty = Arc::clone(&tty);
        thread::spawn(move || {
            while tty.prompts().is_empty() {
                thread::sleep(Duration::from_millis(1));
            }
            tty.type_line("yes");
        })
    };
    s.dh(&fp, &peer, "h:1", &Binding::default()).unwrap();
    typist.join().unwrap();
    assert_eq!(
        tty.prompts(),
        [format!(
            "noisesh-agent: allow use of key {fp} for h:1 (dh)? (yes/no) "
        )]
    );
}

#[test]
fn confirm_declined() {
    let tty = Arc::new(FakeTty::default());
    let (s, fp, peer) = confirm_store(&tty, Duration::from_secs(10));
    let typist = {
        let tty = Arc::clone(&tty);
        thread::spawn(move || {
            while tty.prompts().is_empty() {
                thread::sleep(Duration::from_millis(1));
            }
            tty.type_line("y");
        })
    };
    let err = s.dh(&fp, &peer, "", &Binding::default()).unwrap_err();
    typist.join().unwrap();
    assert_eq!(err.to_string(), "agent: use not confirmed");
    assert!(tty.prompts()[0].contains("for (unspecified) (dh)"));
}

/// The counterexample TLC found for ConsentForThisRequest
/// (`models/tla_plus/agent` in Go): a prompt times out, the user then types
/// yes to the prompt still on screen, and the line waits in the terminal's
/// input queue. The next request's prompt must not take it as its answer.
#[test]
fn confirm_late_answer_not_reused() {
    let timeout = Duration::from_millis(100);
    let tty = Arc::new(FakeTty::default());
    let (s, fp, peer) = confirm_store(&tty, timeout);
    assert!(matches!(
        s.dh(&fp, &peer, "first:1", &Binding::default()),
        Err(Error::Confirm(_))
    ));
    tty.type_line("yes");
    assert!(
        matches!(
            s.dh(&fp, &peer, "second:1", &Binding::default()),
            Err(Error::Confirm(_))
        ),
        "a yes typed before its prompt approved it"
    );
}

/// The counterexample TLC found for NoStalePrompt: requests queue for the
/// terminal behind another prompt, and one whose request has ended while
/// it waited must not be put to the user.
#[test]
fn confirm_no_stale_prompt() {
    let timeout = Duration::from_millis(100);
    let tty = Arc::new(FakeTty::default());
    let (hold_tx, hold_rx) = mpsc::channel();
    tty.state.lock().unwrap().hold = Some(hold_rx);
    let (s, fp, peer) = confirm_store(&tty, timeout);
    let first = {
        let (s, fp, peer) = (Arc::clone(&s), fp.clone(), peer.clone());
        thread::spawn(move || s.dh(&fp, &peer, "first:1", &Binding::default()))
    };
    // The first request now holds the turn, its terminal not yet open.
    thread::sleep(timeout / 4);
    let waiting: Vec<_> = ["second:1", "third:1"]
        .into_iter()
        .map(|dest| {
            let (s, fp, peer) = (Arc::clone(&s), fp.clone(), peer.clone());
            thread::spawn(move || s.dh(&fp, &peer, dest, &Binding::default()))
        })
        .collect();
    for w in waiting {
        assert!(matches!(w.join().unwrap(), Err(Error::Confirm(_))));
    }
    hold_tx.send(()).unwrap();
    let _ = first.join().unwrap();
    // Give an abandoned prompt the time it would need to appear.
    thread::sleep(timeout * 2);
    for p in tty.prompts() {
        assert!(
            !p.contains("second:1") && !p.contains("third:1"),
            "prompt shown for a request that had already ended: {p:?}"
        );
    }
}

// --- The server -----------------------------------------------------------

/// Leaves a socket file nothing listens on, as an agent that died does.
fn stale_socket(path: &Path) {
    drop(std::os::unix::net::UnixListener::bind(path).unwrap());
}

/// Agents starting at once over a stale socket file: exactly one wins,
/// every other is refused as another agent, and the winner's socket is the
/// one at the path.
#[test]
fn concurrent_listen() {
    let dir = short_dir();
    let path = dir.path().join("agent.sock");
    for round in 0..20 {
        stale_socket(&path);
        let barrier = Arc::new(Barrier::new(8));
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                let (path, barrier) = (path.clone(), Arc::clone(&barrier));
                thread::spawn(move || {
                    barrier.wait();
                    Server::listen(&path, Arc::new(store()), Log::discard())
                })
            })
            .collect();
        let mut won = Vec::new();
        for a in attempts {
            match a.join().unwrap() {
                Ok(server) => won.push(server),
                Err(e) => assert!(e.to_string().contains("another agent"), "{e}"),
            }
        }
        assert_eq!(won.len(), 1, "round {round}");
        let server = won.pop().unwrap();
        let stopper = server.stopper().unwrap();
        let serving = thread::spawn(move || server.serve());
        Client::dial(&path).unwrap().list().unwrap();
        stopper.stop();
        serving.join().unwrap().unwrap();
        assert!(!path.exists(), "socket left behind");
        assert!(
            !dir.path().join("agent.sock.lock").exists(),
            "lock left behind"
        );
    }
}

/// A second agent on a live socket is refused and the first keeps
/// serving.
#[test]
fn live_agent_kept() {
    let agent = Agent::start(store());
    let second = Server::listen(&agent.path, Arc::new(store()), Log::discard());
    assert!(second.is_err());
    agent.client().list().unwrap();
    // A socket another process listens on, without the lock, is not
    // removed either.
    let dir = short_dir();
    let path = dir.path().join("foreign.sock");
    let _foreign = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert!(Server::listen(&path, Arc::new(store()), Log::discard()).is_err());
    assert!(path.exists());
    // Nor is a file that is not a socket.
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(Server::listen(&file, Arc::new(store()), Log::discard()).is_err());
    assert!(file.exists());
}

/// The socket is owner-only and its directory is created private.
#[test]
fn socket_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = short_dir();
    let path = dir.path().join("sub").join("agent.sock");
    let server = Server::listen(&path, Arc::new(store()), Log::discard()).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    drop(server);
    assert!(!path.exists());
}

/// The agent answers no connection whose peer runs as another uid.
#[test]
fn server_refuses_foreign_peer() {
    let agent = Agent::start_with(store(), |s| s.with_peer_uid(noisesh::sys::uid() + 1));
    let c = Client::dial(&agent.path).unwrap();
    assert!(c.list().is_err(), "served a foreign peer");
}

/// The client never talks to an agent running as another uid.
#[test]
fn check_peer_refuses_other_uid() {
    let dir = short_dir();
    let path = dir.path().join("peer.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let a = UnixStream::connect(&path).unwrap();
    let (_b, _) = listener.accept().unwrap();
    let own = noisesh::sys::uid();
    noisesh::unixsock::check_peer(&a, own).unwrap();
    assert!(matches!(
        noisesh::unixsock::check_peer(&a, own + 1),
        Err(noisesh::unixsock::Error::ForeignPeer(uid)) if uid == own
    ));
}

/// The pid the kernel reports for the agent socket's peer is ours.
#[test]
fn agent_pid() {
    let agent = Agent::start(store());
    assert_eq!(
        client::agent_pid(&agent.path).unwrap(),
        i32::try_from(std::process::id()).unwrap()
    );
    let dir = short_dir();
    assert!(matches!(
        client::agent_pid(&dir.path().join("none")),
        Err(client::Error::NoAgent)
    ));
}

fn list_raw(stream: &mut UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    wire::write_message(stream, &Request::List.encode()).map_err(io::Error::other)?;
    let body = wire::read_message(stream).map_err(io::Error::other)?;
    Response::decode(&body).map_err(io::Error::other)?;
    Ok(())
}

/// At most MAX_CONNS clients are served at once; one more is closed
/// unanswered, and a slot frees when a client leaves.
#[test]
fn connection_cap() {
    let agent = Agent::start(store());
    let mut conns = Vec::new();
    for i in 0..MAX_CONNS {
        let mut c = UnixStream::connect(&agent.path).unwrap();
        list_raw(&mut c).unwrap_or_else(|e| panic!("client {i}: {e}"));
        conns.push(c);
    }
    let mut extra = UnixStream::connect(&agent.path).unwrap();
    assert!(
        list_raw(&mut extra).is_err(),
        "served a client past MAX_CONNS"
    );
    drop(extra);
    drop(conns.remove(0));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut c = UnixStream::connect(&agent.path).unwrap();
        if list_raw(&mut c).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no slot freed after a client left"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// A length prefix past MAX_MESSAGE ends the connection before any body
/// is read; so does a body that is not a request.
#[test]
fn frame_cap_and_garbage() {
    let agent = Agent::start(store());
    let too_long = u32::try_from(wire::MAX_MESSAGE + 1).unwrap().to_be_bytes();
    for message in [too_long.to_vec(), vec![0, 0, 0, 0], vec![0, 0, 0, 1, 0xff]] {
        let mut c = UnixStream::connect(&agent.path).unwrap();
        c.write_all(&message).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0; 1];
        assert_eq!(c.read(&mut buf).unwrap(), 0, "{message:?}");
    }
    agent.client().list().unwrap();
}

/// An operation code the agent does not know is answered with an error
/// and the connection stays usable.
#[test]
fn unknown_operation() {
    let agent = Agent::start(store());
    let mut c = UnixStream::connect(&agent.path).unwrap();
    wire::write_message(&mut c, &Request::Unknown(99).encode()).unwrap();
    let reply = Response::decode(&wire::read_message(&mut c).unwrap()).unwrap();
    assert!(!reply.ok);
    assert_eq!(reply.err, "agent: unknown operation");
    list_raw(&mut c).unwrap();
}

/// Stopping the server wipes the store: a client connected before sees
/// no identities and its operations refused.
#[test]
fn stop_wipes_the_store() {
    let s = Arc::new(store());
    let dir = short_dir();
    let path = dir.path().join("agent.sock");
    let server = Server::listen(&path, Arc::clone(&s), Log::discard()).unwrap();
    let stopper = server.stopper().unwrap();
    let serving = thread::spawn(move || server.serve());
    let key = generate(KeyKind::Nike, "x25519");
    Client::dial(&path)
        .unwrap()
        .add(
            key.kind,
            &key.scheme,
            "",
            private(&key),
            Constraints::default(),
        )
        .unwrap();
    assert_eq!(s.list().len(), 1);
    stopper.stop();
    serving.join().unwrap().unwrap();
    assert!(s.list().is_empty());
}

/// The log has one line per added key and per use, with the binding.
#[test]
fn log_lines() {
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let log = Shared::default();
    let dir = short_dir();
    let path = dir.path().join("agent.sock");
    let server = Server::listen(&path, Arc::new(store()), Log::to(Box::new(log.clone()))).unwrap();
    let stopper = server.stopper().unwrap();
    let serving = thread::spawn(move || server.serve());
    let c = Client::dial(&path).unwrap();
    let key = generate(KeyKind::Nike, "x25519");
    c.add(
        key.kind,
        &key.scheme,
        "",
        private(&key),
        Constraints::default(),
    )
    .unwrap();
    let fp = keyfile::fingerprint(&key.scheme, &key.public);
    let binding = Binding {
        protocol_hash: vec![0xab; 32],
        peer_static: vec![0xcd; 32],
        handshake_hash: Vec::new(),
    };
    c.dh(
        &fp,
        &generate(KeyKind::Nike, "x25519").public,
        "h:22",
        &binding,
    )
    .unwrap();
    stopper.stop();
    serving.join().unwrap().unwrap();
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains(&format!(
            "level=INFO msg=\"added key\" fingerprint={fp} scheme=x25519"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "msg=dh key={fp} dest=h:22 binding=\"proto={} peer=cdcdcdcdcdcdcdcd\"",
            "ab".repeat(32)
        )),
        "{text}"
    );
}

// --- Handshakes through the agent -----------------------------------------

/// Both handshakes run with the initiator's static key held by the agent:
/// the session completes, the agent saw the binding, and the responder
/// sees the agent identity's public key.
#[test]
fn handshake_with_agent_key() {
    for name in [
        "Noise_XX_x25519_ChaChaPoly_BLAKE2b",
        "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
    ] {
        let protocol = common::protocol(name);
        let agent = Agent::start(store());
        let client = Arc::new(agent.client());
        let key = generate(common::key_kind(&protocol), protocol.scheme_name());
        client
            .add(
                key.kind,
                &key.scheme,
                "",
                private(&key),
                Constraints {
                    hosts: vec![name.to_string()],
                    ..Constraints::default()
                },
            )
            .unwrap();
        let info = client.list().unwrap().remove(0);
        let binding = Binding {
            protocol_hash: Blake2b256::digest(name.as_bytes()).to_vec(),
            ..Binding::default()
        };
        let static_key = client::static_key(Arc::clone(&client), &info, "server:22", binding);
        assert_eq!(static_key.public_key(), key.public);
        match (&static_key, common::key_kind(&protocol)) {
            (StaticKey::Nike(k), KeyKind::Nike) => assert_eq!(k.scheme(), key.scheme),
            (StaticKey::Kem(k), KeyKind::Kem) => assert_eq!(k.scheme(), key.scheme),
            _ => panic!("{name}: wrong static key kind"),
        }
        let initiator = Handshake::initiator(&protocol, static_key, None, b"").unwrap();
        let responder =
            Handshake::responder(&protocol, common::static_key(&protocol), b"").unwrap();
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let r = thread::spawn(move || noise::run(responder, &mut b, &[]).map(|(s, _)| s));
        let i = noise::run(initiator, &mut a, &[]).map(|(s, _)| s).unwrap();
        let r = r.join().unwrap().unwrap();
        assert_eq!(i.handshake_hash, r.handshake_hash, "{name}");
        assert_eq!(r.peer_static, key.public, "{name}");
    }
}

/// An agent key bound to a protocol the key is not constrained to fails
/// the handshake on the agent's refusal.
#[test]
fn handshake_refused_by_constraint() {
    let name = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
    let protocol = common::protocol(name);
    let agent = Agent::start(store());
    let client = Arc::new(agent.client());
    let key = generate(KeyKind::Nike, "x25519");
    client
        .add(
            key.kind,
            &key.scheme,
            "",
            private(&key),
            Constraints {
                hosts: vec!["only.example:22".to_string()],
                ..Constraints::default()
            },
        )
        .unwrap();
    let info = client.list().unwrap().remove(0);
    let static_key = client::static_key(client, &info, "other.example:22", Binding::default());
    if let StaticKey::Nike(k) = &static_key {
        let peer = generate(KeyKind::Nike, "x25519");
        let err = k.shared_secret(&peer.public).unwrap_err();
        assert!(
            err.to_string().contains("not allowed for this destination"),
            "{err}"
        );
    }
    let initiator = Handshake::initiator(&protocol, static_key, None, b"").unwrap();
    let responder = Handshake::responder(&protocol, common::static_key(&protocol), b"").unwrap();
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let r = thread::spawn(move || noise::run(responder, &mut b, &[]).map(|(s, _)| s));
    assert!(noise::run(initiator, &mut a, &[]).is_err());
    drop(a);
    assert!(r.join().unwrap().is_err());
}

/// `Request` and `Response` keep secrets out of `Debug`.
#[test]
fn debug_redacts_secrets() {
    let request = Request::Add {
        kind: "nike".to_string(),
        scheme: "x25519".to_string(),
        comment: String::new(),
        private: SecretSlice::from(vec![0x5a; 32]),
        constraints: Constraints::default(),
    };
    let lock = Request::Lock {
        passphrase: SecretSlice::from(b"hunter2".to_vec()),
    };
    let response = Response {
        ok: true,
        secret: Some(SecretSlice::from(vec![0x5a; 32])),
        ..Response::default()
    };
    for shown in [
        format!("{request:?}"),
        format!("{lock:?}"),
        format!("{response:?}"),
    ] {
        assert!(
            !shown.contains("90, 90") && !shown.contains("hunter2"),
            "{shown}"
        );
        assert!(shown.contains("REDACTED"), "{shown}");
    }
    if let Request::Lock { passphrase } = lock {
        assert_eq!(passphrase.expose_secret(), b"hunter2");
    }
}

/// The KEM backend through the agent refuses a ciphertext of the wrong
/// size as the peer's fault, not the agent's crash.
#[test]
fn bad_ciphertext_refused() {
    let agent = Agent::start(store());
    let client = Arc::new(agent.client());
    let key = generate(KeyKind::Kem, "MLKEM768-X25519");
    client
        .add(
            key.kind,
            &key.scheme,
            "",
            private(&key),
            Constraints::default(),
        )
        .unwrap();
    let info = client.list().unwrap().remove(0);
    let StaticKey::Kem(k) = client::static_key(Arc::clone(&client), &info, "", Binding::default())
    else {
        panic!("not a KEM key");
    };
    assert!(k.decapsulate(&[1, 2, 3]).is_err());
    client.list().unwrap();
}

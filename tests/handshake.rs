//! Handshake and transport behaviour. Mirrors `noise/handshake_test.go`,
//! `noise/classify_test.go`, `noise/allschemes_test.go` and
//! `noise/stream_test.go`.

mod common;

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;

use noisesh::agent::{BackendError, KemBackend, NikeBackend, StaticKey};
use noisesh::noise::{
    self, CONTROL_STREAM_ID, Direction, Error, Handshake, MAX_MESSAGE_SIZE, Session,
};
use noisesh::protocol::{Protocol, Scheme};
use noisesh::schemes;

const PQ: &str = "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b";
const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";

/// Runs both sides over a socket pair; returns each side's result.
fn run_pair(
    initiator: Handshake,
    responder: Handshake,
) -> (Result<Session, Error>, Result<Session, Error>) {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let responder = thread::spawn(move || {
        let result = noise::run(responder, &mut b, &[]).map(|(s, _)| s);
        drop(b);
        result
    });
    let initiator = noise::run(initiator, &mut a, &[]).map(|(s, _)| s);
    drop(a);
    (initiator, responder.join().unwrap())
}

fn pair(protocol: &Protocol, binding: &[u8]) -> (Session, Session) {
    let i = Handshake::initiator(protocol, common::static_key(protocol), None, binding).unwrap();
    let r = Handshake::responder(protocol, common::static_key(protocol), binding).unwrap();
    let (i, r) = run_pair(i, r);
    (i.unwrap(), r.unwrap())
}

#[test]
fn handshake_and_transport() {
    for name in [
        XX,
        PQ,
        "Noise_XX_x448_AESGCM_SHA256",
        "Noise_pqXX_MLKEM1024-X448_AESGCM_SHA512",
        "Noise_XX_x25519_ChaChaPoly_BLAKE2s",
    ] {
        let protocol = common::protocol(name);
        let initiator_key = common::static_key(&protocol);
        let responder_key = common::static_key(&protocol);
        let (initiator_public, responder_public) = (
            initiator_key.public_key().to_vec(),
            responder_key.public_key().to_vec(),
        );
        let i = Handshake::initiator(&protocol, initiator_key, None, b"binding").unwrap();
        let r = Handshake::responder(&protocol, responder_key, b"binding").unwrap();
        let (i, r) = run_pair(i, r);
        let (mut i, mut r) = (i.unwrap(), r.unwrap());

        assert_eq!(i.handshake_hash, r.handshake_hash, "{name}");
        assert!(!i.handshake_hash.is_empty());
        assert_eq!(i.peer_static, responder_public);
        assert_eq!(r.peer_static, initiator_public);
        assert!(i.initiator && !r.initiator);

        for n in 1..=3 {
            let message = "hello".repeat(n);
            let ct = i.send.encrypt(b"ad", message.as_bytes()).unwrap();
            assert_eq!(r.recv.decrypt(b"ad", &ct).unwrap(), message.as_bytes());
            let ct = r.send.encrypt(b"", message.as_bytes()).unwrap();
            assert_eq!(i.recv.decrypt(b"", &ct).unwrap(), message.as_bytes());
        }

        // A wrong ad fails and does not advance the nonce.
        let ct = i.send.encrypt(b"", b"x").unwrap();
        assert!(matches!(r.recv.decrypt(b"bad", &ct), Err(Error::Decrypt)));
        assert_eq!(r.recv.decrypt(b"", &ct).unwrap(), b"x");

        i.send.rekey();
        r.recv.rekey();
        let ct = i.send.encrypt(b"", b"after rekey").unwrap();
        assert_eq!(r.recv.decrypt(b"", &ct).unwrap(), b"after rekey");
    }
}

#[test]
fn pinned_peer_static() {
    let protocol = common::protocol(XX);
    let responder_key = common::static_key(&protocol);
    let pinned = responder_key.public_key().to_vec();
    let i =
        Handshake::initiator(&protocol, common::static_key(&protocol), Some(&pinned), &[]).unwrap();
    let r = Handshake::responder(&protocol, responder_key, &[]).unwrap();
    assert!(run_pair(i, r).0.is_ok());

    let other = common::static_key(&protocol).public_key().to_vec();
    let i =
        Handshake::initiator(&protocol, common::static_key(&protocol), Some(&other), &[]).unwrap();
    let r = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
    assert!(matches!(run_pair(i, r).0, Err(Error::PeerStatic)));
}

/// The initiator learns the responder's static key in message 2; a wrong
/// one fails there, before message 3 reveals the initiator's own.
#[test]
fn a_pin_mismatch_fails_before_message_3() {
    for name in [XX, PQ] {
        let protocol = common::protocol(name);
        let other = common::static_key(&protocol).public_key().to_vec();
        let mut i =
            Handshake::initiator(&protocol, common::static_key(&protocol), Some(&other), &[])
                .unwrap();
        let mut r = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
        let m1 = i.write_message(&[]).unwrap();
        r.read_message(&m1).unwrap();
        let m2 = r.write_message(&[]).unwrap();
        assert!(
            matches!(i.read_message(&m2), Err(Error::PeerStatic)),
            "{name}"
        );
        assert!(
            matches!(i.write_message(b"secret"), Err(Error::HandshakeState)),
            "{name}"
        );
    }
}

/// A name, the two sides' protocols and the two sides' bindings.
type MismatchCase = (
    &'static str,
    &'static str,
    &'static str,
    &'static [u8],
    &'static [u8],
);

#[test]
fn mismatches_fail_cleanly() {
    let cases: [MismatchCase; 9] = [
        ("kem vs nike", PQ, XX, b"", b""),
        ("nike vs kem", XX, PQ, b"", b""),
        (
            "different hash",
            XX,
            "Noise_XX_x25519_ChaChaPoly_SHA256",
            b"",
            b"",
        ),
        (
            "different cipher",
            PQ,
            "Noise_pqXX_MLKEM768-X25519_AESGCM_BLAKE2b",
            b"",
            b"",
        ),
        (
            "different nike",
            XX,
            "Noise_XX_x448_ChaChaPoly_BLAKE2b",
            b"",
            b"",
        ),
        (
            "longer nike first",
            "Noise_XX_x448_ChaChaPoly_BLAKE2b",
            XX,
            b"",
            b"",
        ),
        (
            "different kem",
            PQ,
            "Noise_pqXX_MLKEM1024-X448_ChaChaPoly_BLAKE2b",
            b"",
            b"",
        ),
        ("prologue binding", XX, XX, b"a", b"b"),
        ("binding vs none", PQ, PQ, b"a", b""),
    ];
    for (name, i_proto, r_proto, i_binding, r_binding) in cases {
        let (ip, rp) = (common::protocol(i_proto), common::protocol(r_proto));
        let i = Handshake::initiator(&ip, common::static_key(&ip), None, i_binding).unwrap();
        let r = Handshake::responder(&rp, common::static_key(&rp), r_binding).unwrap();
        let (i, r) = run_pair(i, r);
        let failure = match (i, r) {
            (Err(e @ Error::ProtocolMismatch(_)), _) | (_, Err(e @ Error::ProtocolMismatch(_))) => {
                e
            }
            other => panic!("{name}: no protocol mismatch: {other:?}"),
        };
        assert!(failure.to_string().contains("protocol mismatch"), "{name}");
    }
}

#[test]
fn static_key_must_match_the_protocol() {
    let pq = common::protocol(PQ);
    let xx = common::protocol(XX);
    let x448 = common::protocol("Noise_XX_x448_ChaChaPoly_BLAKE2b");
    let other_kem = common::protocol("Noise_pqXX_MLKEM1024-X448_ChaChaPoly_BLAKE2b");
    for (protocol, key) in [
        (&pq, common::static_key(&xx)),
        (&xx, common::static_key(&pq)),
        (&other_kem, common::static_key(&pq)),
        (&x448, common::static_key(&xx)),
    ] {
        let err = Handshake::responder(protocol, key, &[]).unwrap_err();
        assert!(matches!(err, Error::KeyMismatch(_)), "{err}");
    }
}

#[test]
fn step_api_with_payloads() {
    let protocol = common::protocol(PQ);
    let mut i = Handshake::initiator(&protocol, common::static_key(&protocol), None, &[]).unwrap();
    let mut r = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
    assert!(!i.is_done());

    let mut early = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
    assert!(matches!(
        early.write_message(&[]),
        Err(Error::HandshakeState)
    ));

    let payloads: [&[u8]; 4] = [b"m1", b"m2", b"m3", b"m4"];
    for (n, payload) in payloads.iter().enumerate() {
        let (writer, reader) = if n % 2 == 0 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let message = writer.write_message(payload).unwrap();
        assert_eq!(reader.read_message(&message).unwrap(), *payload);
    }
    assert!(i.is_done() && r.is_done());
    assert!(matches!(i.write_message(&[]), Err(Error::HandshakeState)));
    assert!(i.into_session().is_some() && r.into_session().is_some());
}

#[test]
fn a_peer_hanging_up_is_a_mismatch_and_local_io_errors_are_not() {
    let protocol = common::protocol(XX);
    let initiator =
        || Handshake::initiator(&protocol, common::static_key(&protocol), None, &[]).unwrap();

    let err = noise::run(initiator(), &mut HungUp, &[]).unwrap_err();
    assert!(matches!(err, Error::ProtocolMismatch(_)), "{err}");

    let err = noise::run(initiator(), &mut Broken, &[]).unwrap_err();
    assert!(matches!(err, Error::Io(_)), "{err}");
}

#[test]
fn local_failures_are_not_mismatches() {
    let xx = common::protocol(XX);
    let pq = common::protocol(PQ);
    for (protocol, failing_initiator) in [(&xx, true), (&xx, false), (&pq, true), (&pq, false)] {
        let failing = failing_backend(protocol);
        let (i_key, r_key) = if failing_initiator {
            (failing, common::static_key(protocol))
        } else {
            (common::static_key(protocol), failing)
        };
        let i = Handshake::initiator(protocol, i_key, None, &[]).unwrap();
        let r = Handshake::responder(protocol, r_key, &[]).unwrap();
        let (i, r) = run_pair(i, r);
        let failure = if failing_initiator { i } else { r };
        let err = failure.unwrap_err();
        assert!(matches!(err, Error::Backend(_)), "{err}");
        assert!(err.to_string().contains("agent refused"));
    }

    let mut i = Handshake::initiator(&xx, common::static_key(&xx), None, &[]).unwrap();
    let err = i.write_message(&vec![0; MAX_MESSAGE_SIZE + 1]).unwrap_err();
    assert!(!matches!(err, Error::ProtocolMismatch(_)), "{err}");
}

#[test]
fn every_registered_scheme_handshakes_within_the_size_formula() {
    let mut protocols: Vec<String> = Vec::new();
    for name in schemes::nike_names() {
        protocols.push(format!("Noise_XX_{name}_ChaChaPoly_BLAKE2b"));
    }
    for name in schemes::kem_names() {
        protocols.push(format!("Noise_pqXX_{name}_ChaChaPoly_BLAKE2b"));
    }
    let quick = [
        "x25519",
        "x448",
        "MLKEM768-X25519",
        "mceliece348864-X25519",
        "mceliece8192128-X25519",
        "X25519-CTIDH1024",
    ];
    let all = std::env::var_os("NOISESH_ALL_SCHEMES").is_some();
    for name in protocols {
        let protocol = common::protocol(&name);
        if !all && !quick.contains(&protocol.scheme_name()) {
            continue;
        }
        let want = match &protocol.scheme {
            Scheme::Nike(s) => noise::max_nike_handshake_message(s.public_key_size()),
            Scheme::Kem(s) => {
                noise::max_kem_handshake_message(s.public_key_size(), s.ciphertext_size())
            }
        };
        assert!(want + 64 * 1024 <= MAX_MESSAGE_SIZE, "{name}");
        let mut i =
            Handshake::initiator(&protocol, common::static_key(&protocol), None, b"binding")
                .unwrap();
        let mut r =
            Handshake::responder(&protocol, common::static_key(&protocol), b"binding").unwrap();
        let mut largest = 0;
        let mut turn = 0;
        while !(i.is_done() && r.is_done()) {
            let (writer, reader) = if turn % 2 == 0 {
                (&mut i, &mut r)
            } else {
                (&mut r, &mut i)
            };
            let message = writer.write_message(&[]).unwrap();
            largest = largest.max(message.len());
            reader.read_message(&message).unwrap();
            turn += 1;
        }
        assert_eq!(largest, want, "{name}");
        let (mut i, mut r) = (i.into_session().unwrap(), r.into_session().unwrap());
        let ct = i.send.encrypt(b"", name.as_bytes()).unwrap();
        assert_eq!(r.recv.decrypt(b"", &ct).unwrap(), name.as_bytes());
        let ct = r.send.encrypt(b"", name.as_bytes()).unwrap();
        assert_eq!(i.recv.decrypt(b"", &ct).unwrap(), name.as_bytes());
    }
}

#[test]
fn records_are_u32_length_prefixed_and_bounded() {
    let mut over = io::Cursor::new(vec![0, 0x40, 0, 1]);
    assert!(noise::read_record(&mut over).is_err());
    let mut out = Vec::new();
    assert!(noise::write_record(&mut out, &vec![0; MAX_MESSAGE_SIZE + 1]).is_err());
    let big = vec![7; 2 << 20];
    noise::write_record(&mut out, &big).unwrap();
    assert_eq!(&out[..4], &(2u32 << 20).to_be_bytes());
    assert_eq!(noise::read_record(&mut io::Cursor::new(out)).unwrap(), big);
}

#[test]
fn stream_ciphers() {
    let protocol = common::protocol(XX);
    let (mut i, r) = pair(&protocol, &[]);
    let ct = i.send.encrypt(b"", b"control").unwrap();
    let mut recv0 = r.stream_cipher(CONTROL_STREAM_ID, Direction::Recv);
    assert_eq!(recv0.decrypt(b"", &ct).unwrap(), b"control");

    for id in [1, 2, 1 << 40] {
        let mut i_send = i.stream_cipher(id, Direction::Send);
        let mut i_recv = i.stream_cipher(id, Direction::Recv);
        let mut r_send = r.stream_cipher(id, Direction::Send);
        let mut r_recv = r.stream_cipher(id, Direction::Recv);
        let ct = i_send.encrypt(b"", b"i to r").unwrap();
        assert_eq!(r_recv.decrypt(b"", &ct).unwrap(), b"i to r");
        let ct = r_send.encrypt(b"", b"r to i").unwrap();
        assert_eq!(i_recv.decrypt(b"", &ct).unwrap(), b"r to i");

        let ct = i_send.encrypt(b"", b"x").unwrap();
        let mut other = r.stream_cipher(id + 1, Direction::Recv);
        assert!(matches!(other.decrypt(b"", &ct), Err(Error::Decrypt)));
        let mut control = r.stream_cipher(CONTROL_STREAM_ID, Direction::Recv);
        assert!(matches!(control.decrypt(b"", &ct), Err(Error::Decrypt)));
    }
}

/// A backend whose private operation fails, as a refusing agent's does.
struct Refusing {
    scheme: String,
    public: Vec<u8>,
}

impl NikeBackend for Refusing {
    fn scheme(&self) -> &str {
        &self.scheme
    }
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn shared_secret(&self, _peer: &[u8]) -> Result<hpqc::SecretBytes, BackendError> {
        Err(BackendError::new("agent refused"))
    }
}

impl KemBackend for Refusing {
    fn scheme(&self) -> &str {
        &self.scheme
    }
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn decapsulate(&self, _ciphertext: &[u8]) -> Result<hpqc::SecretBytes, BackendError> {
        Err(BackendError::new("agent refused"))
    }
}

fn failing_backend(protocol: &Protocol) -> StaticKey {
    let real = common::static_key(protocol);
    let refusing = Refusing {
        scheme: real.scheme().to_string(),
        public: real.public_key().to_vec(),
    };
    match protocol.scheme {
        Scheme::Nike(_) => StaticKey::Nike(Box::new(refusing)),
        Scheme::Kem(_) => StaticKey::Kem(Box::new(refusing)),
    }
}

/// Writes go through; every read is end of file.
struct HungUp;

impl Read for HungUp {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Write for HungUp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A transport that fails every operation.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("transport broke"))
    }
}

impl Write for Broken {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("transport broke"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

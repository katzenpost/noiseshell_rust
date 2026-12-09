//! Protocol instances: validation, canonical strings and protocol files.
//! Mirrors `protocol/instance_test.go` and the protocol file tests of the
//! Go reference implementation.

use noisesh::protocol::{
    CLASSICAL_PATTERN, Cipher, Error, Hash, Instance, PQ_PATTERN, ProtocolFile,
};

fn instance(kind: &str, kem: &str, nike: &str, cipher: &str, hash: &str) -> Instance {
    Instance {
        name: String::new(),
        kind: kind.to_string(),
        kem: kem.to_string(),
        nike: nike.to_string(),
        cipher: cipher.to_string(),
        hash: hash.to_string(),
    }
}

/// A named change to a valid instance and what its error must mention.
type Mutation = (&'static str, fn(&mut Instance), &'static str);

fn pq_default() -> Instance {
    instance("pqnoise", "MLKEM768-X25519", "", "ChaChaPoly", "BLAKE2b")
}

#[test]
fn canonical_strings_round_trip() {
    let cases = [
        (
            pq_default(),
            "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
        ),
        (
            instance("noise", "", "x25519", "ChaChaPoly", "BLAKE2b"),
            "Noise_XX_x25519_ChaChaPoly_BLAKE2b",
        ),
        (
            instance("noise", "", "x448", "AESGCM", "SHA256"),
            "Noise_XX_x448_AESGCM_SHA256",
        ),
        (
            instance("pqnoise", "mlkem768-x25519", "", "ChaChaPoly", "SHA512"),
            "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_SHA512",
        ),
        (
            instance("pqnoise", "MLKEM1024-X448", "", "ChaChaPoly", "BLAKE2s"),
            "Noise_pqXX_MLKEM1024-X448_ChaChaPoly_BLAKE2s",
        ),
    ];
    for (instance, want) in cases {
        let got = instance.protocol_string().unwrap();
        assert_eq!(got, want);
        let back = Instance::parse(&instance.name, &got).unwrap();
        assert_eq!(back.protocol_string().unwrap(), got);
    }
}

#[test]
fn validation_errors_name_the_problem() {
    let cases: [Mutation; 8] = [
        ("unknown kind", |i| i.kind = "tls".into(), "noise"),
        ("pqnoise without kem", |i| i.kem.clear(), "requires kem"),
        (
            "pqnoise with nike",
            |i| i.nike = "x25519".into(),
            "does not take nike",
        ),
        (
            "unknown kem lists valid",
            |i| i.kem = "RSA".into(),
            "MLKEM768-X25519",
        ),
        (
            "noise without nike",
            |i| {
                i.kind = "noise".into();
                i.kem.clear();
            },
            "requires nike",
        ),
        (
            "unknown nike lists valid",
            |i| {
                i.kind = "noise".into();
                i.kem.clear();
                i.nike = "p256".into();
            },
            "x25519",
        ),
        ("unknown cipher", |i| i.cipher = "AESCBC".into(), "AESGCM"),
        ("unknown hash", |i| i.hash = "MD5".into(), "SHA512"),
    ];
    for (name, mutate, mention) in cases {
        let mut instance = pq_default();
        mutate(&mut instance);
        let err = instance.validate().unwrap_err();
        assert!(
            err.to_string().contains(mention),
            "{name}: {err} does not mention {mention}"
        );
        assert!(instance.protocol_string().is_err(), "{name}");
    }
}

#[test]
fn schemes_only_in_go_are_reported_as_such() {
    let mut xwing = pq_default();
    xwing.kem = "XWING".into();
    let err = xwing.validate().unwrap_err();
    assert!(matches!(err, Error::NotInRustPort { .. }), "{err}");
    assert!(err.to_string().contains("XWING"));

    let ctidh = instance("noise", "", "CTIDH512-X25519", "ChaChaPoly", "BLAKE2b");
    assert!(matches!(
        ctidh.validate().unwrap_err(),
        Error::NotInRustPort { .. }
    ));
}

#[test]
fn parse_rejects_malformed_and_unselectable_strings() {
    for s in [
        "",
        "Noise_pqXX_MLKEM768-X25519_ChaChaPoly",
        "TLS_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
        "Noise_IK_x25519_ChaChaPoly_BLAKE2b",
        "Noise_pqXX_x25519_ChaChaPoly_MD5",
    ] {
        assert!(Instance::parse("p", s).is_err(), "{s:?} parsed");
    }
}

#[test]
fn pattern_is_fixed_by_kind() {
    let pq = pq_default().validate().unwrap();
    assert_eq!(pq.pattern(), PQ_PATTERN);
    let classical = instance("noise", "", "x25519", "ChaChaPoly", "BLAKE2b")
        .validate()
        .unwrap();
    assert_eq!(classical.pattern(), CLASSICAL_PATTERN);
    assert_eq!(classical.cipher, Cipher::ChaChaPoly);
    assert_eq!(classical.hash, Hash::Blake2b);
}

#[test]
fn protocol_file_reads_go_output_and_rejects_unknown_keys() {
    let go_written = "[protocol]\nname = 'pq'\nkind = 'pqnoise'\nkem = 'mlkem768-x25519'\n\
                      cipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n";
    let file = ProtocolFile::from_toml(go_written).unwrap();
    assert_eq!(file.protocol.name, "pq");
    assert_eq!(file.protocol.kem, "mlkem768-x25519");
    assert_eq!(
        file.protocol.protocol_string().unwrap(),
        "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b"
    );

    let back = ProtocolFile::from_toml(&file.to_toml().unwrap()).unwrap();
    assert_eq!(back, file);
    assert!(!file.to_toml().unwrap().contains("nike"));

    let unknown = format!("{go_written}pattern = 'IK'\n");
    assert!(ProtocolFile::from_toml(&unknown).is_err());
    let invalid = go_written.replace("BLAKE2b", "MD5");
    assert!(ProtocolFile::from_toml(&invalid).is_err());
}

//! Key files: the Go vectors (testdata/keyfile_vectors.json) byte for byte,
//! and the behaviour of `keyfile/keyfile_test.go`.

mod common;

use secrecy::ExposeSecret;

use noisesh::keyfile::{
    self, Error, FINGERPRINT_PREFIX, File, KdfParams, Key, KeyKind, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_THREADS, MAX_ARGON2_TIME, NONCE_SIZE, PRIVATE_FILE_MODE, PUBLIC_SUFFIX, SALT_SIZE,
};

/// Keeps the tests quick; the vectors exercise the defaults.
const FAST_KDF: KdfParams = KdfParams {
    time: 1,
    memory_kib: 1024,
    threads: 1,
};

fn generate(kind: KeyKind, scheme: &str) -> Key {
    Key::generate(kind, scheme).unwrap()
}

#[test]
fn go_vectors_encrypt_and_decrypt() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("keyfile_vectors.json")).unwrap();
    for v in vectors.as_array().unwrap() {
        let scheme = v["scheme"].as_str().unwrap();
        let kind = KeyKind::from_name(v["kind"].as_str().unwrap()).unwrap();
        let private = common::hex(v["private_hex"].as_str().unwrap());
        let passphrase = v["passphrase"].as_str().unwrap().as_bytes();
        let kdf = KdfParams {
            time: v["kdf"]["t"].as_u64().unwrap() as u32,
            memory_kib: v["kdf"]["m_kib"].as_u64().unwrap() as u32,
            threads: v["kdf"]["p"].as_u64().unwrap() as u32,
        };
        let salt: [u8; SALT_SIZE] = common::hex(v["salt_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let nonce: [u8; NONCE_SIZE] = common::hex(v["nonce_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let want_pem = v["pem"].as_str().unwrap();

        let mut key = Key::from_private(kind, scheme, &private).unwrap();
        key.comment = v["comment"].as_str().unwrap().to_string();
        let file = key.encrypt_with(passphrase, kdf, salt, nonce).unwrap();
        assert_eq!(file.to_pem(), want_pem, "{scheme}: PEM differs from Go's");
        assert_eq!(
            keyfile::fingerprint(&key.scheme, &key.public),
            v["fingerprint"].as_str().unwrap(),
            "{scheme}"
        );

        let decrypted = File::from_pem(want_pem.as_bytes())
            .unwrap()
            .decrypt(passphrase)
            .unwrap();
        assert_eq!(decrypted.private.expose_secret(), &private[..], "{scheme}");
        assert_eq!(decrypted.public, key.public, "{scheme}");
        assert_eq!(decrypted.comment, key.comment, "{scheme}");
    }
}

#[test]
fn round_trip_and_tampering() {
    for (kind, scheme) in [(KeyKind::Nike, "x25519"), (KeyKind::Kem, "MLKEM768-X25519")] {
        let mut key = generate(kind, scheme);
        key.comment = "test@host".into();
        let passphrase = b"correct horse";
        let pem = key.encrypt(passphrase, FAST_KDF).unwrap().to_pem();
        assert!(pem.contains("-----BEGIN NOISESH PRIVATE KEY-----"));

        let file = File::from_pem(pem.as_bytes()).unwrap();
        let back = file.decrypt(passphrase).unwrap();
        assert_eq!(
            (back.kind, &back.scheme, &back.comment),
            (kind, &key.scheme, &key.comment)
        );
        assert_eq!(
            (&back.public, back.private.expose_secret()),
            (&key.public, key.private.expose_secret())
        );

        assert!(matches!(file.decrypt(b"wrong"), Err(Error::Passphrase)));
        let mut tampered = file.clone();
        tampered.header.comment = "evil@host".into();
        assert!(matches!(
            tampered.decrypt(passphrase),
            Err(Error::Passphrase)
        ));
        let mut tampered = file.clone();
        tampered.header.public[0] ^= 1;
        assert!(matches!(
            tampered.decrypt(passphrase),
            Err(Error::Passphrase)
        ));

        let public_pem = file.header.public_pem().unwrap();
        assert!(public_pem.contains(&format!("{} PUBLIC KEY", scheme.to_uppercase())));
        let public = keyfile::parse_public_pem(public_pem.as_bytes(), kind).unwrap();
        assert_eq!((public.kind, &public.public), (kind, &key.public));

        let unprotected = key.encrypt(b"", FAST_KDF).unwrap();
        assert!(unprotected.decrypt(b"").is_ok());
    }
}

#[test]
fn generate_rejects_unknown_schemes() {
    assert!(matches!(
        Key::generate(KeyKind::Kem, "x25519-no-such"),
        Err(Error::Format(_))
    ));
    assert!(KeyKind::from_name("rsa").is_none());
}

#[test]
fn kdf_params_persist_and_are_capped() {
    let key = generate(KeyKind::Nike, "x25519");
    let params = KdfParams {
        time: 2,
        memory_kib: 2048,
        threads: 2,
    };
    let file = key.encrypt(b"p", params).unwrap();
    let kdf = &file.header.kdf;
    assert_eq!(
        (kdf.name.as_str(), kdf.t, kdf.m_kib, kdf.p),
        ("argon2id", 2, 2048, 2)
    );
    assert_eq!(kdf.salt.len(), SALT_SIZE);
    assert_eq!(file.header.aead, "xchacha20poly1305");
    assert_eq!((file.header.nonce.len(), file.header.v), (NONCE_SIZE, 1));

    let mutations: [fn(&mut File); 9] = [
        |f| f.header.kdf.t = MAX_ARGON2_TIME + 1,
        |f| f.header.kdf.m_kib = MAX_ARGON2_MEMORY_KIB + 1,
        |f| f.header.kdf.p = MAX_ARGON2_THREADS + 1,
        |f| f.header.kdf.t = 0,
        |f| f.header.kdf.name = "scrypt".into(),
        |f| f.header.aead = "aesgcm".into(),
        |f| f.header.v = 2,
        |f| f.header.nonce.truncate(NONCE_SIZE - 1),
        |f| f.header.kdf.m_kib = 8 * f.header.kdf.p - 1,
    ];
    for mutate in mutations {
        let mut bad = file.clone();
        mutate(&mut bad);
        assert!(
            matches!(bad.decrypt(b"p"), Err(Error::Format(_))),
            "{:?}",
            bad.header
        );
    }

    let defaults = key.encrypt(b"p", KdfParams::default()).unwrap();
    let kdf = &defaults.header.kdf;
    assert_eq!((kdf.t, kdf.m_kib, kdf.p), (3, 65536, 4));
}

#[test]
fn decoding_is_strict() {
    let pem = generate(KeyKind::Nike, "x25519")
        .encrypt(b"p", FAST_KDF)
        .unwrap()
        .to_pem();
    assert!(File::from_pem(pem.replace("NOISESH PRIVATE KEY", "OTHER KEY").as_bytes()).is_err());
    assert!(File::from_pem(b"no pem here").is_err());
    // An extra field in the CBOR body is rejected.
    let body = pem::parse(&pem).unwrap().into_contents();
    let mut extra = body.clone();
    extra[0] += 1; // one more map pair
    extra.extend_from_slice(&[0x61, b'x', 0x00]);
    let extra_pem = pem::encode(&pem::Pem::new("NOISESH PRIVATE KEY", extra));
    assert!(matches!(
        File::from_pem(extra_pem.as_bytes()),
        Err(Error::Format(_))
    ));
}

#[test]
fn save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let key = generate(KeyKind::Kem, "MLKEM768-X25519");
    let file = key.encrypt(b"x", FAST_KDF).unwrap();
    let path = dir.path().join("sub").join("id");
    keyfile::save(&path, &file).unwrap();
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions());
    assert_eq!(mode & 0o777, PRIVATE_FILE_MODE);
    let err = keyfile::save(&path, &file).unwrap_err();
    assert!(
        matches!(err, Error::Io(ref e) if e.kind() == std::io::ErrorKind::AlreadyExists),
        "{err}"
    );
    let loaded = keyfile::load(&path).unwrap();
    assert_eq!(loaded, file);

    let public_path = keyfile::save_public(&path, &file.header).unwrap();
    assert_eq!(
        public_path.file_name().unwrap(),
        format!("id{PUBLIC_SUFFIX}").as_str()
    );
    let public =
        keyfile::parse_public_pem(&std::fs::read(&public_path).unwrap(), KeyKind::Kem).unwrap();
    assert_eq!(public.public, key.public);
}

#[test]
fn fingerprint_format() {
    let fp = keyfile::fingerprint("x25519", &[0; 32]);
    assert!(fp.starts_with(FINGERPRINT_PREFIX) && !fp.contains('='));
    assert_ne!(keyfile::fingerprint("x448", &[0; 32]), fp);
}

#[test]
fn public_pem_kind_is_the_callers() {
    for kind in [KeyKind::Nike, KeyKind::Kem] {
        let key = generate(kind, "x25519");
        let pem = key
            .encrypt(b"x", FAST_KDF)
            .unwrap()
            .header
            .public_pem()
            .unwrap();
        for read_as in [KeyKind::Nike, KeyKind::Kem] {
            let public = keyfile::parse_public_pem(pem.as_bytes(), read_as).unwrap();
            assert_eq!((public.kind, &public.public), (read_as, &key.public));
        }
        let all = keyfile::parse_public_pem_any_kind(pem.as_bytes()).unwrap();
        let kinds: Vec<KeyKind> = all.iter().map(|p| p.kind).collect();
        assert_eq!(kinds, [KeyKind::Nike, KeyKind::Kem]);
    }
    let key = generate(KeyKind::Kem, "MLKEM768-X25519");
    let pem = key
        .encrypt(b"x", FAST_KDF)
        .unwrap()
        .header
        .public_pem()
        .unwrap();
    let all = keyfile::parse_public_pem_any_kind(pem.as_bytes()).unwrap();
    assert_eq!(all.len(), 1);
    assert!(matches!(
        keyfile::parse_public_pem(pem.as_bytes(), KeyKind::Nike),
        Err(Error::Format(_))
    ));
}

#[test]
fn largest_kem_key_file_loads() {
    let dir = tempfile::tempdir().unwrap();
    let key = generate(KeyKind::Kem, "mceliece8192128-X25519");
    let file = key.encrypt(b"x", FAST_KDF).unwrap();
    let path = dir.path().join("id");
    keyfile::save(&path, &file).unwrap();
    let public_path = keyfile::save_public(&path, &file.header).unwrap();
    keyfile::load(&path).unwrap().decrypt(b"x").unwrap();
    keyfile::parse_public_pem(&std::fs::read(public_path).unwrap(), KeyKind::Kem).unwrap();
}

/// The private part is a `SecretSlice`: wiped on drop and redacted in
/// `Debug`.
#[test]
fn a_key_wipes_its_private_part_and_leaves_it_out_of_debug() {
    fn assert_wiped_on_drop<T: zeroize::ZeroizeOnDrop + ?Sized>(_: &T) {}
    let key = generate(KeyKind::Nike, "x25519");
    assert_wiped_on_drop(&key.private);
    let debug = format!("{key:?}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
    let private = format!("{:?}", key.private.expose_secret());
    assert!(!debug.contains(&private[1..private.len() - 1]), "{debug}");
}

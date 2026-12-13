//! The noisesh-keygen command line. Mirrors `cmd/noisesh-keygen/main_test.go`
//! and checks the output formats of the Go binary.

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use noisesh::keyfile::{self, KeyKind};
use noisesh::protocol::ProtocolFile;

const FAST_KDF: [&str; 4] = ["--kdf-memory", "1024", "--kdf-time", "1"];
const PQ_STRING: &str = "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b";

fn keygen() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_noisesh-keygen"));
    command
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME");
    command
}

fn run(args: &[&str]) -> Output {
    keygen().args(args).output().unwrap()
}

fn succeed(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fail(args: &[&str]) -> String {
    let output = run(args);
    assert!(!output.status.success(), "{args:?} succeeded");
    String::from_utf8(output.stderr).unwrap()
}

fn with_fast_kdf<'a>(args: &[&'a str]) -> Vec<&'a str> {
    [args, &FAST_KDF].concat()
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn key_new_without_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    let args = with_fast_kdf(&[
        "key",
        "new",
        "--kind",
        "nike",
        "--scheme",
        "x25519",
        "--out",
        path(&out),
        "--no-passphrase",
        "--comment",
        "c@h",
    ]);
    let stdout = succeed(&args);

    let file = keyfile::load(&out).unwrap();
    let h = &file.header;
    assert_eq!(
        (
            h.kind,
            h.scheme.as_str(),
            h.comment.as_str(),
            h.kdf.m_kib,
            h.kdf.t
        ),
        (KeyKind::Nike, "x25519", "c@h", 1024, 1)
    );
    file.decrypt(b"").unwrap();
    let public_path = format!("{}.pub", path(&out));
    assert_eq!(
        stdout,
        format!(
            "private key: {}\npublic key:  {public_path}\nfingerprint: {} x25519\n",
            path(&out),
            h.fingerprint()
        )
    );
    assert!(
        fs::read_to_string(&public_path)
            .unwrap()
            .contains("X25519 PUBLIC KEY")
    );

    let stderr = fail(&with_fast_kdf(&[
        "key",
        "new",
        "--kind",
        "nike",
        "--scheme",
        "x25519",
        "--out",
        path(&out),
        "--no-passphrase",
    ]));
    assert!(
        stderr.starts_with("noisesh-keygen: ") && stderr.contains("exists"),
        "{stderr}"
    );
}

#[test]
fn passphrase_file_and_key_subcommands() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    let pass = dir.path().join("pass");
    fs::write(&pass, "hunter2\n").unwrap();
    succeed(&with_fast_kdf(&[
        "key",
        "new",
        "--kind",
        "kem",
        "--scheme",
        "MLKEM768-X25519",
        "--out",
        path(&out),
        "--passphrase-file",
        path(&pass),
    ]));
    let file = keyfile::load(&out).unwrap();
    file.decrypt(b"hunter2")
        .expect("one trailing newline is stripped");

    assert_eq!(
        succeed(&["key", "pub", path(&out)]),
        file.header.public_pem().unwrap()
    );
    assert_eq!(
        succeed(&["key", "fingerprint", path(&out)]),
        format!("{} MLKEM768-X25519\n", file.header.fingerprint())
    );
    assert_eq!(
        succeed(&["key", "fingerprint", &format!("{}.pub", path(&out))]),
        format!("{} MLKEM768-X25519\n", file.header.fingerprint())
    );
    // --visual adds the identicon and words, without colour off a terminal.
    let fp = file.header.fingerprint();
    assert_eq!(
        succeed(&["key", "fingerprint", "--visual", path(&out)]),
        format!(
            "{fp} MLKEM768-X25519\n{}words: {}\n",
            noisesh::fingerprint::art(&fp, false).unwrap(),
            noisesh::fingerprint::words(&fp).unwrap()
        )
    );

    let new_pass = dir.path().join("newpass");
    fs::write(&new_pass, "s3cret").unwrap();
    let stdout = succeed(&with_fast_kdf(&[
        "key",
        "passwd",
        path(&out),
        "--passphrase-file",
        path(&pass),
        "--new-passphrase-file",
        path(&new_pass),
    ]));
    assert_eq!(stdout, format!("passphrase changed: {}\n", path(&out)));
    let changed = keyfile::load(&out).unwrap();
    assert_eq!(
        changed.decrypt(b"s3cret").unwrap().public,
        file.header.public
    );
    assert_ne!(
        changed.header.kdf.salt, file.header.kdf.salt,
        "a fresh salt"
    );

    let stderr = fail(&[
        "key",
        "passwd",
        path(&out),
        "--passphrase-file",
        path(&pass),
        "--new-passphrase-file",
        path(&new_pass),
    ]);
    assert!(stderr.contains("wrong passphrase"), "{stderr}");
}

#[test]
fn an_empty_passphrase_needs_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    fs::write(&empty, "\n").unwrap();
    let out = dir.path().join("k");
    let stderr = fail(&with_fast_kdf(&[
        "key",
        "new",
        "--kind",
        "nike",
        "--scheme",
        "x25519",
        "--out",
        path(&out),
        "--passphrase-file",
        path(&empty),
    ]));
    assert!(
        stderr.contains("empty passphrase; pass --no-passphrase"),
        "{stderr}"
    );
}

#[test]
fn passphrase_from_a_file_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    let mut child = keygen()
        .args(with_fast_kdf(&[
            "key",
            "new",
            "--kind",
            "nike",
            "--scheme",
            "x25519",
            "--out",
            path(&out),
            "--passphrase-fd",
            "0",
        ]))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"fdpass\n").unwrap();
    assert!(child.wait().unwrap().success());
    keyfile::load(&out).unwrap().decrypt(b"fdpass").unwrap();
}

/// `--passphrase-fd` borrows the descriptor: given stdout, a read-write
/// file holding the passphrase, it reads it and still prints there after.
#[test]
fn passphrase_fd_leaves_the_descriptor_open() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    let stdout_path = dir.path().join("stdout");
    let mut stdout = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&stdout_path)
        .unwrap();
    stdout.write_all(b"fdpass\n").unwrap();
    stdout.seek(SeekFrom::Start(0)).unwrap();
    let output = keygen()
        .args(with_fast_kdf(&[
            "key",
            "new",
            "--kind",
            "nike",
            "--scheme",
            "x25519",
            "--out",
            path(&out),
            "--passphrase-fd",
            "1",
        ]))
        .stdin(Stdio::null())
        .stdout(stdout)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed = fs::read_to_string(&stdout_path).unwrap();
    assert!(printed.starts_with("fdpass\nprivate key: "), "{printed:?}");
    keyfile::load(&out).unwrap().decrypt(b"fdpass").unwrap();
}

#[test]
fn key_new_defaults_to_the_xdg_keys_dir() {
    let data = tempfile::tempdir().unwrap();
    let output = keygen()
        .env("XDG_DATA_HOME", data.path())
        .args(with_fast_kdf(&[
            "key",
            "new",
            "--kind",
            "kem",
            "--scheme",
            "mlkem768-x25519",
            "--no-passphrase",
        ]))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(data.path().join("noisesh/keys/id_mlkem768-x25519").exists());
}

#[test]
fn key_new_rejects_bad_arguments() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["key", "new", "--kind", "kem", "--no-passphrase"],
        vec!["key", "new", "--scheme", "x25519", "--no-passphrase"],
        vec![
            "key",
            "new",
            "--kind",
            "rsa",
            "--scheme",
            "x25519",
            "--no-passphrase",
        ],
        vec![
            "key",
            "new",
            "--kind",
            "kem",
            "--scheme",
            "nope",
            "--no-passphrase",
        ],
    ] {
        let out = dir.path().join(args.join("-"));
        let mut args = with_fast_kdf(&args);
        args.extend(["--out", path(&out)]);
        fail(&args);
    }
}

/// `key new` refuses an existing key or `.pub` before it reads a
/// passphrase: here a missing passphrase file is never opened.
#[test]
fn key_new_refuses_an_existing_key_before_the_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    let missing = dir.path().join("no-such-passphrase");
    for existing in [out.clone(), dir.path().join("k.pub")] {
        fs::write(&existing, b"").unwrap();
        let stderr = fail(&with_fast_kdf(&[
            "key",
            "new",
            "--kind",
            "nike",
            "--scheme",
            "x25519",
            "--out",
            path(&out),
            "--passphrase-file",
            path(&missing),
        ]));
        assert!(
            stderr.contains(path(&existing)) && stderr.contains("exists"),
            "{stderr}"
        );
        fs::remove_file(&existing).unwrap();
    }
}

/// `key fingerprint` reads no more of a file than `keyfile::load` would.
#[test]
fn fingerprint_refuses_an_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big");
    fs::File::create(&big)
        .unwrap()
        .set_len(keyfile::MAX_PEM_SIZE + 1)
        .unwrap();
    let stderr = fail(&["key", "fingerprint", path(&big)]);
    let expected = format!("exceeds {} bytes", keyfile::MAX_PEM_SIZE);
    assert!(stderr.contains(&expected), "{stderr}");
}

#[test]
fn fingerprint_of_an_ambiguous_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("k");
    succeed(&with_fast_kdf(&[
        "key",
        "new",
        "--kind",
        "nike",
        "--scheme",
        "x25519",
        "--out",
        path(&out),
        "--no-passphrase",
    ]));
    let fingerprint = keyfile::load(&out).unwrap().header.fingerprint();
    assert_eq!(
        succeed(&["key", "fingerprint", &format!("{}.pub", path(&out))]),
        format!("{fingerprint} x25519 (keyfile: scheme is registered as both a NIKE and a KEM)\n")
    );
}

#[test]
fn protocol_new_show_import() {
    let dir = tempfile::tempdir().unwrap();
    let pq = dir.path().join("pq.toml");
    let stdout = succeed(&[
        "protocol",
        "new",
        "--kind",
        "pqnoise",
        "--kem",
        "MLKEM768-X25519",
        "--name",
        "pq-default",
        "--out",
        path(&pq),
    ]);
    assert_eq!(stdout, format!("{}\n{PQ_STRING}\n", path(&pq)));
    assert_eq!(
        succeed(&["protocol", "show", path(&pq)]),
        format!("{PQ_STRING}\n")
    );
    let file = ProtocolFile::from_toml(&fs::read_to_string(&pq).unwrap()).unwrap();
    assert_eq!(
        (
            file.protocol.name.as_str(),
            file.protocol.cipher.as_str(),
            file.protocol.hash.as_str()
        ),
        ("pq-default", "ChaChaPoly", "BLAKE2b")
    );

    let imported = dir.path().join("imported.toml");
    succeed(&[
        "protocol",
        "import",
        "Noise_XX_x25519_AESGCM_SHA256",
        "--name",
        "classic",
        "--out",
        path(&imported),
    ]);
    assert_eq!(
        succeed(&["protocol", "show", path(&imported)]),
        "Noise_XX_x25519_AESGCM_SHA256\n"
    );

    let classical = dir.path().join("c.toml");
    succeed(&[
        "protocol",
        "new",
        "--kind",
        "noise",
        "--nike",
        "x448",
        "--cipher",
        "AESGCM",
        "--hash",
        "SHA512",
        "--name",
        "c",
        "--out",
        path(&classical),
    ]);
    assert_eq!(
        succeed(&["protocol", "show", path(&classical)]),
        "Noise_XX_x448_AESGCM_SHA512\n"
    );

    let stderr = fail(&[
        "protocol",
        "import",
        "Noise_IK_x25519_ChaChaPoly_BLAKE2b",
        "--out",
        path(&dir.path().join("x.toml")),
    ]);
    assert!(stderr.contains("invalid protocol instance"), "{stderr}");
    let stderr = fail(&[
        "protocol",
        "new",
        "--kind",
        "pqnoise",
        "--nike",
        "x25519",
        "--out",
        path(&dir.path().join("y.toml")),
    ]);
    assert!(stderr.contains("invalid protocol instance"), "{stderr}");
    let stderr = fail(&[
        "protocol",
        "new",
        "--kind",
        "noise",
        "--nike",
        "x25519",
        "--out",
        path(&pq),
    ]);
    assert!(stderr.contains("exists"), "{stderr}");
}

#[test]
fn protocol_import_defaults_to_the_xdg_config_dir() {
    let config = tempfile::tempdir().unwrap();
    let output = keygen()
        .env("XDG_CONFIG_HOME", config.path())
        .args(["protocol", "import", PQ_STRING, "--name", "pq-default"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let written = config.path().join("noisesh/protocols/pq-default.toml");
    assert_eq!(
        succeed(&["protocol", "show", path(&written)]),
        format!("{PQ_STRING}\n")
    );
}

#[test]
fn version_and_completion() {
    assert!(succeed(&["--version"]).starts_with("noisesh-keygen version "));
    assert!(succeed(&["completion", "bash"]).contains("noisesh-keygen"));
}

/// `host add`, as `cmd/noisesh-keygen/host_test.go`: the known-hosts
/// entry and the protocol file, `-` from stdin, an identical protocol
/// file kept, a different one refused, a PEM key, bad lines.
#[test]
fn host_add() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("cfg");
    let host_add = |line: &str, name: &str, stdin: Option<&str>| -> Output {
        let mut cmd = keygen();
        cmd.env("XDG_CONFIG_HOME", &cfg)
            .args(["host", "add", line, "--name", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        if let Some(text) = stdin {
            input.write_all(text.as_bytes()).unwrap();
        }
        drop(input);
        child.wait_with_output().unwrap()
    };
    let key: Vec<u8> = (1u8..=32).collect();
    let xx = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
    let line = noisesh::hostline::format("example.net", "7447", xx, &key);
    let out = host_add(&line, "classic", None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("known host: example.net:7447 BLAKE2b:"),
        "{text}"
    );
    let known = noisesh::config::load_known_hosts(&cfg.join("noisesh/known_hosts.toml")).unwrap();
    let entry = known.lookup("example.net:7447").unwrap();
    assert_eq!(
        (entry.scheme.as_str(), entry.key.0.clone()),
        ("x25519", key.clone())
    );
    let protocol = fs::read_to_string(cfg.join("noisesh/protocols/classic.toml")).unwrap();
    let protocol = ProtocolFile::from_toml(&protocol).unwrap().protocol;
    assert_eq!(protocol.protocol_string().unwrap(), xx);
    // The same line again, from stdin: the identical protocol file stays.
    assert!(
        host_add("-", "classic", Some(&format!("{line}\n")))
            .status
            .success()
    );
    // Another protocol under the same name is refused.
    let other = noisesh::hostline::format("example.net", "7447", PQ_STRING, &key);
    let out = host_add(&other, "classic", None);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("pass --name"));
    // A PEM key in the line.
    let pem = keyfile::public_pem("x25519", &key);
    let line = format!(
        "noisesh://pem.example:1/#key={}&proto={xx}",
        noisesh::netaddr::query_escape(&pem)
    );
    let out = host_add(&line, "classic", None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for bad in [
        "noisesh://h/#proto=x&key=AA==",
        "http://h:1/#proto=x&key=AA==",
        "nope",
    ] {
        assert!(!host_add(bad, "x", None).status.success(), "{bad}");
    }
}

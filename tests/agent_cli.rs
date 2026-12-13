//! The noisesh-agent command line. Mirrors Go's `cmd/noisesh-agent` tests
//! and `e2e/agent_test.go`'s daemonising test.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::keyfile::{self, KdfParams, Key, KeyKind};

const FAST_KDF: KdfParams = KdfParams {
    time: 1,
    memory_kib: 1024,
    threads: 1,
};

/// A short directory: unix socket paths are limited to about 100 bytes.
fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("nsa")
        .tempdir_in("/tmp")
        .unwrap()
}

/// The agent binary with a clean environment: only what the test sets.
fn agent(env: &[(&str, &Path)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_noisesh-agent"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    command
}

fn output(command: &mut Command) -> Output {
    command.output().unwrap()
}

fn succeed(command: &mut Command) -> String {
    let out = output(command);
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn fail(command: &mut Command) -> String {
    let out = output(command);
    assert!(!out.status.success(), "{command:?} succeeded");
    String::from_utf8(out.stderr).unwrap()
}

/// Writes an unprotected key file and its public key; returns its path.
fn key_file(dir: &Path, name: &str, kind: KeyKind, scheme: &str, comment: &str) -> (PathBuf, Key) {
    let mut key = Key::generate(kind, scheme).unwrap();
    key.comment = comment.to_string();
    let path = dir.join(name);
    let file = key.encrypt(b"", FAST_KDF).unwrap();
    keyfile::save(&path, &file).unwrap();
    keyfile::save_public(&path, &file.header).unwrap();
    (path, key)
}

/// `noisesh-agent -D` on its own socket.
struct Foreground {
    child: Child,
    sock: PathBuf,
    first_line: String,
}

impl Foreground {
    fn start(sock: &Path) -> Foreground {
        let mut child = agent(&[("NOISESH_AUTH_SOCK", sock)])
            .arg("-D")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // The commands are printed once the socket is listening. The rest
        // of the output is left unread: the agent must keep serving when
        // its supervisor stops reading.
        let mut first_line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut first_line)
            .unwrap();
        assert!(!first_line.is_empty(), "the agent did not start");
        Foreground {
            child,
            sock: sock.to_path_buf(),
            first_line,
        }
    }

    fn cli(&self) -> Command {
        agent(&[("NOISESH_AUTH_SOCK", &self.sock)])
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.child.id()).unwrap()
    }

    /// Stops the agent with `SIGTERM` and checks that it cleaned up.
    fn stop(mut self) {
        noisesh::sys::terminate(self.pid()).unwrap();
        let status = self.child.wait().unwrap();
        assert!(status.success(), "agent exited with {status}");
        assert!(!self.sock.exists(), "socket left behind");
        let lock = PathBuf::from(format!("{}.lock", self.sock.display()));
        assert!(!lock.exists(), "lock file left behind");
    }
}

#[test]
fn foreground_add_list_remove() {
    let dir = short_dir();
    let sock = dir.path().join("agent.sock");
    let fg = Foreground::start(&sock);
    assert_eq!(
        fg.first_line,
        format!(
            "NOISESH_AUTH_SOCK={}; export NOISESH_AUTH_SOCK;\n",
            sock.display()
        )
    );
    assert_eq!(
        succeed(fg.cli().arg("list")),
        "the agent has no identities\n"
    );

    let (nike, nike_key) = key_file(dir.path(), "nike", KeyKind::Nike, "x25519", "me@host");
    let (kem, kem_key) = key_file(dir.path(), "kem", KeyKind::Kem, "MLKEM768-X25519", "");
    let nike_fp = keyfile::fingerprint(&nike_key.scheme, &nike_key.public);
    let kem_fp = keyfile::fingerprint(&kem_key.scheme, &kem_key.public);
    assert_eq!(
        succeed(
            fg.cli()
                .args(["add", nike.to_str().unwrap(), "--host", "a.example:22"])
        ),
        format!("added {nike_fp} x25519\n")
    );
    assert_eq!(
        succeed(fg.cli().args([
            "add",
            kem.to_str().unwrap(),
            "--lifetime",
            "1h",
            "--confirm"
        ])),
        format!("added {kem_fp} MLKEM768-X25519\n")
    );
    assert_eq!(
        succeed(fg.cli().arg("list")),
        format!("{nike_fp} x25519 me@host\n{kem_fp} MLKEM768-X25519\n")
    );

    // By public key file, by private key file, by fingerprint.
    succeed(
        fg.cli()
            .args(["remove", &format!("{}.pub", nike.display())]),
    );
    assert_eq!(
        succeed(fg.cli().arg("list")),
        format!("{kem_fp} MLKEM768-X25519\n")
    );
    succeed(fg.cli().args(["remove", kem.to_str().unwrap()]));
    assert_eq!(
        fail(fg.cli().args(["remove", &kem_fp])),
        "noisesh-agent: agent: no such key\n"
    );
    succeed(fg.cli().args(["add", nike.to_str().unwrap()]));
    succeed(fg.cli().arg("remove-all"));
    assert_eq!(
        succeed(fg.cli().arg("list")),
        "the agent has no identities\n"
    );

    // Bad constraints come back from the agent.
    let err = fail(fg.cli().args([
        "add",
        nike.to_str().unwrap(),
        "--host",
        "a:22",
        "--host",
        "A:022",
    ]));
    assert!(err.contains("name the same destination"), "{err}");
    fg.stop();
}

/// A stop signal that arrives the moment the agent's commands are printed
/// still ends it through its cleanup: no socket or lock file is left.
#[test]
fn stop_signal_cleans_up() {
    for _ in 0..5 {
        let dir = short_dir();
        Foreground::start(&dir.path().join("agent.sock")).stop();
    }
}

/// A second agent on the same socket fails instead of replacing it.
#[test]
fn second_agent_refused() {
    let dir = short_dir();
    let sock = dir.path().join("agent.sock");
    let fg = Foreground::start(&sock);
    let err = fail(agent(&[("NOISESH_AUTH_SOCK", &sock)]).arg("-D"));
    assert!(err.contains("another agent owns the socket"), "{err}");
    succeed(fg.cli().arg("list"));
    fg.stop();
}

#[test]
fn no_agent() {
    let dir = short_dir();
    let sock = dir.path().join("none.sock");
    for args in [&["list"][..], &["remove-all"], &["remove", "x"]] {
        assert_eq!(
            fail(agent(&[("NOISESH_AUTH_SOCK", &sock)]).args(args)),
            "noisesh-agent: agent: no agent socket\n",
            "{args:?}"
        );
    }
}

#[test]
fn lifetime_flag() {
    let dir = short_dir();
    let sock = dir.path().join("none.sock");
    let (key, _) = key_file(dir.path(), "k", KeyKind::Nike, "x25519", "");
    for (lifetime, want) in [
        ("500ms", "a lifetime is at least 1s"),
        ("1.5s", "is not a whole number of seconds"),
        ("-1s", "is negative"),
        ("4294967296s", "a lifetime is at most"),
        ("1x", "unknown unit"),
    ] {
        let err = fail(agent(&[("NOISESH_AUTH_SOCK", &sock)]).args([
            "add",
            key.to_str().unwrap(),
            "--lifetime",
            lifetime,
        ]));
        assert!(err.contains(want), "{lifetime}: {err}");
    }
}

#[test]
fn shell_flags() {
    let err = fail(agent(&[]).args(["-c", "-s"]));
    assert_eq!(err, "noisesh-agent: -c and -s are exclusive\n");
    let version = succeed(agent(&[]).arg("--version"));
    assert!(version.starts_with("noisesh-agent version "), "{version}");
    let completion = succeed(agent(&[]).args(["completion", "bash"]));
    assert!(completion.contains("noisesh-agent"));
}

/// -k refuses a variable that is unset, not a pid, or not the agent.
#[test]
fn kill_checks_the_pid() {
    let dir = short_dir();
    let sock = dir.path().join("agent.sock");
    let err = fail(agent(&[("NOISESH_AUTH_SOCK", &sock)]).arg("-k"));
    assert!(err.contains("NOISESH_AGENT_PID is not set"), "{err}");
    let err = fail(
        agent(&[("NOISESH_AUTH_SOCK", &sock)])
            .arg("-k")
            .env("NOISESH_AGENT_PID", "1"),
    );
    assert!(err.contains("is not a process id"), "{err}");
    let fg = Foreground::start(&sock);
    let err = fail(
        fg.cli()
            .arg("-k")
            .env("NOISESH_AGENT_PID", std::process::id().to_string()),
    );
    assert!(
        err.contains(&format!(
            "the agent on {} is pid {}",
            sock.display(),
            fg.pid()
        )),
        "{err}"
    );
    let out = succeed(
        fg.cli()
            .arg("-k")
            .env("NOISESH_AGENT_PID", fg.pid().to_string()),
    );
    assert_eq!(
        out,
        format!(
            "unset NOISESH_AUTH_SOCK;\nunset NOISESH_AGENT_PID;\necho Agent pid {} killed;\n",
            fg.pid()
        )
    );
    let mut child = fg.child;
    assert!(child.wait().unwrap().success());
    assert!(!sock.exists());
}

/// The documented `eval "$(noisesh-agent)"` starts the agent in the
/// background, in its own session, returns at once, and leaves the shell
/// able to use it; `noisesh-agent -k` then stops it and removes its socket.
#[test]
fn daemonises() {
    let run = short_dir();
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_noisesh-agent"));
    let sh = |script: &str| {
        let out = Command::new("sh")
            .arg("-c")
            .arg(script)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("XDG_RUNTIME_DIR", run.path())
            .env("AGENT", &exe)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let out = sh(
        r#"eval "$("$AGENT")" >/dev/null && "$AGENT" list && echo "pid=$NOISESH_AGENT_PID sock=$NOISESH_AUTH_SOCK""#,
    );
    assert!(out.contains("the agent has no identities"), "{out}");
    let line = out.lines().find(|l| l.starts_with("pid=")).unwrap();
    let (pid, sock) = line["pid=".len()..].split_once(" sock=").unwrap();
    let pid: i32 = pid.parse().unwrap();
    assert_eq!(
        Path::new(sock),
        run.path().join("noisesh").join("agent.sock")
    );
    // The daemon outlives the shell that started it, in its own session
    // (checked where ps reports session ids: FreeBSD and Linux).
    let sid = Command::new("ps")
        .args(["-o", "sid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    if let Ok(sid) = String::from_utf8_lossy(&sid.stdout).trim().parse::<i32>() {
        assert_eq!(sid, pid, "agent is not a session leader");
    }
    // A second start on the same socket fails.
    let second = Command::new(&exe)
        .env_clear()
        .env("XDG_RUNTIME_DIR", run.path())
        .output()
        .unwrap();
    assert!(!second.status.success(), "second agent started");
    sh(&format!(
        r#"NOISESH_AGENT_PID={pid}; export NOISESH_AGENT_PID; eval "$("$AGENT" -k)" >/dev/null && test -z "$NOISESH_AGENT_PID""#
    ));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Path::new(sock).exists() {
        assert!(Instant::now() < deadline, "socket left after -k");
        thread::sleep(Duration::from_millis(50));
    }
}

/// Without XDG_RUNTIME_DIR the socket is in a private $TMPDIR/noisesh-<uid>,
/// which must not be readable by others.
#[test]
fn runtime_dir_fallback() {
    let tmp = short_dir();
    let uid = noisesh::sys::uid();
    let private = tmp.path().join(format!("noisesh-{uid}"));
    let fg_sock = private.join("agent.sock");
    let mut child = agent(&[("TMPDIR", tmp.path())])
        .arg("-D")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains(fg_sock.to_str().unwrap()), "{line}");
    let mode = fs::metadata(&private).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    succeed(agent(&[("TMPDIR", tmp.path())]).arg("list"));
    noisesh::sys::terminate(i32::try_from(child.id()).unwrap()).unwrap();
    assert!(child.wait().unwrap().success());

    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let err = fail(agent(&[("TMPDIR", tmp.path())]).arg("list"));
    assert!(err.contains("has mode 0755"), "{err}");
}

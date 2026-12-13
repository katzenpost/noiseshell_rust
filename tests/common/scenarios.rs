//! The end-to-end scenarios of noiseshell_go's `e2e/` package, written
//! against a [`Fixture`] so they run with either implementation on either
//! side.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use super::e2e::{Bins, CLASSICAL, Fixture, MCELIECE, PQ, start};

/// Whether a program is on PATH.
pub fn have(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn exec(f: &Fixture) {
    let d = f.dest();
    let r = f.noisesh(None, &[&d, "true"]);
    assert!(r.code == 0 && r.stdout.is_empty(), "true: {r:?}");
    let r = f.noisesh(None, &[&d, "echo", "hello", "world"]);
    assert_eq!(
        (r.code, r.out().as_str()),
        (0, "hello world\n"),
        "{}",
        r.err()
    );
    let r = f.noisesh(None, &[&d, "exit 7"]);
    assert!(r.code == 7 && r.stdout.is_empty(), "exit 7: {r:?}");
    let r = f.noisesh(None, &["-q", &d, "echo out; echo err 1>&2; exit 2"]);
    assert_eq!(
        (r.code, r.out().as_str(), r.err().as_str()),
        (2, "out\n", "err\n")
    );
    let r = f.noisesh(Some(b"echo from-shell\nexit 5\n"), &["-T", &d]);
    assert_eq!(
        (r.code, r.out().as_str()),
        (5, "from-shell\n"),
        "{}",
        r.err()
    );
    let r = f.noisesh(None, &[&d, "kill -TERM $$"]);
    assert_eq!(r.code, 128 + 15, "signal: {}", r.err());
}

pub fn stdin_round_trip(f: &Fixture) {
    let data: Vec<u8> = (0..10usize << 20)
        .map(|i| (i * 31 + i / 997) as u8)
        .collect();
    let r = f.noisesh(Some(&data), &[&f.dest(), "cat"]);
    assert_eq!(r.code, 0, "{}", r.err());
    assert!(r.stdout == data, "{} bytes back", r.stdout.len());
}

pub fn env_and_connection_failures(f: &Fixture) {
    let r = f.run(
        &[("GIT_PROTOCOL", "version=2"), ("SECRET", "x")],
        &f.client.noisesh,
        &[
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "-o",
            "SendEnv=SECRET",
            &f.dest(),
            "echo \"$GIT_PROTOCOL/$SECRET\"",
        ],
    );
    assert_eq!(
        (r.code, r.out().as_str()),
        (0, "version=2/\n"),
        "{}",
        r.err()
    );
    let r = f.noisesh(None, &["-p", "1", "127.0.0.1", "true"]);
    assert!(r.code == 255 && r.stdout.is_empty(), "unknown host: {r:?}");
    let nobody = format!("nobody-{}", f.user);
    let r = f.noisesh(None, &["-l", &nobody, super::e2e::HOST_NAME, "true"]);
    assert!(r.code == 255 && r.stdout.is_empty(), "wrong user: {r:?}");
    let port = f.port();
    let r = f.noisesh(
        None,
        &[
            "-o",
            "StrictHostKeyChecking=yes",
            "-p",
            &port,
            "localhost",
            "true",
        ],
    );
    assert!(
        r.code == 255 && r.err().contains("host key unknown"),
        "strict: {r:?}"
    );
    let r = f.noisesh(None, &["-G", "-p", "2222", &f.dest()]);
    assert!(r.code == 0 && r.out().contains("port 2222\n"), "-G: {r:?}");
}

pub fn passphrase(f: &Fixture) {
    let r = f.noisesh(None, &[&f.dest(), "echo", "pq"]);
    assert_eq!((r.code, r.out().as_str()), (0, "pq\n"), "{}", r.err());
    let pass = f.root.path().join("pass");
    std::fs::write(&pass, "open sesame\n").unwrap();
    let id = f.passphrase_identity(&pass);
    let id_s = id.to_str().unwrap().to_string();
    let file = std::fs::File::open(&pass).unwrap();
    let mut cmd = f.command(&f.client.noisesh, &[]);
    cmd.args([
        "-i",
        &id_s,
        "--passphrase-fd",
        "3",
        &f.dest(),
        "echo",
        "with-passphrase",
    ]);
    pass_fd_3(&mut cmd, file);
    let out = super::e2e::run_command(cmd, None);
    assert_eq!(
        (out.code, out.out().as_str()),
        (0, "with-passphrase\n"),
        "{}",
        out.err()
    );
    let r = f.noisesh(None, &["-i", &id_s, &f.dest(), "true"]);
    assert!(
        r.code == 255 && r.err().contains("passphrase"),
        "no passphrase: {r:?}"
    );
}

/// Hands `file` to the child as descriptor 3.
fn pass_fd_3(cmd: &mut Command, file: std::fs::File) {
    use std::os::fd::{AsRawFd, OwnedFd};
    let fd = OwnedFd::from(file);
    let raw = fd.as_raw_fd();
    #[allow(unsafe_code)]
    // SAFETY: in the forked child, dup2 onto 3 and nothing else; `fd`
    // outlives the spawn because the closure owns it.
    unsafe {
        cmd.pre_exec(move || {
            let _ = &fd;
            let rc = if raw == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(raw, 3)
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn rsync(f: &Fixture) {
    eprintln!("rsync over {}", f.transport);
    if !have("rsync") {
        eprintln!("rsync not installed; skipping");
        return;
    }
    let root = f.root.path().join("rsync");
    let (src, dst, back) = (root.join("src"), root.join("dst"), root.join("back"));
    std::fs::create_dir_all(src.join("sub")).unwrap();
    let big: Vec<u8> = (0..3usize << 20)
        .map(|i| (i * 13 + i / 101) as u8)
        .collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::write(src.join("sub/small.txt"), "small\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        src.join("sub/small.txt"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    // NOISESH_E2E_DEBUG=1 runs noisesh with -v, its debug lines on stderr.
    let noisesh = if std::env::var_os("NOISESH_E2E_DEBUG").is_some() {
        format!("{} -v", f.client.noisesh.display())
    } else {
        f.client.noisesh.display().to_string()
    };
    let noisesh = noisesh.as_str();
    let to = format!("{}:{}/", f.dest(), dst.display());
    let r = f.run(
        &[],
        Path::new("rsync"),
        &["-e", noisesh, "-a", &format!("{}/", src.display()), &to],
    );
    assert_eq!(r.code, 0, "rsync: {} {}", r.out(), r.err());
    assert!(std::fs::read(dst.join("big.bin")).unwrap() == big);
    let mode = std::fs::metadata(dst.join("sub/small.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let from = format!("{}:{}/", f.dest(), dst.display());
    let r = f.run(
        &[],
        Path::new("rsync"),
        &["-e", noisesh, "-a", &from, &format!("{}/", back.display())],
    );
    assert_eq!(r.code, 0, "rsync back: {}", r.err());
    assert!(
        std::fs::read(back.join("big.bin")).unwrap() == big,
        "round trip differs"
    );
}

pub fn git(f: &Fixture) {
    if !have("git") {
        eprintln!("git not installed; skipping");
        return;
    }
    let root = f.root.path().join("git");
    let (work, bare, clone) = (root.join("work"), root.join("repo.git"), root.join("clone"));
    std::fs::create_dir_all(&work).unwrap();
    let home = root.display().to_string();
    let git_env = [
        ("GIT_AUTHOR_NAME", "t"),
        ("GIT_AUTHOR_EMAIL", "t@e"),
        ("GIT_COMMITTER_NAME", "t"),
        ("GIT_COMMITTER_EMAIL", "t@e"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("HOME", home.as_str()),
    ];
    let must = |dir: &Path, extra: &[(&str, &str)], args: &[&str]| {
        let mut env: Vec<(&str, &str)> = git_env.to_vec();
        env.extend_from_slice(extra);
        let mut cmd = f.command(Path::new("git"), &env);
        cmd.current_dir(dir).args(args);
        let r = super::e2e::run_command(cmd, None);
        assert_eq!(r.code, 0, "git {args:?}: {}{}", r.out(), r.err());
    };
    must(&work, &[], &["init", "-q", "-b", "main"]);
    std::fs::write(work.join("README"), "over noisesh\n").unwrap();
    must(&work, &[], &["add", "README"]);
    must(&work, &[], &["commit", "-q", "-m", "first"]);
    let bare_s = bare.display().to_string();
    must(
        &root,
        &[],
        &["clone", "-q", "--bare", work.to_str().unwrap(), &bare_s],
    );
    let log = root.join("ssh-calls.log");
    let wrapper = root.join("noisesh-wrapper.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho \"$@\" >> {}\nexec {} \"$@\"\n",
            log.display(),
            f.client.noisesh.display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let wrapper_s = wrapper.display().to_string();
    let ssh = [("GIT_SSH_COMMAND", wrapper_s.as_str())];
    let url = format!("ssh://{}:{}{}", f.dest(), f.port(), bare_s);
    let clone_s = clone.display().to_string();
    must(
        &root,
        &ssh,
        &["-c", "protocol.version=2", "clone", "-q", &url, &clone_s],
    );
    assert_eq!(
        std::fs::read_to_string(clone.join("README")).unwrap(),
        "over noisesh\n"
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("-G "), "git did not probe with -G:\n{calls}");
    assert!(
        calls.contains("-o SendEnv=GIT_PROTOCOL") && calls.contains(&format!("-p {}", f.port())),
        "git did not treat noisesh as OpenSSH:\n{calls}"
    );
    assert!(
        calls.contains(&format!("git-upload-pack '{bare_s}'")),
        "remote command not joined as git sent it:\n{calls}"
    );
    std::fs::write(clone.join("second"), "2\n").unwrap();
    must(&clone, &[], &["add", "second"]);
    must(&clone, &ssh, &["commit", "-q", "-m", "second"]);
    must(&clone, &ssh, &["push", "-q", "origin", "HEAD:main"]);
    let mut cmd = f.command(Path::new("git"), &git_env);
    cmd.current_dir(&bare).args(["log", "--oneline", "main"]);
    let r = super::e2e::run_command(cmd, None);
    assert!(r.out().contains("second"), "push did not land: {}", r.out());
}

/// A pty pair for the client: master and slave.
fn pty_pair() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    (std::fs::File::from(master), slave)
}

/// noisesh on a client-side pseudo-terminal with no command: type into
/// the remote shell and leave.
pub fn pty_session(f: &Fixture) {
    let (mut master, slave) = pty_pair();
    noisesh::term::set_size(
        &master,
        noisesh::term::Size {
            cols: 100,
            rows: 30,
            x_pixels: 0,
            y_pixels: 0,
        },
    )
    .unwrap();
    let mut cmd = f.command(&f.client.noisesh, &[("TERM", "dumb")]);
    cmd.arg(f.dest())
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut reader = master.try_clone().unwrap();
    let collected = std::sync::Arc::clone(&output);
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            collected.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    thread::sleep(Duration::from_secs(1));
    master
        .write_all(b"stty size; echo hi-$((20+3)) $TERM\r")
        .unwrap();
    thread::sleep(Duration::from_millis(700));
    master.write_all(b"exit 4\r").unwrap();
    let deadline = std::time::Instant::now() + super::e2e::COMMAND_TIMEOUT;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(std::time::Instant::now() < deadline, "pty session hung");
        thread::sleep(Duration::from_millis(20));
    };
    thread::sleep(Duration::from_millis(100));
    let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
    assert_eq!(status.code(), Some(4), "output {text:?}");
    for want in ["30 100", "hi-23 dumb"] {
        assert!(text.contains(want), "{want:?} not in {text:?}");
    }
}

/// Two concurrent invocations to the same host share one connection;
/// with ControlMaster=no they do not; a stale socket is bypassed. `second`
/// runs the second invocation, so a master of one implementation can
/// serve a thin client of the other.
pub fn connection_master(f: &Fixture, second: &Bins) {
    let run_two = |extra: &[&str]| {
        let d = f.dest();
        let mut first_args: Vec<&str> = extra.to_vec();
        first_args.extend([d.as_str(), "sleep 2; echo first"]);
        let mut second_args: Vec<&str> = extra.to_vec();
        second_args.extend([d.as_str(), "cat; exit 9"]);
        thread::scope(|s| {
            let first = s.spawn(|| f.noisesh(None, &first_args));
            thread::sleep(Duration::from_millis(700));
            let mut cmd = f.command(&second.noisesh, &[]);
            cmd.args(&second_args);
            let second = super::e2e::run_command(cmd, Some(b"via master\n".to_vec()));
            (first.join().unwrap(), second)
        })
    };
    let before = f.authenticated();
    let (r1, r2) = run_two(&[]);
    assert_eq!(
        (r1.code, r1.out().as_str()),
        (0, "first\n"),
        "first: {}",
        r1.err()
    );
    assert_eq!(
        (r2.code, r2.out().as_str()),
        (9, "via master\n"),
        "second: {}",
        r2.err()
    );
    assert_eq!(
        f.authenticated() - before,
        1,
        "two shared invocations made more than one handshake"
    );
    let runtime = super::e2e::runtime_dir().join("noisesh");
    let socket = noisesh::master::socket_path(&runtime, &f.address, &f.user, f.proto.string);
    let lock = std::path::PathBuf::from(format!("{}.lock", socket.display()));
    assert!(
        !socket.exists() && !lock.exists(),
        "the master left {} behind",
        socket.display()
    );

    let before = f.authenticated();
    let (r1, r2) = run_two(&["-o", "ControlMaster=no"]);
    assert_eq!((r1.code, r2.code), (0, 9));
    assert_eq!(f.authenticated() - before, 2, "ControlMaster=no shared");

    let stale = socket;
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(&stale, b"").unwrap();
    let r = f.noisesh(None, &[&f.dest(), "echo", "after-stale"]);
    assert_eq!(
        (r.code, r.out().as_str()),
        (0, "after-stale\n"),
        "{}",
        r.err()
    );
    let _ = std::fs::remove_file(&stale);
}

/// Every scenario for one server/client pairing over every transport.
pub fn all(server: &Bins, client: &Bins) {
    for transport in ["quic", "tcp", "socks"] {
        let f = start(server, client, transport, CLASSICAL);
        exec(&f);
        stdin_round_trip(&f);
        rsync(&f);
        pty_session(&f);
    }
    let f = start(server, client, "quic", CLASSICAL);
    env_and_connection_failures(&f);
    git(&f);
    connection_master(&f, client);
    let f = start(server, client, "tcp", PQ);
    passphrase(&f);
    let _ = MCELIECE;
}

/// rsync hands its remote shell a non-blocking stdout socket: with a
/// reader slower than the connection, writes would fail with EAGAIN. Every
/// byte must still arrive, and the exit status after it.
pub fn nonblocking_stdout(f: &Fixture) {
    use std::os::unix::net::UnixStream;
    let (ours, theirs) = UnixStream::pair().unwrap();
    theirs.set_nonblocking(true).unwrap();
    let mut cmd = f.command(&f.client.noisesh, &[]);
    cmd.args([
        f.dest().as_str(),
        "dd if=/dev/zero bs=65536 count=128 2>/dev/null; exit 3",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut ours = ours;
    ours.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut total = 0usize;
    let mut buf = [0u8; 4096];
    loop {
        match ours.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                assert!(buf[..n].iter().all(|b| *b == 0));
                total += n;
                if total % (512 << 10) < n {
                    thread::sleep(Duration::from_millis(100));
                }
            }
            Err(e) => {
                let _ = child.kill();
                panic!("read after {total} bytes: {e}");
            }
        }
    }
    let status = child.wait().unwrap();
    assert_eq!(total, 128 * 65536, "bytes through a non-blocking stdout");
    assert_eq!(status.code(), Some(3));
}

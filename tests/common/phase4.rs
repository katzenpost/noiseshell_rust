//! The phase 4 end-to-end scenarios of noiseshell_go's `e2e/` package:
//! port forwarding (`forward_test.go`) and file mode (`file_test.go`),
//! written against a [`Fixture`] so they run with either implementation
//! on either side.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::e2e::{Bins, CLASSICAL, Fixture, Output, run_command, start_with};

/// How long a forward may take to come up, or a connection to answer.
const WAIT: Duration = Duration::from_secs(30);

/// A long-running client (`noisesh -N`), stopped with SIGTERM when
/// dropped; its stdout and stderr are collected.
pub struct Background {
    child: Child,
    output: Arc<Mutex<String>>,
}

impl Background {
    /// What it printed so far.
    pub fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    /// Waits for a line containing `needle` and returns it.
    pub fn wait_for(&self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(line) = self.output().lines().find(|l| l.contains(needle)) {
                return line.to_string();
            }
            assert!(
                Instant::now() < deadline,
                "no {needle:?} in:\n{}",
                self.output()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.child.try_wait().ok().flatten().is_none() {
            if Instant::now() > deadline {
                let _ = self.child.kill();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.wait();
    }
}

/// Starts the client's `noisesh -N -o ControlMaster=no` with `args`.
pub fn forwarding_client(f: &Fixture, args: &[&str]) -> Background {
    let mut cmd = f.command(&f.client.noisesh, &[]);
    cmd.args(["-N", "-o", "ControlMaster=no"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let output = Arc::new(Mutex::new(String::new()));
    for stream in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().unwrap()),
    ] {
        let output = Arc::clone(&output);
        thread::spawn(move || {
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { return };
                let mut o = output.lock().unwrap();
                o.push_str(&line);
                o.push('\n');
            }
        });
    }
    Background { child, output }
}

/// Echoes until the peer half-closes, then half-closes too, so a client
/// that half-closes and reads to EOF proves both directions of the
/// half-close propagate through the forward. The listener lives as long
/// as the test process.
pub fn echo_server() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port().to_string();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            thread::spawn(move || {
                let mut r = c.try_clone().unwrap();
                let _ = std::io::copy(&mut r, &mut c);
                let _ = c.shutdown(Shutdown::Write);
                thread::sleep(Duration::from_millis(50));
            });
        }
    });
    port
}

/// Reserves and releases a loopback port.
pub fn free_port() -> String {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string()
}

/// Connects, retrying while the forward comes up.
fn dial(addr: &str) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match TcpStream::connect(addr) {
            Ok(c) => {
                c.set_read_timeout(Some(WAIT)).unwrap();
                c.set_write_timeout(Some(WAIT)).unwrap();
                return c;
            }
            Err(e) if Instant::now() > deadline => panic!("dial {addr}: {e}"),
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Writes `payload` on `c`, half-closes, and returns everything read up
/// to EOF.
fn echo_through(c: TcpStream, payload: &[u8]) -> Vec<u8> {
    let mut w = c.try_clone().unwrap();
    let payload = payload.to_vec();
    let writer = thread::spawn(move || {
        let _ = w.write_all(&payload);
        let _ = w.shutdown(Shutdown::Write);
    });
    let mut got = Vec::new();
    let _ = (&c).read_to_end(&mut got);
    writer.join().unwrap();
    got
}

/// The echo of `payload` through `addr`, then EOF.
pub fn round_trip(addr: &str, payload: &[u8]) {
    // A forward that is not up yet may accept and close at once (a -L
    // whose open fails): try again until the deadline.
    let deadline = Instant::now() + WAIT;
    loop {
        let got = echo_through(dial(addr), payload);
        if got == payload {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "echo through {addr}: {} of {} bytes",
            got.len(),
            payload.len()
        );
        thread::sleep(Duration::from_millis(200));
    }
}

/// A no-auth SOCKS5 CONNECT to `host:port` through `proxy`.
pub fn socks_connect(proxy: &str, host: &str, port: &str) -> TcpStream {
    let port: u16 = port.parse().unwrap();
    let mut c = dial(proxy);
    c.write_all(&[5, 1, 0]).unwrap();
    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr, [5, 0], "socks method");
    let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    c.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "socks connect reply {rep:?}");
    c
}

/// `-L` to a local echo server, `-R` back to the client, `-D` with a
/// SOCKS5 CONNECT, two connections at once, half-close propagation on
/// every path, and no warnings from the client.
pub fn forwarding(f: &Fixture) {
    let echo = echo_server();
    let (lport, rport, dport) = (free_port(), free_port(), free_port());
    let l = format!("{lport}:127.0.0.1:{echo}");
    let r = format!("{rport}:127.0.0.1:{echo}");
    let client = forwarding_client(f, &["-L", &l, "-R", &r, "-D", &dport, &f.dest()]);
    let payload = b"forward me ".repeat(200_000);
    round_trip(&format!("127.0.0.1:{lport}"), &payload);
    round_trip(&format!("127.0.0.1:{rport}"), &payload);
    let c = socks_connect(&format!("127.0.0.1:{dport}"), "127.0.0.1", &echo);
    let got = echo_through(c, &payload);
    assert!(got == payload, "socks echo: {} bytes", got.len());
    thread::scope(|s| {
        for _ in 0..2 {
            let (lport, payload) = (&lport, &payload[..100_000]);
            s.spawn(move || round_trip(&format!("127.0.0.1:{lport}"), payload));
        }
    });
    let out = client.output();
    assert!(
        !out.contains("level=WARN") && !out.contains("level=ERROR"),
        "client output:\n{out}"
    );
}

/// `-R 0` gets an allocated port, reported on stderr; a server whose
/// `[forwarding]` table allows neither direction refuses `-L` (the local
/// connection closes with no data) and `-R` (the client exits 255).
pub fn forwarding_policy(server: &Bins, client: &Bins, transport: &str) {
    let f = start_with(server, client, transport, CLASSICAL, Some(""));
    let echo = echo_server();
    let spec = format!("0:127.0.0.1:{echo}");
    let bg = forwarding_client(&f, &["-R", &spec, &f.dest()]);
    let line = bg.wait_for("Allocated port ");
    let port = line
        .split("Allocated port ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap()
        .to_string();
    round_trip(&format!("127.0.0.1:{port}"), b"allocated");
    drop(bg);

    let denied = start_with(
        server,
        client,
        transport,
        CLASSICAL,
        Some("\n[forwarding]\nallow_local = false\nallow_remote = false\n"),
    );
    let lport = free_port();
    let spec = format!("{lport}:127.0.0.1:{echo}");
    let _bg = forwarding_client(&denied, &["-L", &spec, &denied.dest()]);
    let mut c = dial(&format!("127.0.0.1:{lport}"));
    let mut b = [0u8; 1];
    match c.read(&mut b) {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("denied -L delivered {n} bytes"),
    }
    let spec = format!("0:127.0.0.1:{echo}");
    let r = denied.noisesh(
        None,
        &["-N", "-o", "ControlMaster=no", "-R", &spec, &denied.dest()],
    );
    assert!(
        r.code == 255 && r.err().contains("refused"),
        "denied -R: {} {}",
        r.code,
        r.err()
    );
}

/// `noisesh file <args>` with the fixture's client.
pub fn file(f: &Fixture, args: &[&str]) -> Output {
    let mut all = vec!["file"];
    all.extend(args);
    f.noisesh(None, &all)
}

fn set_mtime(path: &Path, secs: u64) {
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(t)
        .unwrap();
}

/// 10 MiB and a tree of 1000 small files each way, and ls, stat, mkdir
/// and rm. `f` must have a `[file]` root.
pub fn file_transfers(f: &Fixture) {
    let local = tempfile::tempdir().unwrap();
    let local = local.path();
    let big: Vec<u8> = (0..10u32 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let src = local.join("big.bin");
    std::fs::write(&src, &big).unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o640)).unwrap();
    set_mtime(&src, 1_600_000_000);
    let d = f.dest();
    let up = format!("{d}:up");

    let r = file(f, &[&up]);
    assert_ne!(r.code, 0, "file with no verb succeeded: {}", r.err());
    let r = file(f, &["mkdir", &up]);
    assert_eq!(r.code, 0, "mkdir: {}", r.err());
    let r = file(
        f,
        &["put", src.to_str().unwrap(), &format!("{d}:up/big.bin")],
    );
    assert!(
        r.code == 0 && r.err().contains("10.0 MiB"),
        "put: {} {}",
        r.code,
        r.err()
    );
    let remote = f.file_root.join("up/big.bin");
    assert!(std::fs::read(&remote).unwrap() == big, "put content");
    let meta = std::fs::metadata(&remote).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o640, "put mode");
    assert_eq!(
        meta.modified().unwrap(),
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000),
        "put mtime"
    );
    let r = file(f, &["ls", "-q", &up]);
    assert!(
        r.code == 0
            && r.out().contains(" big.bin\n")
            && r.out().contains("-rw-r-----")
            && r.stderr.is_empty(),
        "ls: {} {:?} {:?}",
        r.code,
        r.out(),
        r.err()
    );
    let r = file(f, &["stat", &format!("{d}:up/big.bin")]);
    assert!(
        r.code == 0 && r.out().contains("size: 10485760\n") && r.out().contains("type: regular\n"),
        "stat: {} {:?}",
        r.code,
        r.out()
    );
    // get to a directory and to a name.
    let down = local.join("down");
    std::fs::create_dir(&down).unwrap();
    let r = file(
        f,
        &["get", &format!("{d}:up/big.bin"), down.to_str().unwrap()],
    );
    assert_eq!(r.code, 0, "get: {}", r.err());
    assert!(
        std::fs::read(down.join("big.bin")).unwrap() == big,
        "get content"
    );
    let copy = down.join("copy");
    let r = file(
        f,
        &["get", &format!("{d}:up/big.bin"), copy.to_str().unwrap()],
    );
    assert_eq!(r.code, 0, "get named: {}", r.err());
    assert!(copy.exists());
    // A tree of 1000 small files each way.
    let tree = local.join("tree");
    for i in 0..1000 {
        let dir = tree.join(format!("d{:02}", i % 25));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("f{i:04}")), format!("{i}\n")).unwrap();
    }
    let r = file(f, &["put", "-q", "-r", tree.to_str().unwrap(), &up]);
    assert_eq!(r.code, 0, "put -r: {}", r.err());
    assert_eq!(
        std::fs::read_to_string(f.file_root.join("up/tree/d13/f0013")).unwrap(),
        "13\n"
    );
    let back = local.join("back");
    let r = file(
        f,
        &[
            "get",
            "-q",
            "-r",
            &format!("{d}:up/tree"),
            back.to_str().unwrap(),
        ],
    );
    assert_eq!(r.code, 0, "get -r: {}", r.err());
    let mut n = 0;
    for dir in std::fs::read_dir(&back).unwrap() {
        n += std::fs::read_dir(dir.unwrap().path()).unwrap().count();
    }
    assert_eq!(n, 1000, "files that came back");
    // rm refuses a directory without -r and removes a tree with it.
    let r = file(f, &["rm", &format!("{d}:up/tree")]);
    assert!(
        r.code != 0 && r.err().contains("use -r"),
        "rm dir: {} {}",
        r.code,
        r.err()
    );
    let r = file(f, &["rm", "-r", &format!("{d}:up/tree")]);
    assert_eq!(r.code, 0, "rm -r: {}", r.err());
    assert!(!f.file_root.join("up/tree").exists(), "tree survived rm -r");
    let r = file(f, &["rm", &format!("{d}:up/big.bin")]);
    assert_eq!(r.code, 0, "rm: {}", r.err());
}

/// Paths that would leave the root are refused on the client (absolute,
/// `..`) and on the server (symlinks out), and a read-only server with a
/// deny list refuses writes and the denied operation.
pub fn file_escapes_and_policy(server: &Bins, client: &Bins) {
    let f = start_with(server, client, "tcp", CLASSICAL, Some(""));
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), "s").unwrap();
    symlink(outside.path().join("secret"), f.file_root.join("leak")).unwrap();
    symlink(outside.path(), f.file_root.join("leakdir")).unwrap();
    std::fs::write(f.file_root.join("ok"), "fine\n").unwrap();
    let local = tempfile::tempdir().unwrap();
    let local_s = local.path().to_str().unwrap();
    let d = f.dest();
    for p in ["/etc/passwd", "../x", "a/../../x"] {
        let r = file(&f, &["get", &format!("{d}:{p}"), local_s]);
        assert!(
            r.code != 0 && r.err().contains("relative to the file root"),
            "{p}: {} {}",
            r.code,
            r.err()
        );
    }
    let r = file(&f, &["get", &format!("{d}:leak"), local_s]);
    assert_ne!(r.code, 0, "symlink out of the root was followed");
    let r = file(&f, &["ls", &format!("{d}:leakdir")]);
    assert_ne!(r.code, 0, "directory symlink out of the root was followed");
    let r = file(&f, &["get", &format!("{d}:ok"), local_s]);
    assert_eq!(r.code, 0, "plain get: {}", r.err());

    let ro = start_with(
        server,
        client,
        "quic",
        CLASSICAL,
        Some("read_only = true\ndeny = [\"tree\"]\n"),
    );
    std::fs::write(ro.file_root.join("r"), "r\n").unwrap();
    let d = ro.dest();
    let r = file(&ro, &["get", &format!("{d}:r"), local_s]);
    assert_eq!(r.code, 0, "read-only get: {}", r.err());
    let ok = local.path().join("ok");
    let r = file(&ro, &["put", ok.to_str().unwrap(), &format!("{d}:w")]);
    assert!(
        r.code != 0 && r.err().contains("write protected"),
        "read-only put: {} {}",
        r.code,
        r.err()
    );
    let r = file(&ro, &["mkdir", &format!("{d}:d")]);
    assert!(
        r.code != 0 && r.err().contains("write protected"),
        "read-only mkdir: {} {}",
        r.code,
        r.err()
    );
    let r = file(&ro, &["rm", &format!("{d}:r")]);
    assert_ne!(r.code, 0, "read-only rm succeeded");
    std::fs::create_dir(ro.file_root.join("d")).unwrap();
    let r = file(&ro, &["get", "-r", &format!("{d}:d"), local_s]);
    assert!(
        r.code != 0 && r.err().contains("denied"),
        "denied tree: {} {}",
        r.code,
        r.err()
    );
}

/// A file command joins a running master's connection: one handshake for
/// both. `second` runs the file commands, so a master of one
/// implementation serves a file client of the other.
pub fn file_via_master(f: &Fixture, second: &Bins) {
    std::fs::write(f.file_root.join("shared"), "shared\n").unwrap();
    let before = f.authenticated();
    let d = f.dest();
    let (first, ls, get) = thread::scope(|s| {
        let first = s.spawn(|| f.noisesh(None, &[&d, "sleep 3; echo first"]));
        thread::sleep(Duration::from_millis(700));
        let mut cmd = f.command(&second.noisesh, &[]);
        cmd.args(["file", "ls", &d]);
        let ls = run_command(cmd, None);
        let local = tempfile::tempdir().unwrap();
        let mut cmd = f.command(&second.noisesh, &[]);
        cmd.args([
            "file",
            "get",
            &format!("{d}:shared"),
            local.path().to_str().unwrap(),
        ]);
        let get = run_command(cmd, None);
        let got = std::fs::read_to_string(local.path().join("shared")).unwrap_or_default();
        (first.join().unwrap(), ls, (get, got))
    });
    assert!(
        ls.code == 0 && ls.out().contains(" shared\n"),
        "ls via master: {} {:?} {:?}",
        ls.code,
        ls.out(),
        ls.err()
    );
    assert!(
        get.0.code == 0 && get.1 == "shared\n",
        "get via master: {} {}",
        get.0.code,
        get.0.err()
    );
    assert_eq!(first.code, 0, "first: {}", first.err());
    assert_eq!(
        f.authenticated() - before,
        1,
        "the file commands did not share the master's connection"
    );
}

//! An end-to-end fixture, as noiseshell_go's `e2e/fixture_test.go`: one
//! running noiseshd and a client configuration that reaches it, built with
//! the real binaries. The binaries may be this crate's or noiseshell_go's
//! (`NOISESH_GO_BIN`), so the same tests run Rust against Rust and Go
//! against Rust in both directions.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use super::socks5;

/// How long one client run may take.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// How long noiseshd may take to print its host line.
const STARTUP_WAIT: Duration = Duration::from_secs(60);
/// The protocol file name.
pub const PROTO_NAME: &str = "test";
/// The `[[host]]` name of the server.
pub const HOST_NAME: &str = "srv";
/// The longest host line passed as an argument; longer ones go on stdin.
const MAX_ARG_LEN: usize = 64 << 10;
/// Fast key derivation for test keys.
const FAST_KDF: [&str; 4] = ["--kdf-memory", "1024", "--kdf-time", "1"];

/// One implementation's three programs.
#[derive(Debug, Clone)]
pub struct Bins {
    /// A label for messages: "rust" or "go".
    pub label: &'static str,
    pub noisesh: PathBuf,
    pub noiseshd: PathBuf,
    pub keygen: PathBuf,
    /// The server reads the `sandbox` and `sandbox_allow_partial` keys
    /// (noiseshell_go's phase 3 merge predates them and refuses them).
    pub sandbox_config: bool,
}

/// This crate's binaries.
pub fn rust() -> Bins {
    Bins {
        label: "rust",
        noisesh: PathBuf::from(env!("CARGO_BIN_EXE_noisesh")),
        noiseshd: PathBuf::from(env!("CARGO_BIN_EXE_noiseshd")),
        keygen: PathBuf::from(env!("CARGO_BIN_EXE_noisesh-keygen")),
        sandbox_config: true,
    }
}

/// noiseshell_go's binaries from the directory `NOISESH_GO_BIN` names, if
/// it is set.
pub fn go() -> Option<Bins> {
    let dir = PathBuf::from(std::env::var_os("NOISESH_GO_BIN")?);
    Some(Bins {
        label: "go",
        noisesh: dir.join("noisesh"),
        noiseshd: dir.join("noiseshd"),
        keygen: dir.join("noisesh-keygen"),
        sandbox_config: std::env::var_os("NOISESH_GO_SANDBOX_CONFIG").is_some_and(|v| v == "1"),
    })
}

/// A protocol instance for a fixture.
#[derive(Debug, Clone, Copy)]
pub struct Proto {
    pub kind: &'static str,
    pub scheme: &'static str,
    pub key_kind: &'static str,
    pub string: &'static str,
}

pub const CLASSICAL: Proto = Proto {
    kind: "noise",
    scheme: "x25519",
    key_kind: "nike",
    string: "Noise_XX_x25519_ChaChaPoly_BLAKE2b",
};
pub const PQ: Proto = Proto {
    kind: "pqnoise",
    scheme: "MLKEM768-X25519",
    key_kind: "kem",
    string: "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
};
pub const MCELIECE: Proto = Proto {
    kind: "pqnoise",
    scheme: "mceliece8192128-X25519",
    key_kind: "kem",
    string: "Noise_pqXX_mceliece8192128-X25519_ChaChaPoly_BLAKE2b",
};

/// XDG_RUNTIME_DIR for every client run: a short path, since unix socket
/// names are limited.
pub fn runtime_dir() -> &'static Path {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(|| {
        tempfile::Builder::new()
            .prefix("nsrt")
            .tempdir_in("/tmp")
            .unwrap()
    })
    .path()
}

/// A minimal environment with the XDG homes set.
pub fn xdg_env(cmd: &mut Command, config_home: &Path, data_home: &Path) {
    cmd.env_clear()
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_DATA_HOME", data_home)
        .env("XDG_RUNTIME_DIR", runtime_dir())
        .env("SHELL", "/bin/sh");
    for key in [
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "GOCACHE",
        "GOPATH",
        "GOMODCACHE",
        "GOFLAGS",
        "GOTOOLCHAIN",
        "CC",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
}

/// The result of one client run.
#[derive(Debug)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
}

impl Output {
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn code_of(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Runs a prepared command with `stdin`, collecting output, killing it
/// after [`COMMAND_TIMEOUT`].
pub fn run_command(mut cmd: Command, stdin: Option<Vec<u8>>) -> Output {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    // Its own process group, so a timeout kills what it started too
    // (rsync's noisesh, which would keep the output pipes open).
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    let feeder = stdin.map(|data| {
        let mut input = child.stdin.take().unwrap();
        thread::spawn(move || {
            let _ = input.write_all(&data);
        })
    });
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = rustix::process::kill_process_group(
                rustix::process::Pid::from_child(&child),
                rustix::process::Signal::KILL,
            );
            let _ = child.wait();
            let err = err_reader.join().unwrap_or_default();
            let out = reader.join().unwrap_or_default();
            panic!(
                "{cmd:?} timed out; {} bytes of stdout, stderr:\n{}",
                out.len(),
                String::from_utf8_lossy(&err)
            );
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Some(f) = feeder {
        let _ = f.join();
    }
    Output {
        stdout: reader.join().unwrap(),
        stderr: err_reader.join().unwrap(),
        code: code_of(status),
    }
}

/// One running noiseshd and a client configuration that reaches it.
pub struct Fixture {
    pub server: Bins,
    pub client: Bins,
    pub transport: String,
    pub proto: Proto,
    pub root: tempfile::TempDir,
    pub server_cfg: PathBuf,
    pub client_cfg: PathBuf,
    pub client_data: PathBuf,
    pub address: String,
    pub host_line: String,
    pub user: String,
    pub proxy: Option<socks5::Server>,
    /// Every role in one process.
    pub no_privsep: bool,
    /// The server's `[file]` root, when the fixture configures one.
    pub file_root: PathBuf,
    pub(crate) daemon: Child,
    daemon_log: Arc<Mutex<String>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_child(&self.daemon),
            rustix::process::Signal::TERM,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.daemon.try_wait().ok().flatten().is_none() {
            if Instant::now() > deadline {
                let _ = self.daemon.kill();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.daemon.wait();
        if thread::panicking() {
            thread::sleep(Duration::from_millis(200));
            eprintln!(
                "noiseshd ({}) stderr:\n{}",
                self.server.label,
                self.daemon_log()
            );
        }
    }
}

fn keygen(bins: &Bins, config_home: &Path, data_home: &Path, args: &[&str], stdin: Option<&str>) {
    let mut cmd = Command::new(&bins.keygen);
    xdg_env(&mut cmd, config_home, data_home);
    cmd.args(args);
    let out = run_command(cmd, stdin.map(|s| s.as_bytes().to_vec()));
    assert_eq!(
        out.code,
        0,
        "{} noisesh-keygen {args:?}: {}{}",
        bins.label,
        out.out(),
        out.err()
    );
}

/// Whether the privilege-separated daemon can be exercised here. It runs
/// the four roles and, run unprivileged, serves the invoking user from its
/// XDG authorized file (what the fixture sets up). Run as root it switches
/// uid and reads the account's real authorized file, which only a gated
/// setup provides (`NOISESH_TEST_ROOT=1`); so as root without that, the
/// fixtures use `--no-privsep`, as noiseshell_go's do.
pub fn privsep_runnable() -> bool {
    !rustix::process::geteuid().is_root()
        || std::env::var_os("NOISESH_TEST_ROOT").is_some_and(|v| v == "1")
}

/// Whether this platform has an in-process sandbox for the roles.
pub fn sandboxed_os() -> bool {
    cfg!(any(target_os = "freebsd", target_os = "linux"))
}

/// The sandbox keys a fixture's server config needs: best effort for
/// `--no-privsep` and where there is no sandbox, and the QUIC partial
/// mode acknowledged (only FreeBSD reports it).
pub fn sandbox_toml(transport: &str, no_privsep: bool) -> String {
    if no_privsep || !sandboxed_os() {
        return "sandbox = \"best-effort\"\n".to_string();
    }
    if transport == "quic" {
        return "sandbox_allow_partial = [\"transport-quic\"]\n".to_string();
    }
    String::new()
}

/// A server's files, written but not yet served.
pub struct ServerSetup {
    pub root: tempfile::TempDir,
    pub server_cfg: PathBuf,
    pub client_cfg: PathBuf,
    pub client_data: PathBuf,
    pub config_path: PathBuf,
    pub id_path: String,
    pub proxy: Option<socks5::Server>,
    pub no_privsep: bool,
    /// The `[file]` root, created when the config has a `[file]` table.
    pub file_root: PathBuf,
}

/// Writes the host key, protocol, client identity and noiseshd.toml with
/// `extra_toml` at its top.
pub fn setup_server(
    server: &Bins,
    client: &Bins,
    transport: &str,
    proto: Proto,
    no_privsep: bool,
    extra_toml: &str,
    file: Option<&str>,
) -> ServerSetup {
    let root = tempfile::tempdir().unwrap();
    let server_cfg = root.path().join("server-config");
    let client_cfg = root.path().join("client-config");
    let client_data = root.path().join("client-data");
    let server_dir = server_cfg.join("noisesh");
    std::fs::create_dir_all(server_dir.join("protocols")).unwrap();
    let host_key = server_dir.join("host_key");
    let p = |p: &Path| p.to_str().unwrap().to_string();
    let mut args = vec![
        "key",
        "new",
        "--kind",
        proto.key_kind,
        "--scheme",
        proto.scheme,
    ];
    let host_key_s = p(&host_key);
    args.extend(["--out", &host_key_s, "--no-passphrase"]);
    args.extend(FAST_KDF);
    keygen(server, &server_cfg, root.path(), &args, None);
    let proto_path = p(&server_dir
        .join("protocols")
        .join(format!("{PROTO_NAME}.toml")));
    let scheme_flag = if proto.kind == "noise" {
        "--nike"
    } else {
        "--kem"
    };
    keygen(
        server,
        &server_cfg,
        root.path(),
        &[
            "protocol",
            "new",
            "--kind",
            proto.kind,
            "--name",
            PROTO_NAME,
            "--out",
            &proto_path,
            scheme_flag,
            proto.scheme,
        ],
        None,
    );
    let id_path = client_data
        .join("noisesh/keys")
        .join(format!("id_{}", proto.scheme.to_lowercase()));
    let id_s = p(&id_path);
    let mut args = vec![
        "key",
        "new",
        "--kind",
        proto.key_kind,
        "--scheme",
        proto.scheme,
    ];
    args.extend(["--out", &id_s, "--no-passphrase"]);
    args.extend(FAST_KDF);
    keygen(client, &client_cfg, &client_data, &args, None);

    let (listen, listen_transport, proxy) = match transport {
        "tcp" => ("tcp:127.0.0.1:0", "tcp", None),
        "socks" => ("tcp:127.0.0.1:0", "tcp", Some(socks5::Server::start())),
        _ => ("127.0.0.1:0", "quic", None),
    };
    let mut server_toml = format!(
        "{extra_toml}host_key = {:?}\nprotocols = {:?}\n\n[[listener]]\ntransport = {listen_transport:?}\nlisten = {listen:?}\nprotocol = {PROTO_NAME:?}\n",
        p(&host_key),
        p(&server_dir.join("protocols")),
    );
    let file_root = root.path().join("file-root");
    if let Some(extra) = file {
        std::fs::create_dir_all(&file_root).unwrap();
        server_toml.push_str(&format!("\n[file]\nroot = {:?}\n{extra}", p(&file_root)));
    }
    let config_path = server_dir.join("noiseshd.toml");
    std::fs::write(&config_path, server_toml).unwrap();
    ServerSetup {
        root,
        server_cfg,
        client_cfg,
        client_data,
        config_path,
        id_path: id_s,
        proxy,
        no_privsep,
        file_root,
    }
}

/// The daemon command for a setup.
fn daemon_command(server: &Bins, setup: &ServerSetup) -> Command {
    let mut cmd = Command::new(&server.noiseshd);
    xdg_env(&mut cmd, &setup.server_cfg, setup.root.path());
    cmd.arg("--config").arg(&setup.config_path).arg("-v");
    if setup.no_privsep {
        cmd.arg("--no-privsep");
    }
    cmd
}

/// Runs noiseshd on a setup with extra environment until it exits or
/// `timeout` passes, for configurations it must refuse at startup:
/// its stderr and how it exited (none if it was still running).
pub fn run_daemon(
    server: &Bins,
    setup: &ServerSetup,
    env: &[(&str, &str)],
    timeout: Duration,
) -> (String, Option<ExitStatus>) {
    let mut cmd = daemon_command(server, setup);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut err = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    (reader.join().unwrap_or_default(), status)
}

/// Builds the configurations, starts noiseshd (privilege-separated when
/// that can run here, else single-process) and records its host key on
/// the client side.
pub fn start(server: &Bins, client: &Bins, transport: &str, proto: Proto) -> Fixture {
    start_full(server, client, transport, proto, !privsep_runnable(), None)
}

/// As [`start`]; with `file` the server config gets a `[file]` table
/// rooted at a fresh directory ([`Fixture::file_root`]) with `file`
/// appended to it (more `[file]` keys, or further tables). Without it the
/// config has no `[file]` table, which servers before phase 4 refuse.
pub fn start_with(
    server: &Bins,
    client: &Bins,
    transport: &str,
    proto: Proto,
    file: Option<&str>,
) -> Fixture {
    start_full(server, client, transport, proto, !privsep_runnable(), file)
}

/// [`start`] with the daemon mode chosen: every role in one process, or
/// privilege-separated.
pub fn start_mode(
    server: &Bins,
    client: &Bins,
    transport: &str,
    proto: Proto,
    no_privsep: bool,
) -> Fixture {
    start_full(server, client, transport, proto, no_privsep, None)
}

/// [`start_with`] and [`start_mode`] together.
pub fn start_full(
    server: &Bins,
    client: &Bins,
    transport: &str,
    proto: Proto,
    no_privsep: bool,
    file: Option<&str>,
) -> Fixture {
    let extra = if server.sandbox_config {
        sandbox_toml(transport, no_privsep)
    } else {
        String::new()
    };
    let setup = setup_server(server, client, transport, proto, no_privsep, &extra, file);
    let mut cmd = daemon_command(server, &setup);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut daemon = cmd.spawn().unwrap();
    let stderr = daemon.stderr.take().unwrap();
    let daemon_log = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready) = std::sync::mpsc::channel();
    {
        let log = Arc::clone(&daemon_log);
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { return };
                if let Some(hl) = line.strip_prefix("host line: ") {
                    let _ = ready_tx.send(hl.to_string());
                }
                let mut log = log.lock().unwrap();
                log.push_str(&line);
                log.push('\n');
            }
        });
    }
    let user = noisesh::user::current().name;
    let ServerSetup {
        root,
        server_cfg,
        client_cfg,
        client_data,
        id_path: id_s,
        proxy,
        file_root,
        ..
    } = setup;
    let mut fixture = Fixture {
        server: server.clone(),
        client: client.clone(),
        transport: transport.to_string(),
        proto,
        root,
        server_cfg,
        client_cfg,
        client_data,
        address: String::new(),
        host_line: String::new(),
        user,
        proxy,
        no_privsep,
        file_root,
        daemon,
        daemon_log,
    };
    fixture.host_line = ready
        .recv_timeout(STARTUP_WAIT)
        .unwrap_or_else(|_| panic!("noiseshd did not start:\n{}", fixture.daemon_log()));
    let after = fixture.host_line.strip_prefix("noisesh://").unwrap();
    fixture.address = after.split('/').next().unwrap().to_string();
    fixture.authorize(&format!("{id_s}.pub"));

    let (cfg, data) = (fixture.client_cfg.clone(), fixture.client_data.clone());
    if fixture.host_line.len() > MAX_ARG_LEN {
        keygen(
            client,
            &cfg,
            &data,
            &["host", "add", "-", "--name", PROTO_NAME],
            Some(&fixture.host_line),
        );
    } else {
        let line = fixture.host_line.clone();
        keygen(
            client,
            &cfg,
            &data,
            &["host", "add", &line, "--name", PROTO_NAME],
            None,
        );
    }
    let mut client_toml = format!(
        "[defaults]\nprotocol = {PROTO_NAME:?}\n\n[[host]]\nname = {HOST_NAME:?}\naddress = {:?}\ntransport = {transport:?}\nprotocol = {PROTO_NAME:?}\n",
        fixture.address
    );
    if let Some(proxy) = &fixture.proxy {
        client_toml.push_str(&format!("proxy = {:?}\n", proxy.url()));
    }
    std::fs::write(cfg.join("noisesh/config.toml"), client_toml).unwrap();
    fixture
}

impl Fixture {
    /// noiseshd's stderr so far.
    pub fn daemon_log(&self) -> String {
        self.daemon_log.lock().unwrap().clone()
    }

    /// Waits for the daemon's stderr to contain `s`.
    pub fn wait_log(&self, s: &str) -> bool {
        let deadline = Instant::now() + STARTUP_WAIT;
        while Instant::now() < deadline {
            if self.daemon_log().contains(s) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// The pid of a privilege-separated role, from its `spawned` line,
    /// which the daemon may log after the host line `start` waits for.
    pub fn role_pid(&self, role: &str) -> Option<i32> {
        let marker = format!("role={role} pid=");
        let deadline = Instant::now() + STARTUP_WAIT;
        while Instant::now() < deadline {
            let log = self.daemon_log();
            let pid = log
                .lines()
                .filter(|l| l.contains("msg=spawned"))
                .find_map(|l| l.split_once(&marker))
                .and_then(|(_, rest)| rest.split_whitespace().next()?.parse().ok());
            if pid.is_some() {
                return pid;
            }
            thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// The daemon's pid.
    pub fn daemon_pid(&self) -> i32 {
        i32::try_from(self.daemon.id()).unwrap()
    }

    /// Waits up to `timeout` for the daemon to exit.
    pub fn wait_daemon(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(status) = self.daemon.try_wait().unwrap() {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// How many clients the server authenticated so far.
    pub fn authenticated(&self) -> usize {
        self.daemon_log().matches("msg=authenticated").count()
    }

    /// Appends a public key file to the server's authorized.toml.
    pub fn authorize(&self, pub_path: &str) {
        let pem = std::fs::read(pub_path).unwrap();
        let kind = if self.proto.key_kind == "nike" {
            noisesh::keyfile::KeyKind::Nike
        } else {
            noisesh::keyfile::KeyKind::Kem
        };
        let public = noisesh::keyfile::parse_public_pem(&pem, kind).unwrap();
        let path = self.server_cfg.join("noisesh/authorized.toml");
        let mut file = noisesh::config::load_authorized(&path).unwrap();
        file.keys.push(noisesh::config::AuthorizedKey {
            scheme: public.scheme,
            key: noisesh::config::Base64(public.public),
            comment: pub_path.to_string(),
        });
        noisesh::config::save_authorized(&path, &file).unwrap();
    }

    /// The client command with its environment.
    pub fn command(&self, program: &Path, extra_env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(program);
        xdg_env(&mut cmd, &self.client_cfg, &self.client_data);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd
    }

    /// Runs the client's noisesh with stdin.
    pub fn noisesh(&self, stdin: Option<&[u8]>, args: &[&str]) -> Output {
        let mut cmd = self.command(&self.client.noisesh, &[]);
        cmd.args(args);
        run_command(cmd, stdin.map(<[u8]>::to_vec))
    }

    /// Runs another program with the client's environment.
    pub fn run(&self, extra_env: &[(&str, &str)], program: &Path, args: &[&str]) -> Output {
        let mut cmd = self.command(program, extra_env);
        cmd.args(args);
        run_command(cmd, None)
    }

    /// `user@srv`.
    pub fn dest(&self) -> String {
        format!("{}@{HOST_NAME}", self.user)
    }

    /// The server's port.
    pub fn port(&self) -> String {
        self.address.rsplit(':').next().unwrap().to_string()
    }

    /// Writes a fresh identity with a passphrase and authorizes it.
    pub fn passphrase_identity(&self, passphrase_file: &Path) -> PathBuf {
        let id = self.root.path().join("id2");
        let id_s = id.to_str().unwrap();
        let pass_s = passphrase_file.to_str().unwrap();
        let mut args = vec![
            "key",
            "new",
            "--kind",
            self.proto.key_kind,
            "--scheme",
            self.proto.scheme,
            "--out",
            id_s,
            "--passphrase-file",
            pass_s,
        ];
        args.extend(FAST_KDF);
        keygen(
            &self.client,
            &self.client_cfg,
            &self.client_data,
            &args,
            None,
        );
        self.authorize(&format!("{id_s}.pub"));
        id
    }
}

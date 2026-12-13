//! The privilege-separated server end to end, as noiseshell_go's
//! `e2e/privsep_test.go`, `sandbox_test.go`, `sandbox_freebsd_test.go`
//! and `agent_test.go`: role deaths, the generic refusal, descriptors
//! kept from the user's programs, the roles' confinement as they report
//! it and as the kernel shows it from outside (procstat on FreeBSD,
//! /proc on Linux), the policy's refusals, and noisesh authenticating
//! through noisesh-agent.

mod common;

use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::e2e::{
    CLASSICAL, Fixture, PQ, Proto, privsep_runnable, run_daemon, rust, sandboxed_os, setup_server,
    start, start_mode,
};

/// How long a refused configuration may take to fail.
const STARTUP_WAIT: Duration = Duration::from_secs(30);

/// The privilege-separated daemon, or none (with a note) where it cannot
/// run as this user.
fn privsep(transport: &str, proto: Proto) -> Option<Fixture> {
    if !privsep_runnable() {
        eprintln!(
            "needs the privilege-separated daemon (run unprivileged, or NOISESH_TEST_ROOT=1)"
        );
        return None;
    }
    Some(start_mode(&rust(), &rust(), transport, proto, false))
}

/// The sandbox mechanism each sandboxed platform reports.
fn mechanism() -> &'static str {
    if cfg!(target_os = "freebsd") {
        "capsicum"
    } else {
        "landlock"
    }
}

/// The broker's Info line for one role's sandbox report.
fn status_line(role: &str, mechanism: &str, mode: &str) -> String {
    format!(r#"msg="sandbox status" role={role} mechanism={mechanism} mode={mode}"#)
}

fn kill(pid: i32) {
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
}

/// Killing the transport role mid-session hangs nothing: the client's
/// command returns promptly with an error, and the daemon tears down.
/// TCP, so the kernel resets the client at once.
#[test]
fn transport_kill_ends_session() {
    let Some(f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    let pid = f
        .role_pid("transport")
        .expect("no transport pid in the log");
    let (done_tx, done) = std::sync::mpsc::channel();
    thread::scope(|s| {
        s.spawn(|| {
            let r = f.noisesh(None, &["-o", "ControlMaster=no", &f.dest(), "sleep 30"]);
            let _ = done_tx.send(r);
        });
        thread::sleep(Duration::from_secs(2));
        kill(pid);
        let r = done
            .recv_timeout(Duration::from_secs(20))
            .expect("client hung after the transport was killed");
        assert_ne!(r.code, 0, "client reported success: {}", r.err());
    });
}

/// A connection refused after the handshake (a wrong user) is reported to
/// the client as a generic refusal naming only the host.
#[test]
fn refusal_is_generic() {
    for transport in ["tcp", "quic"] {
        let f = start(&rust(), &rust(), transport, CLASSICAL);
        let user = format!("nobody-{}", f.user);
        let r = f.noisesh(
            None,
            &["-o", "ControlMaster=no", "-l", &user, "srv", "true"],
        );
        assert_eq!((r.code, r.stdout.len()), (255, 0), "{}", r.err());
        assert!(
            r.err()
                .contains(&format!("authentication refused by {}", f.address)),
            "{transport}: {}",
            r.err()
        );
    }
}

/// A role dying takes the daemon down with a non-zero exit that names the
/// role and how it died.
#[test]
fn role_death_is_reported() {
    let Some(mut f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    let pid = f
        .role_pid("transport")
        .expect("no transport pid in the log");
    kill(pid);
    let status = f
        .wait_daemon(Duration::from_secs(20))
        .expect("noiseshd kept running after its transport role was killed");
    assert!(!status.success(), "noiseshd exited 0");
    f.wait_log("transport role exited");
    let log = f.daemon_log();
    assert!(
        log.contains("transport role exited: signal: killed"),
        "the log does not name the dead role and its signal:\n{log}"
    );
}

/// highctidh may open /dev/urandom on first use, which capability mode
/// forbids: a CTIDH protocol still works through the sandboxed transport.
/// Go's test uses the CTIDH512-X25519 KEM, which Rust's hpqc does not
/// have; its CTIDH is the ctidh1024 NIKE.
#[test]
fn ctidh_through_the_sandboxed_transport() {
    let ctidh = Proto {
        kind: "noise",
        scheme: "ctidh1024",
        key_kind: "nike",
        string: "Noise_XX_ctidh1024_ChaChaPoly_BLAKE2b",
    };
    let Some(f) = privsep("tcp", ctidh) else {
        return;
    };
    let r = f.noisesh(
        None,
        &["-o", "ControlMaster=no", &f.dest(), "echo ctidh-ok"],
    );
    assert_eq!((r.code, r.out().as_str()), (0, "ctidh-ok\n"), "{}", r.err());
}

/// The user's programs inherit only stdin, stdout and stderr: neither the
/// session role's log descriptor nor its socketpair to the transport.
#[test]
fn the_session_leaks_no_descriptors() {
    let Some(f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    // 3 to 9, as Go probes: bash (macOS /bin/sh) saves a redirected
    // descriptor at 10 and up.
    let probe = r#"for fd in 3 4 5 6 7 8 9; do (eval ": >&$fd") 2>/dev/null && echo "open $fd"; done; echo end"#;
    let r = f.noisesh(None, &["-o", "ControlMaster=no", &f.dest(), probe]);
    assert_eq!(r.code, 0, "{}", r.err());
    assert_eq!(
        r.out().trim(),
        "end",
        "descriptors leaked into the user's shell"
    );
}

/// The key and transport roles each report full confinement with the
/// platform's mechanism, logged at Info, under the default
/// `sandbox = "required"`, and a command runs through them.
#[test]
fn the_roles_report_full_confinement() {
    if !sandboxed_os() {
        eprintln!("no sandbox mechanism on {}", std::env::consts::OS);
        return;
    }
    let Some(f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    for role in ["key", "transport"] {
        let want = format!("level=INFO {}", status_line(role, mechanism(), "full"));
        assert!(
            f.wait_log(&want),
            "no {want:?} in the log:\n{}",
            f.daemon_log()
        );
    }
    let r = f.noisesh(
        None,
        &["-o", "ControlMaster=no", &f.dest(), "echo", "confined"],
    );
    assert_eq!((r.code, r.out().as_str()), (0, "confined\n"), "{}", r.err());
}

/// Under the default `sandbox = "required"`, `NOISESH_NO_SANDBOX=1` is a
/// startup error naming the way out, and so is `--no-privsep`; under
/// best effort both run.
#[test]
fn required_refuses_the_ways_of_running_unconfined() {
    let setup = setup_server(&rust(), &rust(), "tcp", CLASSICAL, false, "", None);
    let (stderr, status) = run_daemon(
        &rust(),
        &setup,
        &[("NOISESH_NO_SANDBOX", "1")],
        STARTUP_WAIT,
    );
    assert!(status.is_some_and(|s| !s.success()), "ran:\n{stderr}");
    assert!(
        stderr.contains("NOISESH_NO_SANDBOX=1") && stderr.contains("best-effort"),
        "{stderr}"
    );
    let setup = setup_server(&rust(), &rust(), "tcp", CLASSICAL, true, "", None);
    let (stderr, status) = run_daemon(&rust(), &setup, &[], STARTUP_WAIT);
    assert!(status.is_some_and(|s| !s.success()), "ran:\n{stderr}");
    assert!(stderr.contains("--no-privsep"), "{stderr}");
    let typo = "sandbox_allow_partial = [\"transport-qiuc\"]\n";
    let setup = setup_server(&rust(), &rust(), "tcp", CLASSICAL, false, typo, None);
    let (stderr, status) = run_daemon(&rust(), &setup, &[], STARTUP_WAIT);
    assert!(status.is_some_and(|s| !s.success()), "ran:\n{stderr}");
    assert!(stderr.contains("transport-quic"), "{stderr}");
}

/// `--no-privsep` under best effort still serves every scenario's basics.
#[test]
fn no_privsep_still_serves() {
    for transport in ["quic", "tcp"] {
        let f = start_mode(&rust(), &rust(), transport, CLASSICAL, true);
        assert!(
            f.daemon_log().contains("sessions run as"),
            "{}",
            f.daemon_log()
        );
        common::scenarios::exec(&f);
    }
}

/// The descriptors a process holds, as `(number, kind)`: `file` for a
/// regular file or directory, `other` for the rest (sockets, pipes,
/// devices, kernel queues).
#[cfg(target_os = "freebsd")]
fn descriptors(pid: i32) -> Vec<(String, String)> {
    let out = std::process::Command::new("procstat")
        .args(["--libxo", "json", "-f", &pid.to_string()])
        .output()
        .unwrap();
    assert!(out.status.success(), "procstat -f {pid}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let files = v["procstat"]["files"][pid.to_string()]["files"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    files
        .iter()
        .filter(|f| f["fd"].is_number())
        .map(|f| {
            let regular = f["fd_type"] == "vnode"
                && matches!(f["vode_type"].as_str(), Some("regular" | "directory"));
            let kind = if regular { "file" } else { "other" };
            (f["fd"].to_string(), format!("{kind} {}", f["path"]))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn descriptors(pid: i32) -> Vec<(String, String)> {
    let dir = PathBuf::from(format!("/proc/{pid}/fd"));
    std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| {
            let target = std::fs::read_link(e.path())
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let other = ["socket:", "pipe:", "anon_inode:"]
                .iter()
                .any(|p| target.starts_with(p))
                || target == "/dev/null";
            let kind = if other { "other" } else { "file" };
            (
                e.file_name().to_string_lossy().into_owned(),
                format!("{kind} {target}"),
            )
        })
        .collect()
}

/// Each role holds only its intended authority: the key and transport
/// roles hold no file or directory descriptor at all (the key role read
/// the host key and closed it), only sockets, pipes and /dev/null, and on
/// Linux they cannot gain privilege (no_new_privs).
#[cfg(any(target_os = "freebsd", target_os = "linux"))]
#[test]
fn the_roles_hold_no_files() {
    let Some(f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    for role in ["key", "transport"] {
        assert!(
            f.wait_log(&status_line(role, mechanism(), "full")),
            "{}",
            f.daemon_log()
        );
        let pid = f.role_pid(role).unwrap();
        let fds = descriptors(pid);
        assert!(!fds.is_empty(), "no descriptors seen for the {role} role");
        let files: Vec<_> = fds.iter().filter(|(_, k)| k.starts_with("file")).collect();
        assert!(files.is_empty(), "the {role} role holds files: {files:?}");
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            assert!(
                status
                    .lines()
                    .any(|l| l.split_whitespace().eq(["NoNewPrivs:", "1"])),
                "the {role} role can gain privilege:\n{status}"
            );
        }
    }
    let r = f.noisesh(None, &["-o", "ControlMaster=no", &f.dest(), "true"]);
    assert_eq!(r.code, 0, "{}", r.err());
}

/// procstat's credential flags show `C` for a process in capability mode.
#[cfg(target_os = "freebsd")]
fn in_capability_mode(pid: i32) -> bool {
    let out = std::process::Command::new("procstat")
        .args(["--libxo", "json", "-s", &pid.to_string()])
        .output()
        .unwrap();
    assert!(out.status.success(), "procstat -s {pid}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let flags = &v["procstat"]["credentials"][pid.to_string()]["cr_flags"];
    flags.as_str().unwrap_or_default().contains('C')
}

/// The key and tcp transport roles are in capability mode as procstat
/// sees them from outside, matching what they reported; the broker, which
/// must open files and spawn sessions, is not.
#[cfg(target_os = "freebsd")]
#[test]
fn capsicum_roles_verified_by_procstat() {
    let Some(f) = privsep("tcp", CLASSICAL) else {
        return;
    };
    for role in ["key", "transport"] {
        assert!(
            f.wait_log(&status_line(role, "capsicum", "full")),
            "{}",
            f.daemon_log()
        );
        let pid = f.role_pid(role).unwrap();
        assert!(
            in_capability_mode(pid),
            "{role} role {pid} not in capability mode"
        );
    }
    assert!(
        !in_capability_mode(f.daemon_pid()),
        "the broker is in capability mode; the check cannot tell modes apart"
    );
}

/// A QUIC listener keeps the FreeBSD transport out of capability mode:
/// under required that partial confinement must be acknowledged, else the
/// daemon refuses to start; acknowledged, procstat shows the key confined
/// and the transport not, exactly as reported.
#[cfg(target_os = "freebsd")]
#[test]
fn capsicum_quic_is_partial() {
    if !privsep_runnable() {
        return;
    }
    let setup = setup_server(&rust(), &rust(), "quic", CLASSICAL, false, "", None);
    let (stderr, status) = run_daemon(&rust(), &setup, &[], STARTUP_WAIT);
    assert!(status.is_some_and(|s| !s.success()), "ran:\n{stderr}");
    assert!(
        stderr.contains(r#"sandbox_allow_partial = ["transport-quic"]"#),
        "{stderr}"
    );
    assert_eq!(
        common::e2e::sandbox_toml("quic", false),
        "sandbox_allow_partial = [\"transport-quic\"]\n"
    );
    let f = privsep("quic", CLASSICAL).unwrap();
    assert!(
        f.wait_log(&status_line("transport", "capsicum", "partial")),
        "{}",
        f.daemon_log()
    );
    assert!(
        f.wait_log(&status_line("key", "capsicum", "full")),
        "{}",
        f.daemon_log()
    );
    assert!(in_capability_mode(f.role_pid("key").unwrap()));
    assert!(!in_capability_mode(f.role_pid("transport").unwrap()));
}

/// A noisesh-agent on its own socket, stopped on drop.
struct Agent {
    child: Child,
    sock: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_agent(f: &Fixture) -> Agent {
    let sock = common::e2e::runtime_dir().join(format!("agent-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let agent = PathBuf::from(env!("CARGO_BIN_EXE_noisesh-agent"));
    let mut cmd = f.command(&agent, &[("NOISESH_AUTH_SOCK", sock.to_str().unwrap())]);
    cmd.arg("-D")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "the agent did not start");
        thread::sleep(Duration::from_millis(20));
    }
    Agent { child, sock }
}

/// noisesh authenticates through noisesh-agent: the client identity is
/// added to the agent and its file deleted, so a connection that works
/// used the agent, over the privilege-separated server, for XX and pqXX.
#[test]
fn noisesh_authenticates_through_the_agent() {
    for proto in [CLASSICAL, PQ] {
        let f = start(&rust(), &rust(), "quic", proto);
        let agent = start_agent(&f);
        let sock = agent.sock.to_str().unwrap().to_string();
        let id = f
            .client_data
            .join("noisesh/keys")
            .join(format!("id_{}", proto.scheme.to_lowercase()));
        let add = f.run(
            &[("NOISESH_AUTH_SOCK", &sock)],
            &PathBuf::from(env!("CARGO_BIN_EXE_noisesh-agent")),
            &["add", id.to_str().unwrap()],
        );
        assert_eq!(add.code, 0, "agent add: {}", add.err());
        std::fs::remove_file(&id).unwrap();
        let mut cmd = f.command(&f.client.noisesh, &[("NOISESH_AUTH_SOCK", &sock)]);
        cmd.args([
            "-v",
            "-o",
            "ControlMaster=no",
            &f.dest(),
            "echo",
            "via-agent",
        ]);
        let r = common::e2e::run_command(cmd, None);
        assert_eq!(
            (r.code, r.out().as_str()),
            (0, "via-agent\n"),
            "{}",
            r.err()
        );
        assert!(r.err().contains("identity agent="), "{}", r.err());
        // IdentityAgent=none falls back to the (deleted) key file.
        let mut cmd = f.command(&f.client.noisesh, &[("NOISESH_AUTH_SOCK", &sock)]);
        cmd.args([
            "-o",
            "IdentityAgent=none",
            "-o",
            "ControlMaster=no",
            &f.dest(),
            "true",
        ]);
        let r = common::e2e::run_command(cmd, None);
        assert_ne!(r.code, 0, "connected without the agent or a key file");
        drop(agent);
    }
}

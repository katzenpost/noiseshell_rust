//! The sandbox, as noiseshell_go's `sandbox/sandbox_freebsd_test.go`:
//! each check re-executes this test binary to run one helper, since a
//! confinement is irreversible and would confine the whole test run
//! otherwise.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::Command;

use noisesh::log::Logger;
use noisesh::sandbox::{self, Descriptors, Mode};

/// Selects the helper body in the re-executed test binary.
const HELPER: &str = "NOISESH_SANDBOX_HELPER";

/// Re-executes this binary to run `test` alone with the helper `name`.
fn run_helper(test: &str, name: &str, env: &[(&str, &str)]) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(HELPER, name);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "helper {name} failed: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn helper() -> Option<String> {
    std::env::var(HELPER).ok()
}

/// After restrict, a path cannot be opened, while the kept socket still
/// works: Capsicum capability mode on FreeBSD, a Landlock domain on Linux
/// (partial where the kernel has no Landlock), nothing on macOS.
#[test]
fn restrict_blocks_file_open() {
    if helper().as_deref() != Some("full") {
        return run_helper("restrict_blocks_file_open", "full", &[]);
    }
    let (sock, mut peer) = UnixStream::pair().unwrap();
    let stderr = std::io::stderr();
    let st = sandbox::restrict(
        "test",
        &Descriptors {
            write_only: vec![stderr.as_fd()],
            read_write: vec![sock.as_fd()],
            datagram: false,
        },
        &Logger::discard(),
    )
    .unwrap();
    let opened = File::open("/etc/passwd").is_ok();
    if cfg!(target_os = "freebsd") {
        assert_eq!((st.mode, st.mechanism.as_str()), (Mode::Full, "capsicum"));
        assert!(!opened, "open succeeded after cap_enter");
    } else if cfg!(target_os = "linux") {
        assert_eq!(st.mechanism, "landlock");
        if st.mode == Mode::Full {
            assert!(!opened, "open succeeded in a Landlock domain");
        } else {
            assert_eq!(
                (st.mode, st.partial.as_str()),
                (Mode::Partial, "no-landlock")
            );
        }
        // RLIMIT_FSIZE=0 still lets the kept socket write.
    } else {
        assert_eq!(st.mode, Mode::None);
        assert!(opened);
    }
    (&sock).write_all(b"x").unwrap();
    let mut got = [0u8; 1];
    std::io::Read::read_exact(&mut peer, &mut got).unwrap();
    assert_eq!(&got, b"x");
}

/// A datagram listener keeps the FreeBSD process out of capability mode,
/// and the status says partial with the code the operator acknowledges.
#[test]
fn a_datagram_listener_is_partial_on_freebsd() {
    if helper().as_deref() != Some("datagram") {
        return run_helper("a_datagram_listener_is_partial_on_freebsd", "datagram", &[]);
    }
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let st = sandbox::restrict(
        "test",
        &Descriptors {
            write_only: Vec::new(),
            read_write: vec![udp.as_fd()],
            datagram: true,
        },
        &Logger::discard(),
    )
    .unwrap();
    if cfg!(target_os = "freebsd") {
        assert_eq!((st.mode, st.partial.as_str()), (Mode::Partial, "quic"));
        // Not in capability mode: a path still opens.
        assert!(File::open("/etc/passwd").is_ok());
        // The datagram socket can still reply to any address.
        udp.send_to(b"x", udp.local_addr().unwrap()).unwrap();
    }
}

/// NOISESH_NO_SANDBOX=1 reports none and leaves the process unconfined.
#[test]
fn disabled_reports_none() {
    if helper().as_deref() != Some("disabled") {
        return run_helper(
            "disabled_reports_none",
            "disabled",
            &[(sandbox::ENV_DISABLE, "1")],
        );
    }
    let st = sandbox::restrict("test", &Descriptors::default(), &Logger::discard()).unwrap();
    assert_eq!((st.mode, st.mechanism.as_str()), (Mode::None, "none"));
    assert!(File::open("/etc/passwd").is_ok());
}

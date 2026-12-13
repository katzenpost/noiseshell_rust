//! The in-process least-authority mechanism of the host platform, applied
//! after a role has finished its setup (PLAN section 4), as
//! noiseshell_go's `sandbox`: the key and transport roles call [`restrict`]
//! once they hold only the descriptors they will ever need and never touch
//! the filesystem again.
//!
//! The mechanism is the platform's: Capsicum on FreeBSD (`cap_enter` plus
//! per-descriptor rights), Landlock with `no_new_privs` and
//! `RLIMIT_FSIZE` on Linux, and a reported no-op elsewhere (macOS). seccomp
//! is not used: a syscall allowlist is a per-toolchain liability, while
//! Landlock and Capsicum restrict resources without naming syscalls. The
//! choice is the build target, not a value. The system calls are in
//! [`crate::sys`].

use std::os::fd::BorrowedFd;

use crate::log::Logger;

/// Turns the sandbox into a logged no-op when set to `1`, for diagnosing
/// whether a confinement is what broke a role. Under the broker's default
/// `sandbox = "required"` it is a startup error; only `"best-effort"`
/// honours it.
pub const ENV_DISABLE: &str = "NOISESH_NO_SANDBOX";

/// The descriptors a role keeps when it is restricted. Nothing else, and
/// no path on the filesystem, is reachable after [`restrict`].
#[derive(Debug, Default)]
pub struct Descriptors<'a> {
    /// Its logs: written, nothing else.
    pub write_only: Vec<BorrowedFd<'a>>,
    /// Its sockets: the IPC socketpairs it talks on and, for the transport
    /// role, the stream listeners.
    pub read_write: Vec<BorrowedFd<'a>>,
    /// The role holds a connectionless socket (a UDP/QUIC listener).
    /// FreeBSD's capability mode forbids the `sendto` to an arbitrary
    /// address that such a server needs on every reply, so the FreeBSD
    /// sandbox then limits descriptor rights but does not enter capability
    /// mode. It has no effect elsewhere.
    pub datagram: bool,
}

/// How completely a role is confined, as the role itself observed after
/// [`restrict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The platform mechanism engaged and the role verified it.
    Full,
    /// A weaker confinement only; [`Status::partial`] names why.
    Partial,
    /// The role runs unconfined.
    None,
}

impl Mode {
    /// The name in a status report: `full`, `partial` or `none`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Mode::Full => MODE_FULL,
            Mode::Partial => MODE_PARTIAL,
            Mode::None => MODE_NONE,
        }
    }
}

/// [`Mode::Full`]'s name.
pub const MODE_FULL: &str = "full";
/// [`Mode::Partial`]'s name.
pub const MODE_PARTIAL: &str = "partial";
/// [`Mode::None`]'s name.
pub const MODE_NONE: &str = "none";

/// FreeBSD's mechanism.
pub const MECHANISM_CAPSICUM: &str = "capsicum";
/// Linux's mechanism.
pub const MECHANISM_LANDLOCK: &str = "landlock";
/// No mechanism.
pub const MECHANISM_NONE: &str = "none";

/// A datagram (UDP/QUIC) listener keeps the FreeBSD transport out of
/// capability mode; only descriptor rights are limited.
pub const PARTIAL_QUIC: &str = "quic";
/// The Linux kernel offers no Landlock, so only `no_new_privs` and
/// `RLIMIT_FSIZE` apply.
pub const PARTIAL_NO_LANDLOCK: &str = "no-landlock";
/// Every partial code a role may report. The operator acknowledges one as
/// `<role>-<code>` in the server config (`sandbox_allow_partial`).
pub const PARTIAL_CODES: [&str; 2] = [PARTIAL_QUIC, PARTIAL_NO_LANDLOCK];

/// A role's own report of its confinement after [`restrict`], verified
/// where the platform allows it by querying the kernel (`cap_getmode`; the
/// Landlock ABI and `no_new_privs`) and by a probe open of `/` that must be
/// refused, not inferred from [`restrict`] having returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The mechanism's name.
    pub mechanism: String,
    /// How complete the confinement is.
    pub mode: Mode,
    /// A human-readable detail for the log.
    pub reason: String,
    /// The code for [`Mode::Partial`], empty otherwise.
    pub partial: String,
}

impl Status {
    fn new(mechanism: &str, mode: Mode, reason: impl Into<String>, partial: &str) -> Status {
        Status {
            mechanism: mechanism.to_string(),
            mode,
            reason: reason.into(),
            partial: partial.to_string(),
        }
    }
}

/// Why a mechanism that is present failed to engage.
#[derive(Debug, thiserror::Error)]
#[error("sandbox: {role}: {what}")]
pub struct Error {
    role: String,
    what: String,
}

// Unused where the platform has no mechanism (macOS).
#[cfg_attr(not(any(target_os = "freebsd", target_os = "linux")), allow(dead_code))]
fn fail(role: &str, what: impl std::fmt::Display) -> Error {
    Error {
        role: role.to_string(),
        what: what.to_string(),
    }
}

/// Opened after confinement to verify that no path is reachable any more.
pub const PROBE_PATH: &str = "/";

/// Whether opening [`PROBE_PATH`] is refused, as it must be once the
/// filesystem is out of reach.
#[must_use]
pub fn probe_denied() -> bool {
    std::fs::File::open(PROBE_PATH).is_err()
}

/// Confines the calling process for `role` and returns the confinement it
/// then observes. A mechanism that may be unavailable (Landlock on an old
/// kernel) is reported as [`Mode::Partial`] and a platform without one as
/// [`Mode::None`]; neither is an error here, the broker's sandbox policy
/// decides. A mechanism that is present but fails to engage is an error,
/// because the role expected to be confined. `role` and `log` are for the
/// log lines only.
///
/// # Errors
///
/// Returns an [`Error`] if the mechanism fails to engage.
pub fn restrict(role: &str, d: &Descriptors<'_>, log: &Logger) -> Result<Status, Error> {
    if std::env::var_os(ENV_DISABLE).is_some_and(|v| v == "1") {
        log.warn(
            "sandbox disabled by environment",
            &[("role", &role), ("env", &ENV_DISABLE)],
        );
        return Ok(Status::new(
            MECHANISM_NONE,
            Mode::None,
            format!("disabled by {ENV_DISABLE}=1"),
            "",
        ));
    }
    let st = platform::restrict(role, d)?;
    match st.mode {
        Mode::Full => log.info(
            "sandbox engaged",
            &[
                ("role", &role),
                ("mechanism", &st.mechanism),
                ("detail", &st.reason),
            ],
        ),
        Mode::Partial => log.warn(
            "sandbox partial",
            &[
                ("role", &role),
                ("mechanism", &st.mechanism),
                ("partial", &st.partial),
                ("reason", &st.reason),
            ],
        ),
        Mode::None => log.warn(
            "sandbox not engaged; role runs unconfined",
            &[("role", &role), ("reason", &st.reason)],
        ),
    }
    Ok(st)
}

#[cfg(target_os = "freebsd")]
mod platform {
    use super::{Descriptors, Error, MECHANISM_CAPSICUM, Mode, PARTIAL_QUIC, Status, fail};
    use crate::sys::capsicum;

    /// The rights a kept socket needs: the aggregate client and server
    /// socket rights plus send and receive, `poll` events, and `fstat` and
    /// `fcntl`. No filesystem rights (lookup, create, open at), so the
    /// descriptor cannot reach the tree.
    const SOCKET_RIGHTS: [u64; 19] = [
        libc::CAP_READ,
        libc::CAP_WRITE,
        libc::CAP_RECV,
        libc::CAP_SEND,
        libc::CAP_EVENT,
        libc::CAP_FSTAT,
        libc::CAP_FCNTL,
        libc::CAP_SHUTDOWN,
        libc::CAP_GETSOCKOPT,
        libc::CAP_SETSOCKOPT,
        libc::CAP_GETPEERNAME,
        libc::CAP_GETSOCKNAME,
        libc::CAP_ACCEPT,
        libc::CAP_CONNECT,
        libc::CAP_BIND,
        libc::CAP_LISTEN,
        libc::CAP_PEELOFF,
        libc::CAP_SOCK_CLIENT,
        libc::CAP_SOCK_SERVER,
    ];

    /// A log descriptor's: append bytes, and `fstat`, nothing else.
    const WRITE_RIGHTS: [u64; 2] = [libc::CAP_WRITE, libc::CAP_FSTAT];

    /// Limits each kept descriptor's rights and enters capability mode,
    /// after which no path can be opened, then verifies it.
    pub(super) fn restrict(role: &str, d: &Descriptors<'_>) -> Result<Status, Error> {
        for fd in &d.write_only {
            capsicum::limit(*fd, &WRITE_RIGHTS)
                .map_err(|e| fail(role, format!("log rights: {e}")))?;
        }
        for fd in &d.read_write {
            capsicum::limit(*fd, &SOCKET_RIGHTS)
                .map_err(|e| fail(role, format!("socket rights: {e}")))?;
        }
        if d.datagram {
            // A UDP/QUIC listener replies with sendto to each client's
            // address; capability mode forbids that, so the rights above
            // are the inner layer and the operator's containment the rest.
            return Ok(Status::new(
                MECHANISM_CAPSICUM,
                Mode::Partial,
                "no capability mode for a datagram (UDP/QUIC) listener; descriptor rights limited",
                PARTIAL_QUIC,
            ));
        }
        capsicum::enter().map_err(|e| fail(role, format!("cap_enter: {e}")))?;
        verify(role)
    }

    /// Asks the kernel whether the process is in capability mode and
    /// checks that a path open is refused. `cap_enter` having succeeded
    /// and the kernel disagreeing is an error, not a degraded mode.
    fn verify(role: &str) -> Result<Status, Error> {
        let in_mode =
            capsicum::in_capability_mode().map_err(|e| fail(role, format!("cap_getmode: {e}")))?;
        if !in_mode {
            return Err(fail(
                role,
                "cap_getmode reports no capability mode after cap_enter",
            ));
        }
        if !super::probe_denied() {
            return Err(fail(
                role,
                format!("open {} succeeded in capability mode", super::PROBE_PATH),
            ));
        }
        Ok(Status::new(
            MECHANISM_CAPSICUM,
            Mode::Full,
            "cap_getmode=1; path open refused",
            "",
        ))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{Descriptors, Error, MECHANISM_LANDLOCK, Mode, PARTIAL_NO_LANDLOCK, Status, fail};
    use crate::sys::linux;

    /// Every filesystem access right of Landlock ABI 1 (execute, write and
    /// read files, read directories, remove and make every kind of
    /// entry): handled and allowed nowhere, so no path is reachable.
    const ACCESS_FS_V1: u64 = (1 << 13) - 1;

    /// Removes the ability to gain privilege, forbids writing to regular
    /// files with the file-size limit, and restricts the filesystem to
    /// nothing with Landlock. Already-open descriptors keep working:
    /// Landlock is path-based and `RLIMIT_FSIZE` does not apply to sockets
    /// or pipes. `RLIMIT_NPROC` is left alone: it counts threads per user
    /// on Linux.
    pub(super) fn restrict(role: &str, _d: &Descriptors<'_>) -> Result<Status, Error> {
        linux::set_no_new_privs().map_err(|e| fail(role, format!("no_new_privs: {e}")))?;
        linux::forbid_file_writes().map_err(|e| fail(role, format!("RLIMIT_FSIZE: {e}")))?;
        // Best effort, as go-landlock's: a kernel without Landlock confines
        // nothing here, which verify reports as partial.
        if linux::landlock_abi().is_ok_and(|abi| abi >= 1) {
            linux::landlock_deny_all(ACCESS_FS_V1)
                .map_err(|e| fail(role, format!("landlock: {e}")))?;
        }
        verify(role)
    }

    /// Reads `no_new_privs` back, asks the kernel for its Landlock ABI and
    /// checks that a path open is refused. Linux has no call that reports
    /// whether the calling process is inside a Landlock domain, so the
    /// probe is the proof that the domain is enforced.
    fn verify(role: &str) -> Result<Status, Error> {
        let nnp =
            linux::no_new_privs().map_err(|e| fail(role, format!("PR_GET_NO_NEW_PRIVS: {e}")))?;
        if nnp != 1 {
            return Err(fail(
                role,
                format!("no_new_privs is {nnp} after setting it"),
            ));
        }
        let abi = match linux::landlock_abi() {
            Ok(abi) if abi >= 1 => abi,
            other => {
                let why = match other {
                    Ok(abi) => format!("ABI {abi}"),
                    Err(e) => e.to_string(),
                };
                return Ok(Status::new(
                    MECHANISM_LANDLOCK,
                    Mode::Partial,
                    format!(
                        "kernel offers no Landlock ({why}); no_new_privs and RLIMIT_FSIZE=0 only"
                    ),
                    PARTIAL_NO_LANDLOCK,
                ));
            }
        };
        if !super::probe_denied() {
            return Ok(Status::new(
                MECHANISM_LANDLOCK,
                Mode::Partial,
                format!(
                    "Landlock ABI {abi} present but open {} succeeded; no_new_privs and RLIMIT_FSIZE=0 only",
                    super::PROBE_PATH
                ),
                PARTIAL_NO_LANDLOCK,
            ));
        }
        Ok(Status::new(
            MECHANISM_LANDLOCK,
            Mode::Full,
            format!(
                "Landlock ABI {abi} enforced (path open refused); no_new_privs=1; RLIMIT_FSIZE=0"
            ),
            "",
        ))
    }
}

#[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
mod platform {
    use super::{Descriptors, Error, MECHANISM_NONE, Mode, Status};

    /// No mechanism on this platform (macOS and the rest): the role runs
    /// unconfined, and the operator's outer containment is the only layer.
    /// The broker refuses to run on that unless `sandbox = "best-effort"`.
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn restrict(_role: &str, _d: &Descriptors<'_>) -> Result<Status, Error> {
        Ok(Status::new(
            MECHANISM_NONE,
            Mode::None,
            format!("no sandbox mechanism on {}", std::env::consts::OS),
            "",
        ))
    }
}

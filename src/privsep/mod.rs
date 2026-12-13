//! The server's privilege separation (PLAN section 4, D3), as
//! noiseshell_go's `privsep`. The server is four roles:
//!
//! ```text
//! broker     noiseshd itself: parses the config, opens the sockets and the
//!            key file, decides authorization, spawns the others
//! key        holds the static private key; answers DH/decapsulate only
//! transport  owns the listening sockets; runs the transport and every
//!            Noise handshake; relays ciphertext afterwards
//! session    one per connection, uid = the user; decrypts, runs channels,
//!            execs the shell
//! ```
//!
//! One binary re-executes itself with a hidden `--role key|transport|
//! session` for each child, each a separate process with its own address
//! space, started with `setsid`, the account's credential for a session
//! run by a root broker, death with the broker where the system has a
//! parent-death signal, and an endowment of descriptors. The roles talk
//! over socketpairs with the typed, once-only monitor protocol of [`ipc`]
//! and the messages of [`proto`]; a session's cipher material comes from
//! the transport over their socketpair, never through the broker, and the
//! ciphertext then flows through [`relay`]. The key and transport roles
//! confine themselves ([`crate::sandbox`]) and report it; the broker holds
//! the reports to the configured [`SandboxPolicy`].

pub mod ipc;
pub mod key;
pub mod proto;
pub mod relay;
pub mod session;
pub mod supervisor;
pub mod transport;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{self, SANDBOX_BEST_EFFORT, SANDBOX_REQUIRED};
use crate::log::{Level, Logger};
use crate::sandbox::{self, MODE_FULL, MODE_NONE, MODE_PARTIAL};
use proto::SandboxStatus;

/// The key role's name on `--role`.
pub const ROLE_KEY: &str = "key";
/// The transport role's name.
pub const ROLE_TRANSPORT: &str = "transport";
/// The session role's name.
pub const ROLE_SESSION: &str = "session";
/// Every role name.
pub const ROLES: [&str; 3] = [ROLE_KEY, ROLE_TRANSPORT, ROLE_SESSION];

/// The hidden flag that selects a role on re-exec.
pub const FLAG_ROLE: &str = "role";
/// The flag that runs every role in one process (development).
pub const FLAG_NO_PRIVSEP: &str = "no-privsep";
/// The hidden flag that lists a role's endowment: the descriptor numbers
/// it inherited, in the order of the role's `FD_*` indices.
pub const FLAG_ENDOWMENT: &str = "endowment";
/// A session role's account (hidden flag).
pub const FLAG_USER: &str = "user";
/// A session role's home directory (hidden flag).
pub const FLAG_HOME: &str = "home";
/// A session role's shell (hidden flag).
pub const FLAG_SHELL: &str = "shell";
/// A session role's env request allowlist, one name per flag (hidden).
pub const FLAG_ACCEPT_ENV: &str = "accept-env";
/// A session role's resolved file mode root (hidden flag).
pub const FLAG_FILE_ROOT: &str = "file-root";
/// A session role's `[file] read_only` (hidden flag).
pub const FLAG_FILE_READ_ONLY: &str = "file-read-only";
/// A session role's `[file] allow`, one operation per flag (hidden).
pub const FLAG_FILE_ALLOW: &str = "file-allow";
/// A session role's `[file] deny`, one operation per flag (hidden).
pub const FLAG_FILE_DENY: &str = "file-deny";
/// A session role may serve `direct_tcp` (hidden flag; absent is no).
pub const FLAG_FORWARD_LOCAL: &str = "forward-local";
/// A session role may serve `tcpip_forward` (hidden flag).
pub const FLAG_FORWARD_REMOTE: &str = "forward-remote";
/// A session role's remote forwards may bind other than loopback
/// (hidden flag).
pub const FLAG_FORWARD_GATEWAY: &str = "forward-gateway-ports";

/// The key role's endowment: its log ...
pub const FD_KEY_LOG: usize = 0;
/// ... the host key file ...
pub const FD_KEY_HOST_KEY: usize = 1;
/// ... its socket to the transport ...
pub const FD_KEY_IPC: usize = 2;
/// ... and its socket to the broker, which carries its one
/// [`SandboxStatus`] and is then closed.
pub const FD_KEY_STATUS: usize = 3;
/// The transport role's endowment: its log ...
pub const FD_TRANSPORT_LOG: usize = 0;
/// ... its socket to the broker ...
pub const FD_TRANSPORT_BROKER_IPC: usize = 1;
/// ... its socket to the key ...
pub const FD_TRANSPORT_KEY_IPC: usize = 2;
/// ... and the first listener socket; the rest follow in order.
pub const FD_TRANSPORT_LISTENER0: usize = 3;
/// The session role's endowment: its log ...
pub const FD_SESSION_LOG: usize = 0;
/// ... and its socketpair to the transport.
pub const FD_SESSION_PAIR: usize = 1;

/// The pause after a transient accept error.
pub const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// How long shutdown waits for connections to end.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// How long the broker waits, after its transport socket closes, for the
/// role that closed it to exit so that it can be named.
pub const ROLE_EXIT_GRACE: Duration = Duration::from_secs(2);

/// The roles that confine themselves and report a [`SandboxStatus`] to
/// the broker. The session role runs the user's programs with the user's
/// authority and is not sandboxed.
pub const SANDBOXED_ROLES: [&str; 2] = [ROLE_KEY, ROLE_TRANSPORT];

/// Why the privilege-separated server could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The sandbox policy is not met.
    #[error("privsep: sandbox policy: {0}")]
    Sandbox(String),
    /// A role process ended while the daemon ran; every role exit is
    /// fatal.
    #[error("privsep: role exited: {role} role exited: {how}")]
    RoleExited {
        /// The role.
        role: &'static str,
        /// How it ended, as Go words it: `exit status 1`, `signal: killed`.
        how: String,
    },
    /// The broker socket closed with no role exit seen.
    #[error("privsep: broker connection closed")]
    BrokerClosed,
    /// A role started without the descriptors it needs.
    #[error(
        "privsep: {0} role started without its endowment (run through the broker, not directly)"
    )]
    Endowment(&'static str),
    /// A listener's protocol needs another key scheme than the host key.
    #[error(
        "privsep: host key scheme does not match the listener's protocol: key is {key}, protocol {name:?} needs {needs}"
    )]
    SchemeMismatch {
        /// The host key's scheme.
        key: String,
        /// The protocol's name.
        name: String,
        /// The scheme it needs.
        needs: String,
    },
    /// The host key could not be used.
    #[error("privsep: host key {path}: {message} (host keys must have an empty passphrase)")]
    HostKey {
        /// The key file.
        path: String,
        /// What failed.
        message: String,
    },
    /// A listener could not be opened.
    #[error("privsep: bind {transport} {address}: {source}")]
    Bind {
        /// The transport name.
        transport: String,
        /// The configured address.
        address: String,
        /// The transport's error.
        source: crate::transport::Error,
    },
    /// A role could not be started.
    #[error("privsep: spawn {role}: {source}")]
    Spawn {
        /// The role.
        role: &'static str,
        /// The system's error.
        source: io::Error,
    },
    /// The role protocol failed.
    #[error(transparent)]
    Ipc(#[from] ipc::Error),
    /// The role could not confine itself.
    #[error(transparent)]
    Confine(#[from] sandbox::Error),
    /// A configuration file could not be used.
    #[error(transparent)]
    Config(#[from] config::Error),
    /// A protocol instance is invalid.
    #[error(transparent)]
    Protocol(#[from] crate::protocol::Error),
    /// A transport failed.
    #[error(transparent)]
    Transport(#[from] crate::transport::Error),
    /// The connection layer failed.
    #[error(transparent)]
    Conn(#[from] crate::conn::Error),
    /// The handshake layer failed.
    #[error(transparent)]
    Noise(#[from] crate::noise::Error),
    /// The system failed.
    #[error("privsep: {0}")]
    Io(#[from] io::Error),
}

/// The token an operator lists in `sandbox_allow_partial` to accept a
/// role's partial confinement: `<role>-<code>`, such as `transport-quic`.
#[must_use]
pub fn partial_ack(role: &str, code: &str) -> String {
    format!("{role}-{code}")
}

/// The broker's reading of the `sandbox` and `sandbox_allow_partial`
/// keys.
#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    required: bool,
    allow: BTreeSet<String>,
}

impl SandboxPolicy {
    /// Validates the keys: an acknowledgement must name a sandboxed role
    /// and a known partial code, so that a typo is a startup error rather
    /// than a silent refusal later.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`] for an unknown acknowledgement.
    pub fn new(cfg: &config::Server) -> Result<SandboxPolicy, Error> {
        let known: Vec<String> = SANDBOXED_ROLES
            .iter()
            .flat_map(|r| sandbox::PARTIAL_CODES.iter().map(|c| partial_ack(r, c)))
            .collect();
        let mut allow = BTreeSet::new();
        for a in &cfg.sandbox_allow_partial {
            if !known.contains(a) {
                return Err(Error::Sandbox(format!(
                    "sandbox_allow_partial entry {a:?} is not one of {known:?}"
                )));
            }
            allow.insert(a.clone());
        }
        Ok(SandboxPolicy {
            required: cfg.sandbox != SANDBOX_BEST_EFFORT,
            allow,
        })
    }

    /// Applies the policy to one role's report, logging it at Info (Warn
    /// when it is less than full).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`], under `required`, for `none` and for an
    /// unacknowledged `partial`.
    pub fn check(&self, st: &SandboxStatus, log: &Logger) -> Result<(), Error> {
        let attrs: [(&str, &dyn std::fmt::Display); 4] = [
            ("role", &st.role),
            ("mechanism", &st.mechanism),
            ("mode", &st.mode),
            ("reason", &st.reason),
        ];
        match st.mode.as_str() {
            MODE_FULL => {
                log.info("sandbox status", &attrs);
                Ok(())
            }
            MODE_PARTIAL => {
                let ack = partial_ack(&st.role, &st.partial);
                let acknowledged = self.allow.contains(&ack);
                if !self.required || acknowledged {
                    let mut with = attrs.to_vec();
                    with.push(("acknowledged", &acknowledged));
                    log.warn("sandbox status", &with);
                    return Ok(());
                }
                log.error("sandbox status", &attrs);
                Err(Error::Sandbox(format!(
                    "the {} role is only partially confined ({}); acknowledge it with \
                     sandbox_allow_partial = [{ack:?}] or set sandbox = {SANDBOX_BEST_EFFORT:?}",
                    st.role, st.reason
                )))
            }
            MODE_NONE => {
                if !self.required {
                    log.warn("sandbox status", &attrs);
                    return Ok(());
                }
                log.error("sandbox status", &attrs);
                Err(Error::Sandbox(format!(
                    "the {} role is not confined ({}); refusing with sandbox = \
                     {SANDBOX_REQUIRED:?} (set sandbox = {SANDBOX_BEST_EFFORT:?} to run unconfined)",
                    st.role, st.reason
                )))
            }
            other => Err(Error::Sandbox(format!(
                "the {} role reported unknown mode {other:?}",
                st.role
            ))),
        }
    }
}

/// Refuses, under `sandbox = "required"`, the two ways of running
/// unconfined on purpose: the [`sandbox::ENV_DISABLE`] diagnostic switch
/// and `--no-privsep` (every role in the unsandboxed broker). Both need
/// `sandbox = "best-effort"`.
///
/// # Errors
///
/// Returns [`Error::Sandbox`].
pub fn check_sandbox_startup(
    cfg: &config::Server,
    no_privsep: bool,
    log: &Logger,
) -> Result<(), Error> {
    let disabled = std::env::var_os(sandbox::ENV_DISABLE).is_some_and(|v| v == "1");
    if cfg.sandbox == SANDBOX_BEST_EFFORT {
        if disabled || no_privsep {
            log.warn(
                "sandbox = best-effort: roles run unconfined",
                &[("env", &sandbox::ENV_DISABLE), ("no_privsep", &no_privsep)],
            );
        }
        return Ok(());
    }
    if disabled {
        return Err(Error::Sandbox(format!(
            "{}=1 with sandbox = {SANDBOX_REQUIRED:?}; set sandbox = {SANDBOX_BEST_EFFORT:?} \
             in the server config to run unconfined",
            sandbox::ENV_DISABLE
        )));
    }
    if no_privsep {
        return Err(Error::Sandbox(format!(
            "--{FLAG_NO_PRIVSEP} runs every role unconfined, refused with sandbox = \
             {SANDBOX_REQUIRED:?}; set sandbox = {SANDBOX_BEST_EFFORT:?} in the server config"
        )));
    }
    Ok(())
}

/// A role's report from its sandbox status.
#[must_use]
pub fn status_of(role: &str, st: &sandbox::Status) -> SandboxStatus {
    SandboxStatus {
        role: role.to_string(),
        mechanism: st.mechanism.clone(),
        mode: st.mode.name().to_string(),
        reason: st.reason.clone(),
        partial: st.partial.clone(),
    }
}

/// Takes ownership of a role's endowment: the descriptor numbers listed on
/// its command line, each made close-on-exec.
///
/// # Errors
///
/// Returns [`Error::Endowment`] unless there are at least `need` open
/// descriptors.
pub fn take_endowment(
    role: &'static str,
    numbers: &[i32],
    need: usize,
) -> Result<Vec<OwnedFd>, Error> {
    if numbers.len() < need {
        return Err(Error::Endowment(role));
    }
    numbers
        .iter()
        .map(|n| crate::sys::take_inherited(*n).map_err(|_| Error::Endowment(role)))
        .collect()
}

/// A role's log descriptor, shared by its logger and its sandbox.
#[derive(Debug, Clone)]
pub struct RoleLog {
    file: Arc<File>,
}

struct LogSink(Arc<File>);

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

impl RoleLog {
    /// Wraps the role's inherited log descriptor.
    #[must_use]
    pub fn new(fd: OwnedFd) -> RoleLog {
        RoleLog {
            file: Arc::new(File::from(fd)),
        }
    }

    /// A logger writing to it, at Debug with `verbose`, else Info.
    #[must_use]
    pub fn logger(&self, verbose: bool) -> Logger {
        let level = if verbose { Level::Debug } else { Level::Info };
        Logger::new(level, Box::new(LogSink(Arc::clone(&self.file))))
    }

    /// The descriptor, for the sandbox to limit its rights.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// How a role process ended, in Go's words: `exit status 0`, `signal:
/// killed`.
#[must_use]
pub fn exit_description(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        return format!("exit status {code}");
    }
    match status.signal() {
        Some(libc::SIGKILL) => "signal: killed".to_string(),
        Some(libc::SIGTERM) => "signal: terminated".to_string(),
        Some(libc::SIGINT) => "signal: interrupt".to_string(),
        Some(libc::SIGABRT) => "signal: aborted".to_string(),
        Some(libc::SIGSEGV) => "signal: segmentation fault".to_string(),
        Some(n) => format!("signal: {n}"),
        None => "unknown status".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(role: &str, mode: &str, partial: &str) -> SandboxStatus {
        SandboxStatus {
            role: role.to_string(),
            mechanism: "capsicum".to_string(),
            mode: mode.to_string(),
            reason: "test".to_string(),
            partial: partial.to_string(),
        }
    }

    fn cfg(sandbox: &str, allow: &[&str]) -> config::Server {
        config::Server {
            sandbox: sandbox.to_string(),
            sandbox_allow_partial: allow.iter().map(ToString::to_string).collect(),
            ..config::Server::default()
        }
    }

    #[test]
    fn required_refuses_none_and_unacknowledged_partial() {
        let log = Logger::discard();
        let p = SandboxPolicy::new(&cfg(SANDBOX_REQUIRED, &[])).unwrap();
        assert!(p.check(&status("key", MODE_FULL, ""), &log).is_ok());
        let e = p
            .check(&status("transport", MODE_PARTIAL, "quic"), &log)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(r#"sandbox_allow_partial = ["transport-quic"]"#),
            "{e}"
        );
        let e = p
            .check(&status("key", MODE_NONE, ""), &log)
            .unwrap_err()
            .to_string();
        assert!(e.contains("best-effort"), "{e}");
        assert!(p.check(&status("key", "odd", ""), &log).is_err());
        let p = SandboxPolicy::new(&cfg(SANDBOX_REQUIRED, &["transport-quic"])).unwrap();
        assert!(
            p.check(&status("transport", MODE_PARTIAL, "quic"), &log)
                .is_ok()
        );
        assert!(p.check(&status("key", MODE_PARTIAL, "quic"), &log).is_err());
    }

    #[test]
    fn best_effort_runs_regardless() {
        let log = Logger::discard();
        let p = SandboxPolicy::new(&cfg(SANDBOX_BEST_EFFORT, &[])).unwrap();
        assert!(p.check(&status("key", MODE_NONE, ""), &log).is_ok());
        assert!(
            p.check(&status("transport", MODE_PARTIAL, "no-landlock"), &log)
                .is_ok()
        );
        assert!(check_sandbox_startup(&cfg(SANDBOX_BEST_EFFORT, &[]), true, &log).is_ok());
    }

    #[test]
    fn a_typo_in_the_acknowledgements_is_a_startup_error() {
        let e = SandboxPolicy::new(&cfg(SANDBOX_REQUIRED, &["transport-qiuc"]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("key-quic") && e.contains("transport-no-landlock"),
            "{e}"
        );
        let e = check_sandbox_startup(&cfg(SANDBOX_REQUIRED, &[]), true, &Logger::discard())
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("--no-privsep") && e.contains("best-effort"),
            "{e}"
        );
    }

    #[test]
    fn exits_are_worded_as_go_words_them() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            exit_description(std::process::ExitStatus::from_raw(9)),
            "signal: killed"
        );
        assert_eq!(
            exit_description(std::process::ExitStatus::from_raw(1 << 8)),
            "exit status 1"
        );
    }
}

//! The `session` channel (spec section 5.1), as noiseshell_go's `session`:
//! [`serve`] runs a command for a peer (exec or shell, pipes or a pty, env,
//! signals, the exit report) and [`run`] asks a peer to run one and waits
//! for its exit status. Both drive the state machines of
//! [`crate::sessionfsm`].

mod client;
mod echo;
mod fdio;
mod predict;
mod server;
mod spawn;

use std::time::Duration;

pub use client::{Request, Roam, Stdio, run};
pub use fdio::Blocking;
pub use predict::{PING_INTERVAL, PORT_HOP_INTERVAL};
pub use server::{ServerOptions, serve};

use crate::mux;

/// Runs commands when neither the configured shell nor `$SHELL` is set.
pub const DEFAULT_SHELL: &str = "/bin/sh";
/// Makes the shell run one command string.
pub const SHELL_COMMAND_FLAG: &str = "-c";
/// How long after SIGHUP a command gets before SIGKILL when the client
/// closes the channel first; also how long the server waits for the
/// client to answer the exit report.
pub const HANGUP_GRACE: Duration = Duration::from_secs(1);
/// How long after the command exits the server waits for its output to
/// end: a background descendant can hold the pipes open indefinitely.
pub const OUTPUT_DRAIN_GRACE: Duration = Duration::from_secs(1);
/// After the drain grace, output is still taken until it pauses this long.
pub const OUTPUT_IDLE: Duration = Duration::from_millis(100);
/// The exit code when the channel ended without an exit status (ssh's).
pub const EXIT_NO_STATUS: i32 = 255;
/// Plus the signal number, the exit code of a command killed by a signal.
pub const EXIT_SIGNAL_BASE: i32 = 128;
/// The child's `PATH` when the server has none.
pub const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// How long the client waits for the peer to answer an open or a request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Why a session could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The peer refused a request the session needs (`pty`, `exec`,
    /// `shell`).
    #[error("session: remote refused to start the command: {0}")]
    Refused(String),
    /// The channel ended without `exit_status` or `exit_signal`.
    #[error("session: connection closed before the remote reported an exit status")]
    NoExitStatus,
    /// The caller gave up.
    #[error("session: cancelled")]
    Cancelled,
    /// The channel failed.
    #[error(transparent)]
    Mux(#[from] mux::Error),
    /// Starting or talking to the command failed.
    #[error("session: {0}")]
    Io(#[from] std::io::Error),
}

/// Signal names without the `SIG` prefix, as RFC 4254 spells them, and
/// their numbers on this platform.
const SIGNALS: &[(&str, i32)] = &[
    ("ABRT", libc::SIGABRT),
    ("ALRM", libc::SIGALRM),
    ("BUS", libc::SIGBUS),
    ("CHLD", libc::SIGCHLD),
    ("CONT", libc::SIGCONT),
    ("FPE", libc::SIGFPE),
    ("HUP", libc::SIGHUP),
    ("ILL", libc::SIGILL),
    ("INT", libc::SIGINT),
    ("IO", libc::SIGIO),
    ("KILL", libc::SIGKILL),
    ("PIPE", libc::SIGPIPE),
    ("PROF", libc::SIGPROF),
    ("QUIT", libc::SIGQUIT),
    ("SEGV", libc::SIGSEGV),
    ("STOP", libc::SIGSTOP),
    ("SYS", libc::SIGSYS),
    ("TERM", libc::SIGTERM),
    ("TRAP", libc::SIGTRAP),
    ("TSTP", libc::SIGTSTP),
    ("TTIN", libc::SIGTTIN),
    ("TTOU", libc::SIGTTOU),
    ("URG", libc::SIGURG),
    ("USR1", libc::SIGUSR1),
    ("USR2", libc::SIGUSR2),
    ("VTALRM", libc::SIGVTALRM),
    ("WINCH", libc::SIGWINCH),
    ("XCPU", libc::SIGXCPU),
    ("XFSZ", libc::SIGXFSZ),
];

/// The number of a signal named without `SIG`.
#[must_use]
pub fn signal_number(name: &str) -> Option<i32> {
    SIGNALS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

/// The wire name of a signal number; unknown ones as `SIG<number>`'s
/// number in decimal, which no peer will match.
#[must_use]
pub fn signal_name(number: i32) -> String {
    SIGNALS
        .iter()
        .find(|(_, s)| *s == number)
        .map_or_else(|| number.to_string(), |(n, _)| (*n).to_string())
}

/// The local exit code for a remote exit: the status, or
/// [`EXIT_SIGNAL_BASE`] plus the signal number.
#[must_use]
pub fn exit_code(exit: &crate::sessionfsm::Exit) -> i32 {
    if exit.signal.is_empty() {
        i32::try_from(exit.status).unwrap_or(i32::MAX)
    } else {
        EXIT_SIGNAL_BASE + signal_number(&exit.signal).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_by_name_and_number() {
        assert_eq!(signal_number("TERM"), Some(libc::SIGTERM));
        assert_eq!(signal_name(libc::SIGKILL), "KILL");
        assert_eq!(signal_number("SIGTERM"), None, "no SIG prefix on the wire");
        let killed = crate::sessionfsm::Exit {
            signal: "TERM".into(),
            ..Default::default()
        };
        assert_eq!(exit_code(&killed), 128 + libc::SIGTERM);
        let status = crate::sessionfsm::Exit {
            status: 3,
            ..Default::default()
        };
        assert_eq!(exit_code(&status), 3);
    }
}

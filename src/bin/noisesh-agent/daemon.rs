//! Running the agent: in the foreground (`-D`), daemonised as ssh-agent
//! does (no arguments), and stopping it (`-k`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use noisesh::agent::client::{self, Client};
use noisesh::agent::confirm::{self, Confirmer};
use noisesh::agent::server::{Log, Server};
use noisesh::agent::store::{Store, StoreConfig};
use noisesh::agent::{ENV_AGENT_PID, ENV_AUTH_SOCK};
use noisesh::sys::{self, StopSignals};

use crate::Failure;

/// How long the parent waits for the daemonised child to report that its
/// socket is listening.
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(10);
/// The child's success report; anything else is its error.
const READY_OK: &str = "ok";
/// A csh-family `$SHELL` ends in this, as ssh-agent decides.
const CSH_SUFFIX: &str = "csh";

/// The syntax of the printed commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Sh,
    Csh,
}

/// `-c`, `-s`, or else csh when `$SHELL` ends in csh (ssh-agent's rule).
pub fn pick_shell(csh: bool, sh: bool, env_shell: &str) -> Result<ShellKind, Failure> {
    match (csh, sh) {
        (true, true) => Err(Failure::msg("-c and -s are exclusive")),
        (true, false) => Ok(ShellKind::Csh),
        (false, true) => Ok(ShellKind::Sh),
        (false, false) if env_shell.ends_with(CSH_SUFFIX) => Ok(ShellKind::Csh),
        (false, false) => Ok(ShellKind::Sh),
    }
}

/// The commands that point the shell at the agent.
pub fn write_env(w: &mut impl Write, shell: ShellKind, sock: &str, pid: u32) -> io::Result<()> {
    let q = sh_quote(sock);
    match shell {
        ShellKind::Csh => {
            writeln!(w, "setenv {ENV_AUTH_SOCK} {q};")?;
            writeln!(w, "setenv {ENV_AGENT_PID} {pid};")?;
        }
        ShellKind::Sh => {
            writeln!(w, "{ENV_AUTH_SOCK}={q}; export {ENV_AUTH_SOCK};")?;
            writeln!(w, "{ENV_AGENT_PID}={pid}; export {ENV_AGENT_PID};")?;
        }
    }
    writeln!(w, "echo Agent pid {pid};")
}

/// Leaves a plain path as it is and single-quotes anything else, with an
/// embedded quote written as quote, backslash-quote, quote, which sh and
/// csh both accept.
pub fn sh_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Binds the agent socket with a store that prompts on this process's
/// terminal, if it has one.
fn listen() -> Result<Server, Failure> {
    let path = client::socket_path()?;
    let confirmer = confirm::terminal_confirmer().map(|c| Arc::new(c) as Arc<dyn Confirmer>);
    let store = Store::new(confirmer, StoreConfig::default());
    Ok(Server::listen(&path, Arc::new(store), Log::stderr())?)
}

/// `-D`: listens and serves until `SIGINT`, `SIGTERM` or `SIGHUP`, which
/// end it through the server's cleanup (the store wiped, the socket and
/// its lock file removed). The signals are blocked before listening, so
/// one sent the moment the pid is known still ends the agent that way.
/// With `report_ready` (the daemonising parent's child) it starts a new
/// session and reports the outcome of listening on standard output;
/// otherwise it prints the shell commands itself.
pub fn run_foreground(shell: ShellKind, report_ready: bool) -> Result<(), Failure> {
    let signals = StopSignals::block()?;
    let server = if report_ready {
        sys::setsid().map_err(Failure::from).and_then(|()| listen())
    } else {
        listen()
    };
    if report_ready {
        report(&server)?;
    } else if let Ok(server) = &server {
        let path = server.path().to_string_lossy().into_owned();
        // As Go does, a supervisor that stops reading does not stop the
        // agent.
        let _ = write_env(&mut io::stdout().lock(), shell, &path, std::process::id());
    }
    let server = server?;
    let stopper = server.stopper()?;
    thread::Builder::new()
        .name("signals".to_string())
        .spawn(move || {
            if signals.wait().is_ok() {
                stopper.stop();
            }
        })?;
    server.serve()?;
    Ok(())
}

/// Tells the daemonising parent how listening went, then detaches
/// standard output from its pipe.
fn report(server: &Result<Server, Failure>) -> Result<(), Failure> {
    let message = match server {
        Ok(_) => READY_OK.to_string(),
        Err(e) => e.to_string().replace('\n', " "),
    };
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{message}")?;
    stdout.flush()?;
    let dev_null = OpenOptions::new().write(true).open("/dev/null")?;
    sys::redirect_stdout(&dev_null)?;
    Ok(())
}

/// No arguments: starts the agent in the background, as ssh-agent does. It
/// runs this program again with `--foreground --report-ready`, its standard
/// input and error on /dev/null and its working directory at /, waits until
/// the child reports its socket listening (or its error), checks that the
/// socket answers, and prints the shell commands.
pub fn run_daemonise(shell: ShellKind) -> Result<(), Failure> {
    let path = std::path::absolute(client::socket_path()?)?;
    let shown = path.to_string_lossy().into_owned();
    if shown.contains('\n') {
        return Err(Failure::msg(format!(
            "socket path {shown:?} contains a newline"
        )));
    }
    let exe = std::env::current_exe()?;
    let dev_null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let mut child = Command::new(exe)
        .args(["--foreground", "--report-ready"])
        .stdin(Stdio::from(dev_null.try_clone()?))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(dev_null))
        .current_dir("/")
        .env(ENV_AUTH_SOCK, &path)
        .spawn()?;
    let ready = match child.stdout.take() {
        Some(out) => await_ready(&File::from(std::os::fd::OwnedFd::from(out))),
        None => Err(Failure::msg("the agent's standard output is missing")),
    };
    let checked = ready.and_then(|()| {
        Client::dial(&path).map(drop).map_err(|e| {
            Failure::msg(format!(
                "the agent reported ready but {shown} does not answer: {e}"
            ))
        })
    });
    if let Err(e) = checked {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    // The child is not waited for: it outlives this process, in its own
    // session.
    write_env(&mut io::stdout().lock(), shell, &shown, child.id())?;
    Ok(())
}

/// Reads the child's report: [`READY_OK`], or its error text, or end of
/// file if it died first.
fn await_ready(out: &File) -> Result<(), Failure> {
    let deadline = Instant::now() + DAEMON_START_TIMEOUT;
    let mut line = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !sys::poll_readable(&[out.as_fd()], Some(left))?[0] {
            return Err(Failure::msg(format!(
                "the agent did not start within {}s",
                DAEMON_START_TIMEOUT.as_secs()
            )));
        }
        let mut buf = [0; 512];
        let n = match (&*out).read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        line.extend_from_slice(&buf[..n]);
        if line.contains(&b'\n') || line.len() > 4096 {
            break;
        }
    }
    let line = String::from_utf8_lossy(&line);
    let line = line.split('\n').next().unwrap_or_default();
    match line {
        READY_OK => Ok(()),
        "" => Err(Failure::msg("the agent exited before listening")),
        error => Err(Failure::msg(error)),
    }
}

/// `-k`: stops the agent named by `NOISESH_AGENT_PID` (`SIGTERM`), once
/// the kernel confirms it is the agent on the socket, and prints the
/// commands that unset the variables, as `ssh-agent -k` does.
pub fn run_kill(shell: ShellKind) -> Result<(), Failure> {
    let value = std::env::var(ENV_AGENT_PID).unwrap_or_default();
    if value.is_empty() {
        return Err(Failure::msg(format!(
            "{ENV_AGENT_PID} is not set, cannot kill the agent"
        )));
    }
    let pid = value
        .parse::<i32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or_else(|| Failure::msg(format!("{ENV_AGENT_PID}={value:?} is not a process id")))?;
    verify_agent_pid(pid)?;
    sys::terminate(pid).map_err(|e| Failure::msg(format!("kill {pid}: {e}")))?;
    let unset = match shell {
        ShellKind::Sh => "unset",
        ShellKind::Csh => "unsetenv",
    };
    let mut out = io::stdout().lock();
    writeln!(out, "{unset} {ENV_AUTH_SOCK};")?;
    writeln!(out, "{unset} {ENV_AGENT_PID};")?;
    writeln!(out, "echo Agent pid {pid} killed;")?;
    Ok(())
}

/// Checks that `pid` is the process serving the agent socket: the
/// variable outlives the agent, and the pid may since belong to anything.
fn verify_agent_pid(pid: i32) -> Result<(), Failure> {
    let path = client::socket_path()?;
    let shown = Path::new(&path).display();
    let got = client::agent_pid(&path).map_err(|e| {
        Failure::msg(format!(
            "not killing pid {pid}: cannot verify it is the agent on {shown}: {e}"
        ))
    })?;
    if got != pid {
        return Err(Failure::msg(format!(
            "not killing pid {pid}: the agent on {shown} is pid {got}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_commands() {
        let mut sh = Vec::new();
        write_env(&mut sh, ShellKind::Sh, "/run/user/1/noisesh/agent.sock", 42).unwrap();
        assert_eq!(
            String::from_utf8(sh).unwrap(),
            "NOISESH_AUTH_SOCK=/run/user/1/noisesh/agent.sock; export NOISESH_AUTH_SOCK;\n\
             NOISESH_AGENT_PID=42; export NOISESH_AGENT_PID;\n\
             echo Agent pid 42;\n"
        );
        let mut csh = Vec::new();
        write_env(&mut csh, ShellKind::Csh, "/tmp/a b", 7).unwrap();
        assert_eq!(
            String::from_utf8(csh).unwrap(),
            "setenv NOISESH_AUTH_SOCK '/tmp/a b';\nsetenv NOISESH_AGENT_PID 7;\necho Agent pid 7;\n"
        );
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/a/b.sock"), "/a/b.sock");
        assert_eq!(sh_quote(""), "''");
        assert_eq!(sh_quote("it's here"), r"'it'\''s here'");
    }

    #[test]
    fn shells() {
        assert_eq!(
            pick_shell(false, false, "/bin/tcsh").unwrap(),
            ShellKind::Csh
        );
        assert_eq!(pick_shell(false, false, "/bin/sh").unwrap(), ShellKind::Sh);
        assert_eq!(pick_shell(false, true, "/bin/csh").unwrap(), ShellKind::Sh);
        assert_eq!(pick_shell(true, false, "").unwrap(), ShellKind::Csh);
        assert!(pick_shell(true, true, "").is_err());
    }
}

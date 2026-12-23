//! noisesh, the client: an ssh-compatible command line over a Noise or PQ
//! Noise handshake, as noiseshell_go's noisesh (PLAN sections 2 and 5):
//! exec and shell with or without a pty, ssh's stdin/stdout/stderr and
//! half-close rules, exit status propagation, `-o SendEnv`, host keys with
//! StrictHostKeyChecking semantics, identity files with passphrases,
//! connection sharing through the connection master, `-L`, `-R` and `-D`
//! port forwarding, and file mode (`noisesh file`).

mod file;
mod forward;
mod identity;
mod resume;
mod target;
mod tty;

use std::fs::File;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use noisesh::cancel::Cancel;
use noisesh::channel::{Env, TYPE_FILE, Winch};
use noisesh::config::DEFAULT_PORT;
use noisesh::log::Logger;
use noisesh::master::{self, Exit, FileOpener, MasterServer};
use noisesh::mux::{Error as MuxError, Mux};
use noisesh::osc7577;
use noisesh::predict::Mode;
use noisesh::session::{self, Blocking, Stdio};
use noisesh::sshcompat::{self, EXIT_CONNECTION_ERROR, Invocation, OPTION_SEND_ENV};

const NAME: &str = "noisesh";
const USAGE: &str = "noisesh [-46GNnqsTtVv] [-D [bind_address:]port] [-E log_file] [-F configfile] \
[-i identity] [-J destination] [-L [bind_address:]port:host:hostport] [-l login_name] \
[-o option] [-p port] [-R [bind_address:]port:host:hostport] [-W host:port] \
[--predict=adaptive|always|never|experimental] [user@]host [command ...]";
const LONG: &str = "noisesh connects to a noiseshd and runs a shell or a command, with the ssh(1)
flag subset that rsync, git, scp and sftp rely on. Flags are getopt-style:
clustered (-vvT), values attached (-p2222) or detached (-p 2222), parsing
stops at the destination and everything after it is the remote command.
The destination names a [[host]] entry of $XDG_CONFIG_HOME/noisesh/config.toml
or is a literal host[:port]; -p replaces the port. Acted on: -l -p -i -o
SendEnv= -o StrictHostKeyChecking= -T -q -v -G -N -n -F, and -L -R -D for
port forwarding (as ssh; -D is a SOCKS5 listener). Other ssh flags are
accepted and ignored with a warning under -v.

--predict picks predictive local echo on a terminal, as mosh: adaptive
(the default) shows typed characters before the server echoes them when
the round trip is long, always whenever confident, never not at all,
experimental at once.

\"noisesh file\" is file mode (noisesh file --help): a host literally named
\"file\" must be written user@file or file:port.";
/// How long a file channel opened for a thin client may take.
const FILE_OPEN_TIMEOUT: Duration = Duration::from_secs(120);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The file subcommand is dispatched on the first argument alone, so a
    // destination named "file" with a user@ prefix or a port still
    // reaches the shell path.
    let code = if args.first().is_some_and(|a| a == file::NAME) {
        match args.get(1).map(String::as_str) {
            Some("-h" | "--help") => {
                file::help();
                0
            }
            _ => file::main(&args[1..]).unwrap_or_else(|message| {
                eprintln!("{NAME} {}: {message}", file::NAME);
                EXIT_CONNECTION_ERROR
            }),
        }
    } else {
        client(&args).unwrap_or_else(|message| {
            eprintln!("{NAME}: {message}");
            EXIT_CONNECTION_ERROR
        })
    };
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(u8::MAX))
}

fn client(args: &[String]) -> Result<i32, String> {
    if let [first, shell] = args
        && first == "completion"
    {
        return tty::completion(shell).map(|()| 0);
    }
    // Kept out of everything forwarded (OSC 7577 forbids passing it on).
    let resume_token = osc7577::token();
    let inv = sshcompat::parse(args).map_err(|e| e.to_string())?;
    if inv.version {
        println!("{NAME} version {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if inv.help {
        println!("{LONG}\n\nUsage:\n  {USAGE}\n  noisesh {}", file::USE);
        return Ok(0);
    }
    if inv.verbose > 0 {
        for flag in &inv.ignored {
            eprintln!("{NAME}: ignoring unsupported ssh option {flag}");
        }
    }
    if inv.print_config {
        let mut out = io::stdout().lock();
        inv.write_config(&mut out, &noisesh::user::current().name, DEFAULT_PORT)
            .map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if !inv.stdio_forward.is_empty() || !inv.jump_hosts.is_empty() || inv.subsystem {
        return Err("-W, -J and -s: not implemented in this phase".into());
    }
    let forwards = forward::parse(&inv)?;
    let mut t = target::prepare(&inv)?;
    let log = t.log.clone();

    let cancel = Cancel::new();
    tty::cancel_on_signals(&cancel).map_err(|e| e.to_string())?;

    // Terminal and sharing decisions, before anything prompts.
    let stdin_is_tty = !inv.stdin_null && noisesh::term::is_terminal(rustix::stdio::stdin());
    let pty = tty::want_tty(&inv, stdin_is_tty).then(|| tty::pty_request(stdin_is_tty));
    let stdout_is_tty = noisesh::term::is_terminal(rustix::stdio::stdout());
    let resume = resume::Resumer::new(
        resume_token,
        &inv,
        args,
        pty.is_some() && stdout_is_tty,
        &log,
    )
    .map(Arc::new);
    let predicted = predict_mode(&inv, pty.is_some(), stdout_is_tty)?;
    let request = master::Request {
        command: inv.command.clone(),
        env: send_env(&inv),
        pty: pty.clone(),
        predict: predicted.map(|m| m.name().to_string()).unwrap_or_default(),
    };

    // Thin client: a master already holds the connection. Forwards need
    // their own connection (the master does not take them), as -N does.
    if !inv.no_command
        && !inv.stdin_null
        && !forwards.any()
        && let Some(mc) = t.master_client()
    {
        let mut terminal = pty.as_ref().map(|_| tty::Terminal::enter(stdin_is_tty));
        let resize = terminal.as_mut().and_then(tty::Terminal::take_resize);
        let stdio = [
            rustix::stdio::stdin(),
            rustix::stdio::stdout(),
            rustix::stdio::stderr(),
        ];
        if let Some(r) = &resume {
            r.report(&mut io::stdout());
        }
        let result = mc.run(&request, stdio, resize, &cancel);
        drop(terminal);
        let code = result.map_err(|e| e.to_string())?;
        if let Some(r) = &resume {
            r.clear(&mut io::stdout());
        }
        return Ok(code);
    }

    let client = t.dial()?;
    if client.host_key_new && !inv.quiet {
        eprintln!(
            "Warning: permanently added {} to the list of known hosts.",
            t.host.address
        );
    }
    // QUIC migration to a fresh socket when the server goes silent (phase
    // 5c); other transports cannot.
    let roam: Option<session::Roam> = client.migrator.map(|m| {
        let roam: session::Roam = Arc::new(move |timeout| m.migrate(None, timeout));
        roam
    });
    let late_note = tty::late_note(&t.host);
    let mux = Arc::new(client.mux);

    // Become the master for later invocations of the same tuple.
    let master = t
        .socket
        .take()
        .and_then(|path| match MasterServer::listen(&path) {
            Ok(server) => {
                log.debug("connection master", &[("socket", &path.display())]);
                let server = Arc::new(server.with_files(file_opener(&mux)));
                let handler = master_handler(&mux, &cancel, &log, roam.clone(), late_note.clone());
                let serving = Arc::clone(&server);
                std::thread::spawn(move || serving.serve(&handler));
                Some(MasterGuard(server))
            }
            Err(e) => {
                log.debug("not becoming connection master", &[("err", &e)]);
                None
            }
        });

    if forwards.any() {
        let quiet = inv.quiet;
        let report = move |s: &str| {
            if !quiet {
                eprintln!("{s}");
            }
        };
        forwards.start(&mux, &cancel, &log, &report)?;
    }
    if inv.no_command {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let _registration = cancel.on_cancel(move || {
            let _ = done.send(());
        });
        let _ = wait.recv();
        return Ok(0);
    }
    let mut terminal = pty.as_ref().map(|_| tty::Terminal::enter(stdin_is_tty));
    let resize = terminal.as_mut().and_then(tty::Terminal::take_resize);
    let stdin: Option<Box<dyn io::Read + Send>> = if inv.stdin_null {
        None
    } else {
        Some(Box::new(Blocking(std_file(rustix::stdio::stdin())?)))
    };
    let stdout = Blocking(std_file(rustix::stdio::stdout())?);
    // A report rides the session's output between its escape sequences.
    let watch = resume.as_ref().map(|r| r.watch(stdout));
    let stdout: Box<dyn io::Write + Send> = match &watch {
        Some(w) => Box::new(w.writer()),
        None => Box::new(Blocking(std_file(rustix::stdio::stdout())?)),
    };
    let result = session::run(
        &mux,
        session::Request {
            command: inv.command,
            env: request.env,
            pty,
            resize,
            predict: predicted,
            roam,
            late_note,
            port_hop: None,
        },
        Stdio {
            stdin,
            stdout,
            stderr: Box::new(Blocking(std_file(rustix::stdio::stderr())?)),
        },
        &cancel,
        &log,
    );
    drop(watch);
    drop(terminal);
    let code = result.map_err(|e| {
        // The server gives no reason, so neither can we.
        if mux.closed() == Some(MuxError::Refused) {
            format!("authentication refused by {}", t.host.address)
        } else {
            e.to_string()
        }
    })?;
    if let Some(r) = &resume {
        r.clear(&mut io::stdout());
    }
    if let Some(master) = &master {
        master.0.wait_idle();
    }
    drop(master);
    mux.close();
    Ok(code)
}

/// A standard stream as a file of its own, unbuffered: a duplicate of
/// the descriptor, so it shares the open file (and a non-blocking flag
/// the parent set, which [`Blocking`] rides out).
fn std_file(fd: std::os::fd::BorrowedFd<'static>) -> Result<File, String> {
    rustix::io::dup(fd)
        .map(File::from)
        .map_err(|e| format!("standard stream: {e}"))
}

/// Closes the master (its socket and lock file) on every way out, also
/// when the own session fails.
struct MasterGuard(Arc<MasterServer>);

impl Drop for MasterGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Opens file channels on this connection for thin clients' file
/// requests.
fn file_opener(mux: &Arc<Mux>) -> FileOpener {
    let mux = Arc::clone(mux);
    Arc::new(move || mux.open(TYPE_FILE, Vec::new(), FILE_OPEN_TIMEOUT))
}

/// Runs a passed-in session on this connection.
fn master_handler(
    mux: &Arc<Mux>,
    cancel: &Cancel,
    log: &Logger,
    roam: Option<session::Roam>,
    late_note: String,
) -> master::Handler {
    let mux = Arc::clone(mux);
    let global = cancel.clone();
    let log = log.clone();
    Arc::new(
        move |request: master::Request,
              stdio: Stdio,
              resize: Receiver<Winch>,
              session_cancel: &Cancel| {
            let forward = session_cancel.clone();
            let _registration = global.on_cancel(move || forward.cancel());
            let result = session::run(
                &mux,
                session::Request {
                    command: request.command,
                    env: request.env,
                    pty: request.pty,
                    resize: Some(resize),
                    // An unknown mode from a thin client predicts nothing.
                    predict: request.predict.parse::<Mode>().ok(),
                    roam: roam.clone(),
                    late_note: late_note.clone(),
                    port_hop: None,
                },
                stdio,
                session_cancel,
                &log,
            );
            match result {
                Ok(code) => Exit {
                    code,
                    error: String::new(),
                },
                Err(e) => Exit {
                    code: session::EXIT_NO_STATUS,
                    error: e.to_string(),
                },
            }
        },
    )
}

/// The session's predictive echo mode (phase 5b): `--predict` when given,
/// else adaptive (mosh's default) when the session has a pty and the
/// output is a terminal; none predicts nothing.
fn predict_mode(inv: &Invocation, pty: bool, stdout_is_tty: bool) -> Result<Option<Mode>, String> {
    if !inv.predict.is_empty() {
        let mode = inv.predict.parse::<Mode>().map_err(|e| e.to_string())?;
        return Ok(pty.then_some(mode));
    }
    Ok((pty && stdout_is_tty).then_some(Mode::Adaptive))
}

/// `-o SendEnv=NAME` values that are set locally; `*` and `?` match as in
/// ssh_config. The terminal's OSC 7577 token is never sent.
fn send_env(inv: &Invocation) -> Vec<Env> {
    let mut out = Vec::new();
    for pattern in inv.option_values(OPTION_SEND_ENV) {
        for (name, value) in std::env::vars_os() {
            let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
                continue;
            };
            if !name.is_empty() && name != osc7577::ENV_TOKEN && glob_match(pattern, name) {
                out.push(Env {
                    name: name.to_string(),
                    value: value.to_string(),
                });
            }
        }
    }
    out
}

/// `*` and `?` wildcards, as `filepath.Match` treats them in names
/// without separators.
fn glob_match(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("GIT_PROTOCOL", "GIT_PROTOCOL"));
        assert!(glob_match("GIT_*", "GIT_PROTOCOL"));
        assert!(glob_match("LC_?", "LC_X"));
        assert!(!glob_match("LC_?", "LC_XY"));
        assert!(glob_match("*", "ANY"));
        assert!(!glob_match("GIT_*", "HOME"));
    }
}

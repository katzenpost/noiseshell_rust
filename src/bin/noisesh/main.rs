//! noisesh, the client: an ssh-compatible command line over a Noise or PQ
//! Noise handshake, as noiseshell_go's noisesh (PLAN sections 2 and 5):
//! exec and shell with or without a pty, ssh's stdin/stdout/stderr and
//! half-close rules, exit status propagation, `-o SendEnv`, host keys with
//! StrictHostKeyChecking semantics, identity files with passphrases, and
//! connection sharing through the connection master.

mod identity;
mod tty;

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use noisesh::cancel::Cancel;
use noisesh::channel::{Env, Winch};
use noisesh::config::{self, DEFAULT_PORT};
use noisesh::conn::{
    self, Confirmer, DialOptions, FileKnownHosts, HostKeyPolicy, OPTION_STRICT_HOST_KEY_CHECKING,
};
use noisesh::log::{Level, Logger};
use noisesh::master::{self, Exit, MasterServer, OPTION_CONTROL_MASTER};
use noisesh::mux::Mux;
use noisesh::session::{self, Blocking, Stdio};
use noisesh::sshcompat::{self, EXIT_CONNECTION_ERROR, Invocation, OPTION_SEND_ENV};
use noisesh::transport::Registry;

const NAME: &str = "noisesh";
/// StrictHostKeyChecking when `-o` does not set it: ssh's default.
const DEFAULT_POLICY: &str = "ask";
const USAGE: &str = "noisesh [-46GNnqsTtVv] [-E log_file] [-F configfile] [-i identity] \
[-J destination] [-l login_name] [-o option] [-p port] [-W host:port] [user@]host [command ...]";
const LONG: &str = "noisesh connects to a noiseshd and runs a shell or a command, with the ssh(1)
flag subset that rsync, git, scp and sftp rely on. Flags are getopt-style:
clustered (-vvT), values attached (-p2222) or detached (-p 2222), parsing
stops at the destination and everything after it is the remote command.
The destination names a [[host]] entry of $XDG_CONFIG_HOME/noisesh/config.toml
or is a literal host[:port]; -p replaces the port. Acted on: -l -p -i -o
SendEnv= -o StrictHostKeyChecking= -T -q -v -G -N -n -F. Other ssh flags
are accepted and ignored with a warning under -v.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match client(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{NAME}: {message}");
            EXIT_CONNECTION_ERROR
        }
    };
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(u8::MAX))
}

fn client(args: &[String]) -> Result<i32, String> {
    if let [first, shell] = args
        && first == "completion"
    {
        return tty::completion(shell).map(|()| 0);
    }
    let inv = sshcompat::parse(args).map_err(|e| e.to_string())?;
    if inv.version {
        println!("{NAME} version {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if inv.help {
        println!("{LONG}\n\nUsage:\n  {USAGE}");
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
    let log = Logger::stderr(if inv.verbose > 0 {
        Level::Debug
    } else if inv.quiet {
        Level::Error
    } else {
        Level::Warn
    });

    let config_dir = config::config_dir().map_err(|e| e.to_string())?;
    let config_path = if inv.config_file.is_empty() {
        config_dir.join(config::CLIENT_CONFIG_FILE)
    } else {
        PathBuf::from(&inv.config_file)
    };
    let cfg = match config::load_client(&config_path) {
        Ok(c) => c,
        Err(e) if e.is_not_found() && inv.config_file.is_empty() => config::Client::default(),
        Err(e) => return Err(e.to_string()),
    };
    let host = cfg.resolve(&inv.host, inv.port);
    if host.protocol.is_empty() {
        return Err(format!(
            "{}: no protocol for this host: add a [[host]] entry with protocol = \"<name>\" or set [defaults] protocol, where <name>.toml is in $XDG_CONFIG_HOME/noisesh/protocols",
            inv.host
        ));
    }
    let file = config::load_protocol_named(&config_dir.join(config::PROTOCOLS_DIR), &host.protocol)
        .map_err(|e| e.to_string())?;
    let protocol = file.protocol.validate().map_err(|e| e.to_string())?;
    let protocol_string = file.protocol.protocol_string().map_err(|e| e.to_string())?;
    let remote_user = [inv.user.as_str(), host.user.as_str()]
        .into_iter()
        .find(|u| !u.is_empty())
        .map_or_else(|| noisesh::user::current().name, ToString::to_string);
    let paths = identity::paths(&inv.identities, &host.identity, protocol.scheme_name())?;
    let (identity, identity_path) =
        identity::load(&paths, protocol.scheme_name(), inv.passphrase_fd)?;
    log.debug("identity", &[("file", &identity_path.display())]);
    let policy_name = inv
        .option(OPTION_STRICT_HOST_KEY_CHECKING)
        .unwrap_or(DEFAULT_POLICY);
    let policy = HostKeyPolicy::parse(policy_name).map_err(|e| e.to_string())?;

    let cancel = Cancel::new();
    tty::cancel_on_signals(&cancel).map_err(|e| e.to_string())?;

    // Terminal and sharing decisions, before anything prompts.
    let stdin_is_tty = !inv.stdin_null && noisesh::term::is_terminal(rustix::stdio::stdin());
    let pty = tty::want_tty(&inv, stdin_is_tty).then(|| tty::pty_request(stdin_is_tty));
    let share = control_master(&inv)?;
    let socket = if share {
        match config::runtime_dir() {
            Ok(dir) => Some(master::socket_path(
                &dir,
                &host.address,
                &remote_user,
                &protocol_string,
            )),
            Err(e) => {
                log.debug("connection sharing off", &[("reason", &e)]);
                None
            }
        }
    } else {
        None
    };
    let request = master::Request {
        command: inv.command.clone(),
        env: send_env(&inv),
        pty: pty.clone(),
    };

    // Thin client: a master already holds the connection.
    if let Some(path) = &socket
        && !inv.no_command
        && !inv.stdin_null
    {
        match master::connect(path) {
            Ok(mc) => {
                log.debug("using connection master", &[("socket", &path.display())]);
                let mut terminal = pty.as_ref().map(|_| tty::Terminal::enter(stdin_is_tty));
                let resize = terminal.as_mut().and_then(tty::Terminal::take_resize);
                let stdio = [
                    rustix::stdio::stdin(),
                    rustix::stdio::stdout(),
                    rustix::stdio::stderr(),
                ];
                let result = mc.run(&request, stdio, resize, &cancel);
                drop(terminal);
                return result.map_err(|e| e.to_string());
            }
            Err(master::Error::NoMaster) => {}
            Err(e) => log.warn(
                "connection master unusable; connecting directly",
                &[("err", &e)],
            ),
        }
    }

    let known_hosts = FileKnownHosts {
        path: config_dir.join(config::KNOWN_HOSTS_FILE),
    };
    let confirm = confirm_host_key();
    let registry = Registry::default();
    let client = conn::dial(DialOptions {
        registry: &registry,
        host: &host,
        protocol: &protocol,
        identity,
        user: &remote_user,
        known_hosts: Some(&known_hosts),
        policy,
        confirm: confirm.as_ref(),
        log: &log,
    })
    .map_err(|e| e.to_string())?;
    if client.host_key_new && !inv.quiet {
        eprintln!(
            "Warning: permanently added {} to the list of known hosts.",
            host.address
        );
    }
    let mux = Arc::new(client.mux);

    // Become the master for later invocations of the same tuple.
    let master = socket.and_then(|path| match MasterServer::listen(&path) {
        Ok(server) => {
            log.debug("connection master", &[("socket", &path.display())]);
            let server = Arc::new(server);
            let handler = master_handler(&mux, &cancel, &log);
            let serving = Arc::clone(&server);
            std::thread::spawn(move || serving.serve(&handler));
            Some(MasterGuard(server))
        }
        Err(e) => {
            log.debug("not becoming connection master", &[("err", &e)]);
            None
        }
    });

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
    let result = session::run(
        &mux,
        session::Request {
            command: inv.command,
            env: request.env,
            pty,
            resize,
        },
        Stdio {
            stdin,
            stdout: Box::new(Blocking(std_file(rustix::stdio::stdout())?)),
            stderr: Box::new(Blocking(std_file(rustix::stdio::stderr())?)),
        },
        &cancel,
        &log,
    );
    drop(terminal);
    let code = result.map_err(|e| e.to_string())?;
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

/// Runs a passed-in session on this connection.
fn master_handler(mux: &Arc<Mux>, cancel: &Cancel, log: &Logger) -> master::Handler {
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

/// `-o ControlMaster`: auto or yes (the default) share, no does not.
fn control_master(inv: &Invocation) -> Result<bool, String> {
    match inv
        .option(OPTION_CONTROL_MASTER)
        .map(str::to_ascii_lowercase)
    {
        None => Ok(true),
        Some(v) if v == "auto" || v == "yes" => Ok(true),
        Some(v) if v == "no" => Ok(false),
        Some(_) => Err("usage: ControlMaster must be auto, yes or no".into()),
    }
}

/// `-o SendEnv=NAME` values that are set locally; `*` and `?` match as in
/// ssh_config.
fn send_env(inv: &Invocation) -> Vec<Env> {
    let mut out = Vec::new();
    for pattern in inv.option_values(OPTION_SEND_ENV) {
        for (name, value) in std::env::vars_os() {
            let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
                continue;
            };
            if !name.is_empty() && glob_match(pattern, name) {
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

/// Asks on the terminal whether to trust a new host key; none when there
/// is no terminal, so `ask` is strict.
fn confirm_host_key() -> Option<Confirmer> {
    if !identity::has_terminal() {
        return None;
    }
    Some(Box::new(|address, scheme, fingerprint| {
        let mut tty = File::options().read(true).write(true).open("/dev/tty")?;
        write!(
            tty,
            "The authenticity of host {address} cannot be established.\n{scheme} key fingerprint is {fingerprint}.\nAre you sure you want to continue connecting (yes/no)? "
        )?;
        let mut line = String::new();
        BufReader::new(tty).read_line(&mut line)?;
        Ok(line.trim() == "yes")
    }))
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

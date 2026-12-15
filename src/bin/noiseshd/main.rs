//! noiseshd, the server. It runs privilege-separated by default (PLAN
//! section 4, D3): one binary re-executes itself with a hidden `--role`
//! flag for each child (key, transport, one session per connection), the
//! role dispatch being the match in this file, so that splitting into
//! separate binaries later is a build change, not a design change.
//! `--no-privsep` runs every role in this process, for development.

use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use noisesh::agent::{self, StaticKey};
use noisesh::cancel::Cancel;
use noisesh::config::{self, Listener as ListenerConfig};
use noisesh::conn::{self, AcceptOptions, FileAuthorizer};
use noisesh::filemode;
use noisesh::fingerprint;
use noisesh::forward;
use noisesh::hostline;
use noisesh::keyfile;
use noisesh::log::{Level, Logger};
use noisesh::loginshell;
use noisesh::netaddr::split_host_port;
use noisesh::privsep::session::{Session, SessionParams};
use noisesh::privsep::supervisor::Supervisor;
use noisesh::privsep::{
    self, ACCEPT_RETRY_DELAY, ROLE_KEY, ROLE_SESSION, ROLE_TRANSPORT, SHUTDOWN_GRACE,
};
use noisesh::protocol::{Instance, Protocol};
use noisesh::session::ServerOptions;
use noisesh::transport::{self, Listener, tcp};

mod pigeonhole;

const NAME: &str = "noiseshd";

/// noisesh server with sshd-style privilege separation.
///
/// noiseshd listens on the transports and protocol instances named in its
/// config file and spawns one sandboxed child per role: a key holder, a
/// transport that runs every handshake, and one session per connection run
/// as the authenticated user. It refuses to start without an explicit
/// listen address. Run as root it serves every account; run unprivileged
/// it serves only its own. --no-privsep runs every role in this process
/// (development).
#[derive(Debug, Parser)]
#[command(name = NAME, disable_version_flag = true)]
struct Cli {
    /// Server configuration file.
    #[arg(long, global = true, default_value = "/etc/noisesh/noiseshd.toml")]
    config: PathBuf,
    /// Run every role in this process as the current user.
    #[arg(long = "no-privsep")]
    no_privsep: bool,
    /// Debug logging.
    #[arg(short = 'v', long)]
    verbose: bool,
    /// Print the version.
    #[arg(long)]
    version: bool,
    /// Child role (internal).
    #[arg(long, hide = true, default_value = "")]
    role: String,
    /// The child role's inherited descriptors (internal).
    #[arg(long, hide = true, value_delimiter = ',')]
    endowment: Vec<i32>,
    /// Session account (internal).
    #[arg(long, hide = true, default_value = "")]
    user: String,
    /// Session home (internal).
    #[arg(long, hide = true, default_value = "")]
    home: String,
    /// Session shell (internal).
    #[arg(long, hide = true, default_value = "")]
    shell: String,
    /// Session env allowlist (internal).
    #[arg(long = "accept-env", hide = true)]
    accept_env: Vec<String>,
    /// Session file-mode root (internal).
    #[arg(long = "file-root", hide = true, default_value = "")]
    file_root: String,
    /// Session file-mode read-only (internal).
    #[arg(long = "file-read-only", hide = true)]
    file_read_only: bool,
    /// Session file-mode allowed operations (internal).
    #[arg(long = "file-allow", hide = true)]
    file_allow: Vec<String>,
    /// Session file-mode denied operations (internal).
    #[arg(long = "file-deny", hide = true)]
    file_deny: Vec<String>,
    /// Session may serve direct_tcp (internal).
    #[arg(long = "forward-local", hide = true)]
    forward_local: bool,
    /// Session may serve tcpip_forward (internal).
    #[arg(long = "forward-remote", hide = true)]
    forward_remote: bool,
    /// Session remote forwards may bind non-loopback (internal).
    #[arg(long = "forward-gateway-ports", hide = true)]
    forward_gateway_ports: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the host key's identicon, fingerprint and words, as noisesh
    /// shows them.
    ///
    /// A client connecting for the first time shows the same and asks
    /// whether to trust the key: compare them, or read the words aloud.
    Fingerprint,
    /// Print a shell completion script.
    #[command(hide = true)]
    Completion {
        /// The shell.
        shell: Shell,
    },
    /// The experimental pigeonhole transport (with the pigeonhole
    /// feature).
    Pigeonhole {
        #[command(subcommand)]
        command: pigeonhole::PigeonholeCommand,
    },
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("unknown --role {0:?}; valid: key, transport, session")]
    UnknownRole(String),
    #[error(transparent)]
    Privsep(#[from] privsep::Error),
    #[error(transparent)]
    Config(#[from] config::Error),
    #[error(transparent)]
    NoHome(#[from] config::NoHomeError),
    #[error("privsep: host key {path}: {source} (host keys must have an empty passphrase)")]
    HostKey {
        path: String,
        source: keyfile::Error,
    },
    #[error("privsep: host key: {0}")]
    Backend(#[from] agent::BackendError),
    #[error(
        "privsep: host key scheme does not match the listener's protocol: key is {key}, protocol {name:?} needs {needs}"
    )]
    SchemeMismatch {
        key: String,
        name: String,
        needs: String,
    },
    #[error(transparent)]
    Protocol(#[from] noisesh::protocol::Error),
    #[error("privsep: listen {transport} {address}: {source}")]
    Listen {
        transport: String,
        address: String,
        source: transport::Error,
    },
    #[error("{0}")]
    Pigeonhole(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The one match that maps a role to its process body.
fn run(cli: &Cli) -> Result<(), Error> {
    match &cli.command {
        Some(Command::Completion { shell }) => {
            clap_complete::generate(*shell, &mut Cli::command(), NAME, &mut io::stdout());
            return Ok(());
        }
        Some(Command::Fingerprint) => return print_fingerprint(&cli.config),
        Some(Command::Pigeonhole { command }) => {
            return pigeonhole::run(&cli.config, command).map_err(Error::Pigeonhole);
        }
        None => {}
    }
    if cli.version {
        println!("{NAME} version {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match cli.role.as_str() {
        "" => {
            noisesh::sys::cloexec_inherited();
            parent(cli)
        }
        ROLE_KEY => Ok(privsep::key::run(&cli.endowment, cli.verbose)?),
        ROLE_TRANSPORT => {
            let cancel = stop_on_signals()?;
            Ok(privsep::transport::run(
                &cli.endowment,
                cli.verbose,
                &cancel,
            )?)
        }
        ROLE_SESSION => {
            let cancel = stop_on_signals()?;
            let params = SessionParams {
                user: cli.user.clone(),
                home: cli.home.clone(),
                shell: cli.shell.clone(),
                accept_env: cli.accept_env.clone(),
                file_root: cli.file_root.clone(),
                file: filemode::Policy {
                    read_only: cli.file_read_only,
                    allow: cli.file_allow.clone(),
                    deny: cli.file_deny.clone(),
                },
                forwarding: forward::Policy {
                    allow_local: cli.forward_local,
                    allow_remote: cli.forward_remote,
                    gateway_ports: cli.forward_gateway_ports,
                },
            };
            Ok(privsep::session::run(
                &cli.endowment,
                &params,
                cli.verbose,
                &cancel,
            )?)
        }
        role => Err(Error::UnknownRole(role.to_string())),
    }
}

/// A cancel that SIGINT or SIGTERM fires.
fn stop_on_signals() -> io::Result<Cancel> {
    let cancel = Cancel::new();
    let signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ])?;
    let stop = cancel.clone();
    let handle = signals.handle();
    thread::spawn(move || {
        let mut signals = signals;
        if signals.forever().next().is_some() {
            stop.cancel();
        }
        handle.close();
    });
    Ok(cancel)
}

/// The broker process: privilege-separated by default, or, with
/// `--no-privsep`, every role in this process.
fn parent(cli: &Cli) -> Result<(), Error> {
    let mut cfg = config::load_server(&cli.config)?;
    cfg.validate()?;
    let log = Logger::stderr(if cli.verbose {
        Level::Debug
    } else {
        Level::Info
    });
    privsep::check_sandbox_startup(&cfg, cli.no_privsep, &log)?;
    if cli.no_privsep {
        return run_in_process(&cfg, log);
    }
    run_privsep(cfg, log, cli.verbose)
}

/// Spawns and supervises the role processes.
fn run_privsep(cfg: config::Server, log: Logger, verbose: bool) -> Result<(), Error> {
    let mut sup = Supervisor::new(cfg, log)?;
    sup.verbose = verbose;
    sup.bind()?;
    let mut err = io::stderr();
    for b in sup.bound() {
        writeln!(err, "{} {} protocol={}", b.transport, b.addr, b.protocol)?;
        if let Some(line) = host_line(&b.addr, &b.protocol_string, sup.public()) {
            writeln!(err, "host line: {line}")?;
        }
    }
    writeln!(err, "host key: {} {}", sup.fingerprint(), sup.scheme())?;
    let cancel = stop_on_signals()?;
    Ok(sup.run(&cancel)?)
}

/// One open listener.
struct Endpoint {
    listener: Arc<dyn Listener>,
    config: ListenerConfig,
    protocol: Protocol,
    protocol_string: String,
    addr: String,
}

/// The development path: the broker serves every role itself, sessions
/// as the invoking user.
fn run_in_process(cfg: &config::Server, log: Logger) -> Result<(), Error> {
    let host_key = load_host_key(&cfg.host_key)?;
    let user = noisesh::user::current();
    let authorized = config::config_dir()?.join(config::AUTHORIZED_FILE);

    let mut protocols: Vec<(String, Instance)> = Vec::new();
    for l in &cfg.listeners {
        if protocols.iter().any(|(n, _)| *n == l.protocol) {
            continue;
        }
        let file = config::load_protocol_named(std::path::Path::new(&cfg.protocols), &l.protocol)?;
        let needs = file.protocol.validate()?.scheme_name().to_string();
        if !needs.eq_ignore_ascii_case(host_key.scheme()) {
            return Err(Error::SchemeMismatch {
                key: host_key.scheme().to_string(),
                name: l.protocol.clone(),
                needs,
            });
        }
        protocols.push((l.protocol.clone(), file.protocol));
    }

    let cancel = stop_on_signals()?;
    let registry = transport::Registry::default();
    let mut endpoints = Vec::new();
    for l in &cfg.listeners {
        let name = if l.transport.is_empty() {
            transport::DEFAULT_NAME.to_string()
        } else {
            l.transport.clone()
        };
        let open = registry
            .lookup(&name)
            .and_then(|c| c(&l.transport_options()))
            .and_then(|t| t.listen(&l.listen));
        let listener: Arc<dyn Listener> = match open {
            Ok(listener) => Arc::from(listener),
            Err(source) => {
                for e in &endpoints {
                    let e: &Endpoint = e;
                    e.listener.close();
                }
                return Err(Error::Listen {
                    transport: name,
                    address: l.listen.clone(),
                    source,
                });
            }
        };
        let instance = protocols
            .iter()
            .find(|(n, _)| *n == l.protocol)
            .map(|(_, i)| i.clone())
            .unwrap_or_default();
        let protocol = instance.validate()?;
        let mut config = l.clone();
        config.transport = name;
        endpoints.push(Endpoint {
            addr: listener.addr(),
            listener,
            config,
            protocol_string: instance.protocol_string()?,
            protocol,
        });
    }
    let mut err = io::stderr();
    for e in &endpoints {
        writeln!(
            err,
            "listening: {} {} protocol={}",
            e.config.transport, e.addr, e.config.protocol
        )?;
        if let Some(line) = host_line(&e.addr, &e.protocol_string, host_key.public_key()) {
            writeln!(err, "host line: {line}")?;
        }
        if e.config.transport == transport::NAME_PIGEONHOLE {
            let label = if e.config.listen.is_empty() {
                "default"
            } else {
                e.config.listen.as_str()
            };
            writeln!(
                err,
                "pigeonhole listener {label:?} (experimental): clients set address = {:?} in \
                 their [[host]]",
                e.addr
            )?;
        }
    }
    writeln!(
        err,
        "host key: {} {}, sessions run as {}",
        keyfile::fingerprint(host_key.scheme(), host_key.public_key()),
        host_key.scheme(),
        user.name
    )?;

    let shared = Arc::new(Shared {
        host_key: Arc::new(host_key),
        authorizer: FileAuthorizer {
            user: user.name.clone(),
            path: authorized,
            uid: Some(noisesh::sys::uid()),
        },
        session: Session {
            options: ServerOptions {
                user: user.name.clone(),
                home: user.home.clone(),
                shell: loginshell::account_shell(&loginshell::lookup, &user.name, &log),
                accept_env: {
                    let cfg = cfg.clone();
                    Arc::new(move |name| cfg.env_accepted(name))
                },
                log: log.clone(),
            },
            file_root: cfg.file.root_for(&user.home),
            file_policy: filemode::Policy {
                read_only: cfg.file.read_only,
                allow: cfg.file.allow.clone(),
                deny: cfg.file.deny.clone(),
            },
            forwarding: {
                let (allow_local, allow_remote, gateway_ports) = cfg.forwarding.resolved();
                forward::Policy {
                    allow_local,
                    allow_remote,
                    gateway_ports,
                }
            },
            log: log.clone(),
        },
        log,
        cancel: cancel.clone(),
        connections: Mutex::new(0),
        idle: Condvar::new(),
    });
    let mut loops = Vec::new();
    let mut registrations = Vec::new();
    for e in endpoints {
        let shared = Arc::clone(&shared);
        let listener = Arc::clone(&e.listener);
        registrations.push(cancel.on_cancel(move || listener.close()));
        loops.push(thread::spawn(move || accept_loop(&shared, &e)));
    }
    for l in loops {
        let _ = l.join();
    }
    shared.wait_connections(SHUTDOWN_GRACE);
    drop(registrations);
    Ok(())
}

/// What every connection shares.
struct Shared {
    host_key: Arc<StaticKey>,
    authorizer: FileAuthorizer,
    session: Session,
    log: Logger,
    cancel: Cancel,
    connections: Mutex<usize>,
    idle: Condvar,
}

impl Shared {
    fn wait_connections(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        let mut n = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *n > 0 {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            n = self
                .idle
                .wait_timeout(n, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn connection_done(&self) {
        let mut n = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *n -= 1;
        if *n == 0 {
            self.idle.notify_all();
        }
    }
}

/// Reads an unencrypted (empty passphrase) host key: a daemon has no one
/// to ask.
fn load_host_key(path: &str) -> Result<StaticKey, Error> {
    let host_key_error = |source| Error::HostKey {
        path: path.to_string(),
        source,
    };
    let file = keyfile::load(std::path::Path::new(path)).map_err(host_key_error)?;
    let key = file.decrypt(b"").map_err(host_key_error)?;
    Ok(agent::soft_key(&key)?)
}

/// The URL an operator publishes for a listener address, or none for a
/// unix socket, which has no host:port to dial.
fn host_line(addr: &str, protocol_string: &str, key: &[u8]) -> Option<String> {
    if addr.starts_with(tcp::SCHEME_UNIX) {
        return None;
    }
    let addr = addr.trim_start_matches(tcp::SCHEME_TCP);
    let (mut host, port) = split_host_port(addr).ok()?;
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified())
        && let Ok(name) = rustix::system::uname().nodename().to_str()
    {
        host = name.to_string();
    }
    Some(hostline::format(&host, &port, protocol_string, key))
}

/// Accepts on one endpoint until shutdown, running the transport and
/// session roles for each connection on a thread of its own.
fn accept_loop(shared: &Arc<Shared>, e: &Endpoint) {
    loop {
        let conn = match e.listener.accept() {
            Ok(c) => c,
            Err(err) => {
                if shared.cancel.is_cancelled() {
                    return;
                }
                shared
                    .log
                    .warn("accept", &[("listener", &e.addr), ("err", &err)]);
                thread::sleep(ACCEPT_RETRY_DELAY);
                continue;
            }
        };
        *shared
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        let shared = Arc::clone(shared);
        let protocol = e.protocol.clone();
        let listener = e.addr.clone();
        thread::spawn(move || {
            let remote = conn.remote_addr();
            shared.log.debug(
                "connection",
                &[("listener", &listener), ("remote", &remote)],
            );
            match conn::accept(
                conn,
                AcceptOptions {
                    protocol: &protocol,
                    host_key: &shared.host_key,
                    authorizer: &shared.authorizer,
                    log: &shared.log,
                },
            ) {
                Ok(server) => {
                    if let Err(err) = shared.session.run(server.mux, &shared.cancel) {
                        shared
                            .log
                            .debug("connection ended", &[("remote", &remote), ("err", &err)]);
                    }
                }
                Err(err) => shared
                    .log
                    .info("handshake failed", &[("remote", &remote), ("err", &err)]),
            }
            shared.connection_done();
        });
    }
}

/// `noiseshd fingerprint`: the host key's identicon, fingerprint and
/// words, in colour on a colour terminal.
fn print_fingerprint(config_path: &std::path::Path) -> Result<(), Error> {
    let cfg = config::load_server(config_path)?;
    let path = std::path::Path::new(&cfg.host_key);
    let file = keyfile::load(path).map_err(|source| Error::HostKey {
        path: cfg.host_key.clone(),
        source,
    })?;
    let fp = file.header.fingerprint();
    let shown = fingerprint::show(
        &fp,
        &file.header.scheme,
        fingerprint::use_colour(io::stdout()),
    )
    .map_err(|e| Error::Io(io::Error::other(e)))?;
    io::stdout().write_all(shown.as_bytes())?;
    Ok(())
}

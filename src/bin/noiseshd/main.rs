//! noiseshd, the server. One binary dispatches on a hidden `--role` flag
//! for each privilege-separated child (PLAN section 4); phase 2 runs every
//! role in this process with `--no-privsep`, sessions as the invoking user,
//! as noiseshell_go's noiseshd does.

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
use noisesh::channel::{self, Registry};
use noisesh::config::{self, Listener as ListenerConfig};
use noisesh::conn::{self, AcceptOptions, FileAuthorizer};
use noisesh::hostline;
use noisesh::keyfile;
use noisesh::log::{Level, Logger};
use noisesh::mux::Error as MuxError;
use noisesh::netaddr::split_host_port;
use noisesh::protocol::{Instance, Protocol};
use noisesh::session::{self, ServerOptions};
use noisesh::transport::{self, Listener, tcp};

const NAME: &str = "noiseshd";
/// The child roles of the four-process server (phase 3).
const ROLES: [&str; 3] = ["key", "transport", "session"];
/// The pause after a transient accept error.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// How long shutdown waits for connections to end.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// How long a session channel's accept waits before checking shutdown.
const ACCEPT_POLL: Duration = Duration::from_millis(500);

/// noisesh server with sshd-style privilege separation.
///
/// noiseshd listens on the transports and protocol instances named in its
/// config file and spawns one sandboxed child per role: key, transport and
/// one session per connection. It refuses to start without an explicit
/// listen address. Phase 2: only --no-privsep (all roles in this process,
/// sessions as the invoking user) is implemented.
#[derive(Debug, Parser)]
#[command(name = NAME, disable_version_flag = true)]
struct Cli {
    /// Server configuration file.
    #[arg(long, default_value = "/etc/noisesh/noiseshd.toml")]
    config: PathBuf,
    /// Run every role in this process as the current user (phase 2).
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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print a shell completion script.
    #[command(hide = true)]
    Completion {
        /// The shell.
        shell: Shell,
    },
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("privilege separation is not implemented in this phase; run with --no-privsep")]
    NeedNoPrivsep,
    #[error("not implemented in this phase")]
    NotImplemented,
    #[error("unknown --role {0:?}; valid: key, transport, session")]
    UnknownRole(String),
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
    #[error(transparent)]
    Transport(#[from] transport::Error),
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

fn run(cli: &Cli) -> Result<(), Error> {
    if let Some(Command::Completion { shell }) = cli.command {
        clap_complete::generate(shell, &mut Cli::command(), NAME, &mut io::stdout());
        return Ok(());
    }
    if cli.version {
        println!("{NAME} version {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match cli.role.as_str() {
        "" => parent(cli),
        role if ROLES.contains(&role) => Err(Error::NotImplemented),
        role => Err(Error::UnknownRole(role.to_string())),
    }
}

/// One open listener.
struct Endpoint {
    listener: Arc<dyn Listener>,
    config: ListenerConfig,
    protocol: Protocol,
    protocol_string: String,
    addr: String,
}

/// The root process: parse the config, open the key and the sockets, and
/// serve until SIGINT or SIGTERM.
fn parent(cli: &Cli) -> Result<(), Error> {
    let cfg = config::load_server(&cli.config)?;
    if !cli.no_privsep {
        return Err(Error::NeedNoPrivsep);
    }
    let log = Logger::stderr(if cli.verbose {
        Level::Debug
    } else {
        Level::Info
    });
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

    let cancel = Cancel::new();
    let signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ])?;
    {
        let cancel = cancel.clone();
        let handle = signals.handle();
        thread::spawn(move || {
            let mut signals = signals;
            if signals.forever().next().is_some() {
                cancel.cancel();
            }
            handle.close();
        });
    }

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
            .and_then(|c| c(&transport::Options::default()))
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
        if let Some(line) = host_line(e, host_key.public_key()) {
            writeln!(err, "host line: {line}")?;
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
        },
        session: ServerOptions {
            user: user.name.clone(),
            home: user.home.clone(),
            shell: std::env::var("SHELL").unwrap_or_default(),
            accept_env: {
                let cfg = cfg.clone();
                Arc::new(move |name| cfg.env_accepted(name))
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
    session: ServerOptions,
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

/// The URL an operator publishes for an endpoint, or none for a unix
/// socket, which has no host:port to dial.
fn host_line(e: &Endpoint, key: &[u8]) -> Option<String> {
    if e.addr.starts_with(tcp::SCHEME_UNIX) {
        return None;
    }
    let addr = e.addr.trim_start_matches(tcp::SCHEME_TCP);
    let (mut host, port) = split_host_port(addr).ok()?;
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified())
        && let Ok(name) = rustix::system::uname().nodename().to_str()
    {
        host = name.to_string();
    }
    Some(hostline::format(&host, &port, &e.protocol_string, key))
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
                Ok(server) => serve_connection(&shared, server, &remote),
                Err(err) => shared
                    .log
                    .info("handshake failed", &[("remote", &remote), ("err", &err)]),
            }
            shared.connection_done();
        });
    }
}

/// The session role: serve channel opens until the connection ends.
fn serve_connection(shared: &Arc<Shared>, server: conn::Server, remote: &str) {
    let mux = Arc::new(server.mux);
    let _registration = {
        let mux = Arc::clone(&mux);
        shared.cancel.on_cancel(move || mux.close())
    };
    let mut registry = Registry::default();
    let sessions = Arc::new(Mutex::new(Vec::new()));
    {
        let shared = Arc::clone(shared);
        let sessions = Arc::clone(&sessions);
        registry.register(
            channel::TYPE_SESSION,
            Box::new(move |incoming| {
                let shared = Arc::clone(&shared);
                let handle = thread::spawn(move || {
                    if let Err(e) = session::serve(incoming, &shared.session, &shared.cancel) {
                        shared.log.debug("session ended", &[("err", &e)]);
                    }
                });
                if let Ok(mut s) = sessions.lock() {
                    s.push(handle);
                }
                Ok(())
            }),
        );
    }
    let ended = loop {
        match mux.accept(ACCEPT_POLL) {
            Ok(incoming) => {
                let channel_type = incoming.channel_type().to_string();
                if let Err(e) = registry.serve(incoming) {
                    shared
                        .log
                        .debug("channel refused", &[("type", &channel_type), ("err", &e)]);
                }
            }
            Err(MuxError::TimedOut) => {}
            Err(e) => break e,
        }
    };
    let handles: Vec<_> = sessions
        .lock()
        .map(|mut s| s.drain(..).collect())
        .unwrap_or_default();
    for h in handles {
        let _ = h.join();
    }
    if ended != MuxError::Closed && !shared.cancel.is_cancelled() {
        shared
            .log
            .debug("connection ended", &[("remote", &remote), ("err", &ended)]);
    }
    mux.close();
}

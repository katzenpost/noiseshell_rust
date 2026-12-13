//! What a connection needs, resolved from the command line and the config
//! files before anything is dialed: the exec path and the file subcommand
//! share it, as noiseshell_go's `cmd/noisesh/connect.go` does.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use noisesh::agent::StaticKey;
use noisesh::config::{self, Host};
use noisesh::conn::{
    self, Confirmer, DialOptions, FileKnownHosts, HostKeyPolicy, OPTION_STRICT_HOST_KEY_CHECKING,
};
use noisesh::fingerprint;
use noisesh::log::{Level, Logger};
use noisesh::master::{self, MasterClient, OPTION_CONTROL_MASTER};
use noisesh::protocol::Protocol;
use noisesh::sshcompat::Invocation;
use noisesh::transport::Registry;

use crate::identity;

/// StrictHostKeyChecking when `-o` does not set it: ssh's default.
const DEFAULT_POLICY: &str = "ask";

/// One resolved destination.
pub struct Target {
    pub log: Logger,
    config_dir: PathBuf,
    pub host: Host,
    protocol: Protocol,
    pub remote_user: String,
    identity: Option<StaticKey>,
    policy: HostKeyPolicy,
    /// The connection master socket for this tuple; none when sharing is
    /// off.
    pub socket: Option<PathBuf>,
}

/// `-q` and `-v` as log levels on stderr: warnings by default, debug under
/// `-v`, errors only under `-q`.
pub fn logger(inv: &Invocation) -> Logger {
    Logger::stderr(if inv.verbose > 0 {
        Level::Debug
    } else if inv.quiet {
        Level::Error
    } else {
        Level::Warn
    })
}

/// Resolves the destination, protocol, identity and host key policy.
pub fn prepare(inv: &Invocation) -> Result<Target, String> {
    let log = logger(inv);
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
    let known_host_key = config::load_known_hosts(&config_dir.join(config::KNOWN_HOSTS_FILE))
        .ok()
        .and_then(|f| f.lookup(&host.address).map(|k| k.key.0.clone()));
    let mut wanted = inv.identities.clone();
    wanted.push(host.identity.clone());
    let identity = match identity::from_agent(
        inv.option(identity::OPTION_IDENTITY_AGENT),
        &wanted,
        &protocol,
        &host.address,
        known_host_key,
    )? {
        Some((key, fingerprint)) => {
            log.debug("identity", &[("agent", &fingerprint)]);
            key
        }
        None => {
            let paths = identity::paths(&inv.identities, &host.identity, protocol.scheme_name())?;
            let (key, path) = identity::load(&paths, protocol.scheme_name(), inv.passphrase_fd)?;
            log.debug("identity", &[("file", &path.display())]);
            key
        }
    };
    let policy_name = inv
        .option(OPTION_STRICT_HOST_KEY_CHECKING)
        .unwrap_or(DEFAULT_POLICY);
    let policy = HostKeyPolicy::parse(policy_name).map_err(|e| e.to_string())?;
    let socket = if control_master(inv)? {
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
    Ok(Target {
        log,
        config_dir,
        host,
        protocol,
        remote_user,
        identity: Some(identity),
        policy,
        socket,
    })
}

impl Target {
    /// Connects and authenticates; the identity is used up.
    pub fn dial(&mut self) -> Result<conn::Client, String> {
        let identity = self
            .identity
            .take()
            .ok_or_else(|| "the identity was already used".to_string())?;
        let known_hosts = FileKnownHosts {
            path: self.config_dir.join(config::KNOWN_HOSTS_FILE),
        };
        let confirm = confirm_host_key();
        let registry = Registry::default();
        conn::dial(DialOptions {
            registry: &registry,
            host: &self.host,
            protocol: &self.protocol,
            identity,
            user: &self.remote_user,
            known_hosts: Some(&known_hosts),
            policy: self.policy,
            confirm: confirm.as_ref(),
            log: &self.log,
        })
        .map_err(|e| e.to_string())
    }

    /// A running master for this tuple, or none when there is none or
    /// sharing is off.
    pub fn master_client(&self) -> Option<MasterClient> {
        let path = self.socket.as_ref()?;
        match master::connect(path) {
            Ok(mc) => {
                self.log
                    .debug("using connection master", &[("socket", &path.display())]);
                Some(mc)
            }
            Err(master::Error::NoMaster) => None,
            Err(e) => {
                self.log.warn(
                    "connection master unusable; connecting directly",
                    &[("err", &e)],
                );
                None
            }
        }
    }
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

/// Asks on the terminal whether to trust a new host key, showing the
/// identicon and the words to compare with the server's `noiseshd
/// fingerprint`; none when there is no terminal, so `ask` is strict.
fn confirm_host_key() -> Option<Confirmer> {
    if !identity::has_terminal() {
        return None;
    }
    Some(Box::new(|address, scheme, fp| {
        let mut tty = File::options().read(true).write(true).open("/dev/tty")?;
        write!(
            tty,
            "The authenticity of host {address} cannot be established.\n{scheme} key fingerprint is {fp}.\n"
        )?;
        let colour = fingerprint::use_colour(&tty);
        if let Ok(art) = fingerprint::art(fp, colour) {
            write!(tty, "{art}")?;
        }
        if let Ok(words) = fingerprint::words(fp) {
            writeln!(tty, "words: {words}")?;
        }
        write!(
            tty,
            "Are you sure you want to continue connecting (yes/no)? "
        )?;
        let mut line = String::new();
        BufReader::new(tty).read_line(&mut line)?;
        Ok(line.trim() == "yes")
    }))
}

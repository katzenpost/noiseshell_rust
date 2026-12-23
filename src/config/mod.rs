//! Configuration files and where noisesh keeps them (spec section 9, PLAN
//! section 6), as noiseshell_go's `config` reads and writes them: the
//! client's `config.toml`, the server's `noiseshd.toml`, `known_hosts.toml`
//! and `authorized.toml`, all TOML decoded strictly (unknown keys are
//! errors), under the XDG base directories, and the runtime directory
//! for sockets.

mod duration;
mod files;
mod resolve;

use std::env;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub use duration::{DURATION_ERROR, Duration, DurationError};
pub use files::{
    AuthorizedFile, AuthorizedKey, Base64, KnownHost, KnownHostsFile, load_authorized,
    load_known_hosts, save_authorized, save_known_hosts, update_known_hosts,
};
pub use resolve::load_protocol_named;

use crate::sys;

use serde::{Deserialize, Serialize};

/// The directory name under each XDG base directory.
pub const APP_DIR: &str = "noisesh";
/// The client configuration, under the config directory.
pub const CLIENT_CONFIG_FILE: &str = "config.toml";
/// Protocol files, under the config directory.
pub const PROTOCOLS_DIR: &str = "protocols";
/// Pinned host keys, under the config directory.
pub const KNOWN_HOSTS_FILE: &str = "known_hosts.toml";
/// Keys allowed to log in as this user, under the config directory.
pub const AUTHORIZED_FILE: &str = "authorized.toml";
/// Key files, under the data directory.
pub const KEYS_DIR: &str = "keys";
/// The system-wide server directory.
pub const SYSTEM_CONFIG_DIR: &str = "/etc/noisesh";
/// The server configuration, under [`SYSTEM_CONFIG_DIR`].
pub const SERVER_CONFIG_FILE: &str = "noiseshd.toml";
/// The server's host key, under [`SYSTEM_CONFIG_DIR`].
pub const HOST_KEY_FILE: &str = "host_key";
/// The port of a destination that names none (PLAN D5: it does not
/// matter; deployments pick their own).
pub const DEFAULT_PORT: u16 = 7447;
/// The suffix of a protocol file.
pub const PROTOCOL_FILE_SUFFIX: &str = ".toml";
/// Without `$XDG_RUNTIME_DIR` the runtime directory is `$TMPDIR/` this
/// prefix and the uid.
pub const RUNTIME_FALLBACK_PREFIX: &str = "noisesh-";
/// The permissions of the fallback runtime directory.
pub const RUNTIME_DIR_MODE: u32 = 0o700;
/// The mode of known_hosts and authorized files.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// The mode of directories created for them.
pub const DIR_MODE: u32 = 0o700;
/// The env allowlist when `accept_env` is absent: what git sends with
/// `-o SendEnv=GIT_PROTOCOL`.
pub const DEFAULT_ACCEPT_ENV: &[&str] = &["GIT_PROTOCOL"];
/// The `[file]` root when none is configured: the account's home.
pub const DEFAULT_FILE_ROOT: &str = "~";
/// `[forwarding]` defaults: sshd's AllowTcpForwarding yes ...
pub const DEFAULT_FORWARDING_ALLOW_LOCAL: bool = true;
/// ... for both directions ...
pub const DEFAULT_FORWARDING_ALLOW_REMOTE: bool = true;
/// ... and GatewayPorts no.
pub const DEFAULT_FORWARDING_GATEWAY_PORTS: bool = false;
/// The `sandbox` policy that refuses to run unless every sandboxed role
/// reports full confinement or an acknowledged partial one; the default.
pub const SANDBOX_REQUIRED: &str = "required";
/// The `sandbox` policy that logs what each role reports and runs
/// regardless.
pub const SANDBOX_BEST_EFFORT: &str = "best-effort";
/// The `sandbox` policy when the key is absent.
pub const DEFAULT_SANDBOX: &str = SANDBOX_REQUIRED;
/// The authorized files of a privileged server, `<user>.toml`, under
/// [`SYSTEM_CONFIG_DIR`]; consulted before the user's own.
pub const AUTHORIZED_DIR: &str = "authorized.d";

/// Why a directory cannot be found.
#[derive(Debug, thiserror::Error)]
#[error("config: {0} is unset and there is no home directory")]
pub struct NoHomeError(&'static str);

/// Why a configuration file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file is not valid TOML of the expected shape.
    #[error("config: {path}: {message}")]
    Decode {
        /// The file.
        path: String,
        /// What was wrong, with the line.
        message: String,
    },
    /// A server configuration without a usable listener.
    #[error("config: no [[listener]] with a listen address; refusing to guess{0}")]
    NoListener(String),
    /// A `[file]` root that is neither `~`, `~/...` nor absolute.
    #[error("config: [file] root must be \"~\", \"~/<dir>\" or an absolute path: {0:?}")]
    FileRoot(String),
    /// An account name that cannot name a file.
    #[error("config: account name is not a plain file name: {0:?}")]
    UserName(String),
    /// An unknown `sandbox` value.
    #[error("config: unknown sandbox policy: {0:?} (want \"required\" or \"best-effort\")")]
    SandboxPolicy(String),
    /// A protocol name that is not a plain file name.
    #[error("config: protocol name must not contain a path separator: {0:?}")]
    ProtocolName(String),
    /// A protocol file that does not validate.
    #[error("config: protocol {name:?}: {source}")]
    Protocol {
        /// The protocol name.
        name: String,
        /// Why it is invalid.
        source: crate::protocol::Error,
    },
    /// A directory could not be found.
    #[error(transparent)]
    NoHome(#[from] NoHomeError),
    /// Reading or writing failed.
    #[error("config: {path}: {source}")]
    Io {
        /// The file.
        path: String,
        /// The operating system's error.
        source: std::io::Error,
    },
}

impl Error {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Error {
        Error::Io {
            path: path.display().to_string(),
            source,
        }
    }

    /// Whether the error is a missing file.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
    }
}

/// `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Client {
    /// What applies to every host entry that does not override it.
    pub defaults: Defaults,
    /// The `[[host]]` entries.
    #[serde(rename = "host")]
    pub hosts: Vec<Host>,
}

/// The `[defaults]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Defaults {
    /// A protocol file, by its name.
    pub protocol: String,
    /// Ask noisesh-agent for static key operations (phase 3).
    pub agent: bool,
}

/// One `[[host]]` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Host {
    /// The name a command line uses.
    pub name: String,
    /// The dialed `host:port`.
    pub address: String,
    /// The remote account.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// The identity key: a path, or a name under the keys directory.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub identity: String,
    /// A transport name; empty is the default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub transport: String,
    /// A protocol file, by its name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    /// The SOCKS5 proxy URL of the socks transport.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    /// The kpclientd socket of the pigeonhole transport, whose address is
    /// `pigeonhole:` and the service ID; a client keeps no state.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub daemon: String,
    /// For the quic transport, how long the connection waits for a
    /// server it hears nothing from (QUIC `max_idle_timeout`; the smaller
    /// of the two sides' values applies). Unset is the transport's
    /// default, a year.
    #[serde(skip_serializing_if = "Duration::is_zero")]
    pub idle_timeout: Duration,
}

impl Host {
    /// The entry's transport settings.
    #[must_use]
    pub fn transport_options(&self) -> crate::transport::Options {
        crate::transport::Options {
            proxy: self.proxy.clone(),
            daemon: self.daemon.clone(),
            idle_timeout: self.idle_timeout.0,
            ..crate::transport::Options::default()
        }
    }
}

/// `noiseshd.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    /// The `[[listener]]` entries.
    #[serde(rename = "listener")]
    pub listeners: Vec<Listener>,
    /// The static private key file (empty passphrase); default
    /// `/etc/noisesh/host_key`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host_key: String,
    /// The protocol files' directory; default `/etc/noisesh/protocols`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub protocols: String,
    /// The environment variables an env request may set (sshd's
    /// AcceptEnv); absent is [`DEFAULT_ACCEPT_ENV`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_env: Option<Vec<String>>,
    /// The `[file]` table: the file mode root and policy.
    #[serde(skip_serializing_if = "File::is_empty")]
    pub file: File,
    /// The `[forwarding]` table: sshd's AllowTcpForwarding and
    /// GatewayPorts, minimal.
    #[serde(skip_serializing_if = "Forwarding::is_empty")]
    pub forwarding: Forwarding,
    /// The confinement policy, [`SANDBOX_REQUIRED`] (the default) or
    /// [`SANDBOX_BEST_EFFORT`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sandbox: String,
    /// Acknowledged partial confinements under [`SANDBOX_REQUIRED`], each
    /// `<role>-<code>`, such as `transport-quic`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_partial: Vec<String>,
}

/// The `[file]` table of `noiseshd.toml` (PLAN section 3.4): the directory
/// the file channel is confined to, per account, and sftp-server's policy
/// knobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct File {
    /// The permitted root: [`DEFAULT_FILE_ROOT`] (`~`, the account's
    /// home), `~/sub` under it, or an absolute path shared by every
    /// account.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub root: String,
    /// Refuses every writing operation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
    /// When set, the only operations served (op names of spec section
    /// 6.3).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Operations refused, applied first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

impl File {
    fn is_empty(&self) -> bool {
        *self == File::default()
    }

    /// The file root for an account with home directory `home`.
    #[must_use]
    pub fn root_for(&self, home: &str) -> PathBuf {
        let root = if self.root.is_empty() {
            DEFAULT_FILE_ROOT
        } else {
            &self.root
        };
        if root == DEFAULT_FILE_ROOT {
            return PathBuf::from(home);
        }
        match root.strip_prefix("~/") {
            Some(sub) => Path::new(home).join(sub),
            None => PathBuf::from(root),
        }
    }
}

/// The `[forwarding]` table. Absent keys take the defaults
/// ([`DEFAULT_FORWARDING_ALLOW_LOCAL`] and friends), which is why the
/// fields are options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Forwarding {
    /// Permits `direct_tcp` channels (the client's `-L` and `-D`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_local: Option<bool>,
    /// Permits `tcpip_forward` (the client's `-R`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_remote: Option<bool>,
    /// Lets a remote forward bind to other than loopback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_ports: Option<bool>,
}

impl Forwarding {
    fn is_empty(&self) -> bool {
        *self == Forwarding::default()
    }

    /// The three settings with the defaults filled in: allow local,
    /// allow remote, gateway ports.
    #[must_use]
    pub fn resolved(&self) -> (bool, bool, bool) {
        (
            self.allow_local.unwrap_or(DEFAULT_FORWARDING_ALLOW_LOCAL),
            self.allow_remote.unwrap_or(DEFAULT_FORWARDING_ALLOW_REMOTE),
            self.gateway_ports
                .unwrap_or(DEFAULT_FORWARDING_GATEWAY_PORTS),
        )
    }
}

/// One `[[listener]]` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Listener {
    /// A transport name; empty is the default.
    pub transport: String,
    /// `tcp:host:port`, `unix:/path`, for quic `host:port`, for pigeonhole
    /// a label naming the service's directory under `state_dir`.
    pub listen: String,
    /// A protocol file, by its name.
    pub protocol: String,
    /// The kpclientd socket of the pigeonhole transport.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub daemon: String,
    /// The pigeonhole transport's state directory: the service key and
    /// database, per label.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state_dir: String,
    /// For the quic transport, how long a connection whose client has
    /// vanished (suspended, offline) is kept, and with it the client's
    /// shell, waiting for the client to roam back (QUIC
    /// `max_idle_timeout`; the smaller of the two sides' values applies).
    /// Unset is the transport's default, a year, so a session waits for
    /// its client as mosh's does.
    #[serde(skip_serializing_if = "Duration::is_zero")]
    pub idle_timeout: Duration,
}

impl Listener {
    /// The entry's transport settings.
    #[must_use]
    pub fn transport_options(&self) -> crate::transport::Options {
        crate::transport::Options {
            daemon: self.daemon.clone(),
            state_dir: self.state_dir.clone(),
            idle_timeout: self.idle_timeout.0,
            ..crate::transport::Options::default()
        }
    }
}

impl Server {
    /// Fills the defaults and refuses a configuration without a listen
    /// address (PLAN D5: the server never falls back to a default port).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoListener`].
    pub fn validate(&mut self) -> Result<(), Error> {
        if self.host_key.is_empty() {
            self.host_key = format!("{SYSTEM_CONFIG_DIR}/{HOST_KEY_FILE}");
        }
        if self.protocols.is_empty() {
            self.protocols = format!("{SYSTEM_CONFIG_DIR}/{PROTOCOLS_DIR}");
        }
        if self.accept_env.is_none() {
            self.accept_env = Some(DEFAULT_ACCEPT_ENV.iter().map(ToString::to_string).collect());
        }
        if self.file.root.is_empty() {
            self.file.root = DEFAULT_FILE_ROOT.to_string();
        }
        let root = &self.file.root;
        if root != DEFAULT_FILE_ROOT && !root.starts_with("~/") && !Path::new(root).is_absolute() {
            return Err(Error::FileRoot(root.clone()));
        }
        match self.sandbox.as_str() {
            "" => self.sandbox = DEFAULT_SANDBOX.to_string(),
            SANDBOX_REQUIRED | SANDBOX_BEST_EFFORT => {}
            other => return Err(Error::SandboxPolicy(other.to_string())),
        }
        if self.listeners.is_empty() {
            return Err(Error::NoListener(String::new()));
        }
        for (i, l) in self.listeners.iter().enumerate() {
            if l.listen.is_empty() {
                return Err(Error::NoListener(format!(" (listener {})", i + 1)));
            }
        }
        Ok(())
    }

    /// Whether an env request for `name` is honoured.
    #[must_use]
    pub fn env_accepted(&self, name: &str) -> bool {
        self.accept_env
            .as_ref()
            .is_some_and(|names| names.iter().any(|n| n == name))
    }
}

impl Client {
    /// The `[[host]]` entry with that name.
    #[must_use]
    pub fn host(&self, name: &str) -> Option<&Host> {
        self.hosts.iter().find(|h| h.name == name)
    }
}

/// Decodes TOML strictly into `T`, naming the file in errors.
pub(crate) fn decode<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T, Error> {
    toml::from_str(text).map_err(|e| Error::Decode {
        path: path.display().to_string(),
        message: e.to_string(),
    })
}

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| Error::io(path, e))
}

/// Reads `config.toml`.
///
/// # Errors
///
/// Returns [`Error::Io`] (see [`Error::is_not_found`]) and
/// [`Error::Decode`].
pub fn load_client(path: &Path) -> Result<Client, Error> {
    decode(path, &read(path)?)
}

/// Reads and validates `noiseshd.toml`.
///
/// # Errors
///
/// Returns [`Error::Io`], [`Error::Decode`] and [`Error::NoListener`].
pub fn load_server(path: &Path) -> Result<Server, Error> {
    let mut server: Server = decode(path, &read(path)?)?;
    server.validate()?;
    Ok(server)
}

/// `$XDG_CONFIG_HOME/noisesh`, by default `~/.config/noisesh`.
///
/// # Errors
///
/// Returns [`NoHomeError`] if neither the variable nor `$HOME` is set.
pub fn config_dir() -> Result<PathBuf, NoHomeError> {
    xdg_dir("XDG_CONFIG_HOME", ".config")
}

/// The operator's authorized file for an account,
/// `/etc/noisesh/authorized.d/<user>.toml`. The name must be a plain file
/// name.
///
/// # Errors
///
/// Returns [`Error::UserName`] for a name that is empty, starts with a dot
/// or holds a path separator.
pub fn system_authorized_path(user: &str) -> Result<PathBuf, Error> {
    if user.is_empty() || user.starts_with('.') || user.contains('/') {
        return Err(Error::UserName(user.to_string()));
    }
    Ok(Path::new(SYSTEM_CONFIG_DIR)
        .join(AUTHORIZED_DIR)
        .join(format!("{user}{PROTOCOL_FILE_SUFFIX}")))
}

/// An account's own authorized file, at the XDG default under its home
/// directory: `<home>/.config/noisesh/authorized.toml`. A server cannot see
/// the user's environment, so nothing else is honoured.
#[must_use]
pub fn user_authorized_path(home: &str) -> PathBuf {
    Path::new(home)
        .join(".config")
        .join(APP_DIR)
        .join(AUTHORIZED_FILE)
}

/// `$XDG_DATA_HOME/noisesh`, by default `~/.local/share/noisesh`.
///
/// # Errors
///
/// Returns [`NoHomeError`] if neither the variable nor `$HOME` is set.
pub fn data_dir() -> Result<PathBuf, NoHomeError> {
    xdg_dir("XDG_DATA_HOME", ".local/share")
}

fn xdg_dir(variable: &'static str, fallback: &str) -> Result<PathBuf, NoHomeError> {
    if let Some(base) = env::var_os(variable).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(base).join(APP_DIR));
    }
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .ok_or(NoHomeError(variable))?;
    Ok(PathBuf::from(home).join(fallback).join(APP_DIR))
}
/// Why the runtime directory cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeDirError {
    /// The fallback directory exists but is not a private directory of
    /// this uid.
    #[error("config: unsafe runtime directory: {0}")]
    Unsafe(String),
    /// Creating or inspecting it failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The directory for noisesh's sockets: `$XDG_RUNTIME_DIR/noisesh`, or
/// without `XDG_RUNTIME_DIR` a private `$TMPDIR/noisesh-<uid>` (mode 0700,
/// as tmux does with `/tmp/tmux-<uid>`). Since another user could create
/// that path first, it must be a real directory owned by this uid with no
/// group or other access.
///
/// # Errors
///
/// Returns [`RuntimeDirError::Unsafe`] for a fallback directory that is
/// not private, or the error creating it.
pub fn runtime_dir() -> Result<PathBuf, RuntimeDirError> {
    if let Some(base) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(base).join(APP_DIR));
    }
    let uid = sys::uid();
    let dir = env::temp_dir().join(format!("{RUNTIME_FALLBACK_PREFIX}{uid}"));
    if let Err(e) = DirBuilder::new().mode(RUNTIME_DIR_MODE).create(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e.into());
    }
    let meta = fs::symlink_metadata(&dir)?;
    let shown = dir.display();
    if !meta.is_dir() {
        return Err(RuntimeDirError::Unsafe(format!(
            "{shown} is not a directory"
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & !RUNTIME_DIR_MODE != 0 {
        return Err(RuntimeDirError::Unsafe(format!(
            "{shown} has mode {mode:04o}"
        )));
    }
    if meta.uid() != uid {
        return Err(RuntimeDirError::Unsafe(format!(
            "{shown} is not owned by uid {uid}"
        )));
    }
    Ok(dir)
}

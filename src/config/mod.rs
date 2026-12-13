//! Configuration files and where noisesh keeps them (spec section 9, PLAN
//! section 6), as noiseshell_go's `config` reads and writes them: the
//! client's `config.toml`, the server's `noiseshd.toml`, `known_hosts.toml`
//! and `authorized.toml`, all TOML decoded strictly (unknown keys are
//! errors), under the XDG base directories, and the runtime directory
//! for sockets.

mod files;
mod resolve;

use std::env;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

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
}

/// One `[[listener]]` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Listener {
    /// A transport name; empty is the default.
    pub transport: String,
    /// `tcp:host:port`, `unix:/path` or, for quic, `host:port`.
    pub listen: String,
    /// A protocol file, by its name.
    pub protocol: String,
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

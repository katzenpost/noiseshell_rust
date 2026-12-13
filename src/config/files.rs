//! `known_hosts.toml` and `authorized.toml`: keys as standard padded
//! base64 of the raw public key, schemes by canonical hpqc name. Updates
//! to known_hosts are serialised across processes with a flock on a lock
//! file beside it, and every save writes a uniquely named file and renames
//! it into place.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{DIR_MODE, Error, PRIVATE_FILE_MODE, decode};

/// The lock file beside known_hosts.
const LOCK_SUFFIX: &str = ".lock";

/// A byte string stored as standard base64 text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Base64(pub Vec<u8>);

impl Serialize for Base64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Base64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Base64, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD
            .decode(text.as_bytes())
            .map(Base64)
            .map_err(|e| serde::de::Error::custom(format!("key is not base64: {e}")))
    }
}

/// `known_hosts.toml`: the pinned static key of every server this client
/// has accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KnownHostsFile {
    /// The `[[host]]` entries.
    #[serde(rename = "host")]
    pub hosts: Vec<KnownHost>,
}

/// One pinned host, keyed by the address as dialed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KnownHost {
    /// The dialed `host:port`.
    pub address: String,
    /// The key's canonical hpqc scheme name.
    pub scheme: String,
    /// The public key.
    pub key: Base64,
    /// A note.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// `authorized.toml`: the static keys allowed to log in as the user whose
/// config directory holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthorizedFile {
    /// The `[[key]]` entries.
    #[serde(rename = "key")]
    pub keys: Vec<AuthorizedKey>,
}

/// One authorized key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthorizedKey {
    /// The key's hpqc scheme name.
    pub scheme: String,
    /// The public key.
    pub key: Base64,
    /// A note.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl KnownHostsFile {
    /// The entry for `address`.
    #[must_use]
    pub fn lookup(&self, address: &str) -> Option<&KnownHost> {
        self.hosts.iter().find(|h| h.address == address)
    }

    /// Records `host`, replacing an entry for the same address.
    pub fn add(&mut self, host: KnownHost) {
        match self.hosts.iter_mut().find(|h| h.address == host.address) {
            Some(existing) => *existing = host,
            None => self.hosts.push(host),
        }
    }
}

impl AuthorizedFile {
    /// Whether `(scheme, key)` is listed; scheme names compare
    /// case-insensitively, as hpqc's registries do.
    #[must_use]
    pub fn authorized(&self, scheme: &str, key: &[u8]) -> bool {
        self.keys
            .iter()
            .any(|k| k.scheme.eq_ignore_ascii_case(scheme) && k.key.0 == key)
    }
}

fn load_optional<T: Default + serde::de::DeserializeOwned>(path: &Path) -> Result<T, Error> {
    match fs::read_to_string(path) {
        Ok(text) => decode(path, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(Error::io(path, e)),
    }
}

/// Reads known_hosts; a missing file is an empty set.
///
/// # Errors
///
/// Returns [`Error::Io`] and [`Error::Decode`].
pub fn load_known_hosts(path: &Path) -> Result<KnownHostsFile, Error> {
    load_optional(path)
}

/// Reads authorized.toml; a missing file is an empty set.
///
/// # Errors
///
/// Returns [`Error::Io`] and [`Error::Decode`].
pub fn load_authorized(path: &Path) -> Result<AuthorizedFile, Error> {
    load_optional(path)
}

/// Writes known_hosts atomically; use [`update_known_hosts`] for a
/// load-modify-save.
///
/// # Errors
///
/// Returns [`Error::Io`].
pub fn save_known_hosts(path: &Path, file: &KnownHostsFile) -> Result<(), Error> {
    save_atomic(path, file)
}

/// Writes authorized.toml atomically.
///
/// # Errors
///
/// Returns [`Error::Io`].
pub fn save_authorized(path: &Path, file: &AuthorizedFile) -> Result<(), Error> {
    save_atomic(path, file)
}

/// Loads known_hosts, applies `change` and saves the result, holding an
/// exclusive flock on the lock file beside it throughout, so concurrent
/// updates from several processes all land. An error from `change`
/// aborts without saving.
///
/// # Errors
///
/// Returns [`Error::Io`], [`Error::Decode`] and `change`'s error.
pub fn update_known_hosts(
    path: &Path,
    change: impl FnOnce(&mut KnownHostsFile) -> Result<(), Error>,
) -> Result<(), Error> {
    let lock_path = PathBuf::from(format!("{}{LOCK_SUFFIX}", path.display()));
    let _lock = lock_file(&lock_path)?;
    let mut file = load_known_hosts(path)?;
    change(&mut file)?;
    save_atomic(path, &file)
}

fn create_dir(dir: &Path) -> Result<(), Error> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(|e| Error::io(dir, e))
}

use std::os::unix::fs::DirBuilderExt;

/// An exclusive flock, released when the file is dropped.
fn lock_file(path: &Path) -> Result<File, Error> {
    if let Some(dir) = path.parent() {
        create_dir(dir)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    loop {
        match flock(&file, FlockOperation::LockExclusive) {
            Ok(()) => return Ok(file),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(Error::io(path, e.into())),
        }
    }
}

/// Writes a uniquely named file beside `path` and renames it into place,
/// so a crash leaves one complete file and concurrent writers never share
/// a temporary file.
fn save_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), Error> {
    let text = toml::to_string(value).map_err(|e| Error::Decode {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    create_dir(dir)?;
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (tmp_path, mut tmp) = create_unique(dir, &base)?;
    let written = tmp
        .set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
        .and_then(|()| tmp.write_all(text.as_bytes()))
        .and_then(|()| tmp.sync_all());
    drop(tmp);
    let result = written.and_then(|()| fs::rename(&tmp_path, path));
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::io(path, e));
    }
    Ok(())
}

/// Creates `<dir>/.<base>.<random>.tmp` exclusively.
fn create_unique(dir: &Path, base: &str) -> Result<(PathBuf, File), Error> {
    for _ in 0..16 {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|e| Error::io(dir, std::io::Error::other(e)))?;
        let name = format!(".{base}.{}.tmp", hex_lower(&suffix));
        let candidate = dir.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(Error::io(&candidate, e)),
        }
    }
    Err(Error::io(
        dir,
        std::io::Error::other("no unique temporary file name"),
    ))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

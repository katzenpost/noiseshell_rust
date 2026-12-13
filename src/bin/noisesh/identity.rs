//! The client's identity key: which file, and its passphrase.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::PathBuf;

use noisesh::agent::{self, StaticKey};
use noisesh::config;
use noisesh::keyfile::{self, Key};
use secrecy::{ExposeSecret, SecretSlice, SecretString};

/// The default key file name in the keys directory, `id_<scheme>`.
const IDENTITY_PREFIX: &str = "id_";
/// Interactive passphrase prompts before giving up.
const MAX_PASSPHRASE_TRIES: usize = 3;
/// The longest passphrase read from a descriptor.
const MAX_PASSPHRASE_SIZE: u64 = 4096;

/// The candidate key files in order: `-i` files, the host entry's
/// identity (a path, or a name under the keys directory), then the
/// default `id_<scheme>`.
pub fn paths(
    explicit: &[String],
    host_identity: &str,
    scheme: &str,
) -> Result<Vec<PathBuf>, String> {
    if !explicit.is_empty() {
        return Ok(explicit.iter().map(PathBuf::from).collect());
    }
    let keys = config::data_dir()
        .map_err(|e| e.to_string())?
        .join(config::KEYS_DIR);
    if !host_identity.is_empty() {
        if host_identity.contains('/') {
            return Ok(vec![PathBuf::from(host_identity)]);
        }
        return Ok(vec![keys.join(host_identity)]);
    }
    Ok(vec![keys.join(format!(
        "{IDENTITY_PREFIX}{}",
        scheme.to_lowercase()
    ))])
}

/// Picks the first candidate whose scheme matches and decrypts it: with
/// the empty passphrase first, then from `--passphrase-fd`, then by
/// prompting on the terminal.
pub fn load(
    paths: &[PathBuf],
    scheme: &str,
    passphrase_fd: Option<i32>,
) -> Result<(StaticKey, PathBuf), String> {
    let mut missing = Vec::new();
    for path in paths {
        let file = match keyfile::load(path) {
            Ok(f) => f,
            Err(keyfile::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(path.display().to_string());
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if !file.header.scheme.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let key = decrypt(path, &file, passphrase_fd)?;
        let static_key = agent::soft_key(&key).map_err(|e| e.to_string())?;
        return Ok((static_key, path.clone()));
    }
    let joined = paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if missing.len() == paths.len() {
        return Err(format!(
            "no identity key: pass -i, set identity in the [[host]] entry, or create \
             $XDG_DATA_HOME/noisesh/keys/id_<scheme> with noisesh-keygen key new (looked for {})",
            missing.join(", ")
        ));
    }
    Err(format!(
        "no identity key matches the protocol's scheme {scheme} (candidates: {joined})"
    ))
}

fn decrypt(
    path: &std::path::Path,
    file: &keyfile::File,
    passphrase_fd: Option<i32>,
) -> Result<Key, String> {
    let failed = |e: keyfile::Error| format!("{}: {e}", path.display());
    match file.decrypt(b"") {
        Ok(key) => return Ok(key),
        Err(keyfile::Error::Passphrase) => {}
        Err(e) => return Err(failed(e)),
    }
    if let Some(fd) = passphrase_fd {
        let passphrase = read_passphrase_fd(fd)?;
        return file.decrypt(passphrase.expose_secret()).map_err(failed);
    }
    if !has_terminal() {
        return Err("identity key needs a passphrase and there is no terminal to ask on".into());
    }
    for _ in 0..MAX_PASSPHRASE_TRIES {
        let prompt = format!("Enter passphrase for {}: ", path.display());
        let passphrase =
            SecretString::from(rpassword::prompt_password(prompt).map_err(|e| e.to_string())?);
        match file.decrypt(passphrase.expose_secret().as_bytes()) {
            Ok(key) => return Ok(key),
            Err(keyfile::Error::Passphrase) => {}
            Err(e) => return Err(failed(e)),
        }
    }
    Err(failed(keyfile::Error::Passphrase))
}

/// Whether `/dev/tty` is a terminal this process can open.
pub fn has_terminal() -> bool {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok_and(|tty| noisesh::term::is_terminal(&tty))
}

/// Reads a passphrase from an inherited descriptor, stripping trailing
/// newlines. The descriptor is duplicated, not taken: it stays open.
fn read_passphrase_fd(fd: i32) -> Result<SecretSlice<u8>, String> {
    let bad = || format!("--passphrase-fd: {fd} is not an open file descriptor");
    let borrowed = borrow_fd(fd).ok_or_else(bad)?;
    let owned = rustix::io::dup(borrowed).map_err(|_| bad())?;
    let mut bytes = Vec::new();
    File::from(owned)
        .take(MAX_PASSPHRASE_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let secret = SecretSlice::from(bytes);
    let exposed = secret.expose_secret();
    if exposed.len() as u64 > MAX_PASSPHRASE_SIZE {
        return Err(format!("passphrase exceeds {MAX_PASSPHRASE_SIZE} bytes"));
    }
    let end = exposed
        .iter()
        .rposition(|b| *b != b'\n' && *b != b'\r')
        .map_or(0, |i| i + 1);
    Ok(SecretSlice::from(exposed[..end].to_vec()))
}

/// Borrows a descriptor number the user handed to the process, after
/// checking that it is open.
#[allow(unsafe_code)]
fn borrow_fd(fd: i32) -> Option<BorrowedFd<'static>> {
    if fd < 0 {
        return None;
    }
    // SAFETY: the descriptor is the one the user passed to the process for
    // the passphrase (as with ssh's and gpg's --passphrase-fd); it is only
    // used to dup it at once, and fcntl confirms it is open first.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    rustix::io::fcntl_getfd(borrowed.as_fd()).ok()?;
    Some(borrowed)
}

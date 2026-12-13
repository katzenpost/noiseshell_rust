//! The client's identity key: which file, and its passphrase.

use std::fs::File;
use std::io::Read;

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
    let owned = noisesh::sys::dup_inherited(fd).map_err(|_| bad())?;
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

/// The `-o` key that selects the agent socket: a path, or `none` to use an
/// on-disk identity file instead.
pub const OPTION_IDENTITY_AGENT: &str = "IdentityAgent";

/// An identity backed by noisesh-agent, or none when the agent should not
/// or cannot be used, so that the caller falls back to a key file, as
/// Go's noisesh chooses. `-o IdentityAgent=none` disables it, `=path`
/// names a socket, and otherwise the default socket is used when it
/// exists. The identity is the one whose fingerprint `-i` (a private or
/// public key file) or the host entry's identity names, else the first
/// whose scheme is the protocol's. Every operation is bound to `dest`, the
/// protocol's hash and the known host key, when there is one.
pub fn from_agent(
    identity_agent: Option<&str>,
    wanted: &[String],
    protocol: &noisesh::protocol::Protocol,
    dest: &str,
    known_host_key: Option<Vec<u8>>,
) -> Result<Option<(StaticKey, String)>, String> {
    use noisesh::agent::client::{self, Client};
    use noisesh::agent::wire::Binding;
    let Some(socket) = agent_socket(identity_agent) else {
        return Ok(None);
    };
    let agent = match Client::dial(&socket) {
        Ok(c) => c,
        Err(client::Error::NoAgent) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let ids = agent.list().map_err(|e| e.to_string())?;
    let want: Vec<String> = wanted
        .iter()
        .filter(|p| !p.is_empty())
        .filter_map(|p| fingerprint_of(std::path::Path::new(p)))
        .collect();
    let Some(info) = pick_identity(&ids, protocol.scheme_name(), &want) else {
        return Ok(None);
    };
    let binding = Binding {
        protocol_hash: noisesh::noise::prologue(protocol, &[]),
        peer_static: known_host_key.unwrap_or_default(),
        handshake_hash: Vec::new(),
    };
    let fingerprint = info.fingerprint.clone();
    let key = client::static_key(std::sync::Arc::new(agent), info, dest, binding);
    Ok(Some((key, fingerprint)))
}

/// The agent socket from `-o IdentityAgent`, else the default when it
/// exists, else none.
fn agent_socket(identity_agent: Option<&str>) -> Option<PathBuf> {
    if let Some(value) = identity_agent {
        if value.eq_ignore_ascii_case("none") {
            return None;
        }
        return Some(expand_tilde(value));
    }
    let path = noisesh::agent::client::socket_path().ok()?;
    path.exists().then_some(path)
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

/// The fingerprint of a private or public key file.
fn fingerprint_of(path: &std::path::Path) -> Option<String> {
    if let Ok(file) = keyfile::load(path) {
        return Some(file.header.fingerprint());
    }
    let bytes = std::fs::read(path).ok()?;
    // Only the fingerprint is needed, the same for either reading of an
    // ambiguous scheme name.
    let first = keyfile::parse_public_pem_any_kind(&bytes)
        .ok()?
        .into_iter()
        .next()?;
    Some(keyfile::fingerprint(&first.scheme, &first.public))
}

/// An identity whose fingerprint is wanted (when `-i` named resolvable
/// keys) and whose scheme matches, else the first of the matching scheme.
fn pick_identity<'a>(
    ids: &'a [noisesh::agent::wire::IdentityInfo],
    scheme: &str,
    want: &[String],
) -> Option<&'a noisesh::agent::wire::IdentityInfo> {
    let matching =
        |id: &&noisesh::agent::wire::IdentityInfo| id.scheme.eq_ignore_ascii_case(scheme);
    if !want.is_empty() {
        // -i named a key the agent does not hold: fall back to the file.
        return want
            .iter()
            .find_map(|fp| ids.iter().filter(matching).find(|id| id.fingerprint == *fp));
    }
    ids.iter().find(matching)
}

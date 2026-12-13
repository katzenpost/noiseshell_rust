//! The subcommands that manage a running agent.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use noisesh::agent::client::{self, Client};
use noisesh::agent::wire::Constraints;
use noisesh::keyfile::{self, Key, MAX_PEM_SIZE};
use secrecy::{ExposeSecret, SecretString};

use crate::cli::AddArgs;
use crate::{Failure, lifetime};

/// Passphrase tries for a key file before giving up.
const MAX_PASSPHRASE_TRIES: usize = 3;

/// Connects to the running agent.
fn dial() -> Result<Client, Failure> {
    Ok(Client::dial(&client::socket_path()?)?)
}

/// The private part of a decrypted key.
fn private_bytes(key: &Key) -> &[u8] {
    key.private.expose_secret()
}

/// `add`: decrypts the key file here, as ssh-add does, and sends the
/// private part to the agent.
pub fn add(args: &AddArgs, out: &mut impl Write) -> Result<(), Failure> {
    let lifetime_seconds = lifetime::lifetime_seconds(&args.lifetime).map_err(Failure::msg)?;
    let key = load_and_decrypt(&args.keyfile)?;
    let client = dial()?;
    let constraints = Constraints {
        hosts: args.hosts.clone(),
        confirm: args.confirm,
        lifetime_seconds,
    };
    client.add(
        key.kind,
        &key.scheme,
        &key.comment,
        private_bytes(&key),
        constraints,
    )?;
    writeln!(
        out,
        "added {} {}",
        keyfile::fingerprint(&key.scheme, &key.public),
        key.scheme
    )?;
    Ok(())
}

/// Reads a key file and decrypts it: with the empty passphrase first, then
/// by prompting on the terminal.
fn load_and_decrypt(path: &Path) -> Result<Key, Failure> {
    let file = keyfile::load(path)?;
    match file.decrypt(b"") {
        Ok(key) => return Ok(key),
        Err(keyfile::Error::Passphrase) => {}
        Err(e) => return Err(e.into()),
    }
    for _ in 0..MAX_PASSPHRASE_TRIES {
        let passphrase = read_passphrase(&format!("Enter passphrase for {}: ", path.display()))?;
        match file.decrypt(passphrase.expose_secret().as_bytes()) {
            Ok(key) => return Ok(key),
            Err(keyfile::Error::Passphrase) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(Failure::msg(format!(
        "{}: {}",
        path.display(),
        keyfile::Error::Passphrase
    )))
}

/// Reads a passphrase from the controlling terminal.
fn read_passphrase(prompt: &str) -> Result<SecretString, Failure> {
    rpassword::prompt_password(prompt)
        .map(SecretString::from)
        .map_err(|_| Failure::msg("no terminal to prompt on"))
}

/// `list`.
pub fn list(out: &mut impl Write) -> Result<(), Failure> {
    let ids = dial()?.list()?;
    if ids.is_empty() {
        writeln!(out, "the agent has no identities")?;
        return Ok(());
    }
    for id in ids {
        if id.comment.is_empty() {
            writeln!(out, "{} {}", id.fingerprint, id.scheme)?;
        } else {
            writeln!(out, "{} {} {}", id.fingerprint, id.scheme, id.comment)?;
        }
    }
    Ok(())
}

/// `remove`: by fingerprint, or by a private or public key file.
pub fn remove(target: &str) -> Result<(), Failure> {
    let fingerprint = fingerprint_of(Path::new(target)).unwrap_or_else(|| target.to_string());
    dial()?.remove(&fingerprint)?;
    Ok(())
}

/// The fingerprint of a private or public key file, which is the same
/// whichever kind an ambiguous scheme name (x25519) is read as.
fn fingerprint_of(path: &Path) -> Option<String> {
    if let Ok(file) = keyfile::load(path) {
        return Some(file.header.fingerprint());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_PEM_SIZE)
        .read_to_end(&mut bytes)
        .ok()?;
    let public = keyfile::parse_public_pem_any_kind(&bytes).ok()?;
    let first = public.first()?;
    Some(keyfile::fingerprint(&first.scheme, &first.public))
}

/// `remove-all`.
pub fn remove_all() -> Result<(), Failure> {
    dial()?.remove_all()?;
    Ok(())
}

/// `lock`.
pub fn lock() -> Result<(), Failure> {
    let passphrase = read_passphrase("Lock passphrase: ")?;
    dial()?.lock(passphrase.expose_secret().as_bytes())?;
    Ok(())
}

/// `unlock`.
pub fn unlock() -> Result<(), Failure> {
    let passphrase = read_passphrase("Unlock passphrase: ")?;
    dial()?.unlock(passphrase.expose_secret().as_bytes())?;
    Ok(())
}

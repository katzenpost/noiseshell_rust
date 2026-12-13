//! `noisesh-keygen key`: new, pub, passwd and fingerprint.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use noisesh::config;
use noisesh::fingerprint;
use noisesh::keyfile::{
    self, AMBIGUOUS, DEFAULT_ARGON2_THREADS, KdfParams, Key, KeyKind, MAX_PEM_SIZE,
};
use secrecy::ExposeSecret;

use crate::cli::{KdfArgs, KeyNewArgs, KeyPasswdArgs, NewPassphraseArgs, PassphraseArgs};
use crate::passphrase::Source;
use crate::{Error, file_error};

const PROMPT: &str = "Enter passphrase: ";
const PROMPT_OLD: &str = "Enter old passphrase: ";
const PROMPT_NEW: &str = "Enter new passphrase: ";
/// The file name prefix of a key in the keys directory: `id_<scheme>`.
const DEFAULT_KEY_PREFIX: &str = "id_";

/// `key new`.
pub fn new(args: &KeyNewArgs, out: &mut impl Write) -> Result<(), Error> {
    if args.kind.is_empty() || args.scheme.is_empty() {
        return Err(Error::KindAndSchemeRequired);
    }
    let kind = KeyKind::from_name(&args.kind).ok_or_else(|| {
        keyfile::Error::Format(format!("unknown kind {:?} (want kem or nike)", args.kind))
    })?;
    let mut key = Key::generate(kind, &args.scheme)?;
    key.comment.clone_from(&args.comment);
    let path = match &args.out {
        Some(path) => path.clone(),
        None => default_key_path(&key.scheme)?,
    };
    // Refuse before prompting: a passphrase typed for a key that is then
    // not written is wasted, and the refusal reads like a hang.
    let mut public_path = path.as_os_str().to_owned();
    public_path.push(keyfile::PUBLIC_SUFFIX);
    refuse_existing(&[&path, Path::new(&public_path)])?;
    let passphrase = current_passphrase(&args.passphrase).read(true, PROMPT)?;
    let file = key.encrypt(passphrase.expose_secret(), kdf_params(&args.kdf))?;
    keyfile::save(&path, &file)?;
    let public_path = keyfile::save_public(&path, &file.header)?;
    writeln!(
        out,
        "private key: {}\npublic key:  {}\nfingerprint: {} {}",
        path.display(),
        public_path.display(),
        file.header.fingerprint(),
        file.header.scheme
    )?;
    Ok(())
}

/// `key pub`.
pub fn public(path: &Path, out: &mut impl Write) -> Result<(), Error> {
    let file = keyfile::load(path)?;
    out.write_all(file.header.public_pem()?.as_bytes())?;
    Ok(())
}

/// `key fingerprint`: of a private key file, or else of a public one;
/// with `visual`, the identicon and words follow, in colour on a colour
/// terminal.
pub fn fingerprint(path: &Path, visual: bool, out: &mut impl Write) -> Result<(), Error> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_PEM_SIZE + 1).read_to_end(&mut bytes))
        .map_err(|e| file_error(path, e))?;
    if bytes.len() as u64 > MAX_PEM_SIZE {
        return Err(keyfile::Error::Format(format!(
            "{} exceeds {MAX_PEM_SIZE} bytes",
            path.display()
        ))
        .into());
    }
    if let Ok(file) = keyfile::File::from_pem(&bytes) {
        let header = &file.header;
        let mut line = format!("{} {}", header.fingerprint(), header.scheme);
        if !header.comment.is_empty() {
            line = format!("{line} {}", header.comment);
        }
        return print_fingerprint(out, &line, &header.fingerprint(), visual);
    }
    let readings = keyfile::parse_public_pem_any_kind(&bytes)?;
    let public = &readings[0];
    let mut line = format!(
        "{} {}",
        keyfile::fingerprint(&public.scheme, &public.public),
        public.scheme
    );
    if readings.len() > 1 {
        // The fingerprint is the same either way; the kind is not known.
        line = format!("{line} ({AMBIGUOUS})");
    }
    let fp = keyfile::fingerprint(&public.scheme, &public.public);
    print_fingerprint(out, &line, &fp, visual)
}

/// Writes `line` and, with `visual`, the identicon and words.
fn print_fingerprint(
    out: &mut impl Write,
    line: &str,
    fp: &str,
    visual: bool,
) -> Result<(), Error> {
    writeln!(out, "{line}")?;
    if !visual {
        return Ok(());
    }
    let colour = fingerprint::use_colour(std::io::stdout());
    let invalid = |e: fingerprint::Error| keyfile::Error::Format(e.to_string());
    let art = fingerprint::art(fp, colour).map_err(invalid)?;
    let words = fingerprint::words(fp).map_err(invalid)?;
    writeln!(out, "{art}words: {words}")?;
    Ok(())
}

/// `key passwd`: re-encrypts under a new passphrase with a fresh salt,
/// written beside the file and renamed over it so a crash leaves one valid
/// file.
pub fn passwd(args: &KeyPasswdArgs, out: &mut impl Write) -> Result<(), Error> {
    let path = &args.keyfile;
    let file = keyfile::load(path)?;
    let old = current_passphrase(&args.passphrase).read(false, PROMPT_OLD)?;
    let key = file.decrypt(old.expose_secret())?;
    let new = new_passphrase(&args.new_passphrase).read(true, PROMPT_NEW)?;
    let changed = key.encrypt(new.expose_secret(), kdf_params(&args.kdf))?;

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    keyfile::save(&temporary, &changed)?;
    if let Err(e) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(file_error(path, e));
    }
    writeln!(out, "passphrase changed: {}", path.display())?;
    Ok(())
}

/// Fails for the first of `paths` that exists, a dangling link included.
fn refuse_existing(paths: &[&Path]) -> Result<(), Error> {
    for path in paths {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(file_error(path, io::ErrorKind::AlreadyExists.into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(file_error(path, e)),
        }
    }
    Ok(())
}

fn kdf_params(args: &KdfArgs) -> KdfParams {
    KdfParams {
        time: args.kdf_time,
        memory_kib: args.kdf_memory,
        threads: DEFAULT_ARGON2_THREADS,
    }
}

fn default_key_path(scheme: &str) -> Result<PathBuf, Error> {
    let name = format!("{DEFAULT_KEY_PREFIX}{}", scheme.to_lowercase());
    Ok(config::data_dir()?.join(config::KEYS_DIR).join(name))
}

fn current_passphrase(args: &PassphraseArgs) -> Source<'_> {
    Source {
        file: args.passphrase_file.as_deref(),
        fd: args.passphrase_fd,
        none: args.no_passphrase,
        file_flag: "passphrase-file",
        fd_flag: "passphrase-fd",
        none_flag: "no-passphrase",
    }
}

fn new_passphrase(args: &NewPassphraseArgs) -> Source<'_> {
    Source {
        file: args.new_passphrase_file.as_deref(),
        fd: args.new_passphrase_fd,
        none: args.new_no_passphrase,
        file_flag: "new-passphrase-file",
        fd_flag: "new-passphrase-fd",
        none_flag: "new-no-passphrase",
    }
}

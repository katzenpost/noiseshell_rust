//! Where noisesh keeps its files: the XDG base directories, and the
//! runtime directory for sockets.

use std::env;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;

use crate::sys;

/// The directory name under each XDG base directory.
pub const APP_DIR: &str = "noisesh";
/// Protocol files, under the config directory.
pub const PROTOCOLS_DIR: &str = "protocols";
/// Key files, under the data directory.
pub const KEYS_DIR: &str = "keys";

/// Without `$XDG_RUNTIME_DIR` the runtime directory is `$TMPDIR/` this
/// prefix and the uid.
pub const RUNTIME_FALLBACK_PREFIX: &str = "noisesh-";
/// The permissions of the fallback runtime directory.
pub const RUNTIME_DIR_MODE: u32 = 0o700;

/// Why a directory cannot be found.
#[derive(Debug, thiserror::Error)]
#[error("config: {0} is unset and there is no home directory")]
pub struct NoHomeError(&'static str);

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

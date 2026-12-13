//! Where noisesh keeps its files: the XDG base directories.

use std::env;
use std::path::PathBuf;

/// The directory name under each XDG base directory.
pub const APP_DIR: &str = "noisesh";
/// Protocol files, under the config directory.
pub const PROTOCOLS_DIR: &str = "protocols";
/// Key files, under the data directory.
pub const KEYS_DIR: &str = "keys";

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

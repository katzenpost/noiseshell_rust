//! Saving and loading key files.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::{
    DIR_MODE, Error, File, Header, MAX_PEM_SIZE, PRIVATE_FILE_MODE, PUBLIC_FILE_MODE, PUBLIC_SUFFIX,
};

/// Writes a private key file with [`PRIVATE_FILE_MODE`], creating parent
/// directories with [`DIR_MODE`]. An existing file is never overwritten.
///
/// # Errors
///
/// Returns [`Error::Io`], with kind `AlreadyExists` if the file exists.
pub fn save(path: &Path, file: &File) -> Result<(), Error> {
    Ok(write_new(
        path,
        file.to_pem().as_bytes(),
        PRIVATE_FILE_MODE,
    )?)
}

/// Writes the header's public key beside `path` (`path` + [`PUBLIC_SUFFIX`])
/// with [`PUBLIC_FILE_MODE`] and returns that path.
///
/// # Errors
///
/// Returns [`Error::Io`] or the errors of [`Header::public_pem`].
pub fn save_public(path: &Path, header: &Header) -> Result<PathBuf, Error> {
    let mut public_path = path.as_os_str().to_owned();
    public_path.push(PUBLIC_SUFFIX);
    let public_path = PathBuf::from(public_path);
    write_new(
        &public_path,
        header.public_pem()?.as_bytes(),
        PUBLIC_FILE_MODE,
    )?;
    Ok(public_path)
}

/// Reads and parses a private key file; nothing is decrypted.
///
/// # Errors
///
/// Returns [`Error::Io`] or [`Error::Format`], including for a file over
/// [`MAX_PEM_SIZE`].
pub fn load(path: &Path) -> Result<File, Error> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_PEM_SIZE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PEM_SIZE {
        return Err(Error::Format(format!(
            "{} exceeds {MAX_PEM_SIZE} bytes",
            path.display()
        )));
    }
    File::from_pem(&bytes)
}

/// Writes a new file with the given mode, creating its parent directories
/// with [`DIR_MODE`]. An existing file is never overwritten.
///
/// # Errors
///
/// Returns an I/O error, with kind `AlreadyExists` if the file exists.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

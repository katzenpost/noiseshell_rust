//! Where a passphrase comes from: a file, an inherited file descriptor,
//! nothing (explicitly), or the terminal.

use std::fs::File;
use std::io::{self, Read};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

/// The longest passphrase read from a file or descriptor.
const MAX_PASSPHRASE_SIZE: u64 = 4096;
const PROMPT_AGAIN: &str = "Enter same passphrase again: ";

/// Why a passphrase could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("empty passphrase; pass --{0} to store the key unprotected")]
    Empty(&'static str),
    #[error("passphrases do not match")]
    Mismatch,
    #[error("no terminal to prompt on; use --{0} or --{1}")]
    NoTerminal(&'static str, &'static str),
    #[error("passphrase exceeds {MAX_PASSPHRASE_SIZE} bytes")]
    TooLong,
    #[error("--{flag} {fd}: not a valid file descriptor")]
    BadDescriptor { flag: &'static str, fd: i32 },
    #[error("{path}: {source}")]
    File { path: PathBuf, source: io::Error },
    #[error("reading the passphrase: {0}")]
    Io(#[from] io::Error),
}

/// One set of passphrase flags and their names, for error messages.
pub struct Source<'a> {
    pub file: Option<&'a Path>,
    pub fd: Option<i32>,
    pub none: bool,
    pub file_flag: &'static str,
    pub fd_flag: &'static str,
    pub none_flag: &'static str,
}

impl Source<'_> {
    /// Reads the passphrase. `confirm` asks the terminal twice. An empty
    /// passphrase is an error unless the "none" flag was given.
    pub fn read(&self, confirm: bool, prompt: &str) -> Result<SecretSlice<u8>, Error> {
        if self.none {
            return Ok(SecretSlice::from(Vec::new()));
        }
        let passphrase = match (self.file, self.fd) {
            (Some(path), _) => read_file(path)?,
            (None, Some(fd)) => read_descriptor(fd, self.fd_flag)?,
            (None, None) => self.read_terminal(confirm, prompt)?,
        };
        if passphrase.expose_secret().is_empty() {
            return Err(Error::Empty(self.none_flag));
        }
        Ok(passphrase)
    }

    fn read_terminal(&self, confirm: bool, prompt: &str) -> Result<SecretSlice<u8>, Error> {
        let no_terminal = |_| Error::NoTerminal(self.file_flag, self.fd_flag);
        let first = Zeroizing::new(rpassword::prompt_password(prompt).map_err(no_terminal)?);
        if confirm {
            let second =
                Zeroizing::new(rpassword::prompt_password(PROMPT_AGAIN).map_err(no_terminal)?);
            if first != second {
                return Err(Error::Mismatch);
            }
        }
        Ok(secret(first.as_bytes()))
    }
}

fn read_file(path: &Path) -> Result<SecretSlice<u8>, Error> {
    let file = File::open(path).map_err(|source| Error::File {
        path: path.to_path_buf(),
        source,
    })?;
    read_stream(file)
}

#[allow(unsafe_code)]
fn read_descriptor(fd: i32, flag: &'static str) -> Result<SecretSlice<u8>, Error> {
    if fd < 0 {
        return Err(Error::BadDescriptor { flag, fd });
    }
    // SAFETY: the user hands this descriptor to the process for reading the
    // passphrase, as with OpenSSH's and gpg's --passphrase-fd. It is only
    // borrowed: ManuallyDrop never closes it, so it may be 0, 1 or 2 while
    // std's Stdin, Stdout and Stderr keep using it. A descriptor that is
    // not open makes the read fail with EBADF.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    read_stream(&*file)
}

/// Reads the whole stream and strips one trailing newline (and a carriage
/// return before it). The buffer is allocated once, at the cap, so that
/// growing it leaves no unwiped copies behind.
fn read_stream(stream: impl Read) -> Result<SecretSlice<u8>, Error> {
    let mut passphrase = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_SIZE as usize + 1));
    stream
        .take(MAX_PASSPHRASE_SIZE + 1)
        .read_to_end(&mut passphrase)?;
    if passphrase.len() as u64 > MAX_PASSPHRASE_SIZE {
        return Err(Error::TooLong);
    }
    if passphrase.last() == Some(&b'\n') {
        passphrase.pop();
        if passphrase.last() == Some(&b'\r') {
            passphrase.pop();
        }
    }
    Ok(secret(&passphrase))
}

/// A copy of `bytes` in a box of its own; the caller wipes the original.
/// `to_vec` allocates exactly, so boxing it does not copy again.
fn secret(bytes: &[u8]) -> SecretSlice<u8> {
    SecretSlice::from(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_wiped_on_drop<T: zeroize::ZeroizeOnDrop + ?Sized>(_: &T) {}

    #[test]
    fn a_passphrase_is_wiped_on_drop_and_left_out_of_debug() {
        let passphrase = read_stream(&b"hunter2\n"[..]).unwrap();
        assert_eq!(passphrase.expose_secret(), b"hunter2");
        assert_wiped_on_drop(&passphrase);
        assert!(!format!("{passphrase:?}").contains("104"), "{passphrase:?}");
    }
}

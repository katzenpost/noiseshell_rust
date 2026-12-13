//! A unix socket owned for the life of a listening process, and who is at
//! the other end of a connection (spec section 10 and 12). noisesh-agent
//! uses it; the connection master will too.
//!
//! Ownership is an exclusive `flock` on a lock file beside the socket
//! (`path` + [`LOCK_SUFFIX`]), held for as long as the [`Listener`] lives.
//! A socket file found while holding the lock is not another live owner's,
//! so it is unlinked, but only after a connect to it fails and only if it
//! is a socket: something answering there is left alone. This closes the
//! window between "nothing answers" and "remove and bind" in which a
//! second starter could unlink a socket the first one just bound.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::sys::{self, Cred};

/// Names the lock file beside the socket that the owner holds.
pub const LOCK_SUFFIX: &str = ".lock";
/// The permissions of a socket directory [`Listener::bind`] creates.
pub const DIR_MODE: u32 = 0o700;

/// Why a socket could not be owned or a peer was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Another process owns the socket: it holds the lock or answers on
    /// the socket.
    #[error("unixsock: another process owns the socket")]
    InUse,
    /// The process at the other end runs as another uid.
    #[error("unixsock: peer runs as another user (uid {0})")]
    ForeignPeer(u32),
    /// Something other than a socket is at the path.
    #[error("unixsock: {0} exists and is not a socket")]
    NotSocket(PathBuf),
    /// The peer's credentials could not be read.
    #[error("unixsock: peer credentials: {0}")]
    PeerCred(io::Error),
    /// A system call failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A unix socket listener that owns its path. Dropping it removes the
/// socket and the lock file and then releases the lock.
#[derive(Debug)]
pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
    _lock: File,
}

impl Listener {
    /// Becomes the owner of `path`: takes the owner lock
    /// ([`Error::InUse`] if another owner holds it), removes a stale socket
    /// file left by an owner that died (only after a connect to it fails,
    /// and only a socket), binds the socket and sets its permissions to
    /// `mode`. The parent directory is created with [`DIR_MODE`] if
    /// missing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InUse`], [`Error::NotSocket`] or a system error.
    pub fn bind(path: &Path, mode: u32) -> Result<Listener, Error> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            DirBuilder::new()
                .recursive(true)
                .mode(DIR_MODE)
                .create(dir)?;
        }
        let lock = lock_owner(path, mode)?;
        let result = bind_socket(path, mode);
        match result {
            Ok(listener) => Ok(Listener {
                listener,
                path: path.to_path_buf(),
                _lock: lock,
            }),
            Err(e) => {
                unlock_owner(lock, path);
                Err(e)
            }
        }
    }

    /// The socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The listening socket.
    #[must_use]
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(lock_path(&self.path));
        // The lock is released when self.lock closes, after the file is
        // gone, so a new owner locks a fresh one.
    }
}

fn bind_socket(path: &Path, mode: u32) -> Result<UnixListener, Error> {
    let listener = match UnixListener::bind(path) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            remove_stale(path)?;
            UnixListener::bind(path)?
        }
        other => other?,
    };
    if let Err(e) = fs::set_permissions(path, Permissions::from_mode(mode)) {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    Ok(listener)
}

fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(LOCK_SUFFIX);
    PathBuf::from(p)
}

/// Takes the exclusive, non-blocking lock on the lock file. Holding it is
/// what makes a listener the socket's owner.
fn lock_owner(path: &Path, mode: u32) -> Result<File, Error> {
    let lock_path = lock_path(path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(mode)
        .open(&lock_path)?;
    if !sys::try_lock_exclusive(&file)? {
        return Err(Error::InUse);
    }
    // The previous owner unlinks the lock file before releasing it; a lock
    // won on that unlinked file proves nothing, so the file held must
    // still be the one at the path.
    let held = file.metadata()?;
    match fs::metadata(&lock_path) {
        Ok(at_path) if at_path.dev() == held.dev() && at_path.ino() == held.ino() => Ok(file),
        _ => Err(Error::InUse),
    }
}

fn unlock_owner(lock: File, path: &Path) {
    let _ = fs::remove_file(lock_path(path));
    drop(lock);
}

/// Removes the socket file at `path`, found in use while holding the owner
/// lock, but only after a connect to it failed and only if it is a socket.
fn remove_stale(path: &Path) -> Result<(), Error> {
    if UnixStream::connect(path).is_ok() {
        return Err(Error::InUse);
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(Error::NotSocket(path.to_path_buf()));
    }
    fs::remove_file(path)?;
    Ok(())
}

/// The uid and pid of the process at the other end of `stream`, from the
/// kernel.
///
/// # Errors
///
/// Returns [`Error::PeerCred`] if the system cannot say.
pub fn peer_cred(stream: &UnixStream) -> Result<Cred, Error> {
    sys::peer_cred(stream).map_err(Error::PeerCred)
}

/// Checks that the process at the other end of `stream` runs as `uid`.
///
/// # Errors
///
/// Returns [`Error::ForeignPeer`] for another uid, or [`Error::PeerCred`].
pub fn check_peer(stream: &UnixStream, uid: u32) -> Result<(), Error> {
    let cred = peer_cred(stream)?;
    if cred.uid != uid {
        return Err(Error::ForeignPeer(cred.uid));
    }
    Ok(())
}

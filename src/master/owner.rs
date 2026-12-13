//! Who owns a master socket: the process holding the flock on the lock
//! file beside it, and peers that run as our own uid.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, flock};

use super::{Error, LOCK_SUFFIX, SOCKET_MODE};

fn lock_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}{LOCK_SUFFIX}", path.display()))
}

/// Takes the exclusive, non-blocking flock on the lock file that a master
/// holds for its whole life: a second master fails here with
/// [`Error::InUse`], and a socket file found while holding it is not a
/// live master's.
pub(super) fn lock_owner(path: &Path) -> Result<File, Error> {
    let lock = lock_path(path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(SOCKET_MODE)
        .open(&lock)?;
    loop {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(Error::InUse),
            Err(e) => return Err(Error::Io(e.into())),
        }
    }
    // The previous owner unlinks the lock file before releasing it; a
    // lock won on that unlinked file proves nothing.
    if !same_file(&file, &lock) {
        return Err(Error::InUse);
    }
    Ok(file)
}

fn same_file(file: &File, path: &Path) -> bool {
    match (file.metadata(), std::fs::metadata(path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Removes the lock file, then releases the lock.
pub(super) fn unlock_owner(file: File, path: &Path) {
    let _ = std::fs::remove_file(lock_path(path));
    drop(file);
}

/// Removes a socket file found in use while holding the owner lock, but
/// only after a connect to it failed and only if it is a socket.
pub(super) fn remove_stale(path: &Path) -> Result<(), Error> {
    if UnixStream::connect(path).is_ok() {
        return Err(Error::InUse);
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(Error::Io(io::Error::other(format!(
            "{} exists and is not a socket",
            path.display()
        ))));
    }
    std::fs::remove_file(path)?;
    Ok(())
}

/// Verifies that the process at the other end runs as us.
pub(super) fn check_peer(socket: &UnixStream) -> Result<(), Error> {
    let uid = peer_uid(socket)?;
    if uid != rustix::process::getuid().as_raw() {
        return Err(Error::ForeignMaster(uid));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    Ok(rustix::net::sockopt::socket_peercred(socket.as_fd())?
        .uid
        .as_raw())
}

/// `getpeereid`, which rustix does not wrap on the BSDs and macOS.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(unsafe_code)]
fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_fd().as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `fd` is a valid open socket borrowed for the call, and
    // `uid` and `gid` are valid, writable locals.
    let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

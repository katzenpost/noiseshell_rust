//! The client's local side of a download, confined to one directory as
//! Go's `os.Root` confines it: every path is a list of components resolved
//! beneath the directory, so a symlink (one a hostile server had the client
//! create, say) cannot lead a write or a chmod out of it.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::sys;

/// A directory that downloads are written beneath.
pub(super) struct LocalDir {
    fd: OwnedFd,
}

impl LocalDir {
    /// Opens a directory.
    pub(super) fn open(path: &Path) -> io::Result<LocalDir> {
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(LocalDir { fd })
    }

    /// The directory holding the last component, opened beneath this one
    /// component by component, and that component.
    fn parent<'c>(&self, comps: &'c [String]) -> io::Result<(OwnedFd, &'c str)> {
        let Some((name, dirs)) = comps.split_last() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty local path",
            ));
        };
        let mut dir = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0)?;
        for d in dirs {
            dir = sys::open_beneath(
                dir.as_fd(),
                d,
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )?;
        }
        Ok((dir, name))
    }

    /// `lstat`: a symlink reports itself.
    pub(super) fn lstat(&self, comps: &[String]) -> io::Result<Stat> {
        let (dir, name) = self.parent(comps)?;
        Ok(rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?)
    }

    /// Opens a file beneath the directory.
    pub(super) fn open_file(&self, comps: &[String], flags: OFlags, mode: u32) -> io::Result<File> {
        let (dir, name) = self.parent(comps)?;
        let fd = sys::open_beneath(dir.as_fd(), name, flags, sys::mode(mode))?;
        Ok(File::from(fd))
    }

    /// Renames one entry over another.
    pub(super) fn rename(&self, from: &[String], to: &[String]) -> io::Result<()> {
        let (from_dir, from_name) = self.parent(from)?;
        let (to_dir, to_name) = self.parent(to)?;
        Ok(rustix::fs::renameat(
            &from_dir, from_name, &to_dir, to_name,
        )?)
    }

    /// Creates a directory and its missing parents.
    pub(super) fn mkdir_all(&self, comps: &[String], mode: u32) -> io::Result<()> {
        let mut dir = rustix::io::fcntl_dupfd_cloexec(&self.fd, 0)?;
        for d in comps {
            match rustix::fs::mkdirat(&dir, d.as_str(), sys::mode(mode)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = sys::open_beneath(
                dir.as_fd(),
                d,
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )?;
        }
        Ok(())
    }

    /// Creates a symlink.
    pub(super) fn symlink(&self, target: &str, comps: &[String]) -> io::Result<()> {
        let (dir, name) = self.parent(comps)?;
        Ok(rustix::fs::symlinkat(target, &dir, name)?)
    }

    /// Removes a file, a symlink or an empty directory.
    pub(super) fn remove(&self, comps: &[String]) -> io::Result<()> {
        let (dir, name) = self.parent(comps)?;
        match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
            Err(Errno::ISDIR | Errno::PERM) => {
                Ok(rustix::fs::unlinkat(&dir, name, AtFlags::REMOVEDIR)?)
            }
            other => Ok(other?),
        }
    }

    /// Sets the mode of a directory, never of what a symlink in its place
    /// would lead to.
    pub(super) fn chmod_dir(&self, comps: &[String], mode: u32) -> io::Result<()> {
        let (dir, name) = self.parent(comps)?;
        let fd = rustix::fs::openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(rustix::fs::fchmod(&fd, sys::mode(mode))?)
    }
}

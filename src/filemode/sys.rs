//! The operating system calls whose behaviour differs by platform: the
//! beneath-constrained open (Go's `resolve_*.go` and `nofollow.go`),
//! nanosecond timestamps (`futimens_*.go`), filesystem statistics
//! (`statvfs_*.go`), the birth time (`btime_*.go`) and the kernel copy
//! (`copy_*.go`).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags, RawMode, Stat};
use rustix::io::Errno;

use super::wire::{StatvfsResult, Time};

/// Why a constrained open failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpenError {
    /// A symlink would lead above the directory. Only the
    /// beneath-constrained lookups (Linux, FreeBSD) report it; elsewhere a
    /// symlink is never followed and fails as `ELOOP` instead.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_os = "freebsd")),
        expect(dead_code)
    )]
    Escape,
    /// The open failed.
    Os(Errno),
}

impl From<OpenError> for super::error::Fail {
    fn from(e: OpenError) -> super::error::Fail {
        match e {
            OpenError::Escape => super::error::Fail::escape(),
            OpenError::Os(errno) => errno.into(),
        }
    }
}

impl From<OpenError> for std::io::Error {
    fn from(e: OpenError) -> std::io::Error {
        match e {
            OpenError::Escape => std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "path escapes the directory",
            ),
            OpenError::Os(errno) => errno.into(),
        }
    }
}

/// A permission mode for the calls that take one.
pub(super) fn mode(bits: u32) -> Mode {
    Mode::from_bits_truncate(convert::<RawMode, _>(bits))
}

/// Converts between the integer types that `stat` and `statfs` fields have
/// on different platforms; a value that does not fit is the default (0).
pub(super) fn convert<T: TryFrom<U> + Default, U>(value: U) -> T {
    T::try_from(value).unwrap_or_default()
}

/// Opens `name` under `dir` so that it cannot leave `dir`: with
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`. Symlinks are
/// followed but may not lead above `dir`, and magic links (`/proc`) are
/// refused. A kernel without `openat2` falls back to `O_NOFOLLOW`, which
/// follows nothing.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn open_beneath(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    create_mode: Mode,
) -> Result<OwnedFd, OpenError> {
    use rustix::fs::ResolveFlags;
    // openat2, unlike openat, fails with EINVAL on a mode without O_CREAT
    // or O_TMPFILE (which includes the O_DIRECTORY bit, hence contains).
    let how_mode = if flags.contains(OFlags::CREATE) || flags.contains(OFlags::TMPFILE) {
        create_mode
    } else {
        Mode::empty()
    };
    loop {
        match rustix::fs::openat2(
            dir,
            name,
            flags | OFlags::CLOEXEC,
            how_mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => return Ok(fd),
            Err(Errno::INTR) => {}
            Err(Errno::XDEV) => return Err(OpenError::Escape),
            Err(Errno::NOSYS) => return open_no_follow(dir, name, flags, create_mode),
            Err(e) => return Err(OpenError::Os(e)),
        }
    }
}

/// Opens `name` under `dir` with `O_RESOLVE_BENEATH` (FreeBSD 13+):
/// symlinks are followed but may not lead above `dir`. In Capsicum
/// capability mode the same rule already applies to every relative lookup;
/// the flag is harmless there.
#[cfg(target_os = "freebsd")]
pub(super) fn open_beneath(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    create_mode: Mode,
) -> Result<OwnedFd, OpenError> {
    loop {
        match rustix::fs::openat(
            dir,
            name,
            flags | OFlags::CLOEXEC | OFlags::RESOLVE_BENEATH,
            create_mode,
        ) {
            Ok(fd) => return Ok(fd),
            Err(Errno::INTR) => {}
            Err(Errno::NOTCAPABLE) => return Err(OpenError::Escape),
            Err(e) => return Err(OpenError::Os(e)),
        }
    }
}

/// Opens `name` under `dir` without following any symlink: on platforms
/// without a beneath-constrained lookup, with single components and no
/// `..`, `O_NOFOLLOW` is what keeps every open under the root.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
pub(super) fn open_beneath(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    create_mode: Mode,
) -> Result<OwnedFd, OpenError> {
    open_no_follow(dir, name, flags, create_mode)
}

/// `openat` with `O_NOFOLLOW`: a symlink as the name fails with `ELOOP`
/// (`link_loop`) rather than being followed.
#[cfg(not(target_os = "freebsd"))]
fn open_no_follow(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: OFlags,
    create_mode: Mode,
) -> Result<OwnedFd, OpenError> {
    use rustix::fs::{AtFlags, FileType};
    loop {
        match rustix::fs::openat(
            dir,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            create_mode,
        ) {
            Ok(fd) => return Ok(fd),
            Err(Errno::INTR) => {}
            // macOS reports a symlink opened with O_NOFOLLOW|O_DIRECTORY as
            // ENOTDIR; it is a refused link, as ELOOP says everywhere else.
            Err(Errno::NOTDIR) => {
                let link = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
                let errno = if link { Errno::LOOP } else { Errno::NOTDIR };
                return Err(OpenError::Os(errno));
            }
            Err(e) => return Err(OpenError::Os(e)),
        }
    }
}

/// Opens the directory `dir` refers to once more, with its own position.
/// `.` relative to a directory descriptor follows no symlink.
pub(super) fn reopen_dir(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    loop {
        match rustix::fs::openat(
            dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

fn timespec(t: Time) -> rustix::fs::Timespec {
    rustix::fs::Timespec {
        tv_sec: t.sec,
        tv_nsec: convert(t.nsec),
    }
}

/// Sets a descriptor's access and modification times with nanosecond
/// precision on every platform: the client's local side, where Go uses
/// `os.Chtimes` (`utimensat`), not the server's `futimes` fallback.
pub(super) fn set_times_exact(fd: BorrowedFd<'_>, atime: Time, mtime: Time) -> Result<(), Errno> {
    rustix::fs::futimens(
        fd,
        &rustix::fs::Timestamps {
            last_access: timespec(atime),
            last_modification: timespec(mtime),
        },
    )
}

/// Sets a descriptor's access and modification times with nanosecond
/// precision.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
pub(super) fn futimens(fd: BorrowedFd<'_>, atime: Time, mtime: Time) -> Result<(), Errno> {
    rustix::fs::futimens(
        fd,
        &rustix::fs::Timestamps {
            last_access: timespec(atime),
            last_modification: timespec(mtime),
        },
    )
}

/// Sets a descriptor's times at microsecond precision, as Go's `futimes`
/// fallback does here: the nanoseconds are truncated, never rounded up past
/// the source's time.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
pub(super) fn futimens(fd: BorrowedFd<'_>, atime: Time, mtime: Time) -> Result<(), Errno> {
    let micro = |t: Time| Time {
        sec: t.sec,
        nsec: t.nsec - t.nsec % 1000,
    };
    rustix::fs::futimens(
        fd,
        &rustix::fs::Timestamps {
            last_access: timespec(micro(atime)),
            last_modification: timespec(micro(mtime)),
        },
    )
}

/// The filesystem of a descriptor, from `fstatfs` as Go reads it.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn statvfs(fd: BorrowedFd<'_>) -> Result<StatvfsResult, Errno> {
    let st = rustix::fs::fstatfs(fd)?;
    Ok(StatvfsResult {
        bsize: convert(st.f_bsize),
        frsize: convert(st.f_frsize),
        blocks: convert(st.f_blocks),
        bfree: convert(st.f_bfree),
        bavail: convert(st.f_bavail),
        files: convert(st.f_files),
        ffree: convert(st.f_ffree),
        favail: convert(st.f_ffree),
        namemax: convert(st.f_namelen),
    })
}

/// The filesystem of a descriptor, from `fstatfs` as Go reads it; negative
/// free counts (an over-full UFS) are 0.
#[cfg(target_os = "freebsd")]
pub(super) fn statvfs(fd: BorrowedFd<'_>) -> Result<StatvfsResult, Errno> {
    let st = rustix::fs::fstatfs(fd)?;
    Ok(StatvfsResult {
        bsize: convert(st.f_iosize),
        frsize: convert(st.f_bsize),
        blocks: convert(st.f_blocks),
        bfree: convert(st.f_bfree),
        bavail: convert(st.f_bavail),
        files: convert(st.f_files),
        ffree: convert(st.f_ffree),
        favail: convert(st.f_ffree),
        namemax: convert(st.f_namemax),
    })
}

/// The filesystem of a descriptor, from `fstatfs` as Go reads it.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) fn statvfs(fd: BorrowedFd<'_>) -> Result<StatvfsResult, Errno> {
    let st = rustix::fs::fstatfs(fd)?;
    Ok(StatvfsResult {
        bsize: convert(st.f_iosize),
        frsize: convert(st.f_bsize),
        blocks: convert(st.f_blocks),
        bfree: convert(st.f_bfree),
        bavail: convert(st.f_bavail),
        files: convert(st.f_files),
        ffree: convert(st.f_ffree),
        favail: convert(st.f_ffree),
        namemax: super::MAX_NAME_LEN as u64,
    })
}

/// No filesystem statistics here.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "ios"
)))]
pub(super) fn statvfs(_fd: BorrowedFd<'_>) -> Result<StatvfsResult, Errno> {
    Err(Errno::NOSYS)
}

/// `st_birthtime`, where the platform has it.
#[cfg(any(
    target_os = "freebsd",
    target_os = "macos",
    target_os = "ios",
    target_os = "netbsd"
))]
pub(super) fn birth_time(st: &Stat) -> Option<Time> {
    Some(Time {
        sec: convert(st.st_birthtime),
        nsec: convert(st.st_birthtime_nsec),
    })
}

/// Not provided where stat has no birth time.
#[cfg(not(any(
    target_os = "freebsd",
    target_os = "macos",
    target_os = "ios",
    target_os = "netbsd"
)))]
pub(super) fn birth_time(_st: &Stat) -> Option<Time> {
    None
}

/// Copies up to `n` bytes with `copy_file_range`; `None` means the kernel
/// or filesystem cannot, and the caller loops with read and write instead.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn copy_range(
    src: BorrowedFd<'_>,
    mut src_off: u64,
    dst: BorrowedFd<'_>,
    mut dst_off: u64,
    n: u64,
) -> Result<Option<u64>, Errno> {
    let mut total: u64 = 0;
    while total < n {
        let chunk = convert::<usize, _>((n - total).min(super::COPY_CHUNK as u64));
        match rustix::fs::copy_file_range(src, Some(&mut src_off), dst, Some(&mut dst_off), chunk) {
            Ok(0) => break, // end of the source
            Ok(m) => total += convert::<u64, _>(m),
            Err(Errno::INTR) => {}
            Err(Errno::NOSYS | Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP) if total == 0 => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Some(total))
}

/// No kernel copy here; the caller uses the read/write loop.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn copy_range(
    _src: BorrowedFd<'_>,
    _src_off: u64,
    _dst: BorrowedFd<'_>,
    _dst_off: u64,
    _n: u64,
) -> Result<Option<u64>, Errno> {
    Ok(None)
}

/// Clears `O_NONBLOCK`, set for the open so that a FIFO or device cannot
/// stall it.
pub(super) fn set_blocking(fd: impl AsFd) -> Result<(), Errno> {
    let flags = rustix::fs::fcntl_getfl(&fd)?;
    rustix::fs::fcntl_setfl(&fd, flags - OFlags::NONBLOCK)
}

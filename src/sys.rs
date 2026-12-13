//! Safe wrappers over the few Unix calls noisesh needs that the standard
//! library does not offer: peer credentials of a unix socket, `mlock`,
//! `flock`, `poll`, terminal input flushing, sessions, signals, local time.
//!
//! This is the only module that calls into `libc`; every `unsafe` block is
//! here, with its justification. The wrappers are for this crate's own
//! binaries and are not a stable API.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::time::Duration;

/// The identity of the process at the other end of a unix socket, as the
/// kernel recorded it at connect time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cred {
    /// The peer's effective uid.
    pub uid: u32,
    /// The peer's pid, where the system reports it.
    pub pid: Option<i32>,
}

/// A broken-down local time, as `localtime_r` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    /// The year, such as 2026.
    pub year: i32,
    /// 1 to 12.
    pub month: i32,
    /// 1 to 31.
    pub day: i32,
    /// 0 to 23.
    pub hour: i32,
    /// 0 to 59.
    pub minute: i32,
    /// 0 to 60 (a leap second).
    pub second: i32,
    /// Seconds east of UTC.
    pub utc_offset: i64,
}

/// `sec` (since the Unix epoch) in the local time zone (`TZ`, else
/// `/etc/localtime`), as Go's `time.Local` shows it; `None` for a time
/// the C library cannot represent.
#[must_use]
pub fn local_time(sec: i64) -> Option<LocalTime> {
    let t = libc::time_t::try_from(sec).ok()?;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: t is a valid time_t to read and tm points to a writable
    // struct tm; localtime_r is the reentrant form and writes only *tm.
    let r = unsafe { libc::localtime_r(&raw const t, tm.as_mut_ptr()) };
    if r.is_null() {
        return None;
    }
    // SAFETY: zeroed is a valid struct tm and localtime_r filled it in.
    let tm = unsafe { tm.assume_init() };
    // c_long is 32 bits on 32-bit targets.
    #[allow(clippy::useless_conversion)]
    let utc_offset = i64::from(tm.tm_gmtoff);
    Some(LocalTime {
        year: tm.tm_year.checked_add(1900)?,
        month: tm.tm_mon + 1,
        day: tm.tm_mday,
        hour: tm.tm_hour,
        minute: tm.tm_min,
        second: tm.tm_sec,
        utc_offset,
    })
}

/// This process's real uid.
#[must_use]
pub fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// Reads an integer-sized or struct-sized socket option into `T`.
///
/// # Safety
///
/// `T` must be the type the kernel writes for `level`/`name`, and valid for
/// any bit pattern (a plain C struct or integer).
unsafe fn getsockopt<T: Copy>(fd: BorrowedFd<'_>, level: i32, name: i32) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut len = libc::socklen_t::try_from(size_of::<T>())
        .map_err(|_| io::Error::other("socket option too large"))?;
    // SAFETY: value points to size_of::<T>() writable bytes and len says
    // so; the kernel writes at most len bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            value.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zeroed is a valid T by the caller's contract, and the kernel
    // filled in what it wrote.
    Ok(unsafe { value.assume_init() })
}

/// The uid and pid of the peer of a connected unix socket: `SO_PEERCRED`
/// on Linux, `LOCAL_PEERCRED` on FreeBSD (whose `cr_pid` FreeBSD 13 and
/// later fill in) and macOS (with `LOCAL_PEERPID` for the pid), and
/// `getpeereid` (no pid) on other BSDs.
///
/// # Errors
///
/// Returns the system's error, or an error for a credential structure of
/// an unknown version.
pub fn peer_cred(fd: impl AsFd) -> io::Result<Cred> {
    peer_cred_impl(fd.as_fd())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_cred_impl(fd: BorrowedFd<'_>) -> io::Result<Cred> {
    // SAFETY: SO_PEERCRED writes a struct ucred, a plain C struct.
    let cred: libc::ucred = unsafe { getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED)? };
    Ok(Cred {
        uid: cred.uid,
        pid: (cred.pid > 0).then_some(cred.pid),
    })
}

#[cfg(target_os = "freebsd")]
fn peer_cred_impl(fd: BorrowedFd<'_>) -> io::Result<Cred> {
    // SAFETY: LOCAL_PEERCRED writes a struct xucred, a plain C struct
    // (the final union is a pointer or a pid_t; zero is valid for both).
    let cred: libc::xucred = unsafe { getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED)? };
    if cred.cr_version != libc::XUCRED_VERSION {
        return Err(io::Error::other("unknown xucred version"));
    }
    // SAFETY: the union's pid_t member is what FreeBSD 13 and later store;
    // an older kernel leaves it zero, read as "no pid".
    let pid = unsafe { cred.cr_pid__c_anonymous_union.cr_pid };
    Ok(Cred {
        uid: cred.cr_uid,
        pid: (pid > 0).then_some(pid),
    })
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn peer_cred_impl(fd: BorrowedFd<'_>) -> io::Result<Cred> {
    // SAFETY: LOCAL_PEERCRED writes a struct xucred, a plain C struct.
    let cred: libc::xucred = unsafe { getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED)? };
    if cred.cr_version != libc::XUCRED_VERSION {
        return Err(io::Error::other("unknown xucred version"));
    }
    // SAFETY: LOCAL_PEERPID writes a pid_t.
    let pid: libc::pid_t = unsafe { getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID)? };
    Ok(Cred {
        uid: cred.cr_uid,
        pid: (pid > 0).then_some(pid),
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "ios"
)))]
fn peer_cred_impl(fd: BorrowedFd<'_>) -> io::Result<Cred> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid writes one uid_t and one gid_t through valid
    // pointers.
    let rc = unsafe { libc::getpeereid(fd.as_raw_fd(), &raw mut uid, &raw mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Cred { uid, pid: None })
}

/// Pins `bytes` into RAM so they are not written to swap. Best effort: a
/// process without the privilege or past `RLIMIT_MEMLOCK` still holds the
/// bytes, just not locked.
pub fn mlock(bytes: &[u8]) {
    if !bytes.is_empty() {
        // SAFETY: the range is a live allocation of this process; mlock
        // only changes paging and reads nothing.
        let _ = unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) };
    }
}

/// Undoes [`mlock`]; best effort.
pub fn munlock(bytes: &[u8]) {
    if !bytes.is_empty() {
        // SAFETY: as for mlock.
        let _ = unsafe { libc::munlock(bytes.as_ptr().cast(), bytes.len()) };
    }
}

/// Takes an exclusive, non-blocking `flock` on `fd`, retrying on `EINTR`.
/// Returns `false` if another holder has it.
///
/// # Errors
///
/// Returns any other system error.
pub fn try_lock_exclusive(fd: impl AsFd) -> io::Result<bool> {
    loop {
        // SAFETY: flock on a valid descriptor has no memory effects.
        let rc = unsafe { libc::flock(fd.as_fd().as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(err),
        }
    }
}

/// Waits until one of `fds` is readable (or hung up), or `timeout` passes
/// (`None` waits forever). Returns which are ready, in order; all `false`
/// on timeout. `EINTR` restarts the wait with the whole timeout.
///
/// # Errors
///
/// Returns the system's error.
pub fn poll_readable(fds: &[BorrowedFd<'_>], timeout: Option<Duration>) -> io::Result<Vec<bool>> {
    let mut polls: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let ms = match timeout {
        None => -1,
        // Round up, so a short wait does not become a busy loop.
        Some(t) => i32::try_from(t.as_micros().div_ceil(1000)).unwrap_or(i32::MAX),
    };
    let count = libc::nfds_t::try_from(polls.len())
        .map_err(|_| io::Error::other("too many descriptors"))?;
    loop {
        // SAFETY: polls is a valid array of count pollfd structs.
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), count, ms) };
        if rc >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(polls
        .iter()
        .map(|p| p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
        .collect())
}

/// Whether `fd` is a terminal.
#[must_use]
pub fn is_terminal(fd: impl AsFd) -> bool {
    // SAFETY: isatty on a valid descriptor has no memory effects.
    unsafe { libc::isatty(fd.as_fd().as_raw_fd()) == 1 }
}

/// Drops the terminal input typed but not yet read: `tcflush(fd,
/// TCIFLUSH)`.
///
/// # Errors
///
/// Returns the system's error, such as for a descriptor that is not a
/// terminal.
pub fn discard_input(fd: impl AsFd) -> io::Result<()> {
    // SAFETY: tcflush on a valid descriptor has no memory effects.
    let rc = unsafe { libc::tcflush(fd.as_fd().as_raw_fd(), libc::TCIFLUSH) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Starts a new session with this process as its leader, detaching it from
/// its controlling terminal.
///
/// # Errors
///
/// Returns the system's error (`EPERM` for a process group leader).
pub fn setsid() -> io::Result<()> {
    // SAFETY: setsid has no memory effects.
    if unsafe { libc::setsid() } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends `SIGTERM` to `pid`.
///
/// # Errors
///
/// Returns the system's error.
pub fn terminate(pid: i32) -> io::Result<()> {
    // SAFETY: kill has no memory effects.
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Points standard output at `fd` (`dup2(fd, 1)`).
///
/// # Errors
///
/// Returns the system's error.
pub fn redirect_stdout(fd: impl AsFd) -> io::Result<()> {
    // SAFETY: dup2 onto descriptor 1, which this process owns as its
    // standard output; Rust's stdout handle keeps using descriptor 1.
    if unsafe { libc::dup2(fd.as_fd().as_raw_fd(), libc::STDOUT_FILENO) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A set of signals blocked in this thread and every thread it starts
/// afterwards, to be received with [`StopSignals::wait`] instead of by a
/// handler.
pub struct StopSignals {
    set: libc::sigset_t,
}

impl StopSignals {
    /// Blocks `SIGINT`, `SIGTERM` and `SIGHUP` in the calling thread. Call
    /// it before starting threads, which inherit the mask.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn block() -> io::Result<StopSignals> {
        let mut set = std::mem::MaybeUninit::<libc::sigset_t>::zeroed();
        // SAFETY: set points to a sigset_t, which sigemptyset initialises
        // and sigaddset updates.
        let set = unsafe {
            libc::sigemptyset(set.as_mut_ptr());
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::sigaddset(set.as_mut_ptr(), signal);
            }
            set.assume_init()
        };
        // SAFETY: set is initialised; the old mask is not wanted.
        let rc =
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(StopSignals { set })
    }

    /// Waits for one of the blocked signals and returns its number.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn wait(&self) -> io::Result<i32> {
        let mut signal = 0;
        // SAFETY: the set is initialised and signal is a valid out pointer.
        let rc = unsafe { libc::sigwait(&raw const self.set, &raw mut signal) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(signal)
    }
}

// The set is plain data; sigwait may be called from any thread.
// SAFETY: sigset_t holds no pointers or thread-bound state.
unsafe impl Send for StopSignals {}
// SAFETY: as above; wait only reads the set.
unsafe impl Sync for StopSignals {}

/// Makes the child `cmd` starts the leader of a new session with its
/// stdin (a pty slave) as the controlling terminal: `setsid` and
/// `TIOCSCTTY` between fork and exec.
pub fn session_leader_on_spawn(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the forked child before exec and makes
    // only the setsid and ioctl(TIOCSCTTY) system calls (rustix issues them
    // directly): async-signal-safe, no allocation, no locks.
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::setsid()?;
            rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?;
            Ok(())
        });
    }
}

/// A duplicate of a descriptor number the process was handed (as with
/// `--passphrase-fd`); the original stays open.
///
/// # Errors
///
/// Returns `EBADF` for a negative or closed descriptor.
pub fn dup_inherited(fd: i32) -> io::Result<std::os::fd::OwnedFd> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: the descriptor is borrowed only for fcntl, which checks it
    // is open (EBADF otherwise), and for dup; nothing closes it here.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    rustix::io::fcntl_getfd(borrowed)?;
    Ok(rustix::io::dup(borrowed)?)
}

/// Takes ownership of a descriptor number this process inherited from its
/// parent (a role's endowment), marking it close-on-exec so that it
/// reaches no program this process runs.
///
/// # Errors
///
/// Returns `EBADF` for a negative or closed descriptor.
pub fn take_inherited(fd: i32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: borrowed only for fcntl, which fails with EBADF unless the
    // descriptor is open.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    rustix::io::fcntl_getfd(borrowed)?;
    rustix::io::fcntl_setfd(borrowed, rustix::io::FdFlags::CLOEXEC)?;
    // SAFETY: the descriptor is open and was handed to this process by its
    // parent for this purpose; nothing else in the process owns it, and
    // each endowment entry is taken once.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// The uid, gid and supplementary groups a child runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// The user id.
    pub uid: u32,
    /// The primary group id.
    pub gid: u32,
    /// The supplementary groups.
    pub groups: Vec<u32>,
}

/// Prepares `cmd` to start a privilege-separated role, between fork and
/// exec: a new session (`setsid`), the credential if one is given
/// (`setgroups`, `setgid`, `setuid`, in that order), death with the parent
/// where the system has a parent-death signal (Linux, FreeBSD; set after
/// the credential, which would clear it on Linux), and `endowment`, the
/// descriptors the child inherits, made inheritable (close-on-exec
/// cleared) in the child only.
pub fn role_on_spawn(
    cmd: &mut std::process::Command,
    endowment: Vec<std::os::fd::RawFd>,
    credential: Option<Credential>,
) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    // SAFETY: the closure runs in the forked child before exec. It makes
    // only system calls (setsid, setgroups, setgid, setuid, prctl or
    // procctl, getppid, kill, fcntl), which are async-signal-safe, reads
    // vectors allocated before the fork, and neither allocates nor takes
    // locks.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(c) = &credential {
                // The group count fits: an account has at most
                // NGROUPS_MAX groups, and setgroups refuses more anyway.
                #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
                let n = c.groups.len() as _;
                if libc::setgroups(n, c.groups.as_ptr().cast()) != 0
                    || libc::setgid(c.gid as libc::gid_t) != 0
                    || libc::setuid(c.uid as libc::uid_t) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            set_parent_death_signal()?;
            if libc::getppid() as u32 != parent {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            for fd in &endowment {
                if libc::fcntl(*fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// SIGKILL on the parent's death. Called only between fork and exec.
#[cfg(target_os = "linux")]
unsafe fn set_parent_death_signal() -> io::Result<()> {
    // SAFETY: prctl with integer arguments has no memory effects.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// SIGKILL on the parent's death. Called only between fork and exec.
#[cfg(target_os = "freebsd")]
unsafe fn set_parent_death_signal() -> io::Result<()> {
    let mut signal: libc::c_int = libc::SIGKILL;
    // SAFETY: procctl reads one int from the pointer, which is valid.
    let rc = unsafe {
        libc::procctl(
            libc::P_PID,
            0,
            libc::PROC_PDEATHSIG_CTL,
            (&raw mut signal).cast(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// No parent-death signal here: the broker terminates its children when
/// it stops instead.
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[allow(clippy::unnecessary_wraps)]
unsafe fn set_parent_death_signal() -> io::Result<()> {
    Ok(())
}

/// Capsicum (FreeBSD): per-descriptor rights and capability mode.
#[cfg(target_os = "freebsd")]
pub mod capsicum {
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd};

    /// Limits `fd` to exactly `rights` (`CAP_*` values) with
    /// `cap_rights_limit`.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn limit(fd: BorrowedFd<'_>, rights: &[u64]) -> io::Result<()> {
        let mut set = std::mem::MaybeUninit::<libc::cap_rights_t>::zeroed();
        // SAFETY: __cap_rights_init initialises the set it is given; the
        // variadic list is the rights, terminated by 0 as cap_rights_init
        // terminates it.
        unsafe {
            libc::__cap_rights_init(libc::CAP_RIGHTS_VERSION, set.as_mut_ptr(), 0u64);
        }
        for right in rights {
            // SAFETY: set is initialised; one right and the terminator.
            unsafe {
                libc::__cap_rights_set(set.as_mut_ptr(), *right, 0u64);
            }
        }
        // SAFETY: set is initialised.
        let set = unsafe { set.assume_init() };
        // SAFETY: cap_rights_limit reads the set; fd is borrowed and open.
        if unsafe { libc::cap_rights_limit(fd.as_raw_fd(), &raw const set) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Enters capability mode: from now on no global namespace (paths,
    /// new sockets by address) is reachable. Irreversible.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn enter() -> io::Result<()> {
        // SAFETY: cap_enter has no memory effects.
        if unsafe { libc::cap_enter() } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether this process is in capability mode (`cap_getmode`).
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn in_capability_mode() -> io::Result<bool> {
        let mut mode: libc::c_uint = 0;
        // SAFETY: cap_getmode writes one unsigned int to a valid pointer.
        if unsafe { libc::cap_getmode(&raw mut mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mode != 0)
    }
}

/// Linux confinement: `no_new_privs`, `RLIMIT_FSIZE` and Landlock.
#[cfg(target_os = "linux")]
pub mod linux {
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd};

    /// `LANDLOCK_CREATE_RULESET_VERSION`.
    const CREATE_RULESET_VERSION: u32 = 1;
    /// The variadic arguments of prctl and syscall are unsigned longs, as
    /// the kernel reads them.
    const ZERO: libc::c_ulong = 0;
    const ONE: libc::c_ulong = 1;

    /// `struct landlock_ruleset_attr` of Landlock ABI 1.
    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }

    /// Sets `no_new_privs`: no exec can gain privilege from now on.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn set_no_new_privs() -> io::Result<()> {
        // SAFETY: prctl with integer arguments has no memory effects.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ONE, ZERO, ZERO, ZERO) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The `no_new_privs` flag as the kernel reports it.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn no_new_privs() -> io::Result<i32> {
        // SAFETY: prctl with integer arguments has no memory effects.
        let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, ZERO, ZERO, ZERO, ZERO) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc)
    }

    /// Sets `RLIMIT_FSIZE` to 0, soft and hard: no byte may be written to
    /// a regular file. Sockets and pipes are not bounded by it.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn forbid_file_writes() -> io::Result<()> {
        // SIGXFSZ is ignored first, so that such a write (a log on a
        // stderr the operator pointed at a file) fails with EFBIG instead
        // of killing the process.
        // SAFETY: SIG_IGN installs no handler code; no memory effects.
        if unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads the struct, which is valid.
        if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The kernel's Landlock ABI version, or the error that says there is
    /// none (`ENOSYS`, or `EOPNOTSUPP` when Landlock is disabled).
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    // c_long is i64 on 64-bit targets and i32 on 32-bit ones.
    #[allow(clippy::useless_conversion)]
    pub fn landlock_abi() -> io::Result<i64> {
        // SAFETY: with a null attribute and size 0 the call only reports
        // the ABI version.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                libc::c_ulong::from(CREATE_RULESET_VERSION),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(i64::from(rc))
    }

    /// Enforces a Landlock domain on this process that handles the
    /// filesystem `access` rights and allows none of them: no path is
    /// reachable through those rights afterwards. Needs `no_new_privs`.
    ///
    /// # Errors
    ///
    /// Returns the system's error.
    pub fn landlock_deny_all(access: u64) -> io::Result<()> {
        let attr = RulesetAttr {
            handled_access_fs: access,
        };
        // SAFETY: the attribute is a valid ruleset_attr of the size given.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                size_of::<RulesetAttr>(),
                ZERO,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd =
            i32::try_from(rc).map_err(|_| io::Error::other("landlock: descriptor out of range"))?;
        // SAFETY: the kernel just returned this new descriptor; nothing
        // else owns it.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: landlock_restrict_self takes a ruleset descriptor and
        // flags; it has no memory effects.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                std::os::fd::AsRawFd::as_raw_fd(&ruleset),
                ZERO,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Marks every descriptor above standard error close-on-exec. A daemon
/// calls it first thing: a descriptor it inherited without close-on-exec
/// (its own parent's leak) would otherwise reach every process it starts,
/// a sandboxed role among them, which could then open files through a
/// leaked directory. `close_range` with `CLOSE_RANGE_CLOEXEC` where the
/// kernel has it (FreeBSD 13.1, Linux 5.11), else each descriptor up to
/// the open-files limit (at most 65536, should the limit be unbounded) in
/// turn.
pub fn cloexec_inherited() {
    const SWEEP_MAX: i32 = 1 << 16;
    if cloexec_range() {
        return;
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which is valid.
    let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0 {
        i32::try_from(limit.rlim_cur).map_or(SWEEP_MAX, |n| n.min(SWEEP_MAX))
    } else {
        1024
    };
    for fd in 3..max {
        // SAFETY: fcntl on a descriptor number has no memory effects; a
        // number that is not open fails with EBADF and is skipped.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

#[cfg(target_os = "freebsd")]
fn cloexec_range() -> bool {
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on
    // descriptors; no memory effects.
    unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) == 0 }
}

#[cfg(target_os = "linux")]
fn cloexec_range() -> bool {
    let (first, last, flags): (libc::c_ulong, libc::c_ulong, libc::c_ulong) = (
        3,
        libc::c_ulong::from(u32::MAX),
        libc::c_ulong::from(libc::CLOSE_RANGE_CLOEXEC),
    );
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on
    // descriptors; no memory effects.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) == 0 }
}

#[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
fn cloexec_range() -> bool {
    false
}

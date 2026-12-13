//! Starting the command: on pipes in its own process group, or as the
//! session leader of a new pseudo-terminal.

use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

/// A command on pipes: stdin, stdout, stderr.
pub(super) struct Piped {
    pub(super) child: Child,
    pub(super) stdin: ChildStdin,
    pub(super) stdout: ChildStdout,
    pub(super) stderr: ChildStderr,
}

/// A command on a pseudo-terminal: the master side.
pub(super) struct OnPty {
    pub(super) child: Child,
    pub(super) master: File,
}

/// Starts the command with its three standard streams on pipes, in its
/// own process group, so hangup and signals reach its descendants.
pub(super) fn piped(mut cmd: Command) -> io::Result<Piped> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("session: child has no pipes"));
    };
    Ok(Piped {
        child,
        stdin,
        stdout,
        stderr,
    })
}

/// A new pseudo-terminal: master and slave.
pub(super) fn open_pty() -> io::Result<(File, File)> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(std::path::Path::new(std::ffi::OsStr::from_bytes(
            name.as_bytes(),
        )))?;
    Ok((File::from(master), slave))
}

/// Starts the command on the slave of a pseudo-terminal as the leader of
/// a new session with the terminal as its controlling terminal.
pub(super) fn on_pty(mut cmd: Command, master: File, slave: File) -> io::Result<OnPty> {
    cmd.stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    become_session_leader(&mut cmd);
    let child = cmd.spawn()?;
    // The slave copies in `cmd` close with it; the child has its own.
    drop(cmd);
    Ok(OnPty { child, master })
}

/// Makes the child `setsid` and take its stdin (the pty slave) as its
/// controlling terminal, between fork and exec.
#[allow(unsafe_code)]
fn become_session_leader(cmd: &mut Command) {
    // SAFETY: the closure runs in the forked child before exec and calls
    // only `setsid` and `ioctl(TIOCSCTTY)`, which rustix issues as plain
    // system calls: async-signal-safe, no allocation, no locks.
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::setsid()?;
            rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?;
            Ok(())
        });
    }
}

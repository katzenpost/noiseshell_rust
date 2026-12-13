//! Standard streams that may be non-blocking. rsync hands its remote
//! shell a non-blocking stdout, and a connection master may be passed
//! descriptors another program made non-blocking: a read or write that
//! would block waits in `poll` until it can go on, as Go's runtime poller
//! does for `os.File`, instead of failing and ending the copy.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};

use rustix::event::{PollFd, PollFlags, poll};

/// A descriptor whose reads and writes ride out `EAGAIN`.
#[derive(Debug)]
pub struct Blocking<F>(pub F);

fn wait(fd: BorrowedFd<'_>, flags: PollFlags) -> io::Result<()> {
    let mut fds = [PollFd::new(&fd, flags)];
    loop {
        match poll(&mut fds, None) {
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

impl<F: Read + AsFd> Read for Blocking<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(self.0.as_fd(), PollFlags::IN)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

impl<F: Write + AsFd> Write for Blocking<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match self.0.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(self.0.as_fd(), PollFlags::OUT)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            match self.0.flush() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(self.0.as_fd(), PollFlags::OUT)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::thread;

    #[test]
    fn writes_and_reads_through_a_full_nonblocking_socket() {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        let data = vec![5u8; 4 << 20];
        let expected = data.clone();
        let writer = thread::spawn(move || {
            let mut w = Blocking(a);
            w.write_all(&data).unwrap();
            w.flush().unwrap();
        });
        let mut r = Blocking(b);
        let mut got = vec![0u8; expected.len()];
        thread::sleep(std::time::Duration::from_millis(50));
        r.read_exact(&mut got).unwrap();
        writer.join().unwrap();
        assert!(got == expected);
    }
}

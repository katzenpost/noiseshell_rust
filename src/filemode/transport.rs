//! What file mode runs over: a reliable byte stream that two threads may
//! use at once, one reading and one writing.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;

use crate::mux::inband::Channel;

/// A byte stream to the peer: a `file` channel of the multiplexer, or for
/// tests and the interop peer a socket. Methods take `&self` so that a
/// client's reader thread and its callers can share one.
pub trait Transport: Send + Sync {
    /// Reads some bytes; 0 is the end of the stream.
    ///
    /// # Errors
    ///
    /// Returns the stream's error.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes all of `buf`.
    ///
    /// # Errors
    ///
    /// Returns the stream's error.
    fn write_all(&self, buf: &[u8]) -> io::Result<()>;

    /// Ends the stream in both directions, waking a blocked reader.
    fn close(&self);
}

impl Transport for Channel {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.receive(buf)?)
    }

    fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.send(buf)?;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn close(&self) {
        // The only failure is a frame that cannot be queued on a mux that
        // has already ended, which is closed then.
        let _ = Channel::close(self);
    }
}

impl Transport for UnixStream {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut stream: &UnixStream = self;
        Read::read(&mut stream, buf)
    }

    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut stream: &UnixStream = self;
        Write::write_all(&mut stream, buf)
    }

    fn close(&self) {
        // Fails only when the socket is already shut down.
        let _ = self.shutdown(Shutdown::Both);
    }
}

impl Transport for TcpStream {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut stream: &TcpStream = self;
        Read::read(&mut stream, buf)
    }

    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut stream: &TcpStream = self;
        Write::write_all(&mut stream, buf)
    }

    fn close(&self) {
        // Fails only when the socket is already shut down.
        let _ = self.shutdown(Shutdown::Both);
    }
}

/// A [`Read`] over a transport, for the frame reader.
pub(super) struct Reader<'t>(pub(super) &'t dyn Transport);

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Transport for crate::mux::Channel {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.receive(buf)?)
    }

    fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.send(buf)?;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn close(&self) {
        // As for the in-band channel: only a mux that has ended fails it.
        let _ = crate::mux::Channel::close(self);
    }
}

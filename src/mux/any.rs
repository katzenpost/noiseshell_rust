//! Either multiplexer behind one set of types, so sessions, the connection
//! master and the channel registry run unchanged on QUIC and on bare
//! streams.

use std::io::{self, Read, Write};
use std::time::Duration;

use super::{Error, GlobalRequest, inband, native};
use crate::frame::Params;

/// A multiplexer over one authenticated connection.
#[derive(Debug)]
pub enum Mux {
    /// Channels in band on one stream (tcp, socks).
    Inband(inband::Mux),
    /// One transport stream per channel (QUIC).
    Native(native::Mux),
}

/// One channel: a byte stream with half-close each way, extended (stderr)
/// data and requests. Dropping it closes it.
#[derive(Debug)]
pub enum Channel {
    /// On the in-band mux.
    Inband(inband::Channel),
    /// On the native mux.
    Native(native::Channel),
}

/// A peer's open, to accept or reject.
#[derive(Debug)]
pub enum Incoming {
    /// On the in-band mux.
    Inband(inband::Incoming),
    /// On the native mux.
    Native(native::Incoming),
}

/// A peer's request on a channel; answer it with [`Request::reply`].
#[derive(Debug)]
pub enum Request {
    /// On the in-band mux.
    Inband(inband::Request),
    /// On the native mux.
    Native(native::Request),
}

/// The extended-data (stderr) view of a channel.
#[derive(Debug, Clone, Copy)]
pub struct Stderr<'c> {
    channel: &'c Channel,
}

/// Pings a connection from another thread ([`Mux::pinger`]).
#[derive(Debug, Clone)]
pub enum Pinger {
    /// On the in-band mux.
    Inband(inband::Pinger),
    /// On the native mux.
    Native(native::Pinger),
}

impl Pinger {
    /// Sends a ping and waits for the pong: a round trip that skips the
    /// send clock.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], or the connection's error once it has ended.
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        match self {
            Pinger::Inband(p) => p.ping(timeout),
            Pinger::Native(p) => p.ping(timeout),
        }
    }
}

impl From<inband::Mux> for Mux {
    fn from(m: inband::Mux) -> Mux {
        Mux::Inband(m)
    }
}

impl From<native::Mux> for Mux {
    fn from(m: native::Mux) -> Mux {
        Mux::Native(m)
    }
}

impl From<inband::Incoming> for Incoming {
    fn from(i: inband::Incoming) -> Incoming {
        Incoming::Inband(i)
    }
}

impl From<native::Incoming> for Incoming {
    fn from(i: native::Incoming) -> Incoming {
        Incoming::Native(i)
    }
}

impl Mux {
    /// Asks the peer for a channel and waits for its answer.
    ///
    /// # Errors
    ///
    /// [`Error::OpenRefused`], [`Error::TimedOut`], or the connection's
    /// error once it has ended.
    pub fn open(
        &self,
        channel_type: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<Channel, Error> {
        match self {
            Mux::Inband(m) => m.open(channel_type, params, timeout).map(Channel::Inband),
            Mux::Native(m) => m.open(channel_type, params, timeout).map(Channel::Native),
        }
    }

    /// Waits for the peer's next open.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], or the connection's error once it has ended.
    pub fn accept(&self, timeout: Duration) -> Result<Incoming, Error> {
        match self {
            Mux::Inband(m) => m.accept(timeout).map(Incoming::Inband),
            Mux::Native(m) => m.accept(timeout).map(Incoming::Native),
        }
    }

    /// Sends a connection-wide request (RFC 4254 global request) and waits
    /// for the reply.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], or the connection's error once it has ended.
    pub fn global(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        match self {
            Mux::Inband(m) => m.global(kind, params, timeout),
            Mux::Native(m) => m.global(kind, params, timeout),
        }
    }

    /// Waits for the peer's next global request.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], or the connection's error once it has ended.
    pub fn accept_global(&self, timeout: Duration) -> Result<GlobalRequest, Error> {
        match self {
            Mux::Inband(m) => m.accept_global(timeout),
            Mux::Native(m) => m.accept_global(timeout),
        }
    }

    /// Sends what the coalescer holds now; a no-op on the native mux.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn flush(&self) -> Result<(), Error> {
        match self {
            Mux::Inband(m) => m.flush(),
            Mux::Native(m) => m.flush(),
        }
    }

    /// Sends a ping and waits for the pong.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], or the connection's error once it has ended.
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        match self {
            Mux::Inband(m) => m.ping(timeout),
            Mux::Native(m) => m.ping(timeout),
        }
    }

    /// A handle that pings this connection from another thread (the
    /// session heartbeat, phase 5); once the mux has closed, its pings
    /// fail at once.
    #[must_use]
    pub fn pinger(&self) -> Pinger {
        match self {
            Mux::Inband(m) => Pinger::Inband(m.pinger()),
            Mux::Native(m) => Pinger::Native(m.pinger()),
        }
    }

    /// Ends the connection; every channel fails with [`Error::Closed`].
    pub fn close(&self) {
        match self {
            Mux::Inband(m) => m.close(),
            Mux::Native(m) => m.close(),
        }
    }

    /// Why the connection ended, once it has.
    #[must_use]
    pub fn closed(&self) -> Option<Error> {
        match self {
            Mux::Inband(m) => m.closed(),
            Mux::Native(m) => m.closed(),
        }
    }

    /// How many channels this side still tracks.
    #[must_use]
    pub fn open_channels(&self) -> usize {
        match self {
            Mux::Inband(m) => m.open_channels(),
            Mux::Native(m) => m.open_channels(),
        }
    }
}

impl Channel {
    /// This side's id for the channel.
    #[must_use]
    pub fn id(&self) -> u32 {
        match self {
            Channel::Inband(c) => c.id(),
            Channel::Native(c) => c.id(),
        }
    }

    /// The channel type.
    #[must_use]
    pub fn channel_type(&self) -> &str {
        match self {
            Channel::Inband(c) => c.channel_type(),
            Channel::Native(c) => c.channel_type(),
        }
    }

    /// The extended-data view.
    #[must_use]
    pub fn stderr(&self) -> Stderr<'_> {
        Stderr { channel: self }
    }

    /// Writes channel data, blocking while the peer cannot take it.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] after a local close, [`Error::PeerStoppedReading`]
    /// after the peer's `eor`, and the connection's error.
    pub fn send(&self, bytes: &[u8]) -> Result<usize, Error> {
        match self {
            Channel::Inband(c) => c.send(bytes),
            Channel::Native(c) => c.send(bytes),
        }
    }

    /// Reads channel data; 0 is end of stream.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended and nothing is buffered.
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        match self {
            Channel::Inband(c) => c.receive(buf),
            Channel::Native(c) => c.receive(buf),
        }
    }

    /// Reads channel data and the peer's `echo_ack` markers at their place
    /// in the stream (phase 5b): no data past a marker not yet reported is
    /// returned, and the second value is the newest marker this call
    /// passed (0 for none). It may return no data with a marker; `(0, 0)`
    /// is end of stream.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended and nothing is buffered.
    pub fn receive_echo(&self, buf: &mut [u8]) -> Result<(usize, u64), Error> {
        match self {
            Channel::Inband(c) => c.receive_echo(buf),
            Channel::Native(c) => c.receive_echo(buf),
        }
    }

    /// Sends an `echo_ack` marker after the data written so far (phase
    /// 5b, spec 5.1): the output before it shows the effect of the peer's
    /// input up to byte `seq`. It waits for the send clock like data.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn echo_ack(&self, seq: u64) -> Result<(), Error> {
        match self {
            Channel::Inband(c) => c.echo_ack(seq),
            Channel::Native(c) => c.echo_ack(seq),
        }
    }

    /// Sends `eof`: this side writes no more.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn close_write(&self) -> Result<(), Error> {
        match self {
            Channel::Inband(c) => c.close_write(),
            Channel::Native(c) => c.close_write(),
        }
    }

    /// Sends `eor`: this side reads no more.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn close_read(&self) -> Result<(), Error> {
        match self {
            Channel::Inband(c) => c.close_read(),
            Channel::Native(c) => c.close_read(),
        }
    }

    /// Sends `close`, ending both directions here.
    ///
    /// # Errors
    ///
    /// Only if the frame cannot be queued.
    pub fn close(&self) -> Result<(), Error> {
        match self {
            Channel::Inband(c) => c.close(),
            Channel::Native(c) => c.close(),
        }
    }

    /// Sends a request and waits for the reply.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], [`Error::Closed`], or the connection's error.
    pub fn request(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        match self {
            Channel::Inband(c) => c.request(kind, params, timeout),
            Channel::Native(c) => c.request(kind, params, timeout),
        }
    }

    /// Waits for the peer's next request; `None` once the channel ended.
    #[must_use]
    pub fn next_request(&self) -> Option<Request> {
        match self {
            Channel::Inband(c) => c.next_request().map(Request::Inband),
            Channel::Native(c) => c.next_request().map(Request::Native),
        }
    }

    fn send_stderr(&self, bytes: &[u8]) -> Result<usize, Error> {
        match self {
            Channel::Inband(c) => c.stderr().send(bytes),
            Channel::Native(c) => c.stderr().send(bytes),
        }
    }

    fn receive_stderr(&self, buf: &mut [u8]) -> Result<usize, Error> {
        match self {
            Channel::Inband(c) => c.stderr().receive(buf),
            Channel::Native(c) => c.stderr().receive(buf),
        }
    }
}

impl Read for &Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.receive(buf)?)
    }
}

impl Write for &Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.send(buf)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stderr<'_> {
    /// Writes extended data.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn send(&self, bytes: &[u8]) -> Result<usize, Error> {
        self.channel.send_stderr(bytes)
    }

    /// Reads extended data; 0 is end of stream.
    ///
    /// # Errors
    ///
    /// As [`Channel::receive`].
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        self.channel.receive_stderr(buf)
    }
}

impl Read for Stderr<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.receive(buf)?)
    }
}

impl Write for Stderr<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.send(buf)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Incoming {
    /// The requested channel type.
    #[must_use]
    pub fn channel_type(&self) -> &str {
        match self {
            Incoming::Inband(i) => i.channel_type(),
            Incoming::Native(i) => i.channel_type(),
        }
    }

    /// The open's params.
    #[must_use]
    pub fn params(&self) -> &[u8] {
        match self {
            Incoming::Inband(i) => i.params(),
            Incoming::Native(i) => i.params(),
        }
    }

    /// Accepts the open.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn accept(self) -> Result<Channel, Error> {
        match self {
            Incoming::Inband(i) => i.accept().map(Channel::Inband),
            Incoming::Native(i) => i.accept().map(Channel::Native),
        }
    }

    /// Refuses the open with an `open_err` code and message.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn reject(self, code: u32, message: &str) -> Result<(), Error> {
        match self {
            Incoming::Inband(i) => i.reject(code, message),
            Incoming::Native(i) => i.reject(code, message),
        }
    }
}

impl Request {
    /// The request kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        match self {
            Request::Inband(r) => r.kind(),
            Request::Native(r) => r.kind(),
        }
    }

    /// The request's params.
    #[must_use]
    pub fn params(&self) -> &[u8] {
        match self {
            Request::Inband(r) => r.params(),
            Request::Native(r) => r.params(),
        }
    }

    /// Answers the request.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once this side closed the channel, and the
    /// connection's error.
    pub fn reply(self, ok: bool, params: Params) -> Result<(), Error> {
        match self {
            Request::Inband(r) => r.reply(ok, params),
            Request::Native(r) => r.reply(ok, params),
        }
    }
}

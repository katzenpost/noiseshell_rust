//! The handles the user holds: channels, their stderr view, the peer's
//! requests and the peer's opens.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::deadline;
use super::state::{OpenState, ReplySlot, Shared, Stream};
use crate::frame::{Frame, Params};
use crate::mux::Error;

/// One bidirectional byte stream with half-close in each direction,
/// extended (stderr) data and request/reply. Dropping it closes it.
pub struct Channel {
    shared: Arc<Shared>,
    id: u32,
    channel_type: String,
}

/// The extended-data (stderr) view of a channel.
pub struct Stderr<'c> {
    channel: &'c Channel,
}

/// A peer's request on a channel; answer it with [`Request::reply`].
pub struct Request {
    shared: Arc<Shared>,
    channel_id: u32,
    id: u32,
    kind: String,
    params: Params,
}

/// A peer's open, to accept or reject. One left undecided keeps the opener
/// waiting until its timeout.
pub struct Incoming {
    shared: Arc<Shared>,
    peer_id: u32,
    channel_type: String,
    window: u32,
    params: Params,
}

impl Channel {
    pub(super) fn new(shared: Arc<Shared>, id: u32, channel_type: &str) -> Channel {
        Channel {
            shared,
            id,
            channel_type: channel_type.to_string(),
        }
    }

    /// This side's id for the channel.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The channel type, such as `session`.
    #[must_use]
    pub fn channel_type(&self) -> &str {
        &self.channel_type
    }

    /// The extended-data (stderr) view.
    #[must_use]
    pub fn stderr(&self) -> Stderr<'_> {
        Stderr { channel: self }
    }

    /// Writes channel data, blocking while the peer's window is full.
    /// Returns how much was written: all of it, or less if an error came
    /// after some was.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] after `close_write` or `close`,
    /// [`Error::PeerStoppedReading`] after the peer's `eor`, and the
    /// connection's error once it has ended.
    pub fn send(&self, bytes: &[u8]) -> Result<usize, Error> {
        self.send_stream(Stream::Data, bytes)
    }

    /// Reads channel data, blocking until some arrives; 0 is end of stream
    /// (the peer's `eof` or `close`).
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended and nothing is
    /// buffered.
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        self.receive_stream(Stream::Data, buf)
    }

    /// [`Channel::receive`] that also reports the peer's `echo_ack`
    /// markers at their place in the stream: it returns no data past a
    /// marker not yet reported, and the second value is the newest marker
    /// this call passed (0 for none). It may return no data with a marker.
    ///
    /// # Errors
    ///
    /// As [`Channel::receive`].
    pub fn receive_echo(&self, buf: &mut [u8]) -> Result<(usize, u64), Error> {
        let window = self.shared.policy.window;
        let mut state = self.shared.lock();
        loop {
            let ended = state.check_open();
            let Some(channel) = state.channels.get_mut(&self.id) else {
                return Ok((0, 0));
            };
            if !channel.data.is_empty() || channel.marks.ready() {
                let len = channel.marks.limit(channel.data.len().min(buf.len()));
                for (slot, byte) in buf.iter_mut().zip(channel.data.drain(..len)) {
                    *slot = byte;
                }
                let ack = channel.marks.consumed(len);
                let credit = channel.consume(u32::try_from(len).unwrap_or(u32::MAX), window);
                if let Some(credit) = credit {
                    self.shared.enqueue(&mut state, &credit)?;
                }
                return Ok((len, ack));
            }
            ended?;
            if !channel.readable() {
                return Ok((0, 0));
            }
            state = self.shared.wait(state);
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
        let mut state = self.shared.lock();
        state.check_open()?;
        let channel = state.channels.get_mut(&self.id).ok_or(Error::Closed)?;
        if channel.failed || channel.local_eof || channel.local_closed {
            return Err(Error::Closed);
        }
        if channel.peer_eor {
            return Err(Error::PeerStoppedReading);
        }
        let ack = Frame::EchoAck {
            ch: channel.peer_id,
            input_seq: seq,
            output_offset: channel.queued,
        };
        self.shared.enqueue_channel(&mut state, self.id, &ack)
    }

    /// Sends `eof`: this side writes no more. Reading still works.
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended.
    pub fn close_write(&self) -> Result<(), Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        let Some(channel) = state.channels.get_mut(&self.id) else {
            return Ok(());
        };
        if channel.local_eof || channel.local_closed || channel.failed {
            return Ok(());
        }
        channel.local_eof = true;
        let eof = Frame::Eof {
            ch: channel.peer_id,
        };
        self.shared.enqueue_channel(&mut state, self.id, &eof)?;
        self.shared.notify();
        Ok(())
    }

    /// Sends `eor`: this side reads no more, and the peer's writes fail.
    /// Buffered and later data is discarded. Writing still works.
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended.
    pub fn close_read(&self) -> Result<(), Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        let Some(channel) = state.channels.get_mut(&self.id) else {
            return Ok(());
        };
        if channel.local_eor || channel.local_closed || channel.failed {
            return Ok(());
        }
        channel.local_eor = true;
        channel.data.clear();
        channel.marks.reset();
        channel.stderr.clear();
        let eor = Frame::Eor {
            ch: channel.peer_id,
        };
        self.shared.enqueue_channel(&mut state, self.id, &eor)?;
        self.shared.notify();
        Ok(())
    }

    /// Sends `close`, ending both directions here at once. The peer answers
    /// with its own `close`.
    ///
    /// # Errors
    ///
    /// Returns an error only if the frame cannot be queued.
    pub fn close(&self) -> Result<(), Error> {
        let mut state = self.shared.lock();
        if state.closed.is_some() {
            return Ok(());
        }
        let Some(channel) = state.channels.get_mut(&self.id) else {
            return Ok(());
        };
        if channel.local_closed {
            return Ok(());
        }
        channel.local_closed = true;
        channel.fail();
        let close = Frame::Close {
            ch: channel.peer_id,
        };
        self.shared.enqueue_channel(&mut state, self.id, &close)?;
        self.shared.notify();
        Ok(())
    }

    /// Sends a request and waits for the reply: whether it succeeded, and
    /// its params.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] if no reply came in time (a late reply
    /// is dropped), [`Error::Closed`] if the channel closed, and the
    /// connection's error once it has ended.
    pub fn request(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        let deadline = deadline(timeout);
        let mut state = self.shared.lock();
        state.check_open()?;
        let channel = state.channels.get_mut(&self.id).ok_or(Error::Closed)?;
        if channel.failed || channel.local_closed {
            return Err(Error::Closed);
        }
        channel.next_request_id += 1;
        let id = channel.next_request_id;
        channel.replies.insert(id, ReplySlot::Waiting);
        let request = Frame::Request {
            ch: channel.peer_id,
            id,
            kind: kind.to_string(),
            params,
        };
        self.shared.enqueue_channel(&mut state, self.id, &request)?;
        loop {
            state.check_open()?;
            let channel = state.channels.get_mut(&self.id).ok_or(Error::Closed)?;
            if let Some(reply) = channel.take_arrived_reply(id) {
                return Ok(reply);
            }
            if channel.failed {
                return Err(Error::Closed);
            }
            if Instant::now() >= deadline {
                channel.replies.insert(id, ReplySlot::Abandoned);
                return Err(Error::TimedOut);
            }
            state = self.shared.wait_until(state, deadline);
        }
    }

    /// Waits for the peer's next request; `None` once the channel has
    /// ended.
    #[must_use]
    pub fn next_request(&self) -> Option<Request> {
        let mut state = self.shared.lock();
        loop {
            let ended = state.closed.is_some();
            let channel = state.channels.get_mut(&self.id)?;
            if let Some(request) = channel.requests.pop_front() {
                return Some(Request {
                    shared: Arc::clone(&self.shared),
                    channel_id: self.id,
                    id: request.id,
                    kind: request.kind,
                    params: request.params,
                });
            }
            if channel.failed || ended {
                return None;
            }
            state = self.shared.wait(state);
        }
    }

    fn send_stream(&self, stream: Stream, bytes: &[u8]) -> Result<usize, Error> {
        let mut written = 0;
        while written < bytes.len() {
            match self.send_some(stream, &bytes[written..]) {
                Ok(n) => written += n,
                Err(e) if written == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(written)
    }

    /// Sends as much as the window and one frame allow, waiting for window
    /// if there is none.
    fn send_some(&self, stream: Stream, bytes: &[u8]) -> Result<usize, Error> {
        let mut state = self.shared.lock();
        loop {
            state.check_open()?;
            let channel = state.channels.get_mut(&self.id).ok_or(Error::Closed)?;
            if channel.failed || channel.local_eof || channel.local_closed {
                return Err(Error::Closed);
            }
            if channel.peer_eor {
                return Err(Error::PeerStoppedReading);
            }
            if channel.send_window > 0 {
                break;
            }
            state = self.shared.wait(state);
        }
        let max_data = self.shared.max_data;
        let channel = state.channels.get_mut(&self.id).ok_or(Error::Closed)?;
        let len = bytes.len().min(channel.send_window as usize).min(max_data);
        channel.send_window -= u32::try_from(len).unwrap_or(u32::MAX);
        let chunk = bytes[..len].to_vec();
        let frame = match stream {
            Stream::Data => {
                // An echo_ack queued next follows these bytes.
                channel.queued += len as u64;
                Frame::Data {
                    ch: channel.peer_id,
                    bytes: chunk,
                }
            }
            Stream::Stderr => Frame::Stderr {
                ch: channel.peer_id,
                bytes: chunk,
            },
        };
        self.shared.enqueue_channel(&mut state, self.id, &frame)?;
        Ok(len)
    }

    fn receive_stream(&self, stream: Stream, buf: &mut [u8]) -> Result<usize, Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let window = self.shared.policy.window;
        let mut state = self.shared.lock();
        loop {
            let ended = state.check_open();
            let Some(channel) = state.channels.get_mut(&self.id) else {
                return Ok(0);
            };
            let buffer = channel.buffer(stream);
            if !buffer.is_empty() {
                let len = buffer.len().min(buf.len());
                for (slot, byte) in buf.iter_mut().zip(buffer.drain(..len)) {
                    *slot = byte;
                }
                if let Stream::Data = stream {
                    // Markers passed by a plain read are not reported.
                    channel.marks.consumed(len);
                }
                let credit = channel.consume(u32::try_from(len).unwrap_or(u32::MAX), window);
                if let Some(credit) = credit {
                    self.shared.enqueue(&mut state, &credit)?;
                }
                return Ok(len);
            }
            ended?;
            if channel.peer_eof || channel.peer_closed || channel.local_eor || channel.failed {
                return Ok(0);
            }
            state = self.shared.wait(state);
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.close();
        let mut state = self.shared.lock();
        if let Some(channel) = state.channels.get_mut(&self.id) {
            channel.has_handle = false;
        }
        state.forget_if_finished(self.id);
    }
}

impl Read for &Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.receive(buf)?)
    }
}

impl Read for Channel {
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

impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.send(buf)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stderr<'_> {
    /// Writes extended data, as [`Channel::send`] does.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn send(&self, bytes: &[u8]) -> Result<usize, Error> {
        self.channel.send_stream(Stream::Stderr, bytes)
    }

    /// Reads extended data, as [`Channel::receive`] does.
    ///
    /// # Errors
    ///
    /// As [`Channel::receive`].
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        self.channel.receive_stream(Stream::Stderr, buf)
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

impl Request {
    /// The request kind, such as `exec`.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The request's params.
    #[must_use]
    pub fn params(&self) -> &[u8] {
        &self.params
    }

    /// Answers the request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if this side has closed the channel (the
    /// peer has dropped it and would take a reply as a violation), and the
    /// connection's error once it has ended.
    pub fn reply(self, ok: bool, params: Params) -> Result<(), Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        let channel = state.channels.get(&self.channel_id).ok_or(Error::Closed)?;
        if channel.local_closed {
            return Err(Error::Closed);
        }
        let reply = Frame::Reply {
            ch: channel.peer_id,
            id: self.id,
            ok,
            params,
        };
        self.shared
            .enqueue_channel(&mut state, self.channel_id, &reply)
    }
}

impl Incoming {
    pub(super) fn new(shared: Arc<Shared>, open: super::state::IncomingOpen) -> Incoming {
        Incoming {
            shared,
            peer_id: open.peer_id,
            channel_type: open.channel_type,
            window: open.window,
            params: open.params,
        }
    }

    /// The requested channel type.
    #[must_use]
    pub fn channel_type(&self) -> &str {
        &self.channel_type
    }

    /// The open's params.
    #[must_use]
    pub fn params(&self) -> &[u8] {
        &self.params
    }

    /// Accepts the open.
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended.
    pub fn accept(self) -> Result<Channel, Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        let window = self.shared.policy.window;
        let id = state.add_channel(OpenState::Open, window, &self.channel_type);
        if let Some(channel) = state.channels.get_mut(&id) {
            channel.set_peer(self.peer_id, self.window);
            channel.has_handle = true;
        }
        let open_ok = Frame::OpenOk {
            ch: self.peer_id,
            peer_ch: id,
            window,
        };
        self.shared.enqueue_channel(&mut state, id, &open_ok)?;
        drop(state);
        Ok(Channel::new(
            Arc::clone(&self.shared),
            id,
            &self.channel_type,
        ))
    }

    /// Refuses the open with an `open_err` code and message.
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended.
    pub fn reject(self, code: u32, message: &str) -> Result<(), Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        let open_err = Frame::OpenErr {
            ch: self.peer_id,
            code,
            message: message.to_string(),
        };
        self.shared.enqueue(&mut state, &open_err)
    }
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.id)
            .field("channel_type", &self.channel_type)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Stderr<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stderr")
            .field("channel", self.channel)
            .finish()
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Incoming")
            .field("peer_id", &self.peer_id)
            .field("channel_type", &self.channel_type)
            .finish_non_exhaustive()
    }
}

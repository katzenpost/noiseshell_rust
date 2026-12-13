//! The native multiplexer: channels over a transport with its own streams
//! (QUIC), as noiseshell_go's `nativemux` (spec section 4.2).
//!
//! Every channel is one transport stream with its own cipher states,
//! derived from the stream id ([`Session::stream_cipher`]); the control
//! stream, the one the handshake ran on, carries only `ping`, `pong`,
//! `global`, `global_reply` and `rekey`. The opener's first record on a
//! channel stream is exactly one `open`, the acceptor's first is `open_ok`
//! or `open_err`; then the channel's frames travel on its stream, so an
//! exit status sent after the last output is read after it. `credit` is
//! never sent: a reader stops taking records while its channel holds more
//! than [`INITIAL_WINDOW`] unread bytes, and the transport's flow control
//! does the rest. `close` is followed by FIN, and a bare FIN counts as the
//! peer's `close`.
//!
//! Each channel's lifecycle is a [`chanfsm::State`](crate::chanfsm::State)
//! stepped under the channel's lock; the effects that touch the stream go
//! to an outbox that the channel's writer thread executes in order, and
//! its reader thread alone reads the stream. Every frame is written as its
//! own record as soon as it is produced: QUIC packetises, so
//! [`Mux::flush`] has nothing to do.

mod channel;
mod record;

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

pub use channel::{Channel, Incoming, Request, Stderr};

use crate::chanfsm::{Event, EventKind};
use crate::frame::{Frame, Params};
use crate::mux::{
    Caps, Error, GlobalRequest, INCOMING_QUEUE, INITIAL_WINDOW, OPEN_ERR_RESOURCE, REKEY_INTERVAL,
    REQUEST_QUEUE,
};
use crate::noise::{CONTROL_STREAM_ID, Direction, Session};
use channel::ChannelCore;
use record::{ReadError, RecordReader, RecordWriter};

/// The `window` field of `open` and `open_ok`, which this mux does not
/// use: the read buffer limit, so a capture shows a meaningful number.
pub const WINDOW: u32 = INITIAL_WINDOW;
/// How many unread bytes (data and stderr) a channel buffers before its
/// reader stops taking records off the stream.
pub const READ_BUFFER_LIMIT: usize = INITIAL_WINDOW as usize;

/// Ends a read blocked on a stream's receiving half.
pub type Stopper = Arc<dyn Fn() + Send + Sync>;

/// The sending half of a native stream.
pub trait SendHalf: Write + Send {
    /// Half-closes the stream (FIN) after what was written.
    fn finish(&mut self);
}

/// The receiving half of a native stream; a read returns 0 at the peer's
/// FIN and fails once the stream or connection is gone or stopped.
pub trait RecvHalf: Read + Send {
    /// A handle that makes a blocked read return and refuses the rest of
    /// the stream (STOP_SENDING).
    fn stopper(&self) -> Stopper;
}

/// One native stream: its id, identical on both sides, and its halves.
pub struct NativeStream {
    /// The transport's stream id.
    pub id: u64,
    /// Where this side writes.
    pub send: Box<dyn SendHalf>,
    /// Where this side reads.
    pub recv: Box<dyn RecvHalf>,
}

/// A transport with native streams.
pub trait Multiplexed: Send + Sync + std::fmt::Debug {
    /// The halves of the control stream, the one the handshake ran on.
    ///
    /// # Errors
    ///
    /// Fails if the control stream is gone or was already taken.
    fn take_control(&self) -> io::Result<(Box<dyn SendHalf>, Box<dyn RecvHalf>)>;

    /// Opens a new stream, waiting at most `timeout` for the peer's stream
    /// limit.
    ///
    /// # Errors
    ///
    /// Fails once the connection is gone, or on timeout.
    fn open_stream(&self, timeout: Duration) -> io::Result<NativeStream>;

    /// Waits for the peer's next stream.
    ///
    /// # Errors
    ///
    /// Fails once the connection is gone.
    fn accept_stream(&self) -> io::Result<NativeStream>;

    /// Ends the connection; every blocked call returns.
    fn close(&self);

    /// The transport's characteristics.
    fn caps(&self) -> Caps;
}

/// The native multiplexer over one connection. Dropping it closes the
/// connection.
pub struct Mux {
    core: Arc<MuxCore>,
}

struct MuxCore {
    conn: Box<dyn Multiplexed>,
    session: Session,
    control: Mutex<Option<RecordWriter>>,
    state: Mutex<MuxState>,
    changed: Condvar,
    rekey_interval: Duration,
}

struct MuxState {
    channels: HashMap<u32, Arc<ChannelCore>>,
    incoming: VecDeque<Incoming>,
    /// The peer's global requests waiting for accept_global.
    globals: VecDeque<(u32, String, Params)>,
    /// The answers to this side's global requests, by id.
    global_replies: HashMap<u32, GlobalSlot>,
    next_global: u32,
    closed: Option<Error>,
    pongs: u64,
}

/// Where one of this side's global requests stands.
enum GlobalSlot {
    Waiting,
    /// The requester gave up; the reply is dropped when it comes.
    Abandoned,
    Arrived(bool, Params),
}

impl Mux {
    /// Starts the mux on a connection whose handshake produced `session`,
    /// with its control and accept threads.
    ///
    /// # Errors
    ///
    /// Fails if the control stream cannot be taken or a thread cannot
    /// start.
    pub fn new(conn: Box<dyn Multiplexed>, session: Session) -> io::Result<Mux> {
        Mux::with_rekey_interval(conn, session, REKEY_INTERVAL)
    }

    /// As [`Mux::new`] with another time budget between rekeys.
    ///
    /// # Errors
    ///
    /// As [`Mux::new`].
    pub fn with_rekey_interval(
        conn: Box<dyn Multiplexed>,
        session: Session,
        rekey_interval: Duration,
    ) -> io::Result<Mux> {
        let (send, recv) = conn.take_control()?;
        let send_cipher = session.stream_cipher(CONTROL_STREAM_ID, Direction::Send);
        let recv_cipher = session.stream_cipher(CONTROL_STREAM_ID, Direction::Recv);
        let core = Arc::new(MuxCore {
            conn,
            session,
            control: Mutex::new(Some(RecordWriter::new(send, send_cipher, rekey_interval))),
            state: Mutex::new(MuxState {
                channels: HashMap::new(),
                incoming: VecDeque::new(),
                globals: VecDeque::new(),
                global_replies: HashMap::new(),
                next_global: 0,
                closed: None,
                pongs: 0,
            }),
            changed: Condvar::new(),
            rekey_interval,
        });
        let reader = RecordReader::new(recv, recv_cipher);
        let for_control = Arc::clone(&core);
        thread::Builder::new()
            .name("noisesh-native-ctrl".to_string())
            .spawn(move || for_control.control_loop(reader))?;
        let for_accept = Arc::clone(&core);
        thread::Builder::new()
            .name("noisesh-native-accept".to_string())
            .spawn(move || for_accept.accept_loop())?;
        Ok(Mux { core })
    }

    /// Opens a channel stream, sends `open` and waits for the answer.
    ///
    /// # Errors
    ///
    /// [`Error::OpenRefused`] if the peer refuses, [`Error::TimedOut`] if
    /// it does not answer in time (a late accept is met with close), and
    /// the connection's error once it has ended.
    pub fn open(
        &self,
        channel_type: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<Channel, Error> {
        let deadline = deadline(timeout);
        self.core.check_open()?;
        let stream = self.core.conn.open_stream(timeout).map_err(|e| {
            self.core
                .closed_or(Error::Connection(format!("open stream: {e}")))
        })?;
        let ch = MuxCore::new_channel(&self.core, stream, channel_type)?;
        if !self.core.register(&ch) {
            ch.release_unregistered();
            return Err(self.core.closed_or(Error::Closed));
        }
        let open = Frame::Open {
            ch: ch.id,
            channel_type: channel_type.to_string(),
            window: WINDOW,
            params,
        };
        let _ = ch.step(&Event::new(EventKind::LocalOpen), Some(open));
        ch.start_reader();
        match ch.wait_opened(deadline) {
            Some(Ok(())) => Ok(Channel::new(ch)),
            Some(Err(e)) => Err(self.core.closed_or(e)),
            None => {
                // The peer still answers; its open_ok is met with close.
                let _ = ch.step(&Event::new(EventKind::LocalCancelOpen), None);
                Err(self.core.closed_or(Error::TimedOut))
            }
        }
    }

    /// Waits for the peer's next open.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], and the connection's error once it has ended.
    pub fn accept(&self, timeout: Duration) -> Result<Incoming, Error> {
        let deadline = deadline(timeout);
        let mut state = self.core.lock();
        loop {
            if let Some(incoming) = state.incoming.pop_front() {
                return Ok(incoming);
            }
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::TimedOut);
            }
            state = self
                .core
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Sends a global request on the control stream and waits for its
    /// reply.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`] (a late reply is dropped), and the connection's
    /// error once it has ended.
    pub fn global(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        let deadline = deadline(timeout);
        let id = {
            let mut state = self.core.lock();
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            state.next_global = state.next_global.wrapping_add(1);
            let id = state.next_global;
            state.global_replies.insert(id, GlobalSlot::Waiting);
            id
        };
        let request = Frame::Global {
            id,
            kind: kind.to_string(),
            params,
        };
        if let Err(e) = self.core.send_control(&request) {
            self.core.lock().global_replies.remove(&id);
            return Err(e);
        }
        let mut state = self.core.lock();
        loop {
            if matches!(state.global_replies.get(&id), Some(GlobalSlot::Arrived(..)))
                && let Some(GlobalSlot::Arrived(ok, params)) = state.global_replies.remove(&id)
            {
                return Ok((ok, params));
            }
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                state.global_replies.insert(id, GlobalSlot::Abandoned);
                return Err(Error::TimedOut);
            }
            state = self
                .core
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Waits for the peer's next global request.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], and the connection's error once it has ended.
    pub fn accept_global(&self, timeout: Duration) -> Result<GlobalRequest, Error> {
        let deadline = deadline(timeout);
        let mut state = self.core.lock();
        loop {
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            if let Some((id, kind, params)) = state.globals.pop_front() {
                let core = Arc::clone(&self.core);
                let reply = Box::new(move |ok: bool, params: Params| {
                    core.send_control(&Frame::GlobalReply { id, ok, params })
                });
                return Ok(GlobalRequest::new(kind, params, reply));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::TimedOut);
            }
            state = self
                .core
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Nothing to do: every frame is written when it is produced.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn flush(&self) -> Result<(), Error> {
        self.core.check_open()
    }

    /// Sends a ping on the control stream and waits for a pong.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`], and the connection's error once it has ended.
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        self.core.ping(timeout)
    }

    /// A handle that pings this connection from another thread; once the
    /// mux has closed, its pings fail at once.
    #[must_use]
    pub fn pinger(&self) -> Pinger {
        Pinger(Arc::clone(&self.core))
    }

    /// Ends the connection; every channel fails with [`Error::Closed`].
    pub fn close(&self) {
        self.core.fail(Error::Closed);
    }

    /// Why the connection ended, once it has.
    #[must_use]
    pub fn closed(&self) -> Option<Error> {
        self.core.lock().closed.clone()
    }

    /// How many channels this side still tracks.
    #[must_use]
    pub fn open_channels(&self) -> usize {
        self.core.lock().channels.len()
    }
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux")
            .field("conn", &self.core.conn)
            .finish_non_exhaustive()
    }
}

/// Pings a native mux from another thread ([`Mux::pinger`]).
#[derive(Clone)]
pub struct Pinger(Arc<MuxCore>);

impl Pinger {
    /// As [`Mux::ping`].
    ///
    /// # Errors
    ///
    /// As [`Mux::ping`].
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        self.0.ping(timeout)
    }
}

impl std::fmt::Debug for Pinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pinger").finish_non_exhaustive()
    }
}

impl MuxCore {
    fn lock(&self) -> MutexGuard<'_, MuxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ping(&self, timeout: Duration) -> Result<(), Error> {
        let deadline = deadline(timeout);
        let pongs = {
            let state = self.lock();
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            state.pongs
        };
        self.send_control(&Frame::Ping)?;
        let mut state = self.lock();
        while state.pongs == pongs {
            if let Some(e) = &state.closed {
                return Err(e.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::TimedOut);
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Ok(())
    }

    fn check_open(&self) -> Result<(), Error> {
        match &self.lock().closed {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// The connection's error if it has ended, else `e`.
    fn closed_or(&self, e: Error) -> Error {
        self.lock().closed.clone().unwrap_or(e)
    }

    /// Ends the connection with `e`, once.
    fn fail(&self, e: Error) {
        let channels: Vec<Arc<ChannelCore>> = {
            let mut state = self.lock();
            if state.closed.is_some() {
                return;
            }
            state.closed = Some(e);
            state.incoming.clear();
            state.globals.clear();
            state.channels.values().cloned().collect()
        };
        self.changed.notify_all();
        for ch in channels {
            let _ = ch.step(&Event::new(EventKind::MuxClosed), None);
        }
        self.conn.close();
        if let Ok(mut control) = self.control.lock() {
            if let Some(w) = control.as_mut() {
                w.release();
            }
            *control = None;
        }
    }

    fn send_control(&self, frame: &Frame) -> Result<(), Error> {
        let result = {
            let mut control = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            match control.as_mut() {
                Some(w) => w.send(std::slice::from_ref(frame)),
                None => Err(Error::Closed),
            }
        };
        result.map_err(|e| self.closed_or(e))
    }

    fn control_loop(self: Arc<Self>, mut reader: RecordReader) {
        loop {
            let frames = match reader.next() {
                Ok(frames) => frames,
                Err(ReadError::Ended) => {
                    self.fail(Error::Connection(
                        "nativemux: control stream ended".to_string(),
                    ));
                    return;
                }
                Err(ReadError::Violation(e)) => {
                    self.fail(e);
                    return;
                }
            };
            for frame in frames {
                if let Err(e) = self.dispatch_control(frame) {
                    self.fail(e);
                    return;
                }
            }
        }
    }

    fn dispatch_control(&self, frame: Frame) -> Result<(), Error> {
        match frame {
            Frame::Refused => Err(Error::Refused),
            Frame::Ping => self.send_control(&Frame::Pong),
            Frame::Pong => {
                self.lock().pongs += 1;
                self.changed.notify_all();
                Ok(())
            }
            Frame::Global { id, kind, params } => {
                let mut state = self.lock();
                if state.globals.len() >= REQUEST_QUEUE {
                    drop(state);
                    return self.send_control(&Frame::GlobalReply {
                        id,
                        ok: false,
                        params: Vec::new(),
                    });
                }
                state.globals.push_back((id, kind, params));
                drop(state);
                self.changed.notify_all();
                Ok(())
            }
            Frame::GlobalReply { id, ok, params } => {
                let mut state = self.lock();
                match state.global_replies.get(&id) {
                    Some(GlobalSlot::Waiting) => {
                        state
                            .global_replies
                            .insert(id, GlobalSlot::Arrived(ok, params));
                        drop(state);
                        self.changed.notify_all();
                        Ok(())
                    }
                    Some(GlobalSlot::Abandoned) => {
                        state.global_replies.remove(&id);
                        Ok(())
                    }
                    _ => Err(Error::Protocol(format!(
                        "reply to unknown global request {id}"
                    ))),
                }
            }
            other => Err(Error::Protocol(format!(
                "frame {:?} on the control stream",
                other.kind()
            ))),
        }
    }

    fn accept_loop(self: Arc<Self>) {
        loop {
            let stream = match self.conn.accept_stream() {
                Ok(s) => s,
                Err(e) => {
                    self.fail(Error::Connection(format!("nativemux: accept stream: {e}")));
                    return;
                }
            };
            let core = Arc::clone(&self);
            let spawned = thread::Builder::new()
                .name("noisesh-native-open".to_string())
                .spawn(move || core.handle_new_stream(stream));
            if spawned.is_err() {
                self.fail(Error::Connection(
                    "nativemux: cannot start a thread".to_string(),
                ));
                return;
            }
        }
    }

    /// Reads a peer-opened stream's first record, which must be a single
    /// `open` for it, and queues it for accept.
    fn handle_new_stream(self: Arc<Self>, stream: NativeStream) {
        let ch = match MuxCore::new_channel(&self, stream, "") {
            Ok(ch) => ch,
            Err(e) => {
                self.fail(e);
                return;
            }
        };
        let frames = match ch.read_first() {
            Ok(frames) => frames,
            // A stream the peer abandoned before its open is its business.
            Err(ReadError::Ended) => {
                ch.release_unregistered();
                return;
            }
            Err(ReadError::Violation(e)) => {
                ch.release_unregistered();
                self.fail(e);
                return;
            }
        };
        let open = match <[Frame; 1]>::try_from(frames) {
            Ok(
                [
                    Frame::Open {
                        ch: id,
                        channel_type,
                        params,
                        ..
                    },
                ],
            ) if id == ch.id => (channel_type, params),
            Ok([other]) => {
                ch.release_unregistered();
                self.fail(Error::Protocol(format!(
                    "first frame on stream {} is {:?}, want open for it",
                    ch.id,
                    other.kind()
                )));
                return;
            }
            Err(frames) => {
                ch.release_unregistered();
                self.fail(Error::Protocol(format!(
                    "first record on stream {} carries {} frames, want one open",
                    ch.id,
                    frames.len()
                )));
                return;
            }
        };
        let (channel_type, params) = open;
        ch.set_type(&channel_type);
        if !self.register(&ch) {
            ch.release_unregistered();
            return;
        }
        let _ = ch.step(&Event::new(EventKind::OpenReceived), None);
        ch.start_reader();
        let incoming = Incoming::new(Arc::clone(&ch), channel_type, params);
        let mut state = self.lock();
        if state.closed.is_some() {
            return;
        }
        if state.incoming.len() >= INCOMING_QUEUE {
            drop(state);
            let _ = incoming.reject(OPEN_ERR_RESOURCE, "too many pending opens");
            return;
        }
        state.incoming.push_back(incoming);
        drop(state);
        self.changed.notify_all();
    }

    fn new_channel(
        core: &Arc<MuxCore>,
        stream: NativeStream,
        channel_type: &str,
    ) -> Result<Arc<ChannelCore>, Error> {
        let id = u32::try_from(stream.id)
            .map_err(|_| Error::Protocol(format!("stream id {} exceeds 32 bits", stream.id)))?;
        let send = core.session.stream_cipher(stream.id, Direction::Send);
        let recv = core.session.stream_cipher(stream.id, Direction::Recv);
        let writer = RecordWriter::new(stream.send, send, core.rekey_interval);
        let reader = RecordReader::new(stream.recv, recv);
        ChannelCore::start(Arc::downgrade(core), id, channel_type, writer, reader)
    }

    /// Adds the channel to the table unless the mux has closed.
    fn register(&self, ch: &Arc<ChannelCore>) -> bool {
        let mut state = self.lock();
        if state.closed.is_some() {
            return false;
        }
        state.channels.insert(ch.id, Arc::clone(ch));
        true
    }

    fn drop_channel(&self, ch: &ChannelCore) {
        let mut state = self.lock();
        if state
            .channels
            .get(&ch.id)
            .is_some_and(|c| std::ptr::eq(c.as_ref(), ch))
        {
            state.channels.remove(&ch.id);
        }
        drop(state);
        self.changed.notify_all();
    }
}

/// The instant `timeout` from now, or far in the future if that overflows.
fn deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_hours(24 * 365))
}

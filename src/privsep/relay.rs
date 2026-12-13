//! The ciphertext of one connection between the transport role, which
//! owns the network connection, and the session role, which owns the
//! cipher state, over the socketpair between them (PLAN section 4 step
//! 4), as noiseshell_go's `privsep/relay`. The transport process cannot
//! decrypt; it moves opaque bytes, so the relay must preserve which stream
//! each byte belongs to.
//!
//! Two shapes, chosen by the transport:
//!
//! - A bare stream (tcp, socks) is a plain byte relay: [`bridge`] copies
//!   the network connection and the socketpair in both directions, and
//!   the session side ([`PlainRelay`]) is a bare stream over the
//!   socketpair.
//!
//! - A multiplexed transport (quic) needs the stream boundaries, so the
//!   relay frames the socketpair: `u64be stream id || u8 flag || u32be
//!   length || payload`, with flags open, data, fin (the sender will write
//!   no more on the stream) and reset (the stream is finished). [`bridge`]
//!   on the transport side splices the real QUIC connection to the frames;
//!   [`Framed`] on the session side is a
//!   [`Multiplexed`] connection over them
//!   whose stream ids are the real transport's ids, so the session's
//!   per-stream Noise keys match the client's. The control stream (id 0)
//!   is implicit on both ends.
//!
//! A session-initiated open (a server-opened channel) goes through the
//! transport: the session sends an open request under a token, the
//! transport opens the real stream and answers with its id, and both ends
//! then know the stream under that id.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use crate::cancel::Cancel;
use crate::mux::native::{Multiplexed, NativeStream, RecvHalf, SendHalf, Stopper};
use crate::mux::{self, Caps};
use crate::transport;

/// The u64be stream id, u8 flag and u32be length.
pub const HEADER_SIZE: usize = 13;
/// A frame flag: the stream now exists.
pub const FLAG_OPEN: u8 = 0;
/// A frame flag: the payload is stream bytes.
pub const FLAG_DATA: u8 = 1;
/// A frame flag: the sender writes no more on the stream (half-close).
pub const FLAG_FIN: u8 = 2;
/// A frame flag: the stream is finished in both directions.
pub const FLAG_RESET: u8 = 3;
/// A frame flag: the session asks the transport to open a real stream;
/// the id is a request token.
pub const FLAG_OPEN_REQUEST: u8 = 4;
/// A frame flag: the transport's answer to an open request, under its
/// token: the real stream id as an 8-byte payload, or an empty payload for
/// failure.
pub const FLAG_OPEN_REPLY: u8 = 5;
/// The payload of a successful open reply.
const OPEN_REPLY_SIZE: usize = 8;
/// The bound on one data frame's payload. The relay moves stream bytes,
/// not records, so a large Noise message spans frames.
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
/// How many unread bytes one virtual stream buffers before the frame
/// reader pauses (back pressure, at the cost of head-of-line blocking
/// across streams on the shared socketpair): the native mux's read buffer.
pub const STREAM_BUFFER_LIMIT: usize = 2 * 1024 * 1024;
/// Streams opened by the peer awaiting accept before the frame reader
/// pauses.
const ACCEPT_QUEUE: usize = 64;
/// The stream the handshake ran on, implicit on both ends.
const CONTROL_STREAM_ID: u64 = 0;
/// How long the transport waits for QUIC to open a stream the session
/// asked for.
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the transport's closer looks at the shutdown flag.
const CLOSE_POLL: Duration = Duration::from_millis(200);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn closed_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "relay: stream closed")
}

/// Serialises frame writes on one socketpair end.
struct FrameWriter {
    w: Mutex<UnixStream>,
}

impl FrameWriter {
    /// Sends one frame.
    fn write(&self, id: u64, flag: u8, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "relay: payload {} exceeds {MAX_FRAME_PAYLOAD}",
                    payload.len()
                ),
            ));
        }
        let header = frame_header(id, flag, payload.len());
        let mut w = lock(&self.w);
        w.write_all(&header)?;
        w.write_all(payload)
    }
}

/// The header of a frame: `u64be id || u8 flag || u32be length`. The
/// length is at most [`MAX_FRAME_PAYLOAD`] where frames are written.
#[must_use]
pub fn frame_header(id: u64, flag: u8, len: usize) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    header[..8].copy_from_slice(&id.to_be_bytes());
    header[8] = flag;
    header[9..].copy_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    header
}

/// Reads one frame; an oversize length is a protocol error.
fn read_frame(r: &mut impl Read) -> io::Result<(u64, u8, Vec<u8>)> {
    let mut header = [0u8; HEADER_SIZE];
    r.read_exact(&mut header)?;
    let mut id = [0u8; 8];
    id.copy_from_slice(&header[..8]);
    let n = u32::from_be_bytes([header[9], header[10], header[11], header[12]]) as usize;
    if n > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("relay: frame payload {n} exceeds {MAX_FRAME_PAYLOAD}"),
        ));
    }
    let mut payload = vec![0u8; n];
    r.read_exact(&mut payload)?;
    Ok((u64::from_be_bytes(id), header[8], payload))
}

#[derive(Default)]
struct StreamState {
    buf: VecDeque<u8>,
    /// The peer sent fin or reset: reads end once the buffer drains.
    peer_fin: bool,
    /// The stream is gone: writes fail.
    reset: bool,
    /// The stream was cut off before the peer finished it: reads fail
    /// once the buffer drains.
    aborted: bool,
    /// This side sent fin.
    local_fin: bool,
    /// This side sent reset.
    local_reset: bool,
    /// This side reads no more: what arrives is dropped.
    stopped: bool,
    /// Halves still held; at zero the stream leaves its connection.
    halves: usize,
}

/// One virtual stream over the framed socketpair, on either end. Its id
/// is the real transport stream id.
struct StreamCore {
    id: u64,
    fw: Arc<FrameWriter>,
    conn: Weak<Inner>,
    state: Mutex<StreamState>,
    changed: Condvar,
}

impl StreamCore {
    fn new(id: u64, fw: Arc<FrameWriter>, conn: Weak<Inner>) -> Arc<StreamCore> {
        Arc::new(StreamCore {
            id,
            fw,
            conn,
            state: Mutex::new(StreamState::default()),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, StreamState> {
        lock(&self.state)
    }

    /// Appends received bytes, pausing the frame reader while the buffer
    /// is over the limit so back pressure reaches the peer.
    fn deliver(&self, data: &[u8]) {
        let mut s = self.lock();
        while s.buf.len() >= STREAM_BUFFER_LIMIT && !s.reset && !s.stopped {
            s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        if !s.reset && !s.stopped {
            s.buf.extend(data);
            self.changed.notify_all();
        }
    }

    /// The peer's fin (its writes ended) or reset (the stream is gone). A
    /// reset after a fin leaves the bytes the fin completed to be read.
    fn peer_closed(&self, is_reset: bool) {
        let mut s = self.lock();
        if is_reset {
            if !s.peer_fin {
                s.buf.clear();
                s.aborted = true;
            }
            s.reset = true;
        }
        s.peer_fin = true;
        self.changed.notify_all();
    }

    fn read(&self, out: &mut [u8]) -> io::Result<usize> {
        let mut s = self.lock();
        loop {
            if s.stopped {
                return Err(closed_pipe());
            }
            if !s.buf.is_empty() {
                let n = out.len().min(s.buf.len());
                for (dst, src) in out.iter_mut().zip(s.buf.drain(..n)) {
                    *dst = src;
                }
                self.changed.notify_all();
                return Ok(n);
            }
            if s.aborted {
                return Err(closed_pipe());
            }
            if s.peer_fin {
                return Ok(0);
            }
            s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        {
            let s = self.lock();
            if s.reset || s.local_fin || s.local_reset {
                return Err(closed_pipe());
            }
        }
        for chunk in data.chunks(MAX_FRAME_PAYLOAD) {
            self.fw.write(self.id, FLAG_DATA, chunk)?;
        }
        Ok(data.len())
    }

    /// Sends fin.
    fn close_write(&self) -> io::Result<()> {
        {
            let mut s = self.lock();
            if s.local_fin || s.local_reset {
                return Ok(());
            }
            s.local_fin = true;
        }
        self.fw.write(self.id, FLAG_FIN, &[])
    }

    /// Sends reset and ends the stream locally.
    fn reset(&self) -> io::Result<()> {
        {
            let mut s = self.lock();
            if s.local_reset {
                return Ok(());
            }
            s.local_reset = true;
            s.reset = true;
            s.aborted = true;
            s.buf.clear();
            self.changed.notify_all();
        }
        self.fw.write(self.id, FLAG_RESET, &[])
    }

    /// Reads no more: a blocked read returns, and what arrives is
    /// dropped. Nothing is sent: the native mux stops a stream once it is
    /// done with it, and a reset would race the bytes the transport still
    /// has to forward.
    fn stop(&self) {
        let mut s = self.lock();
        s.stopped = true;
        s.buf.clear();
        self.changed.notify_all();
    }

    /// Ends the stream when the whole connection goes.
    fn fail(&self) {
        let mut s = self.lock();
        s.reset = true;
        s.aborted = true;
        s.peer_fin = true;
        self.changed.notify_all();
    }

    fn take_half(self: &Arc<Self>) -> Arc<StreamCore> {
        self.lock().halves += 1;
        Arc::clone(self)
    }

    fn drop_half(&self) {
        let gone = {
            let mut s = self.lock();
            s.halves = s.halves.saturating_sub(1);
            s.halves == 0
        };
        if gone && let Some(conn) = self.conn.upgrade() {
            conn.forget(self.id);
        }
    }
}

/// The sending half of a relayed stream.
struct RelaySend(Arc<StreamCore>);

impl Write for RelaySend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendHalf for RelaySend {
    fn finish(&mut self) {
        let _ = self.0.close_write();
    }
}

impl Drop for RelaySend {
    fn drop(&mut self) {
        self.0.drop_half();
    }
}

/// The receiving half of a relayed stream.
struct RelayRecv(Arc<StreamCore>);

impl Read for RelayRecv {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl RecvHalf for RelayRecv {
    fn stopper(&self) -> Stopper {
        let core = Arc::clone(&self.0);
        Arc::new(move || core.stop())
    }
}

impl Drop for RelayRecv {
    fn drop(&mut self) {
        self.0.drop_half();
    }
}

fn halves(core: &Arc<StreamCore>) -> (Box<dyn SendHalf>, Box<dyn RecvHalf>) {
    (
        Box::new(RelaySend(core.take_half())),
        Box::new(RelayRecv(core.take_half())),
    )
}

type OpenRequest = Box<dyn Fn(u64) + Send + Sync>;

#[derive(Default)]
struct State {
    streams: HashMap<u64, Arc<StreamCore>>,
    accept: VecDeque<Arc<StreamCore>>,
    closed: Option<String>,
    control_taken: bool,
    /// Session side: opens awaiting the transport's reply, by token; the
    /// reply is the new stream, or none for a refusal.
    opens: HashMap<u64, Option<Option<Arc<StreamCore>>>>,
    next_token: u64,
}

struct Inner {
    stream: UnixStream,
    fw: Arc<FrameWriter>,
    caps: Caps,
    state: Mutex<State>,
    changed: Condvar,
    /// Transport side: opens a real stream for a token.
    on_open_request: Mutex<Option<OpenRequest>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn lookup(&self, id: u64) -> Option<Arc<StreamCore>> {
        self.lock().streams.get(&id).cloned()
    }

    fn forget(&self, id: u64) {
        if id != CONTROL_STREAM_ID {
            self.lock().streams.remove(&id);
        }
    }

    /// Registers a new stream, unless the connection has failed: a stream
    /// registered after the failure would never be failed, and a reader
    /// of it would block for ever.
    fn add_stream(self: &Arc<Self>, s: &mut State, id: u64) -> io::Result<Arc<StreamCore>> {
        if let Some(why) = &s.closed {
            return Err(io::Error::new(io::ErrorKind::NotConnected, why.clone()));
        }
        if s.streams.contains_key(&id) {
            return Err(io::Error::other("relay: stream id already open"));
        }
        let core = StreamCore::new(id, Arc::clone(&self.fw), Arc::downgrade(self));
        s.streams.insert(id, Arc::clone(&core));
        Ok(core)
    }

    fn fail(&self, why: &str) {
        let streams: Vec<Arc<StreamCore>> = {
            let mut s = self.lock();
            if s.closed.is_some() {
                return;
            }
            s.closed = Some(why.to_string());
            for wait in s.opens.values_mut() {
                if wait.is_none() {
                    *wait = Some(None);
                }
            }
            s.streams.values().cloned().collect()
        };
        for core in streams {
            core.fail();
        }
        self.changed.notify_all();
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn read_loop(self: Arc<Self>, mut r: UnixStream) {
        loop {
            let (id, flag, payload) = match read_frame(&mut r) {
                Ok(f) => f,
                Err(e) => {
                    self.fail(&format!("relay: {e}"));
                    return;
                }
            };
            match flag {
                FLAG_OPEN => {
                    let mut s = self.lock();
                    if s.streams.contains_key(&id) {
                        continue;
                    }
                    let Ok(core) = self.add_stream(&mut s, id) else {
                        continue;
                    };
                    while s.accept.len() >= ACCEPT_QUEUE && s.closed.is_none() {
                        s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
                    }
                    s.accept.push_back(core);
                    self.changed.notify_all();
                }
                FLAG_DATA => {
                    if let Some(core) = self.lookup(id) {
                        core.deliver(&payload);
                    }
                }
                FLAG_FIN => {
                    if let Some(core) = self.lookup(id) {
                        core.peer_closed(false);
                    }
                }
                FLAG_RESET => {
                    if let Some(core) = self.lookup(id) {
                        core.peer_closed(true);
                    }
                }
                FLAG_OPEN_REQUEST => {
                    let request = lock(&self.on_open_request);
                    if let Some(open) = request.as_ref() {
                        open(id);
                    }
                }
                FLAG_OPEN_REPLY => self.open_reply(id, &payload),
                _ => {}
            }
        }
    }

    /// Registers the stream of an open reply here, before any data frame
    /// for it can be read, then hands it to the waiting open.
    fn open_reply(self: &Arc<Self>, token: u64, payload: &[u8]) {
        let mut orphan = None;
        {
            let mut s = self.lock();
            let waiting = matches!(s.opens.get(&token), Some(None));
            let mut opened = None;
            if let Ok(real) = <[u8; OPEN_REPLY_SIZE]>::try_from(payload) {
                let real = u64::from_be_bytes(real);
                if waiting {
                    opened = self.add_stream(&mut s, real).ok();
                } else if !s.streams.contains_key(&real) {
                    // The open was abandoned before its reply came: the
                    // transport's stream is nobody's, so reset it.
                    orphan = Some(real);
                }
            }
            if waiting {
                s.opens.insert(token, Some(opened));
                self.changed.notify_all();
            }
        }
        if let Some(real) = orphan {
            let _ = self.fw.write(real, FLAG_RESET, &[]);
        }
    }
}

/// One end of the framed relay over a socketpair. On the session side it
/// is the [`Multiplexed`] connection the native mux runs on; on the
/// transport side [`bridge`] drives it against the real connection.
/// Dropping it ends the relay.
pub struct Framed {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Framed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Framed")
            .field("caps", &self.inner.caps)
            .finish_non_exhaustive()
    }
}

impl Framed {
    /// Starts the relay on `socketpair` with its frame reader thread.
    ///
    /// # Errors
    ///
    /// Fails if the socket cannot be cloned or the thread cannot start.
    pub fn new(socketpair: UnixStream, caps: Caps) -> io::Result<Framed> {
        let reader = socketpair.try_clone()?;
        let fw = Arc::new(FrameWriter {
            w: Mutex::new(socketpair.try_clone()?),
        });
        let inner = Arc::new(Inner {
            stream: socketpair,
            fw,
            caps,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            on_open_request: Mutex::new(None),
        });
        {
            let mut s = inner.lock();
            let control = StreamCore::new(CONTROL_STREAM_ID, Arc::clone(&inner.fw), Weak::new());
            s.streams.insert(CONTROL_STREAM_ID, control);
        }
        let reading = Arc::clone(&inner);
        thread::Builder::new()
            .name("relay-reader".into())
            .spawn(move || reading.read_loop(reader))?;
        Ok(Framed { inner })
    }

    fn control(&self) -> io::Result<Arc<StreamCore>> {
        self.inner
            .lookup(CONTROL_STREAM_ID)
            .ok_or_else(|| io::Error::other("relay: no control stream"))
    }

    /// Registers a stream of a known id opened on the real connection and
    /// tells the peer. The transport side does it for each stream it
    /// accepts.
    fn open_with_id(&self, id: u64) -> io::Result<Arc<StreamCore>> {
        let core = {
            let mut s = self.inner.lock();
            self.inner.add_stream(&mut s, id)?
        };
        self.inner.fw.write(id, FLAG_OPEN, &[])?;
        Ok(core)
    }

    /// Whether the relay has ended.
    fn is_closed(&self) -> bool {
        self.inner.lock().closed.is_some()
    }

    /// Ends the relay; every blocked call returns.
    pub fn shutdown(&self) {
        self.inner.fail("relay: closed");
    }
}

impl Drop for Framed {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Multiplexed for Framed {
    fn take_control(&self) -> io::Result<(Box<dyn SendHalf>, Box<dyn RecvHalf>)> {
        {
            let mut s = self.inner.lock();
            if s.control_taken {
                return Err(io::Error::other("relay: control stream already taken"));
            }
            s.control_taken = true;
        }
        Ok(halves(&self.control()?))
    }

    /// The transport opens the real stream and reports its id, which both
    /// ends then use, so the session's per-stream keys match the client's.
    fn open_stream(&self, timeout: Duration) -> io::Result<NativeStream> {
        let deadline = Instant::now() + timeout;
        let token = {
            let mut s = self.inner.lock();
            if let Some(why) = &s.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, why.clone()));
            }
            s.next_token += 1;
            let token = s.next_token;
            s.opens.insert(token, None);
            token
        };
        if let Err(e) = self.inner.fw.write(token, FLAG_OPEN_REQUEST, &[]) {
            self.inner.lock().opens.remove(&token);
            return Err(e);
        }
        let mut s = self.inner.lock();
        loop {
            if let Some(Some(reply)) = s.opens.get(&token) {
                let reply = reply.clone();
                s.opens.remove(&token);
                drop(s);
                let Some(core) = reply else {
                    return Err(io::Error::other(
                        "relay: the transport could not open a stream",
                    ));
                };
                let (send, recv) = halves(&core);
                return Ok(NativeStream {
                    id: core.id,
                    send,
                    recv,
                });
            }
            let now = Instant::now();
            if now >= deadline {
                // A reply that comes later finds no waiter and resets its
                // stream.
                s.opens.remove(&token);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay: open timed out",
                ));
            }
            s = self
                .inner
                .changed
                .wait_timeout(s, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn accept_stream(&self) -> io::Result<NativeStream> {
        let mut s = self.inner.lock();
        loop {
            if let Some(core) = s.accept.pop_front() {
                self.inner.changed.notify_all();
                drop(s);
                let (send, recv) = halves(&core);
                return Ok(NativeStream {
                    id: core.id,
                    send,
                    recv,
                });
            }
            if let Some(why) = &s.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, why.clone()));
            }
            s = self
                .inner
                .changed
                .wait(s)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) {
        self.shutdown();
    }

    fn caps(&self) -> Caps {
        self.inner.caps
    }
}

/// The session side of a plain relay: the socketpair carries the one
/// stream's bytes with no framing.
#[derive(Debug)]
pub struct PlainRelay {
    stream: UnixStream,
    caps: Caps,
}

impl PlainRelay {
    /// Wraps the session's end of the socketpair.
    #[must_use]
    pub fn new(stream: UnixStream, caps: Caps) -> PlainRelay {
        PlainRelay { stream, caps }
    }
}

impl Read for PlainRelay {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for PlainRelay {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl mux::Conn for PlainRelay {
    fn try_clone(&self) -> io::Result<Box<dyn mux::Conn>> {
        Ok(Box::new(PlainRelay {
            stream: self.stream.try_clone()?,
            caps: self.caps,
        }))
    }

    fn shutdown(&self) -> io::Result<()> {
        self.stream.shutdown(Shutdown::Both)
    }

    fn caps(&self) -> Caps {
        self.caps
    }
}

/// Drives the transport side of the relay: moves bytes between the real
/// connection and the socketpair until either end closes or `cancel`
/// fires, then closes both. `framed` must match the session side: true
/// for a multiplexed connection (quic), false for a bare stream.
///
/// # Errors
///
/// Returns an error if the relay cannot start, or if `framed` does not fit
/// the connection.
pub fn bridge(
    real: transport::Conn,
    socketpair: UnixStream,
    framed: bool,
    cancel: &Cancel,
) -> io::Result<()> {
    match (real, framed) {
        (transport::Conn::Stream(stream), false) => bridge_plain(&stream, socketpair, cancel),
        #[cfg(feature = "pigeonhole")]
        (transport::Conn::Pigeonhole(conn), false) => bridge_plain(&conn, socketpair, cancel),
        (transport::Conn::Quic(quic), true) => bridge_framed(quic, socketpair, cancel),
        (real, _) => {
            real.close();
            let _ = socketpair.shutdown(Shutdown::Both);
            Err(io::Error::other(
                "relay: the transport does not match the relay's framing",
            ))
        }
    }
}

/// Copies a bare stream (tcp, socks, pigeonhole) both ways; the first
/// direction to end ends both.
fn bridge_plain(stream: &dyn mux::Conn, socketpair: UnixStream, cancel: &Cancel) -> io::Result<()> {
    let mut net_in = stream.try_clone()?;
    let mut net_out = stream.try_clone()?;
    let mut pair_in = socketpair.try_clone()?;
    let mut pair_out = socketpair.try_clone()?;
    let stop = {
        let net = stream.try_clone()?;
        let pair = socketpair.try_clone()?;
        Arc::new(move || {
            let _ = net.shutdown();
            let _ = pair.shutdown(Shutdown::Both);
        })
    };
    let _registration = {
        let stop = Arc::clone(&stop);
        cancel.on_cancel(move || stop())
    };
    let up = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let _ = io::copy(&mut net_in, &mut pair_out);
            stop();
        })
    };
    let _ = io::copy(&mut pair_in, &mut net_out);
    stop();
    let _ = up.join();
    Ok(())
}

/// Splices a QUIC connection to the framed socketpair.
fn bridge_framed(
    quic: Box<transport::quic::Conn>,
    socketpair: UnixStream,
    cancel: &Cancel,
) -> io::Result<()> {
    let real: Arc<dyn Multiplexed> = Arc::from(quic as Box<dyn Multiplexed>);
    let framed = Arc::new(Framed::new(socketpair, real.caps())?);
    let (ctrl_send, ctrl_recv) = match real.take_control() {
        Ok(halves) => halves,
        Err(e) => {
            real.close();
            return Err(e);
        }
    };
    let control = framed.control()?;
    // A session-side open: open a real stream, answer with its id, splice.
    {
        let real = Arc::clone(&real);
        let weak = Arc::downgrade(&framed);
        *lock(&framed.inner.on_open_request) = Some(Box::new(move |token| {
            let real = Arc::clone(&real);
            let weak = weak.clone();
            thread::spawn(move || {
                let Some(framed) = weak.upgrade() else { return };
                open_for_session(&*real, &framed, token);
            });
        }));
    }
    // The closer: the relay ending or shutdown closes the real connection,
    // which ends the accept loop below.
    let closer = {
        let real = Arc::clone(&real);
        let framed = Arc::clone(&framed);
        let cancel = cancel.clone();
        thread::spawn(move || {
            while !framed.is_closed() && !cancel.is_cancelled() {
                let s = framed.inner.lock();
                let _ = framed
                    .inner
                    .changed
                    .wait_timeout(s, CLOSE_POLL)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            real.close();
        })
    };
    let mut splices = Vec::new();
    // The control stream: the real connection's stream 0.
    {
        let control = Arc::clone(&control);
        splices.push(thread::spawn(move || {
            let mut from = ctrl_recv;
            let mut to = RelaySend(control.take_half());
            let _ = io::copy(&mut from, &mut to);
            let _ = control.close_write();
        }));
    }
    {
        let control = Arc::clone(&control);
        splices.push(thread::spawn(move || {
            let mut from = RelayRecv(control.take_half());
            let mut to = ctrl_send;
            let _ = io::copy(&mut from, &mut to);
            to.finish();
        }));
    }
    // Every client-opened stream becomes a framed stream of the same id.
    while let Ok(stream) = real.accept_stream() {
        match framed.open_with_id(stream.id) {
            Ok(core) => splices.push(thread::spawn(move || splice(stream, &core))),
            Err(_) => {
                (stream.recv.stopper())();
                break;
            }
        }
    }
    framed.shutdown();
    real.close();
    let _ = closer.join();
    for s in splices {
        let _ = s.join();
    }
    Ok(())
}

/// Answers a session's open request under `token`.
fn open_for_session(real: &dyn Multiplexed, framed: &Framed, token: u64) {
    let refuse = || {
        let _ = framed.inner.fw.write(token, FLAG_OPEN_REPLY, &[]);
    };
    let Ok(stream) = real.open_stream(OPEN_TIMEOUT) else {
        return refuse();
    };
    let core = {
        let mut s = framed.inner.lock();
        framed.inner.add_stream(&mut s, stream.id)
    };
    let Ok(core) = core else {
        (stream.recv.stopper())();
        return refuse();
    };
    if framed
        .inner
        .fw
        .write(token, FLAG_OPEN_REPLY, &stream.id.to_be_bytes())
        .is_err()
    {
        (stream.recv.stopper())();
        return;
    }
    splice(stream, &core);
}

/// Copies one real stream and its framed counterpart both ways, turning
/// each end of stream into a fin and each failure into a reset.
fn splice(real: NativeStream, core: &Arc<StreamCore>) {
    let NativeStream { send, recv, .. } = real;
    let stop_real = recv.stopper();
    let up = {
        let core = Arc::clone(core);
        let mut recv = recv;
        let mut to = RelaySend(core.take_half());
        thread::spawn(move || {
            match io::copy(&mut recv, &mut to) {
                Ok(_) => {
                    let _ = core.close_write();
                }
                Err(_) => {
                    let _ = core.reset();
                }
            }
            drop(to);
        })
    };
    let mut send = send;
    let mut from = RelayRecv(core.take_half());
    if io::copy(&mut from, &mut send).is_err() {
        stop_real();
    }
    send.finish();
    let _ = up.join();
    stop_real();
    let _ = core.reset();
    drop(from);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Framed, Framed) {
        let (a, b) = UnixStream::pair().unwrap();
        (
            Framed::new(a, Caps::default()).unwrap(),
            Framed::new(b, Caps::default()).unwrap(),
        )
    }

    #[test]
    fn frames_round_trip_and_bound_their_payload() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let fw = FrameWriter { w: Mutex::new(a) };
        fw.write(7, FLAG_DATA, b"hello").unwrap();
        fw.write(u64::MAX, FLAG_FIN, &[]).unwrap();
        assert_eq!(
            read_frame(&mut b).unwrap(),
            (7, FLAG_DATA, b"hello".to_vec())
        );
        assert_eq!(
            read_frame(&mut b).unwrap(),
            (u64::MAX, FLAG_FIN, Vec::new())
        );
        assert!(fw.write(1, FLAG_DATA, &[0; MAX_FRAME_PAYLOAD + 1]).is_err());
        let mut header = [0u8; HEADER_SIZE];
        header[9..].copy_from_slice(&((MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
        assert!(read_frame(&mut &header[..]).is_err());
    }

    #[test]
    fn control_and_opened_streams_carry_bytes_and_fin() {
        let (transport, session) = pair();
        let (mut t_send, mut t_recv) = transport.take_control().unwrap();
        let (mut s_send, mut s_recv) = session.take_control().unwrap();
        assert!(session.take_control().is_err());
        t_send.write_all(b"down").unwrap();
        let mut buf = [0u8; 4];
        s_recv.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"down");
        s_send.write_all(b"up").unwrap();
        s_send.finish();
        let mut got = Vec::new();
        t_recv.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"up");

        let core = transport.open_with_id(4).unwrap();
        let mut stream = session.accept_stream().unwrap();
        assert_eq!(stream.id, 4);
        let big = vec![9u8; 3 * MAX_FRAME_PAYLOAD + 5];
        core.write(&big).unwrap();
        core.close_write().unwrap();
        let mut got = Vec::new();
        stream.recv.read_to_end(&mut got).unwrap();
        assert_eq!(got, big);
        assert!(transport.open_with_id(4).is_err());
    }

    #[test]
    fn a_reset_aborts_but_a_reset_after_fin_ends_cleanly() {
        let (transport, session) = pair();
        let aborted = transport.open_with_id(4).unwrap();
        let finished = transport.open_with_id(8).unwrap();
        let mut a = session.accept_stream().unwrap();
        let mut f = session.accept_stream().unwrap();
        aborted.write(b"lost").unwrap();
        aborted.reset().unwrap();
        finished.write(b"kept").unwrap();
        finished.close_write().unwrap();
        f.send.finish();
        finished.reset().unwrap();
        let mut got = Vec::new();
        f.recv.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"kept");
        // The abort may land before or after the bytes are read.
        let mut buf = [0u8; 16];
        loop {
            match a.recv.read(&mut buf) {
                Ok(n) if n > 0 => continue,
                Ok(_) => panic!("an aborted stream ended cleanly"),
                Err(_) => break,
            }
        }
        assert!(a.send.write(b"x").is_err());
    }

    #[test]
    fn session_opens_go_through_the_transport() {
        let (transport, session) = pair();
        let transport = Arc::new(transport);
        {
            let weak = Arc::downgrade(&transport);
            *lock(&transport.inner.on_open_request) = Some(Box::new(move |token| {
                let Some(t) = weak.upgrade() else { return };
                if token == 1 {
                    let core = {
                        let mut s = t.inner.lock();
                        t.inner.add_stream(&mut s, 12).unwrap()
                    };
                    t.inner
                        .fw
                        .write(token, FLAG_OPEN_REPLY, &12u64.to_be_bytes())
                        .unwrap();
                    core.write(b"from transport").unwrap();
                } else {
                    t.inner.fw.write(token, FLAG_OPEN_REPLY, &[]).unwrap();
                }
            }));
        }
        let mut stream = session.open_stream(Duration::from_secs(5)).unwrap();
        assert_eq!(stream.id, 12);
        let mut buf = [0u8; 14];
        stream.recv.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"from transport");
        assert!(session.open_stream(Duration::from_secs(5)).is_err());
    }

    #[test]
    fn a_failed_relay_ends_every_wait() {
        let (transport, session) = pair();
        let _core = transport.open_with_id(4).unwrap();
        let mut stream = session.accept_stream().unwrap();
        let waiter = thread::spawn(move || {
            let mut buf = [0u8; 8];
            stream.recv.read(&mut buf)
        });
        let opener = {
            let session = Arc::new(session);
            let s = Arc::clone(&session);
            let opener = thread::spawn(move || s.open_stream(Duration::from_secs(30)).is_err());
            thread::sleep(Duration::from_millis(50));
            drop(transport);
            (opener, session)
        };
        assert!(waiter.join().unwrap().is_err());
        assert!(opener.0.join().unwrap());
        assert!(opener.1.accept_stream().is_err());
        assert!(opener.1.open_with_id(16).is_err());
    }

    #[test]
    fn a_stopped_stream_drops_what_arrives_and_leaves_the_map() {
        let (transport, session) = pair();
        let core = transport.open_with_id(4).unwrap();
        let stream = session.accept_stream().unwrap();
        (stream.recv.stopper())();
        for _ in 0..40 {
            core.write(&[1; MAX_FRAME_PAYLOAD]).unwrap();
        }
        drop(stream);
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.inner.lookup(4).is_some() {
            assert!(Instant::now() < deadline, "stream still registered");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

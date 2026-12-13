//! One native channel: one transport stream with its own cipher states,
//! its lifecycle a [`chanfsm::State`] stepped under the channel's lock.
//! The effects that touch the stream go, in step order, to an outbox that
//! the channel's writer thread executes, so no lock is held across I/O and
//! the wire order is the order of the steps; the reader thread alone reads
//! the stream.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::record::{ReadError, RecordReader, RecordWriter};
use super::{MuxCore, READ_BUFFER_LIMIT, Stopper, WINDOW, deadline};
use crate::chanfsm::{self, EffectKind, Event, EventKind, Phase};
use crate::frame::{Frame, Kind, MAX_PAYLOAD, Params};
use crate::mux::{EchoMarks, Error, REQUEST_QUEUE};

/// Where the writer reports a send's result.
type Done = SyncSender<Result<(), Error>>;

/// A stream effect for the writer thread.
enum OutItem {
    /// Send a frame; `done`, if set, receives the result.
    Send(Frame, Option<SyncSender<Result<(), Error>>>),
    /// Half-close the stream.
    CloseWrite,
    /// Forget the channel and free its stream; the writer's last item.
    Release,
}

pub(super) struct ChannelCore {
    mux: Weak<MuxCore>,
    pub(super) id: u32,
    channel_type: Mutex<String>,
    inner: Mutex<Inner>,
    changed: Condvar,
    reader: Mutex<Option<RecordReader>>,
    stopper: Stopper,
}

struct Inner {
    fsm: chanfsm::State,
    data: VecDeque<u8>,
    stderr: VecDeque<u8>,
    /// Where the peer's echo_ack markers sit in `data`.
    marks: EchoMarks,
    /// Data bytes queued in the outbox so far: the next echo_ack's
    /// position. The outbox is the channel's one ordered queue, so an
    /// echo_ack queued after data leaves after it.
    queued: u64,
    /// The peer's requests waiting for the application: id, kind, params.
    requests: VecDeque<(u32, String, Params)>,
    /// Replies to our requests, by id.
    replies: HashMap<u32, (bool, Params)>,
    /// The outcome of our open, once it is known.
    opened: Option<Result<(), Error>>,
    /// Why the whole connection ended, once it has.
    mux_error: Option<Error>,
    outbox: VecDeque<OutItem>,
    /// The writer thread has executed the release and exited.
    writer_gone: bool,
}

impl Inner {
    /// Queues a stream effect; once the writer is gone a send fails at
    /// once.
    fn push(&mut self, item: OutItem) {
        if self.writer_gone {
            if let OutItem::Send(_, Some(done)) = item {
                let _ = done.send(Err(Error::Closed));
            }
            return;
        }
        if let OutItem::Send(Frame::Data { bytes, .. }, _) = &item {
            self.queued += bytes.len() as u64;
        }
        self.outbox.push_back(item);
    }
}

/// What one step asks of its caller.
#[derive(Default)]
struct Outcome {
    /// The caller's frame was queued with its `done` sender.
    queued: bool,
    /// The id the machine gave the caller's request.
    req_id: u32,
    rejected: Option<Error>,
    violation: Option<Error>,
}

impl ChannelCore {
    /// A channel on a fresh stream, with its writer thread running.
    pub(super) fn start(
        mux: Weak<MuxCore>,
        id: u32,
        channel_type: &str,
        writer: RecordWriter,
        reader: RecordReader,
    ) -> Result<Arc<ChannelCore>, Error> {
        let core = Arc::new(ChannelCore {
            mux,
            id,
            channel_type: Mutex::new(channel_type.to_string()),
            inner: Mutex::new(Inner {
                fsm: chanfsm::State::default(),
                data: VecDeque::new(),
                stderr: VecDeque::new(),
                marks: EchoMarks::default(),
                queued: 0,
                requests: VecDeque::new(),
                replies: HashMap::new(),
                opened: None,
                mux_error: None,
                outbox: VecDeque::new(),
                writer_gone: false,
            }),
            changed: Condvar::new(),
            stopper: reader.stopper(),
            reader: Mutex::new(Some(reader)),
        });
        let for_writer = Arc::clone(&core);
        thread::Builder::new()
            .name("noisesh-native-write".to_string())
            .spawn(move || for_writer.writer_loop(writer))
            .map_err(|e| Error::Connection(format!("nativemux: writer thread: {e}")))?;
        Ok(core)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn channel_type(&self) -> String {
        self.channel_type
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default()
    }

    pub(super) fn set_type(&self, channel_type: &str) {
        if let Ok(mut t) = self.channel_type.lock() {
            *t = channel_type.to_string();
        }
    }

    /// Frees a stream that never became a registered channel.
    pub(super) fn release_unregistered(&self) {
        let mut inner = self.lock();
        inner.push(OutItem::Release);
        drop(inner);
        self.changed.notify_all();
    }

    fn fail_mux(&self, e: Error) {
        if let Some(mux) = self.mux.upgrade() {
            mux.fail(e);
        }
    }

    /// Applies `e` with the lock held. `payload` is the frame to send if
    /// the machine sends one of its kind for a local event, or the frame
    /// that arrived for a peer event.
    fn step_locked(
        &self,
        inner: &mut Inner,
        e: &Event,
        mut payload: Option<Frame>,
        done: Option<SyncSender<Result<(), Error>>>,
    ) -> Outcome {
        let mut outcome = Outcome::default();
        if e.kind == EventKind::MuxClosed && inner.mux_error.is_none() {
            inner.mux_error = Some(Error::Closed);
        }
        let (fsm, effects) = inner.fsm.step(e);
        inner.fsm = fsm;
        let mut done = done;
        for effect in effects {
            match effect.kind {
                EffectKind::SendFrame => {
                    let mine = e.kind.is_local()
                        && payload
                            .as_ref()
                            .is_some_and(|f| Some(f.kind()) == effect.frame);
                    if mine {
                        let mut frame = payload.take();
                        if let Some(Frame::Request { id, .. }) = frame.as_mut() {
                            *id = effect.req_id;
                            outcome.req_id = effect.req_id;
                        }
                        if let Some(frame) = frame {
                            outcome.queued = done.is_some();
                            inner.push(OutItem::Send(frame, done.take()));
                        }
                    } else if let Some(frame) = effect.frame.and_then(|k| self.control_frame(k)) {
                        inner.push(OutItem::Send(frame, None));
                    }
                }
                EffectKind::CloseWrite => inner.push(OutItem::CloseWrite),
                EffectKind::Release => inner.push(OutItem::Release),
                EffectKind::OpenDone => {
                    inner.opened = Some(effect.err.map_or(Ok(()), Err));
                }
                EffectKind::Deliver => {
                    if let Some(v) = self.deliver_locked(inner, payload.take()) {
                        outcome.violation = Some(v);
                        return outcome;
                    }
                }
                EffectKind::Discard => {}
                EffectKind::Wake | EffectKind::FailWaiters => {}
                EffectKind::Reject => outcome.rejected = effect.err,
                EffectKind::Violation => {
                    outcome.violation = effect.err.map(|err| match err {
                        Error::Protocol(m) => Error::Protocol(format!("{m} (channel {})", self.id)),
                        other => other,
                    });
                }
            }
        }
        self.changed.notify_all();
        outcome
    }

    /// The frames the machine sends on its own.
    fn control_frame(&self, kind: Kind) -> Option<Frame> {
        let ch = self.id;
        match kind {
            Kind::OpenOk => Some(Frame::OpenOk {
                ch,
                peer_ch: ch,
                window: WINDOW,
            }),
            Kind::Eof => Some(Frame::Eof { ch }),
            Kind::Eor => Some(Frame::Eor { ch }),
            Kind::Close => Some(Frame::Close { ch }),
            _ => None,
        }
    }

    /// Hands a received frame to the application; a violation is returned.
    fn deliver_locked(&self, inner: &mut Inner, frame: Option<Frame>) -> Option<Error> {
        match frame? {
            Frame::Data { bytes, .. } => {
                inner.marks.data(bytes.len());
                inner.data.extend(bytes);
            }
            Frame::Stderr { bytes, .. } => inner.stderr.extend(bytes),
            Frame::Request {
                id, kind, params, ..
            } => {
                if inner.requests.len() >= REQUEST_QUEUE {
                    // Too many unanswered: refuse without waiting.
                    let refuse = Frame::Reply {
                        ch: self.id,
                        id,
                        ok: false,
                        params: Vec::new(),
                    };
                    let e = Event::new(EventKind::LocalReply).with_req(id);
                    return self.step_locked(inner, &e, Some(refuse), None).violation;
                }
                inner.requests.push_back((id, kind, params));
            }
            Frame::Reply { id, ok, params, .. } => {
                inner.replies.insert(id, (ok, params));
            }
            _ => {}
        }
        None
    }

    /// Steps a local or peer event from outside the lock; a violation
    /// fails the mux. Returns a rejection's error.
    pub(super) fn step(&self, e: &Event, payload: Option<Frame>) -> Result<(), Error> {
        if e.kind == EventKind::MuxClosed
            && let Some(mux) = self.mux.upgrade()
        {
            let err = mux.lock().closed.clone();
            self.lock().mux_error = err;
        }
        let outcome = {
            let mut inner = self.lock();
            self.step_locked(&mut inner, e, payload, None)
        };
        if let Some(v) = outcome.violation {
            self.fail_mux(v.clone());
            return Err(v);
        }
        outcome.rejected.map_or(Ok(()), Err)
    }

    /// Steps a local event whose frame the caller waits to see written;
    /// returns the request id the machine assigned, if any.
    fn send(&self, e: &Event, frame: Frame) -> Result<u32, Error> {
        let (tx, rx) = mpsc::sync_channel(1);
        let outcome = {
            let mut inner = self.lock();
            if let Some(err) = &inner.mux_error {
                return Err(err.clone());
            }
            self.step_locked(&mut inner, e, Some(frame), Some(tx))
        };
        if let Some(v) = outcome.violation {
            self.fail_mux(v.clone());
            return Err(v);
        }
        if let Some(r) = outcome.rejected {
            return Err(self.local_err(r));
        }
        if !outcome.queued {
            return Err(self.local_err(Error::Closed));
        }
        match rx.recv() {
            Ok(Ok(())) => Ok(outcome.req_id),
            Ok(Err(err)) => {
                if e.kind == EventKind::LocalRequest {
                    self.cancel_request(outcome.req_id);
                }
                let inner = self.lock();
                if let Some(m) = &inner.mux_error {
                    return Err(m.clone());
                }
                if e.kind == EventKind::LocalData {
                    inner.fsm.writable()?;
                }
                Err(err)
            }
            Err(_) => Err(self.local_err(Error::Closed)),
        }
    }

    /// Prefers the connection's error once it has ended.
    fn local_err(&self, e: Error) -> Error {
        self.lock().mux_error.clone().unwrap_or(e)
    }

    fn cancel_request(&self, id: u32) {
        let mut inner = self.lock();
        inner.replies.remove(&id);
        let e = Event::new(EventKind::LocalCancelRequest).with_req(id);
        let _ = self.step_locked(&mut inner, &e, None, None);
    }

    fn writer_loop(self: Arc<Self>, mut writer: RecordWriter) {
        loop {
            let (item, mut run) = {
                let mut inner = self.lock();
                let item = loop {
                    if let Some(item) = inner.outbox.pop_front() {
                        break item;
                    }
                    inner = self
                        .changed
                        .wait(inner)
                        .unwrap_or_else(PoisonError::into_inner);
                };
                let run = take_stream_run(&item, &mut inner.outbox);
                (item, run)
            };
            match item {
                OutItem::Send(frame, done) => {
                    // A run of data, stderr and echo_ack frames queued
                    // behind it leaves in the same record.
                    let mut frames = vec![frame];
                    let mut waiters = vec![done];
                    for (f, d) in run.drain(..) {
                        frames.push(f);
                        waiters.push(d);
                    }
                    let result = writer.send(&frames);
                    for done in waiters.into_iter().flatten() {
                        let _ = done.send(result.clone());
                    }
                }
                OutItem::CloseWrite => writer.close_write(),
                OutItem::Release => {
                    if let Some(mux) = self.mux.upgrade() {
                        mux.drop_channel(&self);
                    }
                    writer.release();
                    (self.stopper)();
                    // Fail anything still queued behind the release.
                    let mut inner = self.lock();
                    inner.writer_gone = true;
                    for item in inner.outbox.drain(..) {
                        if let OutItem::Send(_, Some(done)) = item {
                            let _ = done.send(Err(Error::Closed));
                        }
                    }
                    return;
                }
            }
        }
    }

    /// Reads the first record of a peer-opened stream.
    pub(super) fn read_first(&self) -> Result<Vec<Frame>, ReadError> {
        let mut reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        match reader.as_mut() {
            Some(r) => r.next(),
            None => Err(ReadError::Ended),
        }
    }

    pub(super) fn start_reader(self: &Arc<Self>) {
        let Some(reader) = self
            .reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let core = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("noisesh-native-read".to_string())
            .spawn(move || core.read_loop(reader));
        if spawned.is_err() {
            self.fail_mux(Error::Connection(
                "nativemux: cannot start a reader thread".to_string(),
            ));
        }
    }

    /// Reads the stream's records and steps their frames, pausing while
    /// the unread buffers are over [`READ_BUFFER_LIMIT`] so the transport's
    /// flow control engages.
    fn read_loop(self: Arc<Self>, mut reader: RecordReader) {
        loop {
            {
                let mut inner = self.lock();
                while inner.data.len() + inner.stderr.len() > READ_BUFFER_LIMIT
                    && inner.fsm.readable()
                {
                    inner = self
                        .changed
                        .wait(inner)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                if inner.fsm.phase == Phase::Done {
                    return;
                }
            }
            let frames = match reader.next() {
                Ok(frames) => frames,
                Err(ReadError::Ended) => {
                    // A FIN or reset without the peer's close, or our own
                    // release.
                    let outcome = {
                        let mut inner = self.lock();
                        if inner.fsm.phase == Phase::Done || inner.mux_error.is_some() {
                            return;
                        }
                        let e = Event::new(EventKind::StreamClosed);
                        self.step_locked(&mut inner, &e, None, None)
                    };
                    if let Some(v) = outcome.violation {
                        self.fail_mux(v);
                    }
                    return;
                }
                Err(ReadError::Violation(e)) => {
                    self.fail_mux(e);
                    return;
                }
            };
            for frame in frames {
                if let Frame::EchoAck {
                    input_seq,
                    output_offset,
                    ..
                } = frame
                {
                    // Placed in the data stream for a marked read (phase
                    // 5b); it has no part in the channel's lifecycle.
                    let arrived = {
                        let mut inner = self.lock();
                        let arrived = if inner.fsm.readable() {
                            inner.marks.arrived(output_offset, input_seq)
                        } else {
                            Ok(())
                        };
                        self.changed.notify_all();
                        arrived
                    };
                    if let Err(e) = arrived {
                        self.fail_mux(match e {
                            Error::Protocol(m) => {
                                Error::Protocol(format!("{m} (channel {})", self.id))
                            }
                            other => other,
                        });
                        return;
                    }
                    continue;
                }
                let Some(e) = event(&frame) else {
                    self.fail_mux(Error::Protocol(format!(
                        "unexpected frame {:?} on channel {}",
                        frame.kind(),
                        self.id
                    )));
                    return;
                };
                let Some(e) = e else { continue };
                let (outcome, done) = {
                    let mut inner = self.lock();
                    let outcome = self.step_locked(&mut inner, &e, Some(frame), None);
                    (outcome, inner.fsm.phase == Phase::Done)
                };
                if let Some(v) = outcome.violation {
                    self.fail_mux(v);
                    return;
                }
                if done {
                    return;
                }
            }
        }
    }

    pub(super) fn wait_opened(&self, deadline: Instant) -> Option<Result<(), Error>> {
        let mut inner = self.lock();
        loop {
            if let Some(result) = inner.opened.take() {
                return Some(result);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            inner = self
                .changed
                .wait_timeout(inner, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn receive(&self, stderr: bool, buf: &mut [u8]) -> Result<usize, Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.lock();
        loop {
            let buffer = if stderr {
                &mut inner.stderr
            } else {
                &mut inner.data
            };
            if !buffer.is_empty() {
                let n = buffer.len().min(buf.len());
                for (slot, byte) in buf.iter_mut().zip(buffer.drain(..n)) {
                    *slot = byte;
                }
                if !stderr {
                    // Markers passed by a plain read are not reported.
                    inner.marks.consumed(n);
                }
                drop(inner);
                self.changed.notify_all();
                return Ok(n);
            }
            if let Some(e) = &inner.mux_error {
                return Err(e.clone());
            }
            if !inner.fsm.readable() {
                return Ok(0);
            }
            inner = self
                .changed
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A data read that stops at the next `echo_ack` marker not yet
    /// reported and returns the newest marker passed.
    fn receive_echo(&self, buf: &mut [u8]) -> Result<(usize, u64), Error> {
        let mut inner = self.lock();
        loop {
            if !inner.data.is_empty() || inner.marks.ready() {
                let n = inner.marks.limit(inner.data.len().min(buf.len()));
                for (slot, byte) in buf.iter_mut().zip(inner.data.drain(..n)) {
                    *slot = byte;
                }
                let ack = inner.marks.consumed(n);
                drop(inner);
                self.changed.notify_all();
                return Ok((n, ack));
            }
            if let Some(e) = &inner.mux_error {
                return Err(e.clone());
            }
            if !inner.fsm.readable() {
                return Ok((0, 0));
            }
            inner = self
                .changed
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Queues an `echo_ack` behind the data written so far.
    fn echo_ack(&self, seq: u64) -> Result<(), Error> {
        let mut inner = self.lock();
        if let Some(e) = &inner.mux_error {
            return Err(e.clone());
        }
        inner.fsm.writable()?;
        let ack = Frame::EchoAck {
            ch: self.id,
            input_seq: seq,
            output_offset: inner.queued,
        };
        inner.push(OutItem::Send(ack, None));
        drop(inner);
        self.changed.notify_all();
        Ok(())
    }

    fn write(&self, stderr: bool, bytes: &[u8]) -> Result<usize, Error> {
        let mut written = 0;
        for chunk in bytes.chunks(MAX_PAYLOAD) {
            let (frame, kind) = if stderr {
                (
                    Frame::Stderr {
                        ch: self.id,
                        bytes: chunk.to_vec(),
                    },
                    Kind::Stderr,
                )
            } else {
                (
                    Frame::Data {
                        ch: self.id,
                        bytes: chunk.to_vec(),
                    },
                    Kind::Data,
                )
            };
            let e = Event::new(EventKind::LocalData).with_frame(kind);
            match self.send(&e, frame) {
                Ok(_) => written += chunk.len(),
                Err(err) if written == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(written)
    }
}

/// The plaintext budget of one record of batched stream frames, with room
/// for the batch head and a rekey frame.
const RUN_BUDGET: usize = crate::noise::DEFAULT_RECORD_PLAINTEXT - 64;

/// A stream frame's encoded size, at most.
fn run_cost(frame: &Frame) -> Option<usize> {
    match frame {
        Frame::Data { bytes, .. } | Frame::Stderr { bytes, .. } => {
            Some(bytes.len() + crate::frame::MAX_FRAME_SIZE - MAX_PAYLOAD)
        }
        Frame::EchoAck { .. } => Some(32),
        _ => None,
    }
}

/// After `first`, takes the data, stderr and echo_ack frames queued right
/// behind it that fit one record with it, so a burst of small frames (an
/// acknowledgement after every keystroke) costs one record rather than
/// one each. Lifecycle frames and the stream's first record stay alone.
fn take_stream_run(
    first: &OutItem,
    outbox: &mut VecDeque<OutItem>,
) -> Vec<(Frame, Option<Done>)> {
    let mut run = Vec::new();
    let Some(mut size) = (match first {
        OutItem::Send(f, _) => run_cost(f),
        _ => None,
    }) else {
        return run;
    };
    while let Some(OutItem::Send(f, _)) = outbox.front() {
        match run_cost(f) {
            Some(cost) if size + cost <= RUN_BUDGET => size += cost,
            _ => break,
        }
        if let Some(OutItem::Send(f, d)) = outbox.pop_front() {
            run.push((f, d));
        }
    }
    run
}

/// Normalizes a received frame: `None` is a frame that does not belong on
/// a channel stream, `Some(None)` one to ignore.
fn event(frame: &Frame) -> Option<Option<Event>> {
    let e = match frame {
        Frame::OpenOk { .. } => Event::new(EventKind::OpenOkReceived),
        Frame::OpenErr { code, message, .. } => Event {
            err: Some(Error::OpenRefused {
                code: *code,
                message: message.clone(),
            }),
            ..Event::new(EventKind::OpenErrReceived)
        },
        Frame::Data { .. } => Event::new(EventKind::DataReceived).with_frame(Kind::Data),
        Frame::Stderr { .. } => Event::new(EventKind::DataReceived).with_frame(Kind::Stderr),
        Frame::Eof { .. } => Event::new(EventKind::EofReceived),
        Frame::Eor { .. } => Event::new(EventKind::EorReceived),
        Frame::Close { .. } => Event::new(EventKind::CloseReceived),
        Frame::Request { id, .. } => Event::new(EventKind::RequestReceived).with_req(*id),
        Frame::Reply { id, .. } => Event::new(EventKind::ReplyReceived).with_req(*id),
        // The reader places echo_ack before it asks for an event.
        Frame::EchoAck { .. } => return Some(None),
        // rekey is only valid as a record's last frame, where the reader
        // consumed it; open only as a stream's first record.
        _ => return None,
    };
    Some(Some(e))
}

/// A channel on the native mux. Dropping it closes it.
pub struct Channel {
    core: Arc<ChannelCore>,
    channel_type: String,
}

/// The extended-data (stderr) view of a channel.
#[derive(Debug, Clone, Copy)]
pub struct Stderr<'c> {
    channel: &'c Channel,
}

/// A peer's request; answer it with [`Request::reply`].
pub struct Request {
    core: Arc<ChannelCore>,
    id: u32,
    kind: String,
    params: Params,
}

/// A peer's open, to accept or reject.
pub struct Incoming {
    core: Arc<ChannelCore>,
    channel_type: String,
    params: Params,
}

impl Channel {
    pub(super) fn new(core: Arc<ChannelCore>) -> Channel {
        let channel_type = core.channel_type();
        Channel { core, channel_type }
    }

    /// The channel id: the stream id, the same on both sides.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.core.id
    }

    /// The channel type.
    #[must_use]
    pub fn channel_type(&self) -> &str {
        &self.channel_type
    }

    /// The extended-data view.
    #[must_use]
    pub fn stderr(&self) -> Stderr<'_> {
        Stderr { channel: self }
    }

    /// Writes channel data; returns once the transport has taken it.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] after a local close, [`Error::PeerStoppedReading`]
    /// after the peer's `eor`, and the connection's error.
    pub fn send(&self, bytes: &[u8]) -> Result<usize, Error> {
        self.core.write(false, bytes)
    }

    /// Reads channel data; 0 is end of stream.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended and nothing is buffered.
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        self.core.receive(false, buf)
    }

    /// Sends `eof`.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn close_write(&self) -> Result<(), Error> {
        if let Some(e) = self.core.lock().mux_error.clone() {
            return Err(e);
        }
        self.core.step(&Event::new(EventKind::LocalEof), None)
    }

    /// Sends `eor`; buffered and later data is discarded.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn close_read(&self) -> Result<(), Error> {
        if let Some(e) = self.core.lock().mux_error.clone() {
            return Err(e);
        }
        let result = self.core.step(&Event::new(EventKind::LocalEor), None);
        let mut inner = self.core.lock();
        if !inner.fsm.readable() {
            inner.data.clear();
            inner.marks.reset();
            inner.stderr.clear();
        }
        result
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
        self.core.receive_echo(buf)
    }

    /// Sends an `echo_ack` marker after the data written so far (phase
    /// 5b, spec 5.1): the output before it shows the effect of the peer's
    /// input up to byte `seq`.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn echo_ack(&self, seq: u64) -> Result<(), Error> {
        self.core.echo_ack(seq)
    }

    /// Sends `close` and half-closes the stream; the stream is released
    /// when the peer's close arrives.
    ///
    /// # Errors
    ///
    /// Never fails.
    pub fn close(&self) -> Result<(), Error> {
        let _ = self.core.step(&Event::new(EventKind::LocalClose), None);
        Ok(())
    }

    /// Sends a request and waits for the reply.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`] (a late reply is dropped), [`Error::Closed`],
    /// and the connection's error.
    pub fn request(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        let deadline = deadline(timeout);
        let frame = Frame::Request {
            ch: self.core.id,
            id: 0,
            kind: kind.to_string(),
            params,
        };
        let id = self
            .core
            .send(&Event::new(EventKind::LocalRequest), frame)?;
        let mut inner = self.core.lock();
        loop {
            if let Some(reply) = inner.replies.remove(&id) {
                return Ok(reply);
            }
            if let Some(e) = &inner.mux_error {
                return Err(e.clone());
            }
            if inner.fsm.failed {
                return Err(Error::Closed);
            }
            let now = Instant::now();
            if now >= deadline {
                let e = Event::new(EventKind::LocalCancelRequest).with_req(id);
                let _ = self.core.step_locked(&mut inner, &e, None, None);
                return Err(Error::TimedOut);
            }
            inner = self
                .core
                .changed
                .wait_timeout(inner, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Waits for the peer's next request; `None` once the channel ended.
    #[must_use]
    pub fn next_request(&self) -> Option<Request> {
        let mut inner = self.core.lock();
        loop {
            if let Some((id, kind, params)) = inner.requests.pop_front() {
                return Some(Request {
                    core: Arc::clone(&self.core),
                    id,
                    kind,
                    params,
                });
            }
            if inner.fsm.failed || inner.mux_error.is_some() {
                return None;
            }
            inner = self
                .core
                .changed
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.close();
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
        self.channel.core.write(true, bytes)
    }

    /// Reads extended data; 0 is end of stream.
    ///
    /// # Errors
    ///
    /// As [`Channel::receive`].
    pub fn receive(&self, buf: &mut [u8]) -> Result<usize, Error> {
        self.channel.core.receive(true, buf)
    }
}

impl Request {
    /// The request kind.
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
    /// [`Error::Closed`] once this side closed the channel, and the
    /// connection's error.
    pub fn reply(self, ok: bool, params: Params) -> Result<(), Error> {
        let frame = Frame::Reply {
            ch: self.core.id,
            id: self.id,
            ok,
            params,
        };
        let e = Event::new(EventKind::LocalReply).with_req(self.id);
        self.core.send(&e, frame).map(|_| ())
    }
}

impl Incoming {
    pub(super) fn new(core: Arc<ChannelCore>, channel_type: String, params: Params) -> Incoming {
        Incoming {
            core,
            channel_type,
            params,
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
    /// The connection's error once it has ended.
    pub fn accept(self) -> Result<Channel, Error> {
        let frame = Frame::OpenOk {
            ch: self.core.id,
            peer_ch: self.core.id,
            window: WINDOW,
        };
        self.core.send(&Event::new(EventKind::LocalAccept), frame)?;
        Ok(Channel::new(Arc::clone(&self.core)))
    }

    /// Refuses the open.
    ///
    /// # Errors
    ///
    /// The connection's error once it has ended.
    pub fn reject(self, code: u32, message: &str) -> Result<(), Error> {
        let frame = Frame::OpenErr {
            ch: self.core.id,
            code,
            message: message.to_string(),
        };
        self.core
            .send(&Event::new(EventKind::LocalReject), frame)
            .map(|_| ())
    }
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.core.id)
            .field("channel_type", &self.channel_type)
            .finish_non_exhaustive()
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
            .field("id", &self.core.id)
            .field("channel_type", &self.channel_type)
            .finish_non_exhaustive()
    }
}

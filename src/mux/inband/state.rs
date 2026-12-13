//! The state both mux threads and every channel handle share, and the
//! dispatch of the peer's frames into it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::Policy;
use crate::frame::{Frame, Params};
use crate::mux::{
    CREDIT_THRESHOLD_DIVISOR, Conn, EchoMarks, Error, INCOMING_QUEUE, OPEN_ERR_RESOURCE,
    REQUEST_QUEUE,
};

/// Everything shared between the threads, behind one lock.
pub(super) struct Shared {
    state: Mutex<State>,
    /// Wakes readers, writers and every caller waiting for the peer.
    changed: Condvar,
    /// Wakes the sending thread.
    send_clock: Condvar,
    pub(super) policy: Policy,
    /// The largest data or stderr payload per frame.
    pub(super) max_data: usize,
    conn: Box<dyn Conn>,
}

/// The mutable state of the connection.
pub(super) struct State {
    /// Encoded frames waiting for a record.
    pub(super) pending: VecDeque<Vec<u8>>,
    pub(super) pending_bytes: usize,
    pub(super) channels: HashMap<u32, ChannelState>,
    next_id: u32,
    /// The peer's opens waiting for accept.
    pub(super) incoming: VecDeque<IncomingOpen>,
    /// The peer's global requests waiting for accept_global.
    pub(super) globals: VecDeque<PeerRequest>,
    /// The answers to this side's global requests, by id.
    global_replies: HashMap<u32, ReplySlot>,
    next_global: u32,
    /// Why the connection ended, once it has.
    pub(super) closed: Option<Error>,
    /// Flushes asked for and flushes done, as generation counters.
    pub(super) flush_requests: u64,
    pub(super) flushes_done: u64,
    /// Pongs received, so a ping can wait for the next one.
    pub(super) pongs: u64,
    /// How often the sending thread looked for work, so tests can tell a
    /// waiting sender from a spinning one.
    #[cfg(test)]
    pub(super) sender_wakeups: usize,
}

/// One channel, from this side's point of view.
pub(super) struct ChannelState {
    /// The peer's id, which frames to the peer carry.
    pub(super) peer_id: u32,
    pub(super) open: OpenState,
    /// Whether a [`Channel`](super::Channel) handle refers to it.
    pub(super) has_handle: bool,

    pub(super) data: VecDeque<u8>,
    pub(super) stderr: VecDeque<u8>,
    /// Where the peer's echo_ack markers sit in `data`.
    pub(super) marks: EchoMarks,
    /// Bytes the peer may still send.
    recv_window: u32,
    /// Bytes read but not yet credited back.
    consumed: u32,
    pub(super) peer_eof: bool,
    pub(super) local_eor: bool,

    /// Data bytes queued to send: the next echo_ack's position.
    pub(super) queued: u64,
    pub(super) send_window: u32,
    /// The window the peer announced, which credit may not exceed.
    peer_window: u32,
    pub(super) local_eof: bool,
    pub(super) peer_eor: bool,

    pub(super) local_closed: bool,
    pub(super) peer_closed: bool,
    pub(super) failed: bool,

    pub(super) requests: VecDeque<PeerRequest>,
    pub(super) next_request_id: u32,
    pub(super) replies: HashMap<u32, ReplySlot>,
}

/// Where an open of this side's stands.
pub(super) enum OpenState {
    Opening,
    Open,
    Refused { code: u32, message: String },
}

/// The answer to one of this side's requests.
pub(super) enum ReplySlot {
    Waiting,
    /// The requester gave up; the reply is dropped when it comes.
    Abandoned,
    Arrived {
        ok: bool,
        params: Params,
    },
}

/// A peer's open waiting for accept or reject.
pub(super) struct IncomingOpen {
    pub(super) peer_id: u32,
    pub(super) channel_type: String,
    pub(super) window: u32,
    pub(super) params: Params,
}

/// A peer's request waiting for [`Channel::next_request`](super::Channel::next_request).
pub(super) struct PeerRequest {
    pub(super) id: u32,
    pub(super) kind: String,
    pub(super) params: Params,
}

/// Which of a channel's two byte streams.
#[derive(Clone, Copy)]
pub(super) enum Stream {
    Data,
    Stderr,
}

impl Shared {
    pub(super) fn new(conn: Box<dyn Conn>, policy: Policy) -> Shared {
        Shared {
            state: Mutex::new(State::new()),
            changed: Condvar::new(),
            send_clock: Condvar::new(),
            max_data: policy.max_data(),
            policy,
            conn,
        }
    }

    /// Locks the state. A panic while it was held cannot leave it
    /// half-updated in a way that matters more than the panic, so a
    /// poisoned lock is taken as is.
    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the state changes.
    pub(super) fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the state changes or the deadline passes.
    pub(super) fn wait_until<'a>(
        &self,
        state: MutexGuard<'a, State>,
        deadline: Instant,
    ) -> MutexGuard<'a, State> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        self.changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// Wakes everyone waiting for a state change.
    pub(super) fn notify(&self) {
        self.changed.notify_all();
    }

    /// The sending thread waits here for frames, a flush or its deadline.
    pub(super) fn wait_for_send_clock<'a>(
        &self,
        state: MutexGuard<'a, State>,
        deadline: Option<Instant>,
    ) -> MutexGuard<'a, State> {
        match deadline {
            None => self
                .send_clock
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner),
            Some(deadline) => {
                let timeout = deadline.saturating_duration_since(Instant::now());
                self.send_clock
                    .wait_timeout(state, timeout)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
        }
    }

    /// Wakes the sending thread.
    pub(super) fn wake_sender(&self) {
        self.send_clock.notify_one();
    }

    /// Queues a frame for the sending thread and wakes it.
    pub(super) fn enqueue(&self, state: &mut State, frame: &Frame) -> Result<(), Error> {
        state.enqueue(frame)?;
        self.send_clock.notify_one();
        Ok(())
    }

    /// Ends the connection: every channel fails, everyone waiting wakes, and
    /// the transport is shut down. Only the first reason is kept.
    pub(super) fn fail(&self, reason: Error) {
        let mut state = self.lock();
        if state.closed.is_some() {
            return;
        }
        state.closed = Some(reason);
        for channel in state.channels.values_mut() {
            channel.fail();
        }
        drop(state);
        self.changed.notify_all();
        self.send_clock.notify_all();
        let _ = self.conn.shutdown();
    }
}

impl State {
    /// The state of a connection with no channels yet.
    pub(super) fn new() -> State {
        State {
            pending: VecDeque::new(),
            pending_bytes: 0,
            channels: HashMap::new(),
            next_id: 0,
            incoming: VecDeque::new(),
            globals: VecDeque::new(),
            global_replies: HashMap::new(),
            next_global: 0,
            closed: None,
            flush_requests: 0,
            flushes_done: 0,
            pongs: 0,
            #[cfg(test)]
            sender_wakeups: 0,
        }
    }

    /// Encodes a frame onto the pending queue for the sending thread.
    pub(super) fn enqueue(&mut self, frame: &Frame) -> Result<(), Error> {
        let encoded = frame.encode().map_err(|e| Error::Protocol(e.to_string()))?;
        self.pending_bytes += encoded.len();
        self.pending.push_back(encoded);
        Ok(())
    }

    /// Applies one frame from the peer: updates the channels and queues any
    /// answer on `pending`. It does no I/O and takes no lock, so a sequence
    /// of frames can be checked without a connection.
    pub(super) fn dispatch(&mut self, frame: Frame, window: u32) -> Result<(), Error> {
        match frame {
            Frame::Open {
                ch,
                channel_type,
                window: peer_window,
                params,
            } => {
                if self.incoming.len() >= INCOMING_QUEUE {
                    let refusal = Frame::OpenErr {
                        ch,
                        code: OPEN_ERR_RESOURCE,
                        message: "too many pending opens".to_string(),
                    };
                    return self.enqueue(&refusal);
                }
                self.incoming.push_back(IncomingOpen {
                    peer_id: ch,
                    channel_type,
                    window: peer_window,
                    params,
                });
            }
            Frame::OpenOk {
                ch,
                peer_ch,
                window: peer_window,
            } => {
                let channel = self.channel_being_opened(ch)?;
                channel.set_peer(peer_ch, peer_window);
                channel.open = OpenState::Open;
                if channel.local_closed {
                    // The open was abandoned: close it and wait for the
                    // peer's close.
                    return self.enqueue(&Frame::Close { ch: peer_ch });
                }
            }
            Frame::OpenErr { ch, code, message } => {
                let channel = self.channel_being_opened(ch)?;
                if channel.local_closed {
                    self.channels.remove(&ch);
                } else {
                    channel.open = OpenState::Refused { code, message };
                }
            }
            Frame::Data { ch, bytes } => {
                let credit = self
                    .peer_channel(ch)?
                    .receive(Stream::Data, &bytes, window)?;
                self.enqueue_credit(credit)?;
            }
            Frame::Stderr { ch, bytes } => {
                let credit = self
                    .peer_channel(ch)?
                    .receive(Stream::Stderr, &bytes, window)?;
                self.enqueue_credit(credit)?;
            }
            Frame::Credit { ch, bytes } => self.peer_channel(ch)?.add_credit(bytes)?,
            Frame::Eof { ch } => {
                let channel = self.peer_channel(ch)?;
                if channel.peer_eof {
                    return Err(Error::Protocol("a second eof".to_string()));
                }
                channel.peer_eof = true;
            }
            Frame::Eor { ch } => {
                let channel = self.peer_channel(ch)?;
                if channel.peer_eor {
                    return Err(Error::Protocol("a second eor".to_string()));
                }
                channel.peer_eor = true;
            }
            Frame::Close { ch } => {
                let channel = self.peer_channel(ch)?;
                channel.peer_closed = true;
                let answer = (!channel.local_closed).then_some(Frame::Close {
                    ch: channel.peer_id,
                });
                channel.local_closed = true;
                channel.fail();
                self.forget_if_finished(ch);
                if let Some(answer) = answer {
                    self.enqueue(&answer)?;
                }
            }
            Frame::Request {
                ch,
                id,
                kind,
                params,
            } => {
                let channel = self.peer_channel(ch)?;
                if channel.local_closed || channel.failed {
                    // Nothing follows our close; the request dies with it.
                    return Ok(());
                }
                if channel.requests.len() >= REQUEST_QUEUE {
                    let refusal = Frame::Reply {
                        ch: channel.peer_id,
                        id,
                        ok: false,
                        params: Vec::new(),
                    };
                    return self.enqueue(&refusal);
                }
                channel.requests.push_back(PeerRequest { id, kind, params });
            }
            Frame::Reply { ch, id, ok, params } => {
                self.peer_channel(ch)?.take_reply(id, ok, params)?;
            }
            Frame::Global { id, kind, params } => {
                if self.globals.len() >= REQUEST_QUEUE {
                    let refusal = Frame::GlobalReply {
                        id,
                        ok: false,
                        params: Vec::new(),
                    };
                    return self.enqueue(&refusal);
                }
                self.globals.push_back(PeerRequest { id, kind, params });
            }
            Frame::GlobalReply { id, ok, params } => match self.global_replies.get(&id) {
                Some(ReplySlot::Waiting) => {
                    self.global_replies
                        .insert(id, ReplySlot::Arrived { ok, params });
                }
                Some(ReplySlot::Abandoned) => {
                    self.global_replies.remove(&id);
                }
                _ => {
                    return Err(Error::Protocol(format!(
                        "reply to unknown global request {id}"
                    )));
                }
            },
            Frame::Ping => self.enqueue(&Frame::Pong)?,
            Frame::Pong => self.pongs += 1,
            Frame::EchoAck {
                ch,
                input_seq,
                output_offset,
            } => {
                // Placed in the data stream for a marked read (phase 5b);
                // it has no part in the channel's lifecycle.
                let channel = self.peer_channel(ch)?;
                if channel.readable() {
                    channel
                        .marks
                        .arrived(output_offset, input_seq)
                        .map_err(|e| match e {
                            Error::Protocol(m) => Error::Protocol(format!("{m} (channel {ch})")),
                            other => other,
                        })?;
                }
            }
            // The receiving thread rekeys after the record.
            Frame::Rekey => {}
        }
        Ok(())
    }

    fn enqueue_credit(&mut self, credit: Option<Frame>) -> Result<(), Error> {
        match credit {
            Some(frame) => self.enqueue(&frame),
            None => Ok(()),
        }
    }

    /// Returns the close reason once the connection has ended.
    pub(super) fn check_open(&self) -> Result<(), Error> {
        match &self.closed {
            Some(reason) => Err(reason.clone()),
            None => Ok(()),
        }
    }

    /// Registers one of this side's global requests and returns its id.
    pub(super) fn add_global(&mut self) -> u32 {
        self.next_global = self.next_global.wrapping_add(1);
        let id = self.next_global;
        self.global_replies.insert(id, ReplySlot::Waiting);
        id
    }

    /// Takes the answer to one of this side's global requests once it has
    /// arrived.
    pub(super) fn take_global_reply(&mut self, id: u32) -> Option<(bool, Params)> {
        if !matches!(
            self.global_replies.get(&id),
            Some(ReplySlot::Arrived { .. })
        ) {
            return None;
        }
        match self.global_replies.remove(&id) {
            Some(ReplySlot::Arrived { ok, params }) => Some((ok, params)),
            _ => None,
        }
    }

    /// Gives up on a global request: its answer is dropped when it comes.
    pub(super) fn abandon_global(&mut self, id: u32) {
        if let Some(slot) = self.global_replies.get_mut(&id) {
            *slot = ReplySlot::Abandoned;
        }
    }

    /// Registers a new channel of this side and returns its id.
    pub(super) fn add_channel(&mut self, open: OpenState, window: u32) -> u32 {
        self.next_id += 1;
        let id = self.next_id;
        self.channels.insert(id, ChannelState::new(open, window));
        id
    }

    /// Drops a channel once both closes are done and no handle refers to
    /// it.
    pub(super) fn forget_if_finished(&mut self, id: u32) {
        if let Some(channel) = self.channels.get(&id)
            && channel.local_closed
            && channel.peer_closed
            && !channel.has_handle
        {
            self.channels.remove(&id);
        }
    }

    /// The channel a peer frame names; a frame for an unknown or closed
    /// channel is a protocol violation.
    fn peer_channel(&mut self, id: u32) -> Result<&mut ChannelState, Error> {
        match self.channels.get_mut(&id) {
            Some(channel) if !channel.peer_closed => Ok(channel),
            _ => Err(Error::Protocol(format!("frame for unknown channel {id}"))),
        }
    }

    fn channel_being_opened(&mut self, id: u32) -> Result<&mut ChannelState, Error> {
        let channel = self.peer_channel(id)?;
        if !matches!(channel.open, OpenState::Opening) {
            return Err(Error::Protocol(format!(
                "open reply for channel {id}, which is not being opened"
            )));
        }
        Ok(channel)
    }
}

impl ChannelState {
    fn new(open: OpenState, window: u32) -> ChannelState {
        ChannelState {
            peer_id: 0,
            open,
            has_handle: false,
            data: VecDeque::new(),
            stderr: VecDeque::new(),
            marks: EchoMarks::default(),
            recv_window: window,
            consumed: 0,
            peer_eof: false,
            local_eor: false,
            queued: 0,
            send_window: 0,
            peer_window: 0,
            local_eof: false,
            peer_eor: false,
            local_closed: false,
            peer_closed: false,
            failed: false,
            requests: VecDeque::new(),
            next_request_id: 0,
            replies: HashMap::new(),
        }
    }

    /// The peer accepted our open, or we accepted the peer's: we may send
    /// up to its window.
    pub(super) fn set_peer(&mut self, peer_id: u32, peer_window: u32) {
        self.peer_id = peer_id;
        self.send_window = peer_window;
        self.peer_window = peer_window;
    }

    /// Whether more data may still arrive for the reader.
    pub(super) fn readable(&self) -> bool {
        !(self.peer_eof || self.peer_closed || self.local_eor || self.local_closed || self.failed)
    }

    /// Ends the channel locally: every waiter sees it closed.
    pub(super) fn fail(&mut self) {
        self.failed = true;
    }

    pub(super) fn buffer(&mut self, stream: Stream) -> &mut VecDeque<u8> {
        match stream {
            Stream::Data => &mut self.data,
            Stream::Stderr => &mut self.stderr,
        }
    }

    /// Takes the peer's bytes after the window check. Bytes for a channel
    /// that reads no more count against the window but go nowhere.
    fn receive(
        &mut self,
        stream: Stream,
        bytes: &[u8],
        window: u32,
    ) -> Result<Option<Frame>, Error> {
        if self.peer_eof {
            return Err(Error::Protocol("data after the peer's eof".to_string()));
        }
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        if len > self.recv_window {
            return Err(Error::Protocol(format!(
                "{len} bytes exceed the window of {}",
                self.recv_window
            )));
        }
        self.recv_window -= len;
        if self.local_eor || self.failed {
            return Ok(self.consume(len, window));
        }
        self.buffer(stream).extend(bytes);
        if let Stream::Data = stream {
            self.marks.data(bytes.len());
        }
        Ok(None)
    }

    /// Accounts bytes the user has read and returns a credit frame once
    /// half the window is consumed.
    pub(super) fn consume(&mut self, len: u32, window: u32) -> Option<Frame> {
        self.consumed += len;
        if self.consumed < window / CREDIT_THRESHOLD_DIVISOR
            || self.peer_closed
            || self.local_closed
        {
            return None;
        }
        let credit = Frame::Credit {
            ch: self.peer_id,
            bytes: self.consumed,
        };
        self.recv_window += self.consumed;
        self.consumed = 0;
        Some(credit)
    }

    fn add_credit(&mut self, bytes: u32) -> Result<(), Error> {
        if self.local_closed {
            return Ok(());
        }
        match self.send_window.checked_add(bytes) {
            Some(total) if total <= self.peer_window => {
                self.send_window = total;
                Ok(())
            }
            _ => Err(Error::Protocol("credit overflows the window".to_string())),
        }
    }

    /// Takes the reply to one of our requests if it has arrived.
    pub(super) fn take_arrived_reply(&mut self, id: u32) -> Option<(bool, Params)> {
        if !matches!(self.replies.get(&id), Some(ReplySlot::Arrived { .. })) {
            return None;
        }
        match self.replies.remove(&id) {
            Some(ReplySlot::Arrived { ok, params }) => Some((ok, params)),
            _ => None,
        }
    }

    fn take_reply(&mut self, id: u32, ok: bool, params: Params) -> Result<(), Error> {
        match self.replies.get(&id) {
            Some(ReplySlot::Waiting) => {
                self.replies.insert(id, ReplySlot::Arrived { ok, params });
                Ok(())
            }
            Some(ReplySlot::Abandoned) => {
                self.replies.remove(&id);
                Ok(())
            }
            None if self.local_closed => Ok(()),
            _ => Err(Error::Protocol(format!("reply to unknown request {id}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: u32 = 1024;

    /// Applies the peer's frames and returns what this side queued.
    fn answers(state: &mut State, frames: Vec<Frame>) -> Result<Vec<Frame>, Error> {
        for frame in frames {
            state.dispatch(frame, WINDOW)?;
        }
        let sent = state
            .pending
            .drain(..)
            .map(|b| Frame::decode(&b).unwrap())
            .collect();
        state.pending_bytes = 0;
        Ok(sent)
    }

    fn global(id: u32) -> Frame {
        Frame::Global {
            id,
            kind: "x".into(),
            params: vec![],
        }
    }

    #[test]
    fn connection_frames() {
        let mut state = State::new();
        let sent = answers(&mut state, vec![Frame::Ping, global(4)]);
        // The global waits for accept_global; only the pong goes out.
        assert_eq!(sent.unwrap(), [Frame::Pong]);
        assert_eq!(state.globals.len(), 1);
        assert_eq!(state.globals[0].id, 4);
    }

    #[test]
    fn globals_beyond_the_queue_are_refused() {
        let mut state = State::new();
        let frames = (1..=u32::try_from(REQUEST_QUEUE).unwrap() + 1)
            .map(global)
            .collect();
        let sent = answers(&mut state, frames).unwrap();
        assert_eq!(state.globals.len(), REQUEST_QUEUE);
        assert_eq!(
            sent,
            [Frame::GlobalReply {
                id: u32::try_from(REQUEST_QUEUE).unwrap() + 1,
                ok: false,
                params: vec![]
            }]
        );
    }

    #[test]
    fn global_replies_match_requests() {
        let mut state = State::new();
        let id = state.add_global();
        let abandoned = state.add_global();
        state.abandon_global(abandoned);
        let reply = |id| Frame::GlobalReply {
            id,
            ok: true,
            params: vec![0xa0],
        };
        answers(&mut state, vec![reply(abandoned), reply(id)]).unwrap();
        assert_eq!(state.take_global_reply(id), Some((true, vec![0xa0])));
        assert_eq!(state.take_global_reply(id), None);
        // A reply nobody asked for, or a second one, is a violation.
        assert!(matches!(
            answers(&mut state, vec![reply(id)]),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn a_channel_from_open_to_close() {
        let mut state = State::new();
        let id = state.add_channel(OpenState::Opening, WINDOW);
        let opened = vec![
            Frame::OpenOk {
                ch: id,
                peer_ch: 9,
                window: 100,
            },
            Frame::Data {
                ch: id,
                bytes: vec![1; 600],
            },
            Frame::Credit { ch: id, bytes: 0 },
        ];
        assert!(answers(&mut state, opened).unwrap().is_empty());
        let channel = &mut state.channels.get_mut(&id).unwrap();
        assert_eq!(
            (channel.peer_id, channel.send_window, channel.data.len()),
            (9, 100, 600)
        );

        // Reading past half the window sends credit back.
        let credit = channel.consume(600, WINDOW);
        assert_eq!(credit, Some(Frame::Credit { ch: 9, bytes: 600 }));

        let closed = answers(&mut state, vec![Frame::Close { ch: id }]).unwrap();
        assert_eq!(closed, [Frame::Close { ch: 9 }]);
    }

    #[test]
    fn violations() {
        let mut state = State::new();
        assert!(
            answers(&mut state, vec![Frame::Eof { ch: 1 }]).is_err(),
            "unknown channel"
        );

        let id = state.add_channel(OpenState::Open, WINDOW);
        state.channels.get_mut(&id).unwrap().set_peer(9, 100);
        let overrun = vec![Frame::Data {
            ch: id,
            bytes: vec![0; WINDOW as usize + 1],
        }];
        assert!(answers(&mut state, overrun).is_err(), "window overrun");

        let id = state.add_channel(OpenState::Open, WINDOW);
        state.channels.get_mut(&id).unwrap().set_peer(9, 100);
        let credit = vec![Frame::Credit { ch: id, bytes: 1 }];
        assert!(
            answers(&mut state, credit).is_err(),
            "credit beyond the window"
        );
        let reply = vec![Frame::Reply {
            ch: id,
            id: 5,
            ok: true,
            params: vec![],
        }];
        assert!(answers(&mut state, reply).is_err(), "reply to no request");
    }
}

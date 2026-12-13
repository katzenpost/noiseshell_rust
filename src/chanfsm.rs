//! The lifecycle of one channel as a pure state machine: open, half-close
//! in each direction, close, requests and replies, as noiseshell_go's
//! `chanfsm` defines it.
//!
//! [`State::step`] takes a normalized [`Event`] (from the application or
//! from the peer) and returns the next state and the [`Effect`]s the mux
//! must carry out, in order. It does no I/O, takes no locks and never
//! changes its receiver. The native multiplexer (`mux::native`) drives
//! every channel through it; the frame sequences it produces are the ones
//! noiseshell_go's `testdata/interop/channel.json` records.

use std::collections::BTreeMap;
use std::fmt;

use crate::frame::Kind;
use crate::mux::Error;

/// Where a channel is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// Nothing sent or received yet.
    #[default]
    Idle,
    /// We sent `open` and wait for `open_ok` or `open_err`.
    Opening,
    /// The peer sent `open` and waits for our accept or reject.
    Offered,
    /// Both sides agreed; data may flow subject to half-close.
    Open,
    /// We sent `close` and wait for the peer's.
    Closing,
    /// Both closes are through, the open failed, or the mux closed.
    Done,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::Idle => "idle",
            Phase::Opening => "opening",
            Phase::Offered => "offered",
            Phase::Open => "open",
            Phase::Closing => "closing",
            Phase::Done => "done",
        })
    }
}

/// A normalized event. Local events come from the application through the
/// mux API; peer events come from the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// The application opens a channel (Idle only).
    LocalOpen,
    /// The application accepts the peer's open.
    LocalAccept,
    /// The application rejects the peer's open.
    LocalReject,
    /// The opener gave up before or as the answer arrived.
    LocalCancelOpen,
    /// The application writes; [`Event::frame`] is data or stderr.
    LocalData,
    /// `close_write`.
    LocalEof,
    /// `close_read`.
    LocalEor,
    /// `close`.
    LocalClose,
    /// The application sends a request; the effect carries the new id.
    LocalRequest,
    /// The requester stopped waiting for [`Event::req_id`].
    LocalCancelRequest,
    /// The application answers the peer's request [`Event::req_id`].
    LocalReply,
    /// The peer's open (Idle only).
    OpenReceived,
    /// The peer accepted our open.
    OpenOkReceived,
    /// The peer refused our open; [`Event::err`] is what the opener sees.
    OpenErrReceived,
    /// Data arrived; [`Event::frame`] is data or stderr.
    DataReceived,
    /// The peer's `eof`.
    EofReceived,
    /// The peer's `eor`.
    EorReceived,
    /// The peer's `close`.
    CloseReceived,
    /// A window grant (in-band mux).
    CreditReceived,
    /// The peer's request [`Event::req_id`].
    RequestReceived,
    /// The peer's reply to our request [`Event::req_id`].
    ReplyReceived,
    /// The transport stream ended without the peer's close before it.
    StreamClosed,
    /// The whole connection ended.
    MuxClosed,
}

impl EventKind {
    /// Every event kind, for exhaustive tests.
    pub const ALL: [EventKind; 23] = [
        EventKind::LocalOpen,
        EventKind::LocalAccept,
        EventKind::LocalReject,
        EventKind::LocalCancelOpen,
        EventKind::LocalData,
        EventKind::LocalEof,
        EventKind::LocalEor,
        EventKind::LocalClose,
        EventKind::LocalRequest,
        EventKind::LocalCancelRequest,
        EventKind::LocalReply,
        EventKind::OpenReceived,
        EventKind::OpenOkReceived,
        EventKind::OpenErrReceived,
        EventKind::DataReceived,
        EventKind::EofReceived,
        EventKind::EorReceived,
        EventKind::CloseReceived,
        EventKind::CreditReceived,
        EventKind::RequestReceived,
        EventKind::ReplyReceived,
        EventKind::StreamClosed,
        EventKind::MuxClosed,
    ];

    /// Whether the event comes from the application.
    #[must_use]
    pub fn is_local(self) -> bool {
        matches!(
            self,
            EventKind::LocalOpen
                | EventKind::LocalAccept
                | EventKind::LocalReject
                | EventKind::LocalCancelOpen
                | EventKind::LocalData
                | EventKind::LocalEof
                | EventKind::LocalEor
                | EventKind::LocalClose
                | EventKind::LocalRequest
                | EventKind::LocalCancelRequest
                | EventKind::LocalReply
        )
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// One normalized input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// What happened.
    pub kind: EventKind,
    /// Data or stderr, for [`EventKind::LocalData`] and
    /// [`EventKind::DataReceived`].
    pub frame: Kind,
    /// The request, for cancel, reply, request and reply events.
    pub req_id: u32,
    /// What [`EventKind::OpenErrReceived`] reports to the opener.
    pub err: Option<Error>,
}

impl Event {
    /// An event of `kind` with no data kind, id or error.
    #[must_use]
    pub fn new(kind: EventKind) -> Event {
        Event {
            kind,
            frame: Kind::Data,
            req_id: 0,
            err: None,
        }
    }

    /// The event with its request id set.
    #[must_use]
    pub fn with_req(mut self, req_id: u32) -> Event {
        self.req_id = req_id;
        self
    }

    /// The event with its data kind set.
    #[must_use]
    pub fn with_frame(mut self, frame: Kind) -> Event {
        self.frame = frame;
        self
    }
}

/// What the mux must do, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectKind {
    /// Send a frame of kind [`Effect::frame`] (with [`Effect::req_id`] for
    /// request and reply) on the channel.
    SendFrame,
    /// Half-close the transport stream (FIN) after the frames before it;
    /// without native streams there is nothing to do.
    CloseWrite,
    /// Forget the channel and free its stream and cipher states. Emitted
    /// exactly once, last.
    Release,
    /// Report the outcome of the open, [`Effect::err`] (none is success).
    /// Emitted at most once per opened channel.
    OpenDone,
    /// Hand a received frame (data, stderr, request, reply, credit) to the
    /// application.
    Deliver,
    /// Drop received data the application will not read.
    Discard,
    /// A half-close changed; wake blocked readers and writers.
    Wake,
    /// The local side is finished: every blocked call and request waiter
    /// wakes with an error and the request queue closes. At most once.
    FailWaiters,
    /// The local event is not allowed now; the call returns
    /// [`Effect::err`].
    Reject,
    /// The peer broke the protocol; the mux fails the connection with
    /// [`Effect::err`].
    Violation,
}

/// One output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    /// What to do.
    pub kind: EffectKind,
    /// The frame kind of a send, delivery or discard.
    pub frame: Option<Kind>,
    /// The request id of a request or reply send or delivery.
    pub req_id: u32,
    /// The error of an open outcome, a rejection or a violation.
    pub err: Option<Error>,
}

impl Effect {
    fn new(kind: EffectKind) -> Effect {
        Effect {
            kind,
            frame: None,
            req_id: 0,
            err: None,
        }
    }

    fn send(frame: Kind) -> Effect {
        Effect {
            frame: Some(frame),
            ..Effect::new(EffectKind::SendFrame)
        }
    }

    fn send_req(frame: Kind, req_id: u32) -> Effect {
        Effect {
            req_id,
            ..Effect::send(frame)
        }
    }

    fn deliver(kind: EffectKind, frame: Kind, req_id: u32) -> Effect {
        Effect {
            frame: Some(frame),
            req_id,
            ..Effect::new(kind)
        }
    }

    fn with_err(kind: EffectKind, err: Option<Error>) -> Effect {
        Effect {
            err,
            ..Effect::new(kind)
        }
    }
}

/// The name of a channel-scoped frame kind, as the effects print it.
fn frame_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Open => "open",
        Kind::OpenOk => "open_ok",
        Kind::OpenErr => "open_err",
        Kind::Data => "data",
        Kind::Stderr => "stderr",
        Kind::Credit => "credit",
        Kind::Eof => "eof",
        Kind::Eor => "eor",
        Kind::Close => "close",
        Kind::Request => "request",
        Kind::Reply => "reply",
        Kind::Global => "global",
        Kind::GlobalReply => "global_reply",
        Kind::Rekey => "rekey",
        Kind::Ping => "ping",
        Kind::Pong => "pong",
        Kind::EchoAck => "echo_ack",
        Kind::Refused => "refused",
    }
}

impl fmt::Display for Effect {
    /// Compact, as Go's tests render it: `send(request#2)`,
    /// `opendone(ok)`, `reject(mux: closed)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.kind {
            EffectKind::SendFrame => "send",
            EffectKind::CloseWrite => "closewrite",
            EffectKind::Release => "release",
            EffectKind::OpenDone => "opendone",
            EffectKind::Deliver => "deliver",
            EffectKind::Discard => "discard",
            EffectKind::Wake => "wake",
            EffectKind::FailWaiters => "fail",
            EffectKind::Reject => "reject",
            EffectKind::Violation => "violation",
        };
        match self.kind {
            EffectKind::SendFrame | EffectKind::Deliver | EffectKind::Discard => {
                let frame = self.frame.map_or("?", frame_name);
                if matches!(self.frame, Some(Kind::Request | Kind::Reply)) {
                    write!(f, "{name}({frame}#{})", self.req_id)
                } else {
                    write!(f, "{name}({frame})")
                }
            }
            EffectKind::OpenDone | EffectKind::Reject => match &self.err {
                None => write!(f, "{name}(ok)"),
                Some(e) => write!(f, "{name}({e})"),
            },
            _ => f.write_str(name),
        }
    }
}

/// One channel's lifecycle. The default is Idle. [`State::step`] never
/// changes its receiver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The phase.
    pub phase: Phase,
    /// The opener gave up before the answer; an `open_ok` is met with
    /// `close`.
    pub abandoned: bool,
    /// We sent `eof`.
    pub local_eof: bool,
    /// The peer sent `eof`.
    pub peer_eof: bool,
    /// We sent `eor`.
    pub local_eor: bool,
    /// The peer sent `eor`.
    pub peer_eor: bool,
    /// We sent `close`.
    pub local_closed: bool,
    /// The peer sent `close` (or its stream ended).
    pub peer_closed: bool,
    /// [`EffectKind::FailWaiters`] was emitted.
    pub failed: bool,
    next_req: u32,
    /// Our requests awaiting a reply; true once the requester stopped
    /// waiting, so the late reply is dropped rather than taken for an
    /// unknown one.
    pending: BTreeMap<u32, bool>,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.phase)?;
        for (set, name) in [
            (self.abandoned, "abandoned"),
            (self.local_eof, "localEOF"),
            (self.peer_eof, "peerEOF"),
            (self.local_eor, "localEOR"),
            (self.peer_eor, "peerEOR"),
            (self.local_closed, "localClosed"),
            (self.peer_closed, "peerClosed"),
            (self.failed, "failed"),
        ] {
            if set {
                write!(f, " {name}")?;
            }
        }
        if !self.pending.is_empty() {
            write!(f, " pending={:?}", self.pending)?;
        }
        Ok(())
    }
}

fn violation(e: &Event, s: &State) -> Vec<Effect> {
    vec![Effect::with_err(
        EffectKind::Violation,
        Some(Error::Protocol(format!("{} in state {}", e.kind, s.phase))),
    )]
}

fn reject(err: Error) -> Vec<Effect> {
    vec![Effect::with_err(EffectKind::Reject, Some(err))]
}

impl State {
    /// How many of our requests still await a reply.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.pending.len()
    }

    /// Why the application may not send data now, if it may not.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] when the channel is not open for writing here,
    /// [`Error::PeerStoppedReading`] after the peer's `eor`.
    pub fn writable(&self) -> Result<(), Error> {
        if self.phase != Phase::Open || self.failed || self.local_eof || self.local_closed {
            return Err(Error::Closed);
        }
        if self.peer_eor {
            return Err(Error::PeerStoppedReading);
        }
        Ok(())
    }

    /// Whether more data may still arrive for the application.
    #[must_use]
    pub fn readable(&self) -> bool {
        matches!(self.phase, Phase::Open | Phase::Opening | Phase::Offered)
            && !self.peer_eof
            && !self.peer_closed
            && !self.local_eor
            && !self.local_closed
            && !self.failed
    }

    /// Applies one event; returns the next state and the effects in the
    /// order the mux must execute them.
    #[must_use]
    pub fn step(&self, e: &Event) -> (State, Vec<Effect>) {
        let mut s = self.clone();
        let effects = if e.kind.is_local() {
            s.local(e)
        } else {
            s.peer(e)
        };
        (s, effects)
    }

    /// Sends our close and half-closes the stream, once.
    fn close_local(&mut self, effects: &mut Vec<Effect>) {
        if self.local_closed {
            return;
        }
        self.local_closed = true;
        effects.push(Effect::send(Kind::Close));
        effects.push(Effect::new(EffectKind::CloseWrite));
    }

    /// Wakes every waiter, once; our outstanding requests are given up.
    fn fail(&mut self, effects: &mut Vec<Effect>) {
        if self.failed {
            return;
        }
        self.failed = true;
        for cancelled in self.pending.values_mut() {
            *cancelled = true;
        }
        effects.push(Effect::new(EffectKind::FailWaiters));
    }

    /// Ends the channel: waiters fail, then it is released.
    fn finish(&mut self, effects: &mut Vec<Effect>) {
        self.fail(effects);
        self.phase = Phase::Done;
        effects.push(Effect::new(EffectKind::Release));
    }

    fn local(&mut self, e: &Event) -> Vec<Effect> {
        let mut effects = Vec::new();
        match self.phase {
            Phase::Idle => {
                if e.kind == EventKind::LocalOpen {
                    self.phase = Phase::Opening;
                    return vec![Effect::send(Kind::Open)];
                }
                return reject(Error::Closed);
            }
            Phase::Opening => {
                if e.kind == EventKind::LocalCancelOpen {
                    if !self.abandoned {
                        self.abandoned = true;
                        self.fail(&mut effects);
                    }
                    return effects;
                }
                return reject(Error::Closed);
            }
            Phase::Offered => {
                match e.kind {
                    EventKind::LocalAccept => {
                        self.phase = Phase::Open;
                        return vec![Effect::send(Kind::OpenOk)];
                    }
                    EventKind::LocalReject => {
                        self.local_closed = true;
                        effects.push(Effect::send(Kind::OpenErr));
                        effects.push(Effect::new(EffectKind::CloseWrite));
                        self.finish(&mut effects);
                        return effects;
                    }
                    _ => {}
                }
                return reject(Error::Closed);
            }
            Phase::Done => {
                return match e.kind {
                    EventKind::LocalClose
                    | EventKind::LocalEof
                    | EventKind::LocalEor
                    | EventKind::LocalCancelOpen
                    | EventKind::LocalCancelRequest => Vec::new(),
                    _ => reject(Error::Closed),
                };
            }
            Phase::Open | Phase::Closing => {}
        }
        match e.kind {
            EventKind::LocalData => match self.writable() {
                Err(err) => reject(err),
                Ok(()) => vec![Effect::send(e.frame)],
            },
            EventKind::LocalEof => {
                if self.local_eof || self.local_closed {
                    return effects;
                }
                self.local_eof = true;
                vec![Effect::send(Kind::Eof), Effect::new(EffectKind::Wake)]
            }
            EventKind::LocalEor => {
                if self.local_eor || self.local_closed {
                    return effects;
                }
                self.local_eor = true;
                vec![Effect::send(Kind::Eor), Effect::new(EffectKind::Wake)]
            }
            EventKind::LocalClose | EventKind::LocalCancelOpen => {
                if self.local_closed {
                    return effects;
                }
                self.close_local(&mut effects);
                self.fail(&mut effects);
                self.phase = Phase::Closing;
                effects
            }
            EventKind::LocalRequest => {
                if self.local_closed || self.failed {
                    return reject(Error::Closed);
                }
                self.next_req = self.next_req.wrapping_add(1);
                self.pending.insert(self.next_req, false);
                vec![Effect::send_req(Kind::Request, self.next_req)]
            }
            EventKind::LocalCancelRequest => {
                if let Some(cancelled) = self.pending.get_mut(&e.req_id) {
                    *cancelled = true;
                }
                effects
            }
            EventKind::LocalReply => {
                if self.local_closed {
                    // Our close went first; the peer drops the channel on
                    // it and would take a reply as a protocol violation.
                    return reject(Error::Closed);
                }
                vec![Effect::send_req(Kind::Reply, e.req_id)]
            }
            _ => reject(Error::Closed),
        }
    }

    fn peer(&mut self, e: &Event) -> Vec<Effect> {
        let mut effects = Vec::new();
        if e.kind == EventKind::MuxClosed {
            if self.phase == Phase::Done {
                return effects;
            }
            if self.phase == Phase::Opening && !self.abandoned {
                effects.push(Effect::with_err(EffectKind::OpenDone, Some(Error::Closed)));
            }
            self.peer_closed = true;
            self.finish(&mut effects);
            return effects;
        }
        match self.phase {
            Phase::Idle => {
                if e.kind == EventKind::OpenReceived {
                    self.phase = Phase::Offered;
                    return effects;
                }
                return violation(e, self);
            }
            Phase::Opening => {
                match e.kind {
                    EventKind::OpenOkReceived => {
                        self.phase = Phase::Open;
                        if self.abandoned {
                            // Tell the peer and wait for its close.
                            self.close_local(&mut effects);
                            self.phase = Phase::Closing;
                            return effects;
                        }
                        return vec![Effect::new(EffectKind::OpenDone)];
                    }
                    EventKind::OpenErrReceived => {
                        if !self.abandoned {
                            effects.push(Effect::with_err(EffectKind::OpenDone, e.err.clone()));
                        }
                        self.local_closed = true;
                        self.peer_closed = true;
                        self.finish(&mut effects);
                        return effects;
                    }
                    EventKind::StreamClosed => {
                        // The peer hung up without answering.
                        if !self.abandoned {
                            effects
                                .push(Effect::with_err(EffectKind::OpenDone, Some(Error::Closed)));
                        }
                        self.peer_closed = true;
                        self.finish(&mut effects);
                        return effects;
                    }
                    _ => {}
                }
                return violation(e, self);
            }
            Phase::Offered => {
                if e.kind == EventKind::StreamClosed {
                    self.peer_closed = true;
                    self.finish(&mut effects);
                    return effects;
                }
                return violation(e, self);
            }
            Phase::Done => return violation(e, self),
            Phase::Open | Phase::Closing => {}
        }
        match e.kind {
            EventKind::DataReceived => {
                if self.peer_eof {
                    return violation(e, self);
                }
                if self.local_eor || self.local_closed || self.failed {
                    return vec![Effect::deliver(EffectKind::Discard, e.frame, 0)];
                }
                vec![Effect::deliver(EffectKind::Deliver, e.frame, 0)]
            }
            EventKind::EofReceived => {
                if self.peer_eof {
                    return violation(e, self);
                }
                self.peer_eof = true;
                vec![Effect::new(EffectKind::Wake)]
            }
            EventKind::EorReceived => {
                if self.peer_eor {
                    return violation(e, self);
                }
                self.peer_eor = true;
                vec![Effect::new(EffectKind::Wake)]
            }
            EventKind::CreditReceived => {
                if self.local_closed {
                    return effects;
                }
                vec![Effect::deliver(EffectKind::Deliver, Kind::Credit, 0)]
            }
            EventKind::CloseReceived | EventKind::StreamClosed => {
                self.peer_closed = true;
                self.close_local(&mut effects);
                self.finish(&mut effects);
                effects
            }
            EventKind::RequestReceived => {
                if self.local_closed {
                    // Nothing follows our close; the request dies with it.
                    return effects;
                }
                vec![Effect::deliver(
                    EffectKind::Deliver,
                    Kind::Request,
                    e.req_id,
                )]
            }
            EventKind::ReplyReceived => {
                let Some(cancelled) = self.pending.remove(&e.req_id) else {
                    return violation(e, self);
                };
                if cancelled {
                    return effects; // a late reply to a request we gave up on
                }
                vec![Effect::deliver(EffectKind::Deliver, Kind::Reply, e.req_id)]
            }
            _ => violation(e, self),
        }
    }
}

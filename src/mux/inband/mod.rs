//! The in-band multiplexer: channels over one Noise stream on a bare
//! transport (spec section 4).
//!
//! All traffic after the handshake is a sequence of records, each the
//! stream-0 cipher state encrypting one CBOR array of frames from any
//! channels. Each channel has a credit window per direction and `eof`,
//! `eor` and `close` half-close frames.
//!
//! The protocol itself is a sans-I/O state machine (`state::State`): a
//! peer frame goes in, channel state changes and answer frames queue up, with
//! no socket, thread or lock involved, so frame sequences can be tested on
//! their own. Around it, two threads do the I/O and each owns one
//! direction's cipher state outright: the sender batches queued frames into
//! records on the send clock, so many small writes become one record, and
//! the receiver decrypts records and feeds their frames to the state machine.
//! Channel handles block on the state behind one [`Mutex`]; handles own
//! their channel, so dropping one closes it, and accepting, rejecting or
//! replying consumes the open or request it answers.
//!
//! [`Mutex`]: std::sync::Mutex

pub(crate) mod batch;
mod channel;
mod receiver;
mod sender;
mod state;

use std::io;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::frame::{Frame, MAX_FRAME_SIZE, MAX_PAYLOAD, Params};
use crate::mux::{
    COLLECTION_DELAY, Caps, Conn, Error, GlobalRequest, INITIAL_WINDOW, send_interval,
};
use crate::noise::{self, LENGTH_PREFIX_SIZE, Session, TAG_SIZE};

pub use channel::{Channel, Incoming, Request, Stderr};
use state::{OpenState, Shared};

/// The largest record (ciphertext) a receiver accepts.
pub const MAX_RECORD_SIZE: usize = noise::MAX_MESSAGE_SIZE;
/// The plaintext the sender fills before it sends a record.
pub const DEFAULT_RECORD_PLAINTEXT: usize = noise::DEFAULT_RECORD_PLAINTEXT;
/// The plaintext a send cipher state encrypts before the sender rekeys it.
pub const REKEY_AFTER_BYTES: usize = 1 << 30;

/// The tunable behaviour of a mux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Each channel's receive window, announced at open.
    pub window: u32,
    /// How long the sender collects after the first new frame.
    pub collection_delay: Duration,
    /// The shortest time between two records, except when one is full.
    pub send_interval: Duration,
    /// The plaintext the sender fills before it sends a record.
    pub record_plaintext: usize,
    /// The plaintext sent under one key before a rekey.
    pub rekey_after_bytes: usize,
}

impl Policy {
    /// The defaults for a transport: the send clock from its RTT and the
    /// record size from its hint.
    #[must_use]
    pub fn for_caps(caps: Caps) -> Policy {
        let mut record_plaintext = DEFAULT_RECORD_PLAINTEXT;
        if caps.record_size_hint > LENGTH_PREFIX_SIZE + TAG_SIZE
            && caps.record_size_hint < MAX_RECORD_SIZE
        {
            record_plaintext =
                record_plaintext.min(caps.record_size_hint - LENGTH_PREFIX_SIZE - TAG_SIZE);
        }
        Policy {
            window: INITIAL_WINDOW,
            collection_delay: COLLECTION_DELAY,
            send_interval: send_interval(caps),
            record_plaintext,
            rekey_after_bytes: REKEY_AFTER_BYTES,
        }
    }

    /// The largest data payload per frame: a full frame must fit one record
    /// with room for the batch head.
    fn max_data(&self) -> usize {
        let frame_overhead = MAX_FRAME_SIZE - MAX_PAYLOAD;
        let room = self
            .record_plaintext
            .saturating_sub(batch::ARRAY_HEADER_MAX + frame_overhead);
        room.clamp(1, MAX_PAYLOAD)
    }
}

/// The in-band multiplexer over one connection. Dropping it closes the
/// connection.
pub struct Mux {
    shared: Arc<Shared>,
}

impl Mux {
    /// Starts a mux on a connection whose handshake produced `session`,
    /// with the default policy for the connection's caps.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection cannot be cloned for the two
    /// threads or a thread cannot start.
    pub fn new(conn: Box<dyn Conn>, session: Session) -> io::Result<Mux> {
        let policy = Policy::for_caps(conn.caps());
        Mux::with_policy(conn, session, policy)
    }

    /// Starts a mux with an explicit policy.
    ///
    /// # Errors
    ///
    /// As [`Mux::new`].
    pub fn with_policy(conn: Box<dyn Conn>, session: Session, policy: Policy) -> io::Result<Mux> {
        let reader = conn.try_clone()?;
        let writer = conn.try_clone()?;
        let (send, recv) = session.into_cipher_states();
        let shared = Arc::new(Shared::new(conn, policy));
        let for_sender = Arc::clone(&shared);
        thread::Builder::new()
            .name("noisesh-mux-send".to_string())
            .spawn(move || sender::run(for_sender, writer, send))?;
        let for_receiver = Arc::clone(&shared);
        thread::Builder::new()
            .name("noisesh-mux-recv".to_string())
            .spawn(move || receiver::run(&for_receiver, reader, recv))?;
        Ok(Mux { shared })
    }

    /// Asks the peer for a channel and waits for its answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenRefused`] if the peer refuses,
    /// [`Error::TimedOut`] if it does not answer in time (a late accept is
    /// closed), and the connection's error once it has ended.
    pub fn open(
        &self,
        channel_type: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<Channel, Error> {
        let deadline = deadline(timeout);
        let window = self.shared.policy.window;
        let mut state = self.shared.lock();
        state.check_open()?;
        let id = state.add_channel(OpenState::Opening, window, channel_type);
        let open = Frame::Open {
            ch: id,
            channel_type: channel_type.to_string(),
            window,
            params,
        };
        self.shared.enqueue_channel(&mut state, id, &open)?;
        loop {
            state.check_open()?;
            let channel = state.channels.get_mut(&id).ok_or(Error::Closed)?;
            match &channel.open {
                OpenState::Open => {
                    channel.has_handle = true;
                    drop(state);
                    return Ok(Channel::new(Arc::clone(&self.shared), id, channel_type));
                }
                OpenState::Refused { code, message } => {
                    let refused = Error::OpenRefused {
                        code: *code,
                        message: message.clone(),
                    };
                    state.channels.remove(&id);
                    return Err(refused);
                }
                OpenState::Opening if Instant::now() >= deadline => {
                    // The peer still answers; its open_ok is met with close.
                    channel.local_closed = true;
                    channel.fail();
                    return Err(Error::TimedOut);
                }
                OpenState::Opening => state = self.shared.wait_until(state, deadline),
            }
        }
    }

    /// Waits for the peer's next open, to accept or reject.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] and the connection's error once it has
    /// ended.
    pub fn accept(&self, timeout: Duration) -> Result<Incoming, Error> {
        let deadline = deadline(timeout);
        let mut state = self.shared.lock();
        loop {
            state.check_open()?;
            if let Some(open) = state.incoming.pop_front() {
                return Ok(Incoming::new(Arc::clone(&self.shared), open));
            }
            if Instant::now() >= deadline {
                return Err(Error::TimedOut);
            }
            state = self.shared.wait_until(state, deadline);
        }
    }

    /// Sends a global request and waits for its reply.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] (a late reply is dropped) and the
    /// connection's error once it has ended.
    pub fn global(
        &self,
        kind: &str,
        params: Params,
        timeout: Duration,
    ) -> Result<(bool, Params), Error> {
        let deadline = deadline(timeout);
        let mut state = self.shared.lock();
        state.check_open()?;
        let id = state.add_global();
        let request = Frame::Global {
            id,
            kind: kind.to_string(),
            params,
        };
        self.shared.enqueue(&mut state, &request)?;
        loop {
            state.check_open()?;
            if let Some(reply) = state.take_global_reply(id) {
                return Ok(reply);
            }
            if Instant::now() >= deadline {
                state.abandon_global(id);
                return Err(Error::TimedOut);
            }
            state = self.shared.wait_until(state, deadline);
        }
    }

    /// Waits for the peer's next global request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] and the connection's error once it has
    /// ended.
    pub fn accept_global(&self, timeout: Duration) -> Result<GlobalRequest, Error> {
        let deadline = deadline(timeout);
        let mut state = self.shared.lock();
        loop {
            state.check_open()?;
            if let Some(request) = state.globals.pop_front() {
                let shared = Arc::clone(&self.shared);
                let id = request.id;
                let reply = Box::new(move |ok: bool, params: Params| {
                    let mut state = shared.lock();
                    state.check_open()?;
                    shared.enqueue(&mut state, &Frame::GlobalReply { id, ok, params })
                });
                return Ok(GlobalRequest::new(request.kind, request.params, reply));
            }
            if Instant::now() >= deadline {
                return Err(Error::TimedOut);
            }
            state = self.shared.wait_until(state, deadline);
        }
    }

    /// Sends what the sender holds now instead of on the clock. Only
    /// protocol boundaries call it (end of a handshake payload, an exit
    /// status); applications never need to.
    ///
    /// # Errors
    ///
    /// Returns the connection's error once it has ended.
    pub fn flush(&self) -> Result<(), Error> {
        let mut state = self.shared.lock();
        state.check_open()?;
        state.flush_requests += 1;
        let generation = state.flush_requests;
        self.shared.wake_sender();
        while state.flushes_done < generation {
            state = self.shared.wait(state);
            state.check_open()?;
        }
        Ok(())
    }

    /// Sends a ping and waits for a pong.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimedOut`] and the connection's error once it has
    /// ended.
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        ping(&self.shared, timeout)
    }

    /// A handle that pings this connection from another thread; once the
    /// mux has closed, its pings fail at once.
    #[must_use]
    pub fn pinger(&self) -> Pinger {
        Pinger(Arc::clone(&self.shared))
    }

    /// Ends the connection; every channel fails with [`Error::Closed`].
    pub fn close(&self) {
        self.shared.fail(Error::Closed);
    }

    /// Why the connection ended, once it has.
    #[must_use]
    pub fn closed(&self) -> Option<Error> {
        self.shared.lock().closed.clone()
    }

    /// How many channels this side still tracks, including ones waiting
    /// for the peer's close.
    #[must_use]
    pub fn open_channels(&self) -> usize {
        self.shared.lock().channels.len()
    }
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.close();
    }
}

fn ping(shared: &Shared, timeout: Duration) -> Result<(), Error> {
    let deadline = deadline(timeout);
    let mut state = shared.lock();
    state.check_open()?;
    let pongs = state.pongs;
    shared.enqueue(&mut state, &Frame::Ping)?;
    while state.pongs == pongs {
        if Instant::now() >= deadline {
            return Err(Error::TimedOut);
        }
        state = shared.wait_until(state, deadline);
        state.check_open()?;
    }
    Ok(())
}

/// Pings an in-band mux from another thread ([`Mux::pinger`]).
#[derive(Clone)]
pub struct Pinger(Arc<Shared>);

impl Pinger {
    /// As [`Mux::ping`].
    ///
    /// # Errors
    ///
    /// As [`Mux::ping`].
    pub fn ping(&self, timeout: Duration) -> Result<(), Error> {
        ping(&self.0, timeout)
    }
}

impl std::fmt::Debug for Pinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pinger").finish_non_exhaustive()
    }
}

/// The instant `timeout` from now, or far in the future if that overflows.
fn deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_hours(24 * 365))
}

impl std::fmt::Debug for Mux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mux")
            .field("policy", &self.shared.policy)
            .finish_non_exhaustive()
    }
}

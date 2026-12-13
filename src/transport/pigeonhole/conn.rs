//! One connection over one framework session: a byte stream in boxes of
//! `protocols::stream` form, a flags byte (bit 0 on the sender's last box)
//! and data.

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use pigeonhole_protocols::protocols::stream;

use super::messages::{Messages, lock};
use super::{Ctx, END_TIMEOUT_RTTS, Error, FLAGS_SIZE};
use crate::mux::{self, Caps};

/// A connection; clones share it. It closes when [`Conn::close`] is
/// called or the last clone is dropped.
#[derive(Clone)]
pub struct Conn {
    inner: Arc<Inner>,
}

/// Set once a connection's release has run.
pub(super) type Done = Arc<(Mutex<bool>, Condvar)>;

struct Inner {
    messages: Box<dyn Messages>,
    rtt: Duration,
    remote: String,
    /// Serializes writes; whether the end box went.
    write: Mutex<bool>,
    read_lock: Mutex<()>,
    read: Mutex<ReadState>,
    /// Bounds each read and write; none waits as long as it takes.
    timeout: Mutex<Option<Duration>>,
    /// Ends with close; every operation derives from it.
    closed: Ctx,
    /// Bounds the end box close sends: the listener's on noiseshd, so
    /// that closing the listener stops it.
    end: Ctx,
    /// Runs once the end box is sent or given up on.
    release: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Whether the end has started.
    finishing: Mutex<bool>,
    done: Done,
}

struct ReadState {
    /// Data read and not yet returned.
    buffer: Vec<u8>,
    /// The peer's end box came.
    eof: bool,
}

impl Conn {
    pub(super) fn new(
        messages: Box<dyn Messages>,
        rtt: Duration,
        remote: String,
        end: Ctx,
        release: Option<Box<dyn FnOnce() + Send>>,
    ) -> Conn {
        Conn {
            inner: Arc::new(Inner {
                messages,
                rtt,
                remote,
                write: Mutex::new(false),
                read_lock: Mutex::new(()),
                read: Mutex::new(ReadState {
                    buffer: Vec::new(),
                    eof: false,
                }),
                timeout: Mutex::new(None),
                closed: Ctx::background(),
                end,
                release: Mutex::new(release),
                finishing: Mutex::new(false),
                done: Arc::new((Mutex::new(false), Condvar::new())),
            }),
        }
    }

    /// The data one box carries.
    fn payload(&self) -> usize {
        self.inner.messages.max_message().saturating_sub(FLAGS_SIZE)
    }

    /// The transport's characteristics: a long RTT and records that fill a
    /// box.
    #[must_use]
    pub fn caps(&self) -> Caps {
        Caps {
            rtt_hint: self.inner.rtt,
            record_size_hint: self.payload(),
        }
    }

    /// `pigeonhole:<service ID>` on the client; on the service, which
    /// learns nothing of the client, `pigeonhole:session-<random>` to tell
    /// its connections apart in logs.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        self.inner.remote.clone()
    }

    /// Bounds every read and write from now on; none clears the bound.
    pub fn set_timeout(&self, timeout: Option<Duration>) {
        *lock(&self.inner.timeout) = timeout;
    }

    /// Whether the connection is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.is_done()
    }

    /// Ends the connection locally: pending operations return at once. The
    /// end box, which tells the peer the stream is over, goes in the
    /// background within two RTT hints; the release (noiseshd's end of the
    /// framework session) follows it.
    pub fn close(&self) {
        self.inner.closed.cancel();
        if *lock(&self.inner.finishing) {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let spawned = thread::Builder::new()
            .name("noisesh-pigeonhole-end".to_string())
            .spawn(move || inner.finish(true));
        if spawned.is_err() {
            self.inner.finish(false);
        }
    }

    /// Ends the connection without the end box and waits for the release:
    /// the listener's shutdown.
    pub(super) fn abort(&self) {
        self.inner.closed.cancel();
        self.inner.finish(false);
        wait_done(&self.inner.done);
    }

    /// What is set once the release has run.
    pub(super) fn done(&self) -> Done {
        Arc::clone(&self.inner.done)
    }

    /// A handle that does not keep the connection open.
    pub(super) fn downgrade(&self) -> WeakConn {
        WeakConn(Arc::downgrade(&self.inner))
    }

    /// Packs `data` into boxes and sends them in order; it returns once
    /// every box is stored (each one a mixnet round trip). A write cut
    /// short by close or the timeout may have stored its box all the same,
    /// so the stream cannot go on after one; the layers above close the
    /// connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`], [`Error::TimedOut`], or the framework's
    /// error.
    pub fn write_data(&self, data: &[u8]) -> Result<usize, Error> {
        let _writing = lock(&self.inner.write);
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let ctx = self.op_ctx();
        let mut written = 0;
        for chunk in data.chunks(self.payload().max(1)) {
            self.inner
                .messages
                .send(&ctx, stream::encode(chunk, false))
                .map_err(|e| self.op_error(e))?;
            written += chunk.len();
        }
        Ok(written)
    }

    /// Returns buffered bytes, or waits for the peer's next box; after the
    /// peer's end box, 0 bytes (end of stream).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`], [`Error::TimedOut`],
    /// [`Error::NotStreamBox`], or the framework's error.
    pub fn read_data(&self, out: &mut [u8]) -> Result<usize, Error> {
        let _reading = lock(&self.inner.read_lock);
        loop {
            {
                let mut r = lock(&self.inner.read);
                if !r.buffer.is_empty() {
                    let n = out.len().min(r.buffer.len());
                    out[..n].copy_from_slice(&r.buffer[..n]);
                    r.buffer.drain(..n);
                    return Ok(n);
                }
                if self.is_closed() {
                    return Err(Error::Closed);
                }
                if r.eof || out.is_empty() {
                    return Ok(0);
                }
            }
            let b = self
                .inner
                .messages
                .recv(&self.op_ctx())
                .map_err(|e| self.op_error(e))?;
            let (data, last) = stream::decode(&b).map_err(|_| Error::NotStreamBox)?;
            let mut r = lock(&self.inner.read);
            r.buffer.extend_from_slice(data);
            r.eof = last;
        }
    }

    /// A context for one operation: ended by close and by the timeout, if
    /// any.
    fn op_ctx(&self) -> Ctx {
        match *lock(&self.inner.timeout) {
            Some(t) => self.inner.closed.with_timeout(t),
            None => self.inner.closed.child(),
        }
    }

    /// Maps a cancelled operation to the error a closed connection gives.
    fn op_error(&self, e: Error) -> Error {
        if self.is_closed() { Error::Closed } else { e }
    }
}

/// A connection that may be gone.
pub(super) struct WeakConn(Weak<Inner>);

impl WeakConn {
    /// The connection, if a handle to it remains.
    pub(super) fn upgrade(&self) -> Option<Conn> {
        self.0.upgrade().map(|inner| Conn { inner })
    }
}

/// Waits until `done` is set.
pub(super) fn wait_done(done: &Done) {
    let (set, ready) = &**done;
    let mut d = lock(set);
    while !*d {
        d = ready.wait(d).unwrap_or_else(PoisonError::into_inner);
    }
}

impl Inner {
    /// Sends the end box unless one went or `send_end` is false, ends the
    /// framework connection and runs the release, once.
    fn finish(&self, send_end: bool) {
        {
            let mut finishing = lock(&self.finishing);
            if *finishing {
                return;
            }
            *finishing = true;
        }
        if send_end {
            let mut sent_end = lock(&self.write);
            if !*sent_end {
                *sent_end = true;
                let ctx = self.end.with_timeout(self.rtt * END_TIMEOUT_RTTS);
                let _ = self.messages.send(&ctx, stream::encode(&[], true));
            }
        }
        self.messages.end();
        let release = lock(&self.release).take();
        if let Some(release) = release {
            release();
        }
        let (set, ready) = &*self.done;
        *lock(set) = true;
        ready.notify_all();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // The last handle is gone without a close: end it from here.
        self.closed.cancel();
        self.finish(true);
    }
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("remote", &self.inner.remote)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(self.read_data(buf)?)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.write_data(buf)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl mux::Conn for Conn {
    fn try_clone(&self) -> io::Result<Box<dyn mux::Conn>> {
        Ok(Box::new(self.clone()))
    }

    fn shutdown(&self) -> io::Result<()> {
        self.close();
        Ok(())
    }

    fn caps(&self) -> Caps {
        Conn::caps(self)
    }
}

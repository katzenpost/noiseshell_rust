//! The framework's two-way connection, box by box, behind a seam so that
//! connections need not carry its backend's type: the client's connection
//! from `clients::dial`, or the service's session.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use pigeonhole_protocols::pigeonservice::{Conn as Framework, Session};
use pigeonhole_protocols::transport::Backend;
use tokio::task::JoinHandle;

use super::{Ctx, Error, TRIM_EVERY, rt};

/// How long [`Messages::end`] waits for the last operations to let go of
/// the connection.
const END_WAIT: Duration = Duration::from_secs(2);
/// How often it looks.
const END_POLL: Duration = Duration::from_millis(10);

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A two-way box channel.
pub(super) trait Messages: Send + Sync {
    /// Sends one box. A send that `ctx` ends goes on in the background,
    /// and the next waits for it, so boxes stay in order.
    fn send(&self, ctx: &Ctx, msg: Vec<u8>) -> Result<(), Error>;
    /// Waits for the peer's next box.
    fn recv(&self, ctx: &Ctx) -> Result<Vec<u8>, Error>;
    /// The largest box.
    fn max_message(&self) -> usize;
    /// Ends the framework connection: the service forgets its session.
    fn end(&self);
}

/// What holds a framework connection: the client's connection itself, or
/// the service's session.
pub(super) trait AsFramework<B: Backend>: Send + Sync + 'static {
    /// The connection.
    fn framework(&self) -> &Framework<B>;
    /// Ends it.
    fn finish(self);
}

impl<B: Backend> AsFramework<B> for Framework<B> {
    fn framework(&self) -> &Framework<B> {
        self
    }

    fn finish(self) {}
}

impl<B: Backend> AsFramework<B> for Session<B> {
    fn framework(&self) -> &Framework<B> {
        self
    }

    fn finish(self) {
        self.close();
    }
}

/// A framework connection behind [`Messages`].
pub(super) struct FrameworkMessages<B: Backend, C> {
    /// None once ended.
    conn: Mutex<Option<Arc<C>>>,
    max: usize,
    sent: AtomicU64,
    pending: Mutex<Option<JoinHandle<Result<(), Error>>>>,
    _backend: std::marker::PhantomData<fn() -> B>,
}

impl<B: Backend, C: AsFramework<B>> FrameworkMessages<B, C> {
    pub(super) fn new(ctx: &Ctx, conn: C) -> Result<Self, Error> {
        let conn = Arc::new(conn);
        let max = {
            let c = Arc::clone(&conn);
            rt::run(ctx, async move { c.framework().max_message().await })??
        };
        Ok(FrameworkMessages {
            conn: Mutex::new(Some(conn)),
            max,
            sent: AtomicU64::new(0),
            pending: Mutex::new(None),
            _backend: std::marker::PhantomData,
        })
    }

    fn conn(&self) -> Result<Arc<C>, Error> {
        lock(&self.conn).clone().ok_or(Error::Closed)
    }
}

impl<B: Backend, C: AsFramework<B>> Messages for FrameworkMessages<B, C> {
    fn send(&self, ctx: &Ctx, msg: Vec<u8>) -> Result<(), Error> {
        let mut pending = lock(&self.pending);
        if let Some(mut previous) = pending.take() {
            match rt::join(ctx, &mut previous) {
                Ok(r) => r?,
                Err(e) => {
                    *pending = Some(previous);
                    return Err(e);
                }
            }
        }
        let trim = (self.sent.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(TRIM_EVERY);
        let conn = self.conn()?;
        let mut task = rt::runtime()?.spawn(async move {
            conn.framework().send(&msg).await?;
            if trim {
                // Forgets the boxes sent before this second; the peer is
                // online and reads them.
                let _ = conn.framework().refresh(Duration::ZERO).await;
            }
            Ok(())
        });
        match rt::join(ctx, &mut task) {
            Ok(r) => r,
            Err(e) => {
                *pending = Some(task);
                Err(e)
            }
        }
    }

    fn recv(&self, ctx: &Ctx) -> Result<Vec<u8>, Error> {
        let conn = self.conn()?;
        Ok(rt::run(ctx, async move { conn.framework().recv().await })??)
    }

    fn max_message(&self) -> usize {
        self.max
    }

    fn end(&self) {
        let Some(mut conn) = lock(&self.conn).take() else {
            return;
        };
        // A send left running and a read being cancelled let go of the
        // connection shortly.
        let since = Instant::now();
        loop {
            match Arc::try_unwrap(conn) {
                Ok(c) => return c.finish(),
                Err(shared) if since.elapsed() < END_WAIT => {
                    conn = shared;
                    std::thread::sleep(END_POLL);
                }
                Err(_) => return,
            }
        }
    }
}

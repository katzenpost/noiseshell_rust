//! A listener: one pigeonhole service. Its threads: one that takes the
//! service's arrivals (clients' vouchers the routers forwarded, and
//! sessions restored from disk) and one per arrival, which inducts the
//! client if needed and hands the session to `accept` as a connection,
//! holding it until the connection closes or the listener does.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pigeonhole_protocols::pigeonservice::{Config, Keypair, Service, Session};
use pigeonhole_protocols::transport::Backend;

use super::conn::{Conn, Done};
use super::messages::{FrameworkMessages, lock};
use super::{
    CLOSE_TIMEOUT, Ctx, DIAL_TIMEOUT, Error, REMOTE_ID_SIZE, REMOTE_PREFIX, SERVER_DISPLAY_NAME,
    SERVICE_KEY_NAME, format_address, rt,
};
use crate::transport::{self as tr, Conn as TransportConn};

/// A listener: the service's ID is its address. Closing it ends the open
/// connections without an end box, forgets their sessions (a Noise
/// session cannot resume) and withdraws the service from the directories;
/// the service key and its links with the routers stay for the next
/// listen.
pub struct Listener {
    inner: Arc<Inner>,
}

struct Inner {
    ctx: Ctx,
    address: String,
    accepted: Mutex<VecDeque<Conn>>,
    ready: Condvar,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// Stops the service.
    close: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Listener {
    /// Starts the service whose key and database are in `dir`: the key is
    /// made on first use, and the service registers with the voucher
    /// routers and advertises itself in the service directories.
    pub(super) fn start<B: Backend>(
        ph: Arc<B>,
        dir: &Path,
        poll: Duration,
        rtt: Duration,
    ) -> Result<Listener, Error> {
        let ctx = Ctx::background();
        let key = rt::run(
            &ctx.with_timeout(DIAL_TIMEOUT),
            Keypair::load_or_generate(&*ph, dir, SERVICE_KEY_NAME),
        )??;
        let mut cfg = Config::new(key, dir);
        cfg.display_name = SERVER_DISPLAY_NAME.to_string();
        cfg.poll_interval = poll;
        let service = Service::new(cfg, ph)?;
        {
            let _enter = rt::runtime()?.enter();
            service.listen()?;
        }
        let close = {
            let service = service.clone();
            Box::new(move || {
                if let Ok(runtime) = rt::runtime() {
                    runtime.block_on(async {
                        let _ = tokio::time::timeout(CLOSE_TIMEOUT, service.close()).await;
                    });
                }
            }) as Box<dyn FnOnce() + Send>
        };
        let inner = Arc::new(Inner {
            ctx,
            address: format_address(&service.id()),
            accepted: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            threads: Mutex::new(Vec::new()),
            close: Mutex::new(Some(close)),
        });
        let arrivals = Arc::clone(&inner);
        if let Err(e) = inner.spawn(move || arrivals.arrivals(&service, rtt)) {
            inner.shut();
            return Err(e);
        }
        Ok(Listener { inner })
    }

    /// The next client's connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ListenerClosed`] once the listener is closed.
    pub fn accept_conn(&self) -> Result<Conn, Error> {
        let mut queue = lock(&self.inner.accepted);
        loop {
            if self.inner.ctx.is_done() {
                return Err(Error::ListenerClosed);
            }
            if let Some(c) = queue.pop_front() {
                return Ok(c);
            }
            queue = self
                .inner
                .ready
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// `pigeonhole:<service ID>`, the address clients dial. It is public:
    /// the service directories list it.
    #[must_use]
    pub fn address(&self) -> String {
        self.inner.address.clone()
    }

    /// Closes the listener (see [`Listener`]).
    pub fn shut(&self) {
        self.inner.shut();
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.shut();
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("address", &self.inner.address)
            .finish()
    }
}

impl tr::Listener for Listener {
    fn accept(&self) -> Result<TransportConn, tr::Error> {
        match self.accept_conn() {
            Ok(c) => Ok(TransportConn::Pigeonhole(c)),
            Err(Error::ListenerClosed) => Err(tr::listener_closed()),
            Err(e) => Err(e.into()),
        }
    }

    fn addr(&self) -> String {
        self.address()
    }

    fn close(&self) {
        self.shut();
    }
}

impl Inner {
    /// Runs `f` on a thread the listener joins when it closes.
    fn spawn(&self, f: impl FnOnce() + Send + 'static) -> Result<(), Error> {
        let handle = thread::Builder::new()
            .name("noisesh-pigeonhole".to_string())
            .spawn(f)?;
        let mut threads = lock(&self.threads);
        threads.retain(|t| !t.is_finished());
        threads.push(handle);
        Ok(())
    }

    fn shut(&self) {
        self.ctx.cancel();
        {
            let _queue = lock(&self.accepted);
            self.ready.notify_all();
        }
        let threads = std::mem::take(&mut *lock(&self.threads));
        for t in threads {
            let _ = t.join();
        }
        let queued: Vec<Conn> = lock(&self.accepted).drain(..).collect();
        for c in queued {
            c.abort();
        }
        let close = lock(&self.close).take();
        if let Some(close) = close {
            close();
        }
    }

    /// Takes the service's arrivals until the listener closes; each gets a
    /// thread of its own, since inducting a client takes mixnet round
    /// trips.
    fn arrivals<B: Backend>(self: &Arc<Inner>, service: &Service<B>, rtt: Duration) {
        while let Ok(Ok(incoming)) = rt::run(&self.ctx, service.accept()) {
            let me = Arc::clone(self);
            let _ = self.spawn(move || {
                if let Ok(Ok(session)) = rt::run(&me.ctx, incoming.handshake()) {
                    me.serve(session, rtt);
                }
            });
        }
    }

    /// Hands a session to accept as a connection and holds it until the
    /// connection closes or the listener does. Sessions the framework
    /// restored after a restart come here too: their Noise session is
    /// gone, so the handshake fails and the connection closes.
    fn serve<B: Backend>(self: &Arc<Inner>, session: Session<B>, rtt: Duration) {
        let Ok(messages) = FrameworkMessages::new(&self.ctx, session) else {
            return;
        };
        let id = crate::random::bytes::<REMOTE_ID_SIZE>();
        let remote = format!(
            "{REMOTE_PREFIX}{}",
            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let c = Conn::new(Box::new(messages), rtt, remote, self.ctx.clone(), None);
        let done: Done = c.done();
        let held = c.downgrade();
        {
            let mut queue = lock(&self.accepted);
            queue.push_back(c);
            self.ready.notify_one();
        }
        // Holds the connection until its release, or until the listener
        // closes, which aborts it.
        let _wake = {
            let done = Arc::clone(&done);
            self.ctx.on_cancel(move || {
                let _set = lock(&done.0);
                done.1.notify_all();
            })
        };
        {
            let mut d = lock(&done.0);
            while !*d && !self.ctx.is_done() {
                d = done.1.wait(d).unwrap_or_else(PoisonError::into_inner);
            }
        }
        if self.ctx.is_done()
            && let Some(c) = held.upgrade()
        {
            c.abort();
        }
    }
}

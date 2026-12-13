//! The server side of one connection's forwards: `direct_tcp` opens and
//! the `tcpip_forward` global requests, under the `[forwarding]` policy.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::client::connect_and_bridge;
use super::listener::{Closer, Listener, origin};
use super::wire::{DirectTcp, ForwardedTcp, TcpipForward, TcpipForwardReply};
use super::{
    ACCEPT_RETRY_MAX, ACCEPT_RETRY_MIN, CONNECT_TIMEOUT, LOOPBACK_BIND, MAX_PORT,
    MAX_REMOTE_FORWARDS, REJECT_BAD_PARAMS, REJECT_NOT_ALLOWED, REQUEST_CANCEL_TCPIP_FORWARD,
    REQUEST_TCPIP_FORWARD, bridge, dial_addr, listen_addr,
};
use crate::cancel::Cancel;
use crate::channel::TYPE_FORWARDED_TCP;
use crate::log::Logger;
use crate::mux::{self, GlobalRequest, Incoming, Mux, OPEN_ERR_REFUSED};

/// How often the global request loop looks at its [`Cancel`].
const GLOBAL_TICK: Duration = Duration::from_millis(500);

/// The server's `[forwarding]` table: sshd's AllowTcpForwarding split in
/// two, and GatewayPorts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Permits `direct_tcp` opens (the client's `-L` and `-D`; the wire
    /// cannot tell them apart, as sshd cannot).
    pub allow_local: bool,
    /// Permits `tcpip_forward` (the client's `-R`).
    pub allow_remote: bool,
    /// Lets a `tcpip_forward` bind to other than the loopback address;
    /// otherwise every remote forward listens on loopback.
    pub gateway_ports: bool,
}

/// Serves one connection's forwards on the server side. It runs as the
/// user.
#[derive(Debug)]
pub struct Server {
    policy: Policy,
    log: Logger,
    listeners: Mutex<HashMap<String, RemoteListener>>,
    active: Arc<Active>,
}

/// One `tcpip_forward` in effect: what stops its accept thread.
#[derive(Debug)]
struct RemoteListener {
    closer: Closer,
    thread: Option<JoinHandle<()>>,
}

impl RemoteListener {
    /// Stops accepting and waits until the socket is closed, so a connect
    /// after a cancel is refused.
    fn stop(mut self) {
        self.closer.close();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Counts the threads a server started, for [`Server::wait`].
#[derive(Debug, Default)]
struct Active {
    count: Mutex<usize>,
    idle: Condvar,
}

/// One counted thread; dropping it uncounts it.
struct Counted(Arc<Active>);

impl Active {
    fn enter(self: &Arc<Self>) -> Counted {
        *self.count.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        Counted(Arc::clone(self))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut n = self.0.count.lock().unwrap_or_else(PoisonError::into_inner);
        *n -= 1;
        if *n == 0 {
            self.0.idle.notify_all();
        }
    }
}

fn key(addr: &str, port: u32) -> String {
    format!("{addr}:{port}")
}

impl Server {
    /// A server for one connection.
    #[must_use]
    pub fn new(policy: Policy, log: Logger) -> Server {
        Server {
            policy,
            log,
            listeners: Mutex::new(HashMap::new()),
            active: Arc::new(Active::default()),
        }
    }

    /// The policy.
    #[must_use]
    pub fn policy(&self) -> Policy {
        self.policy
    }

    fn listeners(&self) -> MutexGuard<'_, HashMap<String, RemoteListener>> {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Serves a `direct_tcp` open: connects and bridges on a thread of its
    /// own, so the connection's other opens are not held up behind a slow
    /// connect; or rejects.
    ///
    /// # Errors
    ///
    /// The connection's error, if the answer cannot be sent.
    pub fn open_direct(&self, incoming: Incoming) -> Result<(), mux::Error> {
        if !self.policy.allow_local {
            return incoming.reject(OPEN_ERR_REFUSED, REJECT_NOT_ALLOWED);
        }
        let p = match DirectTcp::decode(incoming.params()) {
            Ok(p) if p.port != 0 && p.port <= MAX_PORT && !p.host.is_empty() => p,
            _ => return incoming.reject(OPEN_ERR_REFUSED, REJECT_BAD_PARAMS),
        };
        let log = self.log.clone();
        let counted = self.active.enter();
        let spawned = thread::Builder::new()
            .name("noisesh-direct-tcp".to_string())
            .spawn(move || {
                let _counted = counted;
                log.debug(
                    "direct_tcp",
                    &[
                        ("host", &p.host),
                        ("port", &p.port),
                        ("origin", &p.orig_host),
                    ],
                );
                connect_and_bridge(incoming, &dial_addr(&p.host, p.port), &log);
            });
        // A thread that cannot start dropped the open, which the peer sees
        // as the connection's trouble; say so here.
        spawned
            .map(drop)
            .map_err(|e| mux::Error::Connection(format!("forward: cannot start a thread: {e}")))
    }

    /// Answers `tcpip_forward` and `cancel_tcpip_forward` until the
    /// connection ends or `cancel` fires, opening `forwarded_tcp` channels
    /// for accepted connections; other global kinds are answered false.
    /// Every listener is closed when it returns.
    pub fn serve_globals(&self, mux: &Arc<Mux>, cancel: &Cancel) {
        while !cancel.is_cancelled() {
            let req = match mux.accept_global(GLOBAL_TICK) {
                Ok(r) => r,
                Err(mux::Error::TimedOut) => continue,
                Err(_) => break,
            };
            match req.kind() {
                REQUEST_TCPIP_FORWARD => self.forward(mux, req),
                REQUEST_CANCEL_TCPIP_FORWARD => self.cancel(req),
                _ => {
                    let _ = req.reply(false, Vec::new());
                }
            }
        }
        self.close_all();
    }

    /// Starts one remote listener.
    fn forward(&self, mux: &Arc<Mux>, req: GlobalRequest) {
        let refuse = |req: GlobalRequest| {
            let _ = req.reply(false, Vec::new());
        };
        let p = match TcpipForward::decode(req.params()) {
            Ok(p) if p.port <= MAX_PORT => p,
            _ => return refuse(req),
        };
        if !self.policy.allow_remote {
            self.log.debug(
                "tcpip_forward refused by policy",
                &[("addr", &p.addr), ("port", &p.port)],
            );
            return refuse(req);
        }
        let bind = if !self.policy.gateway_ports && p.addr != LOOPBACK_BIND && !p.addr.is_empty() {
            // sshd GatewayPorts no: the client's address is overridden.
            LOOPBACK_BIND
        } else {
            p.addr.as_str()
        };
        if self.listeners().len() >= MAX_REMOTE_FORWARDS {
            return refuse(req);
        }
        let listener = match Listener::bind(&listen_addr(bind, p.port)) {
            Ok(l) => l,
            Err(e) => {
                self.log.debug(
                    "tcpip_forward listen failed",
                    &[("addr", &bind), ("port", &p.port), ("err", &e)],
                );
                return refuse(req);
            }
        };
        let port = listener
            .local_addr()
            .map_or(p.port, |a| u32::from(a.port()));
        let mut listeners = self.listeners();
        let k = key(&p.addr, port);
        if listeners.contains_key(&k) {
            drop(listeners);
            return refuse(req);
        }
        let closer = listener.closer();
        let target = Remote {
            bind_addr: p.addr.clone(),
            bind_port: port,
        };
        let mux = Arc::clone(mux);
        let log = self.log.clone();
        let active = Arc::clone(&self.active);
        let counted = self.active.enter();
        let accept = thread::Builder::new()
            .name("noisesh-tcpip-forward".to_string())
            .spawn(move || {
                let _counted = counted;
                accept_loop(
                    &log,
                    || listener.accept(),
                    |conn, peer| forward_conn(&target, &mux, &log, &active, conn, peer),
                );
            });
        let Ok(thread) = accept else {
            drop(listeners);
            return refuse(req);
        };
        listeners.insert(
            k,
            RemoteListener {
                closer,
                thread: Some(thread),
            },
        );
        drop(listeners);
        self.log
            .debug("tcpip_forward", &[("addr", &bind), ("port", &port)]);
        let _ = req.reply(true, TcpipForwardReply { port }.encode());
    }

    /// Stops one remote listener.
    fn cancel(&self, req: GlobalRequest) {
        let Ok(p) = TcpipForward::decode(req.params()) else {
            let _ = req.reply(false, Vec::new());
            return;
        };
        let found = self.listeners().remove(&key(&p.addr, p.port));
        match found {
            Some(rl) => {
                rl.stop();
                let _ = req.reply(true, Vec::new());
            }
            None => {
                let _ = req.reply(false, Vec::new());
            }
        }
    }

    /// Closes every remote listener.
    fn close_all(&self) {
        let all: Vec<RemoteListener> = self.listeners().drain().map(|(_, rl)| rl).collect();
        for rl in all {
            rl.stop();
        }
    }

    /// Blocks until every thread this server started (connects, bridges,
    /// accept loops) has ended.
    pub fn wait(&self) {
        let mut n = self
            .active
            .count
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *n > 0 {
            n = self
                .active
                .idle
                .wait(n)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// How a remote forward names itself in its `forwarded_tcp` opens.
#[derive(Debug, Clone)]
struct Remote {
    /// As the client requested it.
    bind_addr: String,
    /// As bound.
    bind_port: u32,
}

/// Hands each accepted connection to `forward` until the listener
/// closes. An accept error other than the close (EMFILE, say) is retried
/// after a growing pause, as net/http does, rather than leaving the port
/// bound and unserved.
fn accept_loop(
    log: &Logger,
    mut accept: impl FnMut() -> io::Result<Option<(TcpStream, SocketAddr)>>,
    mut forward: impl FnMut(TcpStream, SocketAddr),
) {
    let mut pause = Duration::ZERO;
    loop {
        match accept() {
            Ok(Some((conn, peer))) => {
                pause = Duration::ZERO;
                forward(conn, peer);
            }
            Ok(None) => return,
            Err(e) => {
                pause = (pause * 2).clamp(ACCEPT_RETRY_MIN, ACCEPT_RETRY_MAX);
                log.debug(
                    "tcpip_forward accept failed; retrying",
                    &[("err", &e), ("in", &format!("{pause:?}"))],
                );
                thread::sleep(pause);
            }
        }
    }
}

/// Opens a `forwarded_tcp` channel for one accepted connection and
/// bridges, on a thread of its own.
fn forward_conn(
    target: &Remote,
    mux: &Arc<Mux>,
    log: &Logger,
    active: &Arc<Active>,
    conn: TcpStream,
    peer: SocketAddr,
) {
    let (orig_host, orig_port) = origin(peer);
    let params = ForwardedTcp {
        bind_addr: target.bind_addr.clone(),
        bind_port: target.bind_port,
        orig_host,
        orig_port,
    }
    .encode();
    let mux = Arc::clone(mux);
    let log = log.clone();
    let counted = active.enter();
    // A thread that cannot start drops the connection, closing it.
    let _ = thread::Builder::new()
        .name("noisesh-forwarded-tcp".to_string())
        .spawn(move || {
            let _counted = counted;
            match mux.open(TYPE_FORWARDED_TCP, params, CONNECT_TIMEOUT) {
                Ok(ch) => bridge(&ch, conn),
                Err(e) => log.debug("forwarded_tcp refused", &[("err", &e)]),
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A -R listener keeps accepting after a transient error rather than
    /// leaving its port bound and unserved.
    #[test]
    fn accept_survives_a_transient_error() {
        let calls = AtomicUsize::new(0);
        accept_loop(
            &Logger::discard(),
            || match calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err(io::Error::other("accept: too many open files")),
                _ => Ok(None),
            },
            |_, _| panic!("no connection was accepted"),
        );
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }
}

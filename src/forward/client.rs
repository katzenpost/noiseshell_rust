//! The client side: `-L` and `-D` listeners that open `direct_tcp`
//! channels, and `-R` forwards with the table that serves the server's
//! `forwarded_tcp` opens.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use super::listener::{Listener, origin};
use super::wire::{DirectTcp, ForwardedTcp, Spec, TcpipForward, TcpipForwardReply};
use super::{
    CONNECT_TIMEOUT, Error, GLOBAL_TIMEOUT, REJECT_BAD_PARAMS, REJECT_CONNECT, REJECT_NO_FORWARD,
    REQUEST_CANCEL_TCPIP_FORWARD, REQUEST_TCPIP_FORWARD, bridge, dial_addr, listen_addr, socks,
};
use crate::cancel::Cancel;
use crate::channel::{TYPE_DIRECT_TCP, TYPE_FORWARDED_TCP};
use crate::log::Logger;
use crate::mux::{self, Incoming, Mux, OPEN_ERR_REFUSED, OPEN_ERR_UNKNOWN_TYPE};
use crate::transport::tcp::connect_tcp;

/// How often a wait for the peer's opens looks at its [`Cancel`].
const ACCEPT_TICK: Duration = Duration::from_millis(500);

/// Serves one `-L` forward: every connection accepted on the spec's bind
/// address opens a `direct_tcp` channel to the spec's host and port. It
/// returns once `cancel` fires (Ok) or the listener fails.
///
/// # Errors
///
/// Returns the listener's error.
pub fn local(mux: &Arc<Mux>, spec: &Spec, cancel: &Cancel, log: &Logger) -> Result<(), Error> {
    let listener = Listener::bind(&listen_addr(&spec.bind_addr, spec.bind_port))?;
    let spec = Spec {
        dynamic: false,
        ..spec.clone()
    };
    listen_local(mux, listener, &spec, cancel, log)
}

/// Serves one `-D` forward: a SOCKS5 listener whose CONNECT requests open
/// `direct_tcp` channels to the requested destination.
///
/// # Errors
///
/// Returns the listener's error.
pub fn dynamic(mux: &Arc<Mux>, spec: &Spec, cancel: &Cancel, log: &Logger) -> Result<(), Error> {
    let listener = Listener::bind(&listen_addr(&spec.bind_addr, spec.bind_port))?;
    let spec = Spec {
        dynamic: true,
        ..spec.clone()
    };
    listen_local(mux, listener, &spec, cancel, log)
}

/// [`local`] (or [`dynamic`] for a dynamic spec) on a listener the caller
/// opened, for tests and port 0. Connections already bridged keep running
/// after it returns.
///
/// # Errors
///
/// Returns the listener's error.
pub fn listen_local(
    mux: &Arc<Mux>,
    listener: Listener,
    spec: &Spec,
    cancel: &Cancel,
    log: &Logger,
) -> Result<(), Error> {
    let closer = listener.closer();
    let _registration = cancel.on_cancel(move || closer.close());
    loop {
        let (conn, peer) = match listener.accept() {
            Ok(Some(accepted)) => accepted,
            Ok(None) => return Ok(()),
            Err(_) if cancel.is_cancelled() => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mux = Arc::clone(mux);
        let spec = spec.clone();
        let log = log.clone();
        // A thread that cannot start drops the connection, closing it.
        let _ = thread::Builder::new()
            .name("noisesh-forward".to_string())
            .spawn(move || {
                let (orig_host, orig_port) = origin(peer);
                serve_local_conn(&mux, conn, &spec, orig_host, orig_port, &log);
            });
    }
}

/// One accepted `-L` or `-D` connection: learn where it goes, open the
/// channel, bridge.
fn serve_local_conn(
    mux: &Mux,
    conn: TcpStream,
    spec: &Spec,
    orig_host: String,
    orig_port: u32,
    log: &Logger,
) {
    let (host, port) = if spec.dynamic {
        match socks::negotiate(&conn) {
            Ok(target) => target,
            Err(e) => {
                log.debug("forward target", &[("err", &e)]);
                return;
            }
        }
    } else {
        (spec.host.clone(), spec.port)
    };
    let params = DirectTcp {
        host,
        port,
        orig_host,
        orig_port,
    };
    let ch = match mux.open(TYPE_DIRECT_TCP, params.encode(), CONNECT_TIMEOUT) {
        Ok(ch) => ch,
        Err(e) => {
            log.debug(
                "direct_tcp refused",
                &[("host", &params.host), ("port", &params.port), ("err", &e)],
            );
            if spec.dynamic {
                let _ = socks::reply(&conn, socks::refusal(&e));
            }
            return;
        }
    };
    if spec.dynamic && socks::reply(&conn, socks::REPLY_SUCCESS).is_err() {
        let _ = ch.close();
        return;
    }
    bridge(&ch, conn);
}

/// Asks the server to listen on the spec's bind address and port and
/// returns the port it listens on (the spec's, or the one the server
/// chose for 0). Forwarded connections arrive as `forwarded_tcp` opens,
/// which [`Forwards::open`] serves; add the forward to the table first.
///
/// # Errors
///
/// [`Error::RemoteRefused`], a reply that does not decode, and the
/// connection's error.
pub fn remote(mux: &Mux, spec: &Spec) -> Result<u32, Error> {
    let params = TcpipForward {
        addr: spec.bind_addr.clone(),
        port: spec.bind_port,
    };
    let (ok, reply) = mux.global(REQUEST_TCPIP_FORWARD, params.encode(), GLOBAL_TIMEOUT)?;
    if !ok {
        return Err(Error::RemoteRefused(format!(
            "{}:{}",
            spec.bind_addr, spec.bind_port
        )));
    }
    if reply.is_empty() {
        return Ok(spec.bind_port);
    }
    Ok(TcpipForwardReply::decode(&reply)?.port)
}

/// Asks the server to stop listening for a forward.
///
/// # Errors
///
/// [`Error::RemoteRefused`] and the connection's error.
pub fn cancel_remote(mux: &Mux, addr: &str, port: u32) -> Result<(), Error> {
    let params = TcpipForward {
        addr: addr.to_string(),
        port,
    };
    let (ok, _) = mux.global(
        REQUEST_CANCEL_TCPIP_FORWARD,
        params.encode(),
        GLOBAL_TIMEOUT,
    )?;
    if !ok {
        return Err(Error::RemoteRefused(format!("cancel {addr}:{port}")));
    }
    Ok(())
}

/// The client's table of `-R` forwards: which local destination a
/// `forwarded_tcp` open for a server bind address and port goes to.
#[derive(Debug, Default)]
pub struct Forwards {
    by: Mutex<HashMap<String, Spec>>,
}

fn key(bind: &str, port: u32) -> String {
    format!("{bind}:{port}")
}

impl Forwards {
    /// An empty table.
    #[must_use]
    pub fn new() -> Forwards {
        Forwards::default()
    }

    /// Records that connections accepted on the server at `bind:port` (as
    /// [`remote`] returned it) go to `spec`'s host and port.
    pub fn add(&self, bind: &str, port: u32, spec: Spec) {
        self.by
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key(bind, port), spec);
    }

    /// Serves one `forwarded_tcp` open: connects to the destination the
    /// table names and bridges, on a thread of its own, or rejects.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownForward`] for a forward never requested, and the
    /// connection's error.
    pub fn open(&self, incoming: Incoming, log: &Logger) -> Result<(), Error> {
        let Ok(p) = ForwardedTcp::decode(incoming.params()) else {
            incoming.reject(OPEN_ERR_REFUSED, REJECT_BAD_PARAMS)?;
            return Ok(());
        };
        let spec = self
            .by
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(&p.bind_addr, p.bind_port))
            .cloned();
        let Some(spec) = spec else {
            incoming.reject(OPEN_ERR_REFUSED, REJECT_NO_FORWARD)?;
            return Err(Error::UnknownForward);
        };
        let log = log.clone();
        // The connect may take CONNECT_TIMEOUT: it runs on its own so the
        // server's other forwarded opens are not held up behind it.
        thread::Builder::new()
            .name("noisesh-forwarded".to_string())
            .spawn(move || connect_and_bridge(incoming, &dial_addr(&spec.host, spec.port), &log))?;
        Ok(())
    }
}

/// Connects to `address` and bridges an incoming open to it, or rejects
/// the open with the connect's error.
pub(super) fn connect_and_bridge(incoming: Incoming, address: &str, log: &Logger) {
    let conn = match connect_tcp(address, CONNECT_TIMEOUT) {
        Ok(c) => c,
        Err(e) => {
            log.debug(
                "forward connect failed",
                &[("address", &address), ("err", &e)],
            );
            let _ = incoming.reject(OPEN_ERR_REFUSED, &format!("{REJECT_CONNECT}: {e}"));
            return;
        }
    };
    match incoming.accept() {
        Ok(ch) => bridge(&ch, conn),
        Err(e) => log.debug("forward accept failed", &[("err", &e)]),
    }
}

/// Serves the server's channel opens on the client until the connection
/// ends or `cancel` fires: `forwarded_tcp` through the table, anything
/// else rejected.
pub fn serve_forwarded(mux: &Mux, table: &Forwards, cancel: &Cancel, log: &Logger) {
    while !cancel.is_cancelled() {
        let incoming = match mux.accept(ACCEPT_TICK) {
            Ok(i) => i,
            Err(mux::Error::TimedOut) => continue,
            Err(_) => return,
        };
        if incoming.channel_type() != TYPE_FORWARDED_TCP {
            let message = format!("unexpected channel type {}", incoming.channel_type());
            let _ = incoming.reject(OPEN_ERR_UNKNOWN_TYPE, &message);
            continue;
        }
        if let Err(e) = table.open(incoming, log) {
            log.debug("forwarded_tcp", &[("err", &e)]);
        }
    }
}

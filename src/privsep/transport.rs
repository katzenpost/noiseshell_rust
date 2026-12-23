//! The transport role (PLAN section 4), as noiseshell_go's
//! `privsep/transportrole.go`: it owns the listener sockets, runs every
//! Noise handshake (delegating the static key to the key process), asks
//! the broker to authorize each client, and relays ciphertext between the
//! network and the per-connection socketpair. It opens no file and no
//! socket after setup; the sandbox enforces that.

use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use super::ipc::{self, Conn};
use super::proto::{
    self, Authorize, Config, Handoff, ListenerSpec, NO_FD, T_AUTHORIZE, T_AUTHORIZE_OK, T_CONFIG,
    T_SANDBOX_STATUS,
};
use super::{
    ACCEPT_RETRY_DELAY, Error, FD_TRANSPORT_BROKER_IPC, FD_TRANSPORT_KEY_IPC,
    FD_TRANSPORT_LISTENER0, FD_TRANSPORT_LOG, ROLE_TRANSPORT, RoleLog, key, relay, status_of,
};
use crate::agent::StaticKey;
use crate::cancel::Cancel;
use crate::conn;
use crate::keyfile::fingerprint;
use crate::log::Logger;
use crate::protocol::{Protocol, Scheme};
use crate::sandbox::{self, Descriptors};
use crate::transport::{self, Listener};

/// Runs the transport role until `cancel` fires: learns the host key's
/// identity from the key role and its listeners from the broker, serves on
/// the inherited sockets, confines itself, reports that to the broker,
/// and only then accepts, so that no client reaches an unconfined or
/// unreported transport.
///
/// # Errors
///
/// Returns [`Error::Endowment`], the role protocol's, the transports' and
/// the sandbox's errors.
pub fn run(endowment: &[i32], verbose: bool, cancel: &Cancel) -> Result<(), Error> {
    if endowment.len() < FD_TRANSPORT_LISTENER0 {
        return Err(Error::Endowment(ROLE_TRANSPORT));
    }
    let mut fds = super::take_endowment(
        ROLE_TRANSPORT,
        &endowment[..FD_TRANSPORT_LISTENER0],
        FD_TRANSPORT_LISTENER0,
    )?
    .into_iter();
    let mut next = || fds.next().ok_or(Error::Endowment(ROLE_TRANSPORT));
    debug_assert_eq!(
        (
            FD_TRANSPORT_LOG,
            FD_TRANSPORT_BROKER_IPC,
            FD_TRANSPORT_KEY_IPC
        ),
        (0, 1, 2)
    );
    let (log_fd, broker_fd, key_fd) = (next()?, next()?, next()?);
    let role_log = RoleLog::new(log_fd);
    let log = role_log.logger(verbose);
    let broker = Conn::new(broker_fd)?;
    let key_conn = Arc::new(Conn::new(key_fd)?);
    // Learn the host key identity and the listeners before sandboxing.
    let (host_key, info) = key::remote_key(Arc::clone(&key_conn))?;
    let (body, _) = broker.expect(T_CONFIG)?;
    let cfg = Config::decode(&body).map_err(ipc::Error::Body)?;
    let registry = transport::Registry::default();
    let mut listeners = Vec::new();
    let mut datagram = false;
    for spec in &cfg.listeners {
        let protocol = spec.protocol.validate()?;
        let listener = listen(&registry, spec, &endowment[FD_TRANSPORT_LISTENER0..], &log)?;
        datagram |= spec.framed;
        listeners.push(Endpoint {
            listener: Arc::from(listener),
            spec: spec.clone(),
            protocol,
        });
    }
    for e in &listeners {
        prime_scheme(&e.protocol, &info.public)?;
    }
    let stderr = std::io::stderr();
    let mut read_write = vec![broker.fd(), key_conn.fd()];
    read_write.extend(listeners.iter().filter_map(|e| e.listener.socket()));
    let st = sandbox::restrict(
        ROLE_TRANSPORT,
        &Descriptors {
            write_only: vec![stderr.as_fd(), role_log.fd()],
            read_write,
            datagram,
        },
        &log,
    )?;
    // The report is the first message to the broker, which permits no
    // authorization before it.
    broker.send(T_SANDBOX_STATUS, &status_of(ROLE_TRANSPORT, &st).encode())?;
    let role = Arc::new(TransportRole {
        broker,
        auth: Mutex::new(()),
        host_key: Arc::new(host_key),
        log,
        cancel: cancel.clone(),
    });
    let mut registrations = Vec::new();
    let mut loops = Vec::new();
    for e in listeners {
        let listener = Arc::clone(&e.listener);
        registrations.push(cancel.on_cancel(move || listener.close()));
        let role = Arc::clone(&role);
        loops.push(thread::spawn(move || role.accept_loop(&e)));
    }
    for l in loops {
        let _ = l.join();
    }
    drop(registrations);
    Ok(())
}

/// One listener of the transport role.
struct Endpoint {
    listener: Arc<dyn Listener>,
    spec: ListenerSpec,
    protocol: Protocol,
}

/// Reconstructs one listener on its inherited socket, or opens it here
/// for a transport without one ([`NO_FD`]), before the sandbox.
fn listen(
    registry: &transport::Registry,
    spec: &ListenerSpec,
    inherited: &[i32],
    log: &Logger,
) -> Result<Box<dyn Listener>, Error> {
    let options = transport::Options {
        daemon: spec.daemon.clone(),
        state_dir: spec.state_dir.clone(),
        idle_timeout: spec.idle_timeout,
        ..transport::Options::default()
    };
    let tr = registry.lookup(&spec.transport)?(&options)?;
    if spec.fd == NO_FD {
        let listener = tr.listen(&spec.listen)?;
        log.info(
            "listening",
            &[
                ("transport", &spec.transport),
                ("address", &listener.addr()),
            ],
        );
        return Ok(listener);
    }
    let number = i32::try_from(spec.fd)
        .ok()
        .filter(|n| inherited.contains(n));
    let Some(number) = number else {
        return Err(Error::Endowment(ROLE_TRANSPORT));
    };
    let fd = crate::sys::take_inherited(number).map_err(|_| Error::Endowment(ROLE_TRANSPORT))?;
    Ok(tr.listen_fd(fd)?)
}

/// Runs the instance's KEM or NIKE once, before the role enters its
/// sandbox, so that a primitive that acquires a resource lazily gets it
/// while it still can: highctidh, for one, may open `/dev/urandom` on
/// first use outside Linux, which capability mode forbids. A KEM is
/// primed by encapsulating to the host key (whose scheme every listener's
/// protocol matches), so no key is generated.
///
/// # Errors
///
/// Returns the scheme's failure.
pub fn prime_scheme(protocol: &Protocol, host_public: &[u8]) -> Result<(), Error> {
    let mut rng = crate::random::system_rng();
    let primed = match &protocol.scheme {
        Scheme::Kem(kem) => kem
            .public_key_from_bytes(host_public)
            .and_then(|pk| kem.encapsulate(&*pk, &mut rng))
            .map(|_| ()),
        Scheme::Nike(nike) => {
            let private = nike.generate_key(&mut rng);
            let public = private.public_key();
            nike.shared_secret(&*private, &*public).map(|_| ())
        }
    };
    primed.map_err(|e| {
        Error::Io(std::io::Error::other(format!(
            "privsep: prime {}: {e}",
            protocol.scheme_name()
        )))
    })
}

struct TransportRole {
    broker: Conn,
    /// The broker link carries one authorization at a time.
    auth: Mutex<()>,
    host_key: Arc<StaticKey>,
    log: Logger,
    cancel: Cancel,
}

impl TransportRole {
    fn accept_loop(self: &Arc<Self>, e: &Endpoint) {
        self.log
            .debug("accept loop", &[("transport", &e.spec.transport)]);
        loop {
            let conn = match e.listener.accept() {
                Ok(c) => c,
                Err(err) => {
                    if self.cancel.is_cancelled() {
                        return;
                    }
                    self.log.warn("accept", &[("err", &err)]);
                    thread::sleep(ACCEPT_RETRY_DELAY);
                    continue;
                }
            };
            self.log
                .debug("accepted", &[("remote", &conn.remote_addr())]);
            let role = Arc::clone(self);
            let spec = e.spec.clone();
            let protocol = e.protocol.clone();
            thread::spawn(move || role.handle(conn, &spec, &protocol));
        }
    }

    /// Runs one connection: handshake, authorize, hand off, relay.
    fn handle(&self, conn: transport::Conn, spec: &ListenerSpec, protocol: &Protocol) {
        let remote = conn.remote_addr();
        self.log.debug("handshake start", &[("remote", &remote)]);
        let pending = match conn::accept_handshake(conn, protocol, &self.host_key) {
            Ok(p) => p,
            Err(e) => {
                self.log
                    .info("handshake failed", &[("remote", &remote), ("err", &e)]);
                return;
            }
        };
        self.log.debug("handshake ok", &[("user", &pending.user)]);
        let fp = fingerprint(&pending.scheme, &pending.client_key);
        let Ok(socketpair) = self.authorize(&pending) else {
            self.log.info(
                "refused",
                &[("user", &pending.user), ("key", &fp), ("remote", &remote)],
            );
            pending.refuse();
            return;
        };
        self.log.info(
            "authenticated",
            &[("user", &pending.user), ("key", &fp), ("remote", &remote)],
        );
        let conn::Pending {
            session,
            conn,
            caps,
            ..
        } = pending;
        // The session must read end of file however this connection ends,
        // and closing this end does not give it that: the broker keeps a
        // reference to it until the session exits (see the supervisor's
        // authorize). The guard shuts the socket itself down on every way
        // out.
        let Ok(teardown) = socketpair.try_clone() else {
            let _ = socketpair.shutdown(Shutdown::Both);
            conn.close();
            return;
        };
        let _teardown = ShutdownOnDrop(teardown);
        let material = match session.export(&spec.protocol) {
            Ok(m) => m,
            Err(e) => {
                self.log.warn("export", &[("err", &e)]);
                conn.close();
                return;
            }
        };
        // The transport keeps no session keys past the hand-off.
        drop(session);
        let handoff = Handoff {
            material,
            rtt_hint: i64::try_from(caps.rtt_hint.as_nanos()).unwrap_or(i64::MAX),
            framed: spec.framed,
        };
        let mut socketpair = socketpair;
        let written = proto::write_handoff(&mut socketpair, &handoff);
        drop(handoff);
        if written.is_err() {
            conn.close();
            return;
        }
        if let Err(e) = relay::bridge(conn, socketpair, spec.framed, &self.cancel) {
            self.log.debug("relay", &[("err", &e)]);
        }
    }

    /// Asks the broker and returns the socketpair end to the session, or
    /// an error when the broker refuses.
    fn authorize(&self, p: &conn::Pending) -> Result<UnixStream, ()> {
        let _guard = self.auth.lock().unwrap_or_else(PoisonError::into_inner);
        let request = Authorize {
            user: p.user.clone(),
            scheme: p.scheme.clone(),
            key: p.client_key.clone(),
        };
        self.broker
            .send(T_AUTHORIZE, &request.encode())
            .map_err(|_| ())?;
        match self.broker.recv() {
            Ok((T_AUTHORIZE_OK, _, Some(fd))) => Ok(UnixStream::from(fd)),
            _ => Err(()),
        }
    }
}

/// Shuts a socket down in both directions when dropped.
struct ShutdownOnDrop(UnixStream);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

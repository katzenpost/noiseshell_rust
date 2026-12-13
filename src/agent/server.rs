//! The agent daemon: it listens on a unix socket and serves the identity
//! store (spec section 12). It never writes private key material onto the
//! socket; only shared secrets and public identity data go back.
//!
//! Each connection is served on its own thread, only for a peer of the
//! agent's own uid (checked with the kernel's peer credentials on every
//! connection, not only through the socket's 0600 mode) and only while
//! fewer than [`MAX_CONNS`] are served; a client past the cap is closed
//! unanswered.

use std::io::{self, PipeReader, PipeWriter, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::SecretSlice;

use super::SOCKET_MODE;
use super::store::Store;
use super::wire::{self, Binding, Request, Response};
use crate::sys;
use crate::unixsock::{self, Listener};

/// The most client connections served at once. Each may hold up to
/// [`wire::MAX_MESSAGE`] of request in memory, so the cap bounds what a
/// flood of connections (necessarily from our own uid) can pin.
pub const MAX_CONNS: usize = 32;
/// How often the store removes expired identities even when idle.
pub const REAP_INTERVAL: Duration = Duration::from_secs(30);

/// Why the agent could not start listening.
#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// Another agent owns the socket (holds its lock or answers on it).
    #[error("agent: another agent owns the socket: {0}")]
    AgentRunning(PathBuf),
    /// Binding the socket failed.
    #[error(transparent)]
    Socket(#[from] unixsock::Error),
    /// Setting up the listener failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Where the agent logs, in the `key=value` text format of Go's
/// `log/slog` text handler.
pub struct Log {
    out: Option<Mutex<Box<dyn Write + Send>>>,
}

impl Log {
    /// Logs to standard error.
    #[must_use]
    pub fn stderr() -> Log {
        Log::to(Box::new(io::stderr()))
    }

    /// Logs to `out`.
    #[must_use]
    pub fn to(out: Box<dyn Write + Send>) -> Log {
        Log {
            out: Some(Mutex::new(out)),
        }
    }

    /// Logs nothing.
    #[must_use]
    pub fn discard() -> Log {
        Log { out: None }
    }

    /// An informational line.
    pub fn info(&self, msg: &str, attrs: &[(&str, String)]) {
        self.emit("INFO", msg, attrs);
    }

    /// A warning line.
    pub fn warn(&self, msg: &str, attrs: &[(&str, String)]) {
        self.emit("WARN", msg, attrs);
    }

    fn emit(&self, level: &str, msg: &str, attrs: &[(&str, String)]) {
        let Some(out) = &self.out else { return };
        let mut line = format!("time={} level={level} msg={}", now_rfc3339(), quote(msg));
        for (key, value) in attrs {
            line.push_str(&format!(" {key}={}", quote(value)));
        }
        line.push('\n');
        let mut out = out.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = out.write_all(line.as_bytes());
    }
}

/// Quotes a log value as slog does: bare unless empty or holding a space,
/// a quote, `=` or a control character.
fn quote(value: &str) -> String {
    let plain = !value.is_empty()
        && !value
            .chars()
            .any(|c| c == ' ' || c == '"' || c == '=' || c.is_control());
    if plain {
        value.to_string()
    } else {
        format!("{value:?}")
    }
}

/// The current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn now_rfc3339() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        now.subsec_millis()
    )
}

/// Renders a binding for the agent's log.
fn binding_string(binding: &Binding) -> String {
    let mut peer = hex(&binding.peer_static);
    peer.truncate(16);
    format!("proto={} peer={peer}", hex(&binding.protocol_hash))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Stops a serving [`Server`] from another thread.
pub struct Stopper(PipeWriter);

impl Stopper {
    /// Makes [`Server::serve`] return; it is safe to call more than once.
    pub fn stop(&self) {
        let _ = (&self.0).write(&[0]);
    }
}

/// The agent daemon.
pub struct Server {
    store: Arc<Store>,
    listener: Listener,
    log: Arc<Log>,
    uid: u32,
    stop_read: PipeReader,
    stop_write: PipeWriter,
}

impl Server {
    /// Binds the agent socket at `path` ([`SOCKET_MODE`]) through
    /// [`Listener::bind`]: the agent holds the lock on `path.lock` for its
    /// whole life, so a second agent is [`ListenError::AgentRunning`], and
    /// a socket file left by an agent that died is unlinked only while
    /// holding the lock and only after a connect to it fails.
    ///
    /// # Errors
    ///
    /// Returns [`ListenError::AgentRunning`] or the error binding it.
    pub fn listen(path: &Path, store: Arc<Store>, log: Log) -> Result<Server, ListenError> {
        let listener = match Listener::bind(path, SOCKET_MODE) {
            Err(unixsock::Error::InUse) => {
                return Err(ListenError::AgentRunning(path.to_path_buf()));
            }
            other => other?,
        };
        listener.listener().set_nonblocking(true)?;
        let (stop_read, stop_write) = io::pipe()?;
        Ok(Server {
            store,
            listener,
            log: Arc::new(log),
            uid: sys::uid(),
            stop_read,
            stop_write,
        })
    }

    /// Serves only peers running as `uid` instead of this process's own
    /// uid; tests use it to see a foreign peer refused.
    #[doc(hidden)]
    #[must_use]
    pub fn with_peer_uid(mut self, uid: u32) -> Server {
        self.uid = uid;
        self
    }

    /// The socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.listener.path()
    }

    /// A handle that stops [`Server::serve`].
    ///
    /// # Errors
    ///
    /// Returns the error duplicating the stop pipe.
    pub fn stopper(&self) -> io::Result<Stopper> {
        Ok(Stopper(self.stop_write.try_clone()?))
    }

    /// Accepts clients until stopped, reaping expired identities on a
    /// timer. On return the store is wiped and the socket and its lock
    /// file are removed.
    ///
    /// # Errors
    ///
    /// Returns an error if accepting fails.
    pub fn serve(self) -> io::Result<()> {
        let (reap_stop, reap_wait) = mpsc::channel::<()>();
        let reaper_store = Arc::clone(&self.store);
        thread::Builder::new()
            .name("reaper".to_string())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    reap_wait.recv_timeout(REAP_INTERVAL)
                {
                    reaper_store.reap();
                }
            })?;
        let slots = Arc::new(AtomicUsize::new(0));
        let result = self.accept_loop(&slots);
        drop(reap_stop);
        self.store.remove_all();
        result
    }

    fn accept_loop(&self, slots: &Arc<AtomicUsize>) -> io::Result<()> {
        let listener = self.listener.listener();
        loop {
            let ready = sys::poll_readable(&[listener.as_fd(), self.stop_read.as_fd()], None)?;
            if ready[1] {
                return Ok(());
            }
            if !ready[0] {
                continue;
            }
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let conn = Connection {
                store: Arc::clone(&self.store),
                log: Arc::clone(&self.log),
                uid: self.uid,
                slots: Arc::clone(slots),
            };
            // A connection that cannot get a thread is closed unanswered.
            let _ = thread::Builder::new()
                .name("agent-conn".to_string())
                .spawn(move || conn.serve(stream));
        }
    }
}

/// One client connection's share of the server.
struct Connection {
    store: Arc<Store>,
    log: Arc<Log>,
    uid: u32,
    slots: Arc<AtomicUsize>,
}

/// Holds one of the [`MAX_CONNS`] slots.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Connection {
    fn serve(self, mut stream: UnixStream) {
        if self.slots.fetch_add(1, Ordering::AcqRel) >= MAX_CONNS {
            self.slots.fetch_sub(1, Ordering::AcqRel);
            self.log.warn(
                "refused a client",
                &[
                    ("reason", "too many connections".to_string()),
                    ("max", MAX_CONNS.to_string()),
                ],
            );
            return;
        }
        let _slot = Slot(Arc::clone(&self.slots));
        // Accepted sockets inherit the listener's O_NONBLOCK on BSD.
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        if let Err(e) = unixsock::check_peer(&stream, self.uid) {
            self.log
                .warn("refused a client", &[("reason", e.to_string())]);
            return;
        }
        loop {
            let Ok(body) = wire::read_message(&mut stream) else {
                return;
            };
            let Ok(request) = Request::decode(&body) else {
                return;
            };
            drop(body);
            let response = self.handle(request);
            if wire::write_message(&mut stream, &response.encode()).is_err() {
                return;
            }
        }
    }

    /// Answers one request. The request, and with it any private key or
    /// passphrase, is wiped when it drops at the end.
    fn handle(&self, request: Request) -> Response {
        use secrecy::ExposeSecret;
        let result = match &request {
            Request::List => {
                return Response {
                    ok: true,
                    identities: self.store.list(),
                    ..Response::default()
                };
            }
            Request::Add {
                kind,
                scheme,
                comment,
                private,
                constraints,
            } => self
                .store
                .add(
                    kind,
                    scheme,
                    comment,
                    private.expose_secret(),
                    constraints.clone(),
                )
                .map(|fingerprint| {
                    self.log.info(
                        "added key",
                        &[
                            ("fingerprint", fingerprint),
                            ("scheme", scheme.clone()),
                            ("confirm", constraints.confirm.to_string()),
                            ("lifetime_s", constraints.lifetime_seconds.to_string()),
                            ("hosts", format!("[{}]", constraints.hosts.join(" "))),
                        ],
                    );
                    None
                }),
            Request::Remove { fingerprint } => self.store.remove(fingerprint).map(|()| None),
            Request::RemoveAll => {
                self.store.remove_all();
                Ok(None)
            }
            Request::Lock { passphrase } => {
                self.store.lock(passphrase.expose_secret()).map(|()| None)
            }
            Request::Unlock { passphrase } => {
                self.store.unlock(passphrase.expose_secret()).map(|()| None)
            }
            Request::Dh {
                fingerprint,
                peer,
                dest,
                binding,
            } => {
                self.log_use("dh", fingerprint, dest, binding);
                self.store.dh(fingerprint, peer, dest, binding).map(Some)
            }
            Request::Decapsulate {
                fingerprint,
                ciphertext,
                dest,
                binding,
            } => {
                self.log_use("decapsulate", fingerprint, dest, binding);
                self.store
                    .decapsulate(fingerprint, ciphertext, dest, binding)
                    .map(Some)
            }
            Request::Unknown(_) => return Response::error("agent: unknown operation"),
        };
        match result {
            Ok(None) => Response::ok(),
            Ok(Some(secret)) => Response {
                ok: true,
                // to_vec allocates exactly, so boxing it does not copy;
                // the original is wiped as it drops.
                secret: Some(SecretSlice::from(secret.to_vec())),
                ..Response::default()
            },
            Err(e) => Response::error(e.to_string()),
        }
    }

    fn log_use(&self, op: &str, fingerprint: &str, dest: &str, binding: &Binding) {
        self.log.info(
            op,
            &[
                ("key", fingerprint.to_string()),
                ("dest", dest.to_string()),
                ("binding", binding_string(binding)),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_quoting() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote("two words"), "\"two words\"");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("a=b"), "\"a=b\"");
    }

    #[test]
    fn log_time_format() {
        let t = now_rfc3339();
        assert_eq!(t.len(), "2026-12-13T13:47:00.000Z".len(), "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z'), "{t}");
    }
}

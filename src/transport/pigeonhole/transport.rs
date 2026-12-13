//! The transport over one backend: a client's dials and a server's
//! listeners.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pigeonhole_protocols::clients::{self, Directory};
use pigeonhole_protocols::pigeonservice::nike::{self, PublicKey};
use pigeonhole_protocols::pigeonservice::{Keypair, ServiceId};
use pigeonhole_protocols::transport::Backend;
use pigeonhole_protocols::transport::thinclient::ThinClientBackend;

use super::conn::Conn;
use super::listener::Listener;
use super::messages::{FrameworkMessages, lock};
use super::{
    CLIENT_DISPLAY_NAME, Ctx, DEFAULT_POLL_INTERVAL, DIAL_TIMEOUT, Error, RTT_HINT,
    SERVICE_KEY_NAME, STATE_DIR_MODE, format_address, label, parse_address, rt,
};
use crate::transport::{self as tr, Conn as TransportConn, Options};

/// The pigeonhole transport over the backend `B`: the thin client to
/// kpclientd in production ([`open`]), the framework's in-memory network
/// in tests.
pub struct Transport<B: Backend> {
    ph: Arc<B>,
    /// A listener's service key and database, per label; a client keeps
    /// no state.
    state_dir: Option<PathBuf>,
    poll: Duration,
    rtt: Mutex<Duration>,
}

impl<B: Backend> std::fmt::Debug for Transport<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("state_dir", &self.state_dir)
            .field("poll", &self.poll)
            .finish_non_exhaustive()
    }
}

/// The registered constructor: [`open`], boxed.
///
/// # Errors
///
/// As [`open`].
pub fn new(options: &Options) -> Result<Box<dyn tr::Transport>, tr::Error> {
    Ok(Box::new(open(options)?))
}

/// A transport over the thin client to kpclientd at `options.daemon` (see
/// [`daemon_address`]); a listener keeps its service under
/// `options.state_dir`.
///
/// # Errors
///
/// Returns [`Error::NoDaemon`], or the error reaching kpclientd.
pub fn open(options: &Options) -> Result<Transport<ThinClientBackend>, Error> {
    if options.daemon.is_empty() {
        return Err(Error::NoDaemon);
    }
    let daemon = daemon_address(&options.daemon)?;
    let ph = rt::run(&Ctx::background().with_timeout(DIAL_TIMEOUT), async move {
        ThinClientBackend::dial(&daemon)
            .await
            .map_err(|e| e.to_string())
    })?
    .map_err(|e| Error::Service(format!("kpclientd at {}: {e}", options.daemon)))?;
    let state_dir = (!options.state_dir.is_empty()).then(|| PathBuf::from(&options.state_dir));
    Ok(Transport::with_backend(
        Arc::new(ph),
        state_dir,
        Duration::ZERO,
    ))
}

/// The thin client backend's form of a kpclientd address as noiseshell_go
/// writes it: `tcp:host:port` is TCP, `unix:path` or a bare path a unix
/// socket (made absolute), and `@name` an abstract socket.
///
/// # Errors
///
/// Returns the error finding the current directory for a relative path.
pub fn daemon_address(daemon: &str) -> Result<String, Error> {
    if let Some(tcp) = daemon.strip_prefix(TCP_PREFIX) {
        return Ok(tcp.to_string());
    }
    if daemon.starts_with('@') {
        return Ok(daemon.to_string());
    }
    let path = Path::new(daemon.strip_prefix(UNIX_PREFIX).unwrap_or(daemon));
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    Ok(path.display().to_string())
}

/// The prefix of a TCP kpclientd address.
const TCP_PREFIX: &str = "tcp:";
/// The prefix of a unix socket kpclientd address.
const UNIX_PREFIX: &str = "unix:";

/// The address of the pigeonhole listener labelled `listen` whose state is
/// in `options.state_dir`: what noisesh's `[[host]]` names. An existing
/// service key is read without kpclientd; a new one is made by kpclientd
/// at `options.daemon`, as the service framework makes its keys.
///
/// # Errors
///
/// Returns [`Error::NoStateDir`], [`Error::Label`], the key file's error,
/// or [`open`]'s.
pub fn service_address(options: &Options, listen: &str) -> Result<String, Error> {
    if options.state_dir.is_empty() {
        return Err(Error::NoStateDir);
    }
    let dir = service_dir(Path::new(&options.state_dir), listen)?;
    if let Some(public) = read_public_key(&dir)? {
        return Ok(format_address(&ServiceId::from_public_key(
            &public.to_bytes(),
        )));
    }
    let t = open(options)?;
    let key = rt::run(
        &Ctx::background().with_timeout(DIAL_TIMEOUT),
        Keypair::load_or_generate(&*t.ph, &dir, SERVICE_KEY_NAME),
    )??;
    Ok(format_address(&ServiceId::from_public_key(
        &key.public.to_bytes(),
    )))
}

/// The directory of the listener labelled `listen`, made if missing.
fn service_dir(state_dir: &Path, listen: &str) -> Result<PathBuf, Error> {
    let dir = state_dir.join(label(listen)?);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(STATE_DIR_MODE)
        .create(&dir)?;
    Ok(dir)
}

/// The service's public key from its PEM file, if there is one.
fn read_public_key(dir: &Path) -> Result<Option<PublicKey>, Error> {
    let path = dir.join(format!("{SERVICE_KEY_NAME}.public.pem"));
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bad = |why: &str| Error::Service(format!("{}: {why}", path.display()));
    let block = pem::parse(text).map_err(|e| bad(&e.to_string()))?;
    if block.tag() != format!("{} PUBLIC KEY", nike::SCHEME.to_uppercase()) {
        return Err(bad("not the service's public key"));
    }
    Ok(Some(PublicKey::from_bytes(block.contents())?))
}

impl<B: Backend> Transport<B> {
    /// A transport over any backend; a listener keeps its service under
    /// `state_dir`. A zero `poll` is [`DEFAULT_POLL_INTERVAL`].
    #[must_use]
    pub fn with_backend(ph: Arc<B>, state_dir: Option<PathBuf>, poll: Duration) -> Transport<B> {
        Transport {
            ph,
            state_dir,
            poll: if poll.is_zero() {
                DEFAULT_POLL_INTERVAL
            } else {
                poll
            },
            rtt: Mutex::new(RTT_HINT),
        }
    }

    /// Replaces the RTT hint its connections report ([`RTT_HINT`]), for a
    /// network faster than the mixnet such as the in-memory one.
    pub fn set_rtt_hint(&self, rtt: Duration) {
        *lock(&self.rtt) = rtt;
    }

    fn rtt(&self) -> Duration {
        *lock(&self.rtt)
    }

    /// The backend.
    #[must_use]
    pub fn backend(&self) -> &Arc<B> {
        &self.ph
    }

    /// Dials the service `address` (`pigeonhole:<service ID>`) names: looks
    /// it up in the mixnet's service directories, mints a voucher, routes
    /// it sealed to the service through one of its voucher routers and
    /// waits for the service to induct it (several mixnet round trips,
    /// minutes). Each dial is a new framework session.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Address`], [`Error::NoDirectory`],
    /// [`Error::Lookup`], the framework's error, or `ctx`'s once it ends.
    pub fn dial_ctx(&self, ctx: &Ctx, address: &str) -> Result<Conn, Error> {
        let id = parse_address(address)?;
        let directories = rt::run(ctx, Directory::all(Arc::clone(&self.ph), None, self.poll))?
            .map_err(|e| Error::NoDirectory(e.to_string()))?;
        let mut reason = String::from("no directory answered");
        let mut found = None;
        for d in &directories {
            match rt::run(ctx, d.lookup(id))? {
                Ok(descriptor) => {
                    found = Some(descriptor);
                    break;
                }
                Err(e) => reason = e.to_string(),
            }
        }
        let address = format_address(&id);
        let Some(descriptor) = found else {
            return Err(Error::Lookup {
                id: address,
                reason,
            });
        };
        let framework = rt::run(
            ctx,
            clients::dial(
                Arc::clone(&self.ph),
                &descriptor,
                CLIENT_DISPLAY_NAME,
                self.poll,
            ),
        )?
        .map_err(|e| Error::Service(format!("dialing service {address}: {e}")))?;
        let messages = FrameworkMessages::new(ctx, framework)?;
        Ok(Conn::new(
            Box::new(messages),
            self.rtt(),
            address,
            Ctx::background(),
            None,
        ))
    }

    /// Starts the service of the listener `listen` (a label, `default` if
    /// empty), whose key (made on first use) and database are in
    /// `state_dir/<label>`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoStateDir`], [`Error::Label`], or the
    /// framework's error.
    pub fn listen_label(&self, listen: &str) -> Result<Listener, Error> {
        let Some(state_dir) = &self.state_dir else {
            return Err(Error::NoStateDir);
        };
        let dir = service_dir(state_dir, listen)?;
        Listener::start(Arc::clone(&self.ph), &dir, self.poll, self.rtt())
    }
}

impl<B: Backend> tr::Transport for Transport<B> {
    /// `timeout` does not bound the dial, which takes several mixnet round
    /// trips (Go's dial has no deadline either); the process's interrupt
    /// ends it.
    fn dial(&self, address: &str, _timeout: Duration) -> Result<TransportConn, tr::Error> {
        Ok(TransportConn::Pigeonhole(
            self.dial_ctx(&Ctx::background(), address)?,
        ))
    }

    fn listen(&self, address: &str) -> Result<Box<dyn tr::Listener>, tr::Error> {
        Ok(Box::new(self.listen_label(address)?))
    }

    /// None: a pigeonhole listener has no socket for a privileged process
    /// to hand over; the process that serves it listens itself, as Go's
    /// transport role does.
    fn bind(&self, _address: &str) -> Result<Option<std::os::fd::OwnedFd>, tr::Error> {
        Ok(None)
    }

    fn listen_fd(&self, _socket: std::os::fd::OwnedFd) -> Result<Box<dyn tr::Listener>, tr::Error> {
        Err(tr::Error::Address(
            "pigeonhole: a listener has no socket to serve on".into(),
        ))
    }
}

//! Authenticated connections, as noiseshell_go's `conn`: dial a transport,
//! run the handshake with the hello, check or record the host key
//! (OpenSSH's StrictHostKeyChecking), authorize the client, and start the
//! multiplexer for the transport.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hpqc::SecretBytes;

use crate::agent::{BackendError, KemBackend, NikeBackend, StaticKey};
use crate::config::{self, KnownHost, KnownHostsFile};
use crate::keyfile::fingerprint;
use crate::log::Logger;
use crate::mux::{Caps, Mux};
use crate::noise::{self, HELLO_MESSAGE_INDEX, Handshake, Hello};
use crate::protocol::Protocol;
use crate::transport::{self, Registry};

/// The least time a handshake may take before the connection is
/// abandoned.
pub const HANDSHAKE_TIMEOUT_MIN: Duration = Duration::from_secs(10);
/// The handshake deadline is the transport's RTT hint times this, so a
/// pqXX handshake over Tor is not cut short.
pub const HANDSHAKE_RTT_FACTOR: u32 = 60;
/// How long a dial may take: Tor builds circuits slowly.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// The `-o` key of the host key policy.
pub const OPTION_STRICT_HOST_KEY_CHECKING: &str = "StrictHostKeyChecking";

/// Why a connection could not be made or accepted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server is not in known_hosts and the policy forbids learning
    /// it.
    #[error(
        "conn: host key unknown; record it with noisesh-keygen host add or connect with \
         -o StrictHostKeyChecking=accept-new ({address}, policy {policy})"
    )]
    HostKeyUnknown {
        /// The dialed address.
        address: String,
        /// The policy in force.
        policy: HostKeyPolicy,
    },
    /// The server presented a key other than the pinned one.
    #[error(
        "conn: HOST KEY HAS CHANGED; the server is not the one recorded in known_hosts, or \
         someone is in the middle: {address} (pinned {pinned}): {source}"
    )]
    HostKeyChanged {
        /// The dialed address.
        address: String,
        /// The pinned key's fingerprint.
        pinned: String,
        /// The handshake's error.
        source: noise::Error,
    },
    /// The user declined the new host key.
    #[error("conn: host key rejected: {address} {fingerprint}")]
    HostKeyRejected {
        /// The dialed address.
        address: String,
        /// The offered key's fingerprint.
        fingerprint: String,
    },
    /// The client's first encrypted payload was not a hello.
    #[error("conn: client sent no valid hello: {0}")]
    Hello(String),
    /// A pinned or configured key is for another scheme than the protocol.
    #[error("conn: key scheme does not match the protocol instance: {0}")]
    KeyScheme(String),
    /// The client key may not log in as the requested user.
    #[error("conn: client key is not authorized for the requested user: {0}")]
    NotAuthorized(String),
    /// An unknown StrictHostKeyChecking value.
    #[error("conn: StrictHostKeyChecking must be ask, accept-new, yes or no; got {0:?}")]
    Policy(String),
    /// The transport failed.
    #[error(transparent)]
    Transport(#[from] transport::Error),
    /// The handshake failed.
    #[error(transparent)]
    Noise(#[from] noise::Error),
    /// A configuration file could not be used.
    #[error(transparent)]
    Config(#[from] config::Error),
    /// Something else failed.
    #[error("conn: {0}")]
    Io(#[from] io::Error),
}

/// What to do with a server key that is not in known_hosts: OpenSSH's
/// StrictHostKeyChecking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostKeyPolicy {
    /// Ask the confirmer; without one, refuse (`ask`, the default).
    #[default]
    Ask,
    /// Record an unknown key; still refuse a changed one (`accept-new`).
    AcceptNew,
    /// Refuse unknown keys without connecting (`yes`).
    Strict,
    /// Connect to anything and record nothing (`no`). A changed key is
    /// still refused when the host is known.
    None,
}

impl HostKeyPolicy {
    /// Parses a StrictHostKeyChecking value, case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Policy`] for anything else.
    pub fn parse(value: &str) -> Result<HostKeyPolicy, Error> {
        match value.to_ascii_lowercase().as_str() {
            "ask" => Ok(HostKeyPolicy::Ask),
            "accept-new" => Ok(HostKeyPolicy::AcceptNew),
            "yes" => Ok(HostKeyPolicy::Strict),
            "no" => Ok(HostKeyPolicy::None),
            _ => Err(Error::Policy(value.to_string())),
        }
    }
}

impl std::fmt::Display for HostKeyPolicy {
    /// OpenSSH's spelling.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HostKeyPolicy::Ask => "ask",
            HostKeyPolicy::AcceptNew => "accept-new",
            HostKeyPolicy::Strict => "yes",
            HostKeyPolicy::None => "no",
        })
    }
}

/// The pinned host key store.
pub trait KnownHosts: Send + Sync {
    /// The entry for the dialed address.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn lookup(&self, address: &str) -> Result<Option<KnownHost>, Error>;

    /// Records or replaces the entry for its address.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn add(&self, host: KnownHost) -> Result<(), Error>;
}

/// `known_hosts.toml`; every call reads the file, so concurrent noisesh
/// processes see each other's additions.
#[derive(Debug, Clone)]
pub struct FileKnownHosts {
    /// The file.
    pub path: PathBuf,
}

impl KnownHosts for FileKnownHosts {
    fn lookup(&self, address: &str) -> Result<Option<KnownHost>, Error> {
        Ok(config::load_known_hosts(&self.path)?
            .lookup(address)
            .cloned())
    }

    fn add(&self, host: KnownHost) -> Result<(), Error> {
        config::update_known_hosts(&self.path, |file| {
            file.add(host);
            Ok(())
        })?;
        Ok(())
    }
}

/// An in-memory store, for tests and for pinning a key explicitly.
#[derive(Debug, Default)]
pub struct MemoryKnownHosts {
    /// The entries.
    pub file: std::sync::Mutex<KnownHostsFile>,
}

impl KnownHosts for MemoryKnownHosts {
    fn lookup(&self, address: &str) -> Result<Option<KnownHost>, Error> {
        Ok(self
            .file
            .lock()
            .ok()
            .and_then(|f| f.lookup(address).cloned()))
    }

    fn add(&self, host: KnownHost) -> Result<(), Error> {
        if let Ok(mut f) = self.file.lock() {
            f.add(host);
        }
        Ok(())
    }
}

/// Asked under [`HostKeyPolicy::Ask`] whether to trust a new host key:
/// address, scheme, fingerprint.
pub type Confirmer = Box<dyn Fn(&str, &str, &str) -> io::Result<bool> + Send + Sync>;

/// Decides whether a client static key may log in as a user.
pub trait Authorizer: Send + Sync {
    /// # Errors
    ///
    /// Returns [`Error::NotAuthorized`] or the authorizer's own error.
    fn authorize(&self, user: &str, scheme: &str, key: &[u8]) -> Result<(), Error>;
}

/// The `authorized.toml` authorizer for one account: this phase serves
/// only the server's own user, so a request for any other is refused
/// before the file is read.
#[derive(Debug, Clone)]
pub struct FileAuthorizer {
    /// The only account that may be requested.
    pub user: String,
    /// That user's authorized.toml.
    pub path: PathBuf,
}

impl Authorizer for FileAuthorizer {
    fn authorize(&self, user: &str, scheme: &str, key: &[u8]) -> Result<(), Error> {
        if user != self.user {
            return Err(Error::NotAuthorized(format!(
                "user {user:?} is not {:?}, the only account this server serves",
                self.user
            )));
        }
        if !config::load_authorized(&self.path)?.authorized(scheme, key) {
            return Err(Error::NotAuthorized(format!(
                "{} {scheme} for {user}",
                fingerprint(scheme, key)
            )));
        }
        Ok(())
    }
}

/// The handshake deadline for a transport.
#[must_use]
pub fn handshake_timeout(caps: Caps) -> Duration {
    (caps.rtt_hint * HANDSHAKE_RTT_FACTOR).max(HANDSHAKE_TIMEOUT_MIN)
}

/// What [`dial`] needs.
pub struct DialOptions<'a> {
    /// Maps the host's transport to a constructor.
    pub registry: &'a Registry,
    /// The resolved `[[host]]` entry: address, transport, proxy.
    pub host: &'a config::Host,
    /// The protocol the host entry names.
    pub protocol: &'a Protocol,
    /// The client's static key.
    pub identity: StaticKey,
    /// The account to log in as.
    pub user: &'a str,
    /// The pinned keys; none pins and records nothing.
    pub known_hosts: Option<&'a dyn KnownHosts>,
    /// What to do with an unknown server key.
    pub policy: HostKeyPolicy,
    /// Consulted under [`HostKeyPolicy::Ask`].
    pub confirm: Option<&'a Confirmer>,
    /// Debug lines.
    pub log: &'a Logger,
}

/// An authenticated connection from the initiator's side.
#[derive(Debug)]
pub struct Client {
    /// The channels.
    pub mux: Mux,
    /// The transport's characteristics.
    pub caps: Caps,
    /// The server's static public key.
    pub host_key: Vec<u8>,
    /// Whether this connection recorded the host key for the first time.
    pub host_key_new: bool,
    /// Moves the connection to a new local socket on QUIC (roaming,
    /// phase 5c); none on other transports.
    pub migrator: Option<transport::quic::Migrator>,
}

/// Connects, runs the handshake with the hello and verifies or records
/// the host key.
///
/// # Errors
///
/// Returns the policy's refusals, the transport's and the handshake's
/// errors.
pub fn dial(opts: DialOptions<'_>) -> Result<Client, Error> {
    let scheme = opts.protocol.scheme_name().to_string();
    let address = opts.host.address.as_str();
    let name = if opts.host.transport.is_empty() {
        transport::DEFAULT_NAME
    } else {
        opts.host.transport.as_str()
    };
    let constructor = opts.registry.lookup(name)?;
    let tr = constructor(&opts.host.transport_options())?;

    // The host key policy, before anything is sent.
    let known = match opts.known_hosts {
        Some(k) => k.lookup(address)?,
        None => None,
    };
    if let Some(k) = &known {
        if !k.scheme.eq_ignore_ascii_case(&scheme) {
            return Err(Error::KeyScheme(format!(
                "known_hosts has a {} key for {address}, the protocol uses {scheme}",
                k.scheme
            )));
        }
    } else if opts.known_hosts.is_some()
        && (opts.policy == HostKeyPolicy::Strict
            || (opts.policy == HostKeyPolicy::Ask && opts.confirm.is_none()))
    {
        return Err(Error::HostKeyUnknown {
            address: address.to_string(),
            policy: opts.policy,
        });
    }
    let pinned = known.as_ref().map(|k| k.key.0.clone());

    opts.log
        .debug("dialing", &[("transport", &name), ("address", &address)]);
    let mut conn = tr.dial(address, DIAL_TIMEOUT)?;
    let handshake = Handshake::initiator(
        opts.protocol,
        opts.identity,
        pinned.as_deref(),
        conn.binding(),
    )?;
    let payloads = Hello {
        user: opts.user.to_string(),
    }
    .payloads()
    .map_err(|e| Error::Hello(e.to_string()))?;
    let payloads: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let caps = conn.caps();
    conn.set_timeout(Some(handshake_timeout(caps)))?;
    let session = match noise::run(handshake, &mut conn, &payloads) {
        Ok((session, _)) => session,
        Err(noise::Error::PeerStatic) => {
            conn.close();
            return Err(Error::HostKeyChanged {
                address: address.to_string(),
                pinned: fingerprint(&scheme, pinned.as_deref().unwrap_or_default()),
                source: noise::Error::PeerStatic,
            });
        }
        Err(e) => {
            conn.close();
            return Err(e.into());
        }
    };
    conn.set_timeout(None)?;
    let host_key = session.peer_static.clone();
    let fp = fingerprint(&scheme, &host_key);
    opts.log.debug(
        "handshake complete",
        &[("host_key", &fp), ("protocol", &opts.protocol)],
    );
    let mut host_key_new = false;
    if let (None, Some(store)) = (&known, opts.known_hosts)
        && opts.policy != HostKeyPolicy::None
    {
        if opts.policy == HostKeyPolicy::Ask {
            let confirmed = match opts.confirm {
                Some(confirm) => confirm(address, &scheme, &fp),
                None => Ok(false),
            };
            match confirmed {
                Ok(true) => {}
                Ok(false) => {
                    conn.close();
                    return Err(Error::HostKeyRejected {
                        address: address.to_string(),
                        fingerprint: fp,
                    });
                }
                Err(e) => {
                    conn.close();
                    return Err(e.into());
                }
            }
        }
        if let Err(e) = store.add(KnownHost {
            address: address.to_string(),
            scheme: scheme.clone(),
            key: config::Base64(host_key.clone()),
            comment: String::new(),
        }) {
            conn.close();
            return Err(e);
        }
        host_key_new = true;
        opts.log.info(
            "recorded new host key",
            &[("address", &address), ("fingerprint", &fp)],
        );
    }
    let migrator = conn.migrator();
    let mux = conn.into_mux(session)?;
    Ok(Client {
        mux,
        caps,
        host_key,
        host_key_new,
        migrator,
    })
}

/// What [`accept`] needs.
pub struct AcceptOptions<'a> {
    /// The listener's protocol.
    pub protocol: &'a Protocol,
    /// The server's host key, shared by every handshake.
    pub host_key: &'a Arc<StaticKey>,
    /// Decides whether the client may log in.
    pub authorizer: &'a dyn Authorizer,
    /// Log lines.
    pub log: &'a Logger,
}

/// An authenticated connection from the responder's side.
#[derive(Debug)]
pub struct Server {
    /// The channels.
    pub mux: Mux,
    /// The transport's characteristics.
    pub caps: Caps,
    /// The authorized account.
    pub user: String,
    /// The client's static public key.
    pub client_key: Vec<u8>,
}

/// Runs the responder handshake on an accepted connection, reads the
/// hello and authorizes the client. On any failure the connection is
/// closed without a word, as the spec requires.
///
/// # Errors
///
/// Returns the handshake's errors, [`Error::Hello`] and the authorizer's
/// refusal.
pub fn accept(mut conn: transport::Conn, opts: AcceptOptions<'_>) -> Result<Server, Error> {
    let remote = conn.remote_addr();
    let fail = |conn: &transport::Conn, e: Error| {
        conn.close();
        Err(e)
    };
    let handshake = match Handshake::responder(opts.protocol, share(opts.host_key), conn.binding())
    {
        Ok(h) => h,
        Err(e) => return fail(&conn, e.into()),
    };
    let caps = conn.caps();
    if let Err(e) = conn.set_timeout(Some(handshake_timeout(caps))) {
        return fail(&conn, e.into());
    }
    let (session, payloads) = match noise::run(handshake, &mut conn, &[]) {
        Ok(r) => r,
        Err(e) => return fail(&conn, e.into()),
    };
    if let Err(e) = conn.set_timeout(None) {
        return fail(&conn, e.into());
    }
    let Some(hello) = payloads.get(HELLO_MESSAGE_INDEX) else {
        return fail(&conn, Error::Hello(format!("{} payloads", payloads.len())));
    };
    let hello = match Hello::decode(hello) {
        Ok(h) => h,
        Err(e) => return fail(&conn, Error::Hello(e.to_string())),
    };
    let scheme = opts.protocol.scheme_name();
    let client_key = session.peer_static.clone();
    let fp = fingerprint(scheme, &client_key);
    if let Err(e) = opts.authorizer.authorize(&hello.user, scheme, &client_key) {
        opts.log.warn(
            "refused",
            &[
                ("user", &hello.user),
                ("key", &fp),
                ("remote", &remote),
                ("err", &e),
            ],
        );
        return fail(&conn, e);
    }
    opts.log.info(
        "authenticated",
        &[("user", &hello.user), ("key", &fp), ("remote", &remote)],
    );
    let mux = conn.into_mux(session)?;
    Ok(Server {
        mux,
        caps,
        user: hello.user,
        client_key,
    })
}

/// A handle on a shared static key, for one handshake.
fn share(key: &Arc<StaticKey>) -> StaticKey {
    match key.as_ref() {
        StaticKey::Nike(_) => StaticKey::Nike(Box::new(Shared(Arc::clone(key)))),
        StaticKey::Kem(_) => StaticKey::Kem(Box::new(Shared(Arc::clone(key)))),
    }
}

struct Shared(Arc<StaticKey>);

fn wrong_kind() -> BackendError {
    BackendError::Failed("static key is of the other kind".to_string())
}

impl NikeBackend for Shared {
    fn scheme(&self) -> &str {
        self.0.scheme()
    }

    fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<SecretBytes, BackendError> {
        match self.0.as_ref() {
            StaticKey::Nike(b) => b.shared_secret(peer_public),
            StaticKey::Kem(_) => Err(wrong_kind()),
        }
    }
}

impl KemBackend for Shared {
    fn scheme(&self) -> &str {
        self.0.scheme()
    }

    fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, BackendError> {
        match self.0.as_ref() {
            StaticKey::Kem(b) => b.decapsulate(ciphertext),
            StaticKey::Nike(_) => Err(wrong_kind()),
        }
    }
}

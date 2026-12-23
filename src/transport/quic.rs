//! The default transport: QUIC over UDP, as noiseshell_go's quic-go
//! transport sets it up, so either implementation's client reaches either
//! server.
//!
//! The TLS layer authenticates nothing. QUIC needs TLS 1.3 to exist, so a
//! server mints an ed25519 certificate at start (`transport::cert`) and the
//! client accepts any certificate (it still checks the handshake
//! signature, as Go's `InsecureSkipVerify` does): the Noise handshake that
//! follows on the control stream authenticates both peers by their static
//! keys, and the TLS exporter output ([`EXPORTER_LABEL`], 32 bytes) in the
//! Noise prologue ties that handshake to this QUIC connection. The ALPN is
//! [`ALPN`].
//!
//! Streams: the control stream is the first client-initiated
//! bidirectional stream (QUIC id 0), opened by the client and accepted by
//! the server on first use; the handshake runs on it. Every other stream
//! is one channel, its id the QUIC stream id, which both peers see alike.
//!
//! A connection ends only after its idle timeout ([`DEFAULT_IDLE_TIMEOUT`],
//! a year, unless configured) without a packet from the peer, and
//! keepalives fill the silence of an idle shell, so a session waits
//! through a client's suspend or outage, as mosh's does, for the client to
//! come back through [`Migrator`].
//!
//! quinn is async. Its tokio runtime is confined to this module: one
//! process-wide runtime drives the endpoints, and every blocking call
//! here waits on it from the caller's own thread, so the rest of the crate
//! stays on std threads.

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::fd::OwnedFd;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::Poll;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use secrecy::ExposeSecret;
use tokio::runtime::Runtime;
use tokio::sync::Notify;

use super::{Caps, Conn as TransportConn, Error, Listener, Options, Transport, cert};
use crate::mux::native::{Multiplexed, NativeStream, RecvHalf, SendHalf, Stopper};

/// The private application protocol offered in the TLS handshake.
pub const ALPN: &[u8] = b"noisesh/1";
/// The TLS exporter label whose output is the channel binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-noisesh-binding";
/// The length of the channel binding.
pub const EXPORTER_LENGTH: usize = 32;
/// The RTT hint of a direct QUIC path.
pub const RTT_HINT: Duration = Duration::from_millis(1);
/// The longest a QUIC handshake may take, on the client's dial and on a
/// server's accept, before the Noise handshake gets its own deadline. Go
/// sets quic-go's HandshakeIdleTimeout to the same 30 s (its 5 s default
/// is short when the Noise handshake's megabyte-sized messages follow at
/// once on a loaded host); quinn has no handshake idle timeout, so here it
/// bounds the whole QUIC handshake. A server needs it: without it a
/// handshake that stalls would last the idle timeout, a year.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Keeps NAT bindings alive on idle shells.
pub const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);
/// How long a connection may go without any packet from the peer before
/// it is closed, when [`Options::idle_timeout`] is zero. Keepalives keep
/// it from firing on an idle shell; it fires only when the peer has
/// vanished (a suspended laptop, a lost network), and it is a year so
/// that, as with mosh, the shell waits for the client to come back and
/// roam onto the connection ([`Migrator`]). The effective value is the
/// smaller of the two peers' (RFC 9000 section 10.1), so either side can
/// bound it.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// The largest [`Options::idle_timeout`] accepted, as Go caps it: quic-go
/// overflows its int64 nanosecond deadlines at about 292 years. quinn
/// takes up to 2^62 - 1 milliseconds; a year is far inside both and
/// longer than any outage worth waiting out.
pub const MAX_IDLE_TIMEOUT: Duration = DEFAULT_IDLE_TIMEOUT;
/// How many channels a peer may have open.
pub const MAX_INCOMING_STREAMS: u32 = 1024;
/// The QUIC id of the control stream.
pub const CONTROL_STREAM_ID: u64 = 0;
/// The application error code of a normal close.
const CLOSE_CODE_NORMAL: u32 = 0;
/// The application close reason.
const CLOSE_REASON: &[u8] = b"closed";
/// How long a closing client waits for its close to reach the peer.
const CLOSE_FLUSH: Duration = Duration::from_millis(200);
/// The runtime's worker threads.
const RUNTIME_THREADS: usize = 2;
/// The UDP socket buffer size quic-go asks for.
const UDP_BUFFER_SIZE: usize = 7 << 20;
/// The least buffer size worth asking for.
const UDP_BUFFER_FLOOR: usize = 256 << 10;
/// Finished handshakes waiting for accept.
const ACCEPT_QUEUE: usize = 64;

/// The process-wide runtime that drives every QUIC endpoint.
fn runtime() -> Result<&'static Runtime, Error> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(RUNTIME_THREADS)
                .thread_name("noisesh-quic")
                .enable_time()
                .enable_io()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| Error::Quic(format!("runtime: {e}")))
}

/// Runs `fut` to completion on the runtime, giving up after `timeout`.
fn block_on<T>(
    rt: &Runtime,
    timeout: Option<Duration>,
    fut: impl Future<Output = T>,
) -> io::Result<T> {
    match timeout {
        None => Ok(rt.block_on(fut)),
        Some(t) => rt
            .block_on(async { tokio::time::timeout(t, fut).await })
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quic: timed out")),
    }
}

/// The crypto provider: ring (see `docs/README.md` on the choice). rustls
/// deprecates it for lacking post-quantum key exchange; the TLS layer here
/// protects nothing the Noise layer does not, so that does not matter.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn quic_error(e: impl std::fmt::Display) -> Error {
    Error::Quic(e.to_string())
}

fn transport_config(idle_timeout: Duration) -> quinn::TransportConfig {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(KEEP_ALIVE_PERIOD));
    // In range: Quic::new holds it to MAX_IDLE_TIMEOUT.
    config.max_idle_timeout(quinn::IdleTimeout::try_from(idle_timeout).ok());
    config.max_concurrent_bidi_streams(VarInt::from_u32(MAX_INCOMING_STREAMS));
    config
}

/// Accepts any certificate but checks the TLS 1.3 handshake signature
/// against it, as Go's `InsecureSkipVerify` does.
#[derive(Debug)]
struct AnyCertificate {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The certificate is throwaway and unauthenticated by design; the
        // Noise handshake authenticates the peer.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn client_config(idle_timeout: Duration) -> Result<quinn::ClientConfig, Error> {
    let provider = provider();
    let verifier = Arc::new(AnyCertificate {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(quic_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(quic_error)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config(idle_timeout)));
    Ok(config)
}

fn server_config(idle_timeout: Duration) -> Result<quinn::ServerConfig, Error> {
    let minted = cert::generate().map_err(|_| Error::Quic("certificate: no randomness".into()))?;
    let key = PrivatePkcs8KeyDer::from(minted.key_pkcs8.expose_secret().to_vec());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(quic_error)?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(minted.cert_der)], key.into())
        .map_err(quic_error)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicServerConfig::try_from(tls).map_err(quic_error)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config(idle_timeout)));
    Ok(config)
}

/// A UDP socket bound to `local` whose buffers are raised to
/// [`UDP_BUFFER_SIZE`] (or as close as the kernel allows), as quic-go does:
/// a 1.3 MiB Classic McEliece handshake message overruns default buffers
/// (42 KiB on FreeBSD) and stalls in retransmissions.
fn udp_socket(local: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(local)?;
    for set in [
        rustix::net::sockopt::set_socket_recv_buffer_size,
        rustix::net::sockopt::set_socket_send_buffer_size,
    ] {
        let mut size = UDP_BUFFER_SIZE;
        while size >= UDP_BUFFER_FLOOR && set(&socket, size).is_err() {
            size /= 2;
        }
    }
    Ok(socket)
}

/// An endpoint on a UDP socket bound before, in this process or the
/// broker (a listener's inherited socket).
fn endpoint_on(
    server: Option<quinn::ServerConfig>,
    socket: std::net::UdpSocket,
) -> io::Result<Endpoint> {
    Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// A dialing endpoint on `socket`, so a later migration can tell when a
/// path works and go back to this socket if it does not. Call within the
/// runtime's context.
fn client_endpoint(socket: Arc<Watched>) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Whether `e`, from a send, only says the host has, for now, no route to
/// the peer: the default route deleted and added again on another
/// interface, the routed interface unplugged or its address gone, as a
/// laptop changing networks passes through.
fn no_route(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENETDOWN | libc::EADDRNOTAVAIL)
    )
}

/// A dialed connection's UDP socket. It notes when a datagram first
/// arrives on it, the sign that the path through it works (a migration's
/// probe), and it decides what a failed send means.
///
/// A send that fails is a datagram lost, as mosh's sends are and as
/// quinn-udp's own sockets count every send error but `WouldBlock`, so
/// retransmission or the client's next migration recovers the connection.
/// Go's quic-go ends a connection on a send error, and noiseshell_go
/// counts only the no-route errors ([`no_route`]) as loss; quinn never
/// ends a connection on one, so here any other send error is loss too.
/// Until the socket is [`tolerant`](Watched::tolerate), at the end of the
/// dial's handshake, a no-route error is kept instead, and the dial fails
/// with it at once rather than after [`HANDSHAKE_TIMEOUT`], as Go's dial
/// does.
#[derive(Debug)]
struct Watched {
    io: tokio::net::UdpSocket,
    state: quinn::udp::UdpSocketState,
    heard: AtomicBool,
    arrived: Notify,
    /// A send with no route counts as loss and is not kept.
    tolerant: AtomicBool,
    /// The first no-route send error while not tolerant.
    stranded: Mutex<Option<io::Error>>,
    unreachable: Notify,
    /// An errno every send fails with while set, 0 for none (tests).
    #[cfg(test)]
    fail: std::sync::atomic::AtomicI32,
}

impl Watched {
    /// Wraps a socket for quinn, as quinn's tokio runtime does; a socket
    /// that is to fail its dial on a lost route starts not tolerant. Call
    /// within the runtime's context.
    fn wrap(socket: std::net::UdpSocket, tolerant: bool) -> io::Result<Arc<Watched>> {
        let state = quinn::udp::UdpSocketState::new((&socket).into())?;
        Ok(Arc::new(Watched {
            io: tokio::net::UdpSocket::from_std(socket)?,
            state,
            heard: AtomicBool::new(false),
            arrived: Notify::new(),
            tolerant: AtomicBool::new(tolerant),
            stranded: Mutex::new(None),
            unreachable: Notify::new(),
            #[cfg(test)]
            fail: std::sync::atomic::AtomicI32::new(tests::NEXT_FAIL.with(std::cell::Cell::get)),
        }))
    }

    /// Counts a lost route as loss from now on: the handshake is done, and
    /// a lost route is a gap to wait out, not a host this client cannot
    /// reach.
    fn tolerate(&self) {
        self.tolerant.store(true, Ordering::Release);
    }

    /// Waits until a datagram has arrived.
    async fn heard(&self) {
        loop {
            let arrived = self.arrived.notified();
            if self.heard.load(Ordering::Acquire) {
                return;
            }
            arrived.await;
        }
    }

    /// Waits until a send has failed for want of a route while not
    /// tolerant, and returns that error.
    async fn stranded(&self) -> io::Error {
        loop {
            let unreachable = self.unreachable.notified();
            if let Some(e) = self
                .stranded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return e;
            }
            unreachable.await;
        }
    }

    fn send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        #[cfg(test)]
        {
            let errno = self.fail.load(Ordering::Acquire);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
        }
        self.state.try_send((&self.io).into(), transmit)
    }

    /// What quinn is told of a send that came to `sent`: only
    /// `WouldBlock` is an error; a send with no route is kept for the dial
    /// while not tolerant, and otherwise, like every other failure, is a
    /// datagram lost on the way.
    fn sent(&self, sent: io::Result<()>) -> io::Result<()> {
        match sent {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) if no_route(&e) && !self.tolerant.load(Ordering::Acquire) => {
                let mut stranded = self.stranded.lock().unwrap_or_else(PoisonError::into_inner);
                if stranded.is_none() {
                    *stranded = Some(e);
                }
                drop(stranded);
                self.unreachable.notify_waiters();
                Ok(())
            }
            Ok(()) | Err(_) => Ok(()),
        }
    }
}

impl quinn::AsyncUdpSocket for Watched {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable {
            socket: self,
            ready: None,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.sent(
            self.io
                .try_io(tokio::io::Interest::WRITABLE, || self.send(transmit)),
        )
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // As quinn's tokio socket: a failed receive is retried.
        loop {
            std::task::ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(n) = self.io.try_io(tokio::io::Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            }) {
                if n > 0 && !self.heard.swap(true, Ordering::AcqRel) {
                    self.arrived.notify_waiters();
                }
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

/// The writable future quinn polls before a send on a [`Watched`].
struct Writable {
    socket: Arc<Watched>,
    ready: Option<std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl std::fmt::Debug for Writable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl quinn::UdpPoller for Writable {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let ready = this.ready.get_or_insert_with(|| {
            let socket = Arc::clone(&this.socket);
            Box::pin(async move { socket.io.writable().await })
        });
        let polled = ready.as_mut().poll(cx);
        if polled.is_ready() {
            this.ready = None;
        }
        polled
    }
}

/// One address for `address`, as Go's `net.ResolveUDPAddr` picks it: the
/// first IPv6 one for a bracketed literal, otherwise the first IPv4 one,
/// and the first of any kind if none is of that kind; so `localhost` is
/// 127.0.0.1 even where it resolves to ::1 first.
fn resolve(address: &str) -> Result<SocketAddr, Error> {
    let want6 = address.contains('[');
    let addrs: Vec<SocketAddr> = address.to_socket_addrs()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv6() == want6)
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| Error::Address(format!("quic: {address}: no addresses")))
}

/// The registered constructor. [`Options::idle_timeout`], when not zero,
/// replaces [`DEFAULT_IDLE_TIMEOUT`]; the other options are unused.
///
/// # Errors
///
/// [`Error::Quic`] for an idle timeout above [`MAX_IDLE_TIMEOUT`];
/// fails if the runtime cannot start.
pub fn new(options: &Options) -> Result<Box<dyn Transport>, Error> {
    Ok(Box::new(Quic::new(options)?))
}

/// Dials and listens over QUIC.
#[derive(Debug, Clone, Copy)]
pub struct Quic {
    /// The local `max_idle_timeout` of every connection.
    idle_timeout: Duration,
}

impl Default for Quic {
    fn default() -> Quic {
        Quic {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

impl Quic {
    /// The transport with `options`' idle timeout (see [`new`]).
    ///
    /// # Errors
    ///
    /// As [`new`].
    pub fn new(options: &Options) -> Result<Quic, Error> {
        let idle_timeout = match options.idle_timeout {
            Duration::ZERO => DEFAULT_IDLE_TIMEOUT,
            d if d > MAX_IDLE_TIMEOUT => {
                return Err(Error::Quic(format!(
                    "idle timeout out of range: {} (want more than 0 and at most {})",
                    crate::config::Duration(d),
                    crate::config::Duration(MAX_IDLE_TIMEOUT)
                )));
            }
            d => d,
        };
        runtime()?;
        Ok(Quic { idle_timeout })
    }

    /// The local `max_idle_timeout` of every connection.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Connects to `remote` from `socket`, which the connection takes
    /// over, within `timeout` and [`HANDSHAKE_TIMEOUT`]. A send with no
    /// route to the server during the handshake fails the dial at once
    /// with that error; from the end of the handshake such a send counts
    /// as loss.
    fn dial_from(
        &self,
        socket: std::net::UdpSocket,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<Conn, Error> {
        let rt = runtime()?;
        let config = client_config(self.idle_timeout)?;
        let (endpoint, socket, connecting) = {
            // quinn spawns its drivers on the runtime it finds in context.
            let _context = rt.enter();
            let socket = Watched::wrap(socket, false)?;
            let endpoint = client_endpoint(Arc::clone(&socket))?;
            let connecting = endpoint
                .connect_with(config, remote, &remote.ip().to_string())
                .map_err(quic_error)?;
            (endpoint, socket, connecting)
        };
        let stranded = Arc::clone(&socket);
        let handshake = block_on(rt, Some(timeout.min(HANDSHAKE_TIMEOUT)), async move {
            let mut connecting = pin!(connecting);
            let mut stranded = pin!(stranded.stranded());
            std::future::poll_fn(|cx| {
                if let Poll::Ready(r) = connecting.as_mut().poll(cx) {
                    return Poll::Ready(r.map_err(quic_error));
                }
                if let Poll::Ready(e) = stranded.as_mut().poll(cx) {
                    return Poll::Ready(Err(Error::Io(e)));
                }
                Poll::Pending
            })
            .await
        });
        let connection = match handshake {
            Ok(Ok(connection)) => connection,
            Ok(Err(e)) => {
                endpoint.close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
                return Err(e);
            }
            Err(e) => {
                endpoint.close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
                return Err(e.into());
            }
        };
        socket.tolerate();
        let mut conn = Conn::new(rt, connection, Some(endpoint.clone()), true)?;
        conn.roaming = Some(Arc::new(Roaming {
            rt,
            endpoint,
            connection: conn.connection.clone(),
            socket: Mutex::new(socket),
            closed: AtomicBool::new(false),
        }));
        Ok(conn)
    }
}

impl Transport for Quic {
    /// `address` is `host:port`. Each dial has its own UDP socket and
    /// endpoint, so the connection can move to another socket (roaming,
    /// [`Migrator`]).
    fn dial(&self, address: &str, timeout: Duration) -> Result<TransportConn, Error> {
        let remote = resolve(address)?;
        let socket = udp_socket(unspecified_for(remote))?;
        let conn = self.dial_from(socket, remote, timeout)?;
        Ok(TransportConn::Quic(Box::new(conn)))
    }

    /// `address` is `host:port`; port 0 picks a free one.
    fn listen(&self, address: &str) -> Result<Box<dyn Listener>, Error> {
        self.listen_fd(udp_socket(resolve(address)?)?.into())
    }

    /// A UDP socket bound to `address`, its buffers raised.
    fn bind(&self, address: &str) -> Result<Option<OwnedFd>, Error> {
        Ok(Some(udp_socket(resolve(address)?)?.into()))
    }

    /// QUIC on a bound UDP socket, from [`Transport::bind`] in this
    /// process or another.
    fn listen_fd(&self, socket: OwnedFd) -> Result<Box<dyn Listener>, Error> {
        let datagram = rustix::net::sockopt::socket_type(&socket)
            .is_ok_and(|t| t == rustix::net::SocketType::DGRAM);
        if !datagram {
            return Err(Error::Address(
                "quic: descriptor is not a UDP socket".into(),
            ));
        }
        let rt = runtime()?;
        let config = server_config(self.idle_timeout)?;
        let endpoint = {
            let _context = rt.enter();
            endpoint_on(Some(config), std::net::UdpSocket::from(socket))?
        };
        // Handshakes complete concurrently, as quic-go's do; accept takes
        // the finished ones in order. A failed QUIC handshake is the peer's
        // problem, and one that has not finished in HANDSHAKE_TIMEOUT is
        // dropped, which closes it.
        let (ready, connections) = tokio::sync::mpsc::channel(ACCEPT_QUEUE);
        let accepting = endpoint.clone();
        rt.spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let ready = ready.clone();
                tokio::spawn(async move {
                    if let Ok(connecting) = incoming.accept()
                        && let Ok(Ok(connection)) =
                            tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await
                    {
                        let _ = ready.send(connection).await;
                    }
                });
            }
        });
        Ok(Box::new(QuicListener {
            rt,
            endpoint,
            connections: tokio::sync::Mutex::new(connections),
        }))
    }
}

struct QuicListener {
    rt: &'static Runtime,
    endpoint: Endpoint,
    connections: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<quinn::Connection>>,
}

impl Listener for QuicListener {
    fn accept(&self) -> Result<TransportConn, Error> {
        loop {
            let next = self
                .rt
                .block_on(async { self.connections.lock().await.recv().await });
            let Some(connection) = next else {
                return Err(super::listener_closed());
            };
            match Conn::new(self.rt, connection, None, false) {
                Ok(conn) => return Ok(TransportConn::Quic(Box::new(conn))),
                Err(Error::NoBinding(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn addr(&self) -> String {
        self.endpoint
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    }

    fn close(&self) {
        self.endpoint
            .close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// The channel binding: the TLS exporter output, which must exist, be 32
/// bytes and not be all zero; the handshake must not run unbound.
fn export_binding(connection: &quinn::Connection) -> Result<Vec<u8>, Error> {
    let label = String::from_utf8_lossy(EXPORTER_LABEL);
    let mut binding = vec![0u8; EXPORTER_LENGTH];
    connection
        .export_keying_material(&mut binding, EXPORTER_LABEL, &[])
        .map_err(|e| Error::NoBinding(format!("exporter {label:?}: {e:?}")))?;
    if binding.iter().all(|b| *b == 0) {
        return Err(Error::NoBinding(format!(
            "exporter {label:?} output is all zero"
        )));
    }
    Ok(binding)
}

/// The raw QUIC stream id.
fn stream_id(id: quinn::StreamId) -> u64 {
    VarInt::from(id).into_inner()
}

/// One QUIC connection: the control stream as a byte stream for the
/// handshake, and native streams for the channels.
pub struct Conn {
    rt: &'static Runtime,
    connection: quinn::Connection,
    /// The dialed connection's own endpoint; none when accepted.
    endpoint: Option<Endpoint>,
    client: bool,
    binding: Vec<u8>,
    control: Mutex<Control>,
    timeout: Mutex<Option<Duration>>,
    /// A dialed connection's socket and the means to move it.
    roaming: Option<Arc<Roaming>>,
}

/// What a dialed connection needs to move to a new socket.
struct Roaming {
    rt: &'static Runtime,
    endpoint: Endpoint,
    connection: quinn::Connection,
    /// The socket the connection sends from now; held while a
    /// migration waits, so migrations do not overlap.
    socket: Mutex<Arc<Watched>>,
    /// The connection was closed: no migration starts or keeps a socket.
    closed: AtomicBool,
}

/// Moves a dialed QUIC connection to a new local UDP socket (phase 5c,
/// spec 4.2 roaming); clone it to keep it after the connection went into
/// a multiplexer.
#[derive(Clone)]
pub struct Migrator(Arc<Roaming>);

impl std::fmt::Debug for Migrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Migrator")
            .field("local", &self.local_addr())
            .finish_non_exhaustive()
    }
}

/// The unspecified address of `remote`'s family, port 0.
fn unspecified_for(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    }
}

impl Migrator {
    /// Moves the connection onto a new UDP socket bound to `local` (none
    /// binds the unspecified address of the peer's family on a fresh
    /// port), as Go's `Conn.Migrate` does with quic-go's AddPath, Probe
    /// and Switch. quinn switches the connection to the socket at once
    /// (with a fresh connection id, and a ping); the server validates the
    /// new path and the streams carry on. The migration is done when a
    /// packet arrives on the new socket; if none does within `timeout`,
    /// the connection goes back to the socket it had. A fresh socket also
    /// follows the host's current routes, which is how a client that
    /// changed networks gets onto the new one. A migration that fails
    /// leaves the connection as it was, so a client roaming through an
    /// outage of hours can try again every few seconds.
    ///
    /// # Errors
    ///
    /// The socket's errors, a timeout, or the connection closed.
    pub fn migrate(&self, local: Option<SocketAddr>, timeout: Duration) -> io::Result<()> {
        let r = &self.0;
        let closed = || io::Error::new(io::ErrorKind::NotConnected, "quic: connection closed");
        let mut current = r.socket.lock().unwrap_or_else(PoisonError::into_inner);
        if r.closed.load(Ordering::Acquire) {
            return Err(closed());
        }
        let local = local.unwrap_or_else(|| unspecified_for(r.connection.remote_address()));
        let socket = {
            let _context = r.rt.enter();
            Watched::wrap(udp_socket(local)?, true)?
        };
        r.endpoint
            .rebind_abstract(Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>)?;
        let connection = r.connection.clone();
        let probe = Arc::clone(&socket);
        let waited = block_on(r.rt, Some(timeout), async move {
            let mut heard = pin!(probe.heard());
            let mut closed = pin!(connection.closed());
            std::future::poll_fn(|cx| {
                if heard.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(true);
                }
                if closed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                Poll::Pending
            })
            .await
        });
        let back = |current: &Arc<Watched>| {
            let _ = r
                .endpoint
                .rebind_abstract(Arc::clone(current) as Arc<dyn quinn::AsyncUdpSocket>);
        };
        match waited {
            Ok(true) if !r.closed.load(Ordering::Acquire) => {
                *current = socket;
                Ok(())
            }
            Ok(_) => Err(closed()),
            Err(e) => {
                back(&current);
                Err(e)
            }
        }
    }

    /// The address the connection sends from now.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.0.endpoint.local_addr().ok()
    }
}

#[derive(Default)]
struct Control {
    opened: bool,
    send: Option<QuicSend>,
    recv: Option<QuicRecv>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("quic::Conn")
            .field("remote", &self.connection.remote_address())
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl Conn {
    fn new(
        rt: &'static Runtime,
        connection: quinn::Connection,
        endpoint: Option<Endpoint>,
        client: bool,
    ) -> Result<Conn, Error> {
        let binding = match export_binding(&connection) {
            Ok(b) => b,
            Err(e) => {
                connection.close(
                    VarInt::from_u32(CLOSE_CODE_NORMAL),
                    e.to_string().as_bytes(),
                );
                return Err(e);
            }
        };
        Ok(Conn {
            rt,
            connection,
            endpoint,
            client,
            binding,
            control: Mutex::new(Control::default()),
            timeout: Mutex::new(None),
            roaming: None,
        })
    }

    /// The transport's characteristics.
    #[must_use]
    pub fn caps(&self) -> Caps {
        Caps {
            rtt_hint: RTT_HINT,
            record_size_hint: 0,
        }
    }

    /// The TLS exporter output.
    #[must_use]
    pub fn binding(&self) -> &[u8] {
        &self.binding
    }

    /// The handle that moves a dialed connection to a new socket (phase
    /// 5c); none for an accepted one: only a client migrates (RFC 9000
    /// section 9).
    #[must_use]
    pub fn migrator(&self) -> Option<Migrator> {
        self.roaming.as_ref().map(|r| Migrator(Arc::clone(r)))
    }

    /// The peer's UDP address.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        self.connection.remote_address().to_string()
    }

    /// Why the connection has ended, if it has: the peer's close, or
    /// "timed out" after the idle timeout.
    #[must_use]
    pub fn close_reason(&self) -> Option<String> {
        self.connection.close_reason().map(|e| e.to_string())
    }

    /// Bounds reads and writes on the control stream (and opening it).
    pub fn set_timeout(&self, timeout: Option<Duration>) {
        *self.timeout.lock().unwrap_or_else(PoisonError::into_inner) = timeout;
    }

    fn timeout(&self) -> Option<Duration> {
        *self.timeout.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the connection and, for a dialed one, its endpoint, after a
    /// short wait for the close to leave.
    pub fn close(&self) {
        if let Some(r) = &self.roaming {
            r.closed.store(true, Ordering::Release);
        }
        self.connection
            .close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
        if let Some(endpoint) = &self.endpoint {
            let _ = block_on(self.rt, Some(CLOSE_FLUSH), endpoint.wait_idle());
            endpoint.close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
        }
    }

    /// Opens (client) or accepts (server) the control stream, once.
    fn ensure_control(&self) -> io::Result<std::sync::MutexGuard<'_, Control>> {
        let mut control = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        if control.opened {
            return Ok(control);
        }
        let timeout = self.timeout();
        let (send, recv) = if self.client {
            block_on(self.rt, timeout, self.connection.open_bi())?
        } else {
            block_on(self.rt, timeout, self.connection.accept_bi())?
        }
        .map_err(io::Error::other)?;
        let id = stream_id(send.id());
        if id != CONTROL_STREAM_ID {
            return Err(io::Error::other(format!(
                "quic: first stream has id {id}, want {CONTROL_STREAM_ID}"
            )));
        }
        control.opened = true;
        control.send = Some(QuicSend::new(self.rt, send));
        control.recv = Some(QuicRecv::new(self.rt, recv));
        Ok(control)
    }

    fn halves(&self, send: quinn::SendStream, recv: quinn::RecvStream) -> NativeStream {
        NativeStream {
            id: stream_id(send.id()),
            send: Box::new(QuicSend::new(self.rt, send)),
            recv: Box::new(QuicRecv::new(self.rt, recv)),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.close();
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = self.timeout();
        let mut control = self.ensure_control()?;
        let recv = control
            .recv
            .as_mut()
            .ok_or_else(|| io::Error::other("quic: control stream taken"))?;
        recv.read_timeout(buf, timeout)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self.timeout();
        let mut control = self.ensure_control()?;
        let send = control
            .send
            .as_mut()
            .ok_or_else(|| io::Error::other("quic: control stream taken"))?;
        send.write_timeout(buf, timeout)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Multiplexed for Conn {
    fn take_control(&self) -> io::Result<(Box<dyn SendHalf>, Box<dyn RecvHalf>)> {
        let mut control = self.ensure_control()?;
        match (control.send.take(), control.recv.take()) {
            (Some(send), Some(recv)) => Ok((Box::new(send), Box::new(recv))),
            _ => Err(io::Error::other("quic: control stream already taken")),
        }
    }

    fn open_stream(&self, timeout: Duration) -> io::Result<NativeStream> {
        drop(self.ensure_control()?);
        let (send, recv) = block_on(self.rt, Some(timeout), self.connection.open_bi())?
            .map_err(io::Error::other)?;
        Ok(self.halves(send, recv))
    }

    fn accept_stream(&self) -> io::Result<NativeStream> {
        drop(self.ensure_control()?);
        let (send, recv) =
            block_on(self.rt, None, self.connection.accept_bi())?.map_err(io::Error::other)?;
        Ok(self.halves(send, recv))
    }

    fn close(&self) {
        Conn::close(self);
    }

    fn caps(&self) -> Caps {
        Conn::caps(self)
    }
}

/// The sending half of a QUIC stream.
struct QuicSend {
    rt: &'static Runtime,
    stream: quinn::SendStream,
}

impl QuicSend {
    fn new(rt: &'static Runtime, stream: quinn::SendStream) -> QuicSend {
        QuicSend { rt, stream }
    }

    fn write_timeout(&mut self, buf: &[u8], timeout: Option<Duration>) -> io::Result<()> {
        block_on(self.rt, timeout, self.stream.write_all(buf))?.map_err(io::Error::other)
    }
}

impl Write for QuicSend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_timeout(buf, None)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SendHalf for QuicSend {
    fn finish(&mut self) {
        let _ = self.stream.finish();
    }
}

/// The receiving half of a QUIC stream, with a stopper that ends a blocked
/// read from another thread.
struct QuicRecv {
    rt: &'static Runtime,
    stream: quinn::RecvStream,
    stop: Arc<Stop>,
}

#[derive(Default)]
struct Stop {
    stopped: AtomicBool,
    notify: Notify,
}

impl QuicRecv {
    fn new(rt: &'static Runtime, stream: quinn::RecvStream) -> QuicRecv {
        QuicRecv {
            rt,
            stream,
            stop: Arc::new(Stop::default()),
        }
    }

    fn stopped(&mut self) -> io::Error {
        let _ = self.stream.stop(VarInt::from_u32(CLOSE_CODE_NORMAL));
        io::Error::new(io::ErrorKind::ConnectionAborted, "quic: stream stopped")
    }

    fn read_timeout(&mut self, buf: &mut [u8], timeout: Option<Duration>) -> io::Result<usize> {
        if self.stop.stopped.load(Ordering::Acquire) {
            return Err(self.stopped());
        }
        let stop = Arc::clone(&self.stop);
        let stream = &mut self.stream;
        let result = block_on(self.rt, timeout, async move {
            let mut read = pin!(stream.read(buf));
            let mut notified = pin!(stop.notify.notified());
            std::future::poll_fn(|cx| {
                if let Poll::Ready(r) = read.as_mut().poll(cx) {
                    return Poll::Ready(Some(r));
                }
                if stop.stopped.load(Ordering::Acquire) || notified.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await
        })?;
        match result {
            Some(Ok(Some(n))) => Ok(n),
            Some(Ok(None)) => Ok(0),
            Some(Err(e)) => Err(io::Error::other(e)),
            None => Err(self.stopped()),
        }
    }
}

impl Read for QuicRecv {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_timeout(buf, None)
    }
}

impl RecvHalf for QuicRecv {
    fn stopper(&self) -> Stopper {
        let stop = Arc::clone(&self.stop);
        Arc::new(move || {
            stop.stopped.store(true, Ordering::Release);
            stop.notify.notify_waiters();
            stop.notify.notify_one();
        })
    }
}

/// noiseshell_go's `transport/quic/socket_test.go`: sends with no route.
#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::thread;

    use super::*;

    thread_local! {
        /// The errno a socket wrapped on this thread fails every send
        /// with, 0 for none.
        pub(super) static NEXT_FAIL: Cell<i32> = const { Cell::new(0) };
    }

    const WAIT: Duration = Duration::from_secs(10);

    fn loopback() -> SocketAddr {
        ([127, 0, 0, 1], 0).into()
    }

    /// A listener (leaked: closing it closes its connections) and its
    /// address.
    fn listener() -> (&'static dyn Listener, SocketAddr) {
        let quic = Quic::new(&Options::default()).unwrap();
        let l: &'static dyn Listener = Box::leak(quic.listen("127.0.0.1:0").unwrap());
        let addr = l.addr().parse().unwrap();
        (l, addr)
    }

    fn quic_conn(conn: TransportConn) -> Box<Conn> {
        match conn {
            TransportConn::Quic(q) => q,
            _ => panic!("not a quic connection"),
        }
    }

    fn echo_once(c: &mut Conn, s: &mut Conn, msg: &[u8]) {
        c.set_timeout(Some(WAIT));
        s.set_timeout(Some(WAIT));
        c.write_all(msg).unwrap();
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, msg);
        s.write_all(msg).unwrap();
        c.read_exact(&mut got).unwrap();
        assert_eq!(got, msg);
    }

    /// The client's socket now.
    fn socket(c: &Conn) -> Arc<Watched> {
        let roaming = c.roaming.as_ref().unwrap();
        Arc::clone(&roaming.socket.lock().unwrap())
    }

    /// A client whose route to the server goes away (every send on its
    /// socket fails with EHOSTUNREACH) keeps its connection, and once a
    /// route is back a migration onto a fresh socket carries the streams
    /// on, the old socket never sending again.
    #[test]
    fn no_route_is_loss() {
        let (l, addr) = listener();
        let (c, s) = thread::scope(|scope| {
            let s = scope.spawn(|| l.accept().unwrap());
            let quic = Quic::new(&Options::default()).unwrap();
            let c = quic.dial_from(udp_socket(loopback()).unwrap(), addr, WAIT);
            (c.unwrap(), quic_conn(s.join().unwrap()))
        });
        let (mut c, mut s) = (c, s);
        echo_once(&mut c, &mut s, b"before");

        socket(&c).fail.store(libc::EHOSTUNREACH, Ordering::Release);
        c.write_all(b"lost").expect("client write with no route");
        // Retransmissions of the write fail too.
        thread::sleep(Duration::from_secs(1));
        assert_eq!(c.close_reason(), None, "ended by a send with no route");

        let migrator = c.migrator().unwrap();
        let start = std::time::Instant::now();
        while let Err(e) = migrator.migrate(Some(loopback()), Duration::from_secs(1)) {
            assert!(
                start.elapsed() < WAIT,
                "migrating once a route is back: {e}"
            );
        }
        let mut got = [0u8; 4];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"lost", "the write made with no route");
        echo_once(&mut c, &mut s, b"after");
    }

    /// A tolerant socket counts the sends that fail for want of a route
    /// as made; before it is tolerant it keeps the first of them for the
    /// dial. Every other error is a datagram lost, as quinn-udp counts it.
    #[test]
    fn send_errors() {
        let rt = runtime().unwrap();
        let _context = rt.enter();
        for tolerant in [true, false] {
            for (errno, no_route) in [
                (libc::EHOSTUNREACH, true),
                (libc::ENETUNREACH, true),
                (libc::ENETDOWN, true),
                (libc::EADDRNOTAVAIL, true),
                (libc::EMSGSIZE, false),
                (libc::EACCES, false),
                (libc::EBADF, false),
            ] {
                let socket = Watched::wrap(udp_socket(loopback()).unwrap(), tolerant).unwrap();
                let sent = socket.sent(Err(io::Error::from_raw_os_error(errno)));
                assert!(sent.is_ok(), "tolerant {tolerant}, errno {errno}: {sent:?}");
                let kept = socket.stranded.lock().unwrap().take();
                assert_eq!(
                    kept.and_then(|e| e.raw_os_error()),
                    (!tolerant && no_route).then_some(errno),
                    "tolerant {tolerant}, errno {errno}"
                );
            }
            let socket = Watched::wrap(udp_socket(loopback()).unwrap(), tolerant).unwrap();
            assert!(socket.sent(Ok(())).is_ok());
            let blocked = socket.sent(Err(io::ErrorKind::WouldBlock.into()));
            assert_eq!(blocked.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
    }

    /// A client with no route to the server at all fails its dial with
    /// the send error, at once; it does not wait out the handshake
    /// timeout.
    #[test]
    fn dial_no_route_fails_fast() {
        let (_l, addr) = listener();
        let quic = Quic::new(&Options::default()).unwrap();
        NEXT_FAIL.with(|f| f.set(libc::EHOSTUNREACH));
        let start = std::time::Instant::now();
        let dialed = quic.dial_from(udp_socket(loopback()).unwrap(), addr, HANDSHAKE_TIMEOUT);
        NEXT_FAIL.with(|f| f.set(0));
        let elapsed = start.elapsed();
        let Err(e) = dialed else {
            panic!("dial succeeded with no route");
        };
        assert!(
            elapsed < HANDSHAKE_TIMEOUT / 2,
            "dial with no route failed after {elapsed:?}: {e}"
        );
        let want = io::Error::from_raw_os_error(libc::EHOSTUNREACH).to_string();
        assert!(e.to_string().contains(&want), "{e}, want the send error");
    }
}

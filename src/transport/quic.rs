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
//! quinn is async. Its tokio runtime is confined to this module: one
//! process-wide runtime drives the endpoints, and every blocking call
//! here waits on it from the caller's own thread, so the rest of the crate
//! stays on std threads.

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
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
/// The longest a QUIC handshake may take, as quic-go bounds its
/// handshake (HandshakeIdleTimeout, 5 s idle) before the Noise handshake
/// gets its own deadline.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keeps NAT bindings alive on idle shells.
pub const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);
/// How long without any packet before the connection is dead.
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60);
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

fn transport_config() -> quinn::TransportConfig {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(KEEP_ALIVE_PERIOD));
    config.max_idle_timeout(quinn::IdleTimeout::try_from(MAX_IDLE_TIMEOUT).ok());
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

fn client_config() -> Result<quinn::ClientConfig, Error> {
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
    config.transport_config(Arc::new(transport_config()));
    Ok(config)
}

fn server_config() -> Result<quinn::ServerConfig, Error> {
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
    config.transport_config(Arc::new(transport_config()));
    Ok(config)
}

/// An endpoint on a UDP socket of its own whose buffers are raised to
/// [`UDP_BUFFER_SIZE`] (or as close as the kernel allows), as quic-go does:
/// a 1.3 MiB Classic McEliece handshake message overruns default buffers
/// (42 KiB on FreeBSD) and stalls in retransmissions.
fn endpoint(server: Option<quinn::ServerConfig>, local: SocketAddr) -> io::Result<Endpoint> {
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
    Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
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

/// The registered constructor; the options are unused.
///
/// # Errors
///
/// Fails if the runtime cannot start.
pub fn new(_options: &Options) -> Result<Box<dyn Transport>, Error> {
    runtime()?;
    Ok(Box::new(Quic))
}

/// Dials and listens over QUIC.
#[derive(Debug, Clone, Copy, Default)]
pub struct Quic;

impl Transport for Quic {
    /// `address` is `host:port`. Each dial has its own UDP socket and
    /// endpoint, so phase 5 can add paths for roaming.
    fn dial(&self, address: &str, timeout: Duration) -> Result<TransportConn, Error> {
        let rt = runtime()?;
        let remote = resolve(address)?;
        let local: SocketAddr = if remote.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let config = client_config()?;
        let (endpoint, connecting) = {
            // quinn spawns its drivers on the runtime it finds in context.
            let _context = rt.enter();
            let endpoint = endpoint(None, local)?;
            let connecting = endpoint
                .connect_with(config, remote, &remote.ip().to_string())
                .map_err(quic_error)?;
            (endpoint, connecting)
        };
        let connection =
            block_on(rt, Some(timeout.min(HANDSHAKE_TIMEOUT)), connecting)?.map_err(|e| {
                endpoint.close(VarInt::from_u32(CLOSE_CODE_NORMAL), CLOSE_REASON);
                quic_error(e)
            })?;
        let conn = Conn::new(rt, connection, Some(endpoint), true)?;
        Ok(TransportConn::Quic(Box::new(conn)))
    }

    /// `address` is `host:port`; port 0 picks a free one.
    fn listen(&self, address: &str) -> Result<Box<dyn Listener>, Error> {
        let rt = runtime()?;
        let local = resolve(address)?;
        let config = server_config()?;
        let endpoint = {
            let _context = rt.enter();
            endpoint(Some(config), local)?
        };
        // Handshakes complete concurrently, as quic-go's do; accept takes
        // the finished ones in order. A failed QUIC handshake is the peer's
        // problem.
        let (ready, connections) = tokio::sync::mpsc::channel(ACCEPT_QUEUE);
        let accepting = endpoint.clone();
        rt.spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let ready = ready.clone();
                tokio::spawn(async move {
                    if let Ok(connecting) = incoming.accept()
                        && let Ok(connection) = connecting.await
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

    /// The peer's UDP address.
    #[must_use]
    pub fn remote_addr(&self) -> String {
        self.connection.remote_address().to_string()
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

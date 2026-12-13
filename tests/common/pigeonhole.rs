//! The pigeonhole transport over the service framework's in-memory
//! network: two voucher routers and a service directory
//! (`pigeonservice::testkit::world`), a noiseshd-side service and
//! noisesh-side clients on it.

use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use noisesh::mux::Mux;
use noisesh::noise::{self, Handshake};
use noisesh::transport::Conn as TransportConn;
use noisesh::transport::pigeonhole::{Conn, Ctx, Listener, Transport, parse_address};
use pigeonhole_protocols::pigeonservice::testkit;
use pigeonhole_protocols::transport::sim::World;

/// How often a reader polls the in-memory network.
pub const POLL: Duration = testkit::POLL;
/// The RTT hint of connections on it: it answers at once.
pub const RTT: Duration = Duration::from_millis(20);
/// How long a test step may take.
pub const WAIT: Duration = Duration::from_secs(30);

/// A network with two routers and a directory.
#[must_use]
pub fn world() -> World {
    testkit::world()
}

/// A transport on `net`; a listener keeps its service under `dir`.
pub fn transport(net: &World, dir: &Path) -> Transport<World> {
    let t = Transport::with_backend(Arc::new(net.clone()), Some(dir.to_path_buf()), POLL);
    t.set_rtt_hint(RTT);
    t
}

/// Waits until the directory lists the listener's service with both
/// routers, so that clients can reach it.
pub fn wait_listed(net: &World, listener: &Listener) {
    let id = parse_address(&listener.address()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(testkit::lookup_linked(net, id, 2));
}

/// A service on `net` with its state in `dir`, listed in the directory.
pub fn listen(net: &World, dir: &Path) -> (Transport<World>, Listener) {
    let server = transport(net, dir);
    let listener = server.listen_label("").unwrap();
    wait_listed(net, &listener);
    (server, listener)
}

/// A context that gives up after [`WAIT`].
#[must_use]
pub fn ctx() -> Ctx {
    Ctx::background().with_timeout(WAIT)
}

/// Two muxes over a pigeonhole connection on a network of their own:
/// the client dials the service by its ID, through the directory and a
/// router. The service, its state and the network are leaked: closing the
/// listener would end its sessions.
pub fn pigeonhole_pair() -> (Mux, Mux) {
    let net = world();
    let dir: &'static tempfile::TempDir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let (server, listener) = listen(&net, &dir.path().join("server"));
    let client = transport(&net, &dir.path().join("client"));
    let address = listener.address();
    Box::leak(Box::new(server));
    let client_conn = client.dial_ctx(&ctx(), &address).unwrap();
    Box::leak(Box::new(client));
    let muxes = muxes(client_conn, &listener);
    Box::leak(Box::new(listener));
    muxes
}

/// Runs an XX handshake over a dialed connection and the one the listener
/// accepts for it, and starts a mux on each: the client's first.
pub fn muxes(client_conn: Conn, listener: &Listener) -> (Mux, Mux) {
    // The service learns of the connection from the client's first box,
    // the handshake's.
    let protocol = super::protocol("Noise_XX_x25519_ChaChaPoly_BLAKE2b");
    let (ka, kb) = (super::static_key(&protocol), super::static_key(&protocol));
    let pa = protocol.clone();
    let initiator = thread::spawn(move || {
        let mut a = TransportConn::Pigeonhole(client_conn);
        let h = Handshake::initiator(&pa, ka, None, &[]).unwrap();
        let session = noise::run(h, &mut a, &[]).unwrap().0;
        a.into_mux(session).unwrap()
    });
    let mut b = TransportConn::Pigeonhole(listener.accept_conn().unwrap());
    let h = Handshake::responder(&protocol, kb, &[]).unwrap();
    let session = noise::run(h, &mut b, &[]).unwrap().0;
    (initiator.join().unwrap(), b.into_mux(session).unwrap())
}

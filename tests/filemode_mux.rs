//! File mode through the in-band multiplexer after a real XX handshake:
//! the pipelined writes exceed the credit window and travel in batched
//! records. Mirrors `filemode/mux_test.go`.

mod common;

use std::fs;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use common::filemode::comps;
use noisesh::channel::TYPE_FILE;
use noisesh::filemode::{Cancel, Client, Options, serve};
use noisesh::mux::inband::Mux;
use noisesh::noise::{self, Handshake};

const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
const WAIT: Duration = Duration::from_secs(30);

fn mux_pair() -> (Mux, Mux) {
    let protocol = common::protocol(XX);
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let responder = Handshake::responder(&protocol, common::static_key(&protocol), &[]).unwrap();
    let responder = thread::spawn(move || (noise::run(responder, &mut b, &[]).unwrap().0, b));
    let initiator =
        Handshake::initiator(&protocol, common::static_key(&protocol), None, &[]).unwrap();
    let a_session = noise::run(initiator, &mut a, &[]).unwrap().0;
    let (b_session, b) = responder.join().unwrap();
    (
        Mux::new(Box::new(a), a_session).unwrap(),
        Mux::new(Box::new(b), b_session).unwrap(),
    )
}

#[test]
fn transfers_over_the_inband_mux() {
    let (ma, mb) = mux_pair();
    let root = tempfile::tempdir().unwrap();
    let dir = fs::File::open(root.path()).unwrap();
    let server = thread::spawn(move || {
        let incoming = mb.accept(WAIT).unwrap();
        assert_eq!(incoming.channel_type(), TYPE_FILE);
        let channel = incoming.accept().unwrap();
        let served = serve(&channel, Options::new(dir));
        (served, mb)
    });
    let channel = ma.open(TYPE_FILE, Vec::new(), WAIT).unwrap();
    let cx = Cancel::with_timeout(Duration::from_secs(120));
    let c = Client::new(channel, &cx).unwrap();
    let local = tempfile::tempdir().unwrap();
    let big: Vec<u8> = (0..10u32 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24).to_le_bytes()[0])
        .collect();
    let src = local.path().join("big.bin");
    fs::write(&src, &big).unwrap();
    c.put(&cx, &src, &comps(&["big.bin"]), None).unwrap();
    assert!(
        fs::read(root.path().join("big.bin")).unwrap() == big,
        "put differs"
    );
    let back = local.path().join("back");
    c.get(&cx, &comps(&["big.bin"]), &back, None).unwrap();
    assert!(fs::read(&back).unwrap() == big, "get differs");
    c.close();
    let (served, _mb) = server.join().unwrap();
    served.unwrap();
}

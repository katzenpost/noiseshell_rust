//! A UDP forwarder for tests, as noiseshell_go's `internal/udprelay`:
//! QUIC clients dial it, it forwards to one server, and [`Relay::down`]
//! drops every packet both ways to simulate an outage (a suspended
//! laptop, a lost network). Each client address gets its own upstream
//! socket, so a client that migrates to a new socket appears to the
//! server from a new address, as it would after changing networks.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

/// Holds the largest UDP datagram.
const BUF_SIZE: usize = 64 << 10;

struct Shared {
    front: UdpSocket,
    server: SocketAddr,
    down: AtomicBool,
    closed: AtomicBool,
    ups: Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>,
}

/// Forwards datagrams between clients and a server; it stops when
/// dropped.
pub struct Relay(Arc<Shared>);

impl Relay {
    /// Starts a relay on a loopback port to `server` (`host:port`).
    pub fn new(server: &str) -> Relay {
        let shared = Arc::new(Shared {
            front: UdpSocket::bind("127.0.0.1:0").unwrap(),
            server: server.parse().unwrap(),
            down: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            ups: Mutex::new(HashMap::new()),
        });
        let s = Arc::clone(&shared);
        thread::spawn(move || run(&s));
        Relay(shared)
    }

    /// The address clients dial.
    pub fn addr(&self) -> String {
        self.0.front.local_addr().unwrap().to_string()
    }

    /// Drops every packet from now on (true) or forwards again (false).
    pub fn down(&self, down: bool) {
        self.0.down.store(down, Ordering::Release);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
        // Wakes the front loop, which then sees closed.
        if let Ok(a) = self.0.front.local_addr() {
            let _ = UdpSocket::bind("127.0.0.1:0").and_then(|u| u.send_to(&[0], a));
        }
    }
}

fn run(s: &Arc<Shared>) {
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let Ok((n, from)) = s.front.recv_from(&mut buf) else {
            return;
        };
        if s.closed.load(Ordering::Acquire) {
            return;
        }
        if s.down.load(Ordering::Acquire) {
            continue;
        }
        if let Some(up) = upstream(s, from) {
            let _ = up.send(&buf[..n]);
        }
    }
}

/// The socket that carries `from`'s packets to the server, starting the
/// thread that carries the server's back.
fn upstream(s: &Arc<Shared>, from: SocketAddr) -> Option<Arc<UdpSocket>> {
    let mut ups = s.ups.lock().unwrap();
    if let Some(u) = ups.get(&from) {
        return Some(Arc::clone(u));
    }
    let u = UdpSocket::bind("127.0.0.1:0").ok()?;
    u.connect(s.server).ok()?;
    u.set_read_timeout(Some(std::time::Duration::from_millis(200)))
        .ok()?;
    let u = Arc::new(u);
    ups.insert(from, Arc::clone(&u));
    let (s, back) = (Arc::clone(s), Arc::clone(&u));
    thread::spawn(move || {
        let mut buf = vec![0u8; BUF_SIZE];
        while !s.closed.load(Ordering::Acquire) {
            let Ok(n) = back.recv(&mut buf) else {
                continue;
            };
            if !s.down.load(Ordering::Acquire) {
                let _ = s.front.send_to(&buf[..n], from);
            }
        }
    });
    Some(u)
}

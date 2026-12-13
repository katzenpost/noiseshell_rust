//! A minimal SOCKS5 server (RFC 1928 CONNECT, optional RFC 1929
//! username/password) for tests, as noiseshell_go's `sockstest`: it
//! records the destination each client asked for, unresolved.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread;

/// A running proxy on loopback; it stops when the process exits.
pub struct Server {
    addr: SocketAddr,
    destinations: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Starts a proxy that needs no authentication.
    pub fn start() -> Server {
        Server::start_with(None)
    }

    /// Starts a proxy; with credentials it insists on username/password.
    pub fn start_with(credentials: Option<(&str, &str)>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let destinations = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&destinations);
        let credentials = credentials.map(|(u, p)| (u.to_string(), p.to_string()));
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                let credentials = credentials.clone();
                thread::spawn(move || {
                    let _ = handle(client, &seen, credentials.as_ref());
                });
            }
        });
        Server { addr, destinations }
    }

    /// The proxy's `host:port`.
    pub fn addr(&self) -> String {
        self.addr.to_string()
    }

    /// The proxy URL for the socks transport.
    pub fn url(&self) -> String {
        format!("socks5://{}", self.addr)
    }

    /// The destinations asked for so far, as `host:port`.
    pub fn destinations(&self) -> Vec<String> {
        self.destinations.lock().unwrap().clone()
    }
}

fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn handle(
    mut client: TcpStream,
    seen: &Mutex<Vec<String>>,
    credentials: Option<&(String, String)>,
) -> io::Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head)?;
    let mut methods = vec![0u8; usize::from(head[1])];
    client.read_exact(&mut methods)?;
    let want = if credentials.is_some() { 2 } else { 0 };
    if head[0] != 5 || !methods.contains(&want) {
        client.write_all(&[5, 0xff])?;
        return Ok(());
    }
    client.write_all(&[5, want])?;
    if let Some((user, password)) = credentials {
        let mut v = [0u8; 2];
        client.read_exact(&mut v)?;
        let mut u = vec![0u8; usize::from(v[1])];
        client.read_exact(&mut u)?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen)?;
        let mut p = vec![0u8; usize::from(plen[0])];
        client.read_exact(&mut p)?;
        let ok = u == user.as_bytes() && p == password.as_bytes();
        client.write_all(&[1, u8::from(!ok)])?;
        if !ok {
            return Ok(());
        }
    }
    let mut request = [0u8; 4];
    client.read_exact(&mut request)?;
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip)?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip)?;
            format!("[{}]", std::net::Ipv6Addr::from(ip))
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; usize::from(len[0])];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => {
            client.write_all(&reply(8))?;
            return Ok(());
        }
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    let destination = format!("{host}:{}", u16::from_be_bytes(port));
    seen.lock().unwrap().push(destination.clone());
    // Every address the name resolves to, in order, as Go's net.Dial:
    // "localhost" is often ::1 first and the target may be on 127.0.0.1.
    let target = destination
        .to_socket_addrs()
        .into_iter()
        .flatten()
        .find_map(|a| TcpStream::connect(a).ok());
    let Some(target) = target else {
        client.write_all(&reply(5))?;
        return Ok(());
    };
    client.write_all(&reply(0))?;
    relay(client, target)
}

fn relay(client: TcpStream, target: TcpStream) -> io::Result<()> {
    let (mut c_read, mut t_write) = (client.try_clone()?, target.try_clone()?);
    let up = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut t_write);
        let _ = t_write.shutdown(Shutdown::Write);
    });
    let (mut t_read, mut c_write) = (target, client);
    let _ = io::copy(&mut t_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

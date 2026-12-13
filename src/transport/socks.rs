//! The SOCKS5 transport (RFC 1928), for Tor and any SOCKS5 proxy: the
//! client dials through the proxy to a destination such as
//! `xyz.onion:7447`, passing host names to the proxy unresolved. The
//! server side is the `tcp` transport behind the proxy, so this transport
//! refuses to listen.
//!
//! A proxy URL may carry `user:password@`, sent with RFC 1929
//! username/password authentication, as Go's `x/net/proxy` does.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::time::Duration;

use super::tcp::{self, Socket};
use super::{Caps, Conn, Error, Listener, Options, Transport};
use crate::netaddr;

/// The only proxy URL scheme accepted.
pub const PROXY_SCHEME: &str = "socks5";
/// The RTT hint of a Tor circuit: it widens the send clock to 50 ms and
/// the handshake deadline.
pub const RTT_HINT: Duration = Duration::from_millis(100);

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;
const METHOD_REFUSED: u8 = 0xff;
const COMMAND_CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const REPLY_SUCCEEDED: u8 = 0;

/// The RFC 1928 reply codes, for errors.
fn reply_text(code: u8) -> String {
    let text = match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => return format!("unknown reply code {code}"),
    };
    text.to_string()
}

/// The registered constructor.
///
/// # Errors
///
/// Returns [`Error::Proxy`] for a missing or malformed proxy URL.
pub fn new(options: &Options) -> Result<Box<dyn Transport>, Error> {
    Ok(Box::new(Socks::new(&options.proxy)?))
}

/// Dials through one SOCKS5 proxy.
#[derive(Clone)]
pub struct Socks {
    proxy: String,
    auth: Option<(String, String)>,
}

impl std::fmt::Debug for Socks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks")
            .field("proxy", &self.proxy)
            .field("auth", &self.auth.is_some())
            .finish()
    }
}

impl Socks {
    /// Parses `socks5://[user[:password]@]host:port`, with no path.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Proxy`] for anything else.
    pub fn new(url: &str) -> Result<Socks, Error> {
        let bad = || Error::Proxy(url.to_string());
        let rest = url
            .strip_prefix(PROXY_SCHEME)
            .and_then(|r| r.strip_prefix("://"))
            .ok_or_else(bad)?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#']) {
            return Err(bad());
        }
        let (auth, host) = match rest.rsplit_once('@') {
            Some((userinfo, host)) => {
                let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
                let user = netaddr::percent_decode(user, false).map_err(|_| bad())?;
                let password = netaddr::percent_decode(password, false).map_err(|_| bad())?;
                (Some((user, password)), host)
            }
            None => (None, rest),
        };
        if host.is_empty() {
            return Err(bad());
        }
        netaddr::split_host_port(host).map_err(|_| bad())?;
        Ok(Socks {
            proxy: host.to_string(),
            auth,
        })
    }

    /// The proxy's `host:port`.
    #[must_use]
    pub fn proxy(&self) -> &str {
        &self.proxy
    }

    fn fail(&self, reason: impl Into<String>) -> Error {
        Error::Socks {
            proxy: self.proxy.clone(),
            reason: reason.into(),
        }
    }

    /// The RFC 1928 exchange on a connected stream: greeting, optional
    /// authentication, CONNECT.
    fn negotiate(&self, s: &mut (impl Read + Write), host: &str, port: u16) -> Result<(), Error> {
        let methods: &[u8] = if self.auth.is_some() {
            &[METHOD_NONE, METHOD_PASSWORD]
        } else {
            &[METHOD_NONE]
        };
        let mut greeting = vec![VERSION, u8::try_from(methods.len()).unwrap_or(1)];
        greeting.extend_from_slice(methods);
        s.write_all(&greeting)?;
        let mut choice = [0u8; 2];
        s.read_exact(&mut choice)?;
        if choice[0] != VERSION {
            return Err(self.fail(format!("unexpected protocol version {}", choice[0])));
        }
        match (choice[1], &self.auth) {
            (METHOD_NONE, _) => {}
            (METHOD_PASSWORD, Some((user, password))) => {
                let (Ok(ulen), Ok(plen)) = (u8::try_from(user.len()), u8::try_from(password.len()))
                else {
                    return Err(self.fail("user name or password longer than 255 bytes"));
                };
                let mut request = vec![AUTH_VERSION, ulen];
                request.extend_from_slice(user.as_bytes());
                request.push(plen);
                request.extend_from_slice(password.as_bytes());
                s.write_all(&request)?;
                let mut status = [0u8; 2];
                s.read_exact(&mut status)?;
                if status[1] != 0 {
                    return Err(self.fail("username/password authentication failed"));
                }
            }
            (METHOD_REFUSED, _) => return Err(self.fail("no acceptable authentication methods")),
            (other, _) => {
                return Err(self.fail(format!("unsupported authentication method {other}")));
            }
        }
        let mut request = vec![VERSION, COMMAND_CONNECT, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(ATYP_IPV4);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(ATYP_IPV6);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                let len = u8::try_from(host.len())
                    .map_err(|_| self.fail(format!("destination host name too long: {host}")))?;
                request.push(ATYP_DOMAIN);
                request.push(len);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        s.write_all(&request)?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head)?;
        if head[0] != VERSION {
            return Err(self.fail(format!("unexpected protocol version {}", head[0])));
        }
        if head[1] != REPLY_SUCCEEDED {
            return Err(self.fail(reply_text(head[1])));
        }
        let skip = match head[3] {
            ATYP_IPV4 => 4,
            ATYP_IPV6 => 16,
            ATYP_DOMAIN => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len)?;
                usize::from(len[0])
            }
            other => return Err(self.fail(format!("unknown address type {other}"))),
        };
        let mut bound = vec![0u8; skip + 2];
        s.read_exact(&mut bound)?;
        Ok(())
    }
}

impl Transport for Socks {
    fn dial(&self, address: &str, timeout: Duration) -> Result<Conn, Error> {
        let (host, port) = netaddr::split_host_port(address)
            .map_err(|e| Error::Address(format!("socks: destination: {e}")))?;
        let port: u16 = port
            .parse()
            .map_err(|_| Error::Address(format!("socks: destination: bad port in {address:?}")))?;
        let mut stream = tcp::connect_tcp(&self.proxy, timeout)
            .map_err(|e| self.fail(format!("connecting to the proxy: {e}")))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        self.negotiate(&mut stream, &host, port)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        let caps = Caps {
            rtt_hint: RTT_HINT,
            record_size_hint: 0,
        };
        Ok(Conn::Stream(tcp::Stream::new(Socket::Tcp(stream), caps)?))
    }

    fn listen(&self, _address: &str) -> Result<Box<dyn Listener>, Error> {
        Err(Error::NoListener)
    }

    fn bind(&self, _address: &str) -> Result<Option<OwnedFd>, Error> {
        Err(Error::NoListener)
    }

    fn listen_fd(&self, _socket: OwnedFd) -> Result<Box<dyn Listener>, Error> {
        Err(Error::NoListener)
    }
}

//! The params of the forwarding channels and global requests (spec
//! section 5.2), and the `-L`, `-R` and `-D` arguments.

use crate::cbor::{self, IntMap, Value};
use crate::frame::{self, Params};
use crate::netaddr::join_host_port;

use super::{
    BIND_ANY, BIND_ANY4, BIND_ANY6, BIND_EMPTY, Error, LOOPBACK_BIND, MAX_PORT, SPEC_SEPARATOR,
    SPEC_SEPARATOR_ALT,
};

/// The open params of a `direct_tcp` channel (RFC 4254 7.2
/// direct-tcpip): connect to `host:port` on behalf of
/// `orig_host:orig_port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectTcp {
    /// Where the server connects.
    pub host: String,
    /// The destination port.
    pub port: u32,
    /// Who connected on the client side; informational, empty is left out.
    pub orig_host: String,
    /// Their port; 0 is left out.
    pub orig_port: u32,
}

/// The open params of a `forwarded_tcp` channel (RFC 4254 7.2
/// forwarded-tcpip): a connection accepted on `bind_addr:bind_port` from
/// `orig_host:orig_port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardedTcp {
    /// The listener's address as the client asked for it.
    pub bind_addr: String,
    /// The port the listener is bound to.
    pub bind_port: u32,
    /// Who connected on the server side; informational, empty is left out.
    pub orig_host: String,
    /// Their port; 0 is left out.
    pub orig_port: u32,
}

/// The params of the `tcpip_forward` and `cancel_tcpip_forward` global
/// requests: listen on `addr:port` on the server. Port 0 asks the server
/// to choose; the reply carries it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpipForward {
    /// The address to listen on, as the client names it.
    pub addr: String,
    /// The port; 0 asks the server to allocate one.
    pub port: u32,
}

/// The reply params of `tcpip_forward`: the port bound.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpipForwardReply {
    /// The port the server listens on.
    pub port: u32,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn uint(n: u32) -> Value {
    Value::Integer(i128::from(n))
}

/// The four-field shape both channel params share: a text and a port
/// always present, then the origin, left out when empty.
fn encode_four(a: &str, b: u32, orig_host: &str, orig_port: u32) -> Params {
    let mut fields = vec![(0, text(a)), (1, uint(b))];
    if !orig_host.is_empty() {
        fields.push((2, text(orig_host)));
    }
    if orig_port != 0 {
        fields.push((3, uint(orig_port)));
    }
    cbor::encode(&IntMap::build(fields))
}

/// Decodes params strictly, as Go's `forward.Unmarshal`: empty params are
/// an error, unknown keys too.
fn decode_map(what: &'static str, params: &[u8], keys: u64) -> Result<IntMap, Error> {
    if params.is_empty() {
        return Err(Error::EmptyParams);
    }
    let decode = |e: cbor::Error| Error::Params {
        what,
        message: e.to_string(),
    };
    let value = cbor::decode(params, &frame::LIMITS).map_err(decode)?;
    IntMap::new(value, keys).map_err(decode)
}

fn field<T>(what: &'static str, r: Result<T, cbor::Error>) -> Result<T, Error> {
    r.map_err(|e| Error::Params {
        what,
        message: e.to_string(),
    })
}

impl DirectTcp {
    /// The CBOR params.
    #[must_use]
    pub fn encode(&self) -> Params {
        encode_four(&self.host, self.port, &self.orig_host, self.orig_port)
    }

    /// Decodes open params.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyParams`] and [`Error::Params`].
    pub fn decode(params: &[u8]) -> Result<DirectTcp, Error> {
        const WHAT: &str = "direct_tcp";
        let mut f = decode_map(WHAT, params, 4)?;
        Ok(DirectTcp {
            host: field(WHAT, f.text(0))?,
            port: field(WHAT, f.u32(1))?,
            orig_host: field(WHAT, f.text(2))?,
            orig_port: field(WHAT, f.u32(3))?,
        })
    }
}

impl ForwardedTcp {
    /// The CBOR params.
    #[must_use]
    pub fn encode(&self) -> Params {
        encode_four(
            &self.bind_addr,
            self.bind_port,
            &self.orig_host,
            self.orig_port,
        )
    }

    /// Decodes open params.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyParams`] and [`Error::Params`].
    pub fn decode(params: &[u8]) -> Result<ForwardedTcp, Error> {
        const WHAT: &str = "forwarded_tcp";
        let mut f = decode_map(WHAT, params, 4)?;
        Ok(ForwardedTcp {
            bind_addr: field(WHAT, f.text(0))?,
            bind_port: field(WHAT, f.u32(1))?,
            orig_host: field(WHAT, f.text(2))?,
            orig_port: field(WHAT, f.u32(3))?,
        })
    }
}

impl TcpipForward {
    /// The CBOR params.
    #[must_use]
    pub fn encode(&self) -> Params {
        cbor::encode(&IntMap::build(vec![
            (0, text(&self.addr)),
            (1, uint(self.port)),
        ]))
    }

    /// Decodes request params.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyParams`] and [`Error::Params`].
    pub fn decode(params: &[u8]) -> Result<TcpipForward, Error> {
        const WHAT: &str = "tcpip_forward";
        let mut f = decode_map(WHAT, params, 2)?;
        Ok(TcpipForward {
            addr: field(WHAT, f.text(0))?,
            port: field(WHAT, f.u32(1))?,
        })
    }
}

impl TcpipForwardReply {
    /// The CBOR params.
    #[must_use]
    pub fn encode(&self) -> Params {
        cbor::encode(&IntMap::build(vec![(0, uint(self.port))]))
    }

    /// Decodes reply params.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyParams`] and [`Error::Params`].
    pub fn decode(params: &[u8]) -> Result<TcpipForwardReply, Error> {
        const WHAT: &str = "tcpip_forward reply";
        let mut f = decode_map(WHAT, params, 1)?;
        Ok(TcpipForwardReply {
            port: field(WHAT, f.u32(0))?,
        })
    }
}

/// One parsed `-L` or `-R` argument: listen on `bind_addr:bind_port` and
/// connect to `host:port`. For `-D` (`dynamic`) `host` and `port` are
/// unused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// Where to listen; empty is the loopback name.
    pub bind_addr: String,
    /// The listening port; 0 lets the listener's side choose.
    pub bind_port: u32,
    /// The destination host.
    pub host: String,
    /// The destination port.
    pub port: u32,
    /// A `-D` SOCKS5 listener.
    pub dynamic: bool,
}

fn spec_error(s: &str, reason: &str) -> Error {
    if reason.is_empty() {
        Error::Spec(format!("{s:?}"))
    } else {
        Error::Spec(format!("{s:?}: {reason}"))
    }
}

/// Parses `[bind_address:]port:host:hostport` (`-L` and `-R`).
///
/// # Errors
///
/// [`Error::Spec`].
pub fn parse_local(s: &str) -> Result<Spec, Error> {
    let mut fields = split_spec(s)?;
    match fields.len() {
        3 => fields.insert(0, BIND_EMPTY.to_string()),
        4 => {}
        _ => return Err(spec_error(s, "")),
    }
    let bind_port = parse_port(&fields[1]).map_err(|r| spec_error(s, &r))?;
    let host = fields[2].clone();
    if host.is_empty() {
        return Err(spec_error(s, "empty host"));
    }
    let port = parse_port(&fields[3])
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| spec_error(s, "bad destination port"))?;
    Ok(Spec {
        bind_addr: fields[0].clone(),
        bind_port,
        host,
        port,
        dynamic: false,
    })
}

/// Parses `[bind_address:]port` (`-D`).
///
/// # Errors
///
/// [`Error::Spec`].
pub fn parse_dynamic(s: &str) -> Result<Spec, Error> {
    let mut fields = split_spec(s)?;
    match fields.len() {
        1 => fields.insert(0, BIND_EMPTY.to_string()),
        2 => {}
        _ => return Err(spec_error(s, "")),
    }
    let bind_port = parse_port(&fields[1]).map_err(|r| spec_error(s, &r))?;
    Ok(Spec {
        bind_addr: fields[0].clone(),
        bind_port,
        dynamic: true,
        ..Spec::default()
    })
}

/// Splits on `:` (or `/`, as ssh allows, when there is no `:`), keeping a
/// bracketed IPv6 literal together, as Go's `splitSpec`.
fn split_spec(s: &str) -> Result<Vec<String>, Error> {
    let sep = if s.contains(SPEC_SEPARATOR_ALT) && !s.contains(SPEC_SEPARATOR) {
        SPEC_SEPARATOR_ALT
    } else {
        SPEC_SEPARATOR
    };
    let mut fields = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('[') {
            let end = inner
                .find(']')
                .ok_or_else(|| Error::Spec("unbalanced bracket".to_string()))?;
            fields.push(inner[..end].to_string());
            rest = &inner[end + 1..];
            if rest.is_empty() {
                break;
            }
            rest = rest
                .strip_prefix(sep)
                .ok_or_else(|| Error::Spec("text after bracket".to_string()))?;
            if rest.is_empty() {
                fields.push(String::new());
            }
            continue;
        }
        match rest.find(sep) {
            None => {
                fields.push(rest.to_string());
                break;
            }
            Some(i) => {
                fields.push(rest[..i].to_string());
                rest = &rest[i + sep.len()..];
                if rest.is_empty() {
                    fields.push(String::new());
                }
            }
        }
    }
    Ok(fields)
}

/// A decimal port up to [`MAX_PORT`], as Go's `strconv.ParseUint` takes
/// it (digits only).
fn parse_port(s: &str) -> Result<u32, String> {
    let bad = || format!("port {s:?}");
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match s.parse::<u64>() {
        Ok(n) if n <= u64::from(MAX_PORT) => u32::try_from(n).map_err(|_| bad()),
        _ => Err(bad()),
    }
}

/// What a spec's bind address listens on: the loopback name when empty,
/// every interface (an empty host) for `*`, else as given.
#[must_use]
pub fn listen_addr(bind: &str, port: u32) -> String {
    let host = match bind {
        BIND_EMPTY => LOOPBACK_BIND,
        BIND_ANY => "",
        other => other,
    };
    join_host_port(host, &port.to_string())
}

/// Whether a bind address means every interface.
#[must_use]
pub fn is_wildcard(bind: &str) -> bool {
    matches!(bind, BIND_ANY | BIND_ANY4 | BIND_ANY6)
}

/// `host:port` for dialing.
#[must_use]
pub fn dial_addr(host: &str, port: u32) -> String {
    join_host_port(host, &port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_like_go() {
        assert_eq!(split_spec("a:b:").unwrap(), ["a", "b", ""]);
        assert_eq!(split_spec("[::1]:").unwrap(), ["::1", ""]);
        assert_eq!(split_spec("[::1]").unwrap(), ["::1"]);
        assert!(split_spec("[::1").is_err());
        assert!(split_spec("[::1]x:1").is_err());
        assert_eq!(split_spec("1/h/2").unwrap(), ["1", "h", "2"]);
        assert_eq!(split_spec("1:h/x:2").unwrap(), ["1", "h/x", "2"]);
        assert!(split_spec("").unwrap().is_empty());
    }

    #[test]
    fn ports() {
        assert_eq!(parse_port("0"), Ok(0));
        assert_eq!(parse_port("65535"), Ok(65535));
        assert!(parse_port("65536").is_err());
        assert!(parse_port("+1").is_err());
        assert!(parse_port("").is_err());
        assert!(parse_port("99999999999999999999999").is_err());
    }
}

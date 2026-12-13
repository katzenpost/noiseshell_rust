//! `host:port` addresses and percent-encoding, as Go's `net` and `net/url`
//! treat them, so that addresses and host lines mean the same to both
//! implementations.

/// Why an address or encoded string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("address {address:?}: {reason}")]
pub struct AddrError {
    address: String,
    reason: &'static str,
}

fn addr_error(address: &str, reason: &'static str) -> AddrError {
    AddrError {
        address: address.to_string(),
        reason,
    }
}

/// Splits `host:port`, `[host]:port` or `[v6%zone]:port` into host and
/// port, as Go's `net.SplitHostPort` does. The port may be empty or a
/// service name; only the shape is checked.
///
/// # Errors
///
/// Returns [`AddrError`] for a missing port, a bracket out of place or
/// too many colons.
pub fn split_host_port(address: &str) -> Result<(String, String), AddrError> {
    let Some(colon) = address.rfind(':') else {
        return Err(addr_error(address, "missing port in address"));
    };
    let (host, port) = (&address[..colon], &address[colon + 1..]);
    let host = if let Some(rest) = host.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return Err(addr_error(address, "missing ']' in address"));
        };
        if inner.contains(['[', ']']) {
            return Err(addr_error(address, "unexpected bracket in address"));
        }
        inner
    } else {
        if host.contains(':') {
            return Err(addr_error(address, "too many colons in address"));
        }
        if host.contains(['[', ']']) {
            return Err(addr_error(address, "unexpected bracket in address"));
        }
        host
    };
    if port.contains(['[', ']']) {
        return Err(addr_error(address, "unexpected bracket in address"));
    }
    Ok((host.to_string(), port.to_string()))
}

/// Joins host and port, bracketing a host that contains a colon, as Go's
/// `net.JoinHostPort` does.
#[must_use]
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Decodes `%XX` escapes, and `+` as a space when `plus_is_space` (the
/// `application/x-www-form-urlencoded` rule).
///
/// # Errors
///
/// Returns [`AddrError`] for a malformed escape or a result that is not
/// UTF-8.
pub fn percent_decode(s: &str, plus_is_space: bool) -> Result<String, AddrError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or_else(|| addr_error(s, "invalid percent escape"))?;
                out.push(hex);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| addr_error(s, "escapes are not UTF-8"))
}

/// Encodes a query component as Go's `url.QueryEscape` does: unreserved
/// characters stay, a space becomes `+`, everything else `%XX`.
#[must_use]
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parses an `application/x-www-form-urlencoded` string into its pairs,
/// in order, as Go's `url.ParseQuery` does (`;` is refused).
///
/// # Errors
///
/// Returns [`AddrError`] for a `;` or a malformed escape.
pub fn parse_query(s: &str) -> Result<Vec<(String, String)>, AddrError> {
    let mut pairs = Vec::new();
    for part in s.split('&').filter(|p| !p.is_empty()) {
        if part.contains(';') {
            return Err(addr_error(s, "invalid semicolon separator in query"));
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode(k, true)?, percent_decode(v, true)?));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_like_go() {
        let ok = [
            ("h:1", ("h", "1")),
            ("[::1]:22", ("::1", "22")),
            ("[fe80::1%lo0]:22", ("fe80::1%lo0", "22")),
            (":80", ("", "80")),
            ("h:", ("h", "")),
            ("abc.onion:7447", ("abc.onion", "7447")),
        ];
        for (input, (host, port)) in ok {
            assert_eq!(
                split_host_port(input).unwrap(),
                (host.to_string(), port.to_string()),
                "{input}"
            );
        }
        for bad in ["h", "::1:22", "[::1]22", "[h]x:1", "h]:1", "[::1:22"] {
            assert!(split_host_port(bad).is_err(), "{bad}");
        }
        assert_eq!(join_host_port("::1", "22"), "[::1]:22");
        assert_eq!(join_host_port("h", "22"), "h:22");
    }

    #[test]
    fn query_round_trip() {
        let v = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
        let k = "ab+/c=";
        let q = format!("proto={}&key={}", query_escape(v), query_escape(k));
        assert_eq!(
            q,
            "proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=ab%2B%2Fc%3D"
        );
        assert_eq!(
            parse_query(&q).unwrap(),
            vec![("proto".into(), v.into()), ("key".into(), k.into())]
        );
        assert!(parse_query("a=%zz").is_err());
        assert!(parse_query("a=1;b=2").is_err());
        assert_eq!(percent_decode("a+b%20c", true).unwrap(), "a b c");
        assert_eq!(percent_decode("a+b", false).unwrap(), "a+b");
    }
}

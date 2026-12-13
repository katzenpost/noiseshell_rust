//! Destination constraints: checked when a key is added, matched on every
//! use (spec section 12).

use std::collections::BTreeMap;

use blake2::{Blake2b256, Digest};

use crate::keyfile::KeyKind;
use crate::protocol::{self, Instance};

/// Marks a host constraint that is a canonical protocol string rather than
/// a `host:port`.
pub const PROTOCOL_PREFIX: &str = "Noise_";

/// An add whose host constraints are malformed, repeat themselves or
/// contradict the key.
#[derive(Debug, thiserror::Error)]
#[error("agent: bad constraint: {0}")]
pub struct BadConstraint(pub String);

/// Validates a key's host constraints. Each entry is either a dialed
/// `host:port` (port 1..65535) or a canonical protocol string (section 1 of
/// the spec) whose kind and static scheme are the key's own: a protocol the key
/// cannot take part in would make the constraint unsatisfiable. No two
/// entries may name the same destination, including the same `host:port`
/// spelled differently (host case, leading zeros in the port), since only
/// one spelling can equal the dialed destination.
///
/// # Errors
///
/// Returns [`BadConstraint`] naming the first offending entry.
pub fn check_hosts(hosts: &[String], kind: KeyKind, scheme: &str) -> Result<(), BadConstraint> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for h in hosts {
        if h.is_empty() || h.trim() != h {
            return Err(BadConstraint(format!("host {h:?} is empty or padded")));
        }
        let key = host_key(h, kind, scheme)?;
        if let Some(prev) = seen.get(&key) {
            return Err(BadConstraint(format!(
                "hosts {prev:?} and {h:?} name the same destination"
            )));
        }
        seen.insert(key, h);
    }
    Ok(())
}

/// Checks one entry and returns the key it is deduplicated by.
fn host_key(h: &str, kind: KeyKind, scheme: &str) -> Result<String, BadConstraint> {
    if h.starts_with(PROTOCOL_PREFIX) {
        let instance =
            Instance::parse("", h).map_err(|e| BadConstraint(format!("protocol {h:?}: {e}")))?;
        let canonical = instance.protocol_string().unwrap_or_default();
        if canonical != h {
            return Err(BadConstraint(format!(
                "protocol {h:?} is not canonical ({canonical:?})"
            )));
        }
        let want_kind = match kind {
            KeyKind::Kem => protocol::KIND_PQNOISE,
            KeyKind::Nike => protocol::KIND_NOISE,
        };
        let instance_scheme = match kind {
            KeyKind::Kem => &instance.kem,
            KeyKind::Nike => &instance.nike,
        };
        if instance.kind != want_kind || instance_scheme != scheme {
            return Err(BadConstraint(format!(
                "protocol {h:?} cannot use this {scheme} {} key",
                kind.name()
            )));
        }
        return Ok(format!("proto\0{h}"));
    }
    let bad = || BadConstraint(format!("host {h:?} is not host:port or a protocol string"));
    let (host, port) = split_host_port(h).ok_or_else(bad)?;
    if host.is_empty() {
        return Err(bad());
    }
    let port = parse_port(port)
        .ok_or_else(|| BadConstraint(format!("host {h:?}: port outside 1..65535")))?;
    Ok(format!("host\0{}\0{port}", host.to_lowercase()))
}

/// Go's `strconv.ParseUint(port, 10, 16)`, which allows leading zeros, and
/// not 0.
fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = port.trim_start_matches('0');
    if digits.len() > 5 {
        return None;
    }
    digits.parse::<u16>().ok().filter(|p| *p != 0)
}

/// Go's `net.SplitHostPort`: `host:port` or `[host]:port`, with no other
/// colons outside the brackets and no stray brackets.
fn split_host_port(hostport: &str) -> Option<(&str, &str)> {
    let colon = hostport.rfind(':')?;
    let (host, inner_from, inner_to) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        if end + 1 != colon {
            return None;
        }
        (&hostport[1..end], 1, end + 1)
    } else {
        let host = &hostport[..colon];
        if host.contains(':') {
            return None;
        }
        (host, 0, 0)
    };
    if hostport[inner_from..].contains('[') || hostport[inner_to..].contains(']') {
        return None;
    }
    Some((host, &hostport[colon + 1..]))
}

/// Whether `dest` (a `host:port`) or the binding's protocol hash matches
/// one of the constraint hosts; an empty list allows everything. A
/// protocol-string constraint matches when its BLAKE2b-256 is the protocol
/// hash (the prologue's first half).
#[must_use]
pub fn allowed(hosts: &[String], dest: &str, protocol_hash: &[u8]) -> bool {
    if hosts.is_empty() {
        return true;
    }
    hosts.iter().any(|h| {
        h == dest
            || (!protocol_hash.is_empty()
                && constant_time_eq(&Blake2b256::digest(h.as_bytes()), protocol_hash))
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_matches_go() {
        let ok = [
            ("a.example:22", ("a.example", "22")),
            ("[::1]:22", ("::1", "22")),
            (":22", ("", "22")),
            ("a:", ("a", "")),
        ];
        for (input, want) in ok {
            assert_eq!(split_host_port(input), Some(want), "{input}");
        }
        for bad in [
            "a.example",
            "a:b:c",
            "[::1]",
            "[::1]x:22",
            "a]:22",
            "[a:22",
            "::1:22",
        ] {
            assert_eq!(split_host_port(bad), None, "{bad}");
        }
    }

    #[test]
    fn ports() {
        assert_eq!(parse_port("022"), Some(22));
        assert_eq!(parse_port("65535"), Some(65535));
        assert_eq!(parse_port("0000000000022"), Some(22));
        for bad in ["", "0", "65536", "+22", "-1", "2 2", "99999999999"] {
            assert_eq!(parse_port(bad), None, "{bad}");
        }
    }
}

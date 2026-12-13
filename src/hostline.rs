//! The host line an operator publishes and `noisesh-keygen host add` reads
//! (spec section 9):
//!
//! ```text
//! noisesh://host:port/#proto=<canonical protocol string>&key=<base64 or PEM public key>
//! ```
//!
//! The fragment is `application/x-www-form-urlencoded`, so `+`, `/` and
//! `=` of the base64 are percent-encoded.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::keyfile::{self, KeyKind};
use crate::netaddr::{self, join_host_port, query_escape, split_host_port};
use crate::protocol::{Instance, KIND_NOISE};

/// The URL scheme.
pub const SCHEME: &str = "noisesh";
/// The fragment key of the protocol string.
pub const KEY_PROTO: &str = "proto";
/// The fragment key of the public key.
pub const KEY_KEY: &str = "key";

/// Why a host line was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not the shape of a host line.
    #[error(
        "host line must be noisesh://host:port/#proto=<Noise string>&key=<base64 or PEM public key>: {0}"
    )]
    Shape(String),
    /// The protocol string does not parse or validate.
    #[error(transparent)]
    Protocol(#[from] crate::protocol::Error),
    /// The PEM key does not parse.
    #[error(transparent)]
    Key(#[from] keyfile::Error),
}

fn shape(reason: impl Into<String>) -> Error {
    Error::Shape(reason.into())
}

/// A parsed host line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLine {
    /// The `host:port` to pin the key under.
    pub address: String,
    /// The protocol instance, with the name given to [`parse`].
    pub protocol: Instance,
    /// The raw public key.
    pub key: Vec<u8>,
}

/// Parses a host line; the protocol instance takes `name`.
///
/// # Errors
///
/// Returns [`Error`] for anything but a well-formed line whose key fits
/// its protocol.
pub fn parse(line: &str, name: &str) -> Result<HostLine, Error> {
    let rest = line
        .strip_prefix(SCHEME)
        .and_then(|r| r.strip_prefix("://"))
        .ok_or_else(|| shape(format!("{line:?}")))?;
    let (authority, fragment) = rest
        .split_once('#')
        .ok_or_else(|| shape(format!("{line:?}")))?;
    let host = authority.strip_suffix('/').unwrap_or(authority);
    if host.is_empty() || host.contains(['/', '?', '@']) || fragment.is_empty() {
        return Err(shape(format!("{line:?}")));
    }
    split_host_port(host).map_err(|e| shape(e.to_string()))?;
    let pairs = netaddr::parse_query(fragment).map_err(|e| shape(e.to_string()))?;
    let get = |key: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default()
    };
    let (proto, key_text) = (get(KEY_PROTO), get(KEY_KEY));
    if proto.is_empty() || key_text.is_empty() {
        return Err(shape("proto and key are required"));
    }
    let protocol = Instance::parse(name, proto)?;
    let validated = protocol.validate()?;
    let key = if key_text.contains("-----BEGIN") {
        let kind = if protocol.kind == KIND_NOISE {
            KeyKind::Nike
        } else {
            KeyKind::Kem
        };
        let public = keyfile::parse_public_pem(key_text.as_bytes(), kind)?;
        if !public.scheme.eq_ignore_ascii_case(validated.scheme_name()) {
            return Err(shape(format!(
                "key is {}, protocol needs {}",
                public.scheme,
                validated.scheme_name()
            )));
        }
        public.public
    } else {
        STANDARD
            .decode(key_text.as_bytes())
            .map_err(|e| shape(format!("key: {e}")))?
    };
    if key.is_empty() {
        return Err(shape("empty key"));
    }
    Ok(HostLine {
        address: host.to_string(),
        protocol,
        key,
    })
}

/// Formats the line for an endpoint: `host` and `port` (an unspecified
/// address should be replaced by the host name first), the canonical
/// protocol string and the raw public key.
#[must_use]
pub fn format(host: &str, port: &str, protocol_string: &str, key: &[u8]) -> String {
    format!(
        "{SCHEME}://{}/#{KEY_KEY}={}&{KEY_PROTO}={}",
        join_host_port(host, port),
        query_escape(&STANDARD.encode(key)),
        query_escape(protocol_string)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";

    #[test]
    fn round_trip() {
        let key = (0u8..32).collect::<Vec<_>>();
        let line = format("example.net", "7447", XX, &key);
        // Go's url.Values.Encode sorts the keys.
        assert!(
            line.starts_with("noisesh://example.net:7447/#key="),
            "{line}"
        );
        let parsed = parse(&line, "classic").unwrap();
        assert_eq!(parsed.address, "example.net:7447");
        assert_eq!(parsed.protocol.name, "classic");
        assert_eq!(parsed.protocol.protocol_string().unwrap(), XX);
        assert_eq!(parsed.key, key);
        assert_eq!(
            parse(&format("::1", "1", XX, &key), "x").unwrap().address,
            "[::1]:1"
        );
    }

    #[test]
    fn refusals() {
        for bad in [
            "http://h:1/#proto=x&key=AA==",
            "noisesh://h:1/",
            "noisesh://h/#proto=x&key=AA==",
            "noisesh://h:1/#key=AA%3D%3D",
            "noisesh://h:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b",
            "noisesh://h:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=!!",
            "noisesh://h:1/#proto=Noise_IK_x25519_ChaChaPoly_BLAKE2b&key=AA%3D%3D",
        ] {
            assert!(parse(bad, "n").is_err(), "{bad}");
        }
    }
}

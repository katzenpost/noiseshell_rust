//! The SOCKS5 server side of a `-D` listener (RFC 1928, CONNECT without
//! authentication), as Go's `forward/socks.go`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};

use super::{Error, REJECT_CONNECT};
use crate::mux;

const VERSION: u8 = 0x05;
const NO_AUTH: u8 = 0x00;
const NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x03;
const ADDR_IPV6: u8 = 0x04;
/// CONNECT reply codes.
pub(super) const REPLY_SUCCESS: u8 = 0x00;
const REPLY_FAILURE: u8 = 0x01;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_REFUSED: u8 = 0x05;
const REPLY_CMD_UNSUPPORTED: u8 = 0x07;
const REPLY_ADDR_UNSUPPORTED: u8 = 0x08;

fn socks(message: String) -> Error {
    Error::Socks(message)
}

/// Runs the server side of a SOCKS5 CONNECT and returns the requested
/// destination. The CONNECT reply is left to [`reply`], once the
/// channel's fate is known.
pub(super) fn negotiate(mut c: &TcpStream) -> Result<(String, u32), Error> {
    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr)?;
    if hdr[0] != VERSION {
        return Err(socks(format!("version {}", hdr[0])));
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    c.read_exact(&mut methods)?;
    if !methods.contains(&NO_AUTH) {
        let _ = c.write_all(&[VERSION, NO_ACCEPTABLE]);
        return Err(socks("no acceptable method".to_string()));
    }
    c.write_all(&[VERSION, NO_AUTH])?;
    let mut req = [0u8; 4];
    c.read_exact(&mut req)?;
    if req[0] != VERSION {
        return Err(socks(format!("request version {}", req[0])));
    }
    if req[1] != CMD_CONNECT {
        let _ = reply(c, REPLY_CMD_UNSUPPORTED);
        return Err(socks(format!("command {}", req[1])));
    }
    let host = match req[3] {
        ADDR_IPV4 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a)?;
            Ipv4Addr::from(a).to_string()
        }
        ADDR_IPV6 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a)?;
            // Go's net.IP prints an IPv4-mapped address as IPv4.
            let ip = Ipv6Addr::from(a);
            ip.to_ipv4_mapped()
                .map_or_else(|| ip.to_string(), |v4| v4.to_string())
        }
        ADDR_DOMAIN => {
            let mut n = [0u8; 1];
            c.read_exact(&mut n)?;
            let mut d = vec![0u8; usize::from(n[0])];
            c.read_exact(&mut d)?;
            // Go takes the bytes as a string as they are; a name that is
            // not UTF-8 resolves to nothing either way.
            String::from_utf8_lossy(&d).into_owned()
        }
        other => {
            let _ = reply(c, REPLY_ADDR_UNSUPPORTED);
            return Err(socks(format!("address type {other}")));
        }
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    Ok((host, u32::from(u16::from_be_bytes(p))))
}

/// Writes a CONNECT reply with an empty bound address.
pub(super) fn reply(mut c: &TcpStream, code: u8) -> std::io::Result<()> {
    c.write_all(&[VERSION, code, 0, ADDR_IPV4, 0, 0, 0, 0, 0, 0])
}

/// The reply code for an open that failed: a server refusal of the
/// channel is "not allowed by ruleset", a failed connect "connection
/// refused", anything else "general failure".
pub(super) fn refusal(err: &mux::Error) -> u8 {
    match err {
        mux::Error::OpenRefused { message, .. } if message.starts_with(REJECT_CONNECT) => {
            REPLY_REFUSED
        }
        mux::Error::OpenRefused { .. } => REPLY_NOT_ALLOWED,
        _ => REPLY_FAILURE,
    }
}

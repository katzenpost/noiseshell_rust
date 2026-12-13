//! The connection master (spec section 10), as noiseshell_go's `master`:
//! the first noisesh to a (host:port, user, protocol) tuple listens on a
//! hashed unix socket in `$XDG_RUNTIME_DIR/noisesh/`; later invocations
//! connect, pass their descriptors 0, 1 and 2 with SCM_RIGHTS together
//! with a request (command, env, pty), forward window size changes and
//! receive the exit code, while the master opens one more session channel
//! on the connection it already holds. OpenSSH's `ControlMaster auto`
//! without `ControlPersist`: a stale socket is removed and the caller
//! dials directly, and the master exits once its own session and every
//! passed-in one have ended.
//!
//! Wire format on the socket: records `u16be length || CBOR` of
//! `{0: kind, 1: body}`. [`KIND_REQUEST`] (client to master, once, with
//! the three descriptors on the same sendmsg), [`KIND_WINCH`] (client to
//! master, any number) and [`KIND_EXIT`] (master to client, once, ending
//! the exchange). A [`KIND_FILE`] request instead (no descriptors) asks
//! for a file channel: the master answers with one exit record, code 0
//! or an error, after which the socket carries the file protocol bytes
//! in both directions.

mod client;
mod server;

use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub use client::{MasterClient, connect};
pub use server::{FileOpener, Handler, MasterServer, NO_FILE_CHANNEL, PassedStdin};

use crate::cbor::{self, IntMap, Limits, Value};
use crate::channel::{self, Body, Env, Pty, Winch};

/// Prefixes the socket's file name; the rest is the tuple hash.
pub const SOCKET_PREFIX: &str = "master-";
/// Domain-separates the socket name hash.
pub const HASH_LABEL: &str = "noisesh-master-v1";
/// The socket name hash's length in bytes (hex in the name).
pub const HASH_SIZE: usize = 16;
/// The `-o` key of connection sharing; `auto` (the default) and `yes`
/// share, `no` does not.
pub const OPTION_CONTROL_MASTER: &str = "ControlMaster";
/// A thin client's session request.
pub const KIND_REQUEST: u8 = 1;
/// A window size change.
pub const KIND_WINCH: u8 = 2;
/// The exit code, ending the exchange.
pub const KIND_EXIT: u8 = 3;
/// A thin client's request for a file channel: no descriptors travel
/// with it.
pub const KIND_FILE: u8 = 4;
/// The longest record.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// How many descriptors a request carries: 0, 1 and 2.
pub const PASSED_FDS: usize = 3;
/// The socket's and lock file's permission bits.
pub const SOCKET_MODE: u32 = 0o600;
/// The lock file beside the socket that the master holds while it serves.
pub const LOCK_SUFFIX: &str = crate::unixsock::LOCK_SUFFIX;

const LIMITS: Limits = Limits {
    max_depth: 8,
    max_array_len: 256,
    max_map_pairs: 128,
};

/// Why sharing a connection failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing listens on the socket; dial directly.
    #[error("master: no master is listening")]
    NoMaster,
    /// Another master owns the socket.
    #[error("master: another master owns the socket")]
    InUse,
    /// The socket's peer runs as another user; it is never used or
    /// removed.
    #[error("master: socket belongs to another user (uid {0})")]
    ForeignMaster(u32),
    /// A malformed or out-of-order message.
    #[error("master: protocol violation: {0}")]
    Protocol(String),
    /// The master reported a failure with its exit code.
    #[error("{message}")]
    Remote {
        /// The exit code (255).
        code: i32,
        /// The master's error.
        message: String,
    },
    /// The operating system's error.
    #[error("master: {0}")]
    Io(#[from] io::Error),
}

fn protocol(message: impl std::fmt::Display) -> Error {
    Error::Protocol(message.to_string())
}

/// The master socket for a tuple: `runtime_dir` is
/// `$XDG_RUNTIME_DIR/noisesh`, `address` the dialed `host:port`, `user`
/// the remote account and `protocol` the canonical protocol string.
#[must_use]
pub fn socket_path(runtime_dir: &Path, address: &str, user: &str, protocol: &str) -> PathBuf {
    let mut hasher = blake2b_simd::Params::new()
        .hash_length(HASH_SIZE)
        .to_state();
    for part in [HASH_LABEL, address, user, protocol] {
        hasher.update(part.as_bytes());
        hasher.update(&[0]);
    }
    let hash: String = hasher
        .finalize()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    runtime_dir.join(format!("{SOCKET_PREFIX}{hash}"))
}

/// A thin client's request; the descriptors travel beside it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// The exec string; empty asks for the shell.
    pub command: String,
    /// Env requests to send first.
    pub env: Vec<Env>,
    /// The pty request, if the thin client wants one.
    pub pty: Option<Pty>,
    /// The thin client's `--predict` mode for the session the master
    /// runs for it (phase 5b); empty predicts nothing.
    pub predict: String,
}

/// The end of the exchange: the remote exit code, or an error message
/// with code 255.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exit {
    /// The exit code.
    pub code: i32,
    /// Why the session failed; empty when it did not.
    pub error: String,
}

fn body_value(body: &Body) -> Value {
    body.to_value()
}

fn uint(n: impl Into<i128>) -> Value {
    Value::Integer(n.into())
}

/// Encodes one record: `u16be length || {0: kind, 1: body}`.
fn record(kind: u8, body: Value) -> Result<Vec<u8>, Error> {
    let envelope = IntMap::build(vec![(0, uint(kind)), (1, body)]);
    let encoded = cbor::encode(&envelope);
    let len = u16::try_from(encoded.len())
        .map_err(|_| protocol(format!("message of {} bytes", encoded.len())))?;
    let mut out = Vec::with_capacity(2 + encoded.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// The file channel request: an empty body, as Go encodes `struct{}{}`.
fn encode_file_request() -> Result<Vec<u8>, Error> {
    record(KIND_FILE, IntMap::build(Vec::new()))
}

impl Request {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut fields = vec![(0, Value::Text(self.command.clone()))];
        if !self.env.is_empty() {
            let env = self
                .env
                .iter()
                .map(|e| body_value(&Body::Env(e.clone())))
                .collect();
            fields.push((1, Value::Array(env)));
        }
        if let Some(pty) = &self.pty {
            fields.push((2, body_value(&Body::Pty(pty.clone()))));
        }
        if !self.predict.is_empty() {
            fields.push((3, Value::Text(self.predict.clone())));
        }
        record(KIND_REQUEST, IntMap::build(fields))
    }

    fn decode(body: Value) -> Result<Request, Error> {
        let mut f = IntMap::new(body, 4).map_err(protocol)?;
        let command = f.text(0).map_err(protocol)?;
        let env = match f.take(1) {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .into_iter()
                .map(|item| match decode_body(channel::REQUEST_ENV, item)? {
                    Body::Env(e) => Ok(e),
                    _ => Err(protocol("env entry")),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(protocol("env is not an array")),
        };
        let pty = match f.take(2) {
            None => None,
            Some(v) => match decode_body(channel::REQUEST_PTY, v)? {
                Body::Pty(p) => Some(p),
                _ => return Err(protocol("pty")),
            },
        };
        let predict = f.text(3).map_err(protocol)?;
        Ok(Request {
            command,
            env,
            pty,
            predict,
        })
    }
}

/// Decodes an embedded session request body strictly.
fn decode_body(kind: &str, value: Value) -> Result<Body, Error> {
    channel::decode_request(kind, &cbor::encode(&value)).map_err(protocol)
}

fn encode_winch(w: &Winch) -> Result<Vec<u8>, Error> {
    record(KIND_WINCH, body_value(&Body::Winch(w.clone())))
}

fn decode_winch(body: Value) -> Result<Winch, Error> {
    match decode_body(channel::REQUEST_WINCH, body)? {
        Body::Winch(w) => Ok(w),
        _ => Err(protocol("winch")),
    }
}

impl Exit {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut fields = vec![(0, uint(self.code.max(0)))];
        if !self.error.is_empty() {
            fields.push((1, Value::Text(self.error.clone())));
        }
        record(KIND_EXIT, IntMap::build(fields))
    }

    fn decode(body: Value) -> Result<Exit, Error> {
        let mut f = IntMap::new(body, 2).map_err(protocol)?;
        let code = f.u32(0).map_err(protocol)?;
        Ok(Exit {
            code: i32::try_from(code).map_err(|_| protocol("exit code"))?,
            error: f.text(1).map_err(protocol)?,
        })
    }
}

/// Splits a record into its kind and body.
fn decode_record(record: &[u8]) -> Result<(u8, Value), Error> {
    let value = cbor::decode(record, &LIMITS).map_err(protocol)?;
    let mut f = IntMap::new(value, 2).map_err(protocol)?;
    let kind = u8::try_from(f.u32(0).map_err(protocol)?).map_err(|_| protocol("kind"))?;
    let body = f.take(1).ok_or_else(|| protocol("no body"))?;
    Ok((kind, body))
}

/// Reads one length-prefixed record.
fn read_record(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 2];
    r.read_exact(&mut head)?;
    let mut record = vec![0u8; usize::from(u16::from_be_bytes(head))];
    r.read_exact(&mut record)?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_names_follow_the_spec() {
        let path = socket_path(
            Path::new("/run/u/noisesh"),
            "build.example.net:7447",
            "d",
            "Noise_XX_x25519_ChaChaPoly_BLAKE2b",
        );
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(SOCKET_PREFIX));
        assert_eq!(name.len(), SOCKET_PREFIX.len() + 2 * HASH_SIZE);
        let mut manual = blake2b_simd::Params::new().hash_length(16).to_state();
        manual.update(
            b"noisesh-master-v1\0build.example.net:7447\0d\0Noise_XX_x25519_ChaChaPoly_BLAKE2b\0",
        );
        let want: String = manual
            .finalize()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(&name[SOCKET_PREFIX.len()..], want);
    }

    #[test]
    fn records_round_trip() {
        let request = Request {
            command: "cat; exit 9".into(),
            env: vec![Env {
                name: "GIT_PROTOCOL".into(),
                value: "version=2".into(),
            }],
            pty: Some(Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
                modes: [(53, 1)].into_iter().collect(),
                ..Pty::default()
            }),
            predict: "always".into(),
        };
        let rec = request.encode().unwrap();
        let (kind, body) = decode_record(&rec[2..]).unwrap();
        assert_eq!(kind, KIND_REQUEST);
        assert_eq!(Request::decode(body).unwrap(), request);
        let bare = Request {
            command: String::new(),
            ..Request::default()
        };
        // Go's encoding: {0: 1, 1: {0: ""}}.
        assert_eq!(bare.encode().unwrap(), [0, 7, 0xa2, 0, 1, 1, 0xa1, 0, 0x60]);
        let exit = Exit {
            code: 9,
            error: String::new(),
        };
        let rec = exit.encode().unwrap();
        assert_eq!(rec, [0, 7, 0xa2, 0, 3, 1, 0xa1, 0, 9]);
        let (kind, body) = decode_record(&rec[2..]).unwrap();
        assert_eq!((kind, Exit::decode(body).unwrap()), (KIND_EXIT, exit));
        let w = Winch {
            cols: 100,
            rows: 30,
            ..Winch::default()
        };
        let rec = encode_winch(&w).unwrap();
        let (kind, body) = decode_record(&rec[2..]).unwrap();
        assert_eq!((kind, decode_winch(body).unwrap()), (KIND_WINCH, w));
        // Unknown keys are refused.
        let bad = record(
            KIND_EXIT,
            IntMap::build(vec![(0, uint(1u8)), (5, uint(1u8))]),
        )
        .unwrap();
        let (_, body) = decode_record(&bad[2..]).unwrap();
        assert!(Exit::decode(body).is_err());
        // The file request is Go's encode(KindFile, struct{}{}).
        assert_eq!(
            encode_file_request().unwrap(),
            [0, 5, 0xa2, 0, KIND_FILE, 1, 0xa0]
        );
    }
}

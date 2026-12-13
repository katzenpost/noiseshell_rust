//! Channels, the noisesh equivalent of SSH channels: channel types, the
//! typed CBOR bodies of session requests (spec section 4), and the registry
//! that routes a peer's open to the code for its type.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use crate::cbor::{self, IntMap, Value};
use crate::frame::{self, Params};
use crate::mux::Incoming;
use crate::mux::{self, OPEN_ERR_REFUSED, OPEN_ERR_UNKNOWN_TYPE};

/// An interactive or command session.
pub const TYPE_SESSION: &str = "session";
/// File mode (phase 4).
pub const TYPE_FILE: &str = "file";
/// A TCP connection from the client side.
pub const TYPE_DIRECT_TCP: &str = "direct_tcp";
/// A TCP connection from the server side.
pub const TYPE_FORWARDED_TCP: &str = "forwarded_tcp";

/// Asks for a pseudo-terminal.
pub const REQUEST_PTY: &str = "pty";
/// Sets an environment variable.
pub const REQUEST_ENV: &str = "env";
/// Starts the login shell.
pub const REQUEST_SHELL: &str = "shell";
/// Runs a command.
pub const REQUEST_EXEC: &str = "exec";
/// Starts a named subsystem.
pub const REQUEST_SUBSYSTEM: &str = "subsystem";
/// Reports a terminal size change.
pub const REQUEST_WINCH: &str = "winch";
/// Delivers a signal.
pub const REQUEST_SIGNAL: &str = "signal";
/// Reports the command's exit status.
pub const REQUEST_EXIT_STATUS: &str = "exit_status";
/// Reports that the command died from a signal.
pub const REQUEST_EXIT_SIGNAL: &str = "exit_signal";

/// Every session request kind.
pub const REQUESTS: [&str; 9] = [
    REQUEST_PTY,
    REQUEST_ENV,
    REQUEST_SHELL,
    REQUEST_EXEC,
    REQUEST_SUBSYSTEM,
    REQUEST_WINCH,
    REQUEST_SIGNAL,
    REQUEST_EXIT_STATUS,
    REQUEST_EXIT_SIGNAL,
];

/// The `open_err` message of a channel type that a later phase implements.
const NOT_IMPLEMENTED: &str = "channel type not implemented in this phase";

/// How long after a keystroke reaches the PTY the server sends `echo_ack`.
pub const ECHO_ACK_DELAY: Duration = Duration::from_millis(50);

/// Why a request body could not be decoded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A request kind this module does not define.
    #[error("channel: unknown request kind {0:?}")]
    UnknownRequest(String),
    /// The params are not the kind's body.
    #[error("channel: decode {kind}: {source}")]
    Body {
        /// The request kind.
        kind: String,
        /// What was wrong.
        source: cbor::Error,
    },
    /// A peer opened a channel type no opener is registered for.
    #[error("channel: unknown channel type {0:?}")]
    UnknownType(String),
    /// A peer opened a channel type that a later phase implements.
    #[error("channel: type not implemented in this phase: {0}")]
    NotImplemented(String),
    /// Accepting or rejecting the open failed.
    #[error(transparent)]
    Mux(#[from] mux::Error),
}

/// The typed params of one session request kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// `pty`.
    Pty(Pty),
    /// `env`.
    Env(Env),
    /// `shell`.
    Shell(Shell),
    /// `exec`.
    Exec(Exec),
    /// `subsystem`.
    Subsystem(Subsystem),
    /// `winch`.
    Winch(Winch),
    /// `signal`.
    Signal(Signal),
    /// `exit_status`.
    ExitStatus(ExitStatus),
    /// `exit_signal`.
    ExitSignal(ExitSignal),
}

/// Asks for a pseudo-terminal. Modes are RFC 4254 section 8 terminal
/// modes, opcode to value; absent means the server's defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pty {
    /// The `TERM` value.
    pub term: String,
    /// Width in characters.
    pub cols: u32,
    /// Height in characters.
    pub rows: u32,
    /// Width in pixels; 0 is left out.
    pub x_pixels: u32,
    /// Height in pixels; 0 is left out.
    pub y_pixels: u32,
    /// Terminal modes, opcode to value; empty is left out.
    pub modes: BTreeMap<u8, u32>,
    /// Asks for `echo_ack` markers in the output (phase 5b, for
    /// predictive local echo); the server sends none otherwise. False is
    /// left out.
    pub echo_ack: bool,
}

/// Sets one environment variable for the session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    /// The variable name.
    pub name: String,
    /// Its value.
    pub value: String,
}

/// Starts the user's login shell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shell;

/// Runs one command string (argv joined by single spaces, as ssh does).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exec {
    /// The command line.
    pub command: String,
}

/// Starts a named subsystem.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subsystem {
    /// The subsystem name.
    pub name: String,
}

/// Reports a terminal size change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Winch {
    /// Width in characters.
    pub cols: u32,
    /// Height in characters.
    pub rows: u32,
    /// Width in pixels; 0 is left out.
    pub x_pixels: u32,
    /// Height in pixels; 0 is left out.
    pub y_pixels: u32,
}

/// Delivers a signal by name, without the `SIG` prefix (RFC 4254 6.9).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signal {
    /// The signal name, such as `INT`.
    pub name: String,
}

/// Reports the command's exit status (server to client).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitStatus {
    /// The exit status.
    pub status: u32,
}

/// Reports that the command died from a signal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitSignal {
    /// The signal name, without the `SIG` prefix.
    pub signal: String,
    /// Whether a core was dumped; false is left out.
    pub core_dumped: bool,
    /// A message; empty is left out.
    pub message: String,
}

impl Body {
    /// The request kind this body belongs to.
    #[must_use]
    pub fn request_kind(&self) -> &'static str {
        match self {
            Body::Pty(_) => REQUEST_PTY,
            Body::Env(_) => REQUEST_ENV,
            Body::Shell(_) => REQUEST_SHELL,
            Body::Exec(_) => REQUEST_EXEC,
            Body::Subsystem(_) => REQUEST_SUBSYSTEM,
            Body::Winch(_) => REQUEST_WINCH,
            Body::Signal(_) => REQUEST_SIGNAL,
            Body::ExitStatus(_) => REQUEST_EXIT_STATUS,
            Body::ExitSignal(_) => REQUEST_EXIT_SIGNAL,
        }
    }

    /// The body as a CBOR map, for embedding in other messages (the
    /// connection master's request).
    #[must_use]
    pub fn to_value(&self) -> Value {
        IntMap::build(self.fields())
    }

    /// The map fields; zero optional fields are left out, as Go's
    /// `omitempty` does.
    fn fields(&self) -> Vec<(u64, Value)> {
        let mut fields = Vec::new();
        match self {
            Body::Pty(p) => {
                fields.push((0, text(&p.term)));
                fields.push((1, uint(p.cols)));
                fields.push((2, uint(p.rows)));
                push_nonzero(&mut fields, 3, p.x_pixels);
                push_nonzero(&mut fields, 4, p.y_pixels);
                if !p.modes.is_empty() {
                    let modes = p
                        .modes
                        .iter()
                        .map(|(op, v)| (Value::Integer(i128::from(*op)), uint(*v)))
                        .collect();
                    fields.push((5, Value::Map(modes)));
                }
                if p.echo_ack {
                    fields.push((6, Value::Bool(true)));
                }
            }
            Body::Env(e) => {
                fields.push((0, text(&e.name)));
                fields.push((1, text(&e.value)));
            }
            Body::Shell(Shell) => {}
            Body::Exec(e) => fields.push((0, text(&e.command))),
            Body::Subsystem(s) => fields.push((0, text(&s.name))),
            Body::Winch(w) => {
                fields.push((0, uint(w.cols)));
                fields.push((1, uint(w.rows)));
                push_nonzero(&mut fields, 2, w.x_pixels);
                push_nonzero(&mut fields, 3, w.y_pixels);
            }
            Body::Signal(s) => fields.push((0, text(&s.name))),
            Body::ExitStatus(e) => fields.push((0, uint(e.status))),
            Body::ExitSignal(e) => {
                fields.push((0, text(&e.signal)));
                if e.core_dumped {
                    fields.push((1, Value::Bool(true)));
                }
                if !e.message.is_empty() {
                    fields.push((2, text(&e.message)));
                }
            }
        }
        fields
    }
}

/// Encodes a body as a request frame's params.
#[must_use]
pub fn encode_request(body: &Body) -> Params {
    cbor::encode(&IntMap::build(body.fields()))
}

/// Decodes a request frame's params for its kind. Empty params decode as
/// the zero body.
///
/// # Errors
///
/// Returns [`Error::UnknownRequest`] for an undefined kind and
/// [`Error::Body`] for params that are not the kind's body.
pub fn decode_request(kind: &str, params: &[u8]) -> Result<Body, Error> {
    let key_count = key_count(kind).ok_or_else(|| Error::UnknownRequest(kind.to_string()))?;
    decode_body(kind, key_count, params).map_err(|source| Error::Body {
        kind: kind.to_string(),
        source,
    })
}

/// How many map keys the body of a request kind defines (keys 0 up to it).
fn key_count(kind: &str) -> Option<u64> {
    let count = match kind {
        REQUEST_SHELL => 0,
        REQUEST_EXEC | REQUEST_SUBSYSTEM | REQUEST_SIGNAL | REQUEST_EXIT_STATUS => 1,
        REQUEST_ENV => 2,
        REQUEST_EXIT_SIGNAL => 3,
        REQUEST_WINCH => 4,
        REQUEST_PTY => 7,
        _ => return None,
    };
    Some(count)
}

fn decode_body(kind: &str, key_count: u64, params: &[u8]) -> Result<Body, cbor::Error> {
    let value = if params.is_empty() {
        Value::Map(Vec::new())
    } else {
        cbor::decode(params, &frame::LIMITS)?
    };
    let mut f = IntMap::new(value, key_count)?;
    let body = match kind {
        REQUEST_PTY => Body::Pty(Pty {
            term: f.text(0)?,
            cols: f.u32(1)?,
            rows: f.u32(2)?,
            x_pixels: f.u32(3)?,
            y_pixels: f.u32(4)?,
            modes: decode_modes(f.take(5))?,
            echo_ack: f.bool(6)?,
        }),
        REQUEST_ENV => Body::Env(Env {
            name: f.text(0)?,
            value: f.text(1)?,
        }),
        REQUEST_SHELL => Body::Shell(Shell),
        REQUEST_EXEC => Body::Exec(Exec {
            command: f.text(0)?,
        }),
        REQUEST_SUBSYSTEM => Body::Subsystem(Subsystem { name: f.text(0)? }),
        REQUEST_WINCH => Body::Winch(Winch {
            cols: f.u32(0)?,
            rows: f.u32(1)?,
            x_pixels: f.u32(2)?,
            y_pixels: f.u32(3)?,
        }),
        REQUEST_SIGNAL => Body::Signal(Signal { name: f.text(0)? }),
        REQUEST_EXIT_STATUS => Body::ExitStatus(ExitStatus { status: f.u32(0)? }),
        REQUEST_EXIT_SIGNAL => Body::ExitSignal(ExitSignal {
            signal: f.text(0)?,
            core_dumped: f.bool(1)?,
            message: f.text(2)?,
        }),
        other => return Err(cbor::Error::Malformed(format!("no body for {other:?}"))),
    };
    Ok(body)
}

/// Decodes a pty request's modes map: opcodes that fit a byte and values
/// that fit 32 bits, as Go's `map[uint8]uint32` does.
fn decode_modes(value: Option<Value>) -> Result<BTreeMap<u8, u32>, cbor::Error> {
    let mut modes = BTreeMap::new();
    let pairs = match value {
        None => return Ok(modes),
        Some(Value::Map(pairs)) => pairs,
        Some(_) => return Err(modes_type()),
    };
    for (op, v) in pairs {
        let (Value::Integer(op), Value::Integer(v)) = (op, v) else {
            return Err(modes_type());
        };
        let op = u8::try_from(op).map_err(|_| cbor::Error::OutOfRange("5".to_string()))?;
        let v = u32::try_from(v).map_err(|_| cbor::Error::OutOfRange("5".to_string()))?;
        modes.insert(op, v);
    }
    Ok(modes)
}

fn modes_type() -> cbor::Error {
    cbor::Error::WrongType {
        field: "5".to_string(),
        expected: "map of unsigned integers",
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn uint(n: u32) -> Value {
    Value::Integer(i128::from(n))
}

fn push_nonzero(fields: &mut Vec<(u64, Value)>, key: u64, n: u32) {
    if n != 0 {
        fields.push((key, uint(n)));
    }
}

/// Handles a peer's open of one channel type: accepts or rejects it and
/// runs the channel.
pub type Opener = Box<dyn Fn(Incoming) -> Result<(), Error> + Send + Sync>;

/// Routes each peer open to the opener for its channel type.
pub struct Registry {
    openers: HashMap<String, Opener>,
}

impl Default for Registry {
    /// The v1 types that exist so far: `session` and `file`, as stubs that
    /// refuse until phases 2 and 4.
    fn default() -> Registry {
        let mut registry = Registry {
            openers: HashMap::new(),
        };
        registry.register(TYPE_SESSION, Box::new(not_implemented));
        registry.register(TYPE_FILE, Box::new(not_implemented));
        registry
    }
}

impl Registry {
    /// Registers (or replaces) the opener of a channel type.
    pub fn register(&mut self, channel_type: &str, opener: Opener) {
        self.openers.insert(channel_type.to_string(), opener);
    }

    /// Routes one peer open. An unknown type is rejected with
    /// [`OPEN_ERR_UNKNOWN_TYPE`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownType`] for an unknown type and the opener's
    /// error otherwise.
    pub fn serve(&self, incoming: impl Into<Incoming>) -> Result<(), Error> {
        let incoming = incoming.into();
        let channel_type = incoming.channel_type().to_string();
        if let Some(opener) = self.openers.get(&channel_type) {
            return opener(incoming);
        }
        let message = format!("unknown channel type {channel_type}");
        incoming.reject(OPEN_ERR_UNKNOWN_TYPE, &message)?;
        Err(Error::UnknownType(channel_type))
    }
}

fn not_implemented(incoming: Incoming) -> Result<(), Error> {
    let channel_type = incoming.channel_type().to_string();
    incoming.reject(OPEN_ERR_REFUSED, NOT_IMPLEMENTED)?;
    Err(Error::NotImplemented(channel_type))
}

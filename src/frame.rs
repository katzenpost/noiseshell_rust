//! Frames: the CBOR envelope `{0: kind, 1: body}` and the body of each kind
//! (spec section 4). Encodings are byte-identical to Go's.

use crate::cbor::{self, IntMap, Limits, Value};

/// The largest `bytes` of a data or stderr frame.
pub const MAX_PAYLOAD: usize = 32 * 1024;
/// Room for the envelope, the body map and short fields around a payload.
const MAX_OVERHEAD: usize = 256;
/// The largest encoded frame the decoder accepts.
pub const MAX_FRAME_SIZE: usize = MAX_PAYLOAD + MAX_OVERHEAD;

/// The decoder limits of one frame: envelope, body and params with some
/// slack. `max_map_pairs` must hold a pty request's modes map (about fifty
/// RFC 4254 opcodes).
pub const LIMITS: Limits = Limits {
    max_depth: 8,
    max_array_len: 16,
    max_map_pairs: 128,
};

const KEY_KIND: u64 = 0;
const KEY_BODY: u64 = 1;
const ENVELOPE_KEYS: u64 = 2;

/// Opaque request or open parameters: an encoded CBOR map whose keys the
/// channel type or request kind defines. Empty means absent.
pub type Params = Vec<u8>;

/// Why a frame could not be encoded or decoded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The encoded frame exceeds [`MAX_FRAME_SIZE`].
    #[error("frame: encoded frame exceeds {MAX_FRAME_SIZE} bytes")]
    TooLarge,
    /// The kind is not one of [`Kind`].
    #[error("frame: unknown frame kind {0}")]
    UnknownKind(u64),
    /// A data or stderr payload exceeds [`MAX_PAYLOAD`].
    #[error("frame: payload exceeds {MAX_PAYLOAD} bytes")]
    Payload,
    /// The envelope or body is not valid strict CBOR of the right shape.
    #[error("frame: {0}")]
    Cbor(#[from] cbor::Error),
}

/// A frame kind; the numbers are part of the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// [`Frame::Open`].
    Open = 1,
    /// [`Frame::OpenOk`].
    OpenOk = 2,
    /// [`Frame::OpenErr`].
    OpenErr = 3,
    /// [`Frame::Data`].
    Data = 4,
    /// [`Frame::Stderr`].
    Stderr = 5,
    /// [`Frame::Credit`].
    Credit = 6,
    /// [`Frame::Eof`].
    Eof = 7,
    /// [`Frame::Eor`].
    Eor = 8,
    /// [`Frame::Close`].
    Close = 9,
    /// [`Frame::Request`].
    Request = 10,
    /// [`Frame::Reply`].
    Reply = 11,
    /// [`Frame::Global`].
    Global = 12,
    /// [`Frame::GlobalReply`].
    GlobalReply = 13,
    /// [`Frame::Rekey`].
    Rekey = 14,
    /// [`Frame::Ping`].
    Ping = 15,
    /// [`Frame::Pong`].
    Pong = 16,
    /// [`Frame::EchoAck`].
    EchoAck = 17,
    /// [`Frame::Refused`].
    Refused = 18,
}

/// One frame. `ch` is always the recipient's channel id, except in
/// [`Frame::Open`] and [`Frame::OpenOk`] (see there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Asks the peer to open a channel; `ch` is the opener's id.
    Open {
        /// The opener's channel id.
        ch: u32,
        /// The channel type, such as `session`.
        channel_type: String,
        /// The opener's receive window.
        window: u32,
        /// Type-specific parameters.
        params: Params,
    },
    /// Accepts an open.
    OpenOk {
        /// The opener's channel id.
        ch: u32,
        /// The acceptor's channel id.
        peer_ch: u32,
        /// The acceptor's receive window.
        window: u32,
    },
    /// Refuses an open.
    OpenErr {
        /// The opener's channel id.
        ch: u32,
        /// 1 unknown type, 2 refused, 3 resource.
        code: u32,
        /// A human-readable reason.
        message: String,
    },
    /// Channel bytes.
    Data {
        /// The recipient's channel id.
        ch: u32,
        /// At most [`MAX_PAYLOAD`] bytes.
        bytes: Vec<u8>,
    },
    /// Extended (stderr) bytes.
    Stderr {
        /// The recipient's channel id.
        ch: u32,
        /// At most [`MAX_PAYLOAD`] bytes.
        bytes: Vec<u8>,
    },
    /// Grants the sender more window.
    Credit {
        /// The recipient's channel id.
        ch: u32,
        /// How many more bytes the recipient may send.
        bytes: u32,
    },
    /// The sender writes no more on the channel.
    Eof {
        /// The recipient's channel id.
        ch: u32,
    },
    /// The sender reads no more on the channel.
    Eor {
        /// The recipient's channel id.
        ch: u32,
    },
    /// Ends the channel in both directions.
    Close {
        /// The recipient's channel id.
        ch: u32,
    },
    /// A channel request, answered by one [`Frame::Reply`] with the same id.
    Request {
        /// The recipient's channel id.
        ch: u32,
        /// Per channel per sender.
        id: u32,
        /// The request kind, such as `exec`.
        kind: String,
        /// The kind's body.
        params: Params,
    },
    /// Answers a request.
    Reply {
        /// The recipient's channel id.
        ch: u32,
        /// The request's id.
        id: u32,
        /// Whether the request succeeded.
        ok: bool,
        /// Kind-specific results.
        params: Params,
    },
    /// A connection-wide request; none are defined in v1.
    Global {
        /// The request id.
        id: u32,
        /// The request kind.
        kind: String,
        /// The kind's body.
        params: Params,
    },
    /// Answers a global request.
    GlobalReply {
        /// The request's id.
        id: u32,
        /// Whether the request succeeded.
        ok: bool,
        /// Kind-specific results.
        params: Params,
    },
    /// The last frame under the sender's current key.
    Rekey,
    /// Asks for a [`Frame::Pong`].
    Ping,
    /// Answers a ping.
    Pong,
    /// Input up to byte `input_seq` reached the PTY, and the first
    /// `output_offset` bytes of the channel's data show its effect: the
    /// sender's count of data bytes it had queued on the channel before
    /// this frame (phase 5b, spec 5.1).
    EchoAck {
        /// The recipient's channel id.
        ch: u32,
        /// The data bytes the client has sent on the channel.
        input_seq: u64,
        /// The data bytes the sender queued on the channel before it.
        output_offset: u64,
    },
    /// The server's only post-handshake message to a client it does not
    /// authorize: the connection ends after it. It carries no reason on
    /// purpose, so a probe learns neither whether the account exists nor
    /// which key would have been accepted.
    Refused,
}

impl Kind {
    fn from_number(number: u64) -> Option<Kind> {
        let kind = match number {
            1 => Kind::Open,
            2 => Kind::OpenOk,
            3 => Kind::OpenErr,
            4 => Kind::Data,
            5 => Kind::Stderr,
            6 => Kind::Credit,
            7 => Kind::Eof,
            8 => Kind::Eor,
            9 => Kind::Close,
            10 => Kind::Request,
            11 => Kind::Reply,
            12 => Kind::Global,
            13 => Kind::GlobalReply,
            14 => Kind::Rekey,
            15 => Kind::Ping,
            16 => Kind::Pong,
            17 => Kind::EchoAck,
            18 => Kind::Refused,
            _ => return None,
        };
        Some(kind)
    }

    /// How many body keys the kind defines (keys are 0 up to this).
    fn key_count(self) -> u64 {
        match self {
            Kind::Rekey | Kind::Ping | Kind::Pong | Kind::Refused => 0,
            Kind::Eof | Kind::Eor | Kind::Close => 1,
            Kind::Data | Kind::Stderr | Kind::Credit => 2,
            Kind::OpenOk | Kind::OpenErr | Kind::Global | Kind::GlobalReply | Kind::EchoAck => 3,
            Kind::Open | Kind::Request | Kind::Reply => 4,
        }
    }
}

impl Frame {
    /// The frame's kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Frame::Open { .. } => Kind::Open,
            Frame::OpenOk { .. } => Kind::OpenOk,
            Frame::OpenErr { .. } => Kind::OpenErr,
            Frame::Data { .. } => Kind::Data,
            Frame::Stderr { .. } => Kind::Stderr,
            Frame::Credit { .. } => Kind::Credit,
            Frame::Eof { .. } => Kind::Eof,
            Frame::Eor { .. } => Kind::Eor,
            Frame::Close { .. } => Kind::Close,
            Frame::Request { .. } => Kind::Request,
            Frame::Reply { .. } => Kind::Reply,
            Frame::Global { .. } => Kind::Global,
            Frame::GlobalReply { .. } => Kind::GlobalReply,
            Frame::Rekey => Kind::Rekey,
            Frame::Ping => Kind::Ping,
            Frame::Pong => Kind::Pong,
            Frame::EchoAck { .. } => Kind::EchoAck,
            Frame::Refused => Kind::Refused,
        }
    }

    /// Encodes the frame as its envelope.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Payload`] for a data or stderr payload over
    /// [`MAX_PAYLOAD`], and [`Error::Cbor`] if params are not valid CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check_payload()?;
        let envelope = IntMap::build(vec![
            (KEY_KIND, uint(self.kind() as u64)),
            (KEY_BODY, IntMap::build(self.body_fields()?)),
        ]);
        Ok(cbor::encode(&envelope))
    }

    /// Decodes one envelope.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] for oversize, malformed or non-strict input, an
    /// unknown kind or an oversize payload.
    pub fn decode(bytes: &[u8]) -> Result<Frame, Error> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(Error::TooLarge);
        }
        Frame::from_value(cbor::decode(bytes, &LIMITS)?)
    }

    /// Turns a decoded envelope into a frame.
    ///
    /// # Errors
    ///
    /// As [`Frame::decode`].
    pub fn from_value(envelope: Value) -> Result<Frame, Error> {
        let mut envelope = IntMap::new(envelope, ENVELOPE_KEYS)?;
        let number = envelope.u64(KEY_KIND)?;
        if number > u64::from(u8::MAX) {
            return Err(cbor::Error::OutOfRange("kind".to_string()).into());
        }
        let kind = Kind::from_number(number).ok_or(Error::UnknownKind(number))?;
        let body = envelope
            .take(KEY_BODY)
            .ok_or_else(|| cbor::Error::Malformed("frame has no body".to_string()))?;
        let frame = Frame::from_body(kind, IntMap::new(body, kind.key_count())?)?;
        frame.check_payload()?;
        Ok(frame)
    }

    fn from_body(kind: Kind, mut f: IntMap) -> Result<Frame, Error> {
        let frame = match kind {
            Kind::Open => Frame::Open {
                ch: f.u32(0)?,
                channel_type: f.text(1)?,
                window: f.u32(2)?,
                params: f.raw(3),
            },
            Kind::OpenOk => Frame::OpenOk {
                ch: f.u32(0)?,
                peer_ch: f.u32(1)?,
                window: f.u32(2)?,
            },
            Kind::OpenErr => Frame::OpenErr {
                ch: f.u32(0)?,
                code: f.u32(1)?,
                message: f.text(2)?,
            },
            Kind::Data => Frame::Data {
                ch: f.u32(0)?,
                bytes: f.bytes(1)?,
            },
            Kind::Stderr => Frame::Stderr {
                ch: f.u32(0)?,
                bytes: f.bytes(1)?,
            },
            Kind::Credit => Frame::Credit {
                ch: f.u32(0)?,
                bytes: f.u32(1)?,
            },
            Kind::Eof => Frame::Eof { ch: f.u32(0)? },
            Kind::Eor => Frame::Eor { ch: f.u32(0)? },
            Kind::Close => Frame::Close { ch: f.u32(0)? },
            Kind::Request => Frame::Request {
                ch: f.u32(0)?,
                id: f.u32(1)?,
                kind: f.text(2)?,
                params: f.raw(3),
            },
            Kind::Reply => Frame::Reply {
                ch: f.u32(0)?,
                id: f.u32(1)?,
                ok: f.bool(2)?,
                params: f.raw(3),
            },
            Kind::Global => Frame::Global {
                id: f.u32(0)?,
                kind: f.text(1)?,
                params: f.raw(2),
            },
            Kind::GlobalReply => Frame::GlobalReply {
                id: f.u32(0)?,
                ok: f.bool(1)?,
                params: f.raw(2),
            },
            Kind::Rekey => Frame::Rekey,
            Kind::Ping => Frame::Ping,
            Kind::Pong => Frame::Pong,
            Kind::Refused => Frame::Refused,
            Kind::EchoAck => Frame::EchoAck {
                ch: f.u32(0)?,
                input_seq: f.u64(1)?,
                output_offset: f.u64(2)?,
            },
        };
        Ok(frame)
    }

    /// The body map's fields. Empty params are left out, as Go's
    /// `omitempty` does.
    fn body_fields(&self) -> Result<Vec<(u64, Value)>, Error> {
        let (mut fields, params) = match self {
            Frame::Open {
                ch,
                channel_type,
                window,
                params,
            } => (
                vec![
                    (0, uint32(*ch)),
                    (1, text(channel_type)),
                    (2, uint32(*window)),
                ],
                Some((3, params)),
            ),
            Frame::OpenOk {
                ch,
                peer_ch,
                window,
            } => (
                vec![
                    (0, uint32(*ch)),
                    (1, uint32(*peer_ch)),
                    (2, uint32(*window)),
                ],
                None,
            ),
            Frame::OpenErr { ch, code, message } => (
                vec![(0, uint32(*ch)), (1, uint32(*code)), (2, text(message))],
                None,
            ),
            Frame::Data { ch, bytes } | Frame::Stderr { ch, bytes } => (
                vec![(0, uint32(*ch)), (1, Value::Bytes(bytes.clone()))],
                None,
            ),
            Frame::Credit { ch, bytes } => (vec![(0, uint32(*ch)), (1, uint32(*bytes))], None),
            Frame::Eof { ch } | Frame::Eor { ch } | Frame::Close { ch } => {
                (vec![(0, uint32(*ch))], None)
            }
            Frame::Request {
                ch,
                id,
                kind,
                params,
            } => (
                vec![(0, uint32(*ch)), (1, uint32(*id)), (2, text(kind))],
                Some((3, params)),
            ),
            Frame::Reply { ch, id, ok, params } => (
                vec![(0, uint32(*ch)), (1, uint32(*id)), (2, Value::Bool(*ok))],
                Some((3, params)),
            ),
            Frame::Global { id, kind, params } => {
                (vec![(0, uint32(*id)), (1, text(kind))], Some((2, params)))
            }
            Frame::GlobalReply { id, ok, params } => (
                vec![(0, uint32(*id)), (1, Value::Bool(*ok))],
                Some((2, params)),
            ),
            Frame::Rekey | Frame::Ping | Frame::Pong | Frame::Refused => (vec![], None),
            Frame::EchoAck {
                ch,
                input_seq,
                output_offset,
            } => (
                vec![
                    (0, uint32(*ch)),
                    (1, uint(*input_seq)),
                    (2, uint(*output_offset)),
                ],
                None,
            ),
        };
        if let Some((key, params)) = params
            && !params.is_empty()
        {
            fields.push((key, cbor::decode(params, &LIMITS)?));
        }
        Ok(fields)
    }

    fn check_payload(&self) -> Result<(), Error> {
        match self {
            Frame::Data { bytes, .. } | Frame::Stderr { bytes, .. }
                if bytes.len() > MAX_PAYLOAD =>
            {
                Err(Error::Payload)
            }
            _ => Ok(()),
        }
    }
}

fn uint(n: u64) -> Value {
    Value::Integer(i128::from(n))
}

fn uint32(n: u32) -> Value {
    Value::Integer(i128::from(n))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

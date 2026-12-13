//! The file mode wire format (spec section 6): length-prefixed CBOR frames,
//! the request and reply envelopes, and the params and result of every
//! operation. Encodings are byte-identical to Go's `filemode` package
//! (`filemode/testdata/vectors.json`).
//!
//! Go's struct tags decide what is left out: a field marked `omitempty` is
//! absent when zero (an optional pointer when unset), an empty list that Go
//! holds as a nil slice encodes as `null`, and everything else is always
//! present. Decoding is strict, as Go's decoder is: unknown keys, duplicate
//! keys, indefinite lengths and tags are refused, and an absent or `null`
//! field is its zero value.

use std::io::Read;

use crate::cbor::{self, IntMap, Limits, Value};

use super::error::Error;
use super::{FRAME_HEADER_SIZE, Handle, MAX_ENTRIES_PER_PAGE, MAX_FRAME};

/// The decoder limits of one frame: nesting for the deepest result (a tree
/// page's entry's time), and up to 65536 entries in a page.
pub const LIMITS: Limits = Limits {
    max_depth: 8,
    max_array_len: MAX_ENTRIES_PER_PAGE,
    max_map_pairs: 32,
};

/// A params or result map, one struct per operation.
pub trait Message: Sized {
    /// The CBOR map.
    fn to_value(&self) -> Value;

    /// Reads the CBOR map strictly.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not the map of this message.
    fn from_value(value: Value) -> Result<Self, cbor::Error>;
}

/// Decodes params or a result strictly; absent (or `null`) is the zero
/// message, as in Go.
///
/// # Errors
///
/// Returns [`Error::Protocol`] if the value is not the message's map.
pub fn unmarshal<M: Message>(value: Option<Value>) -> Result<M, Error> {
    let value = match value {
        None | Some(Value::Null) => Value::Map(Vec::new()),
        Some(v) => v,
    };
    M::from_value(value).map_err(|e| Error::Protocol(format!("{}: {e}", short_type_name::<M>())))
}

fn short_type_name<M>() -> &'static str {
    let name = std::any::type_name::<M>();
    name.rsplit("::").next().unwrap_or(name)
}

/// One client frame: `{0: id, 1: op, ? 2: params}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Chosen by the client, matched by the reply.
    pub id: u32,
    /// The operation name.
    pub op: String,
    /// The operation's params, if any.
    pub params: Option<Value>,
}

/// One server frame: `{0: id, 1: code, ? 2: msg, ? 3: result}`. The hello
/// carries id 0 and is sent unsolicited once the channel is open.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reply {
    /// The request's id.
    pub id: u32,
    /// 0 for success, otherwise an error code.
    pub code: u32,
    /// The error's detail; empty is left out.
    pub msg: String,
    /// The operation's result, if any.
    pub result: Option<Value>,
}

impl Request {
    /// The encoded envelope.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.id)), (1, text(&self.op))];
        if let Some(params) = &self.params {
            fields.push((2, params.clone()));
        }
        IntMap::build(fields)
    }

    /// Reads an envelope.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not a request.
    pub fn from_value(value: Value) -> Result<Request, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(Request {
            id: f.u32(0)?,
            op: f.text(1)?,
            params: f.take(2),
        })
    }
}

impl Reply {
    /// The encoded envelope.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.id)), (1, uint(self.code))];
        if !self.msg.is_empty() {
            fields.push((2, text(&self.msg)));
        }
        if let Some(result) = &self.result {
            fields.push((3, result.clone()));
        }
        IntMap::build(fields)
    }

    /// Reads an envelope.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not a reply.
    pub fn from_value(value: Value) -> Result<Reply, cbor::Error> {
        let mut f = IntMap::new(value, 4)?;
        Ok(Reply {
            id: f.u32(0)?,
            code: f.u32(1)?,
            msg: f.text(2)?,
            result: f.take(3),
        })
    }

    /// A success reply with a result.
    #[must_use]
    pub fn ok(id: u32, result: &impl Message) -> Reply {
        Reply {
            id,
            result: Some(result.to_value()),
            ..Reply::default()
        }
    }
}

/// Encodes one frame: the length prefix and the CBOR of `value`.
///
/// # Errors
///
/// Returns [`Error::FrameTooLarge`] if the encoding exceeds [`MAX_FRAME`].
pub fn encode_frame(value: &Value) -> Result<Vec<u8>, Error> {
    let body = cbor::encode(value);
    if body.len() > MAX_FRAME {
        return Err(Error::FrameTooLarge);
    }
    let length = u32::try_from(body.len()).map_err(|_| Error::FrameTooLarge)?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + body.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Reads one frame and decodes its CBOR; `None` is the end of the stream
/// before a frame began.
///
/// # Errors
///
/// Returns [`Error::FrameTooLarge`] for a length over [`MAX_FRAME`],
/// [`Error::Protocol`] for CBOR that is not strict, and [`Error::Io`] when
/// the stream fails or ends inside a frame.
pub fn read_frame(r: &mut impl Read) -> Result<Option<Value>, Error> {
    let mut header = [0; FRAME_HEADER_SIZE];
    let mut filled = 0;
    while filled < header.len() {
        match r.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(|_| Error::FrameTooLarge)?;
    if length > MAX_FRAME {
        return Err(Error::FrameTooLarge);
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    cbor::decode(&body, &LIMITS)
        .map(Some)
        .map_err(|e| Error::Protocol(e.to_string()))
}

/// The server's first reply: its limits and what it supports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hello {
    /// The protocol version, [`VERSION`](super::VERSION).
    pub version: u32,
    /// The largest complete read.
    pub max_read: u32,
    /// The largest complete write.
    pub max_write: u32,
    /// The most handles open at once.
    pub max_handles: u32,
    /// The operations this server performs.
    pub ops: Vec<String>,
    /// The attribute keys it can provide.
    pub attrs: Vec<u8>,
    /// Whether it refuses every writing operation.
    pub read_only: bool,
}

impl Message for Hello {
    fn to_value(&self) -> Value {
        let mut fields = vec![
            (0, uint(self.version)),
            (1, uint(self.max_read)),
            (2, uint(self.max_write)),
            (3, uint(self.max_handles)),
            (4, text_list(&self.ops)),
            (5, nil_bytes(&self.attrs)),
        ];
        if self.read_only {
            fields.push((6, Value::Bool(true)));
        }
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<Hello, cbor::Error> {
        let mut f = IntMap::new(value, 7)?;
        Ok(Hello {
            version: f.u32(0)?,
            max_read: f.u32(1)?,
            max_write: f.u32(2)?,
            max_handles: f.u32(3)?,
            ops: take_text_list(&mut f, 4)?,
            attrs: take_byte_list(&mut f, 5)?,
            read_only: f.bool(6)?,
        })
    }
}

/// A timestamp attribute: `[sec, nsec]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub sec: i64,
    /// Nanoseconds.
    pub nsec: u32,
}

impl Time {
    fn to_value(self) -> Value {
        Value::Array(vec![Value::Integer(i128::from(self.sec)), uint(self.nsec)])
    }

    fn from_value(field: &str, value: Value) -> Result<Time, cbor::Error> {
        let Value::Array(items) = value else {
            return Err(wrong(field, "array"));
        };
        let [sec, nsec] = <[Value; 2]>::try_from(items).map_err(|_| wrong(field, "[sec, nsec]"))?;
        let Value::Integer(sec) = sec else {
            return Err(wrong(field, "integer"));
        };
        Ok(Time {
            sec: i64::try_from(sec).map_err(|_| cbor::Error::OutOfRange(field.to_string()))?,
            nsec: to_u32(field, nsec)?,
        })
    }
}

/// The SFTP v6 style attributes, a CBOR map with integer keys; `None`
/// means "not provided". `kind` (key 1, the type) is always present.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attrs {
    /// The file type, one of the `TYPE_` values.
    pub kind: u8,
    /// The size in bytes.
    pub size: Option<u64>,
    /// The allocation in bytes.
    pub alloc: Option<u64>,
    /// The owner's name, or the decimal uid.
    pub owner: Option<String>,
    /// The group's name, or the decimal gid.
    pub group: Option<String>,
    /// The permission, setuid, setgid and sticky bits.
    pub mode: Option<u32>,
    /// The access time.
    pub atime: Option<Time>,
    /// The modification time.
    pub mtime: Option<Time>,
    /// The status change time.
    pub ctime: Option<Time>,
    /// The birth time.
    pub btime: Option<Time>,
    /// The link count.
    pub nlink: Option<u32>,
}

impl Attrs {
    /// The encoded map.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut fields = vec![(1, uint(self.kind))];
        push_some(&mut fields, 2, self.size.map(uint));
        push_some(&mut fields, 3, self.alloc.map(uint));
        push_some(&mut fields, 4, self.owner.as_deref().map(text));
        push_some(&mut fields, 5, self.group.as_deref().map(text));
        push_some(&mut fields, 6, self.mode.map(uint));
        push_some(&mut fields, 7, self.atime.map(Time::to_value));
        push_some(&mut fields, 8, self.mtime.map(Time::to_value));
        push_some(&mut fields, 9, self.ctime.map(Time::to_value));
        push_some(&mut fields, 10, self.btime.map(Time::to_value));
        push_some(&mut fields, 11, self.nlink.map(uint));
        IntMap::build(fields)
    }

    /// Reads the map strictly.
    ///
    /// # Errors
    ///
    /// Fails if `value` is not an attribute map.
    pub fn from_value(value: Value) -> Result<Attrs, cbor::Error> {
        let mut f = IntMap::new(null_as_map(value), 12)?;
        if f.take(0).is_some() {
            return Err(cbor::Error::UnknownField("0".to_string()));
        }
        Ok(Attrs {
            kind: u8::try_from(f.u32(1)?).map_err(|_| cbor::Error::OutOfRange("1".to_string()))?,
            size: opt(f.take(2), |v| to_u64("2", v))?,
            alloc: opt(f.take(3), |v| to_u64("3", v))?,
            owner: opt(f.take(4), |v| to_text("4", v))?,
            group: opt(f.take(5), |v| to_text("5", v))?,
            mode: opt(f.take(6), |v| to_u32("6", v))?,
            atime: opt(f.take(7), |v| Time::from_value("7", v))?,
            mtime: opt(f.take(8), |v| Time::from_value("8", v))?,
            ctime: opt(f.take(9), |v| Time::from_value("9", v))?,
            btime: opt(f.take(10), |v| Time::from_value("10", v))?,
            nlink: opt(f.take(11), |v| to_u32("11", v))?,
        })
    }
}

/// `walk{dir, names, ? handle}` -> [`HandleResult`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WalkParams {
    /// The directory handle to start from.
    pub dir: Handle,
    /// The components, at most [`MAX_WALK`](super::MAX_WALK).
    pub names: Vec<String>,
    /// The handle id the client chose.
    pub handle: Option<Handle>,
}

impl Message for WalkParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.dir)), (1, text_list(&self.names))];
        push_some(&mut fields, 2, self.handle.map(uint));
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<WalkParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(WalkParams {
            dir: f.u32(0)?,
            names: take_text_list(&mut f, 1)?,
            handle: opt(f.take(2), |v| to_u32("2", v))?,
        })
    }
}

/// `openat{dir, name, access, ? mode, ? handle}` -> [`HandleResult`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenatParams {
    /// The directory handle.
    pub dir: Handle,
    /// The component.
    pub name: String,
    /// The `ACCESS_` bits.
    pub access: u32,
    /// The mode when creating, before the umask.
    pub mode: Option<u32>,
    /// The handle id the client chose.
    pub handle: Option<Handle>,
}

impl Message for OpenatParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![
            (0, uint(self.dir)),
            (1, text(&self.name)),
            (2, uint(self.access)),
        ];
        push_some(&mut fields, 3, self.mode.map(uint));
        push_some(&mut fields, 4, self.handle.map(uint));
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<OpenatParams, cbor::Error> {
        let mut f = IntMap::new(value, 5)?;
        Ok(OpenatParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
            access: f.u32(2)?,
            mode: opt(f.take(3), |v| to_u32("3", v))?,
            handle: opt(f.take(4), |v| to_u32("4", v))?,
        })
    }
}

/// The result of `walk` and `openat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HandleResult {
    /// The new handle.
    pub handle: Handle,
}

impl Message for HandleResult {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, uint(self.handle))])
    }

    fn from_value(value: Value) -> Result<HandleResult, cbor::Error> {
        let mut f = IntMap::new(value, 1)?;
        Ok(HandleResult { handle: f.u32(0)? })
    }
}

/// `read{handle, offset, len}` -> [`DataResult`]; a read of at most
/// `max_read` bytes is complete unless it reaches the end of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadParams {
    /// The file handle.
    pub handle: Handle,
    /// Where to read.
    pub offset: u64,
    /// How much to read.
    pub len: u32,
}

impl Message for ReadParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.handle)),
            (1, uint(self.offset)),
            (2, uint(self.len)),
        ])
    }

    fn from_value(value: Value) -> Result<ReadParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(ReadParams {
            handle: f.u32(0)?,
            offset: f.u64(1)?,
            len: f.u32(2)?,
        })
    }
}

/// Read bytes; `eof` is set when the read reached the end of the file (the
/// data may be short or empty then).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DataResult {
    /// The bytes.
    pub data: Vec<u8>,
    /// Whether the file ended.
    pub eof: bool,
}

impl std::fmt::Debug for DataResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataResult")
            .field("len", &self.data.len())
            .field("eof", &self.eof)
            .finish()
    }
}

impl Message for DataResult {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, Value::Bytes(self.data.clone()))];
        if self.eof {
            fields.push((1, Value::Bool(true)));
        }
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<DataResult, cbor::Error> {
        let mut f = IntMap::new(value, 2)?;
        Ok(DataResult {
            data: f.bytes(0)?,
            eof: f.bool(1)?,
        })
    }
}

/// `write{handle, offset, data}` -> empty; a write of at most `max_write`
/// bytes is complete.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WriteParams {
    /// The file handle.
    pub handle: Handle,
    /// Where to write; ignored for an append handle.
    pub offset: u64,
    /// The bytes.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for WriteParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteParams")
            .field("handle", &self.handle)
            .field("offset", &self.offset)
            .field("len", &self.data.len())
            .finish()
    }
}

impl Message for WriteParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.handle)),
            (1, uint(self.offset)),
            (2, Value::Bytes(self.data.clone())),
        ])
    }

    fn from_value(value: Value) -> Result<WriteParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(WriteParams {
            handle: f.u32(0)?,
            offset: f.u64(1)?,
            data: f.bytes(2)?,
        })
    }
}

/// One handle: `close`, `fstat` (with `want`), `fsync`, `statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HandleParams {
    /// The handle.
    pub handle: Handle,
    /// The want bits of `fstat`; 0 is left out.
    pub want: u32,
}

impl Message for HandleParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.handle))];
        push_nonzero(&mut fields, 1, self.want);
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<HandleParams, cbor::Error> {
        let mut f = IntMap::new(value, 2)?;
        Ok(HandleParams {
            handle: f.u32(0)?,
            want: f.u32(1)?,
        })
    }
}

/// `stat{dir, name, want}` -> [`AttrsResult`]; `lstat` semantics (a symlink
/// reports itself).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatParams {
    /// The directory handle.
    pub dir: Handle,
    /// The component.
    pub name: String,
    /// The want bits.
    pub want: u32,
}

impl Message for StatParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.dir)),
            (1, text(&self.name)),
            (2, uint(self.want)),
        ])
    }

    fn from_value(value: Value) -> Result<StatParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(StatParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
            want: f.u32(2)?,
        })
    }
}

/// The result of `stat` and `fstat`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttrsResult {
    /// The attributes.
    pub attrs: Attrs,
}

impl Message for AttrsResult {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, self.attrs.to_value())])
    }

    fn from_value(value: Value) -> Result<AttrsResult, cbor::Error> {
        let mut f = IntMap::new(value, 1)?;
        Ok(AttrsResult {
            attrs: take_attrs(&mut f, 0)?,
        })
    }
}

/// `fsetstat{handle, attrs}` sets mode, atime and mtime (the other keys are
/// `invalid_parameter`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsetstatParams {
    /// The handle.
    pub handle: Handle,
    /// What to set.
    pub attrs: Attrs,
}

impl Message for FsetstatParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, uint(self.handle)), (1, self.attrs.to_value())])
    }

    fn from_value(value: Value) -> Result<FsetstatParams, cbor::Error> {
        let mut f = IntMap::new(value, 2)?;
        Ok(FsetstatParams {
            handle: f.u32(0)?,
            attrs: take_attrs(&mut f, 1)?,
        })
    }
}

/// `readdir{handle, want, ? budget}` -> [`EntriesResult`]; pages continue
/// from where the handle's previous readdir stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReaddirParams {
    /// The directory handle.
    pub handle: Handle,
    /// The want bits.
    pub want: u32,
    /// The page size in encoded bytes; 0 is the default.
    pub budget: u32,
}

impl Message for ReaddirParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.handle)), (1, uint(self.want))];
        push_nonzero(&mut fields, 2, self.budget);
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<ReaddirParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(ReaddirParams {
            handle: f.u32(0)?,
            want: f.u32(1)?,
            budget: f.u32(2)?,
        })
    }
}

/// One directory or tree entry. Readdir fills `name`; tree fills
/// `components`, the path from the requested directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// The entry's name (readdir).
    pub name: String,
    /// The entry's path from the tree's directory (tree).
    pub components: Vec<String>,
    /// The attributes.
    pub attrs: Attrs,
}

impl Entry {
    /// The encoded map.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut fields = Vec::new();
        if !self.name.is_empty() {
            fields.push((0, text(&self.name)));
        }
        if !self.components.is_empty() {
            fields.push((1, text_list(&self.components)));
        }
        fields.push((2, self.attrs.to_value()));
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<Entry, cbor::Error> {
        let mut f = IntMap::new(null_as_map(value), 3)?;
        Ok(Entry {
            name: f.text(0)?,
            components: take_text_list(&mut f, 1)?,
            attrs: take_attrs(&mut f, 2)?,
        })
    }

    /// The encoded size, for page budgets.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        cbor::encode(&self.to_value()).len()
    }
}

/// A readdir page or one tree reply.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EntriesResult {
    /// The entries.
    pub entries: Vec<Entry>,
    /// Whether this is the last page.
    pub end_of_list: bool,
}

impl Message for EntriesResult {
    fn to_value(&self) -> Value {
        let entries = self.entries.iter().map(Entry::to_value).collect();
        let mut fields = vec![(0, Value::Array(entries))];
        if self.end_of_list {
            fields.push((1, Value::Bool(true)));
        }
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<EntriesResult, cbor::Error> {
        let mut f = IntMap::new(value, 2)?;
        let entries = match f.take(0) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .into_iter()
                .map(Entry::from_value)
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(wrong("0", "array")),
        };
        Ok(EntriesResult {
            entries,
            end_of_list: f.bool(1)?,
        })
    }
}

/// `mkdirat{dir, name, ? mode}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MkdiratParams {
    /// The directory handle.
    pub dir: Handle,
    /// The component.
    pub name: String,
    /// The mode, before the umask.
    pub mode: Option<u32>,
}

impl Message for MkdiratParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.dir)), (1, text(&self.name))];
        push_some(&mut fields, 2, self.mode.map(uint));
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<MkdiratParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(MkdiratParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
            mode: opt(f.take(2), |v| to_u32("2", v))?,
        })
    }
}

/// `unlinkat{dir, name, flags}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnlinkatParams {
    /// The directory handle.
    pub dir: Handle,
    /// The component.
    pub name: String,
    /// [`UNLINK_REMOVE_DIR`](super::UNLINK_REMOVE_DIR) or 0 (left out).
    pub flags: u32,
}

impl Message for UnlinkatParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![(0, uint(self.dir)), (1, text(&self.name))];
        push_nonzero(&mut fields, 2, self.flags);
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<UnlinkatParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(UnlinkatParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
            flags: f.u32(2)?,
        })
    }
}

/// `renameat` and `linkat`: `{olddir, oldname, newdir, newname}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TwoNamesParams {
    /// The source directory handle.
    pub old_dir: Handle,
    /// The source component.
    pub old_name: String,
    /// The destination directory handle.
    pub new_dir: Handle,
    /// The destination component.
    pub new_name: String,
}

impl Message for TwoNamesParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.old_dir)),
            (1, text(&self.old_name)),
            (2, uint(self.new_dir)),
            (3, text(&self.new_name)),
        ])
    }

    fn from_value(value: Value) -> Result<TwoNamesParams, cbor::Error> {
        let mut f = IntMap::new(value, 4)?;
        Ok(TwoNamesParams {
            old_dir: f.u32(0)?,
            old_name: f.text(1)?,
            new_dir: f.u32(2)?,
            new_name: f.text(3)?,
        })
    }
}

/// `symlinkat{dir, name, target}`; named keys, so the SFTP argument
/// reversal cannot recur.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SymlinkatParams {
    /// The directory handle.
    pub dir: Handle,
    /// The link's component.
    pub name: String,
    /// The link's content.
    pub target: String,
}

impl Message for SymlinkatParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.dir)),
            (1, text(&self.name)),
            (2, text(&self.target)),
        ])
    }

    fn from_value(value: Value) -> Result<SymlinkatParams, cbor::Error> {
        let mut f = IntMap::new(value, 3)?;
        Ok(SymlinkatParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
            target: f.text(2)?,
        })
    }
}

/// `readlinkat{dir, name}` -> [`TargetResult`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NameParams {
    /// The directory handle.
    pub dir: Handle,
    /// The component.
    pub name: String,
}

impl Message for NameParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, uint(self.dir)), (1, text(&self.name))])
    }

    fn from_value(value: Value) -> Result<NameParams, cbor::Error> {
        let mut f = IntMap::new(value, 2)?;
        Ok(NameParams {
            dir: f.u32(0)?,
            name: f.text(1)?,
        })
    }
}

/// A symlink's target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetResult {
    /// The link's content.
    pub target: String,
}

impl Message for TargetResult {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, text(&self.target))])
    }

    fn from_value(value: Value) -> Result<TargetResult, cbor::Error> {
        let mut f = IntMap::new(value, 1)?;
        Ok(TargetResult { target: f.text(0)? })
    }
}

/// The filesystem of a handle (OpenSSH's statvfs fields minus fsid and
/// flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatvfsResult {
    /// The preferred I/O size.
    pub bsize: u64,
    /// The fragment size, the unit of the block counts.
    pub frsize: u64,
    /// Blocks in all.
    pub blocks: u64,
    /// Free blocks.
    pub bfree: u64,
    /// Free blocks for unprivileged users.
    pub bavail: u64,
    /// Inodes in all.
    pub files: u64,
    /// Free inodes.
    pub ffree: u64,
    /// Free inodes for unprivileged users.
    pub favail: u64,
    /// The longest name.
    pub namemax: u64,
}

impl Message for StatvfsResult {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.bsize)),
            (1, uint(self.frsize)),
            (2, uint(self.blocks)),
            (3, uint(self.bfree)),
            (4, uint(self.bavail)),
            (5, uint(self.files)),
            (6, uint(self.ffree)),
            (7, uint(self.favail)),
            (8, uint(self.namemax)),
        ])
    }

    fn from_value(value: Value) -> Result<StatvfsResult, cbor::Error> {
        let mut f = IntMap::new(value, 9)?;
        Ok(StatvfsResult {
            bsize: f.u64(0)?,
            frsize: f.u64(1)?,
            blocks: f.u64(2)?,
            bfree: f.u64(3)?,
            bavail: f.u64(4)?,
            files: f.u64(5)?,
            ffree: f.u64(6)?,
            favail: f.u64(7)?,
            namemax: f.u64(8)?,
        })
    }
}

/// `copy_data{src, srcoff, len, dst, dstoff}` -> [`CountResult`]; `len` 0
/// copies to the end of `src`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CopyDataParams {
    /// The source file handle.
    pub src: Handle,
    /// Where to read.
    pub src_off: u64,
    /// How much to copy; 0 is to the end.
    pub len: u64,
    /// The destination file handle.
    pub dst: Handle,
    /// Where to write.
    pub dst_off: u64,
}

impl Message for CopyDataParams {
    fn to_value(&self) -> Value {
        IntMap::build(vec![
            (0, uint(self.src)),
            (1, uint(self.src_off)),
            (2, uint(self.len)),
            (3, uint(self.dst)),
            (4, uint(self.dst_off)),
        ])
    }

    fn from_value(value: Value) -> Result<CopyDataParams, cbor::Error> {
        let mut f = IntMap::new(value, 5)?;
        Ok(CopyDataParams {
            src: f.u32(0)?,
            src_off: f.u64(1)?,
            len: f.u64(2)?,
            dst: f.u32(3)?,
            dst_off: f.u64(4)?,
        })
    }
}

/// A byte count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CountResult {
    /// The count.
    pub n: u64,
}

impl Message for CountResult {
    fn to_value(&self) -> Value {
        IntMap::build(vec![(0, uint(self.n))])
    }

    fn from_value(value: Value) -> Result<CountResult, cbor::Error> {
        let mut f = IntMap::new(value, 1)?;
        Ok(CountResult { n: f.u64(0)? })
    }
}

/// `tree{dir, depth, want, ? budget}` -> a stream of [`EntriesResult`]
/// replies with the request's id, the last with `end_of_list`. Depth 0
/// means [`MAX_TREE_DEPTH`](super::MAX_TREE_DEPTH).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeParams {
    /// The directory handle.
    pub dir: Handle,
    /// How many levels to list.
    pub depth: u32,
    /// The want bits.
    pub want: u32,
    /// The page size in encoded bytes; 0 is the default.
    pub budget: u32,
}

impl Message for TreeParams {
    fn to_value(&self) -> Value {
        let mut fields = vec![
            (0, uint(self.dir)),
            (1, uint(self.depth)),
            (2, uint(self.want)),
        ];
        push_nonzero(&mut fields, 3, self.budget);
        IntMap::build(fields)
    }

    fn from_value(value: Value) -> Result<TreeParams, cbor::Error> {
        let mut f = IntMap::new(value, 4)?;
        Ok(TreeParams {
            dir: f.u32(0)?,
            depth: f.u32(1)?,
            want: f.u32(2)?,
            budget: f.u32(3)?,
        })
    }
}

/// An empty map: the params of a request whose message has no fields, as
/// Go sends for a nil struct pointer it does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Empty;

impl Message for Empty {
    fn to_value(&self) -> Value {
        Value::Map(Vec::new())
    }

    fn from_value(value: Value) -> Result<Empty, cbor::Error> {
        IntMap::new(value, 0)?;
        Ok(Empty)
    }
}

fn uint(n: impl Into<u64>) -> Value {
    Value::Integer(i128::from(n.into()))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// A list of strings; Go's nil slice (empty) is `null`.
fn text_list(items: &[String]) -> Value {
    if items.is_empty() {
        Value::Null
    } else {
        Value::Array(items.iter().map(|s| text(s)).collect())
    }
}

/// A byte string; Go's nil slice (empty) is `null`.
fn nil_bytes(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        Value::Null
    } else {
        Value::Bytes(bytes.to_vec())
    }
}

fn push_some(fields: &mut Vec<(u64, Value)>, key: u64, value: Option<Value>) {
    if let Some(value) = value {
        fields.push((key, value));
    }
}

fn push_nonzero(fields: &mut Vec<(u64, Value)>, key: u64, n: u32) {
    if n != 0 {
        fields.push((key, uint(n)));
    }
}

fn null_as_map(value: Value) -> Value {
    match value {
        Value::Null => Value::Map(Vec::new()),
        other => other,
    }
}

fn wrong(field: &str, expected: &'static str) -> cbor::Error {
    cbor::Error::WrongType {
        field: field.to_string(),
        expected,
    }
}

/// An optional field: absent or `null` is `None`.
fn opt<T>(
    value: Option<Value>,
    read: impl FnOnce(Value) -> Result<T, cbor::Error>,
) -> Result<Option<T>, cbor::Error> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => read(v).map(Some),
    }
}

fn to_u64(field: &str, value: Value) -> Result<u64, cbor::Error> {
    match value {
        Value::Integer(n) => {
            u64::try_from(n).map_err(|_| cbor::Error::OutOfRange(field.to_string()))
        }
        _ => Err(wrong(field, "unsigned integer")),
    }
}

fn to_u32(field: &str, value: Value) -> Result<u32, cbor::Error> {
    u32::try_from(to_u64(field, value)?).map_err(|_| cbor::Error::OutOfRange(field.to_string()))
}

fn to_text(field: &str, value: Value) -> Result<String, cbor::Error> {
    match value {
        Value::Text(s) => Ok(s),
        _ => Err(wrong(field, "text string")),
    }
}

fn take_attrs(f: &mut IntMap, key: u64) -> Result<Attrs, cbor::Error> {
    match f.take(key) {
        None => Ok(Attrs::default()),
        Some(v) => Attrs::from_value(v),
    }
}

fn take_text_list(f: &mut IntMap, key: u64) -> Result<Vec<String>, cbor::Error> {
    let field = key.to_string();
    match f.take(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.into_iter().map(|v| to_text(&field, v)).collect(),
        Some(_) => Err(wrong(&field, "array of text strings")),
    }
}

/// A `[]uint8` field: Go encodes it as a byte string and also decodes an
/// array of small integers into it.
fn take_byte_list(f: &mut IntMap, key: u64) -> Result<Vec<u8>, cbor::Error> {
    let field = key.to_string();
    match f.take(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Bytes(bytes)) => Ok(bytes),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|v| {
                u8::try_from(to_u64(&field, v)?).map_err(|_| cbor::Error::OutOfRange(field.clone()))
            })
            .collect(),
        Some(_) => Err(wrong(&field, "byte string")),
    }
}

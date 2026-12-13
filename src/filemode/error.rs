//! The errors of file mode: a server's error reply, the client's own
//! failures, and the mapping of OS errors to reply codes.

use std::io;
use std::sync::Arc;

use rustix::io::Errno;

use super::{
    CODE_BAD_MESSAGE, CODE_BYTE_RANGE_LOCK_CONFLICT, CODE_BYTE_RANGE_LOCK_REFUSED,
    CODE_CANNOT_DELETE, CODE_DELETE_PENDING, CODE_DIR_NOT_EMPTY, CODE_EOF, CODE_FAILURE,
    CODE_FILE_ALREADY_EXISTS, CODE_FILE_CORRUPT, CODE_FILE_IS_A_DIRECTORY, CODE_GROUP_INVALID,
    CODE_INVALID_FILENAME, CODE_INVALID_HANDLE, CODE_INVALID_PARAMETER, CODE_LINK_LOOP,
    CODE_LOCK_CONFLICT, CODE_NO_MATCHING_BYTE_RANGE_LOCK, CODE_NO_MEDIA, CODE_NO_SPACE,
    CODE_NO_SUCH_FILE, CODE_NO_SUCH_PATH, CODE_NOT_A_DIRECTORY, CODE_OK, CODE_OP_DENIED,
    CODE_OP_UNSUPPORTED, CODE_OWNER_INVALID, CODE_PERMISSION_DENIED, CODE_QUOTA_EXCEEDED,
    CODE_TOO_MANY_HANDLES, CODE_UNKNOWN_PRINCIPAL, CODE_WRITE_PROTECT,
};

/// Why a file mode operation failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The server answered with a non-zero code.
    #[error("filemode: {}", remote_text(*code, msg))]
    Remote {
        /// The reply's code.
        code: u32,
        /// The reply's message; may be empty.
        msg: String,
    },
    /// The peer broke the protocol; the channel is closed.
    #[error("filemode: protocol violation: {0}")]
    Protocol(String),
    /// A frame's length exceeds [`MAX_FRAME`](super::MAX_FRAME).
    #[error("filemode: frame exceeds MaxFrame")]
    FrameTooLarge,
    /// The channel ended.
    #[error("filemode: channel closed")]
    Closed,
    /// A local operation or the transport failed.
    #[error("filemode: {0}")]
    Io(Arc<io::Error>),
    /// The caller's [`Cancel`](super::Cancel) was cancelled.
    #[error("filemode: cancelled")]
    Cancelled,
    /// The caller's [`Cancel`](super::Cancel) deadline passed.
    #[error("filemode: timed out")]
    TimedOut,
    /// The source is not a regular file: a directory needs the tree
    /// transfer, and a symlink or device is not copied.
    #[error("filemode: not a regular file: {0}")]
    NotRegular(String),
    /// A local tree is deeper than [`MAX_TREE_DEPTH`](super::MAX_TREE_DEPTH).
    #[error("filemode: tree too deep: {0}")]
    PathDepth(String),
    /// A remote path the client refuses to send: absolute, or with a `..`
    /// component. Remote paths are relative to the server's file root.
    #[error("filemode: remote path must be relative to the file root and contain no \"..\": {0:?}")]
    Path(String),
}

impl Error {
    /// An error reply.
    #[must_use]
    pub fn remote(code: u32, msg: impl Into<String>) -> Error {
        Error::Remote {
            code,
            msg: msg.into(),
        }
    }

    /// The reply code, for [`Error::Remote`].
    #[must_use]
    pub fn code(&self) -> Option<u32> {
        match self {
            Error::Remote { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Whether this is an error reply with `code`.
    #[must_use]
    pub fn is_code(&self, code: u32) -> bool {
        self.code() == Some(code)
    }

    /// Whether the caller cancelled or its deadline passed.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        matches!(self, Error::Cancelled | Error::TimedOut)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(Arc::new(e))
    }
}

impl From<Errno> for Error {
    fn from(e: Errno) -> Error {
        Error::from(io::Error::from(e))
    }
}

fn remote_text(code: u32, msg: &str) -> String {
    if msg.is_empty() {
        code_name(code)
    } else {
        format!("{}: {msg}", code_name(code))
    }
}

/// Spells an error code for messages.
#[must_use]
pub fn code_name(code: u32) -> String {
    let name = match code {
        CODE_OK => "ok",
        CODE_EOF => "eof",
        CODE_NO_SUCH_FILE => "no such file",
        CODE_PERMISSION_DENIED => "permission denied",
        CODE_FAILURE => "failure",
        CODE_BAD_MESSAGE => "bad message",
        CODE_OP_UNSUPPORTED => "operation unsupported",
        CODE_INVALID_HANDLE => "invalid handle",
        CODE_NO_SUCH_PATH => "no such path",
        CODE_FILE_ALREADY_EXISTS => "file already exists",
        CODE_WRITE_PROTECT => "write protected",
        CODE_NO_MEDIA => "no media",
        CODE_NO_SPACE => "no space on filesystem",
        CODE_QUOTA_EXCEEDED => "quota exceeded",
        CODE_UNKNOWN_PRINCIPAL => "unknown principal",
        CODE_LOCK_CONFLICT => "lock conflict",
        CODE_DIR_NOT_EMPTY => "directory not empty",
        CODE_NOT_A_DIRECTORY => "not a directory",
        CODE_INVALID_FILENAME => "invalid filename",
        CODE_LINK_LOOP => "link loop",
        CODE_CANNOT_DELETE => "cannot delete",
        CODE_INVALID_PARAMETER => "invalid parameter",
        CODE_FILE_IS_A_DIRECTORY => "is a directory",
        CODE_BYTE_RANGE_LOCK_CONFLICT => "byte range lock conflict",
        CODE_BYTE_RANGE_LOCK_REFUSED => "byte range lock refused",
        CODE_DELETE_PENDING => "delete pending",
        CODE_FILE_CORRUPT => "file corrupt",
        CODE_OWNER_INVALID => "owner invalid",
        CODE_GROUP_INVALID => "group invalid",
        CODE_NO_MATCHING_BYTE_RANGE_LOCK => "no matching byte range lock",
        CODE_TOO_MANY_HANDLES => "too many handles",
        CODE_OP_DENIED => "operation denied by server policy",
        other => return format!("error {other}"),
    };
    name.to_string()
}

/// A server's refusal of one request: the code and message of its error
/// reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Fail {
    pub(super) code: u32,
    pub(super) msg: String,
}

impl Fail {
    pub(super) fn new(code: u32, msg: impl Into<String>) -> Fail {
        Fail {
            code,
            msg: msg.into(),
        }
    }

    /// The reply when a symlink would lead above the root.
    pub(super) fn escape() -> Fail {
        Fail::new(CODE_PERMISSION_DENIED, "path escapes the permitted root")
    }
}

impl From<Errno> for Fail {
    fn from(e: Errno) -> Fail {
        Fail::new(code_of(e), errno_text(e))
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        match e.raw_os_error() {
            Some(raw) => Fail::from(Errno::from_raw_os_error(raw)),
            None => Fail::new(CODE_FAILURE, e.to_string()),
        }
    }
}

/// Maps an OS error to a reply code.
pub(super) fn code_of(e: Errno) -> u32 {
    match e {
        Errno::NOENT => CODE_NO_SUCH_FILE,
        Errno::ACCESS | Errno::PERM => CODE_PERMISSION_DENIED,
        Errno::EXIST => CODE_FILE_ALREADY_EXISTS,
        Errno::NOTEMPTY => CODE_DIR_NOT_EMPTY,
        Errno::NOTDIR => CODE_NOT_A_DIRECTORY,
        Errno::ISDIR => CODE_FILE_IS_A_DIRECTORY,
        // FreeBSD reports O_NOFOLLOW on a symlink as EMLINK.
        Errno::LOOP | Errno::MLINK => CODE_LINK_LOOP,
        Errno::NOSPC => CODE_NO_SPACE,
        Errno::DQUOT => CODE_QUOTA_EXCEEDED,
        Errno::ROFS => CODE_WRITE_PROTECT,
        Errno::BADF => CODE_INVALID_HANDLE,
        Errno::INVAL => CODE_INVALID_PARAMETER,
        Errno::NAMETOOLONG => CODE_INVALID_FILENAME,
        Errno::NXIO | Errno::NODEV => CODE_NO_MEDIA,
        Errno::OPNOTSUPP | Errno::NOSYS => CODE_OP_UNSUPPORTED,
        _ => CODE_FAILURE,
    }
}

/// The errno text as Go spells it: the C library's message with a lower
/// case first letter and no "(os error N)".
pub(super) fn errno_text(e: Errno) -> String {
    let text = io::Error::from_raw_os_error(e.raw_os_error()).to_string();
    let text = match text.rfind(" (os error ") {
        Some(at) => &text[..at],
        None => &text,
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

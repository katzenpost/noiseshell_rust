//! File mode: noisesh's file transfer protocol, a CBOR request/reply
//! protocol on a `file` channel (spec section 6; not SFTP).
//!
//! Its model is 9P's rather than SFTP's: the server holds a directory
//! descriptor for the permitted root and every operation names a directory
//! handle plus one path component (a short component list for `walk`),
//! never a path string; a `/` inside a name, and the names `.` and `..`,
//! are protocol errors. The server resolves relative to the handle with
//! `openat2(RESOLVE_BENEATH)` on Linux, `O_RESOLVE_BENEATH` on FreeBSD and
//! `openat` with `O_NOFOLLOW` elsewhere, so no operation can reach above
//! the root. There is no realpath and no `~` expansion, and the server never
//! interprets a path string.
//!
//! From SFTP it keeps: a request id on every frame with replies in any
//! order, explicit 64-bit offsets on read and write, opaque handles the
//! client may pre-choose so open and read travel in one batch, limits
//! advertised in the hello frame, v6-style attributes as a CBOR map with
//! absent keys meaning "not provided", the v6 error codes, `copy_data`,
//! `fsync`, `statvfs`, POSIX rename semantics, `end_of_list` on directory
//! pages, and per-operation allow and deny lists with a read-only mode keyed
//! by each operation's [`writes`] flag. From 9P2000.L it takes the `*at`
//! family as the mutators; from rsync the file-list-first idea as the
//! `tree` operation.
//!
//! The pieces:
//!
//! - [`wire`]: the frames and the params and result of every operation,
//!   byte-identical to Go's `filemode` package.
//! - [`Server`]: one channel's server as a state machine that takes a
//!   request and emits replies, and [`serve`], the loop that drives it over
//!   a [`Transport`].
//! - [`Client`]: drives one channel; requests are pipelined and replies
//!   matched by id. [`Client::get`], [`Client::put`], [`Client::get_tree`],
//!   [`Client::put_tree`] and [`Client::remove_tree`] are the transfers.
//!
//! Waiting calls take a [`Cancel`], this crate's stand-in for Go's
//! `context.Context`.

mod attrs;
mod cancel;
mod channel;
mod client;
mod error;
mod local;
mod server;
mod sys;
mod transfer;
mod transport;
pub mod wire;

use std::time::Duration;

pub use cancel::Cancel;
pub use channel::{Policy, REJECT_NO_ROOT, accept_channel};
pub use client::{Client, Pending, split_path};
pub use error::{Error, code_name};
pub use server::{Options, Server, serve};
pub use transfer::Progress;
pub use transport::Transport;

/// A client-visible handle id. [`ROOT_HANDLE`] is the permitted root
/// directory, open on every channel; the client may pre-choose the id of any
/// other handle (9P fid style) or let the server pick one.
pub type Handle = u32;

/// The handle of the permitted root directory.
pub const ROOT_HANDLE: Handle = 0;

/// `hello`: the server's unsolicited first reply (not a request).
pub const OP_HELLO: &str = "hello";
/// `walk`: a directory handle for a list of components.
pub const OP_WALK: &str = "walk";
/// `openat`: a handle for one component.
pub const OP_OPENAT: &str = "openat";
/// `read`: bytes at an offset.
pub const OP_READ: &str = "read";
/// `write`: bytes at an offset.
pub const OP_WRITE: &str = "write";
/// `close`: frees a handle.
pub const OP_CLOSE: &str = "close";
/// `stat`: `lstat` of one component.
pub const OP_STAT: &str = "stat";
/// `fstat`: stat of a handle.
pub const OP_FSTAT: &str = "fstat";
/// `fsetstat`: sets mode, atime and mtime of a handle.
pub const OP_FSETSTAT: &str = "fsetstat";
/// `readdir`: the next page of a directory handle.
pub const OP_READDIR: &str = "readdir";
/// `mkdirat`: creates a directory.
pub const OP_MKDIRAT: &str = "mkdirat";
/// `unlinkat`: removes a file or an empty directory.
pub const OP_UNLINKAT: &str = "unlinkat";
/// `renameat`: renames with POSIX replace semantics.
pub const OP_RENAMEAT: &str = "renameat";
/// `linkat`: creates a hard link.
pub const OP_LINKAT: &str = "linkat";
/// `symlinkat`: creates a symlink.
pub const OP_SYMLINKAT: &str = "symlinkat";
/// `readlinkat`: reads a symlink's target.
pub const OP_READLINKAT: &str = "readlinkat";
/// `fsync`: flushes a handle to stable storage.
pub const OP_FSYNC: &str = "fsync";
/// `statvfs`: the filesystem of a handle.
pub const OP_STATVFS: &str = "statvfs";
/// `copy_data`: copies between two handles on the server.
pub const OP_COPY_DATA: &str = "copy_data";
/// `tree`: streams a subtree's entries.
pub const OP_TREE: &str = "tree";

/// Every operation a server may advertise, in the order of its hello.
pub const OPS: [&str; 19] = [
    OP_WALK,
    OP_OPENAT,
    OP_READ,
    OP_WRITE,
    OP_CLOSE,
    OP_STAT,
    OP_FSTAT,
    OP_FSETSTAT,
    OP_READDIR,
    OP_MKDIRAT,
    OP_UNLINKAT,
    OP_RENAMEAT,
    OP_LINKAT,
    OP_SYMLINKAT,
    OP_READLINKAT,
    OP_FSYNC,
    OP_STATVFS,
    OP_COPY_DATA,
    OP_TREE,
];

/// Whether `op` mutates the tree (sftp-server's `does_write`): read-only
/// mode refuses these, and a client cannot assume it has them.
#[must_use]
pub fn writes(op: &str) -> bool {
    matches!(
        op,
        OP_WRITE
            | OP_FSETSTAT
            | OP_MKDIRAT
            | OP_UNLINKAT
            | OP_RENAMEAT
            | OP_LINKAT
            | OP_SYMLINKAT
            | OP_FSYNC
            | OP_COPY_DATA
    )
}

/// `openat` access bit: open for reading.
pub const ACCESS_READ: u32 = 1 << 0;
/// `openat` access bit: open for writing.
pub const ACCESS_WRITE: u32 = 1 << 1;
/// `openat` access bit: writes go to the end of the file.
pub const ACCESS_APPEND: u32 = 1 << 2;
/// `openat` access bit: create the file if it is missing.
pub const ACCESS_CREATE: u32 = 1 << 3;
/// `openat` access bit: truncate the file.
pub const ACCESS_TRUNCATE: u32 = 1 << 4;
/// `openat` access bit: with create, fail if the file exists.
pub const ACCESS_EXCL: u32 = 1 << 5;
/// `openat` access bit: the name must be a directory.
pub const ACCESS_DIRECTORY: u32 = 1 << 6;
/// `openat` access bit: refuse a symlink as the name.
pub const ACCESS_NO_FOLLOW: u32 = 1 << 7;
/// Every defined access bit; others are `invalid_parameter`.
const ACCESS_KNOWN: u32 = ACCESS_READ
    | ACCESS_WRITE
    | ACCESS_APPEND
    | ACCESS_CREATE
    | ACCESS_TRUNCATE
    | ACCESS_EXCL
    | ACCESS_DIRECTORY
    | ACCESS_NO_FOLLOW;
/// The access bits that make an `openat` a writing operation.
const ACCESS_WRITES: u32 = ACCESS_WRITE | ACCESS_APPEND | ACCESS_CREATE | ACCESS_TRUNCATE;

/// `unlinkat` flag: remove a directory (rmdir) instead of a file.
pub const UNLINK_REMOVE_DIR: u32 = 1 << 0;

/// Attribute key: the file type, always present.
pub const ATTR_TYPE: u8 = 1;
/// Attribute key: the size in bytes.
pub const ATTR_SIZE: u8 = 2;
/// Attribute key: the allocation in bytes.
pub const ATTR_ALLOC: u8 = 3;
/// Attribute key: the owner's name.
pub const ATTR_OWNER: u8 = 4;
/// Attribute key: the group's name.
pub const ATTR_GROUP: u8 = 5;
/// Attribute key: the permission, setuid, setgid and sticky bits.
pub const ATTR_MODE: u8 = 6;
/// Attribute key: the access time.
pub const ATTR_ATIME: u8 = 7;
/// Attribute key: the modification time.
pub const ATTR_MTIME: u8 = 8;
/// Attribute key: the status change time.
pub const ATTR_CTIME: u8 = 9;
/// Attribute key: the birth time, where the platform has one.
pub const ATTR_BTIME: u8 = 10;
/// Attribute key: the link count.
pub const ATTR_NLINK: u8 = 11;

/// Want bit of [`ATTR_TYPE`].
pub const WANT_TYPE: u32 = 1 << ATTR_TYPE;
/// Want bit of [`ATTR_SIZE`].
pub const WANT_SIZE: u32 = 1 << ATTR_SIZE;
/// Want bit of [`ATTR_ALLOC`].
pub const WANT_ALLOC: u32 = 1 << ATTR_ALLOC;
/// Want bit of [`ATTR_OWNER`].
pub const WANT_OWNER: u32 = 1 << ATTR_OWNER;
/// Want bit of [`ATTR_GROUP`].
pub const WANT_GROUP: u32 = 1 << ATTR_GROUP;
/// Want bit of [`ATTR_MODE`].
pub const WANT_MODE: u32 = 1 << ATTR_MODE;
/// Want bit of [`ATTR_ATIME`].
pub const WANT_ATIME: u32 = 1 << ATTR_ATIME;
/// Want bit of [`ATTR_MTIME`].
pub const WANT_MTIME: u32 = 1 << ATTR_MTIME;
/// Want bit of [`ATTR_CTIME`].
pub const WANT_CTIME: u32 = 1 << ATTR_CTIME;
/// Want bit of [`ATTR_BTIME`].
pub const WANT_BTIME: u32 = 1 << ATTR_BTIME;
/// Want bit of [`ATTR_NLINK`].
pub const WANT_NLINK: u32 = 1 << ATTR_NLINK;
/// Asks for every attribute.
pub const WANT_ALL: u32 = WANT_TYPE
    | WANT_SIZE
    | WANT_ALLOC
    | WANT_OWNER
    | WANT_GROUP
    | WANT_MODE
    | WANT_ATIME
    | WANT_MTIME
    | WANT_CTIME
    | WANT_BTIME
    | WANT_NLINK;
/// What a transfer needs: type, size, mode, mtime.
pub const WANT_TRANSFER: u32 = WANT_TYPE | WANT_SIZE | WANT_MODE | WANT_MTIME;

/// The attribute keys a server advertises, in order.
pub const ATTR_KEYS: [u8; 11] = [
    ATTR_TYPE, ATTR_SIZE, ATTR_ALLOC, ATTR_OWNER, ATTR_GROUP, ATTR_MODE, ATTR_ATIME, ATTR_MTIME,
    ATTR_CTIME, ATTR_BTIME, ATTR_NLINK,
];

/// File type: a regular file (the SFTP v6 values).
pub const TYPE_REGULAR: u8 = 1;
/// File type: a directory.
pub const TYPE_DIRECTORY: u8 = 2;
/// File type: a symlink.
pub const TYPE_SYMLINK: u8 = 3;
/// File type: special.
pub const TYPE_SPECIAL: u8 = 4;
/// File type: unknown.
pub const TYPE_UNKNOWN: u8 = 5;
/// File type: a socket.
pub const TYPE_SOCKET: u8 = 6;
/// File type: a character device.
pub const TYPE_CHAR_DEVICE: u8 = 7;
/// File type: a block device.
pub const TYPE_BLOCK_DEVICE: u8 = 8;
/// File type: a FIFO.
pub const TYPE_FIFO: u8 = 9;

/// Error code: success.
pub const CODE_OK: u32 = 0;
/// Error code: end of file.
pub const CODE_EOF: u32 = 1;
/// Error code: no such file.
pub const CODE_NO_SUCH_FILE: u32 = 2;
/// Error code: permission denied.
pub const CODE_PERMISSION_DENIED: u32 = 3;
/// Error code: failure.
pub const CODE_FAILURE: u32 = 4;
/// Error code: undecodable params.
pub const CODE_BAD_MESSAGE: u32 = 5;
/// Error code: operation unsupported.
pub const CODE_OP_UNSUPPORTED: u32 = 8;
/// Error code: invalid handle.
pub const CODE_INVALID_HANDLE: u32 = 9;
/// Error code: no such path.
pub const CODE_NO_SUCH_PATH: u32 = 10;
/// Error code: file already exists.
pub const CODE_FILE_ALREADY_EXISTS: u32 = 11;
/// Error code: write protected.
pub const CODE_WRITE_PROTECT: u32 = 12;
/// Error code: no media.
pub const CODE_NO_MEDIA: u32 = 13;
/// Error code: no space on the filesystem.
pub const CODE_NO_SPACE: u32 = 14;
/// Error code: quota exceeded.
pub const CODE_QUOTA_EXCEEDED: u32 = 15;
/// Error code: unknown principal.
pub const CODE_UNKNOWN_PRINCIPAL: u32 = 16;
/// Error code: lock conflict.
pub const CODE_LOCK_CONFLICT: u32 = 17;
/// Error code: directory not empty.
pub const CODE_DIR_NOT_EMPTY: u32 = 18;
/// Error code: not a directory.
pub const CODE_NOT_A_DIRECTORY: u32 = 19;
/// Error code: invalid filename.
pub const CODE_INVALID_FILENAME: u32 = 20;
/// Error code: link loop (or a symlink refused).
pub const CODE_LINK_LOOP: u32 = 21;
/// Error code: cannot delete.
pub const CODE_CANNOT_DELETE: u32 = 22;
/// Error code: invalid parameter.
pub const CODE_INVALID_PARAMETER: u32 = 23;
/// Error code: is a directory.
pub const CODE_FILE_IS_A_DIRECTORY: u32 = 24;
/// Error code: byte range lock conflict.
pub const CODE_BYTE_RANGE_LOCK_CONFLICT: u32 = 25;
/// Error code: byte range lock refused.
pub const CODE_BYTE_RANGE_LOCK_REFUSED: u32 = 26;
/// Error code: delete pending.
pub const CODE_DELETE_PENDING: u32 = 27;
/// Error code: file corrupt.
pub const CODE_FILE_CORRUPT: u32 = 28;
/// Error code: owner invalid.
pub const CODE_OWNER_INVALID: u32 = 29;
/// Error code: group invalid.
pub const CODE_GROUP_INVALID: u32 = 30;
/// Error code: no matching byte range lock.
pub const CODE_NO_MATCHING_BYTE_RANGE_LOCK: u32 = 31;
/// Error code: the server's handle table is full.
pub const CODE_TOO_MANY_HANDLES: u32 = 32;
/// Error code: the operation is on the server's deny list, off its allow
/// list, or writes in read-only mode.
pub const CODE_OP_DENIED: u32 = 33;

/// The protocol version in hello.
pub const VERSION: u32 = 1;
/// The largest read a server completes in one request by default (OpenSSH's
/// 256 KiB message cap, minus room for the frame); also the cap.
pub const DEFAULT_MAX_READ: u32 = 256 * 1024;
/// The largest write a server completes in one request by default; also
/// the cap.
pub const DEFAULT_MAX_WRITE: u32 = 256 * 1024;
/// The default bound on open handles per channel.
pub const DEFAULT_MAX_HANDLES: u32 = 1024;
/// The most components one `walk` may name (9P's sixteen).
pub const MAX_WALK: usize = 16;
/// The longest component accepted (`NAME_MAX`).
pub const MAX_NAME_LEN: usize = 255;
/// The longest symlink target (`PATH_MAX`).
pub const MAX_TARGET_LEN: usize = 4096;
/// The deepest `tree`; depth 0 means this.
pub const MAX_TREE_DEPTH: u32 = 64;
/// The `readdir` and `tree` page size in encoded bytes when the request
/// names none.
pub const DEFAULT_PAGE_BUDGET: u32 = 64 * 1024;
/// The largest page budget a request may name.
pub const MAX_PAGE_BUDGET: u32 = 1024 * 1024;
/// How many entries the server reads from the OS at a time while filling a
/// page.
const READDIR_BATCH: usize = 128;
/// The room beyond `max_read` or `max_write` allowed for a frame's maps,
/// integers and strings.
const FRAME_OVERHEAD: usize = 4096;
/// The largest encoded request or reply the codec accepts.
pub const MAX_FRAME: usize = DEFAULT_MAX_WRITE as usize + FRAME_OVERHEAD;
/// The size of a frame's big-endian length prefix.
const FRAME_HEADER_SIZE: usize = 4;
/// The most entries one page may carry on decode.
const MAX_ENTRIES_PER_PAGE: u64 = 65536;
/// The `copy_data` buffer of the read/write loop.
const COPY_CHUNK: usize = 1024 * 1024;
/// The most one `copy_data` copies; 0 in the request means to the end and
/// is capped here too.
pub const MAX_COPY: u64 = 1 << 40;
/// The mode of a file `openat` creates without one, before the umask.
pub const DEFAULT_CREATE_MODE: u32 = 0o666;
/// The mode of a directory `mkdirat` creates without one, before the umask.
pub const DEFAULT_MKDIR_MODE: u32 = 0o777;

/// Requests a transfer keeps in flight (sftp's 64).
pub const OUTSTANDING: usize = 64;
/// The read or write size per request, capped by the server's limit.
pub const CHUNK_SIZE: u32 = 64 * 1024;
/// How many files a tree transfer works on at once.
pub const TREE_CONCURRENCY: usize = 16;
/// Appended to a transfer's temporary name, which is renamed over the
/// target when the data is complete.
pub const PART_SUFFIX: &str = ".noisesh-part";
/// A download's mode until it is complete: the remote mode is applied only
/// then, so a private file is never readable by others half-written.
pub const PART_FILE_MODE: u32 = 0o600;
/// How often a transfer reports progress.
pub const PROGRESS_INTERVAL: Duration = Duration::from_millis(500);

/// The `[file]` root value meaning the account's home directory.
pub const ROOT_HOME: &str = "~";
/// Starts a `[file]` root relative to the home directory.
pub const ROOT_HOME_PREFIX: &str = "~/";

/// The id of the server's unsolicited hello reply.
const HELLO_ID: u32 = 0;

/// The permission, setuid, setgid and sticky bits.
const MODE_BITS: u32 = 0o7777;
/// The size `st_blocks` counts in (POSIX: 512 bytes).
const BLOCK_UNIT: u64 = 512;

/// Whether `name` is exactly one directory entry: non-empty, at most
/// [`MAX_NAME_LEN`] bytes, not `.` or `..`, without `/` or NUL. The server
/// refuses any other name with `invalid_filename`; the client refuses one
/// from the server as a protocol violation.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name == "."
        || name == ".."
        || name.contains(['/', '\0']))
}

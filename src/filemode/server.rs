//! The server side of one file channel.
//!
//! [`Server`] is the protocol as a state machine: the handle table and the
//! policy, a request in and its replies out through a sink, with no
//! transport involved. [`serve`] is the loop that drives it over a
//! [`Transport`]: the hello first, then each request in order; a frame it
//! cannot decode ends the channel.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;

use rustix::fs::{AtFlags, Dir, Mode, OFlags};

use super::attrs::{Names, atime_of, mtime_of, type_of};
use super::error::{Error, Fail};
use super::sys::{self, convert};
use super::transport::{Reader, Transport};
use super::wire::{
    self, AttrsResult, CopyDataParams, CountResult, DataResult, EntriesResult, Entry,
    FsetstatParams, HandleParams, HandleResult, Hello, Message, MkdiratParams, NameParams,
    OpenatParams, ReadParams, ReaddirParams, Reply, Request, StatParams, SymlinkatParams,
    TargetResult, TreeParams, TwoNamesParams, UnlinkatParams, WalkParams, WriteParams,
};
use super::{
    ACCESS_APPEND, ACCESS_CREATE, ACCESS_DIRECTORY, ACCESS_EXCL, ACCESS_KNOWN, ACCESS_NO_FOLLOW,
    ACCESS_READ, ACCESS_TRUNCATE, ACCESS_WRITE, ACCESS_WRITES, ATTR_KEYS, CODE_BAD_MESSAGE,
    CODE_FAILURE, CODE_FILE_IS_A_DIRECTORY, CODE_INVALID_FILENAME, CODE_INVALID_HANDLE,
    CODE_INVALID_PARAMETER, CODE_NO_SUCH_FILE, CODE_NO_SUCH_PATH, CODE_NOT_A_DIRECTORY,
    CODE_OP_DENIED, CODE_OP_UNSUPPORTED, CODE_TOO_MANY_HANDLES, CODE_WRITE_PROTECT, COPY_CHUNK,
    DEFAULT_CREATE_MODE, DEFAULT_MAX_HANDLES, DEFAULT_MAX_READ, DEFAULT_MAX_WRITE,
    DEFAULT_MKDIR_MODE, DEFAULT_PAGE_BUDGET, HELLO_ID, Handle, MAX_COPY, MAX_PAGE_BUDGET,
    MAX_TARGET_LEN, MAX_TREE_DEPTH, MAX_WALK, MODE_BITS, OP_CLOSE, OP_COPY_DATA, OP_FSETSTAT,
    OP_FSTAT, OP_FSYNC, OP_LINKAT, OP_MKDIRAT, OP_OPENAT, OP_READ, OP_READDIR, OP_READLINKAT,
    OP_RENAMEAT, OP_STAT, OP_STATVFS, OP_SYMLINKAT, OP_TREE, OP_UNLINKAT, OP_WALK, OP_WRITE, OPS,
    READDIR_BATCH, ROOT_HANDLE, TYPE_DIRECTORY, TYPE_REGULAR, UNLINK_REMOVE_DIR, VERSION,
    valid_name, writes,
};

/// How a server is configured. The server is handed an open directory for
/// the permitted root and nothing else; every operation resolves relative
/// to a handle derived from it.
#[derive(Debug)]
pub struct Options {
    /// The permitted root directory, open. The server owns it.
    pub root: OwnedFd,
    /// Refuses every writing operation with `write_protect`
    /// (sftp-server -R).
    pub read_only: bool,
    /// When non-empty, the only operations served; `deny` is applied first
    /// (sftp-server -p and -P). Both hold op names.
    pub allow: Vec<String>,
    /// Operations never served.
    pub deny: Vec<String>,
    /// Overrides [`DEFAULT_MAX_READ`] when non-zero (and smaller).
    pub max_read: u32,
    /// Overrides [`DEFAULT_MAX_WRITE`] when non-zero (and smaller).
    pub max_write: u32,
    /// Overrides [`DEFAULT_MAX_HANDLES`] when non-zero.
    pub max_handles: u32,
}

impl Options {
    /// The defaults for a root directory.
    pub fn new(root: impl Into<OwnedFd>) -> Options {
        Options {
            root: root.into(),
            read_only: false,
            allow: Vec::new(),
            deny: Vec::new(),
            max_read: 0,
            max_write: 0,
            max_handles: 0,
        }
    }
}

/// One open file or directory.
struct OpenFile {
    file: File,
    dir: bool,
    /// Opened with append: writes go to the end.
    appends: bool,
    /// The readdir position, once a readdir has started.
    listing: Option<Listing>,
}

/// A directory handle's readdir state.
struct Listing {
    dir: Dir,
    /// Names read from the OS, not yet sent.
    pending: VecDeque<String>,
    /// Whether the OS listing has ended.
    done: bool,
}

/// One file channel's server: the handle table and the policy.
pub struct Server {
    read_only: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    hello: Hello,
    names: Names,
    handles: HashMap<Handle, OpenFile>,
    next: Handle,
}

/// What an operation produced.
enum Outcome {
    /// The single reply's result; `None` is an empty success.
    Result(Option<crate::cbor::Value>),
    /// The operation wrote its own replies (`tree`).
    Streamed,
}

type Op = Result<Outcome, Fail>;

/// Where a server's replies go.
pub type Sink<'s> = dyn FnMut(&Reply) -> Result<(), Error> + 's;

impl Server {
    /// A server for a root directory.
    #[must_use]
    pub fn new(opts: Options) -> Server {
        let mut server = Server {
            read_only: opts.read_only,
            allow: opts.allow,
            deny: opts.deny,
            hello: Hello::default(),
            names: Names::default(),
            handles: HashMap::new(),
            next: ROOT_HANDLE + 1,
        };
        server.hello = server.make_hello(opts.max_read, opts.max_write, opts.max_handles);
        server.handles.insert(
            ROOT_HANDLE,
            OpenFile {
                file: File::from(opts.root),
                dir: true,
                appends: false,
                listing: None,
            },
        );
        server
    }

    /// What this server advertises.
    #[must_use]
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// The unsolicited first reply.
    #[must_use]
    pub fn hello_reply(&self) -> Reply {
        Reply::ok(HELLO_ID, &self.hello)
    }

    /// Answers one request through `out`: one reply, or for `tree`
    /// several.
    ///
    /// # Errors
    ///
    /// Returns the error of `out`; the channel should end then.
    pub fn handle(&mut self, req: &Request, out: &mut Sink<'_>) -> Result<(), Error> {
        let reply = match self.dispatch(req, out) {
            Ok(Outcome::Streamed) => return Ok(()),
            Ok(Outcome::Result(result)) => Reply {
                id: req.id,
                result,
                ..Reply::default()
            },
            Err(fail) => Reply {
                id: req.id,
                code: fail.code,
                msg: fail.msg,
                result: None,
            },
        };
        out(&reply)
    }

    /// The limits and the operations the policy leaves.
    fn make_hello(&self, max_read: u32, max_write: u32, max_handles: u32) -> Hello {
        let clamp = |v: u32, default: u32| if v == 0 || v > default { default } else { v };
        Hello {
            version: VERSION,
            max_read: clamp(max_read, DEFAULT_MAX_READ),
            max_write: clamp(max_write, DEFAULT_MAX_WRITE),
            max_handles: if max_handles == 0 {
                DEFAULT_MAX_HANDLES
            } else {
                max_handles
            },
            ops: OPS
                .iter()
                .filter(|op| self.permitted(op).is_ok() && !(self.read_only && writes(op)))
                .map(ToString::to_string)
                .collect(),
            attrs: ATTR_KEYS.to_vec(),
            read_only: self.read_only,
        }
    }

    /// Applies the deny and allow lists (deny first).
    fn permitted(&self, op: &str) -> Result<(), Fail> {
        let listed = |list: &[String]| list.iter().any(|o| o == op);
        if listed(&self.deny) || (!self.allow.is_empty() && !listed(&self.allow)) {
            return Err(Fail::new(
                CODE_OP_DENIED,
                format!("{op} is not permitted on this server"),
            ));
        }
        Ok(())
    }

    fn dispatch(&mut self, req: &Request, out: &mut Sink<'_>) -> Op {
        let op = req.op.as_str();
        if !OPS.contains(&op) {
            return Err(Fail::new(
                CODE_OP_UNSUPPORTED,
                format!("unknown operation {op}"),
            ));
        }
        self.permitted(op)?;
        if self.read_only && writes(op) {
            return Err(read_only());
        }
        let p = &req.params;
        match op {
            OP_WALK => self.walk(params(p)?),
            OP_OPENAT => self.openat(params(p)?),
            OP_READ => self.read(params(p)?),
            OP_WRITE => self.write(params(p)?),
            OP_CLOSE => self.close(params(p)?),
            OP_STAT => self.stat(params(p)?),
            OP_FSTAT => self.fstat(params(p)?),
            OP_FSETSTAT => self.fsetstat(params(p)?),
            OP_READDIR => self.readdir(params(p)?),
            OP_MKDIRAT => self.mkdirat(params(p)?),
            OP_UNLINKAT => self.unlinkat(params(p)?),
            OP_RENAMEAT => self.two_names(params(p)?, false),
            OP_LINKAT => self.two_names(params(p)?, true),
            OP_SYMLINKAT => self.symlinkat(params(p)?),
            OP_READLINKAT => self.readlinkat(params(p)?),
            OP_FSYNC => self.fsync(params(p)?),
            OP_STATVFS => self.statvfs(params(p)?),
            OP_COPY_DATA => self.copy_data(params(p)?),
            OP_TREE => self.tree(req.id, params(p)?, out),
            _ => Err(Fail::new(CODE_OP_UNSUPPORTED, op)),
        }
    }

    /// A handle, or `invalid_handle`.
    fn lookup(&self, id: Handle) -> Result<&OpenFile, Fail> {
        self.handles
            .get(&id)
            .ok_or_else(|| Fail::new(CODE_INVALID_HANDLE, format!("handle {id}")))
    }

    fn dir_handle(&self, id: Handle) -> Result<&OpenFile, Fail> {
        let h = self.lookup(id)?;
        if !h.dir {
            return Err(Fail::new(CODE_NOT_A_DIRECTORY, "handle is not a directory"));
        }
        Ok(h)
    }

    fn file_handle(&self, id: Handle) -> Result<&OpenFile, Fail> {
        let h = self.lookup(id)?;
        if h.dir {
            return Err(Fail::new(CODE_FILE_IS_A_DIRECTORY, "handle is a directory"));
        }
        Ok(h)
    }

    /// Checks a requested handle id, or picks one, without inserting.
    fn reserve(&mut self, want: Option<Handle>) -> Result<Handle, Fail> {
        let open = self.handles.len();
        if u32::try_from(open).map_or(true, |n| n >= self.hello.max_handles) {
            return Err(Fail::new(
                CODE_TOO_MANY_HANDLES,
                format!("{open} handles open"),
            ));
        }
        if let Some(want) = want {
            if want == ROOT_HANDLE {
                return Err(Fail::new(CODE_INVALID_PARAMETER, "handle id 0 is the root"));
            }
            if self.handles.contains_key(&want) {
                return Err(Fail::new(
                    CODE_INVALID_PARAMETER,
                    "handle id already in use",
                ));
            }
            return Ok(want);
        }
        loop {
            let id = self.next;
            self.next = self.next.wrapping_add(1);
            if self.next == ROOT_HANDLE {
                self.next = ROOT_HANDLE + 1;
            }
            if id != ROOT_HANDLE && !self.handles.contains_key(&id) {
                return Ok(id);
            }
        }
    }

    fn insert(&mut self, id: Handle, fd: OwnedFd, dir: bool, appends: bool) -> Op {
        self.handles.insert(
            id,
            OpenFile {
                file: File::from(fd),
                dir,
                appends,
                listing: None,
            },
        );
        result(&HandleResult { handle: id })
    }

    /// Opens a directory handle for a component list under `dir`; the
    /// names are opened one by one, each beneath the previous.
    fn walk(&mut self, p: WalkParams) -> Op {
        self.dir_handle(p.dir)?;
        if p.names.len() > MAX_WALK {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                format!("walk of {} names exceeds {MAX_WALK}", p.names.len()),
            ));
        }
        for name in &p.names {
            check_name(name)?;
        }
        let id = self.reserve(p.handle)?;
        let dir = self.dir_handle(p.dir)?;
        let mut cur = rustix::io::fcntl_dupfd_cloexec(dir.file.as_fd(), 0)?;
        for name in &p.names {
            cur = sys::open_beneath(
                cur.as_fd(),
                name,
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(|e| {
                let fail = Fail::from(e);
                if fail.code == CODE_NO_SUCH_FILE {
                    Fail::new(
                        CODE_NO_SUCH_PATH,
                        format!(
                            "{name}: {}",
                            super::error::errno_text(rustix::io::Errno::NOENT)
                        ),
                    )
                } else {
                    fail
                }
            })?;
        }
        self.insert(id, cur, true, false)
    }

    /// Opens one component under a directory handle.
    fn openat(&mut self, p: OpenatParams) -> Op {
        self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        if p.access & !ACCESS_KNOWN != 0 {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                format!("unknown access bits {:#x}", p.access & !ACCESS_KNOWN),
            ));
        }
        if self.read_only && p.access & ACCESS_WRITES != 0 {
            return Err(read_only());
        }
        let mut flags = if p.access & ACCESS_WRITE != 0 && p.access & ACCESS_READ != 0 {
            OFlags::RDWR
        } else if p.access & (ACCESS_WRITE | ACCESS_APPEND) != 0 {
            OFlags::WRONLY
        } else {
            OFlags::RDONLY
        };
        for (bit, flag) in [
            (ACCESS_APPEND, OFlags::APPEND),
            (ACCESS_CREATE, OFlags::CREATE),
            (ACCESS_TRUNCATE, OFlags::TRUNC),
            (ACCESS_EXCL, OFlags::EXCL),
            (ACCESS_DIRECTORY, OFlags::DIRECTORY),
            (ACCESS_NO_FOLLOW, OFlags::NOFOLLOW),
        ] {
            if p.access & bit != 0 {
                flags |= flag;
            }
        }
        let mode = p.mode.map_or(DEFAULT_CREATE_MODE, |m| m & MODE_BITS);
        let id = self.reserve(p.handle)?;
        let dir = self.dir_handle(p.dir)?;
        // O_NONBLOCK so that a FIFO or device cannot stall the open; cleared
        // again once the file is known to be regular or a directory.
        let fd = sys::open_beneath(
            dir.file.as_fd(),
            &p.name,
            flags | OFlags::NONBLOCK,
            sys::mode(mode),
        )?;
        let kind = type_of(&rustix::fs::fstat(&fd)?);
        if kind != TYPE_REGULAR && kind != TYPE_DIRECTORY {
            return Err(Fail::new(
                CODE_OP_UNSUPPORTED,
                "only regular files and directories can be opened",
            ));
        }
        sys::set_blocking(&fd)?;
        self.insert(
            id,
            fd,
            kind == TYPE_DIRECTORY,
            p.access & ACCESS_APPEND != 0,
        )
    }

    /// Completes a read of at most `max_read` bytes unless the file ends.
    fn read(&mut self, p: ReadParams) -> Op {
        let h = self.file_handle(p.handle)?;
        if p.len > self.hello.max_read {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                format!("read of {} exceeds max_read {}", p.len, self.hello.max_read),
            ));
        }
        check_offset(p.offset)?;
        let mut data = vec![0; convert::<usize, _>(p.len)];
        let (n, eof) = read_full_at(&h.file, &mut data, p.offset)?;
        data.truncate(n);
        result(&DataResult { data, eof })
    }

    /// Completes a write of at most `max_write` bytes.
    fn write(&mut self, p: WriteParams) -> Op {
        let h = self.file_handle(p.handle)?;
        if p.data.len() > convert::<usize, _>(self.hello.max_write) {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                format!(
                    "write of {} exceeds max_write {}",
                    p.data.len(),
                    self.hello.max_write
                ),
            ));
        }
        if h.appends {
            (&h.file).write_all(&p.data)?;
        } else {
            check_offset(p.offset)?;
            h.file.write_all_at(&p.data, p.offset)?;
        }
        empty()
    }

    fn close(&mut self, p: HandleParams) -> Op {
        if p.handle == ROOT_HANDLE {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                "the root handle cannot be closed",
            ));
        }
        self.lookup(p.handle)?;
        self.handles.remove(&p.handle);
        empty()
    }

    /// `lstat` of one component: a symlink reports itself.
    fn stat(&mut self, p: StatParams) -> Op {
        let dir = self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        let st = rustix::fs::statat(dir.file.as_fd(), p.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        result(&AttrsResult {
            attrs: self.names.attrs_of(&st, p.want),
        })
    }

    fn fstat(&mut self, p: HandleParams) -> Op {
        let h = self.lookup(p.handle)?;
        let st = rustix::fs::fstat(&h.file)?;
        result(&AttrsResult {
            attrs: self.names.attrs_of(&st, p.want),
        })
    }

    /// Sets mode, atime and mtime on a handle; other keys are refused.
    fn fsetstat(&mut self, p: FsetstatParams) -> Op {
        let h = self.lookup(p.handle)?;
        let a = &p.attrs;
        if a.size.is_some()
            || a.alloc.is_some()
            || a.owner.is_some()
            || a.group.is_some()
            || a.ctime.is_some()
            || a.btime.is_some()
            || a.nlink.is_some()
        {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                "fsetstat sets only mode, atime and mtime",
            ));
        }
        if let Some(mode) = a.mode {
            rustix::fs::fchmod(&h.file, sys::mode(mode & MODE_BITS))?;
        }
        if a.atime.is_some() || a.mtime.is_some() {
            let st = rustix::fs::fstat(&h.file)?;
            let atime = a.atime.unwrap_or_else(|| atime_of(&st));
            let mtime = a.mtime.unwrap_or_else(|| mtime_of(&st));
            sys::futimens(h.file.as_fd(), atime, mtime)?;
        }
        empty()
    }

    /// Returns the next page of a directory handle.
    fn readdir(&mut self, p: ReaddirParams) -> Op {
        self.dir_handle(p.handle)?;
        let limit = budget(p.budget);
        let Server { handles, names, .. } = self;
        let h = handles
            .get_mut(&p.handle)
            .ok_or_else(|| Fail::new(CODE_INVALID_HANDLE, format!("handle {}", p.handle)))?;
        if h.listing.is_none() {
            h.listing = Some(Listing {
                dir: Dir::read_from(&h.file)?,
                pending: VecDeque::new(),
                done: false,
            });
        }
        let (fd, listing) = match &mut h.listing {
            Some(listing) => (h.file.as_fd(), listing),
            None => return Err(Fail::new(CODE_FAILURE, "no listing")),
        };
        let mut page = EntriesResult::default();
        let mut size = 0;
        while size < limit {
            if listing.pending.is_empty() && !listing.done {
                listing.pending = read_batch(&mut listing.dir)?;
                if listing.pending.is_empty() {
                    listing.done = true;
                }
            }
            let Some(name) = listing.pending.pop_front() else {
                break;
            };
            let Ok(st) = rustix::fs::statat(fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue; // removed between the listing and the stat
            };
            let entry = Entry {
                name,
                components: Vec::new(),
                attrs: names.attrs_of(&st, p.want),
            };
            size += entry.encoded_len();
            page.entries.push(entry);
        }
        page.end_of_list = listing.done && listing.pending.is_empty();
        result(&page)
    }

    fn mkdirat(&mut self, p: MkdiratParams) -> Op {
        let dir = self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        let mode = p.mode.map_or(DEFAULT_MKDIR_MODE, |m| m & MODE_BITS);
        rustix::fs::mkdirat(dir.file.as_fd(), p.name.as_str(), sys::mode(mode))?;
        empty()
    }

    fn unlinkat(&mut self, p: UnlinkatParams) -> Op {
        let dir = self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        if p.flags & !UNLINK_REMOVE_DIR != 0 {
            return Err(Fail::new(CODE_INVALID_PARAMETER, "unknown unlinkat flags"));
        }
        let flags = if p.flags & UNLINK_REMOVE_DIR != 0 {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        rustix::fs::unlinkat(dir.file.as_fd(), p.name.as_str(), flags)?;
        empty()
    }

    /// `renameat` or `linkat`: both names are single components under
    /// directory handles, so neither follows a symlink and neither can
    /// leave the root.
    fn two_names(&mut self, p: TwoNamesParams, link: bool) -> Op {
        let old = self.dir_handle(p.old_dir)?.file.as_fd();
        let new = self.dir_handle(p.new_dir)?.file.as_fd();
        check_name(&p.old_name)?;
        check_name(&p.new_name)?;
        if link {
            rustix::fs::linkat(
                old,
                p.old_name.as_str(),
                new,
                p.new_name.as_str(),
                AtFlags::empty(),
            )?;
        } else {
            rustix::fs::renameat(old, p.old_name.as_str(), new, p.new_name.as_str())?;
        }
        empty()
    }

    /// Creates a symlink; the target is content the server never interprets
    /// (following it later is what the resolution rules constrain).
    fn symlinkat(&mut self, p: SymlinkatParams) -> Op {
        let dir = self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        if p.target.is_empty() || p.target.len() > MAX_TARGET_LEN || p.target.contains('\0') {
            return Err(Fail::new(CODE_INVALID_PARAMETER, "bad symlink target"));
        }
        rustix::fs::symlinkat(p.target.as_str(), dir.file.as_fd(), p.name.as_str())?;
        empty()
    }

    fn readlinkat(&mut self, p: NameParams) -> Op {
        let dir = self.dir_handle(p.dir)?;
        check_name(&p.name)?;
        let target = rustix::fs::readlinkat(dir.file.as_fd(), p.name.as_str(), Vec::new())?;
        let target = target.into_bytes();
        if target.len() > MAX_TARGET_LEN {
            return Err(Fail::new(CODE_INVALID_PARAMETER, "symlink target too long"));
        }
        let target = String::from_utf8(target)
            .map_err(|_| Fail::new(CODE_INVALID_PARAMETER, "symlink target is not UTF-8"))?;
        result(&TargetResult { target })
    }

    fn fsync(&mut self, p: HandleParams) -> Op {
        // sync_all is fsync, and F_FULLFSYNC on macOS as Go's Sync is.
        self.lookup(p.handle)?.file.sync_all()?;
        empty()
    }

    fn statvfs(&mut self, p: HandleParams) -> Op {
        let h = self.lookup(p.handle)?;
        result(&sys::statvfs(h.file.as_fd())?)
    }

    /// Copies between two file handles on the server, with the kernel's
    /// copy where it has one and a read/write loop otherwise.
    fn copy_data(&mut self, p: CopyDataParams) -> Op {
        let src = self.file_handle(p.src)?;
        let dst = self.file_handle(p.dst)?;
        if dst.appends {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                "destination was opened for append",
            ));
        }
        let mut n = p.len;
        if n == 0 {
            let size: u64 = convert(rustix::fs::fstat(&src.file)?.st_size);
            n = size.saturating_sub(p.src_off);
        }
        if n > MAX_COPY || p.src_off > MAX_COPY || p.dst_off > MAX_COPY {
            return Err(Fail::new(CODE_INVALID_PARAMETER, "copy range too large"));
        }
        if p.src == p.dst && p.src_off < p.dst_off + n && p.dst_off < p.src_off + n {
            return Err(Fail::new(
                CODE_INVALID_PARAMETER,
                "overlapping ranges in one file",
            ));
        }
        if let Some(done) =
            sys::copy_range(src.file.as_fd(), p.src_off, dst.file.as_fd(), p.dst_off, n)?
        {
            return result(&CountResult { n: done });
        }
        let mut buf = vec![0; COPY_CHUNK];
        let mut total: u64 = 0;
        while total < n {
            let chunk = convert::<usize, _>((n - total).min(COPY_CHUNK as u64));
            let (m, eof) = read_full_at(&src.file, &mut buf[..chunk], p.src_off + total)?;
            if m > 0 {
                dst.file.write_all_at(&buf[..m], p.dst_off + total)?;
                total += m as u64;
            }
            if eof {
                break;
            }
        }
        result(&CountResult { n: total })
    }

    /// Streams a subtree's entries, parents before children, in pages of
    /// the budget; the last reply carries `end_of_list`. Symlinks are
    /// listed, not followed; a subdirectory that cannot be opened is listed
    /// without its children.
    fn tree(&mut self, id: u32, p: TreeParams, out: &mut Sink<'_>) -> Op {
        self.dir_handle(p.dir)?;
        let depth = if p.depth == 0 || p.depth > MAX_TREE_DEPTH {
            MAX_TREE_DEPTH
        } else {
            p.depth
        };
        let Server { handles, names, .. } = self;
        let dir = handles
            .get(&p.dir)
            .ok_or_else(|| Fail::new(CODE_INVALID_HANDLE, format!("handle {}", p.dir)))?;
        let mut w = TreeWriter {
            id,
            limit: budget(p.budget),
            size: 0,
            entries: Vec::new(),
            out,
        };
        w.walk(names, dir.file.as_fd(), &mut Vec::new(), depth, p.want)?;
        w.flush(true)?;
        Ok(Outcome::Streamed)
    }
}

/// Accumulates tree entries and writes pages.
struct TreeWriter<'o, 's> {
    id: u32,
    limit: usize,
    size: usize,
    entries: Vec<Entry>,
    out: &'o mut Sink<'s>,
}

impl TreeWriter<'_, '_> {
    fn add(&mut self, entry: Entry) -> Result<(), Fail> {
        self.size += entry.encoded_len();
        self.entries.push(entry);
        if self.size >= self.limit {
            self.flush(false)?;
        }
        Ok(())
    }

    fn flush(&mut self, end: bool) -> Result<(), Fail> {
        let page = EntriesResult {
            entries: std::mem::take(&mut self.entries),
            end_of_list: end,
        };
        self.size = 0;
        (self.out)(&Reply::ok(self.id, &page)).map_err(fail_of)
    }

    /// Lists `dir` and recurses into subdirectories. The listing uses a
    /// fresh open of the same directory so that the handle's own readdir
    /// position is untouched.
    fn walk(
        &mut self,
        names: &mut Names,
        dir: BorrowedFd<'_>,
        prefix: &mut Vec<String>,
        depth: u32,
        want: u32,
    ) -> Result<(), Fail> {
        let mut listing = Dir::new(sys::reopen_dir(dir)?)?;
        loop {
            let batch = read_batch(&mut listing)?;
            if batch.is_empty() {
                return Ok(());
            }
            for name in batch {
                let Ok(st) = rustix::fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                else {
                    continue;
                };
                let attrs = names.attrs_of(&st, want);
                let is_dir = attrs.kind == TYPE_DIRECTORY;
                prefix.push(name);
                let entry = Entry {
                    name: String::new(),
                    components: prefix.clone(),
                    attrs,
                };
                let walked = self.add(entry).and_then(|()| {
                    if !is_dir || depth <= 1 {
                        return Ok(());
                    }
                    let name = prefix.last().map_or("", String::as_str);
                    match sys::open_beneath(
                        dir,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY,
                        Mode::empty(),
                    ) {
                        Ok(sub) => self.walk(names, sub.as_fd(), prefix, depth - 1, want),
                        Err(_) => Ok(()),
                    }
                });
                prefix.pop();
                walked?;
            }
        }
    }
}

/// Reads up to [`READDIR_BATCH`] names from a listing, without `.` and
/// `..`; an empty batch is the end. A name that is not UTF-8 cannot be
/// sent and fails the listing.
fn read_batch(dir: &mut Dir) -> Result<VecDeque<String>, Fail> {
    let mut batch = VecDeque::new();
    while batch.len() < READDIR_BATCH {
        let Some(entry) = dir.read() else {
            break;
        };
        let entry = entry?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let name = std::str::from_utf8(bytes).map_err(|_| {
            Fail::new(
                CODE_INVALID_FILENAME,
                format!(
                    "entry name is not UTF-8: {}",
                    String::from_utf8_lossy(bytes)
                ),
            )
        })?;
        batch.push_back(name.to_string());
    }
    Ok(batch)
}

/// Reads until `buf` is full or the file ends; returns the count and
/// whether the end came first.
fn read_full_at(file: &File, buf: &mut [u8], offset: u64) -> Result<(usize, bool), Fail> {
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], offset + n as u64) {
            Ok(0) => return Ok((n, true)),
            Ok(m) => n += m,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok((n, false))
}

/// Go's `ReadAt` and `WriteAt` refuse an offset that is negative as an
/// `int64`.
fn check_offset(offset: u64) -> Result<(), Fail> {
    if i64::try_from(offset).is_err() {
        return Err(Fail::new(CODE_FAILURE, "negative offset"));
    }
    Ok(())
}

/// Clamps a page budget.
fn budget(b: u32) -> usize {
    let b = match b {
        0 => DEFAULT_PAGE_BUDGET,
        b if b > MAX_PAGE_BUDGET => MAX_PAGE_BUDGET,
        b => b,
    };
    convert(b)
}

fn check_name(name: &str) -> Result<(), Fail> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(Fail::new(
            CODE_INVALID_FILENAME,
            "name must be one non-empty component without '/' or NUL, not '.' or '..'",
        ))
    }
}

/// The refusal of a writing operation in read-only mode.
fn read_only() -> Fail {
    Fail::new(CODE_WRITE_PROTECT, "server is read-only")
}

/// Decodes params; failure is `bad_message`.
fn params<M: Message>(p: &Option<crate::cbor::Value>) -> Result<M, Fail> {
    wire::unmarshal(p.clone()).map_err(|e| Fail::new(CODE_BAD_MESSAGE, e.to_string()))
}

fn result(m: &impl Message) -> Op {
    Ok(Outcome::Result(Some(m.to_value())))
}

fn empty() -> Op {
    Ok(Outcome::Result(None))
}

/// A reply that could not be written, as the error reply Go then tries.
fn fail_of(e: Error) -> Fail {
    match e {
        Error::Io(io) => match io.raw_os_error() {
            Some(raw) => Fail::from(rustix::io::Errno::from_raw_os_error(raw)),
            None => Fail::new(CODE_FAILURE, io.to_string()),
        },
        other => Fail::new(CODE_FAILURE, other.to_string()),
    }
}

/// Runs the file protocol on `transport` until the client ends it: the
/// hello first, then each request in order. The transport is closed on
/// return.
///
/// # Errors
///
/// Returns [`Error::Protocol`] for a frame that cannot be decoded and the
/// transport's error; the end of the stream is a clean return.
pub fn serve(transport: &dyn Transport, opts: Options) -> Result<(), Error> {
    let mut server = Server::new(opts);
    let result = run(transport, &mut server);
    transport.close();
    result
}

fn run(transport: &dyn Transport, server: &mut Server) -> Result<(), Error> {
    let mut send = |reply: &Reply| -> Result<(), Error> {
        let frame = wire::encode_frame(&reply.to_value())?;
        transport.write_all(&frame)?;
        Ok(())
    };
    send(&server.hello_reply())?;
    let mut reader = Reader(transport);
    loop {
        let Some(value) = wire::read_frame(&mut reader)? else {
            return Ok(());
        };
        let req = Request::from_value(value).map_err(|e| Error::Protocol(e.to_string()))?;
        server.handle(&req, &mut send)?;
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("hello", &self.hello)
            .field("handles", &self.handles.len())
            .finish_non_exhaustive()
    }
}

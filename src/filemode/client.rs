//! The client side of one file channel: requests are pipelined, and a
//! reader thread matches replies to them by id.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::cancel::Cancel;
use super::error::Error;
use super::transport::{Reader, Transport};
use super::wire::{
    self, Attrs, AttrsResult, CopyDataParams, CountResult, DataResult, EntriesResult, Entry,
    FsetstatParams, HandleParams, HandleResult, Hello, Message, MkdiratParams, NameParams,
    OpenatParams, ReadParams, ReaddirParams, Reply, Request, StatParams, StatvfsResult,
    SymlinkatParams, TargetResult, TreeParams, TwoNamesParams, UnlinkatParams, WalkParams,
    WriteParams,
};
use super::{
    CODE_OK, HELLO_ID, Handle, MAX_WALK, OP_CLOSE, OP_COPY_DATA, OP_FSETSTAT, OP_FSTAT, OP_FSYNC,
    OP_LINKAT, OP_MKDIRAT, OP_OPENAT, OP_READ, OP_READDIR, OP_READLINKAT, OP_RENAMEAT, OP_STAT,
    OP_STATVFS, OP_SYMLINKAT, OP_TREE, OP_UNLINKAT, OP_WALK, OP_WRITE, ROOT_HANDLE, VERSION,
    valid_name,
};

/// How many replies a pending request holds before the reader blocks: tree
/// pages ahead of the consumer.
const PENDING_BUFFER: usize = 4;

/// How often a wait that can be cancelled looks at its [`Cancel`].
const CANCEL_POLL: Duration = Duration::from_millis(10);

/// Drives one file channel. Methods may be called from several threads at
/// once; requests are pipelined and replies matched by id. Dropping the
/// client closes the channel.
pub struct Client {
    inner: Arc<Inner>,
    reader: Mutex<Option<JoinHandle<()>>>,
}

struct Inner {
    transport: Box<dyn Transport>,
    hello: OnceLock<Hello>,
    /// One frame at a time on the transport.
    write: Mutex<()>,
    slots: Mutex<Slots>,
    next_id: AtomicU32,
    next_handle: AtomicU32,
}

struct Slots {
    waiting: HashMap<u32, Slot>,
    /// Set once the reader stops; every call fails with it.
    failed: Option<Error>,
}

/// Where the reader delivers one request's replies.
struct Slot {
    /// Several replies, the last with `end_of_list` (tree).
    stream: bool,
    replies: SyncSender<Reply>,
}

/// One outstanding request. Dropping it abandons the request: the replies
/// that still arrive are dropped.
pub struct Pending<'c> {
    inner: &'c Inner,
    id: u32,
    replies: Receiver<Reply>,
}

impl Client {
    /// Starts the reader on `transport` and waits for the server's hello.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a hello this client cannot use, the
    /// transport's error, and the cancellation's.
    pub fn new(transport: impl Transport + 'static, cancel: &Cancel) -> Result<Client, Error> {
        let inner = Arc::new(Inner {
            transport: Box::new(transport),
            hello: OnceLock::new(),
            write: Mutex::new(()),
            slots: Mutex::new(Slots {
                waiting: HashMap::new(),
                failed: None,
            }),
            next_id: AtomicU32::new(0),
            next_handle: AtomicU32::new(0),
        });
        let (replies, receiver) = mpsc::sync_channel(1);
        inner.lock().waiting.insert(
            HELLO_ID,
            Slot {
                stream: false,
                replies,
            },
        );
        let for_reader = Arc::clone(&inner);
        let reader = thread::Builder::new()
            .name("noisesh-file-recv".to_string())
            .spawn(move || read_loop(&for_reader))?;
        let client = Client {
            inner,
            reader: Mutex::new(Some(reader)),
        };
        let pending = Pending {
            inner: &client.inner,
            id: HELLO_ID,
            replies: receiver,
        };
        let hello: Hello = pending.wait(cancel)?;
        if hello.version != VERSION {
            return Err(Error::Protocol(format!(
                "server speaks file protocol version {}, this client {VERSION}",
                hello.version
            )));
        }
        if hello.max_read == 0 || hello.max_write == 0 {
            return Err(Error::Protocol(format!(
                "server limits max_read {}, max_write {}",
                hello.max_read, hello.max_write
            )));
        }
        // Set exactly once, here.
        let _ = client.inner.hello.set(hello);
        Ok(client)
    }

    /// What the server advertised.
    #[must_use]
    pub fn hello(&self) -> &Hello {
        self.inner.hello.get_or_init(Hello::default)
    }

    /// Whether the server advertised `op`.
    #[must_use]
    pub fn supports(&self, op: &str) -> bool {
        self.hello().ops.iter().any(|o| o == op)
    }

    /// Ends the channel; outstanding and later calls fail with
    /// [`Error::Closed`].
    pub fn close(&self) {
        self.inner.transport.close();
        let reader = self
            .reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(reader) = reader {
            // The reader does not panic; a join error carries nothing.
            let _ = reader.join();
        }
    }

    /// A fresh client-chosen handle id (9P fid style), so that an `openat`
    /// and the reads that use it can be sent together.
    #[must_use]
    pub fn new_handle(&self) -> Handle {
        loop {
            let h = self
                .inner
                .next_handle
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if h != ROOT_HANDLE {
                return h;
            }
        }
    }

    /// Sends one request without waiting; wait on the returned
    /// [`Pending`]. Requests are sent in call order, so several can travel
    /// together (an `openat` with a client-chosen handle and the reads on
    /// it, say).
    ///
    /// # Errors
    ///
    /// Returns the error that ended the channel, or the transport's.
    pub fn send(&self, op: &str, params: &impl Message) -> Result<Pending<'_>, Error> {
        self.send_pending(op, params, false)
    }

    /// Sends a request that streams several replies (`tree`): call
    /// [`Pending::next`] until a reply has an error code or is the page
    /// with `end_of_list`. [`Client::tree`] does this.
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub fn send_stream(&self, op: &str, params: &impl Message) -> Result<Pending<'_>, Error> {
        self.send_pending(op, params, true)
    }

    fn send_pending(
        &self,
        op: &str,
        params: &impl Message,
        stream: bool,
    ) -> Result<Pending<'_>, Error> {
        let inner = &*self.inner;
        let id = inner
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let frame = wire::encode_frame(
            &Request {
                id,
                op: op.to_string(),
                params: Some(params.to_value()),
            }
            .to_value(),
        )?;
        let (replies, receiver) = mpsc::sync_channel(PENDING_BUFFER);
        {
            let mut slots = inner.lock();
            if let Some(failed) = &slots.failed {
                return Err(failed.clone());
            }
            slots.waiting.insert(id, Slot { stream, replies });
        }
        let written = {
            let _one = inner.write.lock().unwrap_or_else(PoisonError::into_inner);
            inner.transport.write_all(&frame)
        };
        if let Err(e) = written {
            inner.lock().waiting.remove(&id);
            return Err(e.into());
        }
        Ok(Pending {
            inner,
            id,
            replies: receiver,
        })
    }

    /// Sends and waits for a result.
    fn call<M: Message>(
        &self,
        cancel: &Cancel,
        op: &str,
        params: &impl Message,
    ) -> Result<M, Error> {
        self.send(op, params)?.wait(cancel)
    }

    /// Sends and waits for an empty success.
    fn call_empty(&self, cancel: &Cancel, op: &str, params: &impl Message) -> Result<(), Error> {
        self.send(op, params)?.wait_empty(cancel)
    }

    /// Opens a directory handle for `names` under `dir` (at most
    /// [`MAX_WALK`]); no names duplicates `dir`.
    ///
    /// # Errors
    ///
    /// Returns the server's error reply, or the channel's failure.
    pub fn walk<S: AsRef<str>>(
        &self,
        cancel: &Cancel,
        dir: Handle,
        names: &[S],
    ) -> Result<Handle, Error> {
        let h = self.new_handle();
        let params = WalkParams {
            dir,
            names: names.iter().map(|n| n.as_ref().to_string()).collect(),
            handle: Some(h),
        };
        let res: HandleResult = self.call(cancel, OP_WALK, &params)?;
        Ok(res.handle)
    }

    /// Walks any number of components, [`MAX_WALK`] at a time, closing the
    /// intermediate handles.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn walk_path<S: AsRef<str>>(
        &self,
        cancel: &Cancel,
        dir: Handle,
        names: &[S],
    ) -> Result<Handle, Error> {
        if names.is_empty() {
            return self.walk::<&str>(cancel, dir, &[]);
        }
        let (mut cur, mut owned) = (dir, false);
        for part in names.chunks(MAX_WALK) {
            let next = self.walk(cancel, cur, part);
            if owned {
                // Best effort: the handle is ours and unused from here on.
                let _ = self.close_handle(cancel, cur);
            }
            cur = next?;
            owned = true;
        }
        Ok(cur)
    }

    /// Opens `name` under `dir` with the `ACCESS_` bits; `mode` (before the
    /// umask) applies when creating, 0 meaning the default.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn open(
        &self,
        cancel: &Cancel,
        dir: Handle,
        name: &str,
        access: u32,
        mode: u32,
    ) -> Result<Handle, Error> {
        let h = self.new_handle();
        let params = OpenatParams {
            dir,
            name: name.to_string(),
            access,
            mode: (mode != 0).then_some(mode),
            handle: Some(h),
        };
        let res: HandleResult = self.call(cancel, OP_OPENAT, &params)?;
        Ok(res.handle)
    }

    /// Reads up to `n` bytes at `off`; the flag reports that the file
    /// ended.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn read(
        &self,
        cancel: &Cancel,
        h: Handle,
        off: u64,
        n: u32,
    ) -> Result<(Vec<u8>, bool), Error> {
        let params = ReadParams {
            handle: h,
            offset: off,
            len: n,
        };
        let res: DataResult = self.call(cancel, OP_READ, &params)?;
        Ok((res.data, res.eof))
    }

    /// Writes `data` at `off` (ignored for append handles).
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn write(&self, cancel: &Cancel, h: Handle, off: u64, data: &[u8]) -> Result<(), Error> {
        let params = WriteParams {
            handle: h,
            offset: off,
            data: data.to_vec(),
        };
        self.call_empty(cancel, OP_WRITE, &params)
    }

    /// Closes a handle.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn close_handle(&self, cancel: &Cancel, h: Handle) -> Result<(), Error> {
        self.call_empty(cancel, OP_CLOSE, &HandleParams { handle: h, want: 0 })
    }

    /// `lstat` of `name` under `dir`.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn stat(
        &self,
        cancel: &Cancel,
        dir: Handle,
        name: &str,
        want: u32,
    ) -> Result<Attrs, Error> {
        let params = StatParams {
            dir,
            name: name.to_string(),
            want,
        };
        let res: AttrsResult = self.call(cancel, OP_STAT, &params)?;
        Ok(res.attrs)
    }

    /// Stat of a handle.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn fstat(&self, cancel: &Cancel, h: Handle, want: u32) -> Result<Attrs, Error> {
        let res: AttrsResult = self.call(cancel, OP_FSTAT, &HandleParams { handle: h, want })?;
        Ok(res.attrs)
    }

    /// Sets mode, atime and mtime (the ones given) on a handle.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn fsetstat(&self, cancel: &Cancel, h: Handle, attrs: Attrs) -> Result<(), Error> {
        self.call_empty(cancel, OP_FSETSTAT, &FsetstatParams { handle: h, attrs })
    }

    /// Reads the next page of a directory handle; `budget` 0 is the
    /// server's default.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn readdir_page(
        &self,
        cancel: &Cancel,
        h: Handle,
        want: u32,
        budget: u32,
    ) -> Result<EntriesResult, Error> {
        let params = ReaddirParams {
            handle: h,
            want,
            budget,
        };
        self.call(cancel, OP_READDIR, &params)
    }

    /// Reads a whole directory handle.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`], and [`Error::Protocol`] for an entry name that
    /// is not one component.
    pub fn readdir(&self, cancel: &Cancel, h: Handle, want: u32) -> Result<Vec<Entry>, Error> {
        let mut out = Vec::new();
        loop {
            let page = self.readdir_page(cancel, h, want, 0)?;
            if let Some(bad) = page.entries.iter().find(|e| !valid_name(&e.name)) {
                return Err(Error::Protocol(format!("server sent entry {:?}", bad.name)));
            }
            out.extend(page.entries);
            if page.end_of_list {
                return Ok(out);
            }
        }
    }

    /// Creates `name` under `dir`; `mode` 0 means the default.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn mkdir(&self, cancel: &Cancel, dir: Handle, name: &str, mode: u32) -> Result<(), Error> {
        let params = MkdiratParams {
            dir,
            name: name.to_string(),
            mode: (mode != 0).then_some(mode),
        };
        self.call_empty(cancel, OP_MKDIRAT, &params)
    }

    /// Removes a file, or a directory with
    /// [`UNLINK_REMOVE_DIR`](super::UNLINK_REMOVE_DIR).
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn unlink(
        &self,
        cancel: &Cancel,
        dir: Handle,
        name: &str,
        flags: u32,
    ) -> Result<(), Error> {
        let params = UnlinkatParams {
            dir,
            name: name.to_string(),
            flags,
        };
        self.call_empty(cancel, OP_UNLINKAT, &params)
    }

    /// Renames with POSIX replace semantics.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn rename(
        &self,
        cancel: &Cancel,
        old_dir: Handle,
        old_name: &str,
        new_dir: Handle,
        new_name: &str,
    ) -> Result<(), Error> {
        self.call_empty(
            cancel,
            OP_RENAMEAT,
            &two(old_dir, old_name, new_dir, new_name),
        )
    }

    /// Creates a hard link `new_name` to `old_name`.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn link(
        &self,
        cancel: &Cancel,
        old_dir: Handle,
        old_name: &str,
        new_dir: Handle,
        new_name: &str,
    ) -> Result<(), Error> {
        self.call_empty(
            cancel,
            OP_LINKAT,
            &two(old_dir, old_name, new_dir, new_name),
        )
    }

    /// Creates `name` under `dir` pointing at `target`.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn symlink(
        &self,
        cancel: &Cancel,
        dir: Handle,
        name: &str,
        target: &str,
    ) -> Result<(), Error> {
        let params = SymlinkatParams {
            dir,
            name: name.to_string(),
            target: target.to_string(),
        };
        self.call_empty(cancel, OP_SYMLINKAT, &params)
    }

    /// Reads a symlink's target.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn readlink(&self, cancel: &Cancel, dir: Handle, name: &str) -> Result<String, Error> {
        let params = NameParams {
            dir,
            name: name.to_string(),
        };
        let res: TargetResult = self.call(cancel, OP_READLINKAT, &params)?;
        Ok(res.target)
    }

    /// Flushes a handle to stable storage.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn fsync(&self, cancel: &Cancel, h: Handle) -> Result<(), Error> {
        self.call_empty(cancel, OP_FSYNC, &HandleParams { handle: h, want: 0 })
    }

    /// Describes the filesystem of a handle.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn statvfs(&self, cancel: &Cancel, h: Handle) -> Result<StatvfsResult, Error> {
        self.call(cancel, OP_STATVFS, &HandleParams { handle: h, want: 0 })
    }

    /// Copies `n` bytes (0: to the end of `src`) between two handles on the
    /// server and returns how many were copied.
    ///
    /// # Errors
    ///
    /// As [`Client::walk`].
    pub fn copy_data(
        &self,
        cancel: &Cancel,
        src: Handle,
        src_off: u64,
        n: u64,
        dst: Handle,
        dst_off: u64,
    ) -> Result<u64, Error> {
        let params = CopyDataParams {
            src,
            src_off,
            len: n,
            dst,
            dst_off,
        };
        let res: CountResult = self.call(cancel, OP_COPY_DATA, &params)?;
        Ok(res.n)
    }

    /// Streams the subtree under `dir` to `each`, parents before children;
    /// depth 0 means [`MAX_TREE_DEPTH`](super::MAX_TREE_DEPTH). An error
    /// from `each` stops the calls; the server's remaining pages are
    /// drained and the error returned.
    ///
    /// `each` runs on the caller's thread between pages while the reader
    /// buffers a few pages ahead; it should not wait on other requests of
    /// this client, whose replies may queue behind the pages (collect the
    /// entries and act after, as the transfers do).
    ///
    /// # Errors
    ///
    /// As [`Client::walk`], [`Error::Protocol`] for an entry that is not a
    /// path of components, and the error of `each`.
    pub fn tree(
        &self,
        cancel: &Cancel,
        dir: Handle,
        depth: u32,
        want: u32,
        mut each: impl FnMut(Entry) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let params = TreeParams {
            dir,
            depth,
            want,
            budget: 0,
        };
        let pending = self.send_pending(OP_TREE, &params, true)?;
        let mut stopped = None;
        loop {
            let reply = pending.next(cancel)?;
            if reply.code != CODE_OK {
                return Err(Error::remote(reply.code, reply.msg));
            }
            let page: EntriesResult = wire::unmarshal(reply.result)?;
            for entry in page.entries {
                if stopped.is_some() {
                    break;
                }
                if entry.components.is_empty() {
                    return Err(Error::Protocol("tree entry without components".to_string()));
                }
                if let Some(bad) = entry.components.iter().find(|c| !valid_name(c)) {
                    return Err(Error::Protocol(format!("server sent component {bad:?}")));
                }
                stopped = each(entry).err();
            }
            if page.end_of_list {
                return stopped.map_or(Ok(()), Err);
            }
        }
    }
}

fn two(old_dir: Handle, old_name: &str, new_dir: Handle, new_name: &str) -> TwoNamesParams {
    TwoNamesParams {
        old_dir,
        old_name: old_name.to_string(),
        new_dir,
        new_name: new_name.to_string(),
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("hello", &self.inner.hello.get())
            .finish_non_exhaustive()
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the channel with `error`: every pending and later call fails.
    fn fail(&self, error: Error) {
        {
            let mut slots = self.lock();
            if slots.failed.is_none() {
                slots.failed = Some(error);
            }
            slots.waiting.clear();
        }
        self.transport.close();
    }

    /// The error that ended the channel.
    fn failure(&self) -> Error {
        self.lock().failed.clone().unwrap_or(Error::Closed)
    }
}

/// Delivers replies to their requests until the transport fails.
fn read_loop(inner: &Inner) {
    let mut reader = Reader(&*inner.transport);
    let error = loop {
        let value = match wire::read_frame(&mut reader) {
            Ok(Some(value)) => value,
            Ok(None) => break Error::Closed,
            Err(e) => break e,
        };
        let reply = match Reply::from_value(value) {
            Ok(reply) => reply,
            Err(e) => break Error::Protocol(e.to_string()),
        };
        let replies = {
            let mut slots = inner.lock();
            let Some(slot) = slots.waiting.get(&reply.id) else {
                break Error::Protocol(format!("reply to unknown request {}", reply.id));
            };
            let replies = slot.replies.clone();
            if !slot.stream || reply.code != CODE_OK || last_page(&reply.result) {
                slots.waiting.remove(&reply.id);
            }
            replies
        };
        // A send fails only when the caller stopped waiting; the reply is
        // dropped then, as Go drops an abandoned request's replies.
        let _ = replies.send(reply);
    };
    inner.fail(error);
}

/// Whether a streamed result is the final page (or not a page at all).
fn last_page(result: &Option<crate::cbor::Value>) -> bool {
    wire::unmarshal::<EntriesResult>(result.clone()).map_or(true, |page| page.end_of_list)
}

impl Pending<'_> {
    /// The request's id.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The next reply, or the failure that ended the channel.
    ///
    /// # Errors
    ///
    /// Returns the channel's failure, or [`Error::Cancelled`] or
    /// [`Error::TimedOut`] from `cancel`.
    pub fn next(&self, cancel: &Cancel) -> Result<Reply, Error> {
        if cancel.is_never() {
            return self.replies.recv().map_err(|_| self.inner.failure());
        }
        loop {
            cancel.check()?;
            match self.replies.recv_timeout(CANCEL_POLL) {
                Ok(reply) => return Ok(reply),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(self.inner.failure()),
            }
        }
    }

    /// Takes the single reply and decodes its result.
    ///
    /// # Errors
    ///
    /// Returns the server's error reply, [`Error::Protocol`] for a result
    /// that is not `M`, and the errors of [`Pending::next`].
    pub fn wait<M: Message>(self, cancel: &Cancel) -> Result<M, Error> {
        let reply = self.next(cancel)?;
        if reply.code != CODE_OK {
            return Err(Error::remote(reply.code, reply.msg));
        }
        wire::unmarshal(reply.result)
    }

    /// Takes the single reply of an operation without a result.
    ///
    /// # Errors
    ///
    /// As [`Pending::wait`].
    pub fn wait_empty(self, cancel: &Cancel) -> Result<(), Error> {
        let reply = self.next(cancel)?;
        if reply.code != CODE_OK {
            return Err(Error::remote(reply.code, reply.msg));
        }
        Ok(())
    }
}

impl std::fmt::Debug for Pending<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending").field("id", &self.id).finish()
    }
}

/// Turns a slash-separated remote path into components, dropping empty and
/// `.` ones. It is the only place the client interprets a path string; the
/// server never does.
///
/// # Errors
///
/// Returns [`Error::Path`] for an absolute path or one with a `..`
/// component.
pub fn split_path(p: &str) -> Result<Vec<String>, Error> {
    if p.starts_with('/') {
        return Err(Error::Path(p.to_string()));
    }
    let mut out = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(Error::Path(p.to_string())),
            c => out.push(c.to_string()),
        }
    }
    Ok(out)
}

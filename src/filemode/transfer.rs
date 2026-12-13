//! The pipelined transfers the `noisesh file` subcommand uses: get and put
//! of one file, of a tree, and removal of a tree.
//!
//! A file transfer keeps [`OUTSTANDING`] requests in flight, sent in offset
//! order and awaited oldest first; the server answers in order, so this is
//! as fast as Go's goroutine per request. A tree transfer works on
//! [`TREE_CONCURRENCY`] files at once, each in its own thread.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Instant;

use rustix::fs::{FileType, OFlags};

use super::attrs::mtime_of;
use super::cancel::Cancel;
use super::client::{Client, Pending};
use super::error::Error;
use super::local::LocalDir;
use super::sys::{self, convert};
use super::wire::{
    Attrs, AttrsResult, DataResult, Entry, FsetstatParams, HandleParams, OpenatParams, ReadParams,
    StatParams, Time, TwoNamesParams, WriteParams,
};
use super::{
    ACCESS_CREATE, ACCESS_READ, ACCESS_TRUNCATE, ACCESS_WRITE, CHUNK_SIZE,
    CODE_FILE_ALREADY_EXISTS, DEFAULT_MKDIR_MODE, Handle, MAX_TREE_DEPTH, OP_CLOSE, OP_FSETSTAT,
    OP_OPENAT, OP_READ, OP_RENAMEAT, OP_STAT, OP_WRITE, OUTSTANDING, PART_FILE_MODE, PART_SUFFIX,
    PROGRESS_INTERVAL, ROOT_HANDLE, TREE_CONCURRENCY, TYPE_DIRECTORY, TYPE_REGULAR, TYPE_SYMLINK,
    UNLINK_REMOVE_DIR, WANT_TRANSFER, WANT_TYPE,
};

/// Reports a transfer's state: the file (remote path for a get, local for
/// a put), bytes done and the total, at most every
/// [`PROGRESS_INTERVAL`] and once when the file completes. Skipped files
/// report done == total at once. Calls are made one at a time, though a
/// tree transfer moves several files at once, so a callback needs no lock.
pub type Progress<'p> = dyn FnMut(&str, u64, u64) + Send + 'p;

/// The mode bits a transfer carries over: permissions only.
const PERMISSION_BITS: u32 = 0o777;
/// Added to a directory's mode while a put fills it.
const OWNER_ALL: u32 = 0o700;

/// Makes a [`Progress`] safe to call from a transfer's threads, one call
/// at a time.
struct Serial<'a, 'p> {
    progress: Option<Mutex<&'a mut Progress<'p>>>,
}

impl<'a, 'p> Serial<'a, 'p> {
    fn new(progress: Option<&'a mut Progress<'p>>) -> Serial<'a, 'p> {
        Serial {
            progress: progress.map(Mutex::new),
        }
    }

    fn call(&self, path: &str, done: u64, total: u64) {
        if let Some(progress) = &self.progress {
            let mut progress = progress.lock().unwrap_or_else(PoisonError::into_inner);
            (*progress)(path, done, total);
        }
    }
}

/// Rate-limits progress for one file.
struct Reporter<'s, 'a, 'p> {
    serial: &'s Serial<'a, 'p>,
    path: String,
    total: u64,
    done: u64,
    last: Option<Instant>,
}

impl<'s, 'a, 'p> Reporter<'s, 'a, 'p> {
    fn new(serial: &'s Serial<'a, 'p>, path: &str, total: u64) -> Reporter<'s, 'a, 'p> {
        Reporter {
            serial,
            path: path.to_string(),
            total,
            done: 0,
            last: None,
        }
    }

    fn add(&mut self, n: u64) {
        if self.serial.progress.is_none() {
            return;
        }
        self.done += n;
        let now = Instant::now();
        if self
            .last
            .is_none_or(|last| now.duration_since(last) >= PROGRESS_INTERVAL)
        {
            self.last = Some(now);
            self.serial.call(&self.path, self.done, self.total);
        }
    }

    fn finish(&self) {
        self.serial.call(&self.path, self.total, self.total);
    }
}

/// Compares a local mtime to a remote one at the precision both sides can
/// store.
fn same_time(local: Time, remote: Option<Time>) -> bool {
    remote == Some(local)
}

/// The mtime of local metadata.
fn metadata_mtime(meta: &Metadata) -> Time {
    Time {
        sec: meta.mtime(),
        nsec: convert(meta.mtime_nsec()),
    }
}

/// The per-request size: [`CHUNK_SIZE`] capped by the server's limit.
fn chunk(limit: u32) -> u64 {
    u64::from(CHUNK_SIZE.min(limit))
}

/// A path's last component as UTF-8, the only names the protocol carries.
fn utf8_name(path: &Path) -> Result<String, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::Path(path.display().to_string()))?;
    name.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| not_utf8(path))
}

fn not_utf8(path: &Path) -> Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: file name is not UTF-8", path.display()),
    )
    .into()
}

/// Runs `work` on each job, `width` at a time in threads, and stops at the
/// first error: the jobs not started are skipped and the running ones see
/// their [`Cancel`] cancelled. Returns that first error, or the caller's
/// cancellation.
fn run_parallel<T: Send>(
    cancel: &Cancel,
    width: usize,
    jobs: Vec<T>,
    work: impl Fn(&Cancel, T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let workers = width.min(jobs.len());
    let stop = cancel.child();
    let queue = Mutex::new(jobs.into_iter());
    let first: Mutex<Option<Error>> = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while stop.check().is_ok() {
                    let job = queue.lock().unwrap_or_else(PoisonError::into_inner).next();
                    let Some(job) = job else {
                        return;
                    };
                    if let Err(e) = work(&stop, job) {
                        first
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert(e);
                        stop.cancel();
                        return;
                    }
                }
            });
        }
    });
    if let Some(e) = first.into_inner().unwrap_or_else(PoisonError::into_inner) {
        return Err(e);
    }
    cancel.check()
}

/// Caches remote directory handles by path during a tree transfer.
struct DirHandles<'c> {
    client: &'c Client,
    root: Handle,
    open: Mutex<HashMap<Vec<String>, Handle>>,
}

impl<'c> DirHandles<'c> {
    fn new(client: &'c Client, root: Handle) -> DirHandles<'c> {
        DirHandles {
            client,
            root,
            open: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, cancel: &Cancel, comps: &[String]) -> Result<Handle, Error> {
        if comps.is_empty() {
            return Ok(self.root);
        }
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = open.get(comps) {
            return Ok(*h);
        }
        let h = self.client.walk_path(cancel, self.root, comps)?;
        open.insert(comps.to_vec(), h);
        Ok(h)
    }

    fn close_all(&self) {
        let handles: Vec<Handle> = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, h)| h)
            .collect();
        for h in handles {
            self.client.close_quietly(h);
        }
    }
}

/// A local entry of a put tree.
enum PutJob {
    File {
        path: PathBuf,
        meta: Box<Metadata>,
        comps: Vec<String>,
    },
    Symlink {
        path: PathBuf,
        comps: Vec<String>,
    },
}

/// One entry of a local walk, parents before children, in name order.
struct LocalEntry {
    path: PathBuf,
    comps: Vec<String>,
    meta: Metadata,
}

/// Lists the tree under `base` without following symlinks, in the order of
/// Go's `filepath.WalkDir`: each directory's entries sorted by name, a
/// directory before its contents.
fn walk_local(
    base: &Path,
    prefix: &mut Vec<String>,
    out: &mut Vec<LocalEntry>,
) -> Result<(), Error> {
    let dir: PathBuf = prefix.iter().fold(base.to_path_buf(), |p, c| p.join(c));
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| not_utf8(&entry.path()))?
            .to_string();
        names.push(name);
    }
    names.sort();
    for name in names {
        let path = dir.join(&name);
        let meta = std::fs::symlink_metadata(&path)?;
        prefix.push(name);
        let comps = prefix.clone();
        let is_dir = meta.is_dir();
        out.push(LocalEntry { path, comps, meta });
        if is_dir && prefix.len() <= convert::<usize, _>(MAX_TREE_DEPTH) {
            walk_local(base, prefix, out)?;
        }
        prefix.pop();
    }
    Ok(())
}

/// Refuses a tree listing that could make a get write somewhere other than
/// a fresh copy of it: every entry's parent must be a directory listed
/// before it, and no path may appear twice (a directory later replaced by
/// a symlink, say).
fn check_tree(entries: &[Entry]) -> Result<(), Error> {
    let mut seen: HashSet<&[String]> = HashSet::new();
    let mut dirs: HashSet<&[String]> = HashSet::new();
    dirs.insert(&[]);
    for e in entries {
        let Some((_, parent)) = e.components.split_last() else {
            return Err(Error::Protocol("tree entry with no path".to_string()));
        };
        let path = e.components.as_slice();
        if !seen.insert(path) {
            return Err(Error::Protocol(format!(
                "tree lists {:?} twice",
                path.join("/")
            )));
        }
        if !dirs.contains(parent) {
            return Err(Error::Protocol(format!(
                "tree lists {:?} before its directory",
                path.join("/")
            )));
        }
        if e.attrs.kind == TYPE_DIRECTORY {
            dirs.insert(path);
        }
    }
    Ok(())
}

impl Client {
    /// Closes a handle the transfer no longer needs, waiting whatever the
    /// caller's cancellation, and ignoring a failure: the handle is unused
    /// from here on.
    fn close_quietly(&self, h: Handle) {
        let _ = self.close_handle(&Cancel::never(), h);
    }

    /// Copies the remote regular file named by the components to `local`,
    /// writing `local` + [`PART_SUFFIX`] and renaming it into place. A
    /// `local` that is a directory receives the file under its remote name.
    /// An existing `local` with the remote's size and mtime is left alone;
    /// a part file with the remote's mtime is resumed from its size.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotRegular`] for a remote that is not a regular
    /// file, the server's error replies, local I/O errors and the
    /// cancellation.
    pub fn get(
        &self,
        cancel: &Cancel,
        remote: &[String],
        local: &Path,
        progress: Option<&mut Progress<'_>>,
    ) -> Result<(), Error> {
        let serial = Serial::new(progress);
        let Some((name, parent)) = remote.split_last() else {
            return Err(Error::NotRegular("the root".to_string()));
        };
        let dir = self.walk_path(cancel, ROOT_HANDLE, parent)?;
        let result = (|| {
            let attrs = self.stat(cancel, dir, name, WANT_TRANSFER)?;
            let local = match std::fs::metadata(local) {
                Ok(meta) if meta.is_dir() => local.join(name),
                _ => local.to_path_buf(),
            };
            let base = utf8_name(&local)?;
            let parent = match local.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let root = LocalDir::open(parent)?;
            self.get_file(
                cancel,
                dir,
                name,
                &remote.join("/"),
                &attrs,
                &root,
                &[base],
                &serial,
            )
        })();
        self.close_quietly(dir);
        result
    }

    /// Transfers one regular file whose attributes are known. The open, the
    /// reads and the close are sent as one burst against a client-chosen
    /// handle, so a small file costs one round trip. Every local operation
    /// goes through `root`.
    #[allow(clippy::too_many_arguments)]
    fn get_file(
        &self,
        cancel: &Cancel,
        dir: Handle,
        name: &str,
        remote_path: &str,
        a: &Attrs,
        root: &LocalDir,
        local: &[String],
        serial: &Serial<'_, '_>,
    ) -> Result<(), Error> {
        if a.kind != TYPE_REGULAR {
            return Err(Error::NotRegular(remote_path.to_string()));
        }
        let (Some(size), Some(mtime)) = (a.size, a.mtime) else {
            return Err(Error::Protocol("server omitted size or mtime".to_string()));
        };
        if i64::try_from(size).is_err() {
            return Err(Error::Protocol(format!("size {size} of {remote_path}")));
        }
        let mut rep = Reporter::new(serial, remote_path, size);
        if let Ok(st) = root.lstat(local)
            && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && convert::<u64, _>(st.st_size) == size
            && same_time(mtime_of(&st), Some(mtime))
        {
            rep.finish();
            return Ok(());
        }
        let mut part = local.to_vec();
        if let Some(last) = part.last_mut() {
            last.push_str(PART_SUFFIX);
        }
        let mut offset = 0;
        if let Ok(st) = root.lstat(&part) {
            let part_size: u64 = convert(st.st_size);
            if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                && part_size <= size
                && same_time(mtime_of(&st), Some(mtime))
            {
                offset = part_size;
            }
        }
        let mut flags = OFlags::WRONLY | OFlags::CREATE;
        if offset == 0 {
            flags |= OFlags::TRUNC;
        }
        let f = root.open_file(&part, flags, PART_FILE_MODE)?;
        // A resumed part from before may be wider.
        let _ = rustix::fs::fchmod(&f, sys::mode(PART_FILE_MODE));
        let mut prefix = offset;
        let outcome = (|| -> Result<(), Error> {
            let h = self.new_handle();
            let open = self.send(
                OP_OPENAT,
                &OpenatParams {
                    dir,
                    name: name.to_string(),
                    access: ACCESS_READ,
                    mode: None,
                    handle: Some(h),
                },
            )?;
            rep.add(offset);
            let read = self.read_into(cancel, h, &f, offset, size, &mut rep, &mut prefix);
            let close = self.send(OP_CLOSE, &HandleParams { handle: h, want: 0 });
            open.wait_empty(&Cancel::never())?;
            read?;
            if let Ok(close) = close {
                let _ = close.wait_empty(&Cancel::never());
            }
            if let Some(mode) = a.mode {
                let _ = rustix::fs::fchmod(&f, sys::mode(mode & PERMISSION_BITS));
            }
            sys::set_times_exact(f.as_fd(), mtime, mtime)?;
            root.rename(&part, local)?;
            Ok(())
        })();
        if let Err(e) = outcome {
            // The part is cut to the contiguous prefix that arrived and
            // keeps the remote mtime, so that a later run may resume it.
            let _ = f.set_len(prefix);
            let _ = sys::set_times_exact(f.as_fd(), mtime, mtime);
            return Err(e);
        }
        rep.finish();
        Ok(())
    }

    /// Pipelines reads of `[offset, size)` into `f` at the same offsets,
    /// [`OUTSTANDING`] at a time, and keeps `prefix` at the end of the
    /// contiguous run that has landed, for the resume stamp.
    #[allow(clippy::too_many_arguments)]
    fn read_into(
        &self,
        cancel: &Cancel,
        h: Handle,
        f: &File,
        offset: u64,
        size: u64,
        rep: &mut Reporter<'_, '_, '_>,
        prefix: &mut u64,
    ) -> Result<(), Error> {
        let step = chunk(self.hello().max_read);
        let mut inflight: VecDeque<(Pending<'_>, u64, u64)> = VecDeque::new();
        let mut end = size;
        let mut off = offset;
        loop {
            while inflight.len() < OUTSTANDING && off < size {
                cancel.check()?;
                let n = step.min(size - off);
                let params = ReadParams {
                    handle: h,
                    offset: off,
                    len: convert(n),
                };
                inflight.push_back((self.send(OP_READ, &params)?, off, n));
                off += n;
            }
            let Some((pending, at, n)) = inflight.pop_front() else {
                break;
            };
            let res: DataResult = pending.wait(cancel)?;
            let got = res.data.len() as u64;
            if got > n {
                return Err(Error::Protocol(format!("read of {n} bytes returned {got}")));
            }
            f.write_all_at(&res.data, at)?;
            rep.add(got);
            if res.eof || got < n {
                end = end.min(at + got);
            }
            *prefix = (at + n).min(end);
        }
        if end < size {
            f.set_len(end)?;
        }
        Ok(())
    }

    /// Copies the local regular file to the remote components, writing the
    /// name + [`PART_SUFFIX`] and renaming it into place. A remote that is
    /// an existing directory receives the file under its local name. An
    /// existing remote with the local's size and mtime is left alone; a
    /// part with the local's mtime is resumed from its size.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotRegular`] for a local that is not a regular
    /// file, the server's error replies, local I/O errors and the
    /// cancellation.
    pub fn put(
        &self,
        cancel: &Cancel,
        local: &Path,
        remote: &[String],
        progress: Option<&mut Progress<'_>>,
    ) -> Result<(), Error> {
        let serial = Serial::new(progress);
        let meta = std::fs::metadata(local)?;
        if !meta.is_file() {
            return Err(Error::NotRegular(local.display().to_string()));
        }
        let (dir, name) = match self.walk_path(cancel, ROOT_HANDLE, remote) {
            Ok(dir) => (dir, utf8_name(local)?),
            Err(e) => {
                // Not an existing directory: the last component is the
                // file name.
                let Some((name, parent)) = remote.split_last() else {
                    return Err(e);
                };
                (self.walk_path(cancel, ROOT_HANDLE, parent)?, name.clone())
            }
        };
        let result = self.put_file(cancel, local, &meta, dir, &name, &serial);
        self.close_quietly(dir);
        result
    }

    /// Transfers one local regular file into `dir` under `name`: the two
    /// stats go out together, then the open, the writes (in offset order),
    /// the attribute stamp, the rename and the close as one burst on a
    /// client-chosen handle.
    fn put_file(
        &self,
        cancel: &Cancel,
        local: &Path,
        meta: &Metadata,
        dir: Handle,
        name: &str,
        serial: &Serial<'_, '_>,
    ) -> Result<(), Error> {
        let size = meta.len();
        let mtime = metadata_mtime(meta);
        let mut rep = Reporter::new(serial, &local.display().to_string(), size);
        let part = format!("{name}{PART_SUFFIX}");
        let stat = |name: &str| {
            self.send(
                OP_STAT,
                &StatParams {
                    dir,
                    name: name.to_string(),
                    want: WANT_TRANSFER,
                },
            )
        };
        let stat_name = stat(name)?;
        let stat_part = stat(&part)?;
        if let Ok(cur) = stat_name.wait::<AttrsResult>(cancel) {
            let cur = cur.attrs;
            if cur.kind == TYPE_REGULAR && cur.size == Some(size) && same_time(mtime, cur.mtime) {
                rep.finish();
                return Ok(());
            }
        }
        let mut offset = 0;
        if let Ok(prev) = stat_part.wait::<AttrsResult>(cancel) {
            let prev = prev.attrs;
            if let Some(part_size) = prev.size
                && prev.kind == TYPE_REGULAR
                && part_size <= size
                && same_time(mtime, prev.mtime)
            {
                offset = part_size;
            }
        }
        let f = File::open(local)?;
        let mut access = ACCESS_WRITE | ACCESS_CREATE;
        if offset == 0 {
            access |= ACCESS_TRUNCATE;
        }
        let h = self.new_handle();
        let mode = meta.permissions().mode() & PERMISSION_BITS;
        let open = self.send(
            OP_OPENAT,
            &OpenatParams {
                dir,
                name: part.clone(),
                access,
                mode: Some(mode),
                handle: Some(h),
            },
        )?;
        rep.add(offset);
        let written = self.write_from(cancel, &f, h, offset, size, &mut rep);
        let never = Cancel::never();
        if let Err(e) = written {
            // The writes went out in offset order, so what the server
            // applied is a prefix; when the caller interrupted (rather than
            // the server refusing) stamp it for a later resume, then
            // release the handle.
            if e.is_interrupted() {
                let stamp = FsetstatParams {
                    handle: h,
                    attrs: Attrs {
                        mtime: Some(mtime),
                        ..Attrs::default()
                    },
                };
                if let Ok(p) = self.send(OP_FSETSTAT, &stamp) {
                    let _ = p.wait_empty(&never);
                }
            }
            if let Ok(p) = self.send(OP_CLOSE, &HandleParams { handle: h, want: 0 }) {
                let _ = p.wait_empty(&never);
            }
            open.wait_empty(&never)?;
            return Err(e);
        }
        let stamp = self.send(
            OP_FSETSTAT,
            &FsetstatParams {
                handle: h,
                attrs: Attrs {
                    mode: Some(mode),
                    mtime: Some(mtime),
                    ..Attrs::default()
                },
            },
        )?;
        let rename = self.send(
            OP_RENAMEAT,
            &TwoNamesParams {
                old_dir: dir,
                old_name: part,
                new_dir: dir,
                new_name: name.to_string(),
            },
        )?;
        let close = self.send(OP_CLOSE, &HandleParams { handle: h, want: 0 })?;
        for pending in [open, stamp, rename, close] {
            pending.wait_empty(&never)?;
        }
        rep.finish();
        Ok(())
    }

    /// Pipelines writes of `f`'s `[offset, size)` to `h` at the same
    /// offsets, sent in offset order with [`OUTSTANDING`] awaited at a time.
    fn write_from(
        &self,
        cancel: &Cancel,
        f: &File,
        h: Handle,
        offset: u64,
        size: u64,
        rep: &mut Reporter<'_, '_, '_>,
    ) -> Result<(), Error> {
        let step = chunk(self.hello().max_write);
        let mut inflight: VecDeque<(Pending<'_>, u64)> = VecDeque::new();
        let mut off = offset;
        loop {
            while inflight.len() < OUTSTANDING && off < size {
                cancel.check()?;
                let n = step.min(size - off);
                let mut data = vec![0; convert::<usize, _>(n)];
                f.read_exact_at(&mut data, off)?;
                let params = WriteParams {
                    handle: h,
                    offset: off,
                    data,
                };
                inflight.push_back((self.send(OP_WRITE, &params)?, n));
                off += n;
            }
            let Some((pending, n)) = inflight.pop_front() else {
                return Ok(());
            };
            pending.wait_empty(cancel)?;
            rep.add(n);
        }
    }

    /// Copies the remote directory to `local` (created if missing): one
    /// tree request lists everything, then files transfer
    /// [`TREE_CONCURRENCY`] at a time. Symlinks are recreated; other special
    /// files are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for a listing that is not a tree, the
    /// server's error replies, local I/O errors and the cancellation.
    pub fn get_tree(
        &self,
        cancel: &Cancel,
        remote: &[String],
        local: &Path,
        progress: Option<&mut Progress<'_>>,
    ) -> Result<(), Error> {
        let serial = Serial::new(progress);
        let dir = self.walk_path(cancel, ROOT_HANDLE, remote)?;
        let result = self.get_tree_in(cancel, dir, remote, local, &serial);
        self.close_quietly(dir);
        result
    }

    fn get_tree_in(
        &self,
        cancel: &Cancel,
        dir: Handle,
        remote: &[String],
        local: &Path,
        serial: &Serial<'_, '_>,
    ) -> Result<(), Error> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(DEFAULT_MKDIR_MODE)
            .create(local)?;
        let root = LocalDir::open(local)?;
        let mut entries = Vec::new();
        self.tree(cancel, dir, 0, WANT_TRANSFER, |e| {
            entries.push(e);
            Ok(())
        })?;
        check_tree(&entries)?;
        // Directories first, in order, so that every file has its parent;
        // then files concurrently; then directory modes, children before
        // parents.
        let mut dirs = Vec::new();
        let mut jobs = Vec::new();
        for e in entries {
            if e.attrs.kind == TYPE_DIRECTORY {
                root.mkdir_all(&e.components, DEFAULT_MKDIR_MODE)?;
                dirs.push(e);
            } else {
                jobs.push(e);
            }
        }
        let handles = DirHandles::new(self, dir);
        let result = run_parallel(cancel, TREE_CONCURRENCY, jobs, |cancel, e| {
            let Some((name, parent)) = e.components.split_last() else {
                return Ok(());
            };
            let remote_path = remote
                .iter()
                .chain(&e.components)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("/");
            match e.attrs.kind {
                TYPE_REGULAR => {
                    let d = handles.get(cancel, parent)?;
                    self.get_file(
                        cancel,
                        d,
                        name,
                        &remote_path,
                        &e.attrs,
                        &root,
                        &e.components,
                        serial,
                    )
                }
                TYPE_SYMLINK => {
                    let d = handles.get(cancel, parent)?;
                    let target = self.readlink(cancel, d, name)?;
                    let _ = root.remove(&e.components);
                    Ok(root.symlink(&target, &e.components)?)
                }
                _ => {
                    serial.call(
                        &format!("{remote_path} (skipped: not a regular file)"),
                        0,
                        0,
                    );
                    Ok(())
                }
            }
        });
        handles.close_all();
        result?;
        for d in dirs.iter().rev() {
            // chmod_dir opens without following, so that only a directory
            // this transfer made gets the mode.
            if let Some(mode) = d.attrs.mode {
                let _ = root.chmod_dir(&d.components, mode & PERMISSION_BITS);
            }
        }
        Ok(())
    }

    /// Copies the local directory to the remote components (created if
    /// missing). Symlinks are recreated; other special files are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::PathDepth`] for a tree deeper than
    /// [`MAX_TREE_DEPTH`], the server's error replies, local I/O errors and
    /// the cancellation.
    pub fn put_tree(
        &self,
        cancel: &Cancel,
        local: &Path,
        remote: &[String],
        progress: Option<&mut Progress<'_>>,
    ) -> Result<(), Error> {
        let serial = Serial::new(progress);
        if let Some((name, parent)) = remote.split_last() {
            let parent = self.walk_path(cancel, ROOT_HANDLE, parent)?;
            let made = self.mkdir(cancel, parent, name, 0);
            self.close_quietly(parent);
            match made {
                Err(e) if !e.is_code(CODE_FILE_ALREADY_EXISTS) => return Err(e),
                _ => {}
            }
        }
        let root = self.walk_path(cancel, ROOT_HANDLE, remote)?;
        let result = self.put_tree_in(cancel, local, root, &serial);
        self.close_quietly(root);
        result
    }

    fn put_tree_in(
        &self,
        cancel: &Cancel,
        local: &Path,
        root: Handle,
        serial: &Serial<'_, '_>,
    ) -> Result<(), Error> {
        let mut listing = Vec::new();
        walk_local(local, &mut Vec::new(), &mut listing)?;
        let handles = DirHandles::new(self, root);
        let mut dirs = Vec::new();
        let mut jobs = Vec::new();
        let mut walked = Ok(());
        for entry in listing {
            if entry.comps.len() > convert::<usize, _>(MAX_TREE_DEPTH) {
                walked = Err(Error::PathDepth(entry.path.display().to_string()));
                break;
            }
            let Some((name, parent)) = entry.comps.split_last() else {
                continue;
            };
            let kind = entry.meta.file_type();
            if kind.is_dir() {
                let perm = entry.meta.permissions().mode() & PERMISSION_BITS;
                let made = handles
                    .get(cancel, parent)
                    .and_then(|d| self.mkdir(cancel, d, name, perm | OWNER_ALL));
                match made {
                    Err(e) if !e.is_code(CODE_FILE_ALREADY_EXISTS) => {
                        walked = Err(e);
                        break;
                    }
                    _ => {}
                }
                dirs.push((entry.comps, perm));
            } else if kind.is_file() {
                jobs.push(PutJob::File {
                    path: entry.path,
                    meta: Box::new(entry.meta),
                    comps: entry.comps,
                });
            } else if kind.is_symlink() {
                jobs.push(PutJob::Symlink {
                    path: entry.path,
                    comps: entry.comps,
                });
            } else {
                serial.call(
                    &format!("{} (skipped: not a regular file)", entry.path.display()),
                    0,
                    0,
                );
            }
        }
        let result = walked.and_then(|()| {
            run_parallel(cancel, TREE_CONCURRENCY, jobs, |cancel, job| match job {
                PutJob::File { path, meta, comps } => {
                    let Some((name, parent)) = comps.split_last() else {
                        return Ok(());
                    };
                    let d = handles.get(cancel, parent)?;
                    self.put_file(cancel, &path, &meta, d, name, serial)
                }
                PutJob::Symlink { path, comps } => {
                    let Some((name, parent)) = comps.split_last() else {
                        return Ok(());
                    };
                    let d = handles.get(cancel, parent)?;
                    let target = std::fs::read_link(&path)?;
                    let target = target.to_str().ok_or_else(|| not_utf8(&path))?;
                    let _ = self.unlink(cancel, d, name, 0);
                    self.symlink(cancel, d, name, target)
                }
            })
        });
        handles.close_all();
        result?;
        // Directory modes last, children before parents, through a handle
        // so that the name is never resolved again.
        for (comps, mode) in dirs.iter().rev() {
            let h = self.walk_path(cancel, root, comps)?;
            let set = self.fsetstat(
                cancel,
                h,
                Attrs {
                    mode: Some(*mode),
                    ..Attrs::default()
                },
            );
            self.close_quietly(h);
            set?;
        }
        Ok(())
    }

    /// Removes the directory named by `comps` and everything under it: one
    /// tree request lists it, then entries are unlinked one depth at a
    /// time, deepest first, [`TREE_CONCURRENCY`] at a time. A non-directory
    /// is removed as a file.
    ///
    /// # Errors
    ///
    /// Returns the server's error replies and the cancellation.
    pub fn remove_tree(&self, cancel: &Cancel, comps: &[String]) -> Result<(), Error> {
        let Some((name, parent)) = comps.split_last() else {
            return Err(Error::NotRegular("the root".to_string()));
        };
        let pd = self.walk_path(cancel, ROOT_HANDLE, parent)?;
        let result = self.remove_tree_in(cancel, pd, name);
        self.close_quietly(pd);
        result
    }

    fn remove_tree_in(&self, cancel: &Cancel, pd: Handle, name: &str) -> Result<(), Error> {
        let a = self.stat(cancel, pd, name, WANT_TYPE)?;
        if a.kind != TYPE_DIRECTORY {
            return self.unlink(cancel, pd, name, 0);
        }
        let top = self.walk(cancel, pd, &[name])?;
        let mut by_depth: BTreeMap<usize, Vec<Entry>> = BTreeMap::new();
        let listed = self.tree(cancel, top, 0, WANT_TYPE, |e| {
            by_depth.entry(e.components.len()).or_default().push(e);
            Ok(())
        });
        if let Err(e) = listed {
            self.close_quietly(top);
            return Err(e);
        }
        let handles = DirHandles::new(self, top);
        for (_, entries) in by_depth.into_iter().rev() {
            let removed = run_parallel(cancel, TREE_CONCURRENCY, entries, |cancel, e| {
                let Some((name, parent)) = e.components.split_last() else {
                    return Ok(());
                };
                let d = handles.get(cancel, parent)?;
                let flags = if e.attrs.kind == TYPE_DIRECTORY {
                    UNLINK_REMOVE_DIR
                } else {
                    0
                };
                self.unlink(cancel, d, name, flags)
            });
            // The handles of this depth's directories are gone with them.
            handles.close_all();
            if let Err(e) = removed {
                self.close_quietly(top);
                return Err(e);
            }
        }
        self.close_quietly(top);
        self.unlink(cancel, pd, name, UNLINK_REMOVE_DIR)
    }
}

//! Helpers for the file mode tests: a server on a temporary root and a
//! client to it over a socket pair, and error code checks.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use noisesh::filemode::{Cancel, Client, Error, Options, serve};

/// What a test's `code` returns for an error that is not a reply.
pub const NOT_A_REPLY: u32 = 0xffff;

/// A server on a temporary root and a client connected to it.
pub struct Pair {
    pub client: Client,
    pub root: tempfile::TempDir,
    server: Option<JoinHandle<Result<(), Error>>>,
}

impl Pair {
    /// Starts a server whose options `tune` adjusts.
    pub fn new(tune: impl FnOnce(&mut Options)) -> Pair {
        let (client, root, server) = start(tune);
        Pair {
            client,
            root,
            server: Some(server),
        }
    }

    /// The root directory's path.
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    /// A path under the root.
    pub fn at(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// Closes the client and returns how the server ended.
    pub fn finish(mut self) -> Result<(), Error> {
        self.client.close();
        match self.server.take() {
            Some(server) => server.join().expect("server thread"),
            None => Ok(()),
        }
    }

    /// Takes the server's thread, leaving the client.
    pub fn take_server(&mut self) -> JoinHandle<Result<(), Error>> {
        self.server.take().expect("server")
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.client.close();
        if let Some(server) = self.server.take() {
            let ended = server.join().expect("server thread");
            if !thread::panicking() {
                ended.expect("server ended with an error");
            }
        }
    }
}

/// Starts a server on a fresh root and connects a client.
pub fn start(
    tune: impl FnOnce(&mut Options),
) -> (Client, tempfile::TempDir, JoinHandle<Result<(), Error>>) {
    let root = tempfile::tempdir().unwrap();
    let dir = std::fs::File::open(root.path()).unwrap();
    let mut opts = Options::new(dir);
    tune(&mut opts);
    let (a, b) = UnixStream::pair().unwrap();
    let server = thread::spawn(move || serve(&b, opts));
    let client = Client::new(a, &Cancel::never()).unwrap();
    (client, root, server)
}

/// The reply code of an error, or [`NOT_A_REPLY`].
pub fn code<T>(r: &Result<T, Error>) -> u32 {
    match r {
        Err(e) => e.code().unwrap_or(NOT_A_REPLY),
        Ok(_) => 0,
    }
}

/// Converts string literals to owned components.
pub fn comps(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// The process umask, found by creating a file with every permission bit.
pub fn umask() -> u32 {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probe");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(&path)
        .unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    0o777 & !mode
}

/// Sets a path's modification and access times.
pub fn set_times(path: &Path, sec: i64, nsec: u32) {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .or_else(|_| std::fs::File::open(path))
        .unwrap();
    let t = std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(u64::try_from(sec).unwrap())
        + std::time::Duration::from_nanos(u64::from(nsec));
    file.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))
        .unwrap();
}

/// A path's modification time as (seconds, nanoseconds).
pub fn mtime(path: &Path) -> (i64, u32) {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).unwrap();
    (meta.mtime(), u32::try_from(meta.mtime_nsec()).unwrap())
}

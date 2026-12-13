//! The Rust side of `interop/filemode-interop.sh`: file mode over a plain
//! TCP connection. The Go side is `interop/go/filepeer`; both run the same
//! scenario.
//!
//! Usage: `filemode_peer serve <root>` (listens on 127.0.0.1, prints
//! `listening <addr>`, serves one client) or `filemode_peer client <addr>
//! <work>` (runs the scenario, prints `client ok`).

use std::error::Error;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use noisesh::filemode::{
    ACCESS_CREATE, ACCESS_EXCL, ACCESS_READ, ACCESS_WRITE, ATTR_KEYS, CODE_INVALID_FILENAME,
    CODE_LINK_LOOP, CODE_PERMISSION_DENIED, Cancel, Client, DEFAULT_MAX_READ, OPS, Options,
    ROOT_HANDLE, TYPE_REGULAR, VERSION, WANT_ALL, WANT_TYPE, serve,
};

const BIG_SIZE: usize = (3 << 20) + 777;
const TREE_FILES: usize = 60;
const BIG_MTIME: u64 = 1_500_000_000;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.as_slice() {
        [_, mode, root] if mode == "serve" => run_server(Path::new(root)),
        [_, mode, addr, work] if mode == "client" => run_client(addr, Path::new(work)),
        _ => Err("usage: filemode_peer serve <root> | filemode_peer client <addr> <work>".into()),
    }
}

fn run_server(root: &Path) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!("listening {}", listener.local_addr()?);
    let (conn, _) = listener.accept()?;
    serve(&conn, Options::new(fs::File::open(root)?))?;
    println!("served ok");
    Ok(())
}

fn check(ok: bool, what: impl FnOnce() -> String) -> Result<()> {
    if ok { Ok(()) } else { Err(what().into()) }
}

fn comps(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// The scenario's local files: a big file and a tree with a symlink, the
/// same bytes the Go peer writes.
fn inputs(work: &Path) -> Result<()> {
    let src = work.join("src");
    fs::create_dir_all(&src)?;
    let big: Vec<u8> = (0..BIG_SIZE)
        .map(|i| (i * 7 + (i >> 8)).to_le_bytes()[0])
        .collect();
    let big_path = src.join("big.bin");
    fs::write(&big_path, big)?;
    fs::set_permissions(&big_path, fs::Permissions::from_mode(0o640))?;
    let t = UNIX_EPOCH + Duration::from_secs(BIG_MTIME);
    fs::File::options()
        .write(true)
        .open(&big_path)?
        .set_times(fs::FileTimes::new().set_accessed(t).set_modified(t))?;
    for i in 0..TREE_FILES {
        let d = src
            .join("tree")
            .join(format!("d{}", i % 5))
            .join(format!("e{}", i % 2));
        fs::create_dir_all(&d)?;
        let f = d.join(format!("f{i:02}"));
        fs::write(&f, format!("file {i}\n"))?;
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600))?;
    }
    symlink("d0/e0/f00", src.join("tree").join("link"))?;
    Ok(())
}

fn run_client(addr: &str, work: &Path) -> Result<()> {
    inputs(work)?;
    let cx = Cancel::with_timeout(Duration::from_secs(120));
    let c = Client::new(TcpStream::connect(addr)?, &cx)?;
    let h = c.hello().clone();
    check(
        h.version == VERSION
            && h.ops == comps(&OPS)
            && h.attrs == ATTR_KEYS
            && h.max_read == DEFAULT_MAX_READ,
        || format!("hello {h:?}"),
    )?;
    let src = work.join("src");

    // One file up and back, with its mode and mtime.
    c.mkdir(&cx, ROOT_HANDLE, "up", 0)?;
    c.put(&cx, &src.join("big.bin"), &comps(&["up", "big.bin"]), None)?;
    let up = c.walk(&cx, ROOT_HANDLE, &["up"])?;
    let a = c.stat(&cx, up, "big.bin", WANT_ALL)?;
    check(
        a.kind == TYPE_REGULAR
            && a.size == Some(BIG_SIZE as u64)
            && a.mode == Some(0o640)
            && a.mtime.map(|t| t.sec) == Some(BIG_MTIME.cast_signed()),
        || format!("stat {a:?}"),
    )?;
    c.get(
        &cx,
        &comps(&["up", "big.bin"]),
        &work.join("back.bin"),
        None,
    )?;
    same_file(&src.join("big.bin"), &work.join("back.bin"))?;
    // Byte-level operations on one handle.
    let fh = c.open(
        &cx,
        up,
        "small",
        ACCESS_READ | ACCESS_WRITE | ACCESS_CREATE | ACCESS_EXCL,
        0o600,
    )?;
    c.write(&cx, fh, 0, b"hello, rust")?;
    let (data, eof) = c.read(&cx, fh, 7, 100)?;
    check(data == b"rust" && eof, || format!("read {data:?} {eof}"))?;
    c.close_handle(&cx, fh)?;
    let entries = c.readdir(&cx, up, WANT_TYPE)?;
    check(entries.len() == 2, || format!("readdir {entries:?}"))?;

    // A tree up and back.
    c.mkdir(&cx, ROOT_HANDLE, "remote", 0)?;
    c.put_tree(&cx, &src.join("tree"), &comps(&["remote", "tree"]), None)?;
    c.get_tree(
        &cx,
        &comps(&["remote", "tree"]),
        &work.join("tree-back"),
        None,
    )?;
    let n = same_tree(&src.join("tree"), &work.join("tree-back"))?;
    check(n == TREE_FILES, || format!("{n} files in the tree"))?;

    // The root holds: a symlink leading out is refused.
    c.symlink(&cx, ROOT_HANDLE, "esc", "..")?;
    let walked = c.walk(&cx, ROOT_HANDLE, &["esc"]);
    let code = walked
        .as_ref()
        .err()
        .and_then(noisesh::filemode::Error::code);
    check(
        matches!(code, Some(CODE_PERMISSION_DENIED | CODE_LINK_LOOP)),
        || format!("walk through escaping link: {walked:?}"),
    )?;
    let dots = c.stat(&cx, ROOT_HANDLE, "..", WANT_TYPE);
    check(
        dots.as_ref().err().and_then(noisesh::filemode::Error::code) == Some(CODE_INVALID_FILENAME),
        || format!("stat ..: {dots:?}"),
    )?;

    // And the tree goes away.
    c.remove_tree(&cx, &comps(&["remote", "tree"]))?;
    let rd = c.walk(&cx, ROOT_HANDLE, &["remote"])?;
    let left = c.readdir(&cx, rd, WANT_TYPE)?;
    check(left.is_empty(), || format!("after remove: {left:?}"))?;
    println!("client ok");
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> Result<()> {
    check(fs::read(a)? == fs::read(b)?, || {
        format!("{} and {} differ", a.display(), b.display())
    })
}

/// Compares regular files and symlinks under two directories; returns
/// how many regular files there were.
fn same_tree(a: &Path, b: &Path) -> Result<usize> {
    let mut n = 0;
    for entry in fs::read_dir(a)? {
        let entry = entry?;
        let there = b.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            n += same_tree(&entry.path(), &there)?;
        } else if kind.is_file() {
            n += 1;
            same_file(&entry.path(), &there)?;
        } else if kind.is_symlink() {
            let (x, y) = (fs::read_link(entry.path())?, fs::read_link(&there)?);
            check(x == y, || {
                format!("link {}: {x:?} != {y:?}", there.display())
            })?;
        }
    }
    Ok(n)
}

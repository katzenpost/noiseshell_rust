//! File mode over an in-process socket pair. Mirrors `filemode_test.go`
//! with more escape cases.

mod common;

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use common::filemode::{NOT_A_REPLY, Pair, code, comps, umask};
use noisesh::filemode::wire::{
    Attrs, DataResult, EntriesResult, HandleParams, HandleResult, OpenatParams, ReadParams,
    SymlinkatParams, Time, TreeParams, WalkParams,
};
use noisesh::filemode::{
    ACCESS_APPEND, ACCESS_CREATE, ACCESS_DIRECTORY, ACCESS_EXCL, ACCESS_NO_FOLLOW, ACCESS_READ,
    ACCESS_TRUNCATE, ACCESS_WRITE, ATTR_KEYS, CODE_BAD_MESSAGE, CODE_DIR_NOT_EMPTY, CODE_FAILURE,
    CODE_FILE_ALREADY_EXISTS, CODE_FILE_IS_A_DIRECTORY, CODE_INVALID_FILENAME, CODE_INVALID_HANDLE,
    CODE_INVALID_PARAMETER, CODE_LINK_LOOP, CODE_NO_SUCH_FILE, CODE_NO_SUCH_PATH,
    CODE_NOT_A_DIRECTORY, CODE_OP_DENIED, CODE_OP_UNSUPPORTED, CODE_PERMISSION_DENIED,
    CODE_TOO_MANY_HANDLES, CODE_WRITE_PROTECT, Cancel, Client, DEFAULT_MAX_HANDLES,
    DEFAULT_MAX_READ, DEFAULT_MAX_WRITE, Error, MAX_NAME_LEN, MAX_WALK, OP_CLOSE, OP_OPENAT,
    OP_READ, OP_READDIR, OP_STAT, OP_TREE, OP_WALK, OPS, ROOT_HANDLE, TYPE_DIRECTORY, TYPE_REGULAR,
    TYPE_SYMLINK, UNLINK_REMOVE_DIR, VERSION, WANT_ALL, WANT_NLINK, WANT_SIZE, WANT_TYPE,
    split_path, writes,
};

fn cx() -> Cancel {
    Cancel::with_timeout(Duration::from_secs(60))
}

/// Whether a symlink out of the root was refused: permission denied where
/// the lookup is constrained, link loop where symlinks are never followed.
fn escape<T>(r: &Result<T, Error>) -> bool {
    matches!(code(r), CODE_PERMISSION_DENIED | CODE_LINK_LOOP)
}

/// Whether this platform follows symlinks that stay under the root.
const FOLLOWS_INSIDE: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));

#[test]
fn hello_and_handles() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let h = c.hello();
    assert_eq!(h.version, VERSION);
    assert_eq!(
        (h.max_read, h.max_write, h.max_handles),
        (DEFAULT_MAX_READ, DEFAULT_MAX_WRITE, DEFAULT_MAX_HANDLES)
    );
    assert_eq!(h.ops, comps(&OPS));
    assert_eq!(h.attrs, ATTR_KEYS);
    assert!(!h.read_only);
    let cx = cx();
    fs::create_dir_all(p.at("a/b")).unwrap();
    fs::write(p.at("a/b/f"), "hello").unwrap();
    // Walk two components, open and read, with client-chosen handles sent
    // in one batch: the open's reply is not awaited before the read.
    let d = c.walk(&cx, ROOT_HANDLE, &["a", "b"]).unwrap();
    let fh = c.new_handle();
    let open = c
        .send(
            OP_OPENAT,
            &OpenatParams {
                dir: d,
                name: "f".into(),
                access: ACCESS_READ,
                mode: None,
                handle: Some(fh),
            },
        )
        .unwrap();
    let read = c
        .send(
            OP_READ,
            &ReadParams {
                handle: fh,
                offset: 1,
                len: 3,
            },
        )
        .unwrap();
    assert_eq!(open.wait::<HandleResult>(&cx).unwrap().handle, fh);
    let data: DataResult = read.wait(&cx).unwrap();
    assert_eq!((data.data.as_slice(), data.eof), (&b"ell"[..], false));
    // A short read at the end reports eof; a read past the end is empty
    // and eof.
    assert_eq!(c.read(&cx, fh, 3, 10).unwrap(), (b"lo".to_vec(), true));
    assert_eq!(c.read(&cx, fh, 50, 10).unwrap(), (Vec::new(), true));
    // Handle rules: in use, zero, unknown, root close, dir/file confusion.
    let reopen = |handle| {
        c.send(
            OP_OPENAT,
            &OpenatParams {
                dir: d,
                name: "f".into(),
                access: ACCESS_READ,
                mode: None,
                handle: Some(handle),
            },
        )
        .unwrap()
        .wait::<HandleResult>(&cx)
    };
    assert_eq!(code(&reopen(fh)), CODE_INVALID_PARAMETER);
    assert_eq!(code(&reopen(ROOT_HANDLE)), CODE_INVALID_PARAMETER);
    assert_eq!(code(&c.read(&cx, 999, 0, 1)), CODE_INVALID_HANDLE);
    assert_eq!(
        code(&c.close_handle(&cx, ROOT_HANDLE)),
        CODE_INVALID_PARAMETER
    );
    assert_eq!(code(&c.read(&cx, d, 0, 1)), CODE_FILE_IS_A_DIRECTORY);
    assert_eq!(code(&c.walk(&cx, fh, &["x"])), CODE_NOT_A_DIRECTORY);
    assert_eq!(
        code(&c.read(&cx, fh, 0, DEFAULT_MAX_READ + 1)),
        CODE_INVALID_PARAMETER
    );
    // A server-chosen handle when the client sends none.
    let chosen = c
        .send(
            OP_WALK,
            &WalkParams {
                dir: ROOT_HANDLE,
                names: comps(&["a"]),
                handle: None,
            },
        )
        .unwrap()
        .wait::<HandleResult>(&cx)
        .unwrap();
    assert_ne!(chosen.handle, ROOT_HANDLE);
    c.close_handle(&cx, fh).unwrap();
    assert_eq!(code(&c.read(&cx, fh, 0, 1)), CODE_INVALID_HANDLE);
    // Too many handles.
    let small = Pair::new(|o| o.max_handles = 3);
    let none: [&str; 0] = [];
    small.client.walk(&cx, ROOT_HANDLE, &none).unwrap();
    small.client.walk(&cx, ROOT_HANDLE, &none).unwrap();
    assert_eq!(
        code(&small.client.walk(&cx, ROOT_HANDLE, &none)),
        CODE_TOO_MANY_HANDLES
    );
    // A walk of more than MAX_WALK names.
    let many = vec!["a"; MAX_WALK + 1];
    assert_eq!(
        code(&c.walk(&cx, ROOT_HANDLE, &many)),
        CODE_INVALID_PARAMETER
    );
    // An unknown operation.
    let bogus = c
        .send("bogus", &HandleParams::default())
        .unwrap()
        .wait_empty(&cx);
    assert_eq!(code(&bogus), CODE_OP_UNSUPPORTED);
    // Params of another operation.
    let bad = c
        .send(
            OP_READ,
            &SymlinkatParams {
                dir: 0,
                name: "x".into(),
                target: "y".into(),
            },
        )
        .unwrap()
        .wait_empty(&cx);
    assert_eq!(code(&bad), CODE_BAD_MESSAGE);
    drop(small);
    p.finish().unwrap();
}

#[test]
fn escapes_refused() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    let outside = tempfile::tempdir().unwrap();
    let out_name = outside.path().file_name().unwrap().to_str().unwrap();
    fs::write(outside.path().join("secret"), "s").unwrap();
    symlink(outside.path().join("secret"), p.at("abs-link")).unwrap();
    symlink(format!("../{out_name}/secret"), p.at("rel-link")).unwrap();
    symlink(outside.path(), p.at("dir-link")).unwrap();
    symlink("..", p.at("up-link")).unwrap();
    fs::write(p.at("plain"), "p").unwrap();
    symlink("plain", p.at("inside-link")).unwrap();

    // Names the protocol forbids outright.
    let long = "n".repeat(MAX_NAME_LEN + 1);
    for name in ["..", ".", "", "a/b", "/etc", "x\0y", long.as_str()] {
        assert_eq!(
            code(&c.stat(&cx, ROOT_HANDLE, name, WANT_TYPE)),
            CODE_INVALID_FILENAME,
            "stat {name:?}"
        );
        assert_eq!(
            code(&c.open(&cx, ROOT_HANDLE, name, ACCESS_READ, 0)),
            CODE_INVALID_FILENAME,
            "open {name:?}"
        );
        assert_eq!(
            code(&c.walk(&cx, ROOT_HANDLE, &[name])),
            CODE_INVALID_FILENAME,
            "walk {name:?}"
        );
        assert_eq!(
            code(&c.mkdir(&cx, ROOT_HANDLE, name, 0)),
            CODE_INVALID_FILENAME,
            "mkdir {name:?}"
        );
        assert_eq!(
            code(&c.rename(&cx, ROOT_HANDLE, "plain", ROOT_HANDLE, name)),
            CODE_INVALID_FILENAME,
            "rename to {name:?}"
        );
        assert_eq!(
            code(&c.unlink(&cx, ROOT_HANDLE, name, 0)),
            CODE_INVALID_FILENAME,
            "unlink {name:?}"
        );
        assert_eq!(
            code(&c.symlink(&cx, ROOT_HANDLE, name, "t")),
            CODE_INVALID_FILENAME,
            "symlink {name:?}"
        );
        assert_eq!(
            code(&c.readlink(&cx, ROOT_HANDLE, name)),
            CODE_INVALID_FILENAME,
            "readlink {name:?}"
        );
        assert_eq!(
            code(&c.link(&cx, ROOT_HANDLE, "plain", ROOT_HANDLE, name)),
            CODE_INVALID_FILENAME,
            "link to {name:?}"
        );
    }
    // A forbidden name anywhere in a walk list.
    assert_eq!(
        code(&c.walk(&cx, ROOT_HANDLE, &["a", ".."])),
        CODE_INVALID_FILENAME
    );
    // Symlinks leading out of the root: refused on open and walk.
    for name in ["abs-link", "rel-link"] {
        assert!(
            escape(&c.open(&cx, ROOT_HANDLE, name, ACCESS_READ, 0)),
            "open {name}"
        );
    }
    for name in ["dir-link", "up-link"] {
        assert!(escape(&c.walk(&cx, ROOT_HANDLE, &[name])), "walk {name}");
        assert!(
            escape(&c.open(&cx, ROOT_HANDLE, name, ACCESS_READ | ACCESS_DIRECTORY, 0)),
            "open dir {name}"
        );
    }
    // A symlink to a file inside the root is followed where the platform
    // can constrain the lookup, and refused where it cannot.
    let inside = c.open(&cx, ROOT_HANDLE, "inside-link", ACCESS_READ, 0);
    if FOLLOWS_INSIDE {
        inside.unwrap();
    } else {
        assert_eq!(code(&inside), CODE_LINK_LOOP);
    }
    // No-follow refuses it everywhere; stat reports the link itself.
    assert_eq!(
        code(&c.open(
            &cx,
            ROOT_HANDLE,
            "inside-link",
            ACCESS_READ | ACCESS_NO_FOLLOW,
            0
        )),
        CODE_LINK_LOOP
    );
    assert_eq!(
        c.stat(&cx, ROOT_HANDLE, "abs-link", WANT_TYPE)
            .unwrap()
            .kind,
        TYPE_SYMLINK
    );
    // readlink reports the target verbatim; it is only content.
    assert_eq!(c.readlink(&cx, ROOT_HANDLE, "up-link").unwrap(), "..");
    // Non-regular files cannot be opened.
    // (mknodat is not on macOS; mkfifo(1) is everywhere.)
    let made = std::process::Command::new("mkfifo")
        .arg(p.at("fifo"))
        .status()
        .unwrap();
    assert!(made.success());
    assert_eq!(
        code(&c.open(&cx, ROOT_HANDLE, "fifo", ACCESS_READ, 0)),
        CODE_OP_UNSUPPORTED
    );
    p.finish().unwrap();
}

/// Escapes Go's tests do not cover: creating through a dangling link,
/// links deeper in a walk, links nested in subdirectories, hard links of a
/// symlink, and the tree listing.
#[test]
fn more_escapes_refused() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    let outside = tempfile::tempdir().unwrap();
    let out_name = outside.path().file_name().unwrap().to_str().unwrap();
    fs::write(outside.path().join("secret"), "s").unwrap();
    fs::create_dir(p.at("sub")).unwrap();
    fs::create_dir(p.at("sub/deeper")).unwrap();
    symlink(outside.path(), p.at("sub/dir-link")).unwrap();
    symlink(format!("../../{out_name}"), p.at("sub/deeper/up2")).unwrap();
    symlink(outside.path().join("created"), p.at("dangling")).unwrap();
    symlink(format!("../{out_name}/created2"), p.at("dangling-rel")).unwrap();
    symlink(outside.path().join("secret"), p.at("abs-link")).unwrap();

    // Creating through a dangling symlink must not create outside.
    for name in ["dangling", "dangling-rel"] {
        let r = c.open(&cx, ROOT_HANDLE, name, ACCESS_WRITE | ACCESS_CREATE, 0o644);
        assert!(escape(&r), "create through {name}: {r:?}");
    }
    assert!(!outside.path().join("created").exists());
    assert!(!outside.path().join("created2").exists());
    // A link deeper in a walk list, and one under a walked handle.
    assert!(escape(&c.walk(&cx, ROOT_HANDLE, &["sub", "dir-link"])));
    assert!(escape(&c.walk(&cx, ROOT_HANDLE, &["sub", "deeper", "up2"])));
    let sub = c.walk(&cx, ROOT_HANDLE, &["sub"]).unwrap();
    assert!(escape(&c.open(
        &cx,
        sub,
        "dir-link",
        ACCESS_READ | ACCESS_DIRECTORY,
        0
    )));
    let deeper = c.walk(&cx, sub, &["deeper"]).unwrap();
    assert!(escape(&c.walk(&cx, deeper, &["up2"])));
    // Directory operations under a symlink name act on the link itself:
    // mkdir over it fails, unlink removes the link and not its target.
    assert_eq!(
        code(&c.mkdir(&cx, sub, "dir-link", 0)),
        CODE_FILE_ALREADY_EXISTS
    );
    c.unlink(&cx, sub, "dir-link", 0).unwrap();
    assert!(outside.path().join("secret").exists());
    // A hard link of a symlink is a link to the symlink, never to the
    // file outside.
    match c.link(&cx, ROOT_HANDLE, "abs-link", ROOT_HANDLE, "hard") {
        Ok(()) => assert_eq!(
            c.stat(&cx, ROOT_HANDLE, "hard", WANT_TYPE).unwrap().kind,
            TYPE_SYMLINK
        ),
        Err(e) => assert!(e.code().is_some(), "{e}"),
    }
    // A rename onto a symlink replaces the link, not its target.
    fs::write(p.at("plain"), "p").unwrap();
    c.rename(&cx, ROOT_HANDLE, "plain", ROOT_HANDLE, "abs-link")
        .unwrap();
    assert_eq!(fs::read(outside.path().join("secret")).unwrap(), b"s");
    // The tree lists symlinks and never descends through them.
    let mut listed = Vec::new();
    c.tree(&cx, ROOT_HANDLE, 0, WANT_TYPE, |e| {
        listed.push(e.components.join("/"));
        Ok(())
    })
    .unwrap();
    assert!(listed.iter().any(|p| p == "sub/deeper/up2"));
    assert!(!listed.iter().any(|p| p.contains("secret")), "{listed:?}");
    // A symlink created through the protocol is content, and following it
    // later is constrained like any other.
    c.symlink(&cx, ROOT_HANDLE, "made", &format!("../{out_name}/secret"))
        .unwrap();
    assert!(escape(&c.open(&cx, ROOT_HANDLE, "made", ACCESS_READ, 0)));
    // An absurd target is refused before the system sees it.
    let long = "t".repeat(4097);
    assert_eq!(
        code(&c.symlink(&cx, ROOT_HANDLE, "long", &long)),
        CODE_INVALID_PARAMETER
    );
    p.finish().unwrap();
}

#[test]
fn directory_ops() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    c.mkdir(&cx, ROOT_HANDLE, "d", 0o750).unwrap();
    assert_eq!(
        code(&c.mkdir(&cx, ROOT_HANDLE, "d", 0)),
        CODE_FILE_ALREADY_EXISTS
    );
    let d = c.walk(&cx, ROOT_HANDLE, &["d"]).unwrap();
    // Many entries, paged by a small budget.
    let n = 300;
    for i in 0..n {
        fs::write(
            p.at(&format!("d/f{i:03}")),
            [u8::try_from(i % 256).unwrap()],
        )
        .unwrap();
        fs::set_permissions(
            p.at(&format!("d/f{i:03}")),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let mut pages = 0;
    let mut names = HashSet::new();
    loop {
        let page = c.readdir_page(&cx, d, WANT_ALL, 2048).unwrap();
        pages += 1;
        for e in &page.entries {
            assert!(names.insert(e.name.clone()), "duplicate {}", e.name);
            let a = &e.attrs;
            assert_eq!(a.kind, TYPE_REGULAR);
            assert_eq!((a.size, a.mode), (Some(1), Some(0o600)));
            assert!(a.owner.is_some() && a.mtime.is_some() && a.nlink.is_some());
        }
        if page.end_of_list {
            break;
        }
    }
    assert_eq!(names.len(), n);
    assert!(pages >= 5, "{pages} pages");
    // A further page is empty and final; readdir of a fresh handle lists
    // all.
    let after = c.readdir_page(&cx, d, WANT_TYPE, 0).unwrap();
    assert!(after.entries.is_empty() && after.end_of_list);
    let d2 = c.walk(&cx, ROOT_HANDLE, &["d"]).unwrap();
    assert_eq!(c.readdir(&cx, d2, WANT_TYPE).unwrap().len(), n);
    // stat and fstat agree; fstat of a directory handle works.
    let a = c.stat(&cx, ROOT_HANDLE, "d", WANT_ALL).unwrap();
    assert_eq!((a.kind, a.mode), (TYPE_DIRECTORY, Some(0o750 & !umask())));
    let fa = c.fstat(&cx, d, WANT_ALL).unwrap();
    assert_eq!((fa.kind, fa.mode), (TYPE_DIRECTORY, a.mode));
    // rmdir needs the flag and an empty directory.
    assert_ne!(code(&c.unlink(&cx, ROOT_HANDLE, "d", 0)), 0);
    assert_eq!(
        code(&c.unlink(&cx, ROOT_HANDLE, "d", UNLINK_REMOVE_DIR)),
        CODE_DIR_NOT_EMPTY
    );
    assert_eq!(
        code(&c.unlink(&cx, ROOT_HANDLE, "d", 99)),
        CODE_INVALID_PARAMETER
    );
    c.mkdir(&cx, ROOT_HANDLE, "empty", 0).unwrap();
    c.unlink(&cx, ROOT_HANDLE, "empty", UNLINK_REMOVE_DIR)
        .unwrap();
    assert_eq!(
        code(&c.stat(&cx, ROOT_HANDLE, "empty", WANT_TYPE)),
        CODE_NO_SUCH_FILE
    );
    assert_eq!(
        code(&c.walk(&cx, ROOT_HANDLE, &["d", "missing"])),
        CODE_NO_SUCH_PATH
    );
    // statvfs of the root.
    let sv = c.statvfs(&cx, ROOT_HANDLE).unwrap();
    assert!(sv.blocks > 0 && sv.frsize > 0, "{sv:?}");
    // tree: parents before children, components relative to the request.
    fs::create_dir_all(p.at("t/x/y")).unwrap();
    fs::write(p.at("t/x/y/leaf"), "l").unwrap();
    symlink("leaf", p.at("t/x/y/link")).unwrap();
    let th = c.walk(&cx, ROOT_HANDLE, &["t"]).unwrap();
    let mut seen = Vec::new();
    c.tree(&cx, th, 0, WANT_TYPE | WANT_SIZE, |e| {
        seen.push(format!("{}:{}", e.components.join("/"), e.attrs.kind));
        Ok(())
    })
    .unwrap();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert_eq!(&seen[..2], ["x:2", "x/y:2"]);
    let mut rest = seen[2..].to_vec();
    rest.sort();
    assert_eq!(rest, ["x/y/leaf:1", "x/y/link:3"]);
    // Depth 1 lists only the top level; a tiny budget pages.
    let mut top = 0;
    c.tree(&cx, th, 1, WANT_TYPE, |_| {
        top += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(top, 1);
    let paged = c
        .send_stream(
            OP_TREE,
            &TreeParams {
                dir: th,
                depth: 0,
                want: WANT_TYPE,
                budget: 1,
            },
        )
        .unwrap();
    let mut replies = 0;
    loop {
        let reply = paged.next(&cx).unwrap();
        replies += 1;
        let page: EntriesResult = noisesh::filemode::wire::unmarshal(reply.result).unwrap();
        if page.end_of_list {
            break;
        }
    }
    assert!(replies >= 4, "budget 1 gave {replies} pages");
    p.finish().unwrap();
}

#[test]
fn file_ops() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    // Create with a mode, write at offsets, append, truncate, excl.
    let h = c
        .open(
            &cx,
            ROOT_HANDLE,
            "f",
            ACCESS_READ | ACCESS_WRITE | ACCESS_CREATE | ACCESS_EXCL,
            0o640,
        )
        .unwrap();
    assert_eq!(
        code(&c.open(
            &cx,
            ROOT_HANDLE,
            "f",
            ACCESS_WRITE | ACCESS_CREATE | ACCESS_EXCL,
            0
        )),
        CODE_FILE_ALREADY_EXISTS
    );
    c.write(&cx, h, 4, b"5678").unwrap();
    c.write(&cx, h, 0, b"1234").unwrap();
    assert_eq!(
        code(&c.write(&cx, h, 0, &vec![0; DEFAULT_MAX_WRITE as usize + 1])),
        CODE_INVALID_PARAMETER
    );
    c.fsync(&cx, h).unwrap();
    let st = fs::metadata(p.at("f")).unwrap();
    assert_eq!(st.permissions().mode() & 0o777, 0o640 & !umask());
    assert_eq!(st.len(), 8);
    let ah = c.open(&cx, ROOT_HANDLE, "f", ACCESS_APPEND, 0).unwrap();
    c.write(&cx, ah, 0, b"9").unwrap();
    assert_eq!(fs::read(p.at("f")).unwrap(), b"123456789");
    assert_eq!(
        code(&c.open(&cx, ROOT_HANDLE, "f", ACCESS_READ | 1 << 20, 0)),
        CODE_INVALID_PARAMETER
    );
    // fsetstat: mode and mtime; other attributes refused.
    let mt = Time {
        sec: 1_600_000_000,
        nsec: 123_456_789,
    };
    c.fsetstat(
        &cx,
        h,
        Attrs {
            mode: Some(0o600),
            mtime: Some(mt),
            ..Attrs::default()
        },
    )
    .unwrap();
    let a = c.fstat(&cx, h, WANT_ALL).unwrap();
    assert_eq!(a.mode, Some(0o600));
    let got = a.mtime.unwrap();
    assert_eq!(got.sec, mt.sec);
    if cfg!(target_os = "macos") {
        assert_eq!(got.nsec, mt.nsec - mt.nsec % 1000);
    } else {
        assert_eq!(got.nsec, mt.nsec);
    }
    assert_eq!(
        code(&c.fsetstat(
            &cx,
            h,
            Attrs {
                size: Some(1),
                ..Attrs::default()
            }
        )),
        CODE_INVALID_PARAMETER
    );
    // copy_data: whole file, range, overlap refused, kernel or fallback.
    let dh = c
        .open(
            &cx,
            ROOT_HANDLE,
            "copy",
            ACCESS_READ | ACCESS_WRITE | ACCESS_CREATE | ACCESS_TRUNCATE,
            0,
        )
        .unwrap();
    assert_eq!(c.copy_data(&cx, h, 0, 0, dh, 0).unwrap(), 9);
    assert_eq!(c.copy_data(&cx, h, 2, 3, dh, 9).unwrap(), 3);
    assert_eq!(fs::read(p.at("copy")).unwrap(), b"123456789345");
    assert_eq!(
        code(&c.copy_data(&cx, dh, 0, 5, dh, 2)),
        CODE_INVALID_PARAMETER
    );
    assert_eq!(c.copy_data(&cx, dh, 0, 2, dh, 6).unwrap(), 2);
    assert_eq!(
        code(&c.copy_data(&cx, h, 0, 1, ah, 0)),
        CODE_INVALID_PARAMETER
    );
    assert_eq!(
        code(&c.copy_data(&cx, h, 0, 1 << 41, dh, 0)),
        CODE_INVALID_PARAMETER
    );
    // An offset past what Go's int64 allows is its "negative offset".
    assert_eq!(code(&c.read(&cx, h, u64::MAX, 1)), CODE_FAILURE);
    // rename replaces atomically; link counts; symlink and readlink.
    fs::write(p.at("g"), "old").unwrap();
    c.rename(&cx, ROOT_HANDLE, "f", ROOT_HANDLE, "g").unwrap();
    assert_eq!(fs::read(p.at("g")).unwrap(), b"123456789");
    assert!(fs::symlink_metadata(p.at("f")).is_err());
    assert_eq!(
        code(&c.rename(&cx, ROOT_HANDLE, "nope", ROOT_HANDLE, "x")),
        CODE_NO_SUCH_FILE
    );
    c.mkdir(&cx, ROOT_HANDLE, "sub", 0).unwrap();
    let sub = c.walk(&cx, ROOT_HANDLE, &["sub"]).unwrap();
    c.link(&cx, ROOT_HANDLE, "g", sub, "hard").unwrap();
    assert_eq!(
        c.stat(&cx, ROOT_HANDLE, "g", WANT_NLINK).unwrap().nlink,
        Some(2)
    );
    c.symlink(&cx, sub, "soft", "../g").unwrap();
    assert_eq!(c.readlink(&cx, sub, "soft").unwrap(), "../g");
    assert_eq!(
        code(&c.symlink(&cx, sub, "bad", "")),
        CODE_INVALID_PARAMETER
    );
    let not_link = code(&c.readlink(&cx, ROOT_HANDLE, "g"));
    assert!(matches!(not_link, CODE_INVALID_PARAMETER | CODE_FAILURE));
    c.unlink(&cx, sub, "hard", 0).unwrap();
    // rename of a directory over a non-empty one fails, over an empty one
    // succeeds (POSIX).
    c.mkdir(&cx, ROOT_HANDLE, "e1", 0).unwrap();
    c.mkdir(&cx, ROOT_HANDLE, "e2", 0).unwrap();
    c.rename(&cx, ROOT_HANDLE, "e1", ROOT_HANDLE, "e2").unwrap();
    let over = code(&c.rename(&cx, ROOT_HANDLE, "e2", ROOT_HANDLE, "sub"));
    assert!(matches!(
        over,
        CODE_DIR_NOT_EMPTY | CODE_FILE_ALREADY_EXISTS
    ));
    p.finish().unwrap();
}

#[test]
fn read_only_and_policy() {
    let cx = cx();
    let ro = Pair::new(|o| o.read_only = true);
    fs::write(ro.at("f"), "x").unwrap();
    let c = &ro.client;
    assert!(c.hello().read_only);
    assert!(!c.hello().ops.iter().any(|op| writes(op)));
    c.open(&cx, ROOT_HANDLE, "f", ACCESS_READ, 0).unwrap();
    assert_eq!(
        code(&c.open(&cx, ROOT_HANDLE, "f", ACCESS_WRITE, 0)),
        CODE_WRITE_PROTECT
    );
    assert_eq!(
        code(&c.open(&cx, ROOT_HANDLE, "n", ACCESS_READ | ACCESS_CREATE, 0)),
        CODE_WRITE_PROTECT
    );
    assert_eq!(code(&c.mkdir(&cx, ROOT_HANDLE, "d", 0)), CODE_WRITE_PROTECT);
    assert_eq!(
        code(&c.unlink(&cx, ROOT_HANDLE, "f", 0)),
        CODE_WRITE_PROTECT
    );
    assert_eq!(
        code(&c.rename(&cx, ROOT_HANDLE, "f", ROOT_HANDLE, "g")),
        CODE_WRITE_PROTECT
    );
    assert_eq!(
        c.stat(&cx, ROOT_HANDLE, "f", WANT_SIZE).unwrap().size,
        Some(1)
    );
    // The deny list beats the allow list; the allow list excludes the rest.
    let pol = Pair::new(|o| {
        o.allow = comps(&[
            OP_WALK, OP_STAT, OP_READDIR, OP_OPENAT, OP_READ, OP_CLOSE, OP_TREE,
        ]);
        o.deny = comps(&[OP_TREE]);
    });
    fs::write(pol.at("f"), "x").unwrap();
    let c = &pol.client;
    assert_eq!(
        c.hello().ops,
        comps(&[OP_WALK, OP_OPENAT, OP_READ, OP_CLOSE, OP_STAT, OP_READDIR])
    );
    assert!(c.supports(OP_READ) && !c.supports(OP_TREE));
    c.stat(&cx, ROOT_HANDLE, "f", WANT_SIZE).unwrap();
    assert_eq!(
        code(&c.tree(&cx, ROOT_HANDLE, 0, WANT_TYPE, |_| Ok(()))),
        CODE_OP_DENIED
    );
    assert_eq!(code(&c.mkdir(&cx, ROOT_HANDLE, "d", 0)), CODE_OP_DENIED);
    // openat with write bits is allowed when not read-only.
    c.open(&cx, ROOT_HANDLE, "g", ACCESS_WRITE | ACCESS_CREATE, 0)
        .unwrap();
    ro.finish().unwrap();
    pol.finish().unwrap();
}

#[test]
fn split_paths() {
    assert_eq!(split_path("a//b/./c/").unwrap(), comps(&["a", "b", "c"]));
    assert!(split_path("").unwrap().is_empty());
    for bad in ["/abs", "a/../b", ".."] {
        assert!(matches!(split_path(bad), Err(Error::Path(_))), "{bad}");
    }
}

/// A protocol violation from the client ends the channel: every
/// outstanding and later call fails, and the server reports it.
#[test]
fn channel_ends_on_a_malformed_frame() {
    let root = tempfile::tempdir().unwrap();
    let opts = noisesh::filemode::Options::new(fs::File::open(root.path()).unwrap());
    let (a, b) = UnixStream::pair().unwrap();
    let mut raw = a.try_clone().unwrap();
    let server = std::thread::spawn(move || noisesh::filemode::serve(&b, opts));
    let c = Client::new(a, &Cancel::never()).unwrap();
    raw.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]).unwrap();
    let cx = cx();
    let mut failed = false;
    for _ in 0..500 {
        let r = c.stat(&cx, ROOT_HANDLE, "x", WANT_TYPE);
        if r.is_err() && code(&r) == NOT_A_REPLY {
            failed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(failed, "channel survived a malformed frame");
    assert!(matches!(server.join().unwrap(), Err(Error::Protocol(_))));
}

/// The client's raw request path: a request's id is matched to its reply
/// even when the server's replies to several are in flight at once.
#[test]
fn pipelined_requests_match_their_replies() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    for i in 0..50 {
        fs::write(p.at(&format!("f{i}")), format!("{i}")).unwrap();
    }
    let pending: Vec<_> = (0..50)
        .map(|i| {
            c.send(
                OP_STAT,
                &noisesh::filemode::wire::StatParams {
                    dir: ROOT_HANDLE,
                    name: format!("f{i}"),
                    want: WANT_SIZE,
                },
            )
            .unwrap()
        })
        .collect();
    for (i, pend) in pending.into_iter().enumerate().rev() {
        let a: noisesh::filemode::wire::AttrsResult = pend.wait(&cx).unwrap();
        assert_eq!(a.attrs.size, Some(format!("{i}").len() as u64));
    }
    // Abandoned requests do not disturb later ones.
    for _ in 0..10 {
        drop(
            c.send(
                OP_CLOSE,
                &HandleParams {
                    handle: 77,
                    want: 0,
                },
            )
            .unwrap(),
        );
    }
    c.stat(&cx, ROOT_HANDLE, "f1", WANT_SIZE).unwrap();
    p.finish().unwrap();
}

//! File mode transfers over an in-process socket pair: get and put of a
//! file and of a tree, resume, interruption, removal and progress. Mirrors
//! `TestTransfers`, `TestTreeTransfers` and `progress_test.go`.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::filemode::{Pair, code, comps, mtime, set_times};
use noisesh::filemode::{
    CODE_NO_SUCH_FILE, CODE_NO_SUCH_PATH, Cancel, Error, PART_SUFFIX, ROOT_HANDLE,
};

fn cx() -> Cancel {
    Cancel::with_timeout(Duration::from_secs(60))
}

/// Whether this platform sets nanosecond times (futimens); elsewhere they
/// are truncated to microseconds.
const NANOSECOND_TIMES: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));

fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn transfers() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    let local = tempfile::tempdir().unwrap();
    let big = random_bytes((3 << 20) + 777, 1);
    // Put a file, then get it back; progress is reported and ends at the
    // total.
    let src = local.path().join("big.bin");
    fs::write(&src, &big).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
    set_times(&src, 1_500_000_000, 250);
    let last = AtomicUsize::new(0);
    let mut prog = |_: &str, done: u64, _: u64| {
        last.store(usize::try_from(done).unwrap(), Ordering::SeqCst);
    };
    assert_eq!(
        code(&c.put(&cx, &src, &comps(&["up", "big.bin"]), Some(&mut prog))),
        CODE_NO_SUCH_PATH
    );
    c.mkdir(&cx, ROOT_HANDLE, "up", 0).unwrap();
    c.put(&cx, &src, &comps(&["up", "big.bin"]), Some(&mut prog))
        .unwrap();
    assert_eq!(fs::read(p.at("up/big.bin")).unwrap(), big);
    assert_eq!(last.load(Ordering::SeqCst), big.len());
    let st = fs::metadata(p.at("up/big.bin")).unwrap();
    assert_eq!(st.permissions().mode() & 0o777, 0o640);
    let want_nsec = if NANOSECOND_TIMES { 250 } else { 0 };
    assert_eq!(mtime(&p.at("up/big.bin")), (1_500_000_000, want_nsec));
    assert!(fs::symlink_metadata(p.at(&format!("up/big.bin{PART_SUFFIX}"))).is_err());
    // A put into an existing directory keeps the local name.
    c.put(&cx, &src, &comps(&["up"]), None).unwrap();
    // Up to date: a second put does not rewrite (the remote mtime stays).
    set_times(&p.at("up/big.bin"), 1_500_000_000, 250);
    let before = fs::metadata(p.at("up/big.bin")).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    c.put(&cx, &src, &comps(&["up", "big.bin"]), None).unwrap();
    let after = fs::metadata(p.at("up/big.bin")).unwrap();
    assert_eq!(after.ctime_nsec(), before.ctime_nsec());
    assert_eq!(after.mtime(), before.mtime());
    // Get into a directory, and to a name.
    let down = local.path().join("down");
    fs::create_dir(&down).unwrap();
    c.get(&cx, &comps(&["up", "big.bin"]), &down, Some(&mut prog))
        .unwrap();
    assert_eq!(fs::read(down.join("big.bin")).unwrap(), big);
    assert_eq!(mtime(&down.join("big.bin")), (1_500_000_000, 250));
    assert_eq!(
        fs::metadata(down.join("big.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    c.get(&cx, &comps(&["up", "big.bin"]), &down.join("renamed"), None)
        .unwrap();
    assert!(matches!(
        c.get(&cx, &comps(&["up"]), &down, None),
        Err(Error::NotRegular(_))
    ));
    assert_eq!(
        code(&c.get(&cx, &comps(&["up", "nope"]), &down, None)),
        CODE_NO_SUCH_FILE
    );
    // Resume: a part file with the remote's mtime is continued from its
    // size, so junk in its first part survives (that is what resume means).
    let part = down.join(format!("resumed{PART_SUFFIX}"));
    let junk = vec![0xee; 1 << 20];
    fs::write(&part, &junk).unwrap();
    set_times(&part, 1_500_000_000, 250);
    c.get(&cx, &comps(&["up", "big.bin"]), &down.join("resumed"), None)
        .unwrap();
    let got = fs::read(down.join("resumed")).unwrap();
    assert_eq!(got.len(), big.len());
    assert_eq!(&got[..1 << 20], &junk[..]);
    assert_eq!(&got[1 << 20..], &big[1 << 20..]);
    // A part with another mtime starts over.
    fs::remove_file(down.join("resumed")).unwrap();
    fs::write(&part, &junk).unwrap();
    c.get(&cx, &comps(&["up", "big.bin"]), &down.join("resumed"), None)
        .unwrap();
    assert_eq!(fs::read(down.join("resumed")).unwrap(), big);
    // Remote resume for put: a remote part with the local mtime continues.
    let rpart = p.at(&format!("up/res{PART_SUFFIX}"));
    fs::write(&rpart, &junk).unwrap();
    set_times(&rpart, 1_500_000_000, 250);
    c.put(&cx, &src, &comps(&["up", "res"]), None).unwrap();
    let got = fs::read(p.at("up/res")).unwrap();
    assert_eq!(got.len(), big.len());
    assert_eq!(&got[..1 << 20], &junk[..]);
    assert_eq!(&got[1 << 20..], &big[1 << 20..]);
    // An interrupted get leaves a part stamped with the remote mtime.
    let cut = Cancel::new();
    let cancel_now = cut.clone();
    let mut stop = move |_: &str, _: u64, _: u64| cancel_now.cancel();
    let r = c.get(
        &cut,
        &comps(&["up", "big.bin"]),
        &down.join("cut"),
        Some(&mut stop),
    );
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert_eq!(
        mtime(&down.join(format!("cut{PART_SUFFIX}"))),
        (1_500_000_000, 250)
    );
    // An interrupted put leaves a remote part stamped with the local mtime.
    let cut = Cancel::new();
    let cancel_later = cut.clone();
    let mut calls = 0;
    let mut stop = move |_: &str, _: u64, _: u64| {
        calls += 1;
        if calls == 1 {
            cancel_later.cancel();
        }
    };
    let r = c.put(&cut, &src, &comps(&["up", "cut"]), Some(&mut stop));
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert_eq!(
        mtime(&p.at(&format!("up/cut{PART_SUFFIX}"))).0,
        1_500_000_000
    );
    // An empty file.
    fs::write(local.path().join("empty"), "").unwrap();
    c.put(&cx, &local.path().join("empty"), &comps(&["empty"]), None)
        .unwrap();
    c.get(&cx, &comps(&["empty"]), &down.join("empty"), None)
        .unwrap();
    assert_eq!(fs::metadata(down.join("empty")).unwrap().len(), 0);
    p.finish().unwrap();
}

#[test]
fn tree_transfers() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("tree");
    let files = 1000;
    for i in 0..files {
        let d = src
            .join(format!("d{:02}", i % 20))
            .join(format!("e{}", i % 3));
        fs::create_dir_all(&d).unwrap();
        let f = d.join(format!("f{i:04}"));
        fs::write(&f, format!("file {i}\n")).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    symlink("d00/e0/f0000", src.join("link")).unwrap();
    fs::set_permissions(src.join("d01"), fs::Permissions::from_mode(0o700)).unwrap();
    let count = AtomicUsize::new(0);
    let mut prog = |_: &str, done: u64, total: u64| {
        if done == total && total > 0 {
            count.fetch_add(1, Ordering::SeqCst);
        }
    };
    assert_eq!(
        code(&c.put_tree(&cx, &src, &comps(&["remote", "tree"]), Some(&mut prog))),
        CODE_NO_SUCH_PATH
    );
    c.mkdir(&cx, ROOT_HANDLE, "remote", 0).unwrap();
    c.put_tree(&cx, &src, &comps(&["remote", "tree"]), Some(&mut prog))
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), files);
    assert_eq!(
        fs::read_to_string(p.at("remote/tree/d07/e1/f0007")).unwrap(),
        "file 7\n"
    );
    assert_eq!(
        fs::read_link(p.at("remote/tree/link")).unwrap(),
        Path::new("d00/e0/f0000")
    );
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&p.at("remote/tree/d01")), 0o700);
    // Idempotent: a second put skips everything that is up to date.
    c.put_tree(&cx, &src, &comps(&["remote", "tree"]), None)
        .unwrap();
    // Get it back and compare.
    let dst = local.path().join("back");
    c.get_tree(&cx, &comps(&["remote", "tree"]), &dst, None)
        .unwrap();
    let mut n = 0;
    let mut stack = vec![dst.clone()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                n += 1;
                let rel = e.path().strip_prefix(&dst).unwrap().to_path_buf();
                assert_eq!(
                    fs::read(e.path()).unwrap(),
                    fs::read(src.join(&rel)).unwrap()
                );
            }
        }
    }
    assert_eq!(n, files);
    assert_eq!(
        fs::read_link(dst.join("link")).unwrap(),
        Path::new("d00/e0/f0000")
    );
    assert_eq!(mode(&dst.join("d01")), 0o700);
    assert_eq!(
        code(&c.get_tree(&cx, &comps(&["remote", "nope"]), &dst, None)),
        CODE_NO_SUCH_PATH
    );
    // remove_tree takes the whole tree down, deepest first; a file too.
    c.remove_tree(&cx, &comps(&["remote", "tree"])).unwrap();
    assert!(fs::symlink_metadata(p.at("remote/tree")).is_err());
    fs::write(p.at("remote/f"), "x").unwrap();
    c.remove_tree(&cx, &comps(&["remote", "f"])).unwrap();
    assert_eq!(
        code(&c.remove_tree(&cx, &comps(&["remote", "f"]))),
        CODE_NO_SUCH_FILE
    );
    p.finish().unwrap();
}

/// Progress is called one call at a time, though tree transfers move
/// several files at once: a callback may count or print without a lock.
#[test]
fn progress_calls_are_serial() {
    let p = Pair::new(|_| {});
    let c = &p.client;
    let cx = cx();
    let base = tempfile::tempdir().unwrap();
    let src = base.path().join("tree");
    let files = 200;
    for i in 0..files {
        let d = src.join(format!("d{}", i % 10));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(format!("f{i}")), "x").unwrap();
    }
    let inside = AtomicBool::new(false);
    let overlaps = AtomicUsize::new(0);
    let mut completed = 0;
    let mut prog = |_: &str, _: u64, _: u64| {
        if inside.swap(true, Ordering::SeqCst) {
            overlaps.fetch_add(1, Ordering::SeqCst);
        }
        completed += 1;
        std::hint::spin_loop();
        inside.store(false, Ordering::SeqCst);
    };
    c.put_tree(&cx, &src, &comps(&["tree"]), Some(&mut prog))
        .unwrap();
    c.get_tree(
        &cx,
        &comps(&["tree"]),
        &base.path().join("down"),
        Some(&mut prog),
    )
    .unwrap();
    assert_eq!(overlaps.load(Ordering::SeqCst), 0);
    assert!(completed >= 2 * files, "{completed} calls");
    p.finish().unwrap();
}

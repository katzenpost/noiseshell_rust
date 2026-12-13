//! A hostile server: the client must not trust its hello, its tree
//! listing, its sizes or its read replies to stay inside what it asked
//! for. Mirrors `hostile_server_test.go`, with more cases.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use common::filemode::comps;
use noisesh::filemode::Transport as _;
use noisesh::filemode::wire::{
    self, Attrs, DataResult, EntriesResult, Entry, HandleResult, Hello, OpenatParams, Reply,
    Request, TargetResult, Time, WalkParams,
};
use noisesh::filemode::{
    CODE_FAILURE, CODE_OK, Cancel, Client, Error, OP_OPENAT, OP_READ, OP_READLINKAT, OP_STAT,
    OP_TREE, OP_WALK, OPS, PART_SUFFIX, TYPE_DIRECTORY, TYPE_REGULAR, TYPE_SYMLINK, VERSION,
};

const HOSTILE_MAX_IO: u32 = 65536;
const HOSTILE_MAX_HANDLES: u32 = 100;
const HOSTILE_DATA: &[u8] = b"evil\n";
const HOSTILE_MTIME_SEC: i64 = 1_000_000_000;
const VICTIM_MODE: u32 = 0o755;

/// A scripted server: the hello is sent as is; tree entries, the readlink
/// target, stat attributes and read data are canned.
#[derive(Clone, Default)]
struct Hostile {
    hello: Hello,
    entries: Vec<Entry>,
    target: String,
    attrs: Attrs,
    data: Vec<u8>,
    read_error: bool,
    /// Extra replies sent before any request is read.
    unsolicited: Vec<Reply>,
}

fn default_hello() -> Hello {
    Hello {
        version: VERSION,
        max_read: HOSTILE_MAX_IO,
        max_write: HOSTILE_MAX_IO,
        max_handles: HOSTILE_MAX_HANDLES,
        ops: OPS.iter().map(ToString::to_string).collect(),
        attrs: Vec::new(),
        read_only: false,
    }
}

fn send(conn: &UnixStream, reply: &Reply) -> bool {
    match wire::encode_frame(&reply.to_value()) {
        Ok(frame) => conn.write_all(&frame).is_ok(),
        Err(_) => false,
    }
}

impl Hostile {
    fn serve(self, conn: UnixStream) {
        if !send(&conn, &Reply::ok(0, &self.hello)) {
            return;
        }
        for r in &self.unsolicited {
            send(&conn, r);
        }
        let mut reader: &UnixStream = &conn;
        while let Ok(Some(value)) = wire::read_frame(&mut reader) {
            let Ok(req) = Request::from_value(value) else {
                return;
            };
            let reply = match req.op.as_str() {
                OP_WALK => {
                    let p: WalkParams = wire::unmarshal(req.params.clone()).unwrap();
                    Reply::ok(
                        req.id,
                        &HandleResult {
                            handle: p.handle.unwrap_or(1),
                        },
                    )
                }
                OP_OPENAT => {
                    let p: OpenatParams = wire::unmarshal(req.params.clone()).unwrap();
                    Reply::ok(
                        req.id,
                        &HandleResult {
                            handle: p.handle.unwrap_or(1),
                        },
                    )
                }
                OP_TREE => Reply::ok(
                    req.id,
                    &EntriesResult {
                        entries: self.entries.clone(),
                        end_of_list: true,
                    },
                ),
                OP_READLINKAT => Reply::ok(
                    req.id,
                    &TargetResult {
                        target: self.target.clone(),
                    },
                ),
                OP_STAT => Reply::ok(
                    req.id,
                    &noisesh::filemode::wire::AttrsResult {
                        attrs: self.attrs.clone(),
                    },
                ),
                OP_READ if self.read_error => Reply {
                    id: req.id,
                    code: CODE_FAILURE,
                    msg: "injected".to_string(),
                    result: None,
                },
                OP_READ => Reply::ok(
                    req.id,
                    &DataResult {
                        data: self.data.clone(),
                        eof: true,
                    },
                ),
                _ => Reply {
                    id: req.id,
                    ..Reply::default()
                },
            };
            if !send(&conn, &reply) {
                return;
            }
        }
    }
}

fn dial(h: Hostile) -> Result<Client, Error> {
    let (a, b) = UnixStream::pair().unwrap();
    thread::spawn(move || h.serve(b));
    Client::new(a, &Cancel::with_timeout(Duration::from_secs(10)))
}

fn cx() -> Cancel {
    Cancel::with_timeout(Duration::from_secs(10))
}

fn regular(size: u64) -> Attrs {
    Attrs {
        kind: TYPE_REGULAR,
        size: Some(size),
        mtime: Some(Time {
            sec: HOSTILE_MTIME_SEC,
            nsec: 0,
        }),
        mode: Some(0o644),
        ..Attrs::default()
    }
}

fn entry(path: &[&str], attrs: Attrs) -> Entry {
    Entry {
        name: String::new(),
        components: comps(path),
        attrs,
    }
}

/// A directory outside the download target.
fn victim_dir(base: &Path) -> std::path::PathBuf {
    let v = base.join("victim");
    fs::create_dir(&v).unwrap();
    fs::set_permissions(&v, fs::Permissions::from_mode(VICTIM_MODE)).unwrap();
    v
}

fn is_protocol<T: std::fmt::Debug>(r: &Result<T, Error>) -> bool {
    matches!(r, Err(Error::Protocol(_)))
}

#[test]
fn get_tree_refuses_write_through_symlink() {
    let base = tempfile::tempdir().unwrap();
    let victim = victim_dir(base.path());
    let c = dial(Hostile {
        hello: default_hello(),
        target: victim.display().to_string(),
        data: HOSTILE_DATA.to_vec(),
        entries: vec![
            entry(
                &["b"],
                Attrs {
                    kind: TYPE_SYMLINK,
                    ..Attrs::default()
                },
            ),
            entry(&["b", "pwned"], regular(HOSTILE_DATA.len() as u64)),
        ],
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get_tree(&cx(), &comps(&["x"]), &base.path().join("dl"), None);
    assert!(is_protocol(&r), "{r:?}");
    assert!(!victim.join("pwned").exists());
}

#[test]
fn get_tree_refuses_duplicate_path() {
    let base = tempfile::tempdir().unwrap();
    let victim = victim_dir(base.path());
    let c = dial(Hostile {
        hello: default_hello(),
        target: victim.display().to_string(),
        entries: vec![
            entry(
                &["a"],
                Attrs {
                    kind: TYPE_DIRECTORY,
                    mode: Some(0o707),
                    ..Attrs::default()
                },
            ),
            entry(
                &["a"],
                Attrs {
                    kind: TYPE_SYMLINK,
                    ..Attrs::default()
                },
            ),
        ],
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get_tree(&cx(), &comps(&["x"]), &base.path().join("dl"), None);
    assert!(is_protocol(&r), "{r:?}");
    let mode = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, VICTIM_MODE);
}

#[test]
fn get_tree_refuses_unlisted_parent() {
    let base = tempfile::tempdir().unwrap();
    let c = dial(Hostile {
        hello: default_hello(),
        data: HOSTILE_DATA.to_vec(),
        entries: vec![entry(&["nodir", "f"], regular(HOSTILE_DATA.len() as u64))],
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get_tree(&cx(), &comps(&["x"]), &base.path().join("dl"), None);
    assert!(is_protocol(&r), "{r:?}");
}

/// Components that are not single names are refused before anything is
/// written: `..`, a slash, an absolute path, an empty list.
#[test]
fn get_tree_refuses_bad_components() {
    let base = tempfile::tempdir().unwrap();
    for bad in [
        vec![".."],
        vec!["a/../../x"],
        vec!["/etc"],
        vec!["."],
        vec![""],
        vec![],
    ] {
        let c = dial(Hostile {
            hello: default_hello(),
            data: HOSTILE_DATA.to_vec(),
            entries: vec![entry(&bad, regular(HOSTILE_DATA.len() as u64))],
            ..Hostile::default()
        })
        .unwrap();
        let r = c.get_tree(&cx(), &comps(&["x"]), &base.path().join("dl"), None);
        assert!(is_protocol(&r), "{bad:?}: {r:?}");
    }
    assert!(!base.path().join("x").exists());
    assert!(!base.path().join("dl").join("..").join("x").exists());
}

/// A symlink entry whose target leads outside is recreated as a symlink;
/// nothing is written through it (no later entry may sit under it).
#[test]
fn get_tree_recreates_links_without_following() {
    let base = tempfile::tempdir().unwrap();
    let victim = victim_dir(base.path());
    let c = dial(Hostile {
        hello: default_hello(),
        target: victim.display().to_string(),
        entries: vec![entry(
            &["l"],
            Attrs {
                kind: TYPE_SYMLINK,
                ..Attrs::default()
            },
        )],
        ..Hostile::default()
    })
    .unwrap();
    let dl = base.path().join("dl");
    c.get_tree(&cx(), &comps(&["x"]), &dl, None).unwrap();
    assert_eq!(fs::read_link(dl.join("l")).unwrap(), victim);
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

#[test]
fn get_part_file_is_private() {
    let base = tempfile::tempdir().unwrap();
    let c = dial(Hostile {
        hello: default_hello(),
        attrs: regular(HOSTILE_DATA.len() as u64),
        read_error: true,
        ..Hostile::default()
    })
    .unwrap();
    let local = base.path().join("secret");
    assert!(c.get(&cx(), &comps(&["secret"]), &local, None).is_err());
    let part = base.path().join(format!("secret{PART_SUFFIX}"));
    let mode = fs::metadata(part).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "part file mode {mode:o}");
}

#[test]
fn client_refuses_zero_limits() {
    for zero_read in [true, false] {
        let mut hello = default_hello();
        if zero_read {
            hello.max_read = 0;
        } else {
            hello.max_write = 0;
        }
        let r = dial(Hostile {
            hello,
            ..Hostile::default()
        });
        assert!(is_protocol(&r), "{r:?}");
    }
}

#[test]
fn client_refuses_another_version() {
    let mut hello = default_hello();
    hello.version = VERSION + 1;
    let r = dial(Hostile {
        hello,
        ..Hostile::default()
    });
    assert!(is_protocol(&r), "{r:?}");
}

#[test]
fn get_refuses_size_beyond_int64() {
    let base = tempfile::tempdir().unwrap();
    let c = dial(Hostile {
        hello: default_hello(),
        attrs: regular(i64::MAX as u64 + 1),
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get(&cx(), &comps(&["f"]), &base.path().join("f"), None);
    assert!(is_protocol(&r), "{r:?}");
}

#[test]
fn get_refuses_overlong_read() {
    let base = tempfile::tempdir().unwrap();
    let c = dial(Hostile {
        hello: default_hello(),
        attrs: regular(2),
        data: HOSTILE_DATA.to_vec(),
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get(&cx(), &comps(&["f"]), &base.path().join("f"), None);
    assert!(is_protocol(&r), "{r:?}");
}

#[test]
fn get_refuses_missing_size_or_mtime() {
    let base = tempfile::tempdir().unwrap();
    let mut attrs = regular(2);
    attrs.mtime = None;
    let c = dial(Hostile {
        hello: default_hello(),
        attrs,
        ..Hostile::default()
    })
    .unwrap();
    let r = c.get(&cx(), &comps(&["f"]), &base.path().join("f"), None);
    assert!(is_protocol(&r), "{r:?}");
}

/// A reply to a request the client never sent ends the channel.
#[test]
fn reply_to_unknown_request_ends_the_channel() {
    let c = dial(Hostile {
        hello: default_hello(),
        unsolicited: vec![Reply {
            id: 4242,
            code: CODE_OK,
            ..Reply::default()
        }],
        ..Hostile::default()
    })
    .unwrap();
    let mut ended = None;
    for _ in 0..500 {
        match c.stat(&cx(), 0, "x", 0) {
            Err(e) if e.code().is_none() => {
                ended = Some(e);
                break;
            }
            _ => thread::sleep(Duration::from_millis(10)),
        }
    }
    assert!(matches!(ended, Some(Error::Protocol(_))), "{ended:?}");
}

/// A readdir entry that is not one name is a protocol violation.
#[test]
fn readdir_refuses_bad_names() {
    // The hostile server answers readdir with an empty success; serve one
    // with a canned bad page instead.
    let (a, b) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        send(&b, &Reply::ok(0, &default_hello()));
        let mut reader: &UnixStream = &b;
        while let Ok(Some(v)) = wire::read_frame(&mut reader) {
            let req = Request::from_value(v).unwrap();
            let page = EntriesResult {
                entries: vec![Entry {
                    name: "../escape".to_string(),
                    components: Vec::new(),
                    attrs: Attrs::default(),
                }],
                end_of_list: true,
            };
            send(&b, &Reply::ok(req.id, &page));
        }
    });
    let c = Client::new(a, &cx()).unwrap();
    let r = c.readdir(&cx(), 0, 0);
    assert!(is_protocol(&r), "{r:?}");
}

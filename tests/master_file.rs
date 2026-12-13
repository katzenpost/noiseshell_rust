//! File channels through the connection master (`KIND_FILE`), and the
//! server's `file` channel opener, over a real mux pair.

mod common;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use noisesh::channel::TYPE_FILE;
use noisesh::filemode::{self, Client, ROOT_HANDLE, WANT_SIZE, WANT_TYPE};
use noisesh::log::Logger;
use noisesh::master::{self, Exit, FileOpener, MasterServer};
use noisesh::mux::{self, Mux, OPEN_ERR_REFUSED};

const WAIT: Duration = Duration::from_secs(10);

/// Serves `file` opens on `server` from `root` until the mux ends.
fn serve_files(server: Mux, root: std::path::PathBuf, policy: filemode::Policy) {
    thread::spawn(move || {
        loop {
            match server.accept(Duration::from_millis(200)) {
                Ok(incoming) => {
                    assert_eq!(incoming.channel_type(), TYPE_FILE);
                    filemode::accept_channel(incoming, &root, &policy, &Logger::discard()).unwrap();
                }
                Err(mux::Error::TimedOut) => {}
                Err(_) => return,
            }
        }
    });
}

fn master_with(files: Option<FileOpener>) -> (Arc<MasterServer>, tempfile::TempDir) {
    let dir = tempfile::Builder::new()
        .prefix("nsmf")
        .tempdir_in("/tmp")
        .unwrap();
    let mut server = MasterServer::listen(&dir.path().join("m")).unwrap();
    if let Some(files) = files {
        server = server.with_files(files);
    }
    let server = Arc::new(server);
    let handler: master::Handler = Arc::new(|_, _, _, _| Exit {
        code: 0,
        error: String::new(),
    });
    let serving = Arc::clone(&server);
    thread::spawn(move || serving.serve(&handler));
    (server, dir)
}

#[test]
fn file_through_the_master() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("shared"), "shared\n").unwrap();
    let (client, server) = common::inband_pair();
    serve_files(
        server,
        root.path().to_path_buf(),
        filemode::Policy::default(),
    );
    let client = Arc::new(client);
    let opener: FileOpener = {
        let client = Arc::clone(&client);
        Arc::new(move || client.open(TYPE_FILE, Vec::new(), WAIT))
    };
    let (m, dir) = master_with(Some(opener));
    // Two file clients, one after the other, on the master's connection.
    for _ in 0..2 {
        let stream = master::connect(&dir.path().join("m"))
            .unwrap()
            .file()
            .unwrap();
        let cancel = filemode::Cancel::new();
        let fc = Client::new(stream, &cancel).unwrap();
        let a = fc
            .stat(&cancel, ROOT_HANDLE, "shared", WANT_TYPE | WANT_SIZE)
            .unwrap();
        assert_eq!(a.size, Some(7));
        let names: Vec<String> = {
            let d = fc.walk_path::<&str>(&cancel, ROOT_HANDLE, &[]).unwrap();
            let entries = fc.readdir(&cancel, d, WANT_TYPE).unwrap();
            entries.into_iter().map(|e| e.name).collect()
        };
        assert_eq!(names, ["shared"]);
    }
    // The bridges end with their clients: the master goes idle.
    m.wait_idle();
    m.close();
}

#[test]
fn a_master_without_file_channels_says_so() {
    let (_m, dir) = master_with(None);
    let err = master::connect(&dir.path().join("m"))
        .unwrap()
        .file()
        .unwrap_err();
    match err {
        master::Error::Remote { code, message } => {
            assert_eq!(code, noisesh::session::EXIT_NO_STATUS);
            assert_eq!(message, master::NO_FILE_CHANNEL);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_root_that_cannot_be_opened_refuses_the_channel() {
    let (client, server) = common::inband_pair();
    let missing = tempfile::tempdir().unwrap().path().join("gone");
    serve_files(server, missing, filemode::Policy::default());
    assert_eq!(
        client.open(TYPE_FILE, Vec::new(), WAIT).unwrap_err(),
        mux::Error::OpenRefused {
            code: OPEN_ERR_REFUSED,
            message: filemode::REJECT_NO_ROOT.into()
        }
    );
}

#[test]
fn the_policy_reaches_the_file_server() {
    let root = tempfile::tempdir().unwrap();
    let (client, server) = common::inband_pair();
    let policy = filemode::Policy {
        read_only: true,
        ..filemode::Policy::default()
    };
    serve_files(server, root.path().to_path_buf(), policy);
    let ch = client.open(TYPE_FILE, Vec::new(), WAIT).unwrap();
    let cancel = filemode::Cancel::new();
    let fc = Client::new(ch, &cancel).unwrap();
    let err = fc.mkdir(&cancel, ROOT_HANDLE, "d", 0).unwrap_err();
    assert!(err.is_code(filemode::CODE_WRITE_PROTECT), "{err}");
}

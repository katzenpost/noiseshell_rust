//! Roaming (phase 5c), as noiseshell_go's `session/roam_test.go`: a
//! session over QUIC survives the client moving to new loopback sockets
//! twice in the middle of a transfer.

mod common;

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use noisesh::cancel::Cancel;
use noisesh::log::Logger;
use noisesh::session::{self, Request, ServerOptions, Stdio};
use noisesh::transport::{self, Options, quic};

const WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn session_survives_migration() {
    const TOTAL: usize = 4 << 20;
    const CHUNK: usize = 32 << 10;
    let tr = quic::new(&Options::default()).unwrap();
    let listener: &'static dyn transport::Listener = Box::leak(tr.listen("127.0.0.1:0").unwrap());
    let addr = listener.addr();
    let (client, server) = thread::scope(|s| {
        let server = s.spawn(|| listener.accept().unwrap());
        (tr.dial(&addr, WAIT).unwrap(), server.join().unwrap())
    });
    let migrator = client.migrator().unwrap();
    let (mux, server) = common::handshake_muxes(client, server);
    thread::spawn(move || {
        let opts = ServerOptions {
            user: "u".into(),
            home: String::new(),
            shell: "/bin/sh".into(),
            accept_env: Arc::new(|_| false),
            log: Logger::discard(),
        };
        let cancel = Cancel::new();
        while let Ok(incoming) = server.accept(Duration::from_secs(3600)) {
            let (opts, cancel) = (opts.clone(), cancel.clone());
            thread::spawn(move || {
                let _ = session::serve(incoming, &opts, &cancel);
            });
        }
    });
    let src: Vec<u8> = (0..TOTAL).map(|i| (i * 13 + i / 4093) as u8).collect();
    let (input, mut keys) = io::pipe().unwrap();
    let out = Buffer::default();
    let mut addrs = vec![migrator.local_addr().unwrap()];
    let code = thread::scope(|s| {
        let run = s.spawn(|| {
            let request = Request {
                command: "cat; exit 7".into(),
                ..Request::default()
            };
            let stdio = Stdio {
                stdin: Some(Box::new(input)),
                stdout: Box::new(out.clone()),
                stderr: Box::new(io::sink()),
            };
            session::run(&mux, request, stdio, &Cancel::new(), &Logger::discard())
        });
        for off in (0..TOTAL).step_by(CHUNK) {
            keys.write_all(&src[off..off + CHUNK]).unwrap();
            if off == TOTAL / 4 || off == TOTAL / 2 {
                migrator
                    .migrate(Some("127.0.0.1:0".parse().unwrap()), WAIT)
                    .unwrap_or_else(|e| panic!("migrate at {off}: {e}"));
                addrs.push(migrator.local_addr().unwrap());
            }
        }
        drop(keys);
        run.join().unwrap().unwrap()
    });
    assert_eq!(code, 7);
    let got = out.0.lock().unwrap();
    assert!(*got == src, "got {} of {TOTAL} bytes intact", got.len());
    addrs.dedup();
    assert_eq!(addrs.len(), 3, "local addresses {addrs:?}");
}

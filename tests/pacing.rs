//! Output pacing (PLAN 3.4, phase 5a, spec 5.1), as noiseshell_go's
//! `session/pacing_test.go`: a slow reader is flooded with `yes` over tcp
//! (in-band mux) and quic (native mux). The server must block the program
//! rather than buffer its output, and a signal request must still end it
//! with only a bounded remainder left to drain.
//!
//! The test decides nothing by elapsed time: the flood is a number of
//! chunks, the reader's pause between chunks only keeps it slower than
//! `yes`, and the signal's effect is measured in bytes, so a slow runner
//! cannot fail it. Go also checks that its heap stays flat during the
//! flood; here tests share the process, so the bound on what still
//! arrives after the signal is the check: output buffered instead of paced
//! would be far beyond it.

mod common;

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use noisesh::cancel::Cancel;
use noisesh::channel::{self, Body, Exec, Signal};
use noisesh::log::Logger;
use noisesh::mux::{INITIAL_WINDOW, Mux};
use noisesh::session::{self, ServerOptions};

const WAIT: Duration = Duration::from_secs(30);
/// What the throttled reader takes per pause.
const CHUNK: usize = 3 << 10;
/// Keeps the reader far slower than `yes` (about 64 KiB/s); it shapes the
/// load and is never asserted on.
const PAUSE: Duration = Duration::from_millis(50);
/// How many chunks the reader takes before the signal.
const FLOOD_CHUNKS: usize = 60;
/// The most output that may still arrive after the signal: the channel
/// window plus what the transport, the pty and the program hold.
const REMAINDER_BOUND: usize = 4 * INITIAL_WINDOW as usize + (4 << 20);

fn serve(server: Mux) {
    let opts = ServerOptions {
        user: "u".into(),
        home: String::new(),
        shell: "/bin/sh".into(),
        accept_env: Arc::new(|_| false),
        log: Logger::discard(),
    };
    thread::spawn(move || {
        let cancel = Cancel::new();
        while let Ok(incoming) = server.accept(Duration::from_secs(3600)) {
            let opts = opts.clone();
            let cancel = cancel.clone();
            thread::spawn(move || {
                let _ = session::serve(incoming, &opts, &cancel);
            });
        }
    });
}

fn output_pacing(factory: fn() -> (Mux, Mux), label: &str) {
    let (client, server) = factory();
    serve(server);
    let ch = Arc::new(
        client
            .open(channel::TYPE_SESSION, Vec::new(), WAIT)
            .unwrap(),
    );
    let exec = channel::encode_request(&Body::Exec(Exec {
        command: "exec yes".into(),
    }));
    let (ok, _) = ch.request(channel::REQUEST_EXEC, exec, WAIT).unwrap();
    assert!(ok, "exec refused");
    let mut buf = vec![0u8; CHUNK];
    let mut read = 0;
    for _ in 0..FLOOD_CHUNKS {
        let n = ch.receive(&mut buf).unwrap();
        assert!(n > 0, "the flood ended early");
        read += n;
        thread::sleep(PAUSE);
    }
    // Ctrl-C's equivalent: the signal request. The command dies, the
    // bounded remainder drains at full speed and the exit request follows.
    let signal = channel::encode_request(&Body::Signal(Signal { name: "INT".into() }));
    {
        let ch = Arc::clone(&ch);
        // Its reply queues behind the remaining output.
        thread::spawn(move || {
            let _ = ch.request(channel::REQUEST_SIGNAL, signal, WAIT);
        });
    }
    let (exit_tx, exit) = mpsc::channel();
    {
        let ch = Arc::clone(&ch);
        thread::spawn(move || {
            while let Some(r) = ch.next_request() {
                let kind = r.kind().to_string();
                let _ = r.reply(true, Vec::new());
                if kind == channel::REQUEST_EXIT_SIGNAL || kind == channel::REQUEST_EXIT_STATUS {
                    let _ = exit_tx.send(kind);
                }
            }
        });
    }
    let mut remaining = 0;
    let mut big = vec![0u8; 64 << 10];
    loop {
        match ch.receive(&mut big) {
            Ok(0) | Err(_) => break,
            Ok(n) => remaining += n,
        }
    }
    let kind = exit
        .recv_timeout(WAIT)
        .unwrap_or_else(|_| panic!("{label}: no exit after the signal; {remaining} bytes drained"));
    assert_eq!(kind, channel::REQUEST_EXIT_SIGNAL, "{label}");
    assert!(
        remaining <= REMAINDER_BOUND,
        "{label}: {remaining} bytes arrived after the signal, bound {REMAINDER_BOUND}: \
         output was buffered, not paced"
    );
    eprintln!("{label}: read {read} bytes during the flood; {remaining} drained after the signal");
}

#[test]
fn output_pacing_tcp() {
    output_pacing(common::inband_pair, "tcp");
}

#[test]
fn output_pacing_quic() {
    output_pacing(common::native_pair, "quic");
}

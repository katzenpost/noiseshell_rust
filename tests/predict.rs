//! Predictive echo end to end (phase 5b), as noiseshell_go's
//! `session/predict_test.go`: `cat` on a pty over an in-band mux whose
//! link delays every write by [`ONE_WAY`], with the client's terminal a
//! screen model.

mod common;

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::cancel::Cancel;
use noisesh::channel::Pty;
use noisesh::log::Logger;
use noisesh::mux::{Caps, Conn, Mux, inband};
use noisesh::noise::{self, Handshake};
use noisesh::predict::Mode;
use noisesh::session::{self, Request, ServerOptions, Stdio};
use noisesh::term::Screen;

/// The test link's one-way delay.
const ONE_WAY: Duration = Duration::from_millis(200);
const OP_ICANON: u8 = 51;
const OP_ECHO: u8 = 53;
const OP_ONLCR: u8 = 72;

/// A connection that delivers every write [`ONE_WAY`] later, in order: a
/// long, fat link.
struct DelayConn {
    socket: UnixStream,
    queue: Sender<(Instant, Vec<u8>)>,
}

impl DelayConn {
    fn new(socket: UnixStream) -> DelayConn {
        let (queue, writes) = mpsc::channel::<(Instant, Vec<u8>)>();
        let mut out = socket.try_clone().unwrap();
        thread::spawn(move || {
            for (at, bytes) in writes {
                thread::sleep((at + ONE_WAY).saturating_duration_since(Instant::now()));
                if out.write_all(&bytes).is_err() {
                    return;
                }
            }
        });
        DelayConn { socket, queue }
    }
}

impl Read for DelayConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buf)
    }
}

impl Write for DelayConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.queue
            .send((Instant::now(), buf.to_vec()))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Conn for DelayConn {
    fn try_clone(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(DelayConn {
            socket: self.socket.try_clone()?,
            queue: self.queue.clone(),
        }))
    }
    fn shutdown(&self) -> io::Result<()> {
        self.socket.shutdown(std::net::Shutdown::Both)
    }
    fn caps(&self) -> Caps {
        Caps {
            rtt_hint: 2 * ONE_WAY,
            record_size_hint: 0,
        }
    }
}

/// Two muxes over a delayed link; the server end serves sessions.
fn delayed_pair() -> Mux {
    let protocol = common::protocol("Noise_XX_x25519_ChaChaPoly_BLAKE2b");
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let (ka, kb) = (common::static_key(&protocol), common::static_key(&protocol));
    let p = protocol.clone();
    let responder = thread::spawn(move || {
        let h = Handshake::responder(&p, kb, &[]).unwrap();
        (noise::run(h, &mut b, &[]).unwrap().0, b)
    });
    let h = Handshake::initiator(&protocol, ka, None, &[]).unwrap();
    let sa = noise::run(h, &mut a, &[]).unwrap().0;
    let (sb, b) = responder.join().unwrap();
    let client = inband::Mux::new(Box::new(DelayConn::new(a)), sa).unwrap();
    let server = Mux::from(inband::Mux::new(Box::new(DelayConn::new(b)), sb).unwrap());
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
    Mux::from(client)
}

/// The user's terminal: a screen model fed what the client writes to
/// stdout, and the raw bytes.
#[derive(Clone)]
struct ScreenWriter(Arc<Mutex<(Screen, Vec<u8>)>>);

impl Write for ScreenWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut s = self.0.lock().unwrap();
        s.0.write(buf);
        s.1.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ScreenWriter {
    fn cell(&self, row: isize, col: isize) -> String {
        self.0.lock().unwrap().0.cell(row, col).content
    }

    fn cursor(&self) -> (usize, usize) {
        self.0.lock().unwrap().0.cursor()
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().1.clone()
    }
}

/// Polls `cond` until it holds or `bound` passes; returns how long it
/// took.
fn wait_for(bound: Duration, what: &str, cond: impl Fn() -> bool) -> Duration {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() <= bound, "{what}: not within {bound:?}");
        thread::sleep(Duration::from_millis(2));
    }
    start.elapsed()
}

/// Runs cat on a pty over the delayed link with the given prediction
/// mode; returns the user's terminal, the keyboard and the exit code.
fn start_cat(mode: Option<Mode>) -> (ScreenWriter, io::PipeWriter, mpsc::Receiver<i32>) {
    let m = delayed_pair();
    let (input, keys) = io::pipe().unwrap();
    let screen = ScreenWriter(Arc::new(Mutex::new((Screen::new(40, 10), Vec::new()))));
    let pty = Pty {
        term: "xterm".into(),
        cols: 40,
        rows: 10,
        modes: [(OP_ECHO, 1), (OP_ICANON, 1), (OP_ONLCR, 1)]
            .into_iter()
            .collect(),
        ..Pty::default()
    };
    let (done_tx, done) = mpsc::channel();
    let out = screen.clone();
    thread::spawn(move || {
        let request = Request {
            command: "cat".into(),
            pty: Some(pty),
            predict: mode,
            ..Request::default()
        };
        let stdio = Stdio {
            stdin: Some(Box::new(input)),
            stdout: Box::new(out),
            stderr: Box::new(io::sink()),
        };
        let code = session::run(&m, request, stdio, &Cancel::new(), &Logger::discard());
        let _ = done_tx.send(code.unwrap_or_else(|e| panic!("session: {e}")));
    });
    (screen, keys, done)
}

/// Over a link with a 400 ms round trip, the first keystroke waits for
/// the server's echo (its epoch is tentative); once that confirmed the
/// epoch, the next keystroke appears at once, long before its echo, and
/// the screen is the server's once the echo arrives.
#[test]
fn predicted_echo_over_slow_link() {
    let (screen, mut keys, done) = start_cat(Some(Mode::Always));
    // The open, pty and exec requests take three round trips; the
    // keystroke waits for them in the client.
    thread::sleep(6 * ONE_WAY);
    keys.write_all(b"a").unwrap();
    let took = wait_for(40 * ONE_WAY, "the echo of a", || screen.cell(0, 0) == "a");
    assert!(
        took >= 2 * ONE_WAY,
        "a appeared after {took:?}, before a round trip: predicted in a tentative epoch"
    );
    // The echo_ack leaves 50 ms after the terminal took the key, on the
    // server's send clock (half the round trip), and takes one way.
    thread::sleep(3 * ONE_WAY);
    keys.write_all(b"b").unwrap();
    let took = wait_for(10 * ONE_WAY, "b", || screen.cell(0, 1) == "b");
    assert!(took < ONE_WAY, "b appeared after {took:?}: not predicted");
    // The echo confirms it; the terminal ends as the server left it.
    thread::sleep(4 * ONE_WAY);
    assert_eq!(
        (screen.cell(0, 0), screen.cell(0, 1)),
        ("a".into(), "b".into())
    );
    assert_eq!(screen.cursor(), (0, 2));
    keys.write_all(b"\n\x04").unwrap();
    assert_eq!(done.recv_timeout(Duration::from_secs(30)).unwrap(), 0);
}

/// `--predict=never` is pass-through: the user's terminal gets exactly the
/// bytes the server sent, as without prediction.
#[test]
fn predict_never_is_byte_identical() {
    let mut outputs = Vec::new();
    for mode in [None, Some(Mode::Never)] {
        let (screen, mut keys, done) = start_cat(mode);
        thread::sleep(2 * ONE_WAY);
        keys.write_all(b"abc\n").unwrap();
        wait_for(40 * ONE_WAY, "the line", || {
            screen.bytes().windows(3).filter(|w| w == b"abc").count() == 2
        });
        assert_eq!(screen.bytes(), b"abc\r\nabc\r\n", "mode {mode:?}");
        keys.write_all(b"\x04").unwrap();
        assert_eq!(done.recv_timeout(Duration::from_secs(30)).unwrap(), 0);
        outputs.push(screen.bytes());
    }
    assert_eq!(outputs[0], outputs[1]);
}

/// A server from before phase 5 refuses a pty request with the unknown
/// `echo_ack` key (Go's decoder is strict): the client asks again without
/// it and runs the session, predicting nothing.
#[test]
fn pty_without_echo_ack_on_an_old_server() {
    use noisesh::channel::{self, Body, ExitStatus};
    let (client, server) = common::inband_pair();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        let ch = server
            .accept(Duration::from_secs(30))
            .unwrap()
            .accept()
            .unwrap();
        while let Some(r) = ch.next_request() {
            let body = channel::decode_request(r.kind(), r.params()).unwrap();
            let ok = match &body {
                Body::Pty(p) => {
                    log.lock().unwrap().push(p.echo_ack);
                    !p.echo_ack
                }
                _ => true,
            };
            let start = matches!(body, Body::Shell(_) | Body::Exec(_));
            r.reply(ok, Vec::new()).unwrap();
            if start {
                ch.send(b"old server\r\n").unwrap();
                ch.close_write().unwrap();
                let status = channel::encode_request(&Body::ExitStatus(ExitStatus { status: 5 }));
                let _ = ch.request(channel::REQUEST_EXIT_STATUS, status, Duration::from_secs(5));
                let _ = ch.close();
                return;
            }
        }
    });
    let screen = ScreenWriter(Arc::new(Mutex::new((Screen::new(40, 10), Vec::new()))));
    let request = Request {
        command: "true".into(),
        pty: Some(Pty {
            term: "xterm".into(),
            cols: 40,
            rows: 10,
            ..Pty::default()
        }),
        predict: Some(Mode::Adaptive),
        ..Request::default()
    };
    let stdio = Stdio {
        stdin: None,
        stdout: Box::new(screen.clone()),
        stderr: Box::new(io::sink()),
    };
    let code = session::run(&client, request, stdio, &Cancel::new(), &Logger::discard()).unwrap();
    assert_eq!(code, 5);
    assert_eq!(*seen.lock().unwrap(), [true, false]);
    assert_eq!(screen.bytes(), b"old server\r\n");
}

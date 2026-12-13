//! The Rust side of `interop/predict-interop.sh`: pty sessions with
//! `echo_ack` and predictive echo (phase 5b), and on QUIC a session across
//! connection migrations (phase 5c). The Go side is `interop/go/ptypeer`;
//! both run the same scenario.
//!
//! Usage:
//!
//! ```text
//! pty_peer serve <tcp|quic> <protocol> <key>          print "listening <addr>", serve sessions until the client goes
//! pty_peer client <tcp|quic> <addr> <protocol> <key>  run the scenario, print "client ok"
//! ```

use std::error::Error;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::agent::{self, StaticKey};
use noisesh::cancel::Cancel;
use noisesh::channel::{self, Body, Exec, Pty};
use noisesh::keyfile;
use noisesh::log::Logger;
use noisesh::mux::{Channel, Mux};
use noisesh::noise::{self, Handshake};
use noisesh::predict::Mode;
use noisesh::protocol::{Instance, Protocol};
use noisesh::session::{self, Request, ServerOptions, Stdio};
use noisesh::term::Screen;
use noisesh::transport::{self, Options, quic, tcp};

type Res<T> = Result<T, Box<dyn Error>>;

const COLS: usize = 40;
const ROWS: usize = 10;
const OP_ICANON: u8 = 51;
const OP_ECHO: u8 = 53;
const OP_ONLCR: u8 = 72;
/// What cat echoes across the migrations, in chunks.
const ROAM_TOTAL: usize = 4 << 20;
const ROAM_CHUNK: usize = 32 << 10;
const WAIT: Duration = Duration::from_secs(30);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, tr, protocol, key] if cmd == "serve" => serve(tr, protocol, key),
        [cmd, tr, addr, protocol, key] if cmd == "client" => client(tr, addr, protocol, key),
        _ => Err("usage: pty_peer serve <tcp|quic> <protocol> <key> | pty_peer client <tcp|quic> <addr> <protocol> <key>".into()),
    };
    if let Err(e) = result {
        eprintln!("rust pty_peer: {e}");
        std::process::exit(1);
    }
}

fn new_transport(name: &str) -> Res<(Box<dyn transport::Transport>, &'static str)> {
    match name {
        "tcp" => Ok((tcp::new(&Options::default())?, "tcp:127.0.0.1:0")),
        "quic" => Ok((quic::new(&Options::default())?, "127.0.0.1:0")),
        _ => Err(format!("unknown transport {name:?}").into()),
    }
}

fn identity(protocol_string: &str, key_path: &str) -> Res<(Protocol, StaticKey)> {
    let protocol = Instance::parse("interop", protocol_string)?.validate()?;
    let key = keyfile::load(Path::new(key_path))?.decrypt(b"")?;
    Ok((protocol, agent::soft_key(&key)?))
}

fn serve(tr: &str, protocol_string: &str, key_path: &str) -> Res<()> {
    let (tr, listen) = new_transport(tr)?;
    let (protocol, static_key) = identity(protocol_string, key_path)?;
    let listener = tr.listen(listen)?;
    println!("listening {}", listener.addr());
    let mut conn = listener.accept()?;
    let binding = conn.binding().to_vec();
    let h = Handshake::responder(&protocol, static_key, &binding)?;
    let (session, _) = noise::run(h, &mut conn, &[])?;
    let mux = conn.into_mux(session)?;
    let opts = ServerOptions {
        user: noisesh::user::current().name,
        home: String::new(),
        shell: "/bin/sh".into(),
        accept_env: Arc::new(|_| false),
        log: Logger::discard(),
    };
    let cancel = Cancel::new();
    let mut sessions = Vec::new();
    // Until the client goes.
    while let Ok(incoming) = mux.accept(Duration::from_secs(3600)) {
        let (opts, cancel) = (opts.clone(), cancel.clone());
        sessions.push(thread::spawn(move || {
            let _ = session::serve(incoming, &opts, &cancel);
        }));
    }
    for s in sessions {
        let _ = s.join();
    }
    println!("served ok");
    Ok(())
}

fn client(tr: &str, addr: &str, protocol_string: &str, key_path: &str) -> Res<()> {
    let (tr, _) = new_transport(tr)?;
    let (protocol, static_key) = identity(protocol_string, key_path)?;
    let mut conn = tr.dial(addr, WAIT)?;
    let binding = conn.binding().to_vec();
    let h = Handshake::initiator(&protocol, static_key, None, &binding)?;
    let (session, _) = noise::run(h, &mut conn, &[])?;
    let migrator = conn.migrator();
    let mux = conn.into_mux(session)?;
    echo_acks(&mux).map_err(|e| format!("echo_ack: {e}"))?;
    println!("echo_ack ok");
    predicted(&mux).map_err(|e| format!("predictive echo: {e}"))?;
    println!("prediction ok");
    if let Some(migrator) = migrator {
        roaming(&mux, &migrator).map_err(|e| format!("roaming: {e}"))?;
        println!("roaming ok");
    }
    println!("client ok");
    mux.close();
    Ok(())
}

fn pty_request(echo_ack: bool) -> Pty {
    Pty {
        term: "xterm".into(),
        cols: COLS as u32,
        rows: ROWS as u32,
        modes: [(OP_ECHO, 1), (OP_ICANON, 1), (OP_ONLCR, 1)]
            .into_iter()
            .collect(),
        echo_ack,
        ..Pty::default()
    }
}

/// Reads output with the echo_ack markers until the marker for `want`
/// arrives, checking that markers only grow; returns the output read.
fn acks(ch: &Channel, want: u64, last: &mut u64) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while *last < want {
        let (n, ack) = ch.receive_echo(&mut buf)?;
        out.extend_from_slice(&buf[..n]);
        if ack != 0 {
            if ack <= *last {
                return Err(format!("ack {ack} after {last}").into());
            }
            *last = ack;
        }
        if n == 0 && ack == 0 {
            return Err(format!(
                "no ack for {want} (last {last}, output {:?})",
                String::from_utf8_lossy(&out)
            )
            .into());
        }
    }
    if *last != want {
        return Err(format!("ack {last}, want {want}").into());
    }
    Ok(out)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Runs cat on a pty that asked for echo_ack and checks each marker
/// against the input and the output before it (spec 5.1).
fn echo_acks(mux: &Mux) -> Res<()> {
    let ch = Arc::new(mux.open(channel::TYPE_SESSION, Vec::new(), WAIT)?);
    for body in [
        Body::Pty(pty_request(true)),
        Body::Exec(Exec {
            command: "cat".into(),
        }),
    ] {
        let (ok, _) = ch.request(body.request_kind(), channel::encode_request(&body), WAIT)?;
        if !ok {
            return Err(format!("{} refused", body.request_kind()).into());
        }
    }
    let (exit_tx, exit) = std::sync::mpsc::channel();
    {
        let ch = Arc::clone(&ch);
        thread::spawn(move || {
            while let Some(r) = ch.next_request() {
                let body = channel::decode_request(r.kind(), r.params());
                let _ = r.reply(body.is_ok(), Vec::new());
                if let Ok(Body::ExitStatus(s)) = body {
                    let _ = exit_tx.send(s.status);
                }
            }
        });
    }
    let mut last = 0;
    ch.send(b"abc")?;
    let mut out = acks(&ch, 3, &mut last)?;
    if !contains(&out, b"abc") {
        return Err(format!("the marker for 3 came before the echo: {out:?}").into());
    }
    ch.send(b"\n")?;
    out.extend(acks(&ch, 4, &mut last)?);
    if !contains(&out, b"abc\r\n") {
        return Err(format!("the marker for 4 came before the echo: {out:?}").into());
    }
    ch.send(&[0x04])?;
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = ch.receive(&mut buf) {
        out.extend_from_slice(&buf[..n]);
    }
    if !contains(&out, b"abc\r\nabc\r\n") {
        return Err(format!("output {:?}", String::from_utf8_lossy(&out)).into());
    }
    match exit.recv_timeout(WAIT)? {
        0 => Ok(()),
        s => Err(format!("exit {s}").into()),
    }
}

/// The user's terminal: a screen model.
#[derive(Clone)]
struct ScreenWriter(Arc<Mutex<Screen>>);

impl Write for ScreenWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .write(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ScreenWriter {
    fn row(&self, r: isize) -> String {
        let Ok(s) = self.0.lock() else {
            return String::new();
        };
        let mut out = String::new();
        for c in 0..COLS as isize {
            let cell = s.cell(r, c);
            if cell.width == 0 {
                continue;
            }
            if cell.content.is_empty() {
                out.push(' ');
            } else {
                out.push_str(&cell.content);
            }
        }
        out.trim_end_matches(' ').to_string()
    }
}

fn wait_for(what: &str, cond: impl Fn() -> bool) -> Res<()> {
    let deadline = Instant::now() + WAIT;
    while !cond() {
        if Instant::now() > deadline {
            return Err(format!("{what}: not within {WAIT:?}").into());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Runs cat with predictive echo always on: the keystrokes show, and once
/// the session ends the terminal is exactly the server's.
fn predicted(mux: &Mux) -> Res<()> {
    let (input, mut keys) = io::pipe()?;
    let screen = ScreenWriter(Arc::new(Mutex::new(Screen::new(COLS, ROWS))));
    let code = thread::scope(|s| -> Res<i32> {
        let out = screen.clone();
        let run = s.spawn(move || {
            let request = Request {
                command: "cat".into(),
                pty: Some(pty_request(false)),
                predict: Some(Mode::Always),
                ..Request::default()
            };
            let stdio = Stdio {
                stdin: Some(Box::new(input)),
                stdout: Box::new(out),
                stderr: Box::new(io::sink()),
            };
            session::run(mux, request, stdio, &Cancel::new(), &Logger::discard())
        });
        thread::sleep(Duration::from_millis(500)); // cat is running
        for (i, k) in ["x", "y", "z"].into_iter().enumerate() {
            keys.write_all(k.as_bytes())?;
            let want = &"xyz"[..=i];
            wait_for(&format!("echo of {k}"), || screen.row(0) == want)?;
        }
        keys.write_all(b"\n\x04")?;
        let code = run.join().map_err(|_| "session thread panicked")??;
        Ok(code)
    })?;
    if code != 0 {
        return Err(format!("exit {code}").into());
    }
    let (a, b) = (screen.row(0), screen.row(1));
    if a != "xyz" || b != "xyz" {
        return Err(format!("screen {a:?} {b:?}").into());
    }
    Ok(())
}

/// Moves the connection to new loopback sockets twice while cat echoes a
/// stream back: every byte returns and the exit status arrives.
fn roaming(mux: &Mux, migrator: &quic::Migrator) -> Res<()> {
    let src: Vec<u8> = (0..ROAM_TOTAL).map(|i| (i * 13 + i / 4093) as u8).collect();
    let (input, mut keys) = io::pipe()?;
    let out = Arc::new(Mutex::new(Vec::new()));
    let mut addrs = vec![migrator.local_addr()];
    let code = thread::scope(|s| -> Res<i32> {
        let sink = SharedVec(Arc::clone(&out));
        let run = s.spawn(move || {
            let request = Request {
                command: "cat; exit 7".into(),
                ..Request::default()
            };
            let stdio = Stdio {
                stdin: Some(Box::new(input)),
                stdout: Box::new(sink),
                stderr: Box::new(io::sink()),
            };
            session::run(mux, request, stdio, &Cancel::new(), &Logger::discard())
        });
        for off in (0..ROAM_TOTAL).step_by(ROAM_CHUNK) {
            keys.write_all(&src[off..off + ROAM_CHUNK])?;
            if off == ROAM_TOTAL / 4 || off == ROAM_TOTAL / 2 {
                migrator
                    .migrate(Some(([127, 0, 0, 1], 0).into()), WAIT)
                    .map_err(|e| format!("migrate at {off}: {e}"))?;
                addrs.push(migrator.local_addr());
            }
        }
        drop(keys);
        let code = run.join().map_err(|_| "session thread panicked")??;
        Ok(code)
    })?;
    if code != 7 {
        return Err(format!("exit {code}").into());
    }
    let got = out.lock().map_err(|_| "poisoned")?;
    if *got != src {
        return Err(format!("got {} of {ROAM_TOTAL} bytes intact", got.len()).into());
    }
    addrs.dedup();
    if addrs.len() != 3 {
        return Err(format!("local addresses {addrs:?}").into());
    }
    Ok(())
}

/// Collects cat's output.
struct SharedVec(Arc<Mutex<Vec<u8>>>);

impl Write for SharedVec {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

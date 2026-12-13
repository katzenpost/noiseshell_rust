//! Sessions over both multiplexers, as noiseshell_go's
//! `session/session_test.go`: exec, exit status and signal, stdin
//! half-close, env allowlist, shells, refusals, hangup, background
//! descendants, cancellation and pty sessions.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use noisesh::cancel::Cancel;
use noisesh::channel::{self, Body, Env, Exec, Pty, Winch};
use noisesh::log::Logger;
use noisesh::mux::Mux;
use noisesh::session::{self, Error, Request, ServerOptions, Stdio};

const WAIT: Duration = Duration::from_secs(10);

type Factory = fn() -> (Mux, Mux);

/// A client mux whose peer serves every session channel.
fn pair(factory: Factory, shell: &str) -> Arc<Mux> {
    let (client, server) = factory();
    let opts = ServerOptions {
        user: "u".into(),
        home: String::new(),
        shell: shell.into(),
        accept_env: Arc::new(|name| name == "GIT_PROTOCOL"),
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
    Arc::new(client)
}

/// A shared buffer to collect output.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn run(
    mux: &Mux,
    request: Request,
    stdin: Option<Box<dyn Read + Send>>,
) -> (Result<i32, Error>, String, String) {
    let (out, err) = (Buffer::default(), Buffer::default());
    let stdio = Stdio {
        stdin,
        stdout: Box::new(out.clone()),
        stderr: Box::new(err.clone()),
    };
    let code = session::run(mux, request, stdio, &Cancel::new(), &Logger::discard());
    (code, out.text(), err.text())
}

fn exec(command: &str) -> Request {
    Request {
        command: command.into(),
        ..Request::default()
    }
}

fn pid_alive(pid: i32) -> bool {
    rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
}

fn exec_stdout_stderr_exit(f: Factory) {
    let m = pair(f, "/bin/sh");
    let (code, out, err) = run(&m, exec("printf out; printf err >&2; exit 3"), None);
    assert_eq!(
        (code.unwrap(), out.as_str(), err.as_str()),
        (3, "out", "err")
    );
    // Output much larger than one frame, all before the exit status.
    let (code, out, err) = run(
        &m,
        exec("i=0; while [ $i -lt 200 ]; do printf %0512d 0; printf e >&2; i=$((i+1)); done"),
        None,
    );
    assert_eq!(code.unwrap(), 0);
    assert_eq!(out, "0".repeat(512 * 200));
    assert_eq!(err, "e".repeat(200));
}

fn stdin_round_trip_and_half_close(f: Factory) {
    let m = pair(f, "/bin/sh");
    let input: Box<dyn Read + Send> =
        Box::new(std::io::Cursor::new(b"line one\nline two\n".to_vec()));
    let (code, out, _) = run(&m, exec("cat; echo done"), Some(input));
    assert_eq!(code.unwrap(), 0);
    assert_eq!(out, "line one\nline two\ndone\n");
}

fn env_allowlist(f: Factory) {
    let m = pair(f, "/bin/sh");
    let request = Request {
        command: "echo \"$GIT_PROTOCOL|$FOO\"".into(),
        env: vec![
            Env {
                name: "GIT_PROTOCOL".into(),
                value: "version=2".into(),
            },
            Env {
                name: "FOO".into(),
                value: "bar".into(),
            },
        ],
        ..Request::default()
    };
    let (code, out, _) = run(&m, request, None);
    assert_eq!((code.unwrap(), out.as_str()), (0, "version=2|\n"));
}

fn exit_signal(f: Factory) {
    let m = pair(f, "/bin/sh");
    let (code, out, _) = run(&m, exec("printf x; kill -TERM $$"), None);
    assert_eq!(code.unwrap(), 128 + libc::SIGTERM);
    assert_eq!(out, "x");
}

fn shell_without_pty(f: Factory) {
    let m = pair(f, "/bin/sh");
    let input: Box<dyn Read + Send> =
        Box::new(std::io::Cursor::new(b"echo from-shell\nexit 4\n".to_vec()));
    let (code, out, _) = run(&m, Request::default(), Some(input));
    assert_eq!((code.unwrap(), out.as_str()), (4, "from-shell\n"));
}

fn refused(f: Factory) {
    let m = pair(f, "/nonexistent/shell");
    let (code, _, _) = run(&m, exec("true"), None);
    assert!(matches!(code, Err(Error::Refused(k)) if k == "exec"));
}

fn client_close_hangs_up_child(f: Factory) {
    let m = pair(f, "/bin/sh");
    let ch = m.open("session", Vec::new(), WAIT).unwrap();
    let body = Body::Exec(Exec {
        command: "sleep 30; echo late".into(),
    });
    assert!(
        ch.request("exec", channel::encode_request(&body), WAIT)
            .unwrap()
            .0
    );
    let start = Instant::now();
    drop(ch);
    let (code, out, _) = run(&m, exec("echo alive"), None);
    assert_eq!((code.unwrap(), out.as_str()), (0, "alive\n"));
    assert!(start.elapsed() < WAIT, "hangup took too long");
}

fn background_child_does_not_hold_exit(f: Factory) {
    let m = pair(f, "/bin/sh");
    let start = Instant::now();
    let (code, out, _) = run(&m, exec("sleep 100 & echo hi"), None);
    assert_eq!((code.unwrap(), out.as_str()), (0, "hi\n"));
    assert!(
        start.elapsed() < session::OUTPUT_DRAIN_GRACE + Duration::from_secs(5),
        "exit reported after {:?}",
        start.elapsed()
    );
}

fn hangup_reaches_process_group(f: Factory, pty: bool) {
    let m = pair(f, "/bin/sh");
    let ch = m.open("session", Vec::new(), WAIT).unwrap();
    if pty {
        let body = Body::Pty(Pty {
            term: "dumb".into(),
            cols: 80,
            rows: 24,
            ..Pty::default()
        });
        assert!(
            ch.request("pty", channel::encode_request(&body), WAIT)
                .unwrap()
                .0
        );
    }
    let body = Body::Exec(Exec {
        command: "sleep 100 & echo pid=$!; wait".into(),
    });
    assert!(
        ch.request("exec", channel::encode_request(&body), WAIT)
            .unwrap()
            .0
    );
    let mut reader = BufReader::new(&ch);
    let mut pid = 0;
    while pid == 0 {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0, "no pid line");
        if let Some(i) = line.find("pid=") {
            pid = line[i + 4..].trim().parse().unwrap();
        }
    }
    drop(reader);
    drop(ch);
    let deadline = Instant::now() + WAIT;
    while pid_alive(pid) {
        if Instant::now() > deadline {
            let _ = rustix::process::kill_process(
                rustix::process::Pid::from_raw(pid).unwrap(),
                rustix::process::Signal::KILL,
            );
            panic!("the background child never got SIGHUP");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn run_cancelled(f: Factory) {
    let m = pair(f, "/bin/sh");
    let (_keep, stdin) = UnixStream::pair().unwrap();
    let cancel = Cancel::new();
    let start = Instant::now();
    let result = thread::scope(|s| {
        let running = s.spawn(|| {
            let stdio = Stdio {
                stdin: Some(Box::new(stdin)),
                stdout: Box::new(std::io::sink()),
                stderr: Box::new(std::io::sink()),
            };
            session::run(&m, exec("sleep 30"), stdio, &cancel, &Logger::discard())
        });
        thread::sleep(Duration::from_millis(300));
        cancel.cancel();
        running.join().unwrap()
    });
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

fn pty_shell(f: Factory) {
    let m = pair(f, "/bin/sh");
    let (mut typing, stdin) = UnixStream::pair().unwrap();
    let (resize_tx, resize) = std::sync::mpsc::channel();
    let out = Buffer::default();
    let modes = [(53, 1), (51, 1), (72, 1)].into_iter().collect();
    let request = Request {
        pty: Some(Pty {
            term: "dumb".into(),
            cols: 80,
            rows: 24,
            modes,
            ..Pty::default()
        }),
        resize: Some(resize),
        ..Request::default()
    };
    let code = thread::scope(|s| {
        let stdio = Stdio {
            stdin: Some(Box::new(stdin)),
            stdout: Box::new(out.clone()),
            stderr: Box::new(std::io::sink()),
        };
        let m = &m;
        let running =
            s.spawn(move || session::run(m, request, stdio, &Cancel::new(), &Logger::discard()));
        resize_tx
            .send(Winch {
                cols: 100,
                rows: 40,
                ..Winch::default()
            })
            .unwrap();
        thread::sleep(Duration::from_millis(500));
        typing
            .write_all(b"stty size; echo marker-$((40+2)) $TERM\n")
            .unwrap();
        thread::sleep(Duration::from_millis(500));
        typing.write_all(b"exit 6\n").unwrap();
        running.join().unwrap()
    });
    let text = out.text();
    assert_eq!(code.unwrap(), 6, "{text:?}");
    for want in ["40 100", "marker-42 dumb", "exit 6"] {
        assert!(text.contains(want), "{want:?} not in {text:?}");
    }
    // winch before a pty and a pty of zero size are refused.
    let ch = m.open("session", Vec::new(), WAIT).unwrap();
    let winch = Body::Winch(Winch {
        cols: 1,
        rows: 1,
        ..Winch::default()
    });
    assert!(
        !ch.request("winch", channel::encode_request(&winch), WAIT)
            .unwrap()
            .0
    );
    let zero = Body::Pty(Pty {
        term: "dumb".into(),
        ..Pty::default()
    });
    assert!(
        !ch.request("pty", channel::encode_request(&zero), WAIT)
            .unwrap()
            .0
    );
}

macro_rules! sessions {
    ($module:ident, $factory:path) => {
        mod $module {
            use super::*;
            #[test]
            fn exec_stdout_stderr_exit() {
                super::exec_stdout_stderr_exit($factory);
            }
            #[test]
            fn stdin_round_trip_and_half_close() {
                super::stdin_round_trip_and_half_close($factory);
            }
            #[test]
            fn env_allowlist() {
                super::env_allowlist($factory);
            }
            #[test]
            fn exit_signal() {
                super::exit_signal($factory);
            }
            #[test]
            fn shell_without_pty() {
                super::shell_without_pty($factory);
            }
            #[test]
            fn refused() {
                super::refused($factory);
            }
            #[test]
            fn client_close_hangs_up_child() {
                super::client_close_hangs_up_child($factory);
            }
            #[test]
            fn background_child_does_not_hold_exit() {
                super::background_child_does_not_hold_exit($factory);
            }
            #[test]
            fn hangup_reaches_process_group() {
                super::hangup_reaches_process_group($factory, false);
            }
            #[test]
            fn pty_hangup_reaches_process_group() {
                super::hangup_reaches_process_group($factory, true);
            }
            #[test]
            fn run_cancelled() {
                super::run_cancelled($factory);
            }
            #[test]
            fn pty_shell() {
                super::pty_shell($factory);
            }
        }
    };
}

sessions!(inband, common::inband_pair);
sessions!(native, common::native_pair);
#[cfg(feature = "pigeonhole")]
sessions!(pigeonhole, common::pigeonhole::pigeonhole_pair);

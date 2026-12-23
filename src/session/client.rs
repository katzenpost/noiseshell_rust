//! The client side of a session: open a `session` channel, send env, pty
//! and exec or shell, connect the standard streams, and wait for the exit
//! status with a [`sessionfsm::Client`].

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use super::{Error, REQUEST_TIMEOUT, exit_code, predict};
use crate::cancel::Cancel;
use crate::channel::{self, Body, Env, Exec, Pty, Shell, Winch};
use crate::frame::MAX_PAYLOAD;
use crate::log::Logger;
use crate::mux::{self, Channel, Mux, Pinger};
use crate::predict::{Mode, Terminal};
use crate::sessionfsm::{self, EffectKind, Event, EventKind, Exit};

/// What the client asks of the remote session.
#[derive(Default)]
pub struct Request {
    /// The exec string; empty asks for the login shell.
    pub command: String,
    /// Sent as env requests before exec; refusals are logged at debug
    /// level and otherwise ignored, as ssh does.
    pub env: Vec<Env>,
    /// Requested before exec or shell; a refusal is an error. With a pty
    /// all output arrives as data and stderr is unused.
    pub pty: Option<Pty>,
    /// Terminal size changes to forward as winch requests.
    pub resize: Option<Receiver<Winch>>,
    /// With a pty, turns on predictive local echo (phase 5b): the pty
    /// request asks for `echo_ack` markers unless the mode is
    /// [`Mode::Never`], and stdout gets the server's output with the
    /// predictions drawn over it. `None` passes output through untouched;
    /// any mode, `Never` included, also runs the heartbeat: the "last
    /// contact" banner and `roam`.
    pub predict: Option<Mode>,
    /// Moves the connection to a new local socket (QUIC migration); a
    /// predicting session calls it when the server has been silent for
    /// [`PORT_HOP_INTERVAL`](super::PORT_HOP_INTERVAL).
    pub roam: Option<Roam>,
    /// When set, follows "Last contact N seconds ago" on the banner: what
    /// a session whose connection cannot roam tells the user about getting
    /// back.
    pub late_note: String,
    /// The silence after which, and the interval at which, the heartbeat
    /// calls `roam`; none is
    /// [`PORT_HOP_INTERVAL`](super::PORT_HOP_INTERVAL) (tests shorten it).
    pub port_hop: Option<Duration>,
}

/// Moves a connection to a fresh local socket within the timeout (phase
/// 5c).
pub type Roam = Arc<dyn Fn(Duration) -> std::io::Result<()> + Send + Sync>;

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("env", &self.env.len())
            .field("pty", &self.pty.is_some())
            .field("predict", &self.predict)
            .field("roam", &self.roam.is_some())
            .field("late_note", &self.late_note)
            .finish_non_exhaustive()
    }
}

/// The streams [`run`] connects to the channel. Without stdin the channel
/// gets `eof` at once.
pub struct Stdio {
    /// Copied to the channel; its end is `eof`.
    pub stdin: Option<Box<dyn Read + Send>>,
    /// Receives channel data.
    pub stdout: Box<dyn Write + Send>,
    /// Receives extended data.
    pub stderr: Box<dyn Write + Send>,
}

enum Ev {
    Request(mux::Request),
    PeerClosed,
    Drained,
    Cancelled,
}

/// Runs the request on `mux` and returns the remote exit code: the
/// `exit_status`, or 128 plus the signal number for `exit_signal`.
///
/// If `cancel` fires while the command runs, the channel is closed and
/// [`Error::Cancelled`] returned at once. A thread copying stdin that is
/// blocked in a read stays until that read returns; its next write fails
/// and it ends.
///
/// # Errors
///
/// [`Error::Refused`], [`Error::NoExitStatus`] (the channel ended without
/// an exit status: exit code 255), [`Error::Cancelled`] and the channel's
/// errors.
pub fn run(
    mux: &Mux,
    request: Request,
    stdio: Stdio,
    cancel: &Cancel,
    log: &Logger,
) -> Result<i32, Error> {
    let channel = Arc::new(mux.open(channel::TYPE_SESSION, Vec::new(), REQUEST_TIMEOUT)?);
    let result = run_on(&channel, mux.pinger(), request, stdio, cancel, log);
    let _ = channel.close();
    result
}

fn ask(channel: &Channel, body: &Body) -> Result<bool, Error> {
    let (ok, _) = channel.request(
        body.request_kind(),
        channel::encode_request(body),
        REQUEST_TIMEOUT,
    )?;
    Ok(ok)
}

fn run_on(
    channel: &Arc<Channel>,
    pinger: Pinger,
    mut request: Request,
    stdio: Stdio,
    cancel: &Cancel,
    log: &Logger,
) -> Result<i32, Error> {
    for env in std::mem::take(&mut request.env) {
        let name = env.name.clone();
        if !ask(channel, &Body::Env(env))? {
            log.debug("env refused by server", &[("name", &name)]);
        }
    }
    let Stdio {
        stdin,
        stdout,
        mut stderr,
    } = stdio;
    let mut mode = request.predict.filter(|_| request.pty.is_some());
    let mut size = None;
    if let Some(mut pty) = request.pty.take() {
        pty.echo_ack = mode.is_some_and(|m| m != Mode::Never);
        size = Some((pty.cols as usize, pty.rows as usize));
        let mut ok = ask(channel, &Body::Pty(pty.clone()))?;
        if !ok && pty.echo_ack {
            // A server from before phase 5 refuses the unknown key: ask
            // again without it, and predict nothing.
            log.debug("server refused echo_ack; predicting nothing", &[]);
            pty.echo_ack = false;
            mode = Some(Mode::Never);
            ok = ask(channel, &Body::Pty(pty))?;
        }
        if !ok {
            return Err(Error::Refused(channel::REQUEST_PTY.to_string()));
        }
    }
    let (terminal, mut stdout) = match (size, mode) {
        (Some((cols, rows)), Some(mode)) => {
            let t = Terminal::new(stdout, cols, rows, mode);
            t.set_late_note(&request.late_note);
            (Some(Arc::new(t)), None)
        }
        _ => (None, Some(stdout)),
    };
    let body = if request.command.is_empty() {
        Body::Shell(Shell)
    } else {
        Body::Exec(Exec {
            command: request.command,
        })
    };
    if !ask(channel, &body)? {
        return Err(Error::Refused(body.request_kind().to_string()));
    }

    let (events, queue) = mpsc::channel();
    let out = {
        let channel = Arc::clone(channel);
        let terminal = terminal.clone();
        thread::spawn(move || {
            if let Some(terminal) = terminal {
                predict::copy_predicted(&terminal, &channel);
                return;
            }
            let Some(stdout) = stdout.as_mut() else {
                return;
            };
            let mut buf = vec![0u8; MAX_PAYLOAD];
            while let Ok(n @ 1..) = channel.receive(&mut buf) {
                if stdout
                    .write_all(&buf[..n])
                    .and_then(|()| stdout.flush())
                    .is_err()
                {
                    break;
                }
            }
        })
    };
    let err = {
        let channel = Arc::clone(channel);
        thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PAYLOAD];
            while let Ok(n @ 1..) = channel.stderr().receive(&mut buf) {
                if stderr
                    .write_all(&buf[..n])
                    .and_then(|()| stderr.flush())
                    .is_err()
                {
                    break;
                }
            }
        })
    };
    {
        let events = events.clone();
        thread::spawn(move || {
            let _ = out.join();
            let _ = err.join();
            let _ = events.send(Ev::Drained);
        });
    }
    match stdin {
        Some(mut input) => {
            let channel = Arc::clone(channel);
            let terminal = terminal.clone();
            thread::spawn(move || {
                // Local end of input is eof on the channel; the other
                // direction stays open.
                if let Some(terminal) = terminal {
                    if predict::copy_input(&terminal, &channel, &mut input) {
                        let _ = channel.close_write();
                    }
                    return;
                }
                let mut buf = vec![0u8; MAX_PAYLOAD];
                loop {
                    match input.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if (&*channel).write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = channel.close_write();
            });
        }
        None => {
            let _ = channel.close_write();
        }
    }
    if let Some(resize) = request.resize {
        let channel = Arc::clone(channel);
        let terminal = terminal.clone();
        thread::spawn(move || {
            for winch in resize {
                if let Some(terminal) = &terminal {
                    let _ = terminal.resize(winch.cols as usize, winch.rows as usize);
                }
                if ask(&channel, &Body::Winch(winch)).is_err() {
                    return;
                }
            }
        });
    }
    {
        let events = events.clone();
        let channel = Arc::clone(channel);
        thread::spawn(move || {
            while let Some(r) = channel.next_request() {
                if events.send(Ev::Request(r)).is_err() {
                    return;
                }
            }
            let _ = events.send(Ev::PeerClosed);
        });
    }
    let _registration = cancel.on_cancel(move || {
        let _ = events.send(Ev::Cancelled);
    });
    let heartbeat = terminal.as_ref().map(|t| {
        let hop = request.port_hop.unwrap_or(predict::PORT_HOP_INTERVAL);
        predict::heartbeat(
            pinger,
            Arc::clone(t),
            request.roam.clone(),
            hop,
            log.clone(),
        )
    });
    let result = wait(channel, &queue, log);
    drop(heartbeat);
    if let Some(terminal) = terminal {
        let _ = terminal.restore();
    }
    result
}

/// Steps the client machine on the channel's requests, its close and the
/// end of its output, and returns the exit code once the channel has
/// closed and every byte of output was read.
fn wait(channel: &Channel, queue: &Receiver<Ev>, log: &Logger) -> Result<i32, Error> {
    let mut client = sessionfsm::Client::default();
    loop {
        let mut current = None;
        let event = match queue.recv() {
            Err(_) | Ok(Ev::PeerClosed) => Event::new(EventKind::PeerClosed),
            Ok(Ev::Drained) => Event::new(EventKind::OutputDrained),
            Ok(Ev::Cancelled) => Event::new(EventKind::Cancelled),
            Ok(Ev::Request(r)) => {
                let exit = match channel::decode_request(r.kind(), r.params()) {
                    Ok(Body::ExitStatus(s)) => Exit {
                        status: s.status,
                        ..Exit::default()
                    },
                    Ok(Body::ExitSignal(s)) => {
                        log.debug(
                            "remote command died from signal",
                            &[("signal", &s.signal), ("core", &s.core_dumped)],
                        );
                        Exit {
                            status: 0,
                            signal: s.signal,
                            core_dumped: s.core_dumped,
                        }
                    }
                    _ => {
                        let _ = r.reply(false, Vec::new());
                        continue;
                    }
                };
                current = Some(r);
                Event {
                    exit,
                    ..Event::new(EventKind::ExitReported)
                }
            }
        };
        let (next, effects) = client.step(&event);
        client = next;
        for effect in effects {
            match effect.kind {
                EffectKind::Reply => {
                    if let Some(r) = current.take() {
                        let _ = r.reply(effect.ok, Vec::new());
                    }
                }
                EffectKind::CloseChannel => {
                    // Readers see end of stream, the stdin copier's next
                    // write fails.
                    let _ = channel.close();
                }
                EffectKind::Return => {
                    if event.kind == EventKind::Cancelled {
                        return Err(Error::Cancelled);
                    }
                    if !effect.ok {
                        return Err(Error::NoExitStatus);
                    }
                    return Ok(exit_code(&effect.exit));
                }
                _ => {}
            }
        }
    }
}

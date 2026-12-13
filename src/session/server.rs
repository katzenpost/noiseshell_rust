//! The server side of a session: one loop owns the lifecycle
//! ([`sessionfsm::Server`]); requests, process events and timers arrive
//! on one queue, and the loop executes the machine's effects in order.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{Pid, Signal, kill_process_group};

use super::echo::EchoAcker;
use super::spawn::{self, OnPty, Piped};
use super::{
    DEFAULT_PATH, DEFAULT_SHELL, Error, HANGUP_GRACE, OUTPUT_DRAIN_GRACE, OUTPUT_IDLE,
    SHELL_COMMAND_FLAG, signal_name, signal_number,
};
use crate::cancel::Cancel;
use crate::channel::{self, Body, Pty};
use crate::frame::MAX_PAYLOAD;
use crate::log::Logger;
use crate::mux::{Channel, Incoming, Request};
use crate::sessionfsm::{self, EffectKind, Event, EventKind, Exit, Phase};
use crate::term::{self, ENV_TERM};

/// How often a drain thread looks at its stop flag while output is quiet.
const POLL_TICK: Duration = Duration::from_millis(250);

/// How the server runs sessions.
#[derive(Clone)]
pub struct ServerOptions {
    /// The account sessions run as (this phase: the server's own); it
    /// fills `USER` and `LOGNAME`.
    pub user: String,
    /// Fills `HOME` and is the working directory; empty uses `$HOME`.
    pub home: String,
    /// Runs commands and is the login shell; empty uses `$SHELL`, then
    /// [`DEFAULT_SHELL`].
    pub shell: String,
    /// Whether an env request for a name is honoured.
    pub accept_env: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// Debug lines.
    pub log: Logger,
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerOptions")
            .field("user", &self.user)
            .field("home", &self.home)
            .field("shell", &self.shell)
            .finish_non_exhaustive()
    }
}

/// Accepts a session channel and runs it to completion; `cancel` is the
/// server shutting down.
///
/// # Errors
///
/// Returns [`Error::Mux`] if the channel cannot be accepted, and
/// [`Error::Cancelled`] when `cancel` ended the session.
pub fn serve(incoming: Incoming, opts: &ServerOptions, cancel: &Cancel) -> Result<(), Error> {
    let channel = Arc::new(incoming.accept()?);
    let (events, queue) = mpsc::channel();
    let mut server = Server {
        channel: Arc::clone(&channel),
        opts: opts.clone(),
        events: events.clone(),
        env: Vec::new(),
        pty: None,
        master: None,
        st: sessionfsm::Server::default(),
        command: String::new(),
        current: None,
        pid: None,
        begin_io: None,
        hangup_at: None,
        drain_at: None,
        closing: Arc::new(AtomicBool::new(false)),
        stop: Arc::new(AtomicBool::new(false)),
        tasks: Vec::new(),
    };
    let pump = {
        let events = events.clone();
        let channel = Arc::clone(&channel);
        thread::spawn(move || {
            while let Some(request) = channel.next_request() {
                if events.send(Ev::Request(request)).is_err() {
                    return;
                }
            }
            let _ = events.send(Ev::PeerClosed);
        })
    };
    let _registration = cancel.on_cancel(move || {
        let _ = events.send(Ev::Cancelled);
    });
    let result = server.run(&queue);
    server.cleanup();
    let _ = pump.join();
    result
}

enum Ev {
    Request(Request),
    PeerClosed,
    Fsm(Event),
    Cancelled,
}

type BeginIo = Box<dyn FnOnce(&mut Server) + Send>;

struct Server {
    channel: Arc<Channel>,
    opts: ServerOptions,
    events: Sender<Ev>,
    env: Vec<(String, String)>,
    /// The pty request, before start.
    pty: Option<Pty>,
    /// The pty master once started.
    master: Option<File>,
    st: sessionfsm::Server,
    /// The exec string; empty for the shell.
    command: String,
    /// The request a Reply effect answers.
    current: Option<Request>,
    /// The command's pid, which is also its process group.
    pid: Option<u32>,
    /// Starts the copying once the start was answered.
    begin_io: Option<BeginIo>,
    hangup_at: Option<Instant>,
    drain_at: Option<Instant>,
    /// Read output only until it pauses (CloseOutput).
    closing: Arc<AtomicBool>,
    /// Stop reading output now (cleanup).
    stop: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Server {
    fn run(&mut self, queue: &Receiver<Ev>) -> Result<(), Error> {
        let mut cancelled = false;
        while self.st.phase != Phase::Done {
            let deadline = [self.hangup_at, self.drain_at].into_iter().flatten().min();
            let ev = match deadline {
                None => queue.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(at) => queue.recv_timeout(at.saturating_duration_since(Instant::now())),
            };
            match ev {
                Ok(Ev::Request(request)) => self.handle(request),
                Ok(Ev::PeerClosed) => self.step(&Event::new(EventKind::PeerClosed)),
                Ok(Ev::Fsm(e)) => self.step(&e),
                Ok(Ev::Cancelled) => {
                    cancelled = true;
                    self.step(&Event::new(EventKind::Cancelled));
                }
                Err(RecvTimeoutError::Timeout) => {
                    let now = Instant::now();
                    if self.hangup_at.is_some_and(|t| t <= now) {
                        self.hangup_at = None;
                        self.step(&Event::new(EventKind::HangupTimeout));
                    }
                    if self.drain_at.is_some_and(|t| t <= now) {
                        self.drain_at = None;
                        self.step(&Event::new(EventKind::DrainTimeout));
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if cancelled {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    /// Closes the channel, stops the output readers and waits for every
    /// thread the command needed.
    fn cleanup(&mut self) {
        let _ = self.channel.close();
        self.stop.store(true, Ordering::Release);
        for task in self.tasks.drain(..) {
            let _ = task.join();
        }
    }

    /// Feeds the machine one event and executes its effects in order.
    fn step(&mut self, e: &Event) {
        let (st, effects) = self.st.step(e);
        self.st = st;
        for effect in effects {
            match effect.kind {
                EffectKind::StartProcess => match self.start() {
                    Ok(()) => {
                        self.step(&Event::new(EventKind::ProcessStarted));
                        if let Some(begin) = self.begin_io.take() {
                            begin(self);
                        }
                    }
                    Err(err) => {
                        self.opts.log.warn("start failed", &[("err", &err)]);
                        self.step(&Event::new(EventKind::StartFailed));
                    }
                },
                EffectKind::Reply => self.reply(effect.ok),
                EffectKind::SendSignal => {
                    let sent = self.signal(&effect.signal);
                    if effect.ok {
                        self.reply(sent.is_ok());
                    }
                }
                EffectKind::StartTimer => self.hangup_at = Some(Instant::now() + HANGUP_GRACE),
                EffectKind::CloseWrite => {
                    let _ = self.channel.close_write();
                }
                EffectKind::ReportExit => self.report_exit(&effect.exit),
                EffectKind::CloseChannel => {
                    let _ = self.channel.close();
                }
                EffectKind::StartDrainTimer => {
                    self.drain_at = Some(Instant::now() + OUTPUT_DRAIN_GRACE);
                }
                EffectKind::CloseOutput => self.closing.store(true, Ordering::Release),
                EffectKind::Return => {}
            }
        }
    }

    fn reply(&mut self, ok: bool) {
        if let Some(request) = self.current.take() {
            let _ = request.reply(ok, Vec::new());
        }
    }

    /// Delivers a signal named without `SIG` to the command's process
    /// group, so its descendants get it too.
    fn signal(&self, name: &str) -> io::Result<()> {
        let pid = self
            .pid
            .and_then(|p| i32::try_from(p).ok())
            .and_then(Pid::from_raw)
            .ok_or_else(|| io::Error::other("session: no process"))?;
        let signal = signal_number(name)
            .and_then(Signal::from_named_raw)
            .ok_or_else(|| io::Error::other(format!("session: unknown signal {name:?}")))?;
        kill_process_group(pid, signal)?;
        Ok(())
    }

    /// Answers one request; exec, shell and signal go through the machine.
    fn handle(&mut self, request: Request) {
        let body = match channel::decode_request(request.kind(), request.params()) {
            Ok(body) => body,
            Err(e) => {
                self.opts.log.debug(
                    "bad request",
                    &[("kind", &request.kind().to_string()), ("err", &e)],
                );
                let _ = request.reply(false, Vec::new());
                return;
            }
        };
        match body {
            Body::Env(env) => {
                let ok = (self.opts.accept_env)(&env.name) && !env.name.contains('=');
                if ok {
                    self.env.push((env.name, env.value));
                } else {
                    self.opts.log.debug("env refused", &[("name", &env.name)]);
                }
                let _ = request.reply(ok, Vec::new());
            }
            Body::Exec(exec) => {
                self.current = Some(request);
                if self.st.phase == Phase::Setup {
                    self.command = exec.command;
                }
                self.step(&Event::new(EventKind::StartRequested));
            }
            Body::Shell(_) => {
                self.current = Some(request);
                if self.st.phase == Phase::Setup {
                    self.command.clear();
                }
                self.step(&Event::new(EventKind::StartRequested));
            }
            Body::Signal(signal) => {
                self.current = Some(request);
                self.step(&Event {
                    signal: signal.name,
                    ..Event::new(EventKind::SignalRequested)
                });
            }
            Body::Pty(pty) => {
                let ok = self.st.phase == Phase::Setup
                    && self.pty.is_none()
                    && pty.cols != 0
                    && pty.rows != 0;
                if ok {
                    self.pty = Some(pty);
                }
                let _ = request.reply(ok, Vec::new());
            }
            Body::Winch(w) => {
                let ok = w.cols != 0
                    && w.rows != 0
                    && self.master.as_ref().is_some_and(|m| {
                        term::set_size(
                            m,
                            term::Size {
                                cols: w.cols,
                                rows: w.rows,
                                x_pixels: w.x_pixels,
                                y_pixels: w.y_pixels,
                            },
                        )
                        .is_ok()
                    });
                let _ = request.reply(ok, Vec::new());
            }
            // Subsystems are not defined in v1; exit_status and
            // exit_signal only travel server to client.
            Body::Subsystem(_) | Body::ExitStatus(_) | Body::ExitSignal(_) => {
                let _ = request.reply(false, Vec::new());
            }
        }
        self.reply(false); // a request the machine left unanswered
    }

    fn shell(&self) -> String {
        if !self.opts.shell.is_empty() {
            return self.opts.shell.clone();
        }
        std::env::var("SHELL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SHELL.to_string())
    }

    fn home(&self) -> String {
        if !self.opts.home.is_empty() {
            return self.opts.home.clone();
        }
        std::env::var("HOME").unwrap_or_default()
    }

    /// The child's environment: a fixed base, `TERM` for a pty, then the
    /// accepted env requests.
    fn child_env(&self) -> Vec<(String, String)> {
        let path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_PATH.to_string());
        let mut env = vec![
            ("HOME".to_string(), self.home()),
            ("USER".to_string(), self.opts.user.clone()),
            ("LOGNAME".to_string(), self.opts.user.clone()),
            ("SHELL".to_string(), self.shell()),
            ("PATH".to_string(), path),
        ];
        if let Some(pty) = &self.pty {
            env.push((ENV_TERM.to_string(), pty.term.clone()));
        }
        env.extend(self.env.iter().cloned());
        env
    }

    /// Starts the command (the shell when the command is empty). Process
    /// exit and output end arrive as events; the copying starts with
    /// `begin_io`, after the start was answered, so the reply precedes any
    /// output.
    fn start(&mut self) -> io::Result<()> {
        let mut cmd = Command::new(self.shell());
        if !self.command.is_empty() {
            cmd.arg(SHELL_COMMAND_FLAG).arg(&self.command);
        }
        cmd.env_clear().envs(self.child_env());
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            cmd.current_dir(home);
        }
        if let Some(pty) = self.pty.clone() {
            return self.start_pty(cmd, &pty);
        }
        let Piped {
            child,
            stdin,
            stdout,
            stderr,
        } = spawn::piped(cmd)?;
        self.opts.log.debug(
            "started",
            &[("command", &self.command), ("pid", &child.id())],
        );
        self.pid = Some(child.id());
        self.watch(child);
        self.begin_io = Some(Box::new(move |s: &mut Server| {
            let out = s.drain_task(stdout, false);
            let err = s.drain_task(stderr, true);
            let events = s.events.clone();
            s.tasks.push(thread::spawn(move || {
                let _ = out.join();
                let _ = err.join();
                let _ = events.send(Ev::Fsm(Event::new(EventKind::OutputDrained)));
            }));
            let channel = Arc::clone(&s.channel);
            s.tasks.push(thread::spawn(move || {
                // Client data to the command; eof closes its stdin.
                let mut stdin = stdin;
                copy_from_channel(&channel, &mut stdin);
            }));
        }));
        Ok(())
    }

    /// Runs the command as the session leader of a new pseudo-terminal of
    /// the requested size and modes; its output and input both travel as
    /// channel data.
    fn start_pty(&mut self, cmd: Command, pty: &Pty) -> io::Result<()> {
        let (master, slave) = spawn::open_pty()?;
        term::set_size(
            &master,
            term::Size {
                cols: pty.cols,
                rows: pty.rows,
                x_pixels: pty.x_pixels,
                y_pixels: pty.y_pixels,
            },
        )?;
        if !pty.modes.is_empty()
            && let Err(e) = term::apply_modes(&slave, &pty.modes)
        {
            self.opts.log.debug("terminal modes", &[("err", &e)]);
        }
        let reader = master.try_clone()?;
        let mut writer = master.try_clone()?;
        let OnPty { child, master } = spawn::on_pty(cmd, master, slave)?;
        self.opts.log.debug(
            "started on pty",
            &[
                ("command", &self.command),
                ("pid", &child.id()),
                ("term", &pty.term),
            ],
        );
        self.pid = Some(child.id());
        self.master = Some(master);
        self.watch(child);
        let echo_ack = pty.echo_ack;
        self.begin_io = Some(Box::new(move |s: &mut Server| {
            let acker = echo_ack.then(|| Arc::new(EchoAcker::new(Arc::clone(&s.channel))));
            let out = match &acker {
                Some(acker) => {
                    // The pty copying with echo_ack markers (phase 5b).
                    let a = Arc::clone(acker);
                    s.tasks
                        .push(thread::spawn(move || a.copy_input(&mut writer)));
                    let a = Arc::clone(acker);
                    s.tasks.push(thread::spawn(move || a.run()));
                    s.drain_task_with(reader, false, Some(Arc::clone(acker)))
                }
                None => {
                    let channel = Arc::clone(&s.channel);
                    s.tasks.push(thread::spawn(move || {
                        // Client data to the terminal; eof has no effect on it.
                        copy_from_channel(&channel, &mut writer);
                    }));
                    s.drain_task(reader, false)
                }
            };
            let events = s.events.clone();
            s.tasks.push(thread::spawn(move || {
                let _ = out.join();
                let _ = events.send(Ev::Fsm(Event::new(EventKind::OutputDrained)));
            }));
        }));
        Ok(())
    }

    /// Reports the command's exit as an event.
    fn watch(&mut self, mut child: Child) {
        let events = self.events.clone();
        self.tasks.push(thread::spawn(move || {
            let exit = child.wait().map_or_else(
                |_| Exit {
                    status: 255,
                    ..Exit::default()
                },
                exit_of,
            );
            let _ = events.send(Ev::Fsm(Event {
                exit,
                ..Event::new(EventKind::ProcessExited)
            }));
        }));
    }

    /// A thread copying the command's output to the channel until end of
    /// file. Once the channel takes no more it keeps reading, so the
    /// command never blocks on a full pipe; after CloseOutput it stops at
    /// the first pause of [`OUTPUT_IDLE`].
    fn drain_task<R: Read + AsFd + Send + 'static>(
        &self,
        reader: R,
        stderr: bool,
    ) -> JoinHandle<()> {
        self.drain_task_with(reader, stderr, None)
    }

    /// As [`Server::drain_task`], writing through the echo acker when
    /// there is one, so output and markers stay in order.
    fn drain_task_with<R: Read + AsFd + Send + 'static>(
        &self,
        reader: R,
        stderr: bool,
        acker: Option<Arc<EchoAcker>>,
    ) -> JoinHandle<()> {
        let channel = Arc::clone(&self.channel);
        let closing = Arc::clone(&self.closing);
        let stop = Arc::clone(&self.stop);
        thread::spawn(move || {
            drain(reader, &channel, stderr, acker.as_deref(), &closing, &stop);
        })
    }

    /// Sends `exit_status` or `exit_signal` and reports `ExitAcked` when
    /// the client answers or the wait ends.
    fn report_exit(&mut self, exit: &Exit) {
        let body = if exit.signal.is_empty() {
            Body::ExitStatus(channel::ExitStatus {
                status: exit.status,
            })
        } else {
            Body::ExitSignal(channel::ExitSignal {
                signal: exit.signal.clone(),
                core_dumped: exit.core_dumped,
                message: String::new(),
            })
        };
        self.opts.log.debug("exited", &[("status", &exit)]);
        let channel = Arc::clone(&self.channel);
        let events = self.events.clone();
        self.tasks.push(thread::spawn(move || {
            let _ = channel.request(
                body.request_kind(),
                channel::encode_request(&body),
                HANGUP_GRACE,
            );
            let _ = events.send(Ev::Fsm(Event::new(EventKind::ExitAcked)));
        }));
    }
}

/// The wire form of how a process ended.
fn exit_of(status: ExitStatus) -> Exit {
    if let Some(signal) = status.signal() {
        return Exit {
            status: 0,
            signal: signal_name(signal),
            core_dumped: status.core_dumped(),
        };
    }
    Exit {
        status: status
            .code()
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(255),
        ..Exit::default()
    }
}

/// Copies channel data into `w` until the channel's end of stream.
fn copy_from_channel(channel: &Channel, w: &mut impl Write) {
    let mut buf = vec![0u8; MAX_PAYLOAD];
    loop {
        match channel.receive(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

fn drain(
    mut reader: impl Read + AsFd,
    channel: &Channel,
    stderr: bool,
    acker: Option<&EchoAcker>,
    closing: &AtomicBool,
    stop: &AtomicBool,
) {
    let mut buf = vec![0u8; MAX_PAYLOAD];
    let mut sink_open = true;
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let idle = closing.load(Ordering::Acquire);
        let wait = if idle { OUTPUT_IDLE } else { POLL_TICK };
        let ready = {
            let mut fds = [PollFd::new(&reader, PollFlags::IN)];
            let timeout = rustix::event::Timespec::try_from(wait).ok();
            match poll(&mut fds, timeout.as_ref()) {
                Ok(n) => n > 0,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
        };
        if !ready {
            if idle {
                return;
            }
            continue;
        }
        let n = match reader.read(&mut buf) {
            Ok(0) | Err(_) => return, // end of file, or EIO on a pty
            Ok(n) => n,
        };
        if sink_open {
            let sent = if let Some(acker) = acker {
                acker.send(&buf[..n])
            } else if stderr {
                channel.stderr().write_all(&buf[..n])
            } else {
                let mut w = channel;
                w.write_all(&buf[..n])
            };
            sink_open = sent.is_ok();
        }
    }
}

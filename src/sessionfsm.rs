//! The lifecycle of one session channel as pure state machines, as
//! noiseshell_go's `sessionfsm` defines it: [`Server`] for the side that
//! runs the command (start, signals, output drained, exit reported, SIGHUP
//! then SIGKILL when the client goes away) and [`Client`] for the side
//! that waits for the exit status.
//!
//! Like [`crate::chanfsm`] they do no I/O: the session code turns process
//! and channel callbacks into [`Event`]s, steps the machine and executes
//! the [`Effect`]s in order.

use std::fmt;

/// How the command ended: a status, or the signal that killed it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exit {
    /// The exit status, for a normal exit.
    pub status: u32,
    /// The signal name without `SIG`; empty for a normal exit.
    pub signal: String,
    /// Whether the signal dumped core.
    pub core_dumped: bool,
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.signal.is_empty() {
            write!(f, "status {}", self.status)
        } else {
            write!(f, "signal {}", self.signal)
        }
    }
}

/// Where the server session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// `env` and `pty` requests may arrive; no command yet.
    #[default]
    Setup,
    /// [`EffectKind::StartProcess`] was emitted; the result is pending.
    Starting,
    /// The command runs, or has exited with output still draining.
    Running,
    /// Output drained and the command exited; `eof` and the exit report
    /// went out and we wait for the client's reply.
    Reporting,
    /// The client is gone while the command runs: SIGHUP went out and
    /// SIGKILL follows after the grace period.
    Hangup,
    /// The channel is closed; the session is over.
    Done,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::Setup => "setup",
            Phase::Starting => "starting",
            Phase::Running => "running",
            Phase::Reporting => "reporting",
            Phase::Hangup => "hangup",
            Phase::Done => "done",
        })
    }
}

/// A normalized event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// An `exec` or `shell` request (server).
    StartRequested,
    /// The command started (server).
    ProcessStarted,
    /// The command could not start (server).
    StartFailed,
    /// A `signal` request, [`Event::signal`] (server).
    SignalRequested,
    /// The command ended, [`Event::exit`] (server).
    ProcessExited,
    /// Server: the command's output reached end of file and every byte
    /// was written to the channel. Client: the channel's data and stderr
    /// were read to the end.
    OutputDrained,
    /// The client answered the exit report, or the wait ended (server).
    ExitAcked,
    /// The channel closed under us (both).
    PeerClosed,
    /// The caller gave up (both).
    Cancelled,
    /// The grace period after SIGHUP is over (server).
    HangupTimeout,
    /// An `exit_status` or `exit_signal` request, [`Event::exit`]
    /// (client).
    ExitReported,
    /// The output drain grace after the exit is over (server).
    DrainTimeout,
}

impl EventKind {
    /// Every event kind, for exhaustive tests.
    pub const ALL: [EventKind; 12] = [
        EventKind::StartRequested,
        EventKind::ProcessStarted,
        EventKind::StartFailed,
        EventKind::SignalRequested,
        EventKind::ProcessExited,
        EventKind::OutputDrained,
        EventKind::ExitAcked,
        EventKind::PeerClosed,
        EventKind::Cancelled,
        EventKind::HangupTimeout,
        EventKind::ExitReported,
        EventKind::DrainTimeout,
    ];
}

/// One normalized input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// What happened.
    pub kind: EventKind,
    /// The signal of [`EventKind::SignalRequested`].
    pub signal: String,
    /// The exit of [`EventKind::ProcessExited`] and
    /// [`EventKind::ExitReported`].
    pub exit: Exit,
}

impl Event {
    /// An event of `kind` without a signal or exit.
    #[must_use]
    pub fn new(kind: EventKind) -> Event {
        Event {
            kind,
            signal: String::new(),
            exit: Exit::default(),
        }
    }
}

/// What the session code must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectKind {
    /// Start the command; report `ProcessStarted` or `StartFailed`.
    StartProcess,
    /// Answer the request being handled with [`Effect::ok`].
    Reply,
    /// Signal the command with [`Effect::signal`]; if [`Effect::ok`],
    /// answer the request being handled with the outcome.
    SendSignal,
    /// Report `HangupTimeout` after the hangup grace period.
    StartTimer,
    /// Send `eof` on the channel: all output is through.
    CloseWrite,
    /// Send `exit_status` or `exit_signal` for [`Effect::exit`] and report
    /// `ExitAcked` when it is answered or abandoned.
    ReportExit,
    /// Close the channel.
    CloseChannel,
    /// The session is over (client: with [`Effect::exit`] if
    /// [`Effect::ok`], else without an exit status).
    Return,
    /// Report `DrainTimeout` after the output drain grace: the command
    /// exited but a descendant may hold its output open.
    StartDrainTimer,
    /// Stop waiting for the output to end: take what is buffered and what
    /// keeps arriving without a pause, then treat the output as ended.
    CloseOutput,
}

/// One output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    /// What to do.
    pub kind: EffectKind,
    /// The reply value, or whether a signal is answered, or whether a
    /// client return carries an exit.
    pub ok: bool,
    /// The signal to send.
    pub signal: String,
    /// The exit to report or return.
    pub exit: Exit,
}

impl Effect {
    fn new(kind: EffectKind) -> Effect {
        Effect {
            kind,
            ok: false,
            signal: String::new(),
            exit: Exit::default(),
        }
    }

    fn reply(ok: bool) -> Effect {
        Effect {
            ok,
            ..Effect::new(EffectKind::Reply)
        }
    }

    fn send_signal(signal: &str, reply: bool) -> Effect {
        Effect {
            ok: reply,
            signal: signal.to_string(),
            ..Effect::new(EffectKind::SendSignal)
        }
    }
}

impl fmt::Display for Effect {
    /// Compact, as Go's tests render it: `signal(HUP)`, `report(status 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.kind {
            EffectKind::StartProcess => "start",
            EffectKind::Reply => "reply",
            EffectKind::SendSignal => "signal",
            EffectKind::StartTimer => "timer",
            EffectKind::CloseWrite => "closewrite",
            EffectKind::ReportExit => "report",
            EffectKind::CloseChannel => "close",
            EffectKind::Return => "return",
            EffectKind::StartDrainTimer => "draintimer",
            EffectKind::CloseOutput => "closeoutput",
        };
        match self.kind {
            EffectKind::Reply => write!(f, "{name}({})", self.ok),
            EffectKind::SendSignal if self.ok => write!(f, "{name}({},reply)", self.signal),
            EffectKind::SendSignal => write!(f, "{name}({})", self.signal),
            EffectKind::ReportExit => write!(f, "{name}({})", self.exit),
            EffectKind::Return if self.ok => write!(f, "{name}({})", self.exit),
            _ => f.write_str(name),
        }
    }
}

/// The signal sent when the client goes away while the command runs.
pub const SIGNAL_HANGUP: &str = "HUP";
/// The signal that follows after the grace period.
pub const SIGNAL_KILL: &str = "KILL";

/// The lifecycle of the session's command. The default is Setup;
/// [`Server::step`] never changes its receiver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Server {
    /// The phase.
    pub phase: Phase,
    /// The command has exited.
    pub exited: bool,
    /// Its output has drained.
    pub drained: bool,
    /// How it exited.
    pub exit: Exit,
    /// SIGKILL followed the hangup.
    pub kill_sent: bool,
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.phase)?;
        if self.exited {
            write!(f, " exited({})", self.exit)?;
        }
        if self.drained {
            f.write_str(" drained")?;
        }
        if self.kill_sent {
            f.write_str(" killed")?;
        }
        Ok(())
    }
}

impl Server {
    /// Applies one event; returns the next state and the effects.
    #[must_use]
    pub fn step(&self, e: &Event) -> (Server, Vec<Effect>) {
        let mut s = self.clone();
        let effects = s.apply(e);
        (s, effects)
    }

    fn close_done(&mut self) -> Vec<Effect> {
        self.phase = Phase::Done;
        vec![
            Effect::new(EffectKind::CloseChannel),
            Effect::new(EffectKind::Return),
        ]
    }

    fn apply(&mut self, e: &Event) -> Vec<Effect> {
        if self.phase == Phase::Done {
            if matches!(
                e.kind,
                EventKind::StartRequested | EventKind::SignalRequested
            ) {
                return vec![Effect::reply(false)];
            }
            return Vec::new();
        }
        match e.kind {
            EventKind::StartRequested => {
                if self.phase != Phase::Setup {
                    return vec![Effect::reply(false)];
                }
                self.phase = Phase::Starting;
                vec![Effect::new(EffectKind::StartProcess)]
            }
            EventKind::ProcessStarted => {
                if self.phase != Phase::Starting {
                    return Vec::new();
                }
                self.phase = Phase::Running;
                vec![Effect::reply(true)]
            }
            EventKind::StartFailed => {
                if self.phase != Phase::Starting {
                    return Vec::new();
                }
                self.phase = Phase::Setup;
                vec![Effect::reply(false)]
            }
            EventKind::SignalRequested => {
                if self.phase != Phase::Running || self.exited {
                    return vec![Effect::reply(false)];
                }
                vec![Effect::send_signal(&e.signal, true)]
            }
            EventKind::ProcessExited => {
                if self.exited || !matches!(self.phase, Phase::Running | Phase::Hangup) {
                    return Vec::new();
                }
                self.exited = true;
                self.exit = e.exit.clone();
                if self.phase == Phase::Running && !self.drained {
                    return vec![Effect::new(EffectKind::StartDrainTimer)];
                }
                self.settle()
            }
            EventKind::DrainTimeout => {
                if self.phase != Phase::Running || !self.exited || self.drained {
                    return Vec::new();
                }
                vec![Effect::new(EffectKind::CloseOutput)]
            }
            EventKind::OutputDrained => {
                if self.drained || !matches!(self.phase, Phase::Running | Phase::Hangup) {
                    return Vec::new();
                }
                self.drained = true;
                self.settle()
            }
            EventKind::ExitAcked => {
                if self.phase != Phase::Reporting {
                    return Vec::new();
                }
                self.close_done()
            }
            EventKind::PeerClosed | EventKind::Cancelled => match self.phase {
                Phase::Running if self.exited => self.close_done(),
                Phase::Running => {
                    self.phase = Phase::Hangup;
                    vec![
                        Effect::send_signal(SIGNAL_HANGUP, false),
                        Effect::new(EffectKind::StartTimer),
                    ]
                }
                Phase::Hangup => Vec::new(),
                // Setup, Starting (the session code stops what it
                // started), Reporting.
                _ => self.close_done(),
            },
            EventKind::HangupTimeout => {
                if self.phase != Phase::Hangup || self.exited || self.kill_sent {
                    return Vec::new();
                }
                self.kill_sent = true;
                vec![Effect::send_signal(SIGNAL_KILL, false)]
            }
            EventKind::ExitReported => Vec::new(),
        }
    }

    /// Moves on once the command exited and its output drained: `eof`,
    /// then the exit report (Running); or straight to close (Hangup, where
    /// output is not waited for once the command is gone).
    fn settle(&mut self) -> Vec<Effect> {
        if self.phase == Phase::Hangup && self.exited {
            return self.close_done();
        }
        if self.phase == Phase::Running && self.exited && self.drained {
            self.phase = Phase::Reporting;
            return vec![
                Effect::new(EffectKind::CloseWrite),
                Effect {
                    exit: self.exit.clone(),
                    ..Effect::new(EffectKind::ReportExit)
                },
            ];
        }
        Vec::new()
    }
}

/// The waiting side of a session: it returns once the channel closed and
/// the output was read to the end, with the exit status if one came.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Client {
    /// An exit arrived.
    pub got: bool,
    /// The exit that arrived.
    pub exit: Exit,
    /// The output was read to the end.
    pub drained: bool,
    /// The channel closed.
    pub closed: bool,
    /// [`EffectKind::Return`] was emitted.
    pub done: bool,
}

impl Client {
    /// Applies one event; returns the next state and the effects.
    #[must_use]
    pub fn step(&self, e: &Event) -> (Client, Vec<Effect>) {
        let mut c = self.clone();
        let effects = c.apply(e);
        (c, effects)
    }

    fn returned(&self) -> Effect {
        Effect {
            ok: self.got,
            exit: self.exit.clone(),
            ..Effect::new(EffectKind::Return)
        }
    }

    fn apply(&mut self, e: &Event) -> Vec<Effect> {
        if self.done {
            if e.kind == EventKind::ExitReported {
                return vec![Effect::reply(false)];
            }
            return Vec::new();
        }
        let mut effects = Vec::new();
        match e.kind {
            EventKind::ExitReported => {
                if self.got || self.closed {
                    // One exit per session.
                    return vec![Effect::reply(false)];
                }
                self.got = true;
                self.exit = e.exit.clone();
                effects.push(Effect::reply(true));
            }
            EventKind::OutputDrained => self.drained = true,
            EventKind::PeerClosed => self.closed = true,
            EventKind::Cancelled => {
                // The caller gave up: close the channel and return now.
                self.done = true;
                return vec![Effect::new(EffectKind::CloseChannel), self.returned()];
            }
            _ => return effects,
        }
        if self.drained && self.closed {
            self.done = true;
            effects.push(self.returned());
        }
        effects
    }
}

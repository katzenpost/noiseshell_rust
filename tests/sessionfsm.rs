//! The session state machines against noiseshell_go's `sessionfsm` tests.

use std::collections::HashMap;

use noisesh::sessionfsm::{
    Client, Effect, EffectKind, Event, EventKind, Exit, Phase, SIGNAL_HANGUP, SIGNAL_KILL, Server,
};

fn event(kind: EventKind) -> Event {
    Event {
        kind,
        signal: "INT".into(),
        exit: Exit {
            status: 3,
            ..Exit::default()
        },
    }
}

fn render(state: &dyn std::fmt::Display, effects: &[Effect]) -> String {
    let parts: Vec<String> = effects.iter().map(ToString::to_string).collect();
    format!("{state}|{}", parts.join(" "))
}

fn server(kinds: &[EventKind]) -> Server {
    let mut s = Server::default();
    for &k in kinds {
        s = s.step(&event(k)).0;
    }
    s
}

fn server_matrix() -> Vec<(
    &'static str,
    Vec<EventKind>,
    HashMap<EventKind, &'static str>,
)> {
    use EventKind::*;
    let row = |pairs: &[(EventKind, &'static str)]| pairs.iter().copied().collect();
    vec![
        (
            "setup",
            vec![],
            row(&[
                (StartRequested, "starting|start"),
                (SignalRequested, "setup|reply(false)"),
                (PeerClosed, "done|close return"),
                (Cancelled, "done|close return"),
            ]),
        ),
        (
            "starting",
            vec![StartRequested],
            row(&[
                (StartRequested, "starting|reply(false)"),
                (ProcessStarted, "running|reply(true)"),
                (StartFailed, "setup|reply(false)"),
                (SignalRequested, "starting|reply(false)"),
                (PeerClosed, "done|close return"),
                (Cancelled, "done|close return"),
            ]),
        ),
        (
            "running",
            vec![StartRequested, ProcessStarted],
            row(&[
                (StartRequested, "running|reply(false)"),
                (SignalRequested, "running|signal(INT,reply)"),
                (ProcessExited, "running exited(status 3)|draintimer"),
                (OutputDrained, "running drained|"),
                (PeerClosed, "hangup|signal(HUP) timer"),
                (Cancelled, "hangup|signal(HUP) timer"),
            ]),
        ),
        (
            "running exited",
            vec![StartRequested, ProcessStarted, ProcessExited],
            row(&[
                (StartRequested, "running exited(status 3)|reply(false)"),
                (SignalRequested, "running exited(status 3)|reply(false)"),
                (
                    OutputDrained,
                    "reporting exited(status 3) drained|closewrite report(status 3)",
                ),
                (DrainTimeout, "running exited(status 3)|closeoutput"),
                (PeerClosed, "done exited(status 3)|close return"),
                (Cancelled, "done exited(status 3)|close return"),
            ]),
        ),
        (
            "running drained",
            vec![StartRequested, ProcessStarted, OutputDrained],
            row(&[
                (StartRequested, "running drained|reply(false)"),
                (SignalRequested, "running drained|signal(INT,reply)"),
                (
                    ProcessExited,
                    "reporting exited(status 3) drained|closewrite report(status 3)",
                ),
                (PeerClosed, "hangup drained|signal(HUP) timer"),
                (Cancelled, "hangup drained|signal(HUP) timer"),
            ]),
        ),
        (
            "reporting",
            vec![StartRequested, ProcessStarted, OutputDrained, ProcessExited],
            row(&[
                (
                    StartRequested,
                    "reporting exited(status 3) drained|reply(false)",
                ),
                (
                    SignalRequested,
                    "reporting exited(status 3) drained|reply(false)",
                ),
                (ExitAcked, "done exited(status 3) drained|close return"),
                (PeerClosed, "done exited(status 3) drained|close return"),
                (Cancelled, "done exited(status 3) drained|close return"),
            ]),
        ),
        (
            "hangup",
            vec![StartRequested, ProcessStarted, PeerClosed],
            row(&[
                (StartRequested, "hangup|reply(false)"),
                (SignalRequested, "hangup|reply(false)"),
                (ProcessExited, "done exited(status 3)|close return"),
                (OutputDrained, "hangup drained|"),
                (HangupTimeout, "hangup killed|signal(KILL)"),
            ]),
        ),
        (
            "hangup killed",
            vec![StartRequested, ProcessStarted, PeerClosed, HangupTimeout],
            row(&[
                (StartRequested, "hangup killed|reply(false)"),
                (SignalRequested, "hangup killed|reply(false)"),
                (ProcessExited, "done exited(status 3) killed|close return"),
                (OutputDrained, "hangup drained killed|"),
            ]),
        ),
        (
            "done",
            vec![PeerClosed],
            row(&[
                (StartRequested, "done|reply(false)"),
                (SignalRequested, "done|reply(false)"),
            ]),
        ),
    ]
}

#[test]
fn server_matrix_of_states_and_events() {
    for (name, build, want) in server_matrix() {
        let s0 = server(&build);
        for k in EventKind::ALL {
            let (s1, effects) = s0.step(&event(k));
            let got = render(&s1, &effects);
            let want = want
                .get(&k)
                .map_or_else(|| format!("{s0}|"), |w| (*w).to_string());
            assert_eq!(got, want, "{name} + {k:?}");
        }
    }
}

struct XorShift(u64);

impl XorShift {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// eof comes before the exit report, which comes only after the exit and
/// the drain; nothing follows close; SIGKILL only after SIGHUP and the
/// timer.
#[test]
fn server_invariants_on_random_walks() {
    let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
    for _ in 0..20_000 {
        let mut s = Server::default();
        let (mut exited, mut drained, mut eof, mut reported) = (false, false, false, false);
        let (mut closed, mut hup, mut timer) = (false, false, false);
        for _ in 0..14 {
            let e = event(EventKind::ALL[rng.below(EventKind::ALL.len())]);
            let prev = s.clone();
            let (next, effects) = s.step(&e);
            s = next;
            let live = matches!(prev.phase, Phase::Running | Phase::Hangup);
            match e.kind {
                EventKind::ProcessExited => exited = exited || live,
                EventKind::OutputDrained => drained = drained || live,
                _ => {}
            }
            for f in &effects {
                assert!(
                    !closed || matches!(f.kind, EffectKind::Reply | EffectKind::Return),
                    "{f} after close (from {prev} on {:?})",
                    e.kind
                );
                match f.kind {
                    EffectKind::CloseWrite => {
                        assert!(
                            exited && drained && !eof,
                            "eof early or twice (from {prev})"
                        );
                        eof = true;
                    }
                    EffectKind::ReportExit => {
                        assert!(eof && !reported, "exit report before eof or twice");
                        reported = true;
                    }
                    EffectKind::CloseChannel => closed = true,
                    EffectKind::SendSignal if f.signal == SIGNAL_HANGUP => hup = true,
                    EffectKind::SendSignal if f.signal == SIGNAL_KILL => {
                        assert!(hup && timer, "SIGKILL without SIGHUP and the grace period");
                    }
                    EffectKind::StartTimer => timer = true,
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn client_sequences() {
    use EventKind::*;
    let exit = Event {
        kind: ExitReported,
        signal: String::new(),
        exit: Exit {
            signal: "TERM".into(),
            ..Exit::default()
        },
    };
    let cases: Vec<(&str, Vec<Event>, &str)> = vec![
        (
            "exit, drain, close",
            vec![exit.clone(), event(OutputDrained), event(PeerClosed)],
            "reply(true) return(signal TERM)",
        ),
        (
            "drain, exit, close",
            vec![event(OutputDrained), exit.clone(), event(PeerClosed)],
            "reply(true) return(signal TERM)",
        ),
        (
            "exit, close, drain",
            vec![exit.clone(), event(PeerClosed), event(OutputDrained)],
            "reply(true) return(signal TERM)",
        ),
        (
            "second exit refused",
            vec![
                exit.clone(),
                exit.clone(),
                event(OutputDrained),
                event(PeerClosed),
            ],
            "reply(true) reply(false) return(signal TERM)",
        ),
        (
            "close without exit",
            vec![event(OutputDrained), event(PeerClosed)],
            "return",
        ),
        (
            "exit after done",
            vec![event(OutputDrained), event(PeerClosed), exit.clone()],
            "return reply(false)",
        ),
        (
            "cancelled while waiting",
            vec![event(OutputDrained), event(Cancelled), event(PeerClosed)],
            "close return",
        ),
        (
            "cancelled after the exit",
            vec![exit.clone(), event(Cancelled)],
            "reply(true) close return(signal TERM)",
        ),
        (
            "server events ignored",
            vec![
                event(ProcessExited),
                event(HangupTimeout),
                event(OutputDrained),
                event(PeerClosed),
            ],
            "return",
        ),
    ];
    for (name, events, want) in cases {
        let mut c = Client::default();
        let mut out = Vec::new();
        for e in &events {
            let (next, effects) = c.step(e);
            c = next;
            out.extend(effects.iter().map(ToString::to_string));
        }
        assert_eq!(out.join(" "), want, "{name}");
    }
}

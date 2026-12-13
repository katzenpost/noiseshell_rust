//! The channel state machine against noiseshell_go's `chanfsm` tests: the
//! same matrix of states and events, purity, and the random-walk
//! invariants.

use std::collections::HashMap;

use noisesh::chanfsm::{Effect, EffectKind, Event, EventKind, State};
use noisesh::frame::Kind;
use noisesh::mux::Error;

/// The canonical event of each kind used by the matrix.
fn event(kind: EventKind) -> Event {
    let mut e = Event::new(kind).with_req(1);
    if kind == EventKind::OpenErrReceived {
        e.err = Some(Error::OpenRefused {
            code: 2,
            message: "refused".into(),
        });
    }
    e
}

fn run(events: &[EventKind]) -> State {
    let mut s = State::default();
    for &k in events {
        let (next, effects) = s.step(&event(k));
        for f in &effects {
            assert!(
                !matches!(f.kind, EffectKind::Violation | EffectKind::Reject),
                "building state: {k} gave {f}"
            );
        }
        s = next;
    }
    s
}

fn render(s: &State, effects: &[Effect]) -> String {
    let parts: Vec<String> = effects.iter().map(ToString::to_string).collect();
    format!("{}|{}", s.phase, parts.join(" "))
}

type Row = HashMap<EventKind, &'static str>;

fn row(pairs: &[(EventKind, &'static str)]) -> Row {
    pairs.iter().copied().collect()
}

/// Overrides; "" deletes an entry (making the event illegal).
fn apply(mut m: Row, over: &[(EventKind, &'static str)]) -> Row {
    for &(k, v) in over {
        if v.is_empty() {
            m.remove(&k);
        } else {
            m.insert(k, v);
        }
    }
    m
}

fn open_row(over: &[(EventKind, &'static str)]) -> Row {
    use EventKind::*;
    apply(
        row(&[
            (LocalData, "open|send(data)"),
            (LocalEof, "open|send(eof) wake"),
            (LocalEor, "open|send(eor) wake"),
            (LocalClose, "closing|send(close) closewrite fail"),
            (LocalCancelOpen, "closing|send(close) closewrite fail"),
            (LocalRequest, "open|send(request#1)"),
            (LocalCancelRequest, "open|"),
            (LocalReply, "open|send(reply#1)"),
            (DataReceived, "open|deliver(data)"),
            (EofReceived, "open|wake"),
            (EorReceived, "open|wake"),
            (CreditReceived, "open|deliver(credit)"),
            (CloseReceived, "done|send(close) closewrite fail release"),
            (StreamClosed, "done|send(close) closewrite fail release"),
            (RequestReceived, "open|deliver(request#1)"),
            (MuxClosed, "done|fail release"),
        ]),
        over,
    )
}

fn closing_row(over: &[(EventKind, &'static str)]) -> Row {
    use EventKind::*;
    apply(
        row(&[
            (LocalEof, "closing|"),
            (LocalEor, "closing|"),
            (LocalClose, "closing|"),
            (LocalCancelOpen, "closing|"),
            (LocalCancelRequest, "closing|"),
            (DataReceived, "closing|discard(data)"),
            (EofReceived, "closing|wake"),
            (EorReceived, "closing|wake"),
            (CreditReceived, "closing|"),
            (CloseReceived, "done|release"),
            (StreamClosed, "done|release"),
            (RequestReceived, "closing|"),
            (MuxClosed, "done|release"),
        ]),
        over,
    )
}

fn matrix() -> Vec<(&'static str, Vec<EventKind>, Row)> {
    use EventKind::*;
    vec![
        (
            "idle",
            vec![],
            row(&[
                (LocalOpen, "opening|send(open)"),
                (OpenReceived, "offered|"),
                (MuxClosed, "done|fail release"),
            ]),
        ),
        (
            "opening",
            vec![LocalOpen],
            row(&[
                (LocalCancelOpen, "opening|fail"),
                (OpenOkReceived, "open|opendone(ok)"),
                (
                    OpenErrReceived,
                    "done|opendone(mux: channel open refused (code 2): refused) fail release",
                ),
                (StreamClosed, "done|opendone(mux: closed) fail release"),
                (MuxClosed, "done|opendone(mux: closed) fail release"),
            ]),
        ),
        (
            "opening abandoned",
            vec![LocalOpen, LocalCancelOpen],
            row(&[
                (LocalCancelOpen, "opening|"),
                (OpenOkReceived, "closing|send(close) closewrite"),
                (OpenErrReceived, "done|release"),
                (StreamClosed, "done|release"),
                (MuxClosed, "done|release"),
            ]),
        ),
        (
            "offered",
            vec![OpenReceived],
            row(&[
                (LocalAccept, "open|send(open_ok)"),
                (LocalReject, "done|send(open_err) closewrite fail release"),
                (StreamClosed, "done|fail release"),
                (MuxClosed, "done|fail release"),
            ]),
        ),
        ("open", vec![LocalOpen, OpenOkReceived], open_row(&[])),
        (
            "open (accepted)",
            vec![OpenReceived, LocalAccept],
            open_row(&[]),
        ),
        (
            "open peerEOF",
            vec![LocalOpen, OpenOkReceived, EofReceived],
            open_row(&[(DataReceived, ""), (EofReceived, "")]),
        ),
        (
            "open localEOF",
            vec![LocalOpen, OpenOkReceived, LocalEof],
            open_row(&[(LocalData, ""), (LocalEof, "open|")]),
        ),
        (
            "open localEOR",
            vec![LocalOpen, OpenOkReceived, LocalEor],
            open_row(&[(LocalEor, "open|"), (DataReceived, "open|discard(data)")]),
        ),
        (
            "open peerEOR",
            vec![LocalOpen, OpenOkReceived, EorReceived],
            open_row(&[
                (LocalData, "open|reject(mux: peer will read no more (eor))"),
                (EorReceived, ""),
            ]),
        ),
        (
            "open request pending",
            vec![LocalOpen, OpenOkReceived, LocalRequest],
            open_row(&[
                (LocalRequest, "open|send(request#2)"),
                (ReplyReceived, "open|deliver(reply#1)"),
            ]),
        ),
        (
            "open request cancelled",
            vec![LocalOpen, OpenOkReceived, LocalRequest, LocalCancelRequest],
            open_row(&[
                (LocalRequest, "open|send(request#2)"),
                (ReplyReceived, "open|"),
            ]),
        ),
        (
            "closing",
            vec![LocalOpen, OpenOkReceived, LocalClose],
            closing_row(&[]),
        ),
        (
            "closing request pending",
            vec![LocalOpen, OpenOkReceived, LocalRequest, LocalClose],
            closing_row(&[(ReplyReceived, "closing|")]),
        ),
        (
            "done",
            vec![LocalOpen, OpenOkReceived, LocalClose, CloseReceived],
            row(&[
                (LocalClose, "done|"),
                (LocalEof, "done|"),
                (LocalEor, "done|"),
                (LocalCancelOpen, "done|"),
                (LocalCancelRequest, "done|"),
                (MuxClosed, "done|"),
            ]),
        ),
    ]
}

/// Every state against every event, legal and illegal: an illegal peer
/// event is a violation and an illegal local event is refused with
/// `Closed`, both leaving the state unchanged.
#[test]
fn matrix_of_states_and_events() {
    for (name, build, want) in matrix() {
        let s0 = run(&build);
        for k in EventKind::ALL {
            let (s1, effects) = s0.step(&event(k));
            let got = render(&s1, &effects);
            if let Some(want) = want.get(&k) {
                assert_eq!(got, *want, "{name} + {k}");
                continue;
            }
            assert!(
                effects.len() == 1 && s1 == s0,
                "{name} + {k}: illegal event changed state or gave {got}"
            );
            if k.is_local() {
                assert_eq!(effects[0].kind, EffectKind::Reject, "{name} + {k}: {got}");
                assert_eq!(effects[0].err, Some(Error::Closed), "{name} + {k}: {got}");
            } else {
                assert_eq!(
                    effects[0].kind,
                    EffectKind::Violation,
                    "{name} + {k}: {got}"
                );
                assert!(matches!(effects[0].err, Some(Error::Protocol(_))));
            }
        }
    }
}

#[test]
fn step_is_pure() {
    use EventKind::*;
    let s = run(&[LocalOpen, OpenOkReceived, LocalRequest]);
    let before = s.clone();
    let _ = s.step(&event(LocalCancelRequest));
    let _ = s.step(&event(LocalRequest));
    let _ = s.step(&event(ReplyReceived));
    let _ = s.step(&event(LocalClose));
    assert_eq!(s, before);
}

/// A small deterministic generator for the random walks.
struct XorShift(u64);

impl XorShift {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// What must hold on every path: release, open outcome and failing the
/// waiters at most once; nothing sent after close or the half-close; no
/// data after eof; Done is absorbing and released.
#[test]
fn invariants_on_random_walks() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for i in 0..20_000 {
        let mut s = State::default();
        let (mut released, mut open_done, mut failed) = (0, 0, 0);
        let (mut close_sent, mut eof_sent, mut write_closed) = (false, false, false);
        for step in 0..12 {
            let kind = EventKind::ALL[rng.below(EventKind::ALL.len())];
            let mut e = event(kind).with_req(u32::try_from(rng.below(3)).unwrap());
            if matches!(kind, EventKind::LocalData | EventKind::DataReceived) {
                e = e.with_frame([Kind::Data, Kind::Stderr][rng.below(2)]);
            }
            if i % 2 == 0 && step == 0 {
                e = event(EventKind::LocalOpen);
            }
            let prev = s.clone();
            let (next, effects) = s.step(&e);
            s = next;
            for f in &effects {
                match f.kind {
                    EffectKind::Release => released += 1,
                    EffectKind::OpenDone => open_done += 1,
                    EffectKind::FailWaiters => failed += 1,
                    EffectKind::CloseWrite => write_closed = true,
                    EffectKind::SendFrame => {
                        let frame = f.frame.unwrap();
                        assert!(
                            !(write_closed && frame != Kind::Close),
                            "{} sent {f} after closewrite (from {prev})",
                            e.kind
                        );
                        assert!(!close_sent, "{} sent {f} after close (from {prev})", e.kind);
                        assert!(
                            !(eof_sent && matches!(frame, Kind::Data | Kind::Stderr | Kind::Eof)),
                            "{} sent {f} after eof",
                            e.kind
                        );
                        match frame {
                            Kind::Close => close_sent = true,
                            Kind::Eof => eof_sent = true,
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            assert!(
                released <= 1 && open_done <= 1 && failed <= 1,
                "after {} from {prev}: release {released}, opendone {open_done}, fail {failed}",
                e.kind
            );
            assert_eq!(
                s.phase == noisesh::chanfsm::Phase::Done,
                released == 1,
                "after {} from {prev}",
                e.kind
            );
            assert!(
                s.phase != noisesh::chanfsm::Phase::Done || s.failed,
                "done without failing waiters: {s}"
            );
        }
    }
}

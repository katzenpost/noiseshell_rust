//! noiseshell_go's `predict/engine_test.go`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::predict::{
    FLAG_TRIGGER_HIGH, FLAG_TRIGGER_LOW, GLITCH_FLAG_THRESHOLD, GLITCH_REPAIR_COUNT,
    GLITCH_REPAIR_MIN_INTERVAL, GLITCH_THRESHOLD, INITIAL_SRTT, Mode, PASTE_THRESHOLD, Rtt,
    SEND_INTERVAL_MAX, SEND_INTERVAL_MIN, SRTT_TRIGGER_LOW, send_interval,
};
use crate::term::screen::{ATTR_UNDERLINE, Screen};

/// A screen showing a prompt and an engine on a fake clock.
struct Fixture {
    s: Screen,
    e: Engine,
    now: Arc<Mutex<Instant>>,
}

impl Fixture {
    fn new(mode: Mode, interval: Duration) -> Fixture {
        let now = Arc::new(Mutex::new(Instant::now()));
        let mut e = Engine::new(mode);
        let clock = Arc::clone(&now);
        e.set_clock(Arc::new(move || *clock.lock().unwrap()));
        e.set_send_interval(interval);
        let mut s = Screen::new(20, 5);
        s.write(b"$ ");
        Fixture { s, e, now }
    }

    fn advance(&self, d: Duration) {
        *self.now.lock().unwrap() += d;
    }

    /// The user typing `p`.
    fn typed(&mut self, p: &str) {
        self.e.input(p.as_bytes(), &self.s);
    }

    /// The server's output `p` and its echo_ack for everything typed.
    fn echoed(&mut self, p: &str) {
        self.s.write(p.as_bytes());
        let sent = self.e.sent();
        self.e.set_late_ack(sent);
        self.e.cull(&self.s);
    }

    /// The overlay's cells on row 0 as a string ("." for none).
    fn shown(&self) -> String {
        let (cells, _, _, _) = self.e.overlay(&self.s);
        let mut b = vec![b'.'; 20];
        for c in cells {
            if c.row == 0 && !c.cell.content.is_empty() {
                b[c.col as usize] = c.cell.content.as_bytes()[0];
            }
        }
        String::from_utf8(b)
            .unwrap()
            .trim_end_matches('.')
            .to_string()
    }

    fn underlined(&self) -> bool {
        let (cells, _, _, _) = self.e.overlay(&self.s);
        cells
            .iter()
            .any(|c| c.cell.rend.attrs & ATTR_UNDERLINE != 0)
    }

    fn cursor(&self) -> (isize, isize, bool) {
        let (_, row, col, moved) = self.e.overlay(&self.s);
        (row, col, moved)
    }
}

/// The first epoch is tentative: nothing is shown until a prediction in it
/// is confirmed, then the next keystrokes show at once.
#[test]
fn tentative_epoch_then_confirmed() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("l");
    assert_eq!(f.shown(), "", "tentative prediction shown");
    f.advance(Duration::from_millis(100));
    f.echoed("l");
    f.typed("s");
    assert_eq!(f.shown(), "...s", "confirmed epoch");
    assert_eq!(f.cursor(), (0, 4, true));
    // The server's echo confirms it and the overlay empties.
    f.echoed("s");
    assert_eq!(f.shown(), "");
    assert!(!f.e.active());
}

/// A keystroke the server does not echo (a password) kills its tentative
/// epoch without anything having been shown.
#[test]
fn incorrect_tentative_kills_epoch() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("x");
    f.echoed(""); // acknowledged, no echo
    assert_eq!(f.shown(), "");
    for r in &f.e.st.rows {
        for c in &r.cells {
            assert!(
                !(c.o.active && c.replacement.content == "x"),
                "the killed prediction survived"
            );
        }
    }
    assert_eq!(f.e.st.confirmed_epoch, 0);
}

/// A shown prediction the server contradicts resets every prediction.
#[test]
fn incorrect_shown_resets() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("a");
    f.echoed("a");
    f.typed("bc");
    assert_eq!(f.shown(), "...bc");
    f.echoed("X"); // the application drew something else
    assert!(!f.e.active(), "not reset: {:?}", f.shown());
    assert_eq!(f.shown(), "");
    // The next keystroke starts a new tentative epoch.
    f.typed("d");
    assert_eq!(f.shown(), "", "shown before confirmation after a reset");
}

/// Adaptive mode: a short round trip shows nothing; a prediction pending
/// past the glitch threshold shows predictions anyway, past the flag
/// threshold underlined; quick confirmations repair the glitch.
#[test]
fn adaptive_triggers() {
    let mut f = Fixture::new(Mode::Adaptive, SEND_INTERVAL_MIN);
    f.typed("a");
    f.echoed("a");
    f.typed("b");
    assert_eq!(f.shown(), "", "shown on a fast link");
    f.advance(GLITCH_THRESHOLD);
    f.e.cull(&f.s);
    assert_eq!(f.shown(), "...b", "glitch");
    assert!(!f.underlined());
    f.advance(GLITCH_FLAG_THRESHOLD);
    f.e.cull(&f.s);
    f.e.cull(&f.s); // the flag follows the trigger on the next cull
    assert!(f.underlined(), "long glitch not underlined");
    f.echoed("b");
    let mut i = 0;
    while f.e.st.glitch_trigger > 0 {
        assert!(
            i <= 2 * GLITCH_REPAIR_COUNT,
            "glitch trigger stuck at {}",
            f.e.st.glitch_trigger
        );
        f.advance(GLITCH_REPAIR_MIN_INTERVAL);
        f.typed("c");
        f.advance(Duration::from_millis(1));
        f.echoed("c");
        i += 1;
    }
    f.typed("d");
    assert_eq!(f.shown(), "", "shown after the glitch was repaired");
}

/// Adaptive mode on a slow link shows confirmed predictions, underlined
/// above the flag threshold; the triggers have hysteresis.
#[test]
fn adaptive_slow_link() {
    let mut f = Fixture::new(Mode::Adaptive, FLAG_TRIGGER_HIGH + Duration::from_millis(1));
    f.typed("a");
    f.echoed("a");
    f.typed("b");
    assert_eq!(f.shown(), "...b");
    assert!(f.underlined());
    // Between the flag marks nothing changes...
    f.e.set_send_interval((FLAG_TRIGGER_LOW + FLAG_TRIGGER_HIGH) / 2);
    f.e.cull(&f.s);
    assert_eq!(f.shown(), "...b", "hysteresis");
    assert!(f.underlined(), "hysteresis");
    // ...and the display trigger stays on while predictions are shown.
    f.e.set_send_interval(SRTT_TRIGGER_LOW);
    f.e.cull(&f.s);
    assert_eq!(f.shown(), "...b", "low");
    assert!(!f.underlined(), "low");
    f.echoed("b");
    f.typed("c");
    assert_eq!(f.shown(), "", "trigger never turned off");
}

#[test]
fn backspace_and_arrows() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("a");
    f.echoed("a");
    f.typed("bc\x7f");
    assert_eq!(f.shown(), "...b");
    assert_eq!(f.cursor().1, 4);
    f.typed("\x1b[D\x1bOD");
    assert_eq!(f.cursor().1, 2, "after two left arrows");
    f.typed("\x1b[C");
    assert_eq!(f.cursor().1, 3, "after a right arrow");
}

/// Control keys and other escape sequences make the epoch tentative.
#[test]
fn control_keys_tentative() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("a");
    f.echoed("a");
    f.typed("\x1b[A"); // up arrow: history recall
    f.typed("z");
    assert_eq!(f.shown(), "", "prediction after up arrow shown");
}

#[test]
fn paste_not_predicted() {
    let mut f = Fixture::new(Mode::Always, SEND_INTERVAL_MAX);
    f.typed("a");
    f.echoed("a");
    f.typed(&"p".repeat(PASTE_THRESHOLD + 1));
    assert!(!f.e.active(), "paste predicted");
    assert_eq!(f.e.sent(), PASTE_THRESHOLD as u64 + 2);
}

#[test]
fn never_and_experimental() {
    let mut f = Fixture::new(Mode::Never, SEND_INTERVAL_MAX);
    f.typed("abc");
    assert!(!f.e.active());
    assert_eq!(f.shown(), "");
    assert_eq!(f.e.sent(), 3);
    let mut f = Fixture::new(Mode::Experimental, SEND_INTERVAL_MAX);
    f.typed("ab");
    assert_eq!(f.shown(), "..ab", "experimental");
    f.echoed("aX");
    // Only the wrong cell goes.
    assert_eq!(f.shown(), "", "after the error");
}

#[test]
fn parse_mode_and_send_interval() {
    for m in [
        Mode::Adaptive,
        Mode::Always,
        Mode::Never,
        Mode::Experimental,
    ] {
        assert_eq!(m.to_string().parse::<Mode>(), Ok(m));
    }
    assert!("sometimes".parse::<Mode>().is_err(), "bad mode accepted");
    for (srtt, want) in [
        (Duration::from_millis(1), SEND_INTERVAL_MIN),
        (Duration::from_millis(61), Duration::from_millis(31)),
        (INITIAL_SRTT, SEND_INTERVAL_MAX),
    ] {
        assert_eq!(send_interval(srtt), want, "send_interval({srtt:?})");
    }
    let mut r = Rtt::default();
    r.sample(Duration::from_millis(10));
    r.sample(Duration::from_millis(10));
    assert_eq!(r.srtt(), Duration::from_millis(10));
}

/// Random keystrokes and output never panic and leave the engine able to
/// draw (no Go counterpart: a guard for the index arithmetic of the port).
#[test]
fn arbitrary_input_and_output() {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for mode in [
        Mode::Always,
        Mode::Experimental,
        Mode::Adaptive,
        Mode::Never,
    ] {
        let mut f = Fixture::new(mode, SEND_INTERVAL_MAX);
        let alphabet = b"ab \x7f\x1b[CDAO\r\n\x08x\x0e12;H";
        for _ in 0..5000 {
            let n = (next() % 4) as usize;
            let s: Vec<u8> = (0..=n)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            if next() % 2 == 0 {
                f.e.input(&s, &f.s);
            } else {
                f.s.write(&s);
                if next() % 3 == 0 {
                    let sent = f.e.sent();
                    f.e.set_late_ack(sent);
                }
                f.e.cull(&f.s);
            }
            if next() % 50 == 0 {
                let (c, r) = (1 + (next() % 30) as usize, 1 + (next() % 6) as usize);
                f.s.resize(c, r);
            }
            f.advance(Duration::from_millis(next() % 400));
            let _ = f.e.overlay(&f.s);
        }
    }
}

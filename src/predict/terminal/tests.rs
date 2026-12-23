//! noiseshell_go's `predict/terminal_test.go` and `predict/safety_test.go`.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::predict::{Mode, SERVER_LATE_THRESHOLD, banner};
use crate::term::screen::{ATTR_INVERSE, Screen};

/// What the terminal wrote, shared with the test.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// The cells, cursor and pen of two screens are the same.
fn screens_equal(a: &Screen, b: &Screen) -> bool {
    let (cols, rows) = a.size();
    for r in 0..rows as isize {
        for c in 0..cols as isize {
            let (x, y) = (a.cell(r, c), b.cell(r, c));
            if !x.contents_match(&y) || x.rend != y.rend {
                return false;
            }
        }
    }
    a.cursor() == b.cursor() && a.pen() == b.pen() && a.wrap_pending() == b.wrap_pending()
}

fn row(screen: &Screen, r: isize) -> String {
    let (cols, _) = screen.size();
    let mut out = String::new();
    for c in 0..cols as isize {
        let cell = screen.cell(r, c);
        if cell.width == 0 {
            continue;
        }
        if cell.content.is_empty() {
            out.push(' ');
        } else {
            out.push_str(&cell.content);
        }
    }
    out
}

/// The real terminal (a second model fed what the Terminal writes) shows
/// the predictions while they are pending and is exactly the server's
/// screen once the output has caught up.
#[test]
fn draws_and_restores() {
    let sink = Sink::default();
    let tm = Terminal::new(Box::new(sink.clone()), 20, 4, Mode::Always);
    let mut real = Screen::new(20, 4);
    let mut server = Screen::new(20, 4);
    let flush = |real: &mut Screen| real.write(&sink.take());
    let output = |s: &str, real: &mut Screen, server: &mut Screen| {
        server.write(s.as_bytes());
        tm.output(s.as_bytes(), tm.sent()).unwrap();
        flush(real);
    };
    output("\x1b[1m$\x1b[m ", &mut real, &mut server);
    tm.input(b"a").unwrap();
    flush(&mut real);
    output("a", &mut real, &mut server);
    tm.input(b"bc").unwrap();
    flush(&mut real);
    assert_eq!(
        (
            real.cell(0, 3).content.as_str(),
            real.cell(0, 4).content.as_str()
        ),
        ("b", "c"),
        "predictions not drawn"
    );
    assert_eq!(real.cursor(), (0, 5));
    // Output that does not yet cover the input: the terminal must be in
    // the server's state when it is written, predictions drawn after.
    server.write(b"\x1b[31m");
    tm.output(b"\x1b[31m", 0).unwrap();
    flush(&mut real);
    assert_eq!(
        real.cell(0, 3).content,
        "b",
        "prediction lost on unrelated output"
    );
    output("bc", &mut real, &mut server);
    assert!(
        screens_equal(&real, &server),
        "real terminal differs from the server's screen after the echo"
    );
    // A wrong prediction is taken back.
    tm.input(b"d").unwrap();
    flush(&mut real);
    output("X", &mut real, &mut server);
    assert!(screens_equal(&real, &server), "after a misprediction");
}

/// Never passes output through byte for byte and draws nothing.
#[test]
fn never_is_pass_through() {
    let sink = Sink::default();
    let tm = Terminal::new(Box::new(sink.clone()), 20, 4, Mode::Never);
    let want = b"\x1b[1m$\x1b[m abc\r\n";
    tm.input(b"abc").unwrap();
    tm.output(want, 3).unwrap();
    tm.tick().unwrap();
    assert_eq!(sink.take(), want);
}

/// With the server silent past the late threshold the top row shows the
/// banner, counting up; the first output takes it down and the terminal is
/// the server's again. Never draws it too.
#[test]
fn banner_comes_and_goes() {
    for mode in [Mode::Adaptive, Mode::Never] {
        let sink = Sink::default();
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let tm = Terminal::with_clock(
            Box::new(sink.clone()),
            50,
            4,
            mode,
            Arc::new(move || *clock.lock().unwrap()),
        );
        let (mut real, mut server) = (Screen::new(50, 4), Screen::new(50, 4));
        let output = |s: &str, real: &mut Screen, server: &mut Screen| {
            server.write(s.as_bytes());
            tm.output(s.as_bytes(), 0).unwrap();
            real.write(&sink.take());
        };
        output("top line\r\n$ ", &mut real, &mut server);
        *now.lock().unwrap() += SERVER_LATE_THRESHOLD - Duration::from_millis(1);
        tm.tick().unwrap();
        assert_eq!(sink.len(), 0, "{mode}: banner early");
        *now.lock().unwrap() += Duration::from_secs(2);
        tm.tick().unwrap();
        real.write(&sink.take());
        let want = banner(8);
        let got: String = (0..want.len() as isize)
            .map(|c| real.cell(0, c).content)
            .collect();
        assert_eq!(got, want, "{mode}: top row");
        assert!(real.cell(0, 0).rend.attrs & ATTR_INVERSE != 0, "{mode}");
        assert_eq!(real.cursor(), (1, 2), "{mode}: cursor moved");
        output("x", &mut real, &mut server);
        assert!(
            screens_equal(&real, &server),
            "{mode}: banner not taken down"
        );
    }
}

/// A late note follows the banner's count, wrapped at spaces onto the rows
/// below it; the first output takes every row of it down.
#[test]
fn banner_late_note() {
    const COLS: usize = 40;
    const ROWS: usize = 6;
    let sink = Sink::default();
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let tm = Terminal::with_clock(
        Box::new(sink.clone()),
        COLS,
        ROWS,
        Mode::Never,
        Arc::new(move || *clock.lock().unwrap()),
    );
    tm.set_late_note("This session cannot follow a network change: reconnect.");
    let (mut real, mut server) = (Screen::new(COLS, ROWS), Screen::new(COLS, ROWS));
    let output = |s: &str, real: &mut Screen, server: &mut Screen| {
        server.write(s.as_bytes());
        tm.output(s.as_bytes(), 0).unwrap();
        real.write(&sink.take());
    };
    output("top line\r\nsecond\r\n$ ", &mut real, &mut server);
    *now.lock().unwrap() += Duration::from_secs(8);
    tm.tick().unwrap();
    real.write(&sink.take());
    let want = [
        "noisesh: Last contact 8 seconds ago.",
        "This session cannot follow a network",
        "change: reconnect.",
    ];
    for (row, w) in want.iter().enumerate() {
        let row = row as isize;
        let got: String = (0..COLS as isize)
            .map(|c| real.cell(row, c).content)
            .collect();
        assert_eq!(got.trim_end(), *w, "row {row}");
        assert!(
            real.cell(row, COLS as isize - 1).rend.attrs & ATTR_INVERSE != 0,
            "row {row}: banner not padded to the width"
        );
    }
    assert!(
        real.cell(want.len() as isize, 0).rend.attrs & ATTR_INVERSE == 0,
        "banner drawn on row {}",
        want.len()
    );
    assert_eq!(real.cursor(), (2, 2), "cursor moved");
    output("x", &mut real, &mut server);
    assert!(screens_equal(&real, &server), "banner not taken down");
}

#[test]
fn wrap_words_at_spaces() {
    for (s, width, want) in [
        ("a bb ccc", 4, vec!["a bb", "ccc"]),
        ("a bb ccc", 8, vec!["a bb ccc"]),
        ("abcdefgh ij", 4, vec!["abcdefgh", "ij"]),
        ("  a   b  ", 3, vec!["a b"]),
        ("", 10, vec![]),
    ] {
        assert_eq!(wrap_words(s, width), want, "wrap_words({s:?}, {width})");
    }
}

/// Drives a Terminal with a "real" terminal (a model fed everything the
/// Terminal writes) and the server's screen (a model fed only the
/// server's output). Restored, the real terminal must equal the server's
/// screen in every cell and mode.
struct Rig {
    sink: Sink,
    tm: Terminal,
    real: Screen,
    server: Screen,
}

impl Rig {
    fn new(cols: usize, rows: usize) -> Rig {
        let sink = Sink::default();
        Rig {
            tm: Terminal::new(Box::new(sink.clone()), cols, rows, Mode::Always),
            sink,
            real: Screen::new(cols, rows),
            server: Screen::new(cols, rows),
        }
    }

    fn flush(&mut self) {
        let written = self.sink.take();
        self.real.write(&written);
    }

    /// Server output; `acked` says whether it covers the input so far.
    fn output(&mut self, s: &str, acked: bool) {
        self.server.write(s.as_bytes());
        let ack = if acked { self.tm.sent() } else { 0 };
        self.tm.output(s.as_bytes(), ack).unwrap();
        self.flush();
    }

    fn input(&mut self, s: &str) {
        self.tm.input(s.as_bytes()).unwrap();
        self.flush();
    }

    /// Makes predictions show: one typed character, echoed and acked.
    fn confirm(&mut self) {
        self.input("a");
        self.output("a", true);
    }

    /// The real terminal equals the server's screen once the predictions
    /// are taken back.
    fn restored(&mut self, at: &str) {
        self.tm.restore().unwrap();
        self.flush();
        let (_, rows) = self.server.size();
        for i in 0..rows as isize {
            assert_eq!(row(&self.real, i), row(&self.server, i), "{at}: row {i}");
        }
        assert!(
            screens_equal(&self.real, &self.server),
            "{at}: the real terminal differs from the server's screen"
        );
        assert_eq!(self.real.modes(), self.server.modes(), "{at}: modes");
    }

    /// A predicted string is on the real terminal where the server has none.
    fn shown(&self, s: &str) -> bool {
        let (_, rows) = self.real.size();
        (0..rows as isize)
            .any(|i| row(&self.real, i).contains(s) && !row(&self.server, i).contains(s))
    }
}

/// Predictions made on the main screen are not drawn over the alternate
/// screen, and nothing of them is left on either screen.
#[test]
fn predictions_dropped_entering_alt_screen() {
    let mut r = Rig::new(20, 4);
    r.output("$ ", false);
    r.confirm();
    r.input("xyz");
    assert!(r.shown("xyz"), "predictions not drawn");
    r.output("\x1b[?1049h\x1b[H", false);
    assert!(
        !(r.shown("x") || r.shown("y") || r.shown("z")),
        "main-screen predictions drawn on the alternate screen: {:?}",
        row(&r.real, 0)
    );
    r.restored("alternate screen");
    r.output("\x1b[?1049l", false);
    r.restored("back on the main screen");
}

/// DECSTBM homes the cursor and changes what a line feed scrolls;
/// predictions made before it are void.
#[test]
fn predictions_dropped_on_scroll_region() {
    let mut r = Rig::new(20, 6);
    r.output("$ ", false);
    r.confirm();
    r.input("xyz");
    r.output("\x1b[2;4r", false);
    assert!(
        !r.shown("xyz"),
        "predictions kept across a scroll region change"
    );
    assert_eq!(r.real.cursor(), (0, 0), "the server's cursor is home");
    r.output("\x1b[4;1Hline\n", false);
    r.restored("scroll region");
}

/// The cursor is put back with its wrap pending after a wide character in
/// the last two columns without breaking that character.
#[test]
fn wrap_pending_after_wide_char() {
    let mut r = Rig::new(10, 4);
    r.output("$ ", false);
    r.confirm();
    r.input("xy");
    // Output not covering the input fills row 2, ending in a wide
    // character in columns 8 and 9: the wrap is pending there.
    r.output("\x1b[2;1H12345678世", false);
    assert!(r.server.wrap_pending(), "setup: no pending wrap");
    r.tm.tick().unwrap();
    r.flush();
    assert_eq!(row(&r.real, 1), "12345678世", "row after redraw");
    r.restored("wrap pending");
    // The pending wrap is real: the next character goes to row 3.
    r.output("!", false);
    r.restored("after the wrap");
}

/// A change of character set, autowrap or insert mode voids the
/// predictions.
#[test]
fn predictions_dropped_on_charset_and_modes() {
    for seq in ["\x1b(0", "\x0e", "\x1b[?7l", "\x1b[4h"] {
        let mut r = Rig::new(20, 4);
        r.output("$ ", false);
        r.confirm();
        r.input("xyz");
        r.output(seq, false);
        r.output("\x1b(B\x0f\x1b[?7h\x1b[4l", false);
        assert!(
            !r.shown("xyz"),
            "{seq:?}: predictions survived the mode change"
        );
        r.restored(seq);
    }
}

/// Typing before a wide character predicts it shifted right whole, and the
/// real terminal gets back exactly the server's screen.
#[test]
fn prediction_shifts_wide_char() {
    let mut r = Rig::new(12, 4);
    r.output("$ ", false);
    r.confirm();
    r.output("世界\x1b[4D", true); // the cursor back before 世
    r.input("x");
    assert_eq!(row(&r.real, 0), "$ ax世界    ", "predicted row");
    r.restored("shifted wide characters");
}

/// A prediction drawn on the right half of a wide character is taken back
/// whole.
#[test]
fn prediction_over_continuation_cell() {
    let mut r = Rig::new(12, 4);
    r.output("$ ", false);
    r.confirm();
    r.output("世\x1b[1D", true); // the cursor on 世's right half
    r.input("x");
    r.restored("continuation cell");
    r.input("y");
    r.output("", false);
    r.restored("continuation cell after output");
}

/// After the terminal shrinks under visible predictions, taking them back
/// writes nothing at clamped positions, and they are dropped.
#[test]
fn resize_with_predictions_shown() {
    let mut r = Rig::new(20, 4);
    r.output("$ 0123456789ab", false);
    r.confirm();
    r.input("xyz");
    assert!(r.shown("xyz"), "predictions not drawn");
    // The real terminal resizes first (SIGWINCH comes after).
    r.real.resize(10, 4);
    r.server.resize(10, 4);
    r.tm.resize(10, 4).unwrap();
    r.flush();
    assert_eq!(row(&r.real, 0), row(&r.server, 0), "row 0 after resize");
    r.tm.tick().unwrap();
    r.flush();
    r.restored("resize");
}

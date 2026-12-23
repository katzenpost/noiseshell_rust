//! The screen model, the engine and the user's terminal joined: the
//! server's output and the user's input both pass through [`Terminal`],
//! which draws the shown predictions, and mosh's "last contact" banner,
//! over the real terminal.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::engine::{Clock, Engine, Shown};
use super::{Mode, Rtt, SERVER_LATE_THRESHOLD, WIDE_WIDTH, banner, send_interval};
use crate::term::screen::{ATTR_INVERSE, Cell, Rendition, Screen, rune_width};

/// The predicting terminal. It is safe for concurrent use by an input and
/// an output thread and a ticker.
pub struct Terminal {
    inner: Mutex<Inner>,
}

struct Inner {
    out: Box<dyn Write + Send>,
    screen: Screen,
    engine: Engine,
    rtt: Rtt,
    mode: Mode,
    /// Restore ran: nothing more is drawn.
    closed: bool,
    /// The server's last output or pong.
    last_heard: Instant,
    /// The notice shown on the top rows, if any.
    banner: String,
    /// What the banner adds after the last contact.
    late_note: String,
    /// Cells overwritten on the real terminal.
    drawn: BTreeSet<(isize, isize)>,
    /// The real cursor is not the model's.
    cursor_drawn: bool,
}

impl std::fmt::Debug for Terminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Terminal").finish_non_exhaustive()
    }
}

impl Terminal {
    /// A terminal of `cols` by `rows` that writes to `out`.
    #[must_use]
    pub fn new(out: Box<dyn Write + Send>, cols: usize, rows: usize, mode: Mode) -> Terminal {
        Terminal::with_engine(out, cols, rows, mode, Engine::new(mode))
    }

    /// As [`Terminal::new`], on a clock of the caller's (tests).
    #[must_use]
    pub fn with_clock(
        out: Box<dyn Write + Send>,
        cols: usize,
        rows: usize,
        mode: Mode,
        clock: Clock,
    ) -> Terminal {
        let mut engine = Engine::new(mode);
        engine.set_clock(clock);
        Terminal::with_engine(out, cols, rows, mode, engine)
    }

    fn with_engine(
        out: Box<dyn Write + Send>,
        cols: usize,
        rows: usize,
        mode: Mode,
        engine: Engine,
    ) -> Terminal {
        let last_heard = engine.now();
        Terminal {
            inner: Mutex::new(Inner {
                out,
                screen: Screen::new(cols, rows),
                engine,
                rtt: Rtt::default(),
                mode,
                closed: false,
                last_heard,
                banner: String::new(),
                late_note: String::new(),
                drawn: BTreeSet::new(),
                cursor_drawn: false,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The input bytes the engine has accounted.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.lock().engine.sent()
    }

    /// Writes the server's output to the terminal, `ack` being the
    /// `echo_ack` the reader passed with it (0 for none). With nothing
    /// drawn (always so under [`Mode::Never`] while the server is heard
    /// from) the bytes are written exactly as they came.
    ///
    /// # Errors
    ///
    /// The terminal's write error.
    pub fn output(&self, p: &[u8], ack: u64) -> io::Result<()> {
        let mut t = self.lock();
        let t = &mut *t;
        t.last_heard = t.engine.now();
        let mut b = Vec::with_capacity(p.len());
        t.undraw(&mut b);
        b.extend_from_slice(p);
        let modes = t.screen.modes();
        t.screen.write(p);
        t.banner.clear();
        if t.mode != Mode::Never {
            if t.screen.modes() != modes {
                // undraw restores cells, cursor and pen, which is all a
                // prediction changes; it is only right in the modes the
                // predictions were drawn in, and they were made for that
                // screen. Rather than put back the alternate screen,
                // scroll region, autowrap, insert and charset state, a
                // change of any of them drops the predictions, as mosh
                // drops its overlays on an incorrect prediction.
                t.engine.reset();
            }
            if ack > 0 {
                t.engine.set_late_ack(ack);
            }
            t.engine.cull(&t.screen);
        }
        t.draw(&mut b);
        t.out.write_all(&b)?;
        t.out.flush()
    }

    /// Predicts the user's bytes before they are sent and draws what is
    /// shown.
    ///
    /// # Errors
    ///
    /// The terminal's write error.
    pub fn input(&self, p: &[u8]) -> io::Result<()> {
        let mut t = self.lock();
        if t.mode == Mode::Never {
            return Ok(());
        }
        let t = &mut *t;
        t.engine.input(p, &t.screen);
        t.redraw()
    }

    /// Records a sign of life from the server other than output (a pong).
    pub fn heard(&self) {
        let mut t = self.lock();
        t.last_heard = t.engine.now();
    }

    /// How long since the server was last heard from.
    #[must_use]
    pub fn silence(&self) -> Duration {
        let t = self.lock();
        t.engine.now().saturating_duration_since(t.last_heard)
    }

    /// Sets what the banner says after the last contact, for as long as it
    /// is up: a session that cannot come back by itself says so.
    pub fn set_late_note(&self, note: &str) {
        self.lock().late_note = note.to_string();
    }

    /// Folds a measured round trip into the engine's triggers.
    pub fn rtt_sample(&self, d: Duration) {
        let mut t = self.lock();
        t.rtt.sample(d);
        let interval = send_interval(t.rtt.srtt());
        t.engine.set_send_interval(interval);
    }

    /// Re-checks pending predictions (the glitch triggers), puts up,
    /// updates or takes down the banner, and redraws.
    ///
    /// # Errors
    ///
    /// The terminal's write error.
    pub fn tick(&self) -> io::Result<()> {
        let mut t = self.lock();
        let t = &mut *t;
        let silence = t.engine.now().saturating_duration_since(t.last_heard);
        let notice = if silence > SERVER_LATE_THRESHOLD {
            let mut notice = banner(silence.as_secs());
            if !t.late_note.is_empty() {
                notice.push(' ');
                notice.push_str(&t.late_note);
            }
            notice
        } else {
            String::new()
        };
        let active = t.mode != Mode::Never && t.engine.active();
        if !active && notice == t.banner {
            return Ok(());
        }
        t.banner = notice;
        if active {
            t.engine.cull(&t.screen);
        }
        t.redraw()
    }

    /// Follows a window size change.
    ///
    /// # Errors
    ///
    /// The terminal's write error.
    pub fn resize(&self, cols: usize, rows: usize) -> io::Result<()> {
        let mut t = self.lock();
        let t = &mut *t;
        // The real terminal has already resized: restore the drawn cells
        // that are still on it at the new size (an absolute move to one
        // past the edge would land on the edge), and drop the predictions,
        // which were made for the old geometry.
        let mut b = Vec::new();
        t.screen.resize(cols, rows);
        t.undraw(&mut b);
        if t.mode != Mode::Never {
            t.engine.reset();
        }
        t.draw(&mut b);
        t.out.write_all(&b)?;
        t.out.flush()
    }

    /// Puts back what predictions and the banner overwrote, for the end
    /// of a session; nothing is drawn after it.
    ///
    /// # Errors
    ///
    /// The terminal's write error.
    pub fn restore(&self) -> io::Result<()> {
        let mut t = self.lock();
        let mut b = Vec::new();
        t.undraw(&mut b);
        t.closed = true;
        t.out.write_all(&b)?;
        t.out.flush()
    }

    /// Runs `f` on the engine (tests).
    pub fn with_engine_mut<R>(&self, f: impl FnOnce(&mut Engine) -> R) -> R {
        f(&mut self.lock().engine)
    }
}

/// Moves the real cursor (0-based).
fn cup(b: &mut Vec<u8>, row: isize, col: isize) {
    let _ = write!(b, "\x1b[{};{}H", row + 1, col + 1);
}

fn write_cell(b: &mut Vec<u8>, c: &Cell) {
    b.extend_from_slice(c.rend.sgr().as_bytes());
    write_content(b, c);
}

fn write_content(b: &mut Vec<u8>, c: &Cell) {
    if c.content.is_empty() {
        b.push(b' ');
    } else {
        b.extend_from_slice(c.content.as_bytes());
    }
}

impl Inner {
    fn size(&self) -> (isize, isize) {
        let (cols, rows) = self.screen.size();
        (cols as isize, rows as isize)
    }

    fn redraw(&mut self) -> io::Result<()> {
        let mut b = Vec::new();
        self.undraw(&mut b);
        self.draw(&mut b);
        if b.is_empty() {
            return Ok(());
        }
        self.out.write_all(&b)?;
        self.out.flush()
    }

    /// Restores every drawn cell from the model, then the model's cursor
    /// (with its pending wrap) and pen.
    fn undraw(&mut self, b: &mut Vec<u8>) {
        if self.drawn.is_empty() && !self.cursor_drawn {
            return;
        }
        let (cols, rows) = self.size();
        for &(row, col) in &self.drawn {
            if row >= rows || col >= cols {
                continue; // gone with a resize
            }
            let mut col = col;
            let mut c = self.screen.cell(row, col);
            if c.width == 0 && col > 0 {
                col -= 1;
                c = self.screen.cell(row, col);
            }
            cup(b, row, col);
            write_cell(b, &c);
        }
        self.drawn.clear();
        self.cursor_drawn = false;
        let (row, col) = self.screen.cursor();
        let (row, col) = (row as isize, col as isize);
        if self.screen.wrap_pending() {
            // Printing in the last column leaves the wrap pending again;
            // when that column is a wide character's right half, the
            // whole character is printed, from the column before.
            let mut last = cols - 1;
            if self.screen.cell(row, last).width == 0 && last > 0 {
                last -= 1;
            }
            cup(b, row, last);
            write_cell(b, &self.screen.cell(row, last));
        } else {
            cup(b, row, col);
        }
        b.extend_from_slice(self.screen.pen().sgr().as_bytes());
    }

    /// Draws the shown predictions and puts the cursor where predicted.
    fn draw(&mut self, b: &mut Vec<u8>) {
        if self.closed || !self.screen.plain_printing() {
            return;
        }
        let (mut cells, row, col, moved) = self.engine.overlay(&self.screen);
        cells.extend(self.banner_cells());
        if cells.is_empty() && !moved {
            return;
        }
        cells.sort_by_key(|s| (s.row, s.col));
        // Runs of adjacent cells go out as one CUP; the SGR only changes
        // with the rendition.
        let (cols, _) = self.size();
        let (mut at_row, mut at_col) = (-1, -1);
        let mut pen: Option<Rendition> = None;
        for s in &cells {
            // A wide character's right half is drawn by its left half (a
            // blank written there would break it), and a wide character
            // that does not fit before the edge is not drawn; both cells a
            // wide character covers are restored by undraw.
            self.drawn.insert((s.row, s.col));
            let mut width = 1;
            match s.cell.width {
                0 => continue,
                WIDE_WIDTH => {
                    if s.col + 1 >= cols {
                        at_row = -1;
                        continue;
                    }
                    self.drawn.insert((s.row, s.col + 1));
                    width = isize::from(WIDE_WIDTH);
                }
                _ => {}
            }
            if s.row != at_row || s.col != at_col {
                cup(b, s.row, s.col);
            }
            if pen != Some(s.cell.rend) {
                b.extend_from_slice(s.cell.rend.sgr().as_bytes());
                pen = Some(s.cell.rend);
            }
            write_content(b, &s.cell);
            (at_row, at_col) = (s.row, s.col + width);
        }
        let (row, col) = if moved {
            (row, col)
        } else {
            let (r, c) = self.screen.cursor();
            (r as isize, c as isize)
        };
        cup(b, row, col);
        b.extend_from_slice(self.screen.pen().sgr().as_bytes());
        self.cursor_drawn = true;
    }

    /// The banner over the top row in inverse video, padded to the width
    /// (mosh's notification bar), and over the rows below when its words
    /// do not fit on one.
    fn banner_cells(&self) -> Vec<Shown> {
        if self.banner.is_empty() {
            return Vec::new();
        }
        let (cols, rows) = self.size();
        let rend = Rendition {
            attrs: ATTR_INVERSE,
            ..Rendition::default()
        };
        let cell = |row, col, content: String| Shown {
            row,
            col,
            cell: Cell {
                content,
                width: 1,
                rend,
            },
        };
        let mut cells = Vec::new();
        let width = usize::try_from(cols).unwrap_or(0);
        for (row, line) in (0..rows).zip(wrap_words(&self.banner, width)) {
            let mut col = 0;
            for c in line.chars() {
                if col >= cols {
                    break;
                }
                if rune_width(c) != 1 {
                    continue;
                }
                cells.push(cell(row, col, c.to_string()));
                col += 1;
            }
            while col < cols {
                cells.push(cell(row, col, " ".to_string()));
                col += 1;
            }
        }
        cells
    }
}

/// Breaks `s` at spaces into lines of at most `width` characters; a word
/// longer than that has a line to itself.
fn wrap_words(s: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in s.split_whitespace() {
        if line.is_empty() {
            line.push_str(word);
        } else if line.chars().count() + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(std::mem::take(&mut line));
            line.push_str(word);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests;

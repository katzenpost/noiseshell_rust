//! mosh's `PredictionEngine` over a byte stream: frames are input byte
//! offsets. `sent` is the number of input bytes written to the channel,
//! `late_ack` the server's newest `echo_ack`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    FLAG_TRIGGER_HIGH, FLAG_TRIGGER_LOW, GLITCH_FLAG_THRESHOLD, GLITCH_REPAIR_COUNT,
    GLITCH_REPAIR_MIN_INTERVAL, GLITCH_THRESHOLD, INITIAL_SRTT, Mode, PASTE_THRESHOLD,
    SRTT_TRIGGER_HIGH, SRTT_TRIGGER_LOW, send_interval,
};
use crate::term::ansi::{self, Cmd, Handler, Params};
use crate::term::screen::{ATTR_UNDERLINE, Cell, Rendition, Screen, rune_width};

/// The engine's time source; tests replace it.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The expiration of a prediction not in force.
const NEVER: u64 = u64::MAX;
const DEL: u8 = 0x7f;
const CR: u8 = 0x0d;

/// A prediction's state once checked against the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validity {
    Pending,
    Correct,
    CorrectNoCredit,
    IncorrectOrExpired,
    Inactive,
}

/// mosh's `ConditionalOverlay`: a prediction that holds once the server
/// has acknowledged input up to `expiration_frame`, and that is shown only
/// once its epoch is confirmed.
#[derive(Debug, Clone)]
pub(super) struct Overlay {
    expiration_frame: u64,
    pub(super) col: isize,
    pub(super) active: bool,
    tentative_until_epoch: i64,
    prediction_time: Option<Instant>,
}

impl Overlay {
    fn tentative(&self, confirmed_epoch: i64) -> bool {
        self.tentative_until_epoch > confirmed_epoch
    }

    fn expire(&mut self, frame: u64, now: Instant) {
        self.expiration_frame = frame;
        self.prediction_time = Some(now);
    }

    fn reset(&mut self) {
        self.expiration_frame = NEVER;
        self.tentative_until_epoch = -1;
        self.active = false;
    }

    /// How long the prediction has been pending; one never made counts as
    /// pending for ever, as Go's zero time does.
    fn age(&self, now: Instant) -> Duration {
        self.prediction_time
            .map_or(Duration::MAX, |t| now.saturating_duration_since(t))
    }
}

/// mosh's `ConditionalCursorMove`.
#[derive(Debug, Clone)]
struct CursorMove {
    o: Overlay,
    row: isize,
}

impl CursorMove {
    fn new(frame: u64, row: isize, col: isize, epoch: i64) -> CursorMove {
        CursorMove {
            o: Overlay {
                expiration_frame: frame,
                col,
                active: true,
                tentative_until_epoch: epoch,
                prediction_time: None,
            },
            row,
        }
    }

    fn validity(&self, s: &Screen, late_ack: u64) -> Validity {
        if !self.o.active {
            return Validity::Inactive;
        }
        let (cols, rows) = size(s);
        if self.row >= rows || self.o.col >= cols {
            return Validity::IncorrectOrExpired;
        }
        if late_ack >= self.o.expiration_frame {
            if cursor(s) == (self.row, self.o.col) {
                return Validity::Correct;
            }
            return Validity::IncorrectOrExpired;
        }
        Validity::Pending
    }
}

/// mosh's `ConditionalOverlayCell`.
#[derive(Debug, Clone)]
pub(super) struct OverlayCell {
    pub(super) o: Overlay,
    pub(super) replacement: Cell,
    unknown: bool,
    original: Vec<Cell>,
}

/// Go's zero `term.Cell`.
fn zero_cell() -> Cell {
    Cell {
        content: String::new(),
        width: 0,
        rend: Rendition::default(),
    }
}

impl OverlayCell {
    fn reset(&mut self) {
        self.unknown = false;
        self.original.clear();
        self.o.reset();
    }

    /// Keeps the replaced prediction among the original contents, so a
    /// later confirmation of what was already predicted earns no credit.
    fn reset_with_orig(&mut self) {
        if !self.o.active || self.unknown {
            self.reset();
            return;
        }
        self.original.push(self.replacement.clone());
        self.o.reset();
    }

    fn validity(&self, s: &Screen, row: isize, late_ack: u64) -> Validity {
        if !self.o.active {
            return Validity::Inactive;
        }
        let (cols, rows) = size(s);
        if row >= rows || self.o.col >= cols {
            return Validity::IncorrectOrExpired;
        }
        if late_ack < self.o.expiration_frame {
            return Validity::Pending;
        }
        if self.unknown {
            return Validity::CorrectNoCredit;
        }
        if self.replacement.blank() {
            // Too easy for this to trigger falsely.
            return Validity::CorrectNoCredit;
        }
        if s.cell(row, self.o.col).contents_match(&self.replacement) {
            if self
                .original
                .iter()
                .any(|o| o.contents_match(&self.replacement))
            {
                return Validity::CorrectNoCredit;
            }
            return Validity::Correct;
        }
        Validity::IncorrectOrExpired
    }
}

/// mosh's `ConditionalOverlayRow`.
#[derive(Debug, Clone)]
pub(super) struct OverlayRow {
    pub(super) row: isize,
    pub(super) cells: Vec<OverlayCell>,
}

impl OverlayRow {
    fn new(row: isize, cols: isize) -> OverlayRow {
        let cells = (0..cols)
            .map(|col| {
                let mut c = OverlayCell {
                    o: Overlay {
                        expiration_frame: NEVER,
                        col,
                        active: false,
                        tentative_until_epoch: -1,
                        prediction_time: None,
                    },
                    replacement: zero_cell(),
                    unknown: false,
                    original: Vec::new(),
                };
                c.reset();
                c
            })
            .collect();
        OverlayRow { row, cells }
    }
}

/// One predicted cell to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The row.
    pub row: isize,
    /// The column.
    pub col: isize,
    /// What to draw there.
    pub cell: Cell,
}

fn size(s: &Screen) -> (isize, isize) {
    let (cols, rows) = s.size();
    (to_isize(cols), to_isize(rows))
}

fn cursor(s: &Screen) -> (isize, isize) {
    let (row, col) = s.cursor();
    (to_isize(row), to_isize(col))
}

fn to_isize(n: usize) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}

/// mosh's `PredictionEngine`. It is not safe for concurrent use; the
/// [`Terminal`](super::Terminal) holds it under its lock.
pub struct Engine {
    parser: ansi::Parser,
    st: State,
}

/// The engine's state, which the parser's handler works on.
pub(super) struct State {
    mode: Mode,
    last_byte: u8,
    pub(super) rows: Vec<OverlayRow>,
    cursors: Vec<CursorMove>,
    sent: u64,
    late_ack: u64,
    prediction_epoch: i64,
    pub(super) confirmed_epoch: i64,
    flagging: bool,
    srtt_trigger: bool,
    pub(super) glitch_trigger: i32,
    last_quick_confirmation: Option<Instant>,
    send_interval: Duration,
    last_cols: isize,
    last_rows: isize,
    now: Clock,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("mode", &self.st.mode)
            .field("sent", &self.st.sent)
            .field("late_ack", &self.st.late_ack)
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// An engine in the given mode. The send interval starts at mosh's
    /// initial one ([`INITIAL_SRTT`]), so adaptive mode shows predictions
    /// until the round trip is known to be short.
    #[must_use]
    pub fn new(mode: Mode) -> Engine {
        Engine {
            parser: ansi::Parser::default(),
            st: State {
                mode,
                last_byte: 0,
                rows: Vec::new(),
                cursors: Vec::new(),
                sent: 0,
                late_ack: 0,
                prediction_epoch: 1,
                confirmed_epoch: 0,
                flagging: false,
                srtt_trigger: false,
                glitch_trigger: 0,
                last_quick_confirmation: None,
                send_interval: send_interval(INITIAL_SRTT),
                last_cols: 0,
                last_rows: 0,
                now: Arc::new(Instant::now),
            },
        }
    }

    /// Replaces the clock (tests).
    pub fn set_clock(&mut self, clock: Clock) {
        self.st.now = clock;
    }

    /// The engine's time now.
    #[must_use]
    pub fn now(&self) -> Instant {
        (self.st.now)()
    }

    /// mosh's `set_send_interval`: the interval derived from the smoothed
    /// round trip ([`send_interval`]), which drives the triggers.
    pub fn set_send_interval(&mut self, d: Duration) {
        self.st.send_interval = d;
    }

    /// Records the server's `echo_ack`.
    pub fn set_late_ack(&mut self, n: u64) {
        self.st.late_ack = self.st.late_ack.max(n);
    }

    /// The input bytes accounted so far.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.st.sent
    }

    /// Runs mosh's prediction over bytes the user typed, read in one
    /// chunk, before they are sent. A chunk over [`PASTE_THRESHOLD`] is a
    /// paste (mosh 1.4): it resets the predictions and predicts nothing.
    pub fn input(&mut self, p: &[u8], s: &Screen) {
        if p.len() > PASTE_THRESHOLD && self.st.mode != Mode::Never {
            self.st.reset();
            self.st.sent += p.len() as u64;
            return;
        }
        for &b in p {
            self.new_user_byte(b, s);
            self.st.sent += 1;
        }
    }

    fn new_user_byte(&mut self, b: u8, s: &Screen) {
        match self.st.mode {
            Mode::Never => return,
            Mode::Experimental => self.st.prediction_epoch = self.st.confirmed_epoch,
            _ => {}
        }
        self.st.cull(s);
        // Application-mode cursor keys (ESC O C) are the ANSI ones.
        let b = if self.st.last_byte == ansi::ESC && b == b'O' {
            b'['
        } else {
            b
        };
        self.st.last_byte = b;
        self.parser
            .advance(b, &mut Predicting { e: &mut self.st, s });
    }

    /// Whether any prediction is outstanding.
    #[must_use]
    pub fn active(&self) -> bool {
        self.st.active()
    }

    /// mosh's `cull`: checks the predictions against the screen after
    /// output or an `echo_ack`, confirms or kills epochs, and updates the
    /// triggers.
    pub fn cull(&mut self, s: &Screen) {
        self.st.cull(s);
    }

    /// mosh's `apply`: the cells to draw over the screen and where the
    /// cursor goes, or nothing when predictions are not shown now.
    #[must_use]
    pub fn overlay(&self, s: &Screen) -> (Vec<Shown>, isize, isize, bool) {
        self.st.overlay(s)
    }

    /// Drops every prediction and starts a tentative epoch: what was
    /// predicted was predicted on a screen that has changed under it (the
    /// alternate screen, a scroll region, the character sets, the size).
    pub fn reset(&mut self) {
        self.st.reset();
    }
}

/// The parser's handler while one typed byte is predicted on a screen.
struct Predicting<'a> {
    e: &'a mut State,
    s: &'a Screen,
}

impl Handler for Predicting<'_> {
    fn print(&mut self, c: char) {
        self.e.print(c, self.s);
    }

    fn execute(&mut self, b: u8) {
        match b {
            DEL => self.e.backspace(self.s),
            CR => {
                self.e.become_tentative();
                self.e.newline_carriage_return(self.s);
            }
            _ => self.e.become_tentative(),
        }
    }

    fn csi(&mut self, cmd: Cmd, _params: Params<'_>) {
        let plain = cmd.prefix() == 0 && cmd.intermediate() == 0;
        match cmd.final_byte() {
            b'C' if plain => self.e.cursor_right(self.s),
            b'D' if plain => self.e.cursor_left(self.s),
            _ => self.e.become_tentative(),
        }
    }

    fn esc(&mut self, _cmd: Cmd) {
        self.e.become_tentative();
    }
}

impl State {
    fn now(&self) -> Instant {
        (self.now)()
    }

    fn become_tentative(&mut self) {
        if self.mode != Mode::Experimental {
            self.prediction_epoch += 1;
        }
    }

    fn reset(&mut self) {
        self.cursors.clear();
        self.rows.clear();
        self.become_tentative();
    }

    /// Makes sure a cursor prediction of the current epoch exists and
    /// returns its index.
    fn init_cursor(&mut self, s: &Screen) -> usize {
        match self.cursors.last() {
            None => {
                let (r, c) = cursor(s);
                self.cursors
                    .push(CursorMove::new(self.sent + 1, r, c, self.prediction_epoch));
            }
            Some(cur) if cur.o.tentative_until_epoch != self.prediction_epoch => {
                let (r, c) = (cur.row, cur.o.col);
                self.cursors
                    .push(CursorMove::new(self.sent + 1, r, c, self.prediction_epoch));
            }
            Some(_) => {}
        }
        self.cursors.len() - 1
    }

    /// The overlay row for screen row `r`, made if missing.
    fn row(&mut self, r: isize, cols: isize) -> usize {
        if let Some(i) = self.rows.iter().position(|or| or.row == r) {
            return i;
        }
        self.rows.push(OverlayRow::new(r, cols));
        self.rows.len() - 1
    }

    fn cursor_right(&mut self, s: &Screen) {
        let (cols, _) = size(s);
        let now = self.now();
        let i = self.init_cursor(s);
        let frame = self.sent + 1;
        let cur = &mut self.cursors[i];
        if cur.o.col < cols - 1 {
            cur.o.col += 1;
            cur.o.expire(frame, now);
        }
    }

    fn cursor_left(&mut self, s: &Screen) {
        let now = self.now();
        let i = self.init_cursor(s);
        let frame = self.sent + 1;
        let cur = &mut self.cursors[i];
        if cur.o.col > 0 {
            cur.o.col -= 1;
            cur.o.expire(frame, now);
        }
    }

    fn backspace(&mut self, s: &Screen) {
        let ci = self.init_cursor(s);
        let (cols, _) = size(s);
        let now = self.now();
        let frame = self.sent + 1;
        let epoch = self.prediction_epoch;
        let cur_row = self.cursors[ci].row;
        let ri = self.row(cur_row, cols);
        if self.cursors[ci].o.col == 0 {
            return;
        }
        self.cursors[ci].o.col -= 1;
        self.cursors[ci].o.expire(frame, now);
        let start = self.cursors[ci].o.col;
        let cells = &mut self.rows[ri].cells;
        let end = cols.min(to_isize(cells.len()));
        for i in start..end {
            let iu = i as usize;
            let next = (i + 2 < cols)
                .then(|| cells.get(iu + 1))
                .flatten()
                .map(|n| (n.o.active, n.unknown, n.replacement.clone()));
            let c = &mut cells[iu];
            c.reset_with_orig();
            c.o.active = true;
            c.o.tentative_until_epoch = epoch;
            c.o.expire(frame, now);
            c.original.push(s.cell(cur_row, i));
            match next {
                Some((true, true, _)) => c.unknown = true,
                Some((true, false, replacement)) => {
                    c.unknown = false;
                    c.replacement = replacement;
                }
                Some((false, _, _)) => {
                    c.unknown = false;
                    c.replacement = s.cell(cur_row, i + 1);
                }
                None => c.unknown = true,
            }
        }
    }

    fn print(&mut self, ch: char, s: &Screen) {
        let ci = self.init_cursor(s);
        if u32::from(ch) < 0x20 || rune_width(ch) != 1 {
            // Unknown print: wide characters are not predicted.
            self.become_tentative();
            return;
        }
        let (cols, _) = size(s);
        let now = self.now();
        let frame = self.sent + 1;
        let (cur_row, cur_col) = (self.cursors[ci].row, self.cursors[ci].o.col);
        let ri = self.row(cur_row, cols);
        if cur_col + 1 >= cols {
            // The last column is tricky: emacs shows a wrap character, a
            // shell just puts the character there.
            self.become_tentative();
        }
        let epoch = self.prediction_epoch;
        let cells = &mut self.rows[ri].cells;
        if cur_col < 0 || cur_col >= to_isize(cells.len()) {
            return;
        }
        // The insert.
        let mut i = cols - 1;
        while i > cur_col {
            let iu = i as usize;
            let prev = cells
                .get(iu - 1)
                .map(|p| (p.o.active, p.unknown, p.replacement.clone()));
            if let Some(c) = cells.get_mut(iu) {
                c.reset_with_orig();
                c.o.active = true;
                c.o.tentative_until_epoch = epoch;
                c.o.expire(frame, now);
                c.original.push(s.cell(cur_row, i));
                match prev {
                    _ if i == cols - 1 => c.unknown = true,
                    Some((true, true, _)) => c.unknown = true,
                    Some((true, false, replacement)) => {
                        c.unknown = false;
                        c.replacement = replacement;
                    }
                    _ => {
                        c.unknown = false;
                        c.replacement = s.cell(cur_row, i - 1);
                    }
                }
            }
            i -= 1;
        }
        let cu = cur_col as usize;
        // Heuristic: match the renditions of the character to the left.
        let mut rend = s.pen();
        if cur_col > 0 {
            let prev = &cells[cu - 1];
            rend = if prev.o.active && !prev.unknown {
                prev.replacement.rend
            } else {
                s.cell(cur_row, cur_col - 1).rend
            };
        }
        let c = &mut cells[cu];
        c.reset_with_orig();
        c.o.active = true;
        c.o.tentative_until_epoch = epoch;
        c.o.expire(frame, now);
        c.replacement = Cell {
            content: ch.to_string(),
            width: 1,
            rend,
        };
        c.original.push(s.cell(cur_row, cur_col));
        let cur = &mut self.cursors[ci];
        cur.o.expire(frame, now);
        if cur.o.col < cols - 1 {
            cur.o.col += 1;
            return;
        }
        self.become_tentative();
        self.newline_carriage_return(s);
    }

    fn newline_carriage_return(&mut self, s: &Screen) {
        let now = self.now();
        let frame = self.sent + 1;
        let ci = self.init_cursor(s);
        let (cols, rows) = size(s);
        let epoch = self.prediction_epoch;
        let cur = &mut self.cursors[ci];
        cur.o.col = 0;
        if cur.row < rows - 1 {
            cur.row += 1;
            return;
        }
        let cur_row = cur.row;
        // Scrolling is not predicted until cell predictions are versioned.
        for r in &mut self.rows {
            r.row -= 1;
            for c in &mut r.cells {
                if c.o.active {
                    c.o.tentative_until_epoch = epoch;
                    c.o.expire(frame, now);
                }
            }
        }
        // A blank prediction for the last row.
        let ri = self.row(cur_row, cols);
        for c in &mut self.rows[ri].cells {
            c.o.active = true;
            c.o.tentative_until_epoch = epoch;
            c.o.expire(frame, now);
            c.replacement = Cell::default();
        }
    }

    fn active(&self) -> bool {
        self.cursors.iter().any(|c| c.o.active)
            || self.rows.iter().any(|r| r.cells.iter().any(|c| c.o.active))
    }

    fn kill_epoch(&mut self, epoch: i64, s: &Screen) {
        self.cursors.retain(|c| !c.o.tentative(epoch - 1));
        let (r, c) = cursor(s);
        self.cursors
            .push(CursorMove::new(self.sent + 1, r, c, self.prediction_epoch));
        for row in &mut self.rows {
            for cell in &mut row.cells {
                if cell.o.tentative(epoch - 1) {
                    cell.reset();
                }
            }
        }
        self.become_tentative();
    }

    fn cull(&mut self, s: &Screen) {
        if self.mode == Mode::Never {
            return;
        }
        let (cols, rows) = size(s);
        if cols != self.last_cols || rows != self.last_rows {
            self.last_cols = cols;
            self.last_rows = rows;
            self.reset();
        }
        // The SRTT trigger, with hysteresis; it turns off only while no
        // prediction is shown.
        if self.send_interval > SRTT_TRIGGER_HIGH {
            self.srtt_trigger = true;
        } else if self.srtt_trigger && self.send_interval <= SRTT_TRIGGER_LOW && !self.active() {
            self.srtt_trigger = false;
        }
        // Underlining, with hysteresis.
        if self.send_interval > FLAG_TRIGGER_HIGH {
            self.flagging = true;
        } else if self.send_interval <= FLAG_TRIGGER_LOW {
            self.flagging = false;
        }
        // Really big glitches also underline.
        if self.glitch_trigger > GLITCH_REPAIR_COUNT {
            self.flagging = true;
        }
        let now = self.now();
        self.rows.retain(|r| r.row >= 0 && r.row < rows);
        for ri in 0..self.rows.len() {
            let row = self.rows[ri].row;
            for j in 0..self.rows[ri].cells.len() {
                match self.rows[ri].cells[j].validity(s, row, self.late_ack) {
                    Validity::IncorrectOrExpired => {
                        let c = &self.rows[ri].cells[j];
                        if c.o.tentative(self.confirmed_epoch) {
                            let epoch = c.o.tentative_until_epoch;
                            self.kill_epoch(epoch, s);
                        } else if self.mode == Mode::Experimental {
                            self.rows[ri].cells[j].reset();
                        } else {
                            self.reset();
                            return;
                        }
                    }
                    Validity::Correct => {
                        let c = &self.rows[ri].cells[j];
                        if c.o.tentative_until_epoch > self.confirmed_epoch {
                            self.confirmed_epoch = c.o.tentative_until_epoch;
                        }
                        // Quick confirmations slowly take the glitch
                        // trigger away.
                        let quick_enough = self.last_quick_confirmation.is_none_or(|t| {
                            now.saturating_duration_since(t) >= GLITCH_REPAIR_MIN_INTERVAL
                        });
                        if c.o.age(now) < GLITCH_THRESHOLD
                            && self.glitch_trigger > 0
                            && quick_enough
                        {
                            self.glitch_trigger -= 1;
                            self.last_quick_confirmation = Some(now);
                        }
                        // Match the rest of the row to the actual renditions.
                        let actual = s.cell(row, c.o.col).rend;
                        for k in j..self.rows[ri].cells.len() {
                            self.rows[ri].cells[k].replacement.rend = actual;
                        }
                        self.rows[ri].cells[j].reset();
                    }
                    Validity::CorrectNoCredit => self.rows[ri].cells[j].reset(),
                    Validity::Pending => {
                        // A prediction long unconfirmed shows predictions
                        // even when the round trip is short.
                        let age = self.rows[ri].cells[j].o.age(now);
                        if age >= GLITCH_FLAG_THRESHOLD {
                            // Display and underline.
                            self.glitch_trigger = GLITCH_REPAIR_COUNT * 2;
                        } else if age >= GLITCH_THRESHOLD
                            && self.glitch_trigger < GLITCH_REPAIR_COUNT
                        {
                            // Just display.
                            self.glitch_trigger = GLITCH_REPAIR_COUNT;
                        }
                    }
                    Validity::Inactive => {}
                }
            }
        }
        if let Some(last) = self.cursors.last()
            && last.validity(s, self.late_ack) == Validity::IncorrectOrExpired
        {
            if self.mode == Mode::Experimental {
                self.cursors.clear();
            } else {
                self.reset();
                return;
            }
        }
        let late_ack = self.late_ack;
        self.cursors
            .retain(|c| c.validity(s, late_ack) == Validity::Pending);
    }

    fn overlay(&self, s: &Screen) -> (Vec<Shown>, isize, isize, bool) {
        let showing = self.srtt_trigger
            || self.glitch_trigger > 0
            || self.mode == Mode::Always
            || self.mode == Mode::Experimental;
        if self.mode == Mode::Never || !showing {
            return (Vec::new(), 0, 0, false);
        }
        let (mut row, mut col, mut moved) = (0, 0, false);
        for c in &self.cursors {
            if c.o.active && !c.o.tentative(self.confirmed_epoch) {
                (row, col, moved) = (c.row, c.o.col, true);
            }
        }
        let (cols, rows) = size(s);
        let mut cells = Vec::new();
        for r in &self.rows {
            for c in &r.cells {
                if !c.o.active
                    || r.row >= rows
                    || c.o.col >= cols
                    || r.row < 0
                    || c.o.tentative(self.confirmed_epoch)
                {
                    continue;
                }
                let mut actual = s.cell(r.row, c.o.col);
                let flag = self.flagging && !(c.replacement.blank() && actual.blank());
                if c.unknown {
                    if flag && c.o.col != cols - 1 {
                        actual.rend.attrs |= ATTR_UNDERLINE;
                        cells.push(Shown {
                            row: r.row,
                            col: c.o.col,
                            cell: actual,
                        });
                    }
                    continue;
                }
                if actual != c.replacement {
                    let mut rep = c.replacement.clone();
                    if flag {
                        rep.rend.attrs |= ATTR_UNDERLINE;
                    }
                    cells.push(Shown {
                        row: r.row,
                        col: c.o.col,
                        cell: rep,
                    });
                }
            }
        }
        (cells, row, col, moved)
    }
}

#[cfg(test)]
mod tests;

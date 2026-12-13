//! A minimal model of a VT100/xterm screen, as noiseshell_go's
//! `term.Screen`: the grid of cells with their renditions, the cursor, the
//! scroll region, the modes that change where printing lands, and the
//! alternate screen. It is what the client compares its echo predictions
//! against (phase 5b) and what it redraws cells from; it is not a
//! renderer, keeps no scrollback and ignores everything that does not move
//! the cursor or change a cell (titles, colour palettes, mouse modes).
//!
//! The escape-sequence state machine is the crate's port of the one
//! the Go model uses; this type is the grid behind it.

use super::ansi::{self, Cmd, Handler, Params};

/// A set of SGR attributes.
pub type Attr = u16;

/// Bold.
pub const ATTR_BOLD: Attr = 1;
/// Faint.
pub const ATTR_FAINT: Attr = 1 << 1;
/// Italic.
pub const ATTR_ITALIC: Attr = 1 << 2;
/// Underline.
pub const ATTR_UNDERLINE: Attr = 1 << 3;
/// Blink.
pub const ATTR_BLINK: Attr = 1 << 4;
/// Inverse video.
pub const ATTR_INVERSE: Attr = 1 << 5;
/// Invisible.
pub const ATTR_INVISIBLE: Attr = 1 << 6;
/// Struck through.
pub const ATTR_STRIKE: Attr = 1 << 7;

/// The distance between the initial tab stops.
pub const TAB_WIDTH: usize = 8;

// SGR parameters.
const SGR_RESET: i64 = 0;
const SGR_BOLD: i64 = 1;
const SGR_FAINT: i64 = 2;
const SGR_ITALIC: i64 = 3;
const SGR_UNDERLINE: i64 = 4;
const SGR_BLINK: i64 = 5;
const SGR_INVERSE: i64 = 7;
const SGR_INVISIBLE: i64 = 8;
const SGR_STRIKE: i64 = 9;
const SGR_NORMAL_INTENSITY: i64 = 22;
const SGR_NO_ITALIC: i64 = 23;
const SGR_NO_UNDERLINE: i64 = 24;
const SGR_NO_BLINK: i64 = 25;
const SGR_NO_INVERSE: i64 = 27;
const SGR_VISIBLE: i64 = 28;
const SGR_NO_STRIKE: i64 = 29;
const SGR_FG_BASE: i64 = 30;
const SGR_FG_EXT: i64 = 38;
const SGR_FG_DEFAULT: i64 = 39;
const SGR_BG_BASE: i64 = 40;
const SGR_BG_EXT: i64 = 48;
const SGR_BG_DEFAULT: i64 = 49;
const SGR_FG_BRIGHT: i64 = 90;
const SGR_BG_BRIGHT: i64 = 100;
const SGR_EXT_INDEXED: i64 = 5;
const SGR_EXT_RGB: i64 = 2;
// DEC private modes the model follows.
const MODE_ORIGIN: i64 = 6;
const MODE_AUTOWRAP: i64 = 7;
const MODE_ALT_SCREEN: i64 = 47;
const MODE_ALT_SCREEN_CLEAR: i64 = 1047;
const MODE_ALT_SAVE_CLEAR: i64 = 1049;
// ANSI mode IRM.
const MODE_INSERT: i64 = 4;

// C0 and C1 controls the model acts on.
const BS: u8 = 0x08;
const HT: u8 = 0x09;
const LF: u8 = 0x0a;
const VT: u8 = 0x0b;
const FF: u8 = 0x0c;
const CR: u8 = 0x0d;
const SO: u8 = 0x0e;
const SI: u8 = 0x0f;
const IND: u8 = 0x84;
const NEL: u8 = 0x85;
const HTS: u8 = 0x88;
const RI: u8 = 0x8d;

/// How a [`Color`]'s value is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ColorKind {
    /// The terminal's default.
    #[default]
    Default,
    /// The value is 0 to 255.
    Indexed,
    /// The value is 0xRRGGBB.
    Rgb,
}

/// A foreground or background colour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Color {
    /// How `value` is read.
    pub kind: ColorKind,
    /// The colour.
    pub value: u32,
}

impl Color {
    /// An indexed colour.
    #[must_use]
    pub fn indexed(value: u32) -> Color {
        Color {
            kind: ColorKind::Indexed,
            value,
        }
    }

    /// A 24-bit colour.
    #[must_use]
    pub fn rgb(value: u32) -> Color {
        Color {
            kind: ColorKind::Rgb,
            value,
        }
    }
}

/// A cell's or the pen's attributes and colours.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Rendition {
    /// The SGR attributes.
    pub attrs: Attr,
    /// The foreground.
    pub fg: Color,
    /// The background.
    pub bg: Color,
}

/// One character cell. `width` is 1 or 2 for a cell that starts a
/// character and 0 for the right half of a wide character. `content` is
/// empty for a cell never written or erased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    /// The character, with any combining marks.
    pub content: String,
    /// The cells it covers, or 0.
    pub width: u8,
    /// How it is drawn.
    pub rend: Rendition,
}

impl Default for Cell {
    fn default() -> Cell {
        Cell {
            content: String::new(),
            width: 1,
            rend: Rendition::default(),
        }
    }
}

impl Cell {
    /// Whether the cell shows nothing.
    #[must_use]
    pub fn blank(&self) -> bool {
        self.content.is_empty() || self.content == " "
    }

    /// Whether two cells show the same character, the renditions aside.
    #[must_use]
    pub fn contents_match(&self, other: &Cell) -> bool {
        (self.blank() && other.blank()) || self.content == other.content
    }
}

/// The screen state beyond cells, cursor and pen that decides where and
/// how a write lands: the size, which screen is shown, the scroll region,
/// the insert, origin and autowrap modes and the character sets.
/// Predictions are voided when it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenModes {
    /// Columns.
    pub cols: usize,
    /// Rows.
    pub rows: usize,
    /// The alternate screen is shown.
    pub alt: bool,
    /// The scroll region's first row.
    pub top: usize,
    /// The scroll region's last row.
    pub bottom: usize,
    /// Insert mode (IRM).
    pub insert: bool,
    /// Origin mode (DECOM).
    pub origin: bool,
    /// Autowrap (DECAWM) is off.
    pub no_autowrap: bool,
    /// G0 is the DEC special graphics set.
    pub g0_special: bool,
    /// G1 is the DEC special graphics set.
    pub g1_special: bool,
    /// G1 is shifted in (SO).
    pub shift_out: bool,
}

/// The number of cells `c` occupies: 0 for combining marks and controls, 2
/// for wide characters, otherwise 1 (the Unicode width tables; Go uses
/// go-runewidth's, which agree on all but a few emoji and ambiguous
/// characters).
#[must_use]
pub fn rune_width(c: char) -> usize {
    let u = u32::from(c);
    if u < 0x20 || (0x7f..=0x9f).contains(&u) || u == 0xad {
        return 0;
    }
    unicode_width::UnicodeWidthChar::width(c).map_or(0, |w| w.min(2))
}

#[derive(Debug, Clone, Copy, Default)]
struct SavedCursor {
    row: usize,
    col: usize,
    wrap_pending: bool,
    pen: Rendition,
    origin: bool,
    g0_special: bool,
}

/// The grid and its state, behind the parser.
#[derive(Debug, Clone)]
struct Grid {
    cols: usize,
    rows: usize,
    grid: Vec<Vec<Cell>>,
    /// The inactive one of main and alternate.
    other: Vec<Vec<Cell>>,
    alt: bool,
    row: usize,
    col: usize,
    wrap_pending: bool,
    pen: Rendition,
    saved: SavedCursor,
    /// The scroll region, inclusive rows.
    top: usize,
    bottom: usize,
    insert: bool,
    origin: bool,
    no_autowrap: bool,
    g0_special: bool,
    g1_special: bool,
    shift_out: bool,
    tabs: Vec<bool>,
}

/// The screen model: write the terminal's output to it and read the cells.
#[derive(Debug, Clone)]
pub struct Screen {
    parser: ansi::Parser,
    g: Grid,
}

fn new_grid(cols: usize, rows: usize) -> Vec<Vec<Cell>> {
    vec![vec![Cell::default(); cols]; rows]
}

impl Screen {
    /// A blank screen of the given size (at least 1x1).
    #[must_use]
    pub fn new(cols: usize, rows: usize) -> Screen {
        let mut g = Grid {
            cols: 0,
            rows: 0,
            grid: Vec::new(),
            other: Vec::new(),
            alt: false,
            row: 0,
            col: 0,
            wrap_pending: false,
            pen: Rendition::default(),
            saved: SavedCursor::default(),
            top: 0,
            bottom: 0,
            insert: false,
            origin: false,
            no_autowrap: false,
            g0_special: false,
            g1_special: false,
            shift_out: false,
            tabs: Vec::new(),
        };
        g.reset(cols, rows);
        Screen {
            parser: ansi::Parser::default(),
            g,
        }
    }

    /// Feeds terminal output to the model.
    pub fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.parser.advance(*b, &mut self.g);
        }
    }

    /// The screen's columns and rows.
    #[must_use]
    pub fn size(&self) -> (usize, usize) {
        (self.g.cols, self.g.rows)
    }

    /// The cursor's row and column, from 0.
    #[must_use]
    pub fn cursor(&self) -> (usize, usize) {
        (self.g.row, self.g.col)
    }

    /// Whether the cursor sits in the last column after a character was
    /// printed there: the next printable character wraps.
    #[must_use]
    pub fn wrap_pending(&self) -> bool {
        self.g.wrap_pending
    }

    /// The rendition new characters are printed with.
    #[must_use]
    pub fn pen(&self) -> Rendition {
        self.g.pen
    }

    /// The cell at `row`, `col`; outside the screen, a blank cell.
    #[must_use]
    pub fn cell(&self, row: isize, col: isize) -> Cell {
        match (usize::try_from(row), usize::try_from(col)) {
            (Ok(r), Ok(c)) if r < self.g.rows && c < self.g.cols => self.g.grid[r][c].clone(),
            _ => Cell::default(),
        }
    }

    /// Whether a character written at an absolute cursor position lands
    /// as itself in exactly that cell: no insert mode, no origin mode, no
    /// line-drawing character set. Overlays are drawn only then.
    #[must_use]
    pub fn plain_printing(&self) -> bool {
        !self.g.insert && !self.g.origin && !self.g.charset_special()
    }

    /// Changes the size, keeping the top-left of the grid and clamping the
    /// cursor; the scroll region resets to the whole screen.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let g = &mut self.g;
        let (cols, rows) = (cols.max(1), rows.max(1));
        if cols == g.cols && rows == g.rows {
            return;
        }
        g.grid = resize_grid(&g.grid, cols, rows);
        g.other = resize_grid(&g.other, cols, rows);
        g.cols = cols;
        g.rows = rows;
        g.top = 0;
        g.bottom = rows - 1;
        g.row = g.row.min(rows - 1);
        g.col = g.col.min(cols - 1);
        g.wrap_pending = false;
        g.reset_tabs();
    }

    /// The current screen modes.
    #[must_use]
    pub fn modes(&self) -> ScreenModes {
        let g = &self.g;
        ScreenModes {
            cols: g.cols,
            rows: g.rows,
            alt: g.alt,
            top: g.top,
            bottom: g.bottom,
            insert: g.insert,
            origin: g.origin,
            no_autowrap: g.no_autowrap,
            g0_special: g.g0_special,
            g1_special: g.g1_special,
            shift_out: g.shift_out,
        }
    }
}

fn resize_grid(g: &[Vec<Cell>], cols: usize, rows: usize) -> Vec<Vec<Cell>> {
    (0..rows)
        .map(|i| {
            let mut row = vec![Cell::default(); cols];
            if let Some(old) = g.get(i) {
                for (dst, src) in row.iter_mut().zip(old) {
                    *dst = src.clone();
                }
            }
            // A wide character cut in half by the new edge is blanked.
            let last = &mut row[cols - 1];
            if last.width == 2 {
                *last = Cell {
                    content: String::new(),
                    width: 1,
                    rend: last.rend,
                };
            }
            row
        })
        .collect()
}

/// The DEC special graphics set on Unicode.
fn dec_special(c: char) -> Option<char> {
    Some(match c {
        '`' => '◆',
        'a' => '▒',
        'f' => '°',
        'g' => '±',
        'j' => '┘',
        'k' => '┐',
        'l' => '┌',
        'm' => '└',
        'n' => '┼',
        'o' => '⎺',
        'p' => '⎻',
        'q' => '─',
        'r' => '⎼',
        's' => '⎽',
        't' => '├',
        'u' => '┤',
        'v' => '┴',
        'w' => '┬',
        'x' => '│',
        'y' => '≤',
        'z' => '≥',
        '{' => 'π',
        '|' => '≠',
        '}' => '£',
        '~' => '·',
        _ => return None,
    })
}

/// A CSI count parameter: missing or 0 means 1.
fn count(p: Params<'_>, i: usize) -> usize {
    usize::try_from(p.get(i, 1).max(1)).unwrap_or(usize::MAX)
}

fn to_index(n: i64) -> isize {
    isize::try_from(n).unwrap_or(isize::MAX)
}

impl Grid {
    fn reset(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(1), rows.max(1));
        self.cols = cols;
        self.rows = rows;
        self.grid = new_grid(cols, rows);
        self.other = new_grid(cols, rows);
        self.alt = false;
        self.row = 0;
        self.col = 0;
        self.wrap_pending = false;
        self.pen = Rendition::default();
        self.top = 0;
        self.bottom = rows - 1;
        self.insert = false;
        self.origin = false;
        self.no_autowrap = false;
        self.g0_special = false;
        self.g1_special = false;
        self.shift_out = false;
        self.reset_tabs();
        self.saved = SavedCursor::default();
    }

    fn reset_tabs(&mut self) {
        self.tabs = vec![false; self.cols];
        let mut i = TAB_WIDTH;
        while i < self.cols {
            self.tabs[i] = true;
            i += TAB_WIDTH;
        }
    }

    fn charset_special(&self) -> bool {
        if self.shift_out {
            self.g1_special
        } else {
            self.g0_special
        }
    }

    /// An erased cell: the pen's background, no other attributes.
    fn blank(&self) -> Cell {
        Cell {
            content: String::new(),
            width: 1,
            rend: Rendition {
                bg: self.pen.bg,
                ..Rendition::default()
            },
        }
    }

    fn blank_row(&self) -> Vec<Cell> {
        vec![self.blank(); self.cols]
    }

    /// Blanks the other half of a wide character at (row, col) before the
    /// cell is overwritten.
    fn clear_wide(&mut self, row: usize, col: usize) {
        let cols = self.cols;
        let r = &mut self.grid[row];
        if r[col].width == 2 && col + 1 < cols {
            let rend = r[col + 1].rend;
            r[col + 1] = Cell {
                content: String::new(),
                width: 1,
                rend,
            };
        } else if r[col].width == 0 && col > 0 {
            let rend = r[col - 1].rend;
            r[col - 1] = Cell {
                content: String::new(),
                width: 1,
                rend,
            };
        }
    }

    fn next_tab(&self, col: usize) -> usize {
        ((col + 1)..self.cols)
            .find(|c| self.tabs[*c])
            .unwrap_or(self.cols - 1)
    }

    /// Moves down a row, scrolling the region at its bottom.
    fn line_feed(&mut self) {
        if self.row == self.bottom {
            self.scroll_up(1);
        } else if self.row < self.rows - 1 {
            self.row += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.wrap_pending = false;
        if self.row == self.top {
            self.scroll_down(1);
        } else if self.row > 0 {
            self.row -= 1;
        }
    }

    /// Moves the region's rows up by `n`, blank rows entering at the
    /// bottom with the pen's background.
    fn scroll_up(&mut self, n: usize) {
        let n = n.min(self.bottom - self.top + 1);
        self.grid[self.top..=self.bottom].rotate_left(n);
        for i in (self.bottom + 1 - n)..=self.bottom {
            self.grid[i] = self.blank_row();
        }
    }

    fn scroll_down(&mut self, n: usize) {
        let n = n.min(self.bottom - self.top + 1);
        self.grid[self.top..=self.bottom].rotate_right(n);
        for i in self.top..self.top + n {
            self.grid[i] = self.blank_row();
        }
    }

    fn erase(&mut self, row: usize, from: usize, to: usize) {
        for c in from..to.min(self.cols) {
            self.clear_wide(row, c);
            self.grid[row][c] = self.blank();
        }
    }

    fn insert_blanks(&mut self, n: usize) {
        let n = n.min(self.cols - self.col);
        let blank = self.blank();
        let col = self.col;
        let row = &mut self.grid[self.row];
        row[col..].rotate_right(n);
        for cell in &mut row[col..col + n] {
            *cell = blank.clone();
        }
    }

    fn delete_chars(&mut self, n: usize) {
        let n = n.min(self.cols - self.col);
        let blank = self.blank();
        let (col, cols) = (self.col, self.cols);
        let row = &mut self.grid[self.row];
        row[col..].rotate_left(n);
        for cell in &mut row[cols - n..] {
            *cell = blank.clone();
        }
    }

    fn save_cursor(&mut self) {
        self.saved = SavedCursor {
            row: self.row,
            col: self.col,
            wrap_pending: self.wrap_pending,
            pen: self.pen,
            origin: self.origin,
            g0_special: self.g0_special,
        };
    }

    fn restore_cursor(&mut self) {
        let v = self.saved;
        self.row = v.row.min(self.rows - 1);
        self.col = v.col.min(self.cols - 1);
        self.wrap_pending = v.wrap_pending;
        self.pen = v.pen;
        self.origin = v.origin;
        self.g0_special = v.g0_special;
    }

    /// Puts the cursor at an absolute position, relative to the scroll
    /// region in origin mode, clamped.
    fn move_to(&mut self, row: isize, col: isize) {
        self.wrap_pending = false;
        let (mut row, mut lo, mut hi) = (row, 0isize, to_index(self.rows as i64) - 1);
        if self.origin {
            row = row.saturating_add(self.top as isize);
            lo = self.top as isize;
            hi = self.bottom as isize;
        }
        self.row = row.clamp(lo, hi) as usize;
        self.col = col.clamp(0, self.cols as isize - 1) as usize;
    }

    fn origin_top(&self) -> isize {
        if self.origin { self.top as isize } else { 0 }
    }

    fn erase_display(&mut self, p: Params<'_>) {
        self.wrap_pending = false;
        match p.get(0, 0) {
            0 => {
                self.erase(self.row, self.col, self.cols);
                for r in self.row + 1..self.rows {
                    self.erase(r, 0, self.cols);
                }
            }
            1 => {
                for r in 0..self.row {
                    self.erase(r, 0, self.cols);
                }
                self.erase(self.row, 0, self.col + 1);
            }
            2 | 3 => {
                for r in 0..self.rows {
                    self.erase(r, 0, self.cols);
                }
            }
            _ => {}
        }
    }

    fn erase_line(&mut self, p: Params<'_>) {
        self.wrap_pending = false;
        match p.get(0, 0) {
            0 => self.erase(self.row, self.col, self.cols),
            1 => self.erase(self.row, 0, self.col + 1),
            2 => self.erase(self.row, 0, self.cols),
            _ => {}
        }
    }

    fn dec_mode(&mut self, p: Params<'_>, set: bool) {
        for i in 0..p.len() {
            match p.get(i, 0) {
                MODE_ORIGIN => {
                    self.origin = set;
                    self.move_to(0, 0);
                }
                MODE_AUTOWRAP => self.no_autowrap = !set,
                mode @ (MODE_ALT_SCREEN | MODE_ALT_SCREEN_CLEAR | MODE_ALT_SAVE_CLEAR) => {
                    if set == self.alt {
                        continue;
                    }
                    if set && mode == MODE_ALT_SAVE_CLEAR {
                        self.save_cursor();
                    }
                    std::mem::swap(&mut self.grid, &mut self.other);
                    self.alt = set;
                    if set && mode != MODE_ALT_SCREEN {
                        for r in 0..self.rows {
                            self.erase(r, 0, self.cols);
                        }
                    }
                    if !set && mode == MODE_ALT_SAVE_CLEAR {
                        self.restore_cursor();
                    }
                }
                _ => {}
            }
        }
    }

    fn sgr(&mut self, p: Params<'_>) {
        if p.len() == 0 {
            self.pen = Rendition::default();
            return;
        }
        let mut i = 0;
        while i < p.len() {
            let n = p.get(i, 0);
            let pen = &mut self.pen;
            match n {
                SGR_RESET => *pen = Rendition::default(),
                SGR_BOLD => pen.attrs |= ATTR_BOLD,
                SGR_FAINT => pen.attrs |= ATTR_FAINT,
                SGR_ITALIC => pen.attrs |= ATTR_ITALIC,
                SGR_UNDERLINE => pen.attrs |= ATTR_UNDERLINE,
                SGR_BLINK => pen.attrs |= ATTR_BLINK,
                SGR_INVERSE => pen.attrs |= ATTR_INVERSE,
                SGR_INVISIBLE => pen.attrs |= ATTR_INVISIBLE,
                SGR_STRIKE => pen.attrs |= ATTR_STRIKE,
                SGR_NORMAL_INTENSITY => pen.attrs &= !(ATTR_BOLD | ATTR_FAINT),
                SGR_NO_ITALIC => pen.attrs &= !ATTR_ITALIC,
                SGR_NO_UNDERLINE => pen.attrs &= !ATTR_UNDERLINE,
                SGR_NO_BLINK => pen.attrs &= !ATTR_BLINK,
                SGR_NO_INVERSE => pen.attrs &= !ATTR_INVERSE,
                SGR_VISIBLE => pen.attrs &= !ATTR_INVISIBLE,
                SGR_NO_STRIKE => pen.attrs &= !ATTR_STRIKE,
                n if (SGR_FG_BASE..SGR_FG_BASE + 8).contains(&n) => {
                    pen.fg = Color::indexed((n - SGR_FG_BASE) as u32);
                }
                n if (SGR_FG_BRIGHT..SGR_FG_BRIGHT + 8).contains(&n) => {
                    pen.fg = Color::indexed((n - SGR_FG_BRIGHT + 8) as u32);
                }
                SGR_FG_DEFAULT => pen.fg = Color::default(),
                n if (SGR_BG_BASE..SGR_BG_BASE + 8).contains(&n) => {
                    pen.bg = Color::indexed((n - SGR_BG_BASE) as u32);
                }
                n if (SGR_BG_BRIGHT..SGR_BG_BRIGHT + 8).contains(&n) => {
                    pen.bg = Color::indexed((n - SGR_BG_BRIGHT + 8) as u32);
                }
                SGR_BG_DEFAULT => pen.bg = Color::default(),
                SGR_FG_EXT | SGR_BG_EXT => {
                    let (color, used) = ext_color(p, i + 1);
                    i += used;
                    if n == SGR_FG_EXT {
                        self.pen.fg = color;
                    } else {
                        self.pen.bg = color;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

/// Reads the parameters after 38 or 48, from `at`: `5;n` or `2;r;g;b`
/// (colon or semicolon separated alike), and how many it used.
fn ext_color(p: Params<'_>, at: usize) -> (Color, usize) {
    let left = p.len().saturating_sub(at);
    if left == 0 {
        return (Color::default(), 0);
    }
    match p.get(at, 0) {
        SGR_EXT_INDEXED => {
            if left < 2 {
                return (Color::default(), left);
            }
            (Color::indexed((p.get(at + 1, 0) & 0xff) as u32), 2)
        }
        SGR_EXT_RGB => {
            if left < 4 {
                return (Color::default(), left);
            }
            let (r, g, b) = (
                p.get(at + 1, 0) & 0xff,
                p.get(at + 2, 0) & 0xff,
                p.get(at + 3, 0) & 0xff,
            );
            (Color::rgb((r << 16 | g << 8 | b) as u32), 4)
        }
        _ => (Color::default(), 1),
    }
}

impl Handler for Grid {
    fn print(&mut self, c: char) {
        let c = if self.charset_special() {
            dec_special(c).unwrap_or(c)
        } else {
            c
        };
        let w = rune_width(c);
        if w == 2 && self.cols < 2 {
            // A wide character never fits a one-column screen.
            return;
        }
        if w == 0 {
            // A combining mark joins the character before the cursor.
            let (row, col) = if self.wrap_pending {
                (self.row, Some(self.col))
            } else {
                (self.row, self.col.checked_sub(1))
            };
            if let Some(mut col) = col {
                if self.grid[row][col].width == 0 && col > 0 {
                    col -= 1;
                }
                self.grid[row][col].content.push(c);
            }
            return;
        }
        if self.wrap_pending && !self.no_autowrap {
            self.col = 0;
            self.line_feed();
        }
        self.wrap_pending = false;
        if w == 2 && self.col == self.cols - 1 {
            // No room for both halves: wrap first (xterm), or stay put.
            if self.no_autowrap {
                return;
            }
            self.grid[self.row][self.col] = Cell {
                content: String::new(),
                width: 1,
                rend: self.pen,
            };
            self.col = 0;
            self.line_feed();
        }
        if self.insert {
            self.insert_blanks(w);
        }
        self.clear_wide(self.row, self.col);
        if w == 2 {
            self.clear_wide(self.row, self.col + 1);
        }
        let (row, col, pen) = (self.row, self.col, self.pen);
        self.grid[row][col] = Cell {
            content: c.to_string(),
            width: w as u8,
            rend: pen,
        };
        if w == 2 {
            self.grid[row][col + 1] = Cell {
                content: String::new(),
                width: 0,
                rend: pen,
            };
        }
        if self.col + w >= self.cols {
            self.col = self.cols - 1;
            self.wrap_pending = true;
            return;
        }
        self.col += w;
    }

    fn execute(&mut self, b: u8) {
        match b {
            BS => {
                self.wrap_pending = false;
                self.col = self.col.saturating_sub(1);
            }
            HT => {
                self.wrap_pending = false;
                self.col = self.next_tab(self.col);
            }
            LF | VT | FF => {
                self.wrap_pending = false;
                self.line_feed();
            }
            CR => {
                self.wrap_pending = false;
                self.col = 0;
            }
            SO => self.shift_out = true,
            SI => self.shift_out = false,
            IND => self.line_feed(),
            NEL => {
                self.col = 0;
                self.line_feed();
            }
            RI => self.reverse_index(),
            HTS => self.tabs[self.col] = true,
            _ => {}
        }
    }

    fn esc(&mut self, cmd: Cmd) {
        match cmd.intermediate() {
            b'(' => {
                self.g0_special = cmd.final_byte() == b'0';
                return;
            }
            b')' => {
                self.g1_special = cmd.final_byte() == b'0';
                return;
            }
            0 => {}
            _ => return,
        }
        match cmd.final_byte() {
            b'7' => self.save_cursor(),
            b'8' => self.restore_cursor(),
            b'D' => self.line_feed(),
            b'E' => {
                self.col = 0;
                self.line_feed();
            }
            b'M' => self.reverse_index(),
            b'H' => self.tabs[self.col] = true,
            b'c' => self.reset(self.cols, self.rows),
            _ => {}
        }
    }

    fn csi(&mut self, cmd: Cmd, p: Params<'_>) {
        if cmd.intermediate() != 0 {
            return;
        }
        match cmd.prefix() {
            b'?' => {
                if let f @ (b'h' | b'l') = cmd.final_byte() {
                    self.dec_mode(p, f == b'h');
                }
                return;
            }
            0 => {}
            _ => return,
        }
        let (row, col) = (self.row as isize, self.col as isize);
        match cmd.final_byte() {
            b'A' => {
                self.wrap_pending = false;
                let lo = if self.row >= self.top { self.top } else { 0 };
                self.row = self.row.saturating_sub(count(p, 0)).max(lo);
            }
            b'B' | b'e' => {
                self.wrap_pending = false;
                let hi = if self.row <= self.bottom {
                    self.bottom
                } else {
                    self.rows - 1
                };
                self.row = self.row.saturating_add(count(p, 0)).min(hi);
            }
            b'C' | b'a' => {
                self.wrap_pending = false;
                self.col = self.col.saturating_add(count(p, 0)).min(self.cols - 1);
            }
            b'D' => {
                self.wrap_pending = false;
                self.col = self.col.saturating_sub(count(p, 0));
            }
            b'E' => {
                let n = count(p, 0) as isize;
                self.move_to(row.saturating_add(n) - self.origin_top(), 0);
            }
            b'F' => {
                let n = count(p, 0) as isize;
                self.move_to(row.saturating_sub(n) - self.origin_top(), 0);
            }
            b'G' | b'`' => {
                self.wrap_pending = false;
                self.col = (count(p, 0) - 1).min(self.cols - 1);
            }
            b'd' => self.move_to(count(p, 0) as isize - 1, col),
            b'H' | b'f' => self.move_to(count(p, 0) as isize - 1, count(p, 1) as isize - 1),
            b'J' => self.erase_display(p),
            b'K' => self.erase_line(p),
            b'X' => {
                self.wrap_pending = false;
                let to = self.col.saturating_add(count(p, 0));
                self.erase(self.row, self.col, to);
            }
            b'@' => {
                self.wrap_pending = false;
                self.insert_blanks(count(p, 0));
            }
            b'P' => {
                self.wrap_pending = false;
                self.delete_chars(count(p, 0));
            }
            b'L' => {
                if self.row >= self.top && self.row <= self.bottom {
                    let top = self.top;
                    self.top = self.row;
                    self.scroll_down(count(p, 0));
                    self.top = top;
                    self.col = 0;
                    self.wrap_pending = false;
                }
            }
            b'M' => {
                if self.row >= self.top && self.row <= self.bottom {
                    let top = self.top;
                    self.top = self.row;
                    self.scroll_up(count(p, 0));
                    self.top = top;
                    self.col = 0;
                    self.wrap_pending = false;
                }
            }
            b'S' => self.scroll_up(count(p, 0)),
            b'T' => self.scroll_down(count(p, 0)),
            b'r' => {
                let top = p.get(0, 1).max(1);
                let bottom = p.get(1, self.rows as i64).max(1).min(self.rows as i64);
                if top < bottom {
                    self.top = (top - 1) as usize;
                    self.bottom = (bottom - 1) as usize;
                    self.move_to(0, 0);
                }
            }
            b'm' => self.sgr(p),
            f @ (b'h' | b'l') => {
                if p.get(0, 0) == MODE_INSERT {
                    self.insert = f == b'h';
                }
            }
            b'g' => match p.get(0, 0) {
                0 => self.tabs[self.col] = false,
                3 => self.tabs = vec![false; self.cols],
                _ => {}
            },
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            _ => {}
        }
    }
}

impl Rendition {
    /// The escape sequence that sets exactly this rendition from any
    /// prior one.
    #[must_use]
    pub fn sgr(&self) -> String {
        let mut s = String::from("\x1b[0");
        for (attr, n) in [
            (ATTR_BOLD, SGR_BOLD),
            (ATTR_FAINT, SGR_FAINT),
            (ATTR_ITALIC, SGR_ITALIC),
            (ATTR_UNDERLINE, SGR_UNDERLINE),
            (ATTR_BLINK, SGR_BLINK),
            (ATTR_INVERSE, SGR_INVERSE),
            (ATTR_INVISIBLE, SGR_INVISIBLE),
            (ATTR_STRIKE, SGR_STRIKE),
        ] {
            if self.attrs & attr != 0 {
                s.push(';');
                s.push_str(&n.to_string());
            }
        }
        write_color(&mut s, self.fg, SGR_FG_BASE, SGR_FG_BRIGHT, SGR_FG_EXT);
        write_color(&mut s, self.bg, SGR_BG_BASE, SGR_BG_BRIGHT, SGR_BG_EXT);
        s.push('m');
        s
    }
}

fn write_color(s: &mut String, c: Color, base: i64, bright: i64, ext: i64) {
    match c.kind {
        ColorKind::Default => {}
        ColorKind::Indexed if c.value < 8 => {
            s.push_str(&format!(";{}", base + i64::from(c.value)));
        }
        ColorKind::Indexed if c.value < 16 => {
            s.push_str(&format!(";{}", bright + i64::from(c.value) - 8));
        }
        ColorKind::Indexed => s.push_str(&format!(";{ext};5;{}", c.value)),
        ColorKind::Rgb => s.push_str(&format!(
            ";{ext};2;{};{};{}",
            c.value >> 16 & 0xff,
            c.value >> 8 & 0xff,
            c.value & 0xff
        )),
    }
}

#[cfg(test)]
mod tests;

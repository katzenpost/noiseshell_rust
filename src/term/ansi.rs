//! A DEC ANSI (VT500-series) escape-sequence parser: a port of the state
//! machine noiseshell_go's screen model and prediction engine use,
//! charmbracelet/x/ansi v0.11.6's `Parser`, so both implementations split
//! a byte stream into the same characters, controls and sequences.
//!
//! Its transition table is <https://vt100.net/emu/dec_ansi_parser> with
//! that library's changes: a UTF-8 state collects multi-byte characters;
//! OSC and DCS strings take bytes up to 0xff; `:` separates
//! sub-parameters; DEL is executed in the ground state; 8-bit C1 controls
//! (0x80 to 0x9f) are recognised outside UTF-8 sequences, ST (0x9c)
//! included. Only printed characters, executed controls and CSI and ESC
//! sequences reach the [`Handler`]; string sequences (OSC, DCS, SOS, PM,
//! APC) are consumed.

/// The bytes the parser reacts to by name.
pub(crate) const ESC: u8 = 0x1b;

/// Packs a parameter's "more sub-parameters follow" flag (Go's
/// `math.MinInt32` in a 64-bit `int`).
const HAS_MORE: i64 = i32::MIN as i64;
/// The value bits of a packed parameter.
const PARAM_MASK: i64 = !HAS_MORE;
/// A parameter that was not given.
const MISSING: i64 = PARAM_MASK;
/// The most parameters a sequence keeps.
const MAX_PARAMS: usize = 32;
/// The bytes of a UTF-8 character at most.
const UTF8_MAX: usize = 4;

/// Where the parser stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum State {
    Ground,
    CsiEntry,
    CsiIntermediate,
    CsiParam,
    DcsEntry,
    DcsIntermediate,
    DcsParam,
    DcsString,
    Escape,
    EscapeIntermediate,
    OscString,
    SosString,
    PmString,
    ApcString,
    Utf8,
}

const STATES: [State; 15] = [
    State::Ground,
    State::CsiEntry,
    State::CsiIntermediate,
    State::CsiParam,
    State::DcsEntry,
    State::DcsIntermediate,
    State::DcsParam,
    State::DcsString,
    State::Escape,
    State::EscapeIntermediate,
    State::OscString,
    State::SosString,
    State::PmString,
    State::ApcString,
    State::Utf8,
];

/// What a transition does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Action {
    None,
    Clear,
    Collect,
    Prefix,
    Dispatch,
    Execute,
    Start,
    Put,
    Param,
    Print,
}

const ACTIONS: [Action; 10] = [
    Action::None,
    Action::Clear,
    Action::Collect,
    Action::Prefix,
    Action::Dispatch,
    Action::Execute,
    Action::Start,
    Action::Put,
    Action::Param,
    Action::Print,
];

/// A dispatched sequence's final byte, private prefix and last
/// intermediate byte, packed as the Go parser packs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cmd(u32);

impl Cmd {
    /// The final byte.
    pub(crate) fn final_byte(self) -> u8 {
        (self.0 & 0xff) as u8
    }

    /// The private prefix (`<`, `=`, `>` or `?`), or 0.
    pub(crate) fn prefix(self) -> u8 {
        ((self.0 >> 8) & 0xff) as u8
    }

    /// The last intermediate byte (0x20 to 0x2f), or 0.
    pub(crate) fn intermediate(self) -> u8 {
        ((self.0 >> 16) & 0xff) as u8
    }
}

/// A CSI sequence's parameters, packed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Params<'a>(&'a [i64]);

impl Params<'_> {
    /// How many parameters there are.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The parameter at `i`, or `def` when it is missing or absent.
    pub(crate) fn get(&self, i: usize, def: i64) -> i64 {
        self.0.get(i).map_or(def, |p| unpack(*p, def))
    }
}

fn unpack(p: i64, def: i64) -> i64 {
    let v = p & PARAM_MASK;
    if v == MISSING { def } else { v }
}

/// What the parser reports.
pub(crate) trait Handler {
    /// A printable character.
    fn print(&mut self, c: char);
    /// A C0 or C1 control.
    fn execute(&mut self, b: u8);
    /// A control sequence.
    fn csi(&mut self, cmd: Cmd, params: Params<'_>);
    /// An escape sequence.
    fn esc(&mut self, cmd: Cmd);
}

/// The transition table: `state << 8 | byte` to `action << 4 | next`.
static TABLE: [u8; 4096] = table();

const fn set(t: &mut [u8; 4096], code: u8, state: State, action: Action, next: State) {
    t[((state as usize) << 8) | code as usize] = ((action as u8) << 4) | next as u8;
}

const fn range(t: &mut [u8; 4096], start: u8, end: u8, state: State, action: Action, next: State) {
    let mut c = start as usize;
    while c <= end as usize {
        set(t, c as u8, state, action, next);
        c += 1;
    }
}

const fn table() -> [u8; 4096] {
    use Action as A;
    use State as S;
    let mut t = [0u8; 4096]; // None, Ground
    // Anywhere.
    let mut i = 0;
    while i < STATES.len() {
        let s = STATES[i];
        set(&mut t, 0x18, s, A::Execute, S::Ground);
        set(&mut t, 0x1a, s, A::Execute, S::Ground);
        set(&mut t, 0x99, s, A::Execute, S::Ground);
        set(&mut t, 0x9a, s, A::Execute, S::Ground);
        range(&mut t, 0x80, 0x8f, s, A::Execute, S::Ground);
        range(&mut t, 0x90, 0x97, s, A::Execute, S::Ground);
        set(&mut t, 0x9c, s, A::Execute, S::Ground);
        set(&mut t, 0x1b, s, A::Clear, S::Escape);
        set(&mut t, 0x98, s, A::Start, S::SosString);
        set(&mut t, 0x9e, s, A::Start, S::PmString);
        set(&mut t, 0x9f, s, A::Start, S::ApcString);
        set(&mut t, 0x9b, s, A::Clear, S::CsiEntry);
        set(&mut t, 0x90, s, A::Clear, S::DcsEntry);
        set(&mut t, 0x9d, s, A::Start, S::OscString);
        range(&mut t, 0xc2, 0xdf, s, A::Collect, S::Utf8);
        range(&mut t, 0xe0, 0xef, s, A::Collect, S::Utf8);
        range(&mut t, 0xf0, 0xf4, s, A::Collect, S::Utf8);
        i += 1;
    }

    // Ground.
    range(&mut t, 0x00, 0x17, S::Ground, A::Execute, S::Ground);
    set(&mut t, 0x19, S::Ground, A::Execute, S::Ground);
    range(&mut t, 0x1c, 0x1f, S::Ground, A::Execute, S::Ground);
    range(&mut t, 0x20, 0x7e, S::Ground, A::Print, S::Ground);
    set(&mut t, 0x7f, S::Ground, A::Execute, S::Ground);

    // EscapeIntermediate.
    let ei = S::EscapeIntermediate;
    range(&mut t, 0x00, 0x17, ei, A::Execute, ei);
    set(&mut t, 0x19, ei, A::Execute, ei);
    range(&mut t, 0x1c, 0x1f, ei, A::Execute, ei);
    range(&mut t, 0x20, 0x2f, ei, A::Collect, ei);
    set(&mut t, 0x7f, ei, A::None, ei);
    range(&mut t, 0x30, 0x7e, ei, A::Dispatch, S::Ground);

    // Escape.
    let e = S::Escape;
    range(&mut t, 0x00, 0x17, e, A::Execute, e);
    set(&mut t, 0x19, e, A::Execute, e);
    range(&mut t, 0x1c, 0x1f, e, A::Execute, e);
    set(&mut t, 0x7f, e, A::None, e);
    range(&mut t, 0x30, 0x4f, e, A::Dispatch, S::Ground);
    range(&mut t, 0x51, 0x57, e, A::Dispatch, S::Ground);
    set(&mut t, 0x59, e, A::Dispatch, S::Ground);
    set(&mut t, 0x5a, e, A::Dispatch, S::Ground);
    set(&mut t, 0x5c, e, A::Dispatch, S::Ground);
    range(&mut t, 0x60, 0x7e, e, A::Dispatch, S::Ground);
    range(&mut t, 0x20, 0x2f, e, A::Collect, ei);
    set(&mut t, b'X', e, A::Start, S::SosString);
    set(&mut t, b'^', e, A::Start, S::PmString);
    set(&mut t, b'_', e, A::Start, S::ApcString);
    set(&mut t, b'P', e, A::Clear, S::DcsEntry);
    set(&mut t, b'[', e, A::Clear, S::CsiEntry);
    set(&mut t, b']', e, A::Start, S::OscString);

    // SOS, PM and APC strings.
    let strings = [S::SosString, S::PmString, S::ApcString];
    let mut i = 0;
    while i < strings.len() {
        let s = strings[i];
        range(&mut t, 0x00, 0x17, s, A::Put, s);
        set(&mut t, 0x19, s, A::Put, s);
        range(&mut t, 0x1c, 0x1f, s, A::Put, s);
        range(&mut t, 0x20, 0x7f, s, A::Put, s);
        set(&mut t, 0x1b, s, A::Dispatch, S::Escape);
        set(&mut t, 0x9c, s, A::Dispatch, S::Ground);
        set(&mut t, 0x18, s, A::None, S::Ground);
        set(&mut t, 0x1a, s, A::None, S::Ground);
        i += 1;
    }

    // DcsEntry.
    let de = S::DcsEntry;
    range(&mut t, 0x00, 0x07, de, A::None, de);
    range(&mut t, 0x0e, 0x17, de, A::None, de);
    set(&mut t, 0x19, de, A::None, de);
    range(&mut t, 0x1c, 0x1f, de, A::None, de);
    set(&mut t, 0x7f, de, A::None, de);
    range(&mut t, 0x20, 0x2f, de, A::Collect, S::DcsIntermediate);
    range(&mut t, 0x30, 0x3b, de, A::Param, S::DcsParam);
    range(&mut t, 0x3c, 0x3f, de, A::Prefix, S::DcsParam);
    range(&mut t, 0x08, 0x0d, de, A::Put, S::DcsString);
    set(&mut t, 0x1b, de, A::Put, S::DcsString);
    range(&mut t, 0x40, 0x7e, de, A::Start, S::DcsString);

    // DcsIntermediate.
    let di = S::DcsIntermediate;
    range(&mut t, 0x00, 0x17, di, A::None, di);
    set(&mut t, 0x19, di, A::None, di);
    range(&mut t, 0x1c, 0x1f, di, A::None, di);
    range(&mut t, 0x20, 0x2f, di, A::Collect, di);
    set(&mut t, 0x7f, di, A::None, di);
    range(&mut t, 0x30, 0x3f, di, A::Start, S::DcsString);
    range(&mut t, 0x40, 0x7e, di, A::Start, S::DcsString);

    // DcsParam.
    let dp = S::DcsParam;
    range(&mut t, 0x00, 0x17, dp, A::None, dp);
    set(&mut t, 0x19, dp, A::None, dp);
    range(&mut t, 0x1c, 0x1f, dp, A::None, dp);
    range(&mut t, 0x30, 0x3b, dp, A::Param, dp);
    set(&mut t, 0x7f, dp, A::None, dp);
    range(&mut t, 0x3c, 0x3f, dp, A::None, dp);
    range(&mut t, 0x20, 0x2f, dp, A::Collect, di);
    range(&mut t, 0x40, 0x7e, dp, A::Start, S::DcsString);

    // DcsString (passthrough).
    let ds = S::DcsString;
    range(&mut t, 0x00, 0x17, ds, A::Put, ds);
    set(&mut t, 0x19, ds, A::Put, ds);
    range(&mut t, 0x1c, 0x1f, ds, A::Put, ds);
    range(&mut t, 0x20, 0x7e, ds, A::Put, ds);
    set(&mut t, 0x7f, ds, A::Put, ds);
    range(&mut t, 0x80, 0xff, ds, A::Put, ds);
    set(&mut t, 0x1b, ds, A::Dispatch, S::Escape);
    set(&mut t, 0x9c, ds, A::Dispatch, S::Ground);
    set(&mut t, 0x18, ds, A::None, S::Ground);
    set(&mut t, 0x1a, ds, A::None, S::Ground);

    // CsiParam.
    let cp = S::CsiParam;
    range(&mut t, 0x00, 0x17, cp, A::Execute, cp);
    set(&mut t, 0x19, cp, A::Execute, cp);
    range(&mut t, 0x1c, 0x1f, cp, A::Execute, cp);
    range(&mut t, 0x30, 0x3b, cp, A::Param, cp);
    set(&mut t, 0x7f, cp, A::None, cp);
    range(&mut t, 0x3c, 0x3f, cp, A::None, cp);
    range(&mut t, 0x40, 0x7e, cp, A::Dispatch, S::Ground);
    range(&mut t, 0x20, 0x2f, cp, A::Collect, S::CsiIntermediate);

    // CsiIntermediate.
    let ci = S::CsiIntermediate;
    range(&mut t, 0x00, 0x17, ci, A::Execute, ci);
    set(&mut t, 0x19, ci, A::Execute, ci);
    range(&mut t, 0x1c, 0x1f, ci, A::Execute, ci);
    range(&mut t, 0x20, 0x2f, ci, A::Collect, ci);
    set(&mut t, 0x7f, ci, A::None, ci);
    range(&mut t, 0x40, 0x7e, ci, A::Dispatch, S::Ground);
    range(&mut t, 0x30, 0x3f, ci, A::None, S::Ground);

    // CsiEntry.
    let ce = S::CsiEntry;
    range(&mut t, 0x00, 0x17, ce, A::Execute, ce);
    set(&mut t, 0x19, ce, A::Execute, ce);
    range(&mut t, 0x1c, 0x1f, ce, A::Execute, ce);
    set(&mut t, 0x7f, ce, A::None, ce);
    range(&mut t, 0x40, 0x7e, ce, A::Dispatch, S::Ground);
    range(&mut t, 0x20, 0x2f, ce, A::Collect, ci);
    range(&mut t, 0x30, 0x3b, ce, A::Param, cp);
    range(&mut t, 0x3c, 0x3f, ce, A::Prefix, cp);

    // OscString.
    let os = S::OscString;
    range(&mut t, 0x00, 0x06, os, A::None, os);
    range(&mut t, 0x08, 0x17, os, A::None, os);
    set(&mut t, 0x19, os, A::None, os);
    range(&mut t, 0x1c, 0x1f, os, A::None, os);
    range(&mut t, 0x20, 0xff, os, A::Put, os);
    set(&mut t, 0x1b, os, A::Dispatch, S::Escape);
    set(&mut t, 0x07, os, A::Dispatch, S::Ground);
    set(&mut t, 0x9c, os, A::Dispatch, S::Ground);
    set(&mut t, 0x18, os, A::None, S::Ground);
    set(&mut t, 0x1a, os, A::None, S::Ground);
    t
}

fn transition(state: State, b: u8) -> (State, Action) {
    let v = TABLE[((state as usize) << 8) | b as usize];
    (STATES[usize::from(v & 0x0f)], ACTIONS[usize::from(v >> 4)])
}

/// The number of bytes of a UTF-8 sequence its first byte announces.
fn utf8_len(b: u8) -> Option<usize> {
    match b {
        0x00..=0x7f => Some(1),
        0xc0..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf7 => Some(4),
        _ => None,
    }
}

/// The parser. It never fails: every byte moves it somewhere.
#[derive(Debug, Clone)]
pub(crate) struct Parser {
    state: State,
    params: [i64; MAX_PARAMS],
    params_len: usize,
    cmd: u32,
    rune: [u8; UTF8_MAX],
    rune_len: usize,
}

impl Default for Parser {
    fn default() -> Parser {
        Parser {
            state: State::Ground,
            params: [MISSING; MAX_PARAMS],
            params_len: 0,
            cmd: 0,
            rune: [0; UTF8_MAX],
            rune_len: 0,
        }
    }
}

impl Parser {
    /// Feeds one byte.
    pub(crate) fn advance(&mut self, b: u8, h: &mut impl Handler) {
        if self.state == State::Utf8 {
            self.advance_utf8(b, h);
            return;
        }
        let (next, action) = transition(self.state, b);
        if self.state != next {
            // Entering a sequence from Escape: Escape's own parameters go.
            if self.state == State::Escape {
                self.perform(Action::Clear, next, b, h);
            }
            if action == Action::Put && self.state == State::DcsEntry && next == State::DcsString {
                self.perform(Action::Start, next, 0, h);
            }
        }
        if b == ESC && self.state == State::Escape {
            // Two ESCs in a row.
            self.perform(Action::Execute, next, b, h);
        } else {
            self.perform(action, next, b, h);
        }
        self.state = next;
    }

    fn collect_rune(&mut self, b: u8) {
        if self.rune_len < UTF8_MAX {
            self.rune[self.rune_len] = b;
            self.rune_len += 1;
        }
    }

    fn advance_utf8(&mut self, b: u8, h: &mut impl Handler) {
        self.collect_rune(b);
        // The first byte came from the table, so it announces 2 to 4.
        let want = utf8_len(self.rune[0]).unwrap_or(1);
        if self.rune_len < want {
            return;
        }
        let c = std::str::from_utf8(&self.rune[..want])
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        h.print(c);
        self.state = State::Ground;
        self.rune_len = 0;
    }

    fn perform(&mut self, action: Action, next: State, b: u8, h: &mut impl Handler) {
        match action {
            Action::None | Action::Put => {}
            Action::Clear => {
                self.params[0] = MISSING;
                self.params_len = 0;
                self.cmd = 0;
            }
            Action::Print => {
                self.cmd = u32::from(b);
                h.print(char::from(b));
            }
            Action::Execute => {
                self.cmd = u32::from(b);
                h.execute(b);
            }
            Action::Prefix => {
                // Only the last prefix is kept.
                self.cmd = (self.cmd & !(0xff << 8)) | (u32::from(b) << 8);
            }
            Action::Collect => {
                if next == State::Utf8 {
                    self.rune_len = 0;
                    self.collect_rune(b);
                } else {
                    // Only the last intermediate byte is kept.
                    self.cmd = (self.cmd & !(0xff << 16)) | (u32::from(b) << 16);
                }
            }
            Action::Param => self.param(b),
            Action::Start => {
                // String data is not kept; a DCS final byte is.
                if matches!(
                    self.state,
                    State::DcsEntry | State::DcsIntermediate | State::DcsParam | State::DcsString
                ) {
                    self.cmd |= u32::from(b);
                } else {
                    self.cmd = MISSING as u32;
                }
            }
            Action::Dispatch => {
                if (self.params_len > 0 && self.params_len < MAX_PARAMS - 1)
                    || (self.params_len == 0 && self.params[0] != MISSING)
                {
                    self.params_len += 1;
                }
                match self.state {
                    State::CsiEntry | State::CsiParam | State::CsiIntermediate => {
                        self.cmd |= u32::from(b);
                        let params = Params(&self.params[..self.params_len.min(MAX_PARAMS)]);
                        h.csi(Cmd(self.cmd), params);
                    }
                    State::Escape | State::EscapeIntermediate => {
                        self.cmd |= u32::from(b);
                        h.esc(Cmd(self.cmd));
                    }
                    _ => {}
                }
            }
        }
    }

    fn param(&mut self, b: u8) {
        let i = self.params_len;
        if i >= MAX_PARAMS {
            return;
        }
        if b.is_ascii_digit() {
            if self.params[i] == MISSING {
                self.params[i] = 0;
            }
            self.params[i] = self.params[i]
                .wrapping_mul(10)
                .wrapping_add(i64::from(b - b'0'));
        }
        if b == b':' {
            self.params[i] |= HAS_MORE;
        }
        if b == b';' || b == b':' {
            self.params_len += 1;
            if self.params_len < MAX_PARAMS {
                self.params[self.params_len] = MISSING;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records what the parser reports, as text.
    #[derive(Default)]
    struct Log(Vec<String>);

    impl Handler for Log {
        fn print(&mut self, c: char) {
            self.0.push(format!("print {c}"));
        }
        fn execute(&mut self, b: u8) {
            self.0.push(format!("exec {b:02x}"));
        }
        fn csi(&mut self, cmd: Cmd, params: Params<'_>) {
            let p: Vec<String> = (0..params.len())
                .map(|i| params.get(i, -1).to_string())
                .collect();
            let prefix = if cmd.prefix() == 0 {
                String::new()
            } else {
                char::from(cmd.prefix()).to_string()
            };
            self.0.push(format!(
                "csi {prefix}{} {}",
                p.join(";"),
                char::from(cmd.final_byte())
            ));
        }
        fn esc(&mut self, cmd: Cmd) {
            let inter = if cmd.intermediate() == 0 {
                String::new()
            } else {
                char::from(cmd.intermediate()).to_string()
            };
            self.0
                .push(format!("esc {inter}{}", char::from(cmd.final_byte())));
        }
    }

    fn parse(bytes: &[u8]) -> Vec<String> {
        let mut p = Parser::default();
        let mut log = Log::default();
        for b in bytes {
            p.advance(*b, &mut log);
        }
        log.0
    }

    #[test]
    fn prints_controls_and_sequences() {
        assert_eq!(
            parse(b"a\r\n\x1b[1;31m\x1b[?1049h\x1b(0\x1b7\x7f"),
            [
                "print a",
                "exec 0d",
                "exec 0a",
                "csi 1;31 m",
                "csi ?1049 h",
                "esc (0",
                "esc 7",
                "exec 7f"
            ]
        );
    }

    #[test]
    fn missing_and_sub_parameters() {
        assert_eq!(parse(b"\x1b[m\x1b[;5H"), ["csi  m", "csi -1;5 H"]);
        assert_eq!(
            parse(b"\x1b[38:2:1:2:3m"),
            ["csi 38;2;1;2;3 m"],
            "colon sub-parameters"
        );
    }

    #[test]
    fn utf8_and_c1() {
        assert_eq!(
            parse("é界\u{1F600}".as_bytes()),
            ["print é", "print 界", "print \u{1F600}"]
        );
        // A bad continuation is swallowed into a replacement character.
        assert_eq!(parse(b"\xe2\x41\x42c"), ["print \u{FFFD}", "print c"]);
        // C1 controls outside UTF-8: NEL, CSI.
        assert_eq!(parse(b"\x85\x9b2J"), ["exec 85", "csi 2 J"]);
    }

    #[test]
    fn strings_are_consumed() {
        assert_eq!(
            parse(b"\x1b]0;title\x07x\x1bPq#0\x1b\\y"),
            ["print x", "esc \\", "print y"]
        );
    }

    #[test]
    fn two_escapes_execute_the_first() {
        assert_eq!(parse(b"\x1b\x1bc"), ["exec 1b", "esc c"]);
    }
}

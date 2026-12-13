//! Program Resume Protocol reports (OSC 7577, revision 0.6), as
//! noiseshell_go's `osc7577`: a program tells a terminal that set
//! `OSC7577_TOKEN` which command brings it back after the terminal
//! restarts, and clears that on a normal quit. Reports are authenticated
//! with SHA-256 over the body and the token, so output that does not know
//! the token (a remote host's) cannot plant a command.

use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// The variable a supporting terminal sets.
pub const ENV_TOKEN: &str = "OSC7577_TOKEN";
/// The longest sequence, opener and terminator included, that every
/// terminal must accept.
pub const MAX_SEQUENCE: usize = 2048;

const MIN_TOKEN: usize = 22;
const MAX_TOKEN: usize = 64;
const OPENER: &str = "\x1b]7577;";
const TERMINATOR: &str = "\x1b\\";
const PAIR_SEP: &str = ":";
const ARGV_SEP: &str = ",";

/// Why a report cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A token outside 22-64 `[A-Za-z0-9_-]`.
    #[error("osc7577: malformed token")]
    Token,
    /// An empty argv, a first element that is not a bare command name or
    /// an absolute path, or a control character.
    #[error(
        "osc7577: argv must start with a command name or absolute path and hold no control characters"
    )]
    Argv,
    /// A relative or unprintable working directory.
    #[error("osc7577: cwd must be an absolute path without control characters")]
    Cwd,
    /// The report exceeds [`MAX_SEQUENCE`].
    #[error("osc7577: report longer than terminals must accept")]
    TooLong,
}

/// The terminal's token, when it supports resume. The token is not to be
/// passed on: the client leaves it out of what it forwards (`SendEnv`).
#[must_use]
pub fn token() -> Option<String> {
    std::env::var(ENV_TOKEN).ok().filter(|t| !t.is_empty())
}

/// The sequence that asks the terminal to resume `argv` in `cwd` (empty
/// for none) when it restarts. `pid` is the owning process and `now` the
/// current Unix time; build a fresh report each time, never resend one.
///
/// # Errors
///
/// [`Error::Argv`], [`Error::Cwd`], [`Error::Token`], [`Error::TooLong`].
pub fn report(
    token: &str,
    pid: u32,
    now: i64,
    argv: &[String],
    cwd: &str,
) -> Result<String, Error> {
    let first = argv.first().ok_or(Error::Argv)?;
    if !program_ok(first) {
        return Err(Error::Argv);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut enc = Vec::with_capacity(argv.len());
    for a in argv {
        if !printable(a) {
            return Err(Error::Argv);
        }
        enc.push(b64.encode(a.as_bytes()));
    }
    let mut body = format!("{}{PAIR_SEP}argv={}", head(pid, now), enc.join(ARGV_SEP));
    if !cwd.is_empty() {
        if !cwd.starts_with('/') || !printable(cwd) {
            return Err(Error::Cwd);
        }
        body.push_str(&format!("{PAIR_SEP}cwd={}", b64.encode(cwd.as_bytes())));
    }
    seal(token, &body)
}

/// The sequence that withdraws `pid`'s report: send it on a normal quit,
/// not on a hangup, a termination signal or a lost terminal.
///
/// # Errors
///
/// [`Error::Token`], [`Error::TooLong`].
pub fn clear(token: &str, pid: u32, now: i64) -> Result<String, Error> {
    seal(token, &format!("{}{PAIR_SEP}clear=1", head(pid, now)))
}

fn head(pid: u32, now: i64) -> String {
    format!("pid={pid}{PAIR_SEP}time={now}")
}

/// Appends the MAC, SHA-256(body ":" token) in lower-case hex, and frames
/// the body.
fn seal(token: &str, body: &str) -> Result<String, Error> {
    if !token_ok(token) {
        return Err(Error::Token);
    }
    let mut h = Sha256::new();
    h.update(body.as_bytes());
    h.update(PAIR_SEP.as_bytes());
    h.update(token.as_bytes());
    let mac: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let s = format!("{OPENER}{body}:mac={mac}{TERMINATOR}");
    if s.len() > MAX_SEQUENCE {
        return Err(Error::TooLong);
    }
    Ok(s)
}

fn token_ok(t: &str) -> bool {
    (MIN_TOKEN..=MAX_TOKEN).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A bare command name (no slash, no leading dash) or an absolute path.
fn program_ok(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('-') && (p.starts_with('/') || !p.contains('/'))
}

/// No C0, DEL or C1 controls (Rust strings are valid UTF-8, which the
/// terminal also requires).
fn printable(s: &str) -> bool {
    !s.chars()
        .any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)))
}

// Bytes the stream parser acts on (ECMA-48, as VT500-style terminals parse
// it; 8-bit C1 controls are not recognised, since in UTF-8 those bytes are
// continuation bytes).
const BYTE_BEL: u8 = 0x07;
const BYTE_CAN: u8 = 0x18;
const BYTE_SUB: u8 = 0x1a;
const BYTE_ESC: u8 = 0x1b;
const BYTE_ST: u8 = b'\\';
const BYTE_CSI: u8 = b'[';
/// Introducers of the string sequences, ended by BEL or ST: OSC, DCS, SOS,
/// PM and APC.
const STRING_INTRODUCERS: &[u8] = b"]PX^_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    /// After ESC.
    Esc,
    /// ESC and intermediates.
    EscInter,
    /// ESC [.
    Csi,
    /// OSC, DCS, SOS, PM, APC body.
    String,
    /// ESC inside a string: ST, or a new sequence.
    StringEsc,
}

/// A writer that can insert a sequence of its own between the sequences
/// of the stream written through it, never inside one: a report sent while
/// the remote side's output is in the middle of an escape sequence or a
/// UTF-8 character waits until that ends. It is safe for concurrent use.
pub struct Splicer<W: Write> {
    inner: Mutex<Inner<W>>,
}

struct Inner<W> {
    w: W,
    state: State,
    /// Continuation bytes still due.
    utf8: u8,
    pending: String,
}

impl<W: Write> std::fmt::Debug for Splicer<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Splicer").finish_non_exhaustive()
    }
}

impl<W: Write> Splicer<W> {
    /// Wraps `w`.
    pub fn new(w: W) -> Splicer<W> {
        Splicer {
            inner: Mutex::new(Inner {
                w,
                state: State::Ground,
                utf8: 0,
                pending: String::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<W>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Passes `p` on, sending a waiting sequence at the first point in `p`
    /// where the stream is between sequences.
    ///
    /// # Errors
    ///
    /// The wrapped writer's.
    pub fn write_stream(&self, p: &[u8]) -> io::Result<usize> {
        let mut s = self.lock();
        if s.pending.is_empty() {
            let n = s.w.write(p)?;
            s.step_all(&p[..n]);
            return Ok(n);
        }
        let mut cut = p.len();
        for (i, b) in p.iter().enumerate() {
            s.step(*b);
            if s.at_ground() {
                cut = i + 1;
                break;
            }
        }
        s.w.write_all(&p[..cut])?;
        s.flush_pending();
        s.w.write_all(&p[cut..])?;
        let rest = &p[cut..];
        s.step_all(rest);
        Ok(p.len())
    }

    /// Sends `seq` now if the stream is between sequences, or after the
    /// write that ends the current one. A later splice replaces a waiting
    /// one.
    pub fn splice(&self, seq: &str) {
        let mut s = self.lock();
        s.pending = seq.to_string();
        s.flush_pending();
    }

    /// Writes straight through, outside the stream (a report while nothing
    /// else writes).
    ///
    /// # Errors
    ///
    /// The wrapped writer's.
    pub fn flush_writer(&self) -> io::Result<()> {
        self.lock().w.flush()
    }
}

impl<W: Write> Inner<W> {
    fn step_all(&mut self, p: &[u8]) {
        for b in p {
            self.step(*b);
        }
    }

    fn at_ground(&self) -> bool {
        self.state == State::Ground && self.utf8 == 0
    }

    fn flush_pending(&mut self) {
        if self.pending.is_empty() || !self.at_ground() {
            return;
        }
        let seq = std::mem::take(&mut self.pending);
        let _ = self.w.write_all(seq.as_bytes());
        let _ = self.w.flush();
    }

    fn step(&mut self, b: u8) {
        if self.utf8 > 0 {
            if b & 0xc0 == 0x80 {
                self.utf8 -= 1;
                return;
            }
            // Malformed: the terminal resynchronises on this byte.
            self.utf8 = 0;
        }
        match b {
            BYTE_CAN | BYTE_SUB => {
                self.state = State::Ground;
                return;
            }
            BYTE_ESC => {
                self.state = if self.state == State::String {
                    State::StringEsc
                } else {
                    State::Esc
                };
                return;
            }
            _ => {}
        }
        match self.state {
            State::Ground => {
                self.utf8 = match b {
                    0xf8.. => 0,
                    0xf0.. => 3,
                    0xe0.. => 2,
                    0xc0.. => 1,
                    _ => 0,
                };
            }
            State::Esc | State::StringEsc => {
                self.state = if self.state == State::StringEsc && b == BYTE_ST {
                    State::Ground
                } else if b == BYTE_CSI {
                    State::Csi
                } else if STRING_INTRODUCERS.contains(&b) {
                    State::String
                } else if (0x20..=0x2f).contains(&b) {
                    State::EscInter
                } else {
                    State::Ground
                };
            }
            State::EscInter => {
                if !(0x20..=0x2f).contains(&b) {
                    self.state = State::Ground;
                }
            }
            State::Csi => {
                if (0x40..=0x7e).contains(&b) {
                    self.state = State::Ground;
                }
            }
            State::String => {
                if b == BYTE_BEL {
                    self.state = State::Ground;
                }
            }
        }
    }
}

impl<W: Write> Write for &Splicer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_stream(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_writer()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    /// The token of the specification's examples (revision 0.6).
    const SPEC_TOKEN: &str = "dummy-token-replace-me";
    const SPEC_PID: u32 = 74877;
    const SPEC_TIME: i64 = 1_795_543_200;

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn spec_vectors() {
        let cases = [
            (
                clear(SPEC_TOKEN, SPEC_PID, SPEC_TIME),
                "pid=74877:time=1795543200:clear=1",
                "c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93",
            ),
            (
                report(
                    SPEC_TOKEN,
                    SPEC_PID,
                    SPEC_TIME,
                    &argv(&["lazygit"]),
                    "/home/user/src/project",
                ),
                "pid=74877:time=1795543200:argv=bGF6eWdpdA==:cwd=L2hvbWUvdXNlci9zcmMvcHJvamVjdA==",
                "35cb909805c380336efd3689a125acc774a9dec8422a1d21492ebec06ca758e1",
            ),
            (
                report(
                    SPEC_TOKEN,
                    90412,
                    SPEC_TIME,
                    &argv(&["resume-wrap", "ssh", "devbox"]),
                    "",
                ),
                "pid=90412:time=1795543200:argv=cmVzdW1lLXdyYXA=,c3No,ZGV2Ym94",
                "e76149d0ba54a83570ffab0583867dacdfa23928ba9d18604f0badea88b62b65",
            ),
        ];
        for (got, body, mac) in cases {
            assert_eq!(got.unwrap(), format!("\x1b]7577;{body}:mac={mac}\x1b\\"));
        }
    }

    #[test]
    fn report_rejects() {
        let long = "x".repeat(MAX_SEQUENCE);
        let bad_alphabet = format!("{}!", "a".repeat(30));
        let cases: [(&str, &str, Vec<String>, &str, Error); 9] = [
            ("no argv", SPEC_TOKEN, vec![], "", Error::Argv),
            ("empty program", SPEC_TOKEN, argv(&[""]), "", Error::Argv),
            (
                "relative program",
                SPEC_TOKEN,
                argv(&["./noisesh"]),
                "",
                Error::Argv,
            ),
            (
                "dash program",
                SPEC_TOKEN,
                argv(&["-noisesh"]),
                "",
                Error::Argv,
            ),
            (
                "control character",
                SPEC_TOKEN,
                argv(&["noisesh", "a\nb"]),
                "",
                Error::Argv,
            ),
            (
                "relative cwd",
                SPEC_TOKEN,
                argv(&["noisesh"]),
                "home",
                Error::Cwd,
            ),
            ("short token", "short", argv(&["noisesh"]), "", Error::Token),
            (
                "token alphabet",
                &bad_alphabet,
                argv(&["noisesh"]),
                "",
                Error::Token,
            ),
            (
                "too long",
                SPEC_TOKEN,
                argv(&["noisesh", &long]),
                "",
                Error::TooLong,
            ),
        ];
        for (name, token, a, cwd, want) in cases {
            assert_eq!(
                report(token, SPEC_PID, SPEC_TIME, &a, cwd),
                Err(want),
                "{name}"
            );
        }
    }

    const MARK: &str = "<R>";

    fn spliced(before: &[u8], after: &[u8]) -> Vec<u8> {
        let s = Splicer::new(Vec::new());
        (&s).write_all(before).unwrap();
        s.splice(MARK);
        (&s).write_all(after).unwrap();
        s.inner.into_inner().unwrap().w
    }

    #[test]
    fn splice_waits_for_sequence_end() {
        type Case = (&'static str, &'static [u8], &'static [u8], &'static [u8]);
        let cases: [Case; 10] = [
            ("ground", b"abc", b"def", b"abc<R>def"),
            ("csi", b"\x1b[3", b"1mX", b"\x1b[31m<R>X"),
            ("csi with intermediate", b"\x1b[?25", b"h", b"\x1b[?25h<R>"),
            ("esc", b"\x1b", b"7", b"\x1b7<R>"),
            ("esc intermediate", b"\x1b(", b"B", b"\x1b(B<R>"),
            ("osc bel", b"\x1b]0;tit", b"le\x07", b"\x1b]0;title\x07<R>"),
            ("osc st", b"\x1b]0;t\x1b", b"\\", b"\x1b]0;t\x1b\\<R>"),
            ("dcs", b"\x1bPq#0", b"\x1b\\", b"\x1bPq#0\x1b\\<R>"),
            ("utf8", b"\xe2\x82", b"\xac", b"\xe2\x82\xac<R>"),
            ("can aborts", b"\x1b[3", b"\x18", b"\x1b[3\x18<R>"),
        ];
        for (name, before, after, want) in cases {
            assert_eq!(
                String::from_utf8_lossy(&spliced(before, after)),
                String::from_utf8_lossy(want),
                "{name}"
            );
        }
    }

    #[test]
    fn splice_latest_wins() {
        let s = Splicer::new(Vec::new());
        (&s).write_all(b"\x1b[").unwrap();
        s.splice("old");
        s.splice("new");
        (&s).write_all(b"m").unwrap();
        assert_eq!(s.inner.into_inner().unwrap().w, b"\x1b[mnew");
    }

    /// Whole sequences written from one thread and splices from another:
    /// no splice lands inside a sequence.
    #[test]
    fn splice_concurrent() {
        const N: usize = 200;
        let s = Arc::new(Splicer::new(Vec::new()));
        let writer = {
            let s = Arc::clone(&s);
            thread::spawn(move || {
                for _ in 0..N {
                    (&*s).write_all(b"\x1b[3").unwrap();
                    (&*s).write_all(b"1m|").unwrap();
                }
            })
        };
        for _ in 0..N {
            s.splice(MARK);
        }
        writer.join().unwrap();
        let s = Arc::try_unwrap(s).unwrap();
        let got = String::from_utf8(s.inner.into_inner().unwrap().w).unwrap();
        assert_eq!(got.replace(MARK, ""), "\x1b[31m|".repeat(N), "{got:?}");
    }
}

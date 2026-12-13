//! The confirm prompt for `--confirm` keys, on the agent's controlling
//! terminal (spec section 12).
//!
//! One prompt is shown at a time. A prompt is bound to its request's
//! deadline: a request whose deadline passes while it waits for its turn
//! is never shown, the input typed before the prompt appeared is discarded
//! (`TCIFLUSH`), so a line typed early cannot answer it, and the read ends
//! at the deadline. These are the fixes of Go's TLA+ model
//! (`models/tla_plus/agent`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Instant;

use crate::sys;

/// Shown on the terminal for a confirm key: the key fingerprint, the
/// destination and the operation.
pub const PROMPT_FORMAT: &str =
    "noisesh-agent: allow use of key {fingerprint} for {dest} ({op})? (yes/no) ";
/// Follows a prompt whose answer no longer counts.
pub const EXPIRED: &str = "\n(no answer in time: refused)\n";
/// The only affirmative answer.
const YES: &str = "yes";
/// Where a confirm prompt goes.
const TTY_PATH: &str = "/dev/tty";
/// The longest answer line read.
const MAX_ANSWER: usize = 1024;

/// Asks whether a confirm-required key may be used. `deadline` is when the
/// store stops waiting for the answer.
pub trait Confirmer: Send + Sync {
    /// Returns whether the use is allowed.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no answer by the deadline or the
    /// terminal fails; the use is then refused.
    fn confirm(
        &self,
        dest: &str,
        fingerprint: &str,
        op: &str,
        deadline: Instant,
    ) -> io::Result<bool>;
}

/// What a confirm prompt needs of the terminal.
pub trait Terminal: Write + Send {
    /// Drops the input typed but not yet read.
    ///
    /// # Errors
    ///
    /// Returns the terminal's error.
    fn discard_input(&mut self) -> io::Result<()>;

    /// Reads up to `buf.len()` bytes, waiting until `deadline` at most
    /// (`TimedOut` after it).
    ///
    /// # Errors
    ///
    /// Returns the terminal's error, or `TimedOut`.
    fn read_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize>;
}

/// The controlling terminal, `/dev/tty`.
struct Tty(File);

impl Write for Tty {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Terminal for Tty {
    fn discard_input(&mut self) -> io::Result<()> {
        sys::discard_input(&self.0)
    }

    fn read_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        use std::os::fd::AsFd;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !sys::poll_readable(&[self.0.as_fd()], Some(left))?[0] {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.read(buf)
    }
}

fn open_tty() -> io::Result<Box<dyn Terminal>> {
    let file = OpenOptions::new().read(true).write(true).open(TTY_PATH)?;
    Ok(Box::new(Tty(file)))
}

/// A confirmer on the controlling terminal, or `None` (so confirm keys are
/// refused) when the process has none, as ssh-agent does.
#[must_use]
pub fn terminal_confirmer() -> Option<TtyConfirmer> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open(TTY_PATH)
        .ok()?;
    sys::is_terminal(&tty).then(|| TtyConfirmer::new(Box::new(open_tty)))
}

/// Opens the terminal for one prompt.
pub type OpenTerminal = Box<dyn Fn() -> io::Result<Box<dyn Terminal>> + Send + Sync>;

/// Asks one prompt at a time on the terminal its opener returns.
pub struct TtyConfirmer {
    open: OpenTerminal,
    busy: Mutex<bool>,
    turn: Condvar,
}

impl TtyConfirmer {
    /// A confirmer prompting on what `open` returns.
    #[must_use]
    pub fn new(open: OpenTerminal) -> TtyConfirmer {
        TtyConfirmer {
            open,
            busy: Mutex::new(false),
            turn: Condvar::new(),
        }
    }

    /// Waits for the prompt turn until `deadline`; `false` if it passed.
    fn take_turn(&self, deadline: Instant) -> bool {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        while *busy {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            busy = self
                .turn
                .wait_timeout(busy, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        // The turn may have come just as the request ended.
        if Instant::now() >= deadline {
            return false;
        }
        *busy = true;
        true
    }

    fn give_turn(&self) {
        *self.busy.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.turn.notify_one();
    }

    fn prompt(
        &self,
        dest: &str,
        fingerprint: &str,
        op: &str,
        deadline: Instant,
    ) -> io::Result<bool> {
        let mut tty = (self.open)()?;
        tty.discard_input()?;
        let dest = if dest.is_empty() {
            "(unspecified)"
        } else {
            dest
        };
        let prompt = PROMPT_FORMAT
            .replace("{fingerprint}", fingerprint)
            .replace("{dest}", dest)
            .replace("{op}", op);
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        match read_line(&mut *tty, deadline) {
            Ok(line) => Ok(line.trim() == YES),
            Err(e) => {
                // Say so, so a late answer to the prompt left on screen is
                // not mistaken for one that counted.
                let _ = tty.write_all(EXPIRED.as_bytes());
                Err(e)
            }
        }
    }
}

impl Confirmer for TtyConfirmer {
    fn confirm(
        &self,
        dest: &str,
        fingerprint: &str,
        op: &str,
        deadline: Instant,
    ) -> io::Result<bool> {
        if !self.take_turn(deadline) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let answer = self.prompt(dest, fingerprint, op, deadline);
        self.give_turn();
        answer
    }
}

/// Reads one line, up to its newline, by `deadline`.
fn read_line(tty: &mut dyn Terminal, deadline: Instant) -> io::Result<String> {
    let mut line = Vec::new();
    let mut buf = [0; 64];
    loop {
        let n = match tty.read_until(&mut buf, deadline) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if let Some(end) = buf[..n].iter().position(|b| *b == b'\n') {
            line.extend_from_slice(&buf[..end]);
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        line.extend_from_slice(&buf[..n]);
        if line.len() > MAX_ANSWER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "answer too long",
            ));
        }
    }
}

//! Terminals: RFC 4254 section 8 terminal modes to and from termios, raw
//! mode for the client's terminal, and window sizes, as noiseshell_go's
//! `term` does it.
//!
//! A mode the platform lacks is skipped in both directions, as in Go:
//! IUTF8 exists only on Linux there, and speeds travel only from BSD and
//! macOS (Go's Linux termios has no speed fields).
//!
//! [`screen`] is the screen model predictive echo checks its predictions
//! against (phase 5b).

pub(crate) mod ansi;
pub mod screen;

pub use screen::{Cell, Rendition, Screen, ScreenModes, rune_width};

use std::collections::BTreeMap;
use std::os::fd::AsFd;

use rustix::termios::{
    self, ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, SpecialCodeIndex,
    Termios, Winsize,
};

/// The `TERM` a pty gets when the client's is unset.
pub const DEFAULT_TERM: &str = "vt100";
/// The environment variable that names the terminal type.
pub const ENV_TERM: &str = "TERM";

/// RFC 4254 opcodes, opcode to value.
pub type Modes = BTreeMap<u8, u32>;

/// The input speed opcode (`TTY_OP_ISPEED`).
pub const OP_ISPEED: u8 = 128;
/// The output speed opcode (`TTY_OP_OSPEED`).
pub const OP_OSPEED: u8 = 129;

/// Which termios word a flag opcode lives in.
#[derive(Clone, Copy)]
enum Flag {
    Input(InputModes),
    Output(OutputModes),
    Control(ControlModes),
    Local(LocalModes),
}

/// The flag opcodes (30 to 93) this platform has.
fn flag_modes() -> Vec<(u8, Flag)> {
    // IUTF8 is added on Linux only.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut modes = vec![
        (30, Flag::Input(InputModes::IGNPAR)),
        (31, Flag::Input(InputModes::PARMRK)),
        (32, Flag::Input(InputModes::INPCK)),
        (33, Flag::Input(InputModes::ISTRIP)),
        (34, Flag::Input(InputModes::INLCR)),
        (35, Flag::Input(InputModes::IGNCR)),
        (36, Flag::Input(InputModes::ICRNL)),
        (38, Flag::Input(InputModes::IXON)),
        (39, Flag::Input(InputModes::IXANY)),
        (40, Flag::Input(InputModes::IXOFF)),
        (41, Flag::Input(InputModes::IMAXBEL)),
        (50, Flag::Local(LocalModes::ISIG)),
        (51, Flag::Local(LocalModes::ICANON)),
        (53, Flag::Local(LocalModes::ECHO)),
        (54, Flag::Local(LocalModes::ECHOE)),
        (55, Flag::Local(LocalModes::ECHOK)),
        (56, Flag::Local(LocalModes::ECHONL)),
        (57, Flag::Local(LocalModes::NOFLSH)),
        (58, Flag::Local(LocalModes::TOSTOP)),
        (59, Flag::Local(LocalModes::IEXTEN)),
        (60, Flag::Local(LocalModes::ECHOCTL)),
        (61, Flag::Local(LocalModes::ECHOKE)),
        (62, Flag::Local(LocalModes::PENDIN)),
        (70, Flag::Output(OutputModes::OPOST)),
        (72, Flag::Output(OutputModes::ONLCR)),
        (73, Flag::Output(OutputModes::OCRNL)),
        (74, Flag::Output(OutputModes::ONOCR)),
        (75, Flag::Output(OutputModes::ONLRET)),
        (90, Flag::Control(ControlModes::CS7)),
        (91, Flag::Control(ControlModes::CS8)),
        (92, Flag::Control(ControlModes::PARENB)),
        (93, Flag::Control(ControlModes::PARODD)),
    ];
    #[cfg(target_os = "linux")]
    modes.push((42, Flag::Input(InputModes::IUTF8)));
    modes
}

/// The control character opcodes (1 to 18).
fn cc_modes() -> [(u8, SpecialCodeIndex); 14] {
    [
        (1, SpecialCodeIndex::VINTR),
        (2, SpecialCodeIndex::VQUIT),
        (3, SpecialCodeIndex::VERASE),
        (4, SpecialCodeIndex::VKILL),
        (5, SpecialCodeIndex::VEOF),
        (6, SpecialCodeIndex::VEOL),
        (7, SpecialCodeIndex::VEOL2),
        (8, SpecialCodeIndex::VSTART),
        (9, SpecialCodeIndex::VSTOP),
        (10, SpecialCodeIndex::VSUSP),
        (12, SpecialCodeIndex::VREPRINT),
        (13, SpecialCodeIndex::VWERASE),
        (14, SpecialCodeIndex::VLNEXT),
        (18, SpecialCodeIndex::VDISCARD),
    ]
}

fn flag_set(t: &Termios, flag: Flag) -> bool {
    match flag {
        Flag::Input(f) => t.input_modes.contains(f),
        Flag::Output(f) => t.output_modes.contains(f),
        Flag::Control(f) => t.control_modes.contains(f),
        Flag::Local(f) => t.local_modes.contains(f),
    }
}

fn set_flag(t: &mut Termios, flag: Flag, on: bool) {
    match flag {
        Flag::Input(f) => t.input_modes.set(f, on),
        Flag::Output(f) => t.output_modes.set(f, on),
        Flag::Control(f) => t.control_modes.set(f, on),
        Flag::Local(f) => t.local_modes.set(f, on),
    }
}

/// The modes of a termios, as RFC 4254 opcodes.
#[must_use]
pub fn modes_from(t: &Termios) -> Modes {
    let mut modes = Modes::new();
    for (op, flag) in flag_modes() {
        if flag_bits_nonzero(flag) {
            modes.insert(op, u32::from(flag_set(t, flag)));
        }
    }
    for (op, index) in cc_modes() {
        modes.insert(op, u32::from(t.special_codes[index]));
    }
    if !cfg!(target_os = "linux") {
        let (input, output) = (t.input_speed(), t.output_speed());
        if input != 0 || output != 0 {
            modes.insert(OP_ISPEED, input);
            modes.insert(OP_OSPEED, output);
        }
    }
    modes
}

fn flag_bits_nonzero(flag: Flag) -> bool {
    match flag {
        Flag::Input(f) => !f.is_empty(),
        Flag::Output(f) => !f.is_empty(),
        Flag::Control(f) => !f.is_empty(),
        Flag::Local(f) => !f.is_empty(),
    }
}

/// Sets the modes on a termios; opcodes the platform lacks are skipped.
pub fn apply_to(t: &mut Termios, modes: &Modes) {
    let flags = flag_modes();
    let ccs = cc_modes();
    for (&op, &value) in modes {
        if let Some((_, flag)) = flags.iter().find(|(o, _)| *o == op) {
            if flag_bits_nonzero(*flag) {
                set_flag(t, *flag, value != 0);
            }
            continue;
        }
        if let Some((_, index)) = ccs.iter().find(|(o, _)| *o == op) {
            t.special_codes[*index] = u8::try_from(value).unwrap_or(u8::MAX);
        }
    }
    if !cfg!(target_os = "linux") {
        if let Some(&speed) = modes.get(&OP_ISPEED).filter(|s| **s != 0) {
            let _ = t.set_input_speed(speed);
        }
        if let Some(&speed) = modes.get(&OP_OSPEED).filter(|s| **s != 0) {
            let _ = t.set_output_speed(speed);
        }
    }
}

/// Reads a terminal's modes.
///
/// # Errors
///
/// Fails if `fd` is not a terminal.
pub fn read_modes(fd: impl AsFd) -> std::io::Result<Modes> {
    Ok(modes_from(&termios::tcgetattr(fd)?))
}

/// Sets a terminal's modes from the map.
///
/// # Errors
///
/// Fails if `fd` is not a terminal.
pub fn apply_modes(fd: impl AsFd, modes: &Modes) -> std::io::Result<()> {
    let fd = fd.as_fd();
    let mut t = termios::tcgetattr(fd)?;
    apply_to(&mut t, modes);
    termios::tcsetattr(fd, OptionalActions::Now, &t)?;
    Ok(())
}

/// Whether `fd` is a terminal.
#[must_use]
pub fn is_terminal(fd: impl AsFd) -> bool {
    termios::isatty(fd)
}

/// A terminal's size in characters and pixels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Size {
    /// Width in characters.
    pub cols: u32,
    /// Height in characters.
    pub rows: u32,
    /// Width in pixels.
    pub x_pixels: u32,
    /// Height in pixels.
    pub y_pixels: u32,
}

/// A terminal's size.
///
/// # Errors
///
/// Fails if `fd` is not a terminal.
pub fn get_size(fd: impl AsFd) -> std::io::Result<Size> {
    let w = termios::tcgetwinsize(fd)?;
    Ok(Size {
        cols: u32::from(w.ws_col),
        rows: u32::from(w.ws_row),
        x_pixels: u32::from(w.ws_xpixel),
        y_pixels: u32::from(w.ws_ypixel),
    })
}

/// Sets a terminal's size; values beyond 16 bits are clamped.
///
/// # Errors
///
/// Fails if `fd` is not a terminal.
pub fn set_size(fd: impl AsFd, size: Size) -> std::io::Result<()> {
    let clamp = |v: u32| u16::try_from(v).unwrap_or(u16::MAX);
    termios::tcsetwinsize(
        fd,
        Winsize {
            ws_row: clamp(size.rows),
            ws_col: clamp(size.cols),
            ws_xpixel: clamp(size.x_pixels),
            ws_ypixel: clamp(size.y_pixels),
        },
    )?;
    Ok(())
}

/// Puts a terminal into raw mode until the guard is dropped.
pub struct RawMode<F: AsFd> {
    fd: F,
    saved: Termios,
}

impl<F: AsFd> RawMode<F> {
    /// Saves the terminal's state and makes it raw.
    ///
    /// # Errors
    ///
    /// Fails if `fd` is not a terminal.
    pub fn enter(fd: F) -> std::io::Result<RawMode<F>> {
        let saved = termios::tcgetattr(&fd)?;
        let mut raw = saved.clone();
        raw.make_raw();
        termios::tcsetattr(&fd, OptionalActions::Now, &raw)?;
        Ok(RawMode { fd, saved })
    }
}

impl<F: AsFd> Drop for RawMode<F> {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(&self.fd, OptionalActions::Now, &self.saved);
    }
}

/// The terminal type to request: `$TERM`, else [`DEFAULT_TERM`].
#[must_use]
pub fn term() -> String {
    std::env::var(ENV_TERM)
        .ok()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| DEFAULT_TERM.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh pty pair: the master and the slave.
    fn pty() -> (std::os::fd::OwnedFd, std::fs::File) {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        (master, slave)
    }

    #[test]
    fn modes_round_trip_on_a_pty() {
        let (_master, slave) = pty();
        let mut modes = read_modes(&slave).unwrap();
        assert!(modes.contains_key(&53), "ECHO is reported");
        assert!(modes.contains_key(&1), "VINTR is reported");
        modes.insert(53, 0); // ECHO off
        modes.insert(1, 7); // VINTR = ^G
        modes.insert(200, 1); // no such opcode: skipped
        apply_modes(&slave, &modes).unwrap();
        let back = read_modes(&slave).unwrap();
        assert_eq!(back.get(&53), Some(&0));
        assert_eq!(back.get(&1), Some(&7));
        assert!(!back.contains_key(&200));
    }

    #[test]
    fn size_round_trip_on_a_pty() {
        let (master, slave) = pty();
        let size = Size {
            cols: 100,
            rows: 30,
            x_pixels: 0,
            y_pixels: 0,
        };
        set_size(&master, size).unwrap();
        assert_eq!(get_size(&slave).unwrap(), size);
        assert!(is_terminal(&slave));
        let raw = RawMode::enter(&slave).unwrap();
        assert_eq!(read_modes(&slave).unwrap().get(&51), Some(&0), "ICANON off");
        drop(raw);
        assert_eq!(read_modes(&slave).unwrap().get(&51), Some(&1), "restored");
    }
}

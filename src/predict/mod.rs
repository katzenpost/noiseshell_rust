//! Predictive local echo (phase 5b), as noiseshell_go's `predict`: mosh's
//! prediction engine (`terminaloverlay.cc`) carried over to a byte stream.
//!
//! The client keeps a model of the screen ([`crate::term::Screen`]) fed
//! with the server's output. Each byte the user types is predicted against
//! it: printable characters are inserted at the predicted cursor,
//! backspace and left/right arrows move it, everything else makes the
//! epoch tentative. Predictions in a tentative epoch are made in the
//! background and shown only once one of them is confirmed. A prediction
//! is checked when the server's `echo_ack` (an input byte offset, sent
//! 50 ms after the input reached the terminal and placed in the output
//! stream after the output it covers) passes its input offset: correct
//! predictions confirm their epoch, an incorrect one kills its epoch or,
//! if it was shown, every prediction. Whether predictions are shown at all
//! follows mosh's triggers: the send interval from the smoothed round trip
//! (SRTT thresholds, with underlining above the flag thresholds), and
//! glitches, predictions left pending too long.
//!
//! [`Terminal`] draws the shown predictions over the real terminal without
//! disturbing the byte stream: before the server's output is written the
//! cells drawn are restored from the model, along with the cursor and the
//! pen, so the terminal is in exactly the state the server's bytes expect;
//! scrollback keeps working. The same overlay carries mosh's "Last contact
//! N seconds ago" banner. With [`Mode::Never`] nothing is predicted and,
//! but for the banner, output passes through untouched.

mod engine;
mod mode;
mod rtt;
mod terminal;

use std::time::Duration;

pub use engine::{Clock, Engine, Shown};
pub use mode::{Mode, ParseModeError};
pub use rtt::{Rtt, send_interval};
pub use terminal::Terminal;

// mosh's prediction constants (terminaloverlay.h, transportsender.h,
// network.h, stmclient.cc).

/// Adaptive display switches off at or below this send interval...
pub const SRTT_TRIGGER_LOW: Duration = Duration::from_millis(20);
/// ... and on above this one.
pub const SRTT_TRIGGER_HIGH: Duration = Duration::from_millis(30);
/// Underlining switches off at or below this send interval...
pub const FLAG_TRIGGER_LOW: Duration = Duration::from_millis(50);
/// ... and on above this one.
pub const FLAG_TRIGGER_HIGH: Duration = Duration::from_millis(80);
/// A prediction pending this long shows predictions whatever the round
/// trip ...
pub const GLITCH_THRESHOLD: Duration = Duration::from_millis(250);
/// ... and this long also underlines them.
pub const GLITCH_FLAG_THRESHOLD: Duration = Duration::from_millis(5000);
/// This many quick confirmations ...
pub const GLITCH_REPAIR_COUNT: i32 = 10;
/// ... at least this far apart end a glitch.
pub const GLITCH_REPAIR_MIN_INTERVAL: Duration = Duration::from_millis(150);
/// The least send interval (mosh's SRTT/2, clamped) ...
pub const SEND_INTERVAL_MIN: Duration = Duration::from_millis(20);
/// ... and the most.
pub const SEND_INTERVAL_MAX: Duration = Duration::from_millis(250);
/// mosh's smoothed round trip before any sample ...
pub const INITIAL_SRTT: Duration = Duration::from_secs(1);
/// ... and its variation.
pub const INITIAL_RTTVAR: Duration = Duration::from_millis(500);
/// Input read in one chunk longer than this is a paste and is not
/// predicted (mosh 1.4).
pub const PASTE_THRESHOLD: usize = 100;
/// How often the client re-checks pending predictions for the glitch
/// triggers while some are outstanding.
pub const TICK_INTERVAL: Duration = Duration::from_millis(50);
/// With nothing heard from the server for longer, the banner goes up
/// (mosh's notification engine).
pub const SERVER_LATE_THRESHOLD: Duration = Duration::from_millis(6500);

/// The banner, given the whole seconds of silence.
#[must_use]
pub fn banner(seconds: u64) -> String {
    format!("noisesh: Last contact {seconds} seconds ago.")
}

/// The number of cells a wide character covers.
const WIDE_WIDTH: u8 = 2;

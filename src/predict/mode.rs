//! mosh's `--predict` display preference.

use std::fmt;
use std::str::FromStr;

/// When predictions are shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// Shows predictions when the round trip is long or a prediction was
    /// slow to confirm (the default).
    #[default]
    Adaptive,
    /// Shows confirmed-epoch predictions regardless of the triggers.
    Always,
    /// Predicts nothing: output passes through untouched.
    Never,
    /// Shows predictions at once, never starts a new epoch and on an error
    /// drops only the offending cell.
    Experimental,
}

const NAMES: [(&str, Mode); 4] = [
    ("adaptive", Mode::Adaptive),
    ("always", Mode::Always),
    ("never", Mode::Never),
    ("experimental", Mode::Experimental),
];

impl Mode {
    /// The mode's `--predict` name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Mode::Adaptive => "adaptive",
            Mode::Always => "always",
            Mode::Never => "never",
            Mode::Experimental => "experimental",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A `--predict` value that names no mode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("predict: unknown mode {0:?} (adaptive, always, never or experimental)")]
pub struct ParseModeError(pub String);

impl FromStr for Mode {
    type Err = ParseModeError;

    fn from_str(s: &str) -> Result<Mode, ParseModeError> {
        NAMES
            .iter()
            .find(|(name, _)| *name == s)
            .map(|(_, m)| *m)
            .ok_or_else(|| ParseModeError(s.to_string()))
    }
}

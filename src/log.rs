//! Leveled `key=value` log lines in the format of Go's `log/slog` text
//! handler (`time=... level=INFO msg=authenticated user=d ...`), so that
//! logs, and the tests that read them, look the same from either
//! implementation.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// How much to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Everything.
    Debug,
    /// Normal operation.
    Info,
    /// Something is off.
    Warn,
    /// Something failed.
    Error,
    /// Nothing at all.
    Off,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Off => "OFF",
        }
    }
}

/// A logger; clones share the sink.
#[derive(Clone)]
pub struct Logger {
    level: Level,
    sink: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
}

impl std::fmt::Debug for Logger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logger")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Default for Logger {
    /// Discards everything.
    fn default() -> Logger {
        Logger::discard()
    }
}

impl Logger {
    /// Logs at `level` and above to `sink`.
    #[must_use]
    pub fn new(level: Level, sink: Box<dyn Write + Send>) -> Logger {
        Logger {
            level,
            sink: Some(Arc::new(Mutex::new(sink))),
        }
    }

    /// Logs at `level` and above to standard error.
    #[must_use]
    pub fn stderr(level: Level) -> Logger {
        Logger::new(level, Box::new(std::io::stderr()))
    }

    /// Discards everything.
    #[must_use]
    pub fn discard() -> Logger {
        Logger {
            level: Level::Off,
            sink: None,
        }
    }

    /// Whether a line at `level` would be written.
    #[must_use]
    pub fn enabled(&self, level: Level) -> bool {
        self.sink.is_some() && level >= self.level && level != Level::Off
    }

    /// Writes one line: the message and its attributes.
    pub fn log(&self, level: Level, msg: &str, attrs: &[(&str, &dyn std::fmt::Display)]) {
        if !self.enabled(level) {
            return;
        }
        let Some(sink) = &self.sink else { return };
        let mut line = format!("time={} level={} msg=", timestamp(), level.name());
        push_value(&mut line, msg);
        for (key, value) in attrs {
            let _ = write!(line, " {key}=");
            push_value(&mut line, &value.to_string());
        }
        line.push('\n');
        let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = sink.write_all(line.as_bytes());
        let _ = sink.flush();
    }

    /// [`Logger::log`] at [`Level::Debug`].
    pub fn debug(&self, msg: &str, attrs: &[(&str, &dyn std::fmt::Display)]) {
        self.log(Level::Debug, msg, attrs);
    }

    /// [`Logger::log`] at [`Level::Info`].
    pub fn info(&self, msg: &str, attrs: &[(&str, &dyn std::fmt::Display)]) {
        self.log(Level::Info, msg, attrs);
    }

    /// [`Logger::log`] at [`Level::Warn`].
    pub fn warn(&self, msg: &str, attrs: &[(&str, &dyn std::fmt::Display)]) {
        self.log(Level::Warn, msg, attrs);
    }

    /// [`Logger::log`] at [`Level::Error`].
    pub fn error(&self, msg: &str, attrs: &[(&str, &dyn std::fmt::Display)]) {
        self.log(Level::Error, msg, attrs);
    }
}

/// slog quotes a value that is empty or holds a space, `=`, `"` or a
/// control character.
fn push_value(line: &mut String, value: &str) {
    let quote = value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c == '=' || c == '"' || c.is_control());
    if quote {
        let _ = write!(line, "{value:?}");
    } else {
        line.push_str(value);
    }
}

/// RFC 3339 in UTC with milliseconds.
fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let (y, mo, d) = civil_from_days(secs / 86_400);
    let s = secs % 86_400;
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60,
        now.subsec_millis()
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn slog_text_format() {
        let buffer = Buffer::default();
        let log = Logger::new(Level::Info, Box::new(buffer.clone()));
        log.debug("hidden", &[]);
        log.info(
            "authenticated",
            &[("user", &"d"), ("note", &"two words"), ("n", &3)],
        );
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(text.starts_with("time=") && text.ends_with('\n'), "{text}");
        assert!(
            text.contains(" level=INFO msg=authenticated user=d note=\"two words\" n=3\n"),
            "{text}"
        );
        assert!(!text.contains("hidden"));
        assert!(!Logger::discard().enabled(Level::Error));
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_819), (2027, 1, 1));
    }
}

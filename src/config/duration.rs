//! A duration in a TOML file, as noiseshell_go's `config.Duration` reads
//! and writes it: a string holding a Go `time.ParseDuration` value
//! (`"90m"`, `"720h"`, `"1h30m"`) or a whole number of days (`"30d"`),
//! which Go's syntax lacks; never negative.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

/// What a duration value that does not parse or is negative is told.
pub const DURATION_ERROR: &str =
    r#"config: duration must be like "90m", "720h" or "30d", and not negative"#;

/// Marks a whole number of days.
const DAY_SUFFIX: &str = "d";
/// Seconds in a day.
const DAY_SECS: u64 = 24 * 60 * 60;
/// Go's `time.Duration` is an int64 count of nanoseconds.
const GO_MAX_NANOS: u128 = i64::MAX as u128;
/// Nanoseconds in a second, a minute and an hour.
const SECOND: u128 = 1_000_000_000;
const MINUTE: u128 = 60 * SECOND;
const HOUR: u128 = 60 * MINUTE;
/// The fraction digits kept; Go stops accumulating at about this many.
const MAX_FRACTION_DIGITS: u32 = 19;

/// A non-negative duration given in a TOML string; zero (or absent) is
/// "unset", whatever that means for the key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(pub std::time::Duration);

impl Duration {
    /// Whether the value is zero, as an absent key is.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }
}

impl From<Duration> for std::time::Duration {
    fn from(d: Duration) -> std::time::Duration {
        d.0
    }
}

/// A duration value that does not parse or is negative.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{DURATION_ERROR}: {0:?}")]
pub struct DurationError(pub String);

impl std::str::FromStr for Duration {
    type Err = DurationError;

    /// `n` + `d` for `n` whole days (at most 65535, as Go's 16-bit parse
    /// allows), otherwise Go's `time.ParseDuration` syntax.
    fn from_str(s: &str) -> Result<Duration, DurationError> {
        let bad = || DurationError(s.to_string());
        if let Some(n) = s.strip_suffix(DAY_SUFFIX) {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            let days: u16 = n.parse().map_err(|_| bad())?;
            return Ok(Duration(std::time::Duration::from_secs(
                u64::from(days) * DAY_SECS,
            )));
        }
        parse_go(s).map(Duration).ok_or_else(bad)
    }
}

/// Go's `time.ParseDuration`, refusing negative values: an optional sign,
/// then `"0"` or one or more decimal numbers (with an optional fraction),
/// each with a unit of `ns`, `us` (`µs`, `μs`), `ms`, `s`, `m` or `h`, the
/// total within an int64 of nanoseconds.
fn parse_go(s: &str) -> Option<std::time::Duration> {
    let (negative, mut rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if rest == "0" {
        return Some(std::time::Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u128 = 0;
    while !rest.is_empty() {
        let int_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (int_digits, after) = rest.split_at(int_len);
        let (frac_digits, after) = match after.strip_prefix('.') {
            Some(f) => {
                let n = f.bytes().take_while(u8::is_ascii_digit).count();
                f.split_at(n)
            }
            None => ("", after),
        };
        if int_digits.is_empty() && frac_digits.is_empty() {
            return None;
        }
        let unit_len = after
            .char_indices()
            .find(|(_, c)| *c == '.' || c.is_ascii_digit())
            .map_or(after.len(), |(i, _)| i);
        let (unit, after) = after.split_at(unit_len);
        let unit: u128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => SECOND,
            "m" => MINUTE,
            "h" => HOUR,
            _ => return None,
        };
        let int: u128 = if int_digits.is_empty() {
            0
        } else {
            int_digits.parse().ok()?
        };
        let mut value = int.checked_mul(unit)?;
        let mut frac: u128 = 0;
        let mut scale: u128 = 1;
        for b in frac_digits.bytes().take(MAX_FRACTION_DIGITS as usize) {
            frac = frac * 10 + u128::from(b - b'0');
            scale *= 10;
        }
        value = value.checked_add(frac * unit / scale)?;
        total = total.checked_add(value)?;
        if total > GO_MAX_NANOS {
            return None;
        }
        rest = after;
    }
    if negative && total != 0 {
        return None;
    }
    let secs = u64::try_from(total / SECOND).ok()?;
    let nanos = u32::try_from(total % SECOND).ok()?;
    Some(std::time::Duration::new(secs, nanos))
}

/// `v` with `prec` digits after a decimal point, trailing zeros (and a
/// bare point) dropped, as Go's `Duration.String` writes fractions.
fn with_fraction(v: u128, prec: u32) -> String {
    let scale = 10u128.pow(prec);
    let (int, frac) = (v / scale, v % scale);
    if frac == 0 {
        return int.to_string();
    }
    let digits = format!("{frac:0width$}", width = prec as usize);
    format!("{int}.{}", digits.trim_end_matches('0'))
}

/// Go's `time.Duration.String`: `"168h0m0s"`, `"1m30s"`, `"1.5s"`,
/// `"300ms"`, `"0s"`.
impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ns = self.0.as_nanos().min(GO_MAX_NANOS);
        if ns == 0 {
            return f.write_str("0s");
        }
        if ns < SECOND {
            return match ns {
                n if n < 1_000 => write!(f, "{n}ns"),
                n if n < 1_000_000 => write!(f, "{}\u{b5}s", with_fraction(n, 3)),
                n => write!(f, "{}ms", with_fraction(n, 6)),
            };
        }
        let (h, m) = (ns / HOUR, ns % HOUR / MINUTE);
        let s = with_fraction(ns % MINUTE, 9);
        if h > 0 {
            write!(f, "{h}h{m}m{s}s")
        } else if m > 0 {
            write!(f, "{m}m{s}s")
        } else {
            write!(f, "{s}s")
        }
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
        struct Text;
        impl Visitor<'_> for Text {
            type Value = Duration;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(r#"a duration string such as "90m", "720h" or "30d""#)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Duration, E> {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Text)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration as Std;

    use super::*;
    use crate::config::{Client, Server, decode};

    const SERVER: &str = r#"
[[listener]]
transport    = "quic"
listen       = "127.0.0.1:7447"
protocol     = "pq.toml"
idle_timeout = "%s"
"#;

    fn server(idle: &str) -> Result<Server, crate::config::Error> {
        decode(Path::new("noiseshd.toml"), &SERVER.replace("%s", idle))
    }

    /// noiseshell_go's `config/duration_test.go`.
    #[test]
    fn idle_timeout() {
        for (text, want) in [
            ("90m", Std::from_secs(90 * 60)),
            ("720h", Std::from_secs(720 * 3600)),
            ("30d", Std::from_secs(30 * DAY_SECS)),
            ("1h30m", Std::from_secs(90 * 60)),
        ] {
            let s = server(text).unwrap();
            assert_eq!(
                s.listeners[0].transport_options().idle_timeout,
                want,
                "{text}"
            );
        }
        for text in ["-1h", "soon", "1.5d", "-3d", "d"] {
            let err = server(text).expect_err(text).to_string();
            assert!(err.contains(DURATION_ERROR), "{text}: {err}");
        }
        let s: Server = decode(
            Path::new("noiseshd.toml"),
            "[[listener]]\nlisten = \"127.0.0.1:7447\"\nprotocol = \"pq.toml\"\n",
        )
        .unwrap();
        assert!(
            s.listeners[0].idle_timeout.is_zero(),
            "unset listener idle timeout, want 0 (the transport's default)"
        );
        let c: Client = decode(
            Path::new("config.toml"),
            "[[host]]\nname = \"laptop\"\naddress = \"example.net:7447\"\nidle_timeout = \"7d\"\n",
        )
        .unwrap();
        let h = c.resolve("laptop", 0);
        assert_eq!(
            h.transport_options().idle_timeout,
            Std::from_secs(7 * DAY_SECS)
        );
    }

    /// Go's `time.ParseDuration` syntax, as far as configs use it.
    #[test]
    fn parses_as_go() {
        for (text, want) in [
            ("0", Std::ZERO),
            ("+5m", Std::from_secs(300)),
            ("1.5h", Std::from_secs(5400)),
            (".5s", Std::from_millis(500)),
            ("5.s", Std::from_secs(5)),
            ("300ms", Std::from_millis(300)),
            ("2us", Std::from_micros(2)),
            ("2\u{b5}s", Std::from_micros(2)),
            ("7ns", Std::from_nanos(7)),
            ("0d", Std::ZERO),
            ("65535d", Std::from_secs(65535 * DAY_SECS)),
        ] {
            assert_eq!(text.parse::<Duration>(), Ok(Duration(want)), "{text}");
        }
        for text in [
            "",
            "1",
            "5x",
            "1h-1m",
            "65536d",
            "+1d",
            "1d2h",
            "9999999999h",
        ] {
            assert!(text.parse::<Duration>().is_err(), "{text}");
        }
    }

    /// Written as Go's `time.Duration.String`.
    #[test]
    fn writes_as_go() {
        for (d, want) in [
            (Std::ZERO, "0s"),
            (Std::from_secs(7 * DAY_SECS), "168h0m0s"),
            (Std::from_secs(90), "1m30s"),
            (Std::from_millis(1500), "1.5s"),
            (Std::from_millis(300), "300ms"),
            (Std::from_micros(1500), "1.5ms"),
            (Std::from_nanos(2500), "2.5\u{b5}s"),
            (Std::from_nanos(7), "7ns"),
        ] {
            assert_eq!(Duration(d).to_string(), want);
        }
        let h = crate::config::Host {
            name: "h".into(),
            address: "a:1".into(),
            idle_timeout: Duration(Std::from_secs(7 * DAY_SECS)),
            ..crate::config::Host::default()
        };
        let text = toml::to_string(&h).unwrap();
        assert!(text.contains("idle_timeout = \"168h0m0s\""), "{text}");
        let back: crate::config::Host = toml::from_str(&text).unwrap();
        assert_eq!(back, h);
    }
}

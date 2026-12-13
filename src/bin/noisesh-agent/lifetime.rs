//! `--lifetime`: a Go duration, converted to the wire's whole seconds.

const MAX_LIFETIME_SECONDS: u64 = u32::MAX as u64;
const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// The wire's whole seconds for `--lifetime`. Zero (the default) means no
/// lifetime. Anything else must be a whole number of seconds from 1s to
/// `u32::MAX` seconds: a shorter, fractional or longer value is an error
/// rather than being truncated or wrapped.
pub fn lifetime_seconds(arg: &str) -> Result<u32, String> {
    let nanos = parse_duration(arg)
        .map_err(|e| format!("invalid argument {arg:?} for \"--lifetime\" flag: {e}"))?;
    match nanos {
        0 => Ok(0),
        n if n < 0 => Err(format!("--lifetime {arg} is negative")),
        n if n < NANOS_PER_SECOND => Err(format!(
            "--lifetime {arg}: a lifetime is at least 1s (0 means none)"
        )),
        n if n % NANOS_PER_SECOND != 0 => {
            Err(format!("--lifetime {arg} is not a whole number of seconds"))
        }
        n => u32::try_from(n / NANOS_PER_SECOND).map_err(|_| {
            format!("--lifetime {arg}: a lifetime is at most {MAX_LIFETIME_SECONDS}s")
        }),
    }
}

/// Go's `time.ParseDuration`, in nanoseconds: a signed sequence of
/// decimal numbers, each with an optional fraction and a unit (`ns`, `us`,
/// `µs`, `ms`, `s`, `m`, `h`), such as `300ms`, `-1.5h` or `2h45m`. Values
/// beyond Go's `int64` nanoseconds are refused, as Go does.
pub fn parse_duration(input: &str) -> Result<i128, String> {
    let invalid = || format!("time: invalid duration {input:?}");
    let (negative, mut s) = match input.as_bytes().first() {
        Some(b'-') => (true, &input[1..]),
        Some(b'+') => (false, &input[1..]),
        _ => (false, input),
    };
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut total: i128 = 0;
    while !s.is_empty() {
        if !s.starts_with(|c: char| c == '.' || c.is_ascii_digit()) {
            return Err(invalid());
        }
        let int_len = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (int_part, rest) = s.split_at(int_len);
        s = rest;
        let mut frac_part = "";
        if let Some(rest) = s.strip_prefix('.') {
            let frac_len = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            frac_part = &rest[..frac_len];
            s = &rest[frac_len..];
        }
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(invalid());
        }
        let unit_len = s
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        let (unit, rest) = s.split_at(unit_len);
        s = rest;
        if unit.is_empty() {
            return Err(format!("time: missing unit in duration {input:?}"));
        }
        let scale: i128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => NANOS_PER_SECOND,
            "m" => 60 * NANOS_PER_SECOND,
            "h" => 3600 * NANOS_PER_SECOND,
            _ => return Err(format!("time: unknown unit {unit:?} in duration {input:?}")),
        };
        let whole: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse::<i128>()
                .ok()
                .filter(|v| *v <= i128::from(i64::MAX))
                .ok_or_else(invalid)?
        };
        let mut value = whole.checked_mul(scale).ok_or_else(invalid)?;
        // The fraction, truncated to whole nanoseconds as Go does.
        let mut frac_scale: i128 = 1;
        let mut frac: i128 = 0;
        for digit in frac_part.bytes() {
            if frac_scale > i128::from(i64::MAX) {
                break;
            }
            frac = frac * 10 + i128::from(digit - b'0');
            frac_scale *= 10;
        }
        value += frac * scale / frac_scale;
        total = total.checked_add(value).ok_or_else(invalid)?;
        if total > i128::from(i64::MAX) + i128::from(negative) {
            return Err(invalid());
        }
    }
    Ok(if negative { -total } else { total })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        for (input, want) in [
            ("0", 0),
            ("0s", 0),
            ("1s", NANOS_PER_SECOND),
            ("1.5s", 1_500_000_000),
            ("2h45m", (2 * 3600 + 45 * 60) * NANOS_PER_SECOND),
            ("300ms", 300_000_000),
            ("-1m", -60 * NANOS_PER_SECOND),
            ("+5s", 5 * NANOS_PER_SECOND),
            (".5s", 500_000_000),
            ("1\u{b5}s", 1_000),
        ] {
            assert_eq!(parse_duration(input), Ok(want), "{input}");
        }
        for bad in ["", "1", "s", "1x", ".s", "-", "1.2.3s", "9223372037s"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lifetimes() {
        assert_eq!(lifetime_seconds("0"), Ok(0));
        assert_eq!(lifetime_seconds("0s"), Ok(0));
        assert_eq!(lifetime_seconds("90s"), Ok(90));
        assert_eq!(lifetime_seconds("1h"), Ok(3600));
        assert_eq!(lifetime_seconds("4294967295s"), Ok(u32::MAX));
        for bad in ["-1s", "500ms", "1.5s", "4294967296s", "1x"] {
            assert!(lifetime_seconds(bad).is_err(), "{bad}");
        }
    }
}

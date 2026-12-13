//! mosh's smoothed round-trip estimator and send interval.

use std::time::Duration;

use super::{INITIAL_RTTVAR, INITIAL_SRTT, SEND_INTERVAL_MAX, SEND_INTERVAL_MIN};

/// mosh's smoothed round-trip estimator (RFC 6298 gains).
#[derive(Debug, Clone, Copy)]
pub struct Rtt {
    srtt: Duration,
    rttvar: Duration,
    sampled: bool,
}

impl Default for Rtt {
    fn default() -> Rtt {
        Rtt {
            srtt: INITIAL_SRTT,
            rttvar: INITIAL_RTTVAR,
            sampled: false,
        }
    }
}

impl Rtt {
    /// Folds in one round trip.
    pub fn sample(&mut self, d: Duration) {
        if !self.sampled {
            self.srtt = d;
            self.rttvar = d / 2;
            self.sampled = true;
            return;
        }
        let diff = self.srtt.abs_diff(d);
        self.rttvar = (self.rttvar * 3 + diff) / 4;
        self.srtt = (self.srtt * 7 + d) / 8;
    }

    /// The smoothed round trip.
    #[must_use]
    pub fn srtt(&self) -> Duration {
        self.srtt
    }
}

/// mosh's send interval for a smoothed round trip: SRTT/2 rounded up to
/// the millisecond, clamped to [`SEND_INTERVAL_MIN`] and
/// [`SEND_INTERVAL_MAX`].
#[must_use]
pub fn send_interval(srtt: Duration) -> Duration {
    let half = srtt / 2;
    let ms = half.as_nanos().div_ceil(1_000_000);
    let d = Duration::from_millis(u64::try_from(ms).unwrap_or(u64::MAX));
    d.clamp(SEND_INTERVAL_MIN, SEND_INTERVAL_MAX)
}

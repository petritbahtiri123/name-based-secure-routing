//! R1.5 interval arithmetic for the development authority target.
//! Inputs must already be qualified; this is not an NTS or bootstrap verifier.

const MAX_UTC_US: u64 = 253_402_300_799 * 1_000_000;
const RATE_SCALE: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    pub earliest: u64,
    pub latest: u64,
}

/// Keep the original measurement instant across repeated reads.
/// Source identity, synchronization and qualification are caller obligations.
#[derive(Clone, Copy)]
pub struct Observation {
    pub earliest_us: u64,
    pub latest_us: u64,
    pub monotonic_us: u64,
    /// Already converted to a conservative UTC-microsecond bound.
    pub read_latency_us: u64,
}

impl Observation {
    pub(crate) fn bounds(
        self,
        now_us: u64,
        max_drift_ppb: u64,
    ) -> Result<(u64, u64), &'static str> {
        let invalid = "invalid R1 clock interval";
        let age = now_us.checked_sub(self.monotonic_us).ok_or(invalid)?;
        if age > 1_000_000
            || !(1..RATE_SCALE).contains(&max_drift_ppb)
            || self.earliest_us > self.latest_us
            || self.latest_us > MAX_UTC_US
        {
            return Err(invalid);
        }
        // Correct for a slow oscillator; nominal monotonic ticks are not UTC.
        let drift = age
            .checked_mul(max_drift_ppb)
            .ok_or(invalid)?
            .div_ceil(RATE_SCALE - max_drift_ppb)
            .checked_add(self.read_latency_us)
            .ok_or(invalid)?;
        let lo = self
            .earliest_us
            .checked_add(age)
            .ok_or(invalid)?
            .checked_sub(drift)
            .ok_or(invalid)?;
        let hi = self
            .latest_us
            .checked_add(age)
            .ok_or(invalid)?
            .checked_add(drift)
            .ok_or(invalid)?;
        if hi > MAX_UTC_US || hi - lo > 2_000_000 {
            return Err(invalid);
        }
        Ok((lo, hi))
    }

    pub fn interval(self, now_us: u64, max_drift_ppb: u64) -> Result<TimeWindow, &'static str> {
        let (lo, hi) = self.bounds(now_us, max_drift_ppb)?;
        let window = TimeWindow {
            earliest: lo / 1_000_000,
            latest: hi.div_ceil(1_000_000),
        };
        if window.latest - window.earliest > 2 {
            return Err("rounded R1 clock interval too wide");
        }
        Ok(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Observation {
        Observation {
            earliest_us: 100_000_000,
            latest_us: 100_000_000,
            monotonic_us: 10,
            read_latency_us: 0,
        }
    }

    #[test]
    fn slow_clock_uses_rate_error_denominator() {
        let interval = sample().interval(1_000_010, 1_000_000).unwrap();
        assert_eq!(
            interval,
            TimeWindow {
                earliest: 100,
                latest: 102
            }
        );
        let (lo, hi) = sample().bounds(1_000_010, 1_000_000).unwrap();
        assert_eq!((lo, hi), (100_998_998, 101_001_002));
        // Exact slow/fast oscillator endpoints, checked without floating point.
        assert!(u128::from(hi - 100_000_000) * 999_000_000 >= 1_000_000u128 * 1_000_000_000);
        assert!(u128::from(lo - 100_000_000) * 1_001_000_000 <= 1_000_000u128 * 1_000_000_000);
    }

    #[test]
    fn age_boundary_and_monotonic_rollback() {
        assert!(sample().interval(1_000_010, 1).is_ok());
        assert!(sample().interval(1_000_011, 1).is_err());
        assert!(sample().interval(9, 1).is_err());
    }

    #[test]
    fn outward_rounding_cannot_hide_a_three_second_window() {
        let mut s = sample();
        s.earliest_us += 1;
        s.latest_us += 2_000_000;
        assert_eq!(
            s.interval(10, 1).unwrap(),
            TimeWindow {
                earliest: 100,
                latest: 102
            }
        );
        s.latest_us += 1;
        assert!(s.interval(10, 1).is_err());
    }

    #[test]
    fn rejects_invalid_rate_bounds_and_utc() {
        for rho in [0, 1_000_000_000, u64::MAX] {
            assert!(sample().interval(10, rho).is_err());
        }
        let mut s = sample();
        s.latest_us = s.earliest_us - 1;
        assert!(s.interval(10, 1).is_err());
        s = sample();
        s.read_latency_us = u64::MAX;
        assert!(s.interval(10, 1).is_err());
        s = sample();
        s.earliest_us = 0;
        s.latest_us = 0;
        assert!(s.interval(11, 1).is_ok()); // Lower endpoint is exactly zero.
        s.read_latency_us = 1;
        assert!(s.interval(10, 1).is_err()); // Lower endpoint would be negative.
        s = sample();
        s.earliest_us = MAX_UTC_US;
        s.latest_us = MAX_UTC_US;
        assert!(s.interval(10, 1).is_ok());
        assert!(s.interval(11, 1).is_err());
    }

    #[test]
    fn read_latency_and_age_expand_instead_of_resetting() {
        let mut s = sample();
        s.read_latency_us = 20;
        assert_eq!(s.bounds(10, 1).unwrap(), (99_999_980, 100_000_020));
        assert_eq!(s.bounds(11, 1).unwrap(), (99_999_980, 100_000_022));
        assert!(s.interval(1_000_011, 1).is_err());
        s.read_latency_us = 1_000_001;
        assert!(s.interval(10, 1).is_err());
    }
}

//! Reconnect backoff for the executor channel dial-out loop.
//!
//! Exponential with a cap; reset after a successful connection.
//! Each delay is jittered uniformly into the upper half of its
//! nominal value, so many executors reconnecting after a
//! coordinator restart spread over that half-window instead of
//! retrying in lockstep. Jitter never lengthens a delay, so the
//! cap is always respected.

use std::time::Duration;

/// Backoff state for reconnect attempts.
#[derive(Clone, Debug)]
pub struct Backoff {
    attempt: u32,
    base: Duration,
    cap: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(60))
    }
}

impl Backoff {
    /// New backoff doubling from `base` up to `cap`.
    #[must_use]
    pub fn new(base: Duration, cap: Duration) -> Self {
        Self {
            attempt: 0,
            base,
            cap,
        }
    }

    /// Jittered delay before the next attempt, then advance.
    ///
    /// The nominal delay doubles from `base` up to `cap`; the
    /// returned delay is uniform in `[nominal / 2, nominal]`.
    /// If the system RNG fails, the nominal delay is returned
    /// unjittered rather than failing the reconnect loop.
    pub fn next_delay(&mut self) -> Duration {
        let factor = 1_u32.checked_shl(self.attempt.min(16)).unwrap_or(65_536);
        let nominal = self.base.saturating_mul(factor).min(self.cap);
        self.attempt = self.attempt.saturating_add(1);
        let mut bytes = [0_u8; 8];
        if getrandom::fill(&mut bytes).is_err() {
            return nominal;
        }
        jittered(nominal, u64::from_le_bytes(bytes))
    }

    /// Reset after a successful connection.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Map `random` uniformly onto `[nominal / 2, nominal]`.
fn jittered(nominal: Duration, random: u64) -> Duration {
    let nominal_micros = nominal.as_micros();
    let floor_micros = nominal_micros / 2;
    let span_micros = nominal_micros - floor_micros;
    // Scale the 64-bit random value into the span without
    // floating point: offset is in [0, span_micros].
    let offset_micros = (span_micros * u128::from(random)) >> 64;
    let micros = floor_micros + offset_micros;
    u64::try_from(micros).map_or(nominal, Duration::from_micros)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Backoff, jittered};

    #[test]
    fn jitter_stays_within_upper_half_bounds() {
        for secs in [1_u64, 2, 4, 8, 60] {
            let nominal = Duration::from_secs(secs);
            for random in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let delay = jittered(nominal, random);
                assert!(
                    delay >= nominal / 2 && delay <= nominal,
                    "nominal {nominal:?} random {random} delay {delay:?}"
                );
            }
            assert_eq!(jittered(nominal, 0), nominal / 2);
        }
    }

    #[test]
    fn jitter_spreads_across_the_window() {
        let nominal = Duration::from_secs(60);
        assert!(jittered(nominal, u64::MAX / 4) < jittered(nominal, u64::MAX / 2));
        assert!(jittered(nominal, u64::MAX / 2) < jittered(nominal, u64::MAX));
    }

    #[test]
    fn doubles_to_cap_and_resets() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(8));
        for nominal_secs in [1_u64, 2, 4, 8, 8] {
            let nominal = Duration::from_secs(nominal_secs);
            let delay = backoff.next_delay();
            assert!(
                delay >= nominal / 2 && delay <= nominal,
                "nominal {nominal:?} delay {delay:?}"
            );
        }
        backoff.reset();
        let delay = backoff.next_delay();
        assert!(delay >= Duration::from_millis(500) && delay <= Duration::from_secs(1));
    }
}

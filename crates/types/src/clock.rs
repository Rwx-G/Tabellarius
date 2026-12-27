//! The one source of time: the wall clock, and a monotonic reading for
//! timeouts, idle times and latencies.
//!
//! Code never reads the system clock directly: `SystemTime::now` and
//! `Instant::now` are `clippy::disallowed_methods` outside this module. A
//! component receives a [`Clock`] instead, so tests drive time with a
//! [`ManualClock`].

use std::sync::OnceLock;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// An hour in milliseconds, the unit of every stored time.
pub const HOUR_MS: i64 = 60 * 60 * 1_000;

/// A day in milliseconds.
pub const DAY_MS: i64 = 24 * HOUR_MS;

/// A week in milliseconds.
pub const WEEK_MS: i64 = 7 * DAY_MS;

/// `duration` in the unit of stored times, or the longest there is.
///
/// ```
/// use std::time::Duration;
///
/// use tabellarius_types::clock::{DAY_MS, milliseconds};
///
/// assert_eq!(milliseconds(Duration::from_secs(24 * 60 * 60)), DAY_MS);
/// assert_eq!(milliseconds(Duration::MAX), i64::MAX);
/// ```
pub const fn milliseconds(duration: Duration) -> i64 {
    let milliseconds = duration.as_millis();
    if milliseconds > i64::MAX as u128 {
        return i64::MAX;
    }
    milliseconds as i64
}

/// A source of the current time as UTC Unix milliseconds, the stored form
/// of every timestamp, and of a monotonic reading: the wall clock can be
/// set back, the monotonic reading never goes back, so durations (a
/// timeout, an idle time) are measured on the latter.
///
/// ```
/// use tabellarius_types::{Clock, ManualClock};
///
/// fn is_expired(clock: &dyn Clock, expires_at_ms: i64) -> bool {
///     clock.now_unix_ms() >= expires_at_ms
/// }
///
/// let clock = ManualClock::new(1_000);
/// assert!(!is_expired(&clock, 1_500));
/// clock.advance(500);
/// assert!(is_expired(&clock, 1_500));
/// ```
pub trait Clock: Send + Sync {
    /// Milliseconds since 1970-01-01T00:00:00Z, negative before it.
    fn now_unix_ms(&self) -> i64;

    /// The time elapsed since an origin fixed for the clock's life: it
    /// never decreases, and only the difference of two readings of the
    /// same clock means anything.
    fn monotonic(&self) -> Duration;
}

/// The system wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> i64 {
        #[expect(
            clippy::disallowed_methods,
            reason = "SystemClock is the one reader of the system clock (Time convention)"
        )]
        let now = SystemTime::now();
        // Saturating: an i64 of milliseconds overflows only some 292 million
        // years away from the epoch, so only a corrupt clock gets there.
        match now.duration_since(UNIX_EPOCH) {
            Ok(after) => milliseconds(after),
            Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |ms| -ms),
        }
    }

    fn monotonic(&self) -> Duration {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        #[expect(
            clippy::disallowed_methods,
            reason = "SystemClock is the one reader of the system clock (Time convention)"
        )]
        let now = Instant::now();
        now.saturating_duration_since(*ORIGIN.get_or_init(|| now))
    }
}

/// A clock that moves only when told to, for tests. Setting or advancing
/// the wall clock is a clock adjustment, which the monotonic reading does
/// not see; [`ManualClock::elapse`] is time passing, which both see.
#[derive(Debug, Default)]
pub struct ManualClock {
    now_unix_ms: AtomicI64,
    monotonic_ns: AtomicU64,
}

impl ManualClock {
    /// A clock showing `now_unix_ms`.
    pub fn new(now_unix_ms: i64) -> Self {
        Self {
            now_unix_ms: AtomicI64::new(now_unix_ms),
            monotonic_ns: AtomicU64::new(0),
        }
    }

    /// Shows `now_unix_ms` from now on, earlier or later than before.
    pub fn set(&self, now_unix_ms: i64) {
        self.now_unix_ms.store(now_unix_ms, Ordering::Relaxed);
    }

    /// Moves the clock by `delta_ms`, backwards when negative, stopping at
    /// the bounds of `i64` instead of wrapping.
    pub fn advance(&self, delta_ms: i64) {
        self.now_unix_ms
            .update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                now.saturating_add(delta_ms)
            });
    }

    /// Lets `duration` pass: the monotonic reading and the wall clock both
    /// move forward by it, stopping at their bounds instead of wrapping.
    pub fn elapse(&self, duration: Duration) {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.monotonic_ns
            .update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                now.saturating_add(nanos)
            });
        self.advance(milliseconds(duration));
    }
}

impl Clock for ManualClock {
    fn now_unix_ms(&self) -> i64 {
        self.now_unix_ms.load(Ordering::Relaxed)
    }

    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.monotonic_ns.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_reads_a_time_after_this_code_was_written() {
        let written_at_ms = 1_796_515_200_000; // 2026-12-06T00:00:00Z
        assert!(SystemClock.now_unix_ms() > written_at_ms);
    }

    #[test]
    fn manual_clock_shows_what_it_was_set_to() {
        let clock = ManualClock::new(42);
        assert_eq!(clock.now_unix_ms(), 42);
        clock.set(-7);
        assert_eq!(clock.now_unix_ms(), -7);
    }

    #[test]
    fn manual_clock_advances_both_ways() {
        let clock = ManualClock::new(1_000);
        clock.advance(250);
        assert_eq!(clock.now_unix_ms(), 1_250);
        clock.advance(-1_000);
        assert_eq!(clock.now_unix_ms(), 250);
    }

    #[test]
    fn manual_clock_saturates_instead_of_wrapping() {
        let clock = ManualClock::new(i64::MAX - 1);
        clock.advance(10);
        assert_eq!(clock.now_unix_ms(), i64::MAX);
        clock.set(i64::MIN + 1);
        clock.advance(-10);
        assert_eq!(clock.now_unix_ms(), i64::MIN);
    }

    #[test]
    fn system_clock_monotonic_reading_never_goes_back() {
        let first = SystemClock.monotonic();
        let second = SystemClock.monotonic();
        assert!(second >= first);
    }

    #[test]
    fn manual_clock_monotonic_reading_moves_only_when_time_passes() {
        let clock = ManualClock::new(10_000);
        let start = clock.monotonic();
        clock.set(0);
        clock.advance(-5_000);
        assert_eq!(
            clock.monotonic(),
            start,
            "an adjustment is not time passing"
        );
        clock.elapse(Duration::from_secs(300));
        assert_eq!(clock.monotonic() - start, Duration::from_secs(300));
        assert_eq!(clock.now_unix_ms(), -5_000 + 300_000);
    }

    #[test]
    fn manual_clock_elapse_saturates_instead_of_wrapping() {
        let clock = ManualClock::new(i64::MAX - 1);
        clock.elapse(Duration::MAX);
        assert_eq!(clock.monotonic(), Duration::from_nanos(u64::MAX));
        assert_eq!(clock.now_unix_ms(), i64::MAX);
    }

    #[test]
    fn manual_clock_works_behind_the_trait() {
        let clock: &dyn Clock = &ManualClock::new(5);
        assert_eq!(clock.now_unix_ms(), 5);
    }
}

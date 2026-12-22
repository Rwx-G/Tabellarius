//! When what failed is tried again.

use std::time::Duration;

use tabellarius_types::limits::{
    ACME_NAME_RETRY_MAX, ACME_NAME_RETRY_MIN, ACME_RETRY_AFTER_MAX, ACME_RETRY_MAX, ACME_RETRY_MIN,
};

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// The waits between tries, from the first to the longest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Waits {
    min: Duration,
    max: Duration,
}

/// Of the orders a certification authority refused.
pub(crate) const ORDERS: Waits = Waits {
    min: ACME_RETRY_MIN,
    max: ACME_RETRY_MAX,
};

/// Of the lookups that found no address.
pub(crate) const LOOKUPS: Waits = Waits {
    min: ACME_NAME_RETRY_MIN,
    max: ACME_NAME_RETRY_MAX,
};

/// Something that failed, on the monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Backoff {
    wait: Duration,
    /// When it is tried again.
    pub(crate) next: Duration,
}

impl Backoff {
    /// After a failure at `now`, which followed `before`: twice as long as
    /// then, and no less than `asked`.
    pub(crate) fn after(
        before: Option<Self>,
        now: Duration,
        waits: Waits,
        asked: Option<Duration>,
    ) -> Self {
        let wait = before.map_or(waits.min, |before| {
            (before.wait * 2).clamp(waits.min, waits.max)
        });
        Self {
            wait,
            next: now + wait.max(asked.unwrap_or_default()),
        }
    }

    /// After a failure at `now` that says nothing of what `before` is about,
    /// and concerns it all the same: what is due waits as after its own
    /// failure, and what waits already is not brought forward, nor its wait
    /// doubled.
    pub(crate) fn shared(
        before: Option<Self>,
        now: Duration,
        waits: Waits,
        asked: Option<Duration>,
    ) -> Self {
        match before {
            Some(before) if before.next > now => Self {
                wait: before.wait,
                next: before.next.max(now + asked.unwrap_or_default()),
            },
            before => Self::after(before, now, waits, asked),
        }
    }

    /// After a start at `now`, `since` after an attempt that did not end
    /// well, whose own wait is not known any more; nothing when the first
    /// wait is over.
    pub(crate) fn resumed(now: Duration, since: Duration, waits: Waits) -> Option<Self> {
        let left = waits
            .min
            .checked_sub(since)
            .filter(|left| !left.is_zero())?;
        Some(Self {
            wait: waits.min,
            next: now + left,
        })
    }
}

/// How long the header `Retry-After` with the value `value` asks to wait at
/// `now_unix_ms` (RFC 9110, section 10.2.3), no longer than
/// [`ACME_RETRY_AFTER_MAX`]; nothing when it is neither a number of seconds
/// nor a date in the form every sender must use.
pub fn retry_after(value: &str, now_unix_ms: i64) -> Option<Duration> {
    let value = value.trim();
    let asked = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        // A number too large to read is longer than the longest wait.
        value
            .parse()
            .map_or(ACME_RETRY_AFTER_MAX, Duration::from_secs)
    } else {
        let at_unix_ms = date(value)?.checked_mul(1000)?;
        let wait = at_unix_ms.saturating_sub(now_unix_ms);
        Duration::from_millis(u64::try_from(wait).unwrap_or(0))
    };
    Some(asked.min(ACME_RETRY_AFTER_MAX))
}

/// The seconds since 1970 of `text`, such as `Sun, 06 Nov 1994 08:49:37
/// GMT`.
fn date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (_, date) = text.split_once(", ")?;
    let mut fields = date.split(' ');
    let day = number(fields.next()?, 2)?;
    let named = fields.next()?;
    let month = MONTHS.iter().position(|month| *month == named)?;
    let year = number(fields.next()?, 4)?;
    let mut time = fields.next()?.split(':');
    let hour = number(time.next()?, 2)?;
    let minute = number(time.next()?, 2)?;
    let second = number(time.next()?, 2)?;
    if time.next().is_some() || fields.next() != Some("GMT") || fields.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days from a year that starts in March, so that a leap day ends it.
    let month = i64::try_from(month).ok()?;
    let (year, month) = if month < 2 {
        (year - 1, month + 10)
    } else {
        (year, month - 2)
    };
    let leap_days = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    let days = 365 * year + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468;
    Some(days * DAY + hour * HOUR + minute * MINUTE + second)
}

/// The number `text` writes with `digits` digits.
fn number(text: &str, digits: usize) -> Option<i64> {
    let written = text.len() == digits && text.bytes().all(|byte| byte.is_ascii_digit());
    written.then(|| text.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failure_doubles_the_wait_up_to_the_longest() {
        for waits in [ORDERS, LOOKUPS] {
            let mut now = Duration::from_secs(1000);
            let mut backoff = None;
            let mut expected = waits.min;
            for _ in 0..20 {
                let after = Backoff::after(backoff, now, waits, None);
                assert_eq!(after.next - now, expected);
                expected = (expected * 2).min(waits.max);
                now = after.next;
                backoff = Some(after);
            }
            assert_eq!(expected, waits.max);
        }
    }

    #[test]
    fn a_wait_asked_for_is_a_least_and_does_not_grow_the_next_one() {
        let now = Duration::from_secs(1000);
        let longer = ACME_RETRY_MIN * 7;
        let first = Backoff::after(None, now, ORDERS, Some(longer));
        assert_eq!(first.next, now + longer);
        let second = Backoff::after(Some(first), first.next, ORDERS, Some(Duration::ZERO));
        assert_eq!(second.next, first.next + ACME_RETRY_MIN * 2);
    }

    #[test]
    fn a_failure_of_others_neither_doubles_nor_shortens_a_wait_under_way() {
        let now = Duration::from_secs(1000);
        let long = ACME_RETRY_MIN * 7;
        let waiting = Backoff::after(None, now, ORDERS, Some(long));
        let later = now + Duration::from_secs(1);
        for asked in [None, Some(ACME_RETRY_MIN)] {
            assert_eq!(
                Backoff::shared(Some(waiting), later, ORDERS, asked),
                waiting
            );
        }
        let longer = Backoff::shared(Some(waiting), later, ORDERS, Some(long * 2));
        assert_eq!(longer.next, later + long * 2);
        assert_eq!(longer.wait, waiting.wait);
        // What was due failed as well.
        for due in [None, Some(waiting)] {
            assert_eq!(
                Backoff::shared(due, waiting.next, ORDERS, None),
                Backoff::after(due, waiting.next, ORDERS, None)
            );
        }
    }

    #[test]
    fn a_wait_goes_on_after_a_start_and_doubles_from_the_first_again() {
        let now = Duration::from_secs(1000);
        let minute = Duration::from_secs(60);
        let left = Backoff::resumed(now, minute, ORDERS).expect("not over");
        assert_eq!(left.next, now + ACME_RETRY_MIN - minute);
        let next = Backoff::after(Some(left), left.next, ORDERS, None);
        assert_eq!(next.next - left.next, ACME_RETRY_MIN * 2);
        for over in [ACME_RETRY_MIN, ACME_RETRY_MIN * 2] {
            assert_eq!(Backoff::resumed(now, over, ORDERS), None);
        }
    }

    #[test]
    fn retry_after_is_read_in_both_forms() {
        // Sun, 06 Nov 1994 08:49:37 GMT, the example of RFC 9110.
        const THEN: i64 = 784_111_777_000;
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        for (value, now, expected) in [
            ("120", 0, Some(Duration::from_secs(120))),
            (" 0 ", 0, Some(Duration::ZERO)),
            ("99999999999999999999999", 0, Some(ACME_RETRY_AFTER_MAX)),
            (date, THEN - 90_000, Some(Duration::from_secs(90))),
            (date, THEN + 90_000, Some(Duration::ZERO)),
            (date, 0, Some(ACME_RETRY_AFTER_MAX)),
            // The turn of a leap year, a leap day and the epoch itself.
            (
                "Sat, 01 Jan 2000 00:00:00 GMT",
                946_684_795_000,
                Some(Duration::from_secs(5)),
            ),
            (
                "Tue, 29 Feb 2028 00:00:00 GMT",
                1_835_395_195_000,
                Some(Duration::from_secs(5)),
            ),
            (
                "Thu, 01 Jan 1970 00:00:00 GMT",
                -1_000,
                Some(Duration::from_secs(1)),
            ),
            ("", 0, None),
            ("soon", 0, None),
            ("-5", 0, None),
            ("1.5", 0, None),
            ("Sunday, 06-Nov-94 08:49:37 GMT", 0, None),
            ("Sun, 06 Nov 1994 08:49:37 CET", 0, None),
            ("Sun, 06 Nov 1994 25:49:37 GMT", 0, None),
        ] {
            assert_eq!(retry_after(value, now), expected, "{value}");
        }
    }
}

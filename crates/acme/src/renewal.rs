//! When a certificate is renewed, from its own dates.

use std::time::Duration;

use tabellarius_tls::Validity;
use tabellarius_types::limits::{ACME_DNS_RENEWAL_LEAD, CERTIFICATE_EXPIRY_ALERT};

/// The moments in the renewal of a certificate, all in UTC Unix
/// milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Renewal {
    /// When it is due.
    pub(crate) due: i64,
    /// From when on it goes without the names that keep it from succeeding,
    /// but the mail host.
    pub(crate) without_names: i64,
    /// From when on it goes without the mail host too.
    pub(crate) without_mail_host: i64,
    /// From when on somebody must know that it did not succeed.
    pub(crate) alert: i64,
    /// When the certificate expires.
    pub(crate) expiry: i64,
}

impl Renewal {
    /// The renewal of a certificate valid for `validity` and had at
    /// `issued_at`, on the clock of the server at `now`. `needs_somebody`
    /// says whether a person has to publish a record for it.
    pub(crate) fn of(validity: Validity, issued_at: i64, now: i64, needs_somebody: bool) -> Self {
        let (lifetime, expiry) = (validity.lifetime_ms(), validity.not_after_unix_ms);
        let mut lead = lifetime / 3;
        if needs_somebody {
            lead = lead.max(milliseconds(ACME_DNS_RENEWAL_LEAD).min(lifetime - lead));
        }
        let mut due = expiry.saturating_sub(lead);
        if (due..=now).contains(&issued_at) {
            // It was due when it came, so this clock is ahead of the one of
            // the certification authority, and the next one would be as well:
            // half of what is left is what keeps orders from following each
            // other.
            due = halfway(issued_at, expiry);
        }
        let without_names = halfway(due, expiry);
        Self {
            due,
            without_names,
            without_mail_host: halfway(without_names, expiry),
            alert: due.max(expiry.saturating_sub(milliseconds(CERTIFICATE_EXPIRY_ALERT))),
            expiry,
        }
    }

    /// The first of its moments after `now`.
    pub(crate) fn next(&self, now: i64) -> Option<i64> {
        let moments = [
            self.due,
            self.without_names,
            self.without_mail_host,
            self.alert,
            // The certificate is over the moment after it.
            self.expiry.saturating_add(1),
        ];
        moments.into_iter().filter(|moment| *moment > now).min()
    }

    /// The last moment, no later than `now`, from which on an attempt may
    /// succeed that failed before it.
    pub(crate) fn last_change(&self, now: i64) -> Option<i64> {
        let changes = [self.without_names, self.without_mail_host];
        changes.into_iter().filter(|change| *change <= now).max()
    }
}

fn halfway(from: i64, to: i64) -> i64 {
    from.saturating_add(to.saturating_sub(from).max(0) / 2)
}

pub(crate) fn milliseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60 * 1000;

    /// The days left at each moment of the renewal of a certificate of `days`
    /// days that came `late` days after its first one.
    fn left(days: i64, late: i64, needs_somebody: bool) -> [i64; 4] {
        let validity = Validity {
            not_before_unix_ms: 0,
            not_after_unix_ms: days * DAY,
        };
        let renewal = Renewal::of(validity, late * DAY, late * DAY, needs_somebody);
        assert_eq!(renewal.expiry, days * DAY);
        [
            renewal.due,
            renewal.without_names,
            renewal.without_mail_host,
            renewal.alert,
        ]
        .map(|moment| {
            assert_eq!(moment % (DAY / 4), 0);
            days - moment.div_euclid(DAY)
        })
    }

    #[test]
    fn a_third_of_the_lifetime_is_left_when_a_renewal_begins() {
        assert_eq!(left(120, 0, false), [40, 20, 10, 14]);
        assert_eq!(left(6, 0, false), [2, 1, 1, 2]);
    }

    #[test]
    fn a_person_has_thirty_days_or_two_thirds_of_the_lifetime() {
        assert_eq!(left(60, 0, true), [30, 15, 8, 14]);
        assert_eq!(left(120, 0, true), [40, 20, 10, 14]);
        assert_eq!(left(12, 0, true), [8, 4, 2, 8]);
    }

    #[test]
    fn a_certificate_that_comes_due_is_not_renewed_at_once() {
        assert_eq!(left(120, 80, false), [20, 10, 5, 14]);
        // One that came just in time keeps its own moments.
        assert_eq!(left(120, 79, false), [40, 20, 10, 14]);
        // A clock that was ahead says nothing of when it came.
        let validity = Validity {
            not_before_unix_ms: 0,
            not_after_unix_ms: 120 * DAY,
        };
        let renewal = Renewal::of(validity, 100 * DAY, 10 * DAY, false);
        assert_eq!(renewal.due, 80 * DAY);
    }

    #[test]
    fn each_moment_is_waited_for_in_its_turn() {
        let validity = Validity {
            not_before_unix_ms: 0,
            not_after_unix_ms: 120 * DAY,
        };
        let renewal = Renewal::of(validity, 0, 0, false);
        let mut now = 0;
        let mut moments = Vec::new();
        while let Some(next) = renewal.next(now) {
            moments.push(next);
            now = next;
        }
        let expected = [80, 100, 106, 110, 120].map(|day| day * DAY);
        assert_eq!(moments[..4], expected[..4]);
        assert_eq!(moments[4], expected[4] + 1);
        assert_eq!(renewal.last_change(99 * DAY), None);
        assert_eq!(renewal.last_change(105 * DAY), Some(100 * DAY));
        assert_eq!(renewal.last_change(111 * DAY), Some(110 * DAY));
    }
}

//! When each record left open is tried again, for how long it has waited, and
//! what was said of it already. All of it is in memory: a server that starts
//! tries every record at once.

use std::collections::HashMap;
use std::time::Duration;

use tabellarius_queue::InboundId;
use tabellarius_types::limits::{FAN_OUT_RETRY_FIRST, FAN_OUT_RETRY_MAX, FAN_OUTS_REMEMBERED_MAX};

use crate::causes::Cause;

/// What is known of one record. The times are those of the monotonic clock.
struct Tried {
    first_seen: Duration,
    /// It is not tried before.
    next: Duration,
    /// How long it waited, or waits, for that.
    pause: Duration,
    /// The bits of the causes it was left open for, and the last one.
    causes: u32,
    last: Option<Cause>,
}

/// How the last try of a record ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LastEnd {
    /// Nothing is known of the record.
    Unknown,
    /// It was not tried since the last [`Tries::start_again`].
    None,
    /// It was left open for this cause.
    Failed(Cause),
}

/// The records seen and not ended, [`FAN_OUTS_REMEMBERED_MAX`] at most. The
/// others are tried together, and nothing is known of any one of them.
#[derive(Default)]
pub(crate) struct Tries {
    records: HashMap<InboundId, Tried>,
    /// The others are not tried before.
    others: Duration,
}

impl Tries {
    /// Has every record tried at once, as by a server that starts. Since when
    /// they wait stays known.
    pub(crate) fn start_again(&mut self) {
        self.others = Duration::ZERO;
        for tried in self.records.values_mut() {
            (tried.next, tried.pause, tried.last) = (Duration::ZERO, Duration::ZERO, None);
        }
    }

    /// Notes that `record` is there, if there is room for it.
    pub(crate) fn see(&mut self, record: InboundId, now: Duration) {
        if self.records.len() < FAN_OUTS_REMEMBERED_MAX {
            self.records.entry(record).or_insert(Tried {
                first_seen: now,
                next: Duration::ZERO,
                pause: Duration::ZERO,
                causes: 0,
                last: None,
            });
        }
    }

    /// Whether it is time to try the records nothing is known of.
    pub(crate) fn others_are_due(&self, now: Duration) -> bool {
        now >= self.others
    }

    /// Notes that a pass that began `now` gave a turn to every one of them:
    /// those of the next [`FAN_OUT_RETRY_MAX`] leave them alone.
    pub(crate) fn others_had_their_turn(&mut self, now: Duration) {
        self.others = now.saturating_add(FAN_OUT_RETRY_MAX);
    }

    /// Whether it is time to try `record`; `None` when nothing is known of
    /// it.
    pub(crate) fn is_due(&self, record: InboundId, now: Duration) -> Option<bool> {
        Some(now >= self.records.get(&record)?.next)
    }

    /// Notes that `record` met `cause`. Returns whether that is to be said:
    /// once for each cause.
    pub(crate) fn met(&mut self, record: InboundId, cause: Cause) -> bool {
        let Some(tried) = self.records.get_mut(&record) else {
            return false;
        };
        let is_new = tried.causes & cause.bit() == 0;
        tried.causes |= cause.bit();
        is_new
    }

    /// Notes that a try of `record` ended with `cause`: the next one comes
    /// after a pause twice as long as the one before.
    pub(crate) fn failed(&mut self, record: InboundId, cause: Cause, now: Duration) {
        if let Some(tried) = self.records.get_mut(&record) {
            tried.last = Some(cause);
            tried.pause = tried
                .pause
                .saturating_mul(2)
                .clamp(FAN_OUT_RETRY_FIRST, FAN_OUT_RETRY_MAX);
            tried.next = now.saturating_add(tried.pause);
        }
    }

    /// How long ago `record` was first seen; no time when nothing is known of
    /// it.
    pub(crate) fn waited(&self, record: InboundId, now: Duration) -> Duration {
        self.records
            .get(&record)
            .map_or(Duration::ZERO, |tried| now.saturating_sub(tried.first_seen))
    }

    /// How the last try of `record` ended.
    pub(crate) fn last_end(&self, record: InboundId) -> LastEnd {
        match self.records.get(&record) {
            None => LastEnd::Unknown,
            Some(tried) => tried.last.map_or(LastEnd::None, LastEnd::Failed),
        }
    }

    /// Forgets `record`, whose flow ended.
    pub(crate) fn end(&mut self, record: InboundId) {
        self.records.remove(&record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::tests::record;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn the_tries_of_a_record_are_spaced_out_up_to_a_bound() {
        let mut tries = Tries::default();
        let mut now = 5 * SECOND;
        tries.see(record(1), now);
        assert_eq!(tries.is_due(record(1), now), Some(true));
        let mut pause = FAN_OUT_RETRY_FIRST;
        let mut at_the_bound = 0;
        while at_the_bound < 3 {
            tries.failed(record(1), Cause::DiskFull, now);
            assert_eq!(tries.is_due(record(1), now + pause - SECOND), Some(false));
            now += pause;
            assert_eq!(tries.is_due(record(1), now), Some(true));
            at_the_bound += u32::from(pause == FAN_OUT_RETRY_MAX);
            pause = (2 * pause).min(FAN_OUT_RETRY_MAX);
        }
        assert_eq!(tries.waited(record(1), now), now - 5 * SECOND);

        tries.failed(record(1), Cause::DiskFull, now);
        tries.start_again();
        assert_eq!(tries.is_due(record(1), now), Some(true));
        assert_eq!(tries.last_end(record(1)), LastEnd::None);
        tries.failed(record(1), Cause::DiskFull, now);
        assert_eq!(
            tries.is_due(record(1), now + FAN_OUT_RETRY_FIRST),
            Some(true),
            "from the first pause again"
        );
        assert_eq!(tries.waited(record(1), now), now - 5 * SECOND, "still");
        assert_eq!(tries.last_end(record(1)), LastEnd::Failed(Cause::DiskFull));
        tries.end(record(1));
        assert_eq!(tries.is_due(record(1), now), None);
    }

    #[test]
    fn a_cause_is_said_once_for_each_record() {
        let mut tries = Tries::default();
        for number in [1, 2] {
            tries.see(record(number), SECOND);
            assert!(tries.met(record(number), Cause::DiskFull));
            assert!(tries.met(record(number), Cause::Files));
            assert!(!tries.met(record(number), Cause::DiskFull));
        }
        // Not again in the next run either.
        tries.start_again();
        assert!(!tries.met(record(1), Cause::Files));
    }

    #[test]
    fn the_records_there_is_no_room_for_are_tried_together() {
        let mut tries = Tries::default();
        for number in 0..=FAN_OUTS_REMEMBERED_MAX {
            tries.see(record(number), SECOND);
        }
        let other = record(FAN_OUTS_REMEMBERED_MAX);
        assert_eq!(tries.is_due(other, SECOND), None);
        tries.failed(other, Cause::Files, SECOND);
        assert!(!tries.met(other, Cause::Files));
        assert_eq!(tries.waited(other, 9 * SECOND), Duration::ZERO);
        assert_eq!(tries.last_end(other), LastEnd::Unknown);

        assert!(tries.others_are_due(SECOND));
        assert!(tries.others_are_due(SECOND), "no pass gave them a turn");
        tries.others_had_their_turn(SECOND);
        assert!(!tries.others_are_due(FAN_OUT_RETRY_MAX));
        assert!(tries.others_are_due(FAN_OUT_RETRY_MAX + SECOND));
        tries.start_again();
        assert!(tries.others_are_due(FAN_OUT_RETRY_MAX + SECOND));

        tries.end(record(0));
        tries.see(other, SECOND);
        assert_eq!(tries.is_due(other, SECOND), Some(true));
    }
}

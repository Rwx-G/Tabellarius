//! Since when an account cannot say whether it knows the author of a message.
//!
//! The mail of an author who is proved is not filed in Junk for that: it comes
//! again, and by then the account answers. Should it never, the message is
//! filed all the same after a while.
//!
//! A recorded message waits on its own, from the first time its copy met the
//! silence in this run of the server. One that is delivered at once leaves
//! nothing to tell it by when its sender tries again, so what is remembered is
//! the account.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tabellarius_queue::InboundId;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    SPAM_STANDING_FORGOTTEN_AFTER, SPAM_STANDING_RECORD_WAIT_MAX, SPAM_STANDING_SENDER_WAIT_MAX,
};

/// Whose copy waits, and of which record; none for a message that is delivered
/// at once.
pub(crate) type Waiting = (AccountId, Option<InboundId>);

/// When a silence was first and last met, by the monotonic clock.
struct Silence {
    first: Duration,
    last: Duration,
}

/// The silences that go on. They are of accounts of the server and of records
/// that are open: there are no more than those.
#[derive(Default)]
pub(crate) struct Silences(Mutex<HashMap<Waiting, Silence>>);

impl Silences {
    /// Notes that the account could not say it `now`, and gives whether the
    /// message is to come again. One nobody met for
    /// [`SPAM_STANDING_FORGOTTEN_AFTER`] is over: this one is another.
    pub(crate) fn is_waited_for(&self, waiting: Waiting, now: Duration) -> bool {
        let most = match waiting {
            (_, None) => SPAM_STANDING_SENDER_WAIT_MAX,
            (_, Some(_)) => SPAM_STANDING_RECORD_WAIT_MAX,
        };
        let mut silences = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        silences.retain(|_, met| now.saturating_sub(met.last) < SPAM_STANDING_FORGOTTEN_AFTER);
        let met = silences.entry(waiting).or_insert(Silence {
            first: now,
            last: now,
        });
        met.last = now;
        now.saturating_sub(met.first) < most
    }

    /// Notes that the account said it.
    pub(crate) fn are_over(&self, (account, record): Waiting) {
        let mut silences = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        silences.remove(&(account, None));
        silences.remove(&(account, record));
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::flows::tests::record;

    const BEGUN: Duration = Duration::from_secs(7);
    const A_BIT: Duration = Duration::from_secs(1);

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    #[test]
    fn a_message_waits_so_long_and_no_longer() {
        for (record, most) in [
            (None, SPAM_STANDING_SENDER_WAIT_MAX),
            (Some(record(1)), SPAM_STANDING_RECORD_WAIT_MAX),
        ] {
            let silences = Silences::default();
            let (one, other) = ((account(1), record), (account(2), record));
            assert!(silences.is_waited_for(one, BEGUN));
            assert!(silences.is_waited_for(one, BEGUN + most - A_BIT));
            assert!(!silences.is_waited_for(one, BEGUN + most));
            assert!(silences.is_waited_for(other, BEGUN + most), "on its own");
            // The answer of one account says nothing of another.
            silences.are_over(other);
            assert!(!silences.is_waited_for(one, BEGUN + most));
            silences.are_over(one);
            assert!(silences.is_waited_for(one, BEGUN + most));
        }
    }

    #[test]
    fn a_record_waits_apart_and_its_answer_is_that_of_the_account() {
        let silences = Silences::default();
        let (at_once, recorded) = ((account(1), None), (account(1), Some(record(1))));
        let late = BEGUN + SPAM_STANDING_SENDER_WAIT_MAX;
        assert!(silences.is_waited_for(at_once, BEGUN));
        assert!(silences.is_waited_for(recorded, late));
        assert!(!silences.is_waited_for(at_once, late));
        silences.are_over(recorded);
        assert!(silences.is_waited_for(at_once, late));
    }

    #[test]
    fn a_silence_nobody_met_for_a_while_is_forgotten() {
        let silences = Silences::default();
        let one = (account(1), None);
        assert!(silences.is_waited_for(one, BEGUN));
        // It is met again just in time, and goes on.
        let mut now = BEGUN + SPAM_STANDING_FORGOTTEN_AFTER - A_BIT;
        assert!(!silences.is_waited_for(one, now));
        now += SPAM_STANDING_FORGOTTEN_AFTER - A_BIT;
        assert!(!silences.is_waited_for(one, now));
        now += SPAM_STANDING_FORGOTTEN_AFTER;
        assert!(silences.is_waited_for((account(2), None), now));
        assert_eq!(silences.0.lock().expect("no panic").len(), 1);
        assert!(silences.is_waited_for(one, now));
    }
}

//! The messages that could not be read, which are not read again.
//!
//! One that never ends keeps a thread each time it is read. Its page of the log is read
//! again when anything else stops the learner in the middle of it, so the watermark
//! alone does not keep it from that.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::SPAM_UNREADABLE_KEPT_MAX;

struct Known {
    account: AccountId,
    message: MessageId,
    /// Whether it may cost a thread each time.
    was_late: bool,
    /// Whether what names it is read, so that the next start does not come to it.
    is_behind: bool,
}

/// Those found since the start, the latest [`SPAM_UNREADABLE_KEPT_MAX`].
#[derive(Default)]
pub(super) struct Unreadable(Mutex<VecDeque<Known>>);

impl Unreadable {
    fn known(&self) -> MutexGuard<'_, VecDeque<Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn add(&self, account: AccountId, message: MessageId, was_late: bool) {
        let mut known = self.known();
        if known.len() == SPAM_UNREADABLE_KEPT_MAX {
            known.pop_front();
        }
        known.push_back(Known {
            account,
            message,
            was_late,
            is_behind: false,
        });
    }

    /// Whether `message` is one of them. What is read now names it then.
    pub(super) fn meets(&self, account: AccountId, message: MessageId) -> bool {
        let mut known = self.known();
        let mut known = known.iter_mut();
        let met = known.find(|known| (known.account, known.message) == (account, message));
        met.map(|known| known.is_behind = false).is_some()
    }

    /// Notes that what named those of `account` is read.
    pub(super) fn are_behind(&self, account: AccountId) {
        let mut known = self.known();
        let of_account = known.iter_mut().filter(|known| known.account == account);
        of_account.for_each(|known| known.is_behind = true);
    }

    /// How many of `account` the next start would read again that may cost a thread.
    pub(super) fn ahead(&self, account: AccountId) -> usize {
        let known = self.known();
        let ahead = known.iter().filter(|known| known.account == account);
        ahead
            .filter(|known| known.was_late && !known.is_behind)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    #[test]
    fn the_latest_are_known_and_counted_until_they_are_behind() {
        let number = |number: usize| NonZeroU64::new(number as u64).expect("not zero");
        let account = |id| AccountId::from_allocated(number(id));
        let message = |id| MessageId::from_allocated(number(id));
        let known = Unreadable::default();
        known.add(account(1), message(1), true);
        known.add(account(1), message(2), false);
        assert!(known.meets(account(1), message(1)) && known.meets(account(1), message(2)));
        assert!(!known.meets(account(2), message(1)));
        assert_eq!((known.ahead(account(1)), known.ahead(account(2))), (1, 0));
        known.are_behind(account(1));
        assert_eq!(known.ahead(account(1)), 0);
        // The User moved it again.
        assert!(known.meets(account(1), message(1)));
        assert_eq!(known.ahead(account(1)), 1);
        for id in 1..=SPAM_UNREADABLE_KEPT_MAX {
            known.add(account(2), message(id), true);
        }
        assert!(!known.meets(account(1), message(1)));
        assert_eq!(known.ahead(account(2)), SPAM_UNREADABLE_KEPT_MAX);
    }
}

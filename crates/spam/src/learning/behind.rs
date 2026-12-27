//! The accounts that learn nothing, and since when.
//!
//! The alert on a consumer of the log that is behind counts entries, and an account may
//! take years to have so many. This one goes by the age of what is not read.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tabellarius_store::DatabaseName;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{SPAM_LEARNER_BEHIND_ALERT, SPAM_LEARNER_PAGE_BYTES};

use super::SPAM_LEARNER;
use super::learner::{Learner, LearningError, Now, Reading};
use crate::metric::SPAM_METRIC;

/// The accounts the filter learns nothing from any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotLearning {
    /// How many.
    pub accounts: usize,
    /// When the oldest thing was done that is not read (UTC Unix milliseconds).
    pub since_unix_ms: i64,
}

struct Failing {
    since_unix_ms: i64,
    /// Whether it failed again after it did once.
    is_sure: bool,
}

/// The accounts that failed the last time they had their turn.
#[derive(Default)]
struct State {
    failing: BTreeMap<AccountId, Failing>,
    /// Whether every account had its turn since the start.
    has_looked: bool,
}

#[derive(Default)]
pub(super) struct Behind(Mutex<State>);

impl Behind {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes that `account` was read to the end, or is gone.
    pub(super) fn is_read(&self, account: AccountId) {
        self.state().failing.remove(&account);
    }

    /// Notes that every account had its turn.
    pub(super) fn has_looked(&self) {
        self.state().has_looked = true;
    }

    /// Notes that `account` failed, or says that it does so for the first time.
    fn fails_again(&self, account: AccountId) -> bool {
        let mut state = self.state();
        let failing = state.failing.get_mut(&account);
        failing.map(|failing| failing.is_sure = true).is_some()
    }

    fn fails(&self, account: AccountId, since_unix_ms: i64) {
        let failing = Failing {
            since_unix_ms,
            is_sure: false,
        };
        self.state().failing.insert(account, failing);
    }

    fn of_before(&self, before: i64) -> Option<NotLearning> {
        let state = self.state();
        let old = || {
            let failing = state.failing.values();
            failing.filter(|failing| failing.since_unix_ms <= before)
        };
        let sure = || old().filter(|failing| failing.is_sure);
        let since = sure().map(|failing| failing.since_unix_ms).min();
        match since {
            Some(since_unix_ms) => Some(NotLearning {
                accounts: sure().count(),
                since_unix_ms,
            }),
            None if state.has_looked && old().next().is_none() => Some(NotLearning {
                accounts: 0,
                since_unix_ms: before,
            }),
            // After a stop the alert of before holds until all is known.
            None => None,
        }
    }
}

impl<R: Reading> Learner<R> {
    /// The accounts of which something waits to be read for
    /// [`SPAM_LEARNER_BEHIND_ALERT`] and that failed twice in a row since the start.
    /// `None` while that is not known: a server that was stopped for days has old things
    /// to read, and reads them.
    pub fn not_learning(&self) -> Option<NotLearning> {
        let now = Now::of(&self.store).ok()?;
        let age = milliseconds(SPAM_LEARNER_BEHIND_ALERT);
        self.behind.of_before(now.sure.saturating_sub(age))
    }

    pub(super) async fn note_failure(&self, account: AccountId) {
        if !self.behind.fails_again(account) {
            let since = self.unread_since(account).await.ok().flatten();
            let now = || self.now().map_or(i64::MAX, |now| now.latest);
            self.behind.fails(account, since.unwrap_or_else(now));
        }
    }

    /// When the first thing was done in `account` that one of the readers of its log did
    /// not read.
    async fn unread_since(&self, account: AccountId) -> Result<Option<i64>, LearningError> {
        let source = DatabaseName::Account(account);
        let mut since = None;
        for (consumer, target) in [
            (SPAM_METRIC.id, source),
            (SPAM_LEARNER.id, source),
            (SPAM_LEARNER.id, DatabaseName::Global),
        ] {
            let first =
                self.store
                    .consumer_page(consumer, source, target, 1, SPAM_LEARNER_PAGE_BYTES);
            let first = first.await?.first().map(|entry| entry.at_unix_ms);
            since = first.into_iter().chain(since).min();
        }
        Ok(since)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    #[test]
    fn an_account_is_behind_once_it_failed_twice_and_is_old() {
        let behind = Behind::default();
        let none = |before| {
            let since_unix_ms = before;
            Some(NotLearning {
                accounts: 0,
                since_unix_ms,
            })
        };
        // Whether the alert of before still holds is not known at the start.
        assert_eq!(behind.of_before(10), None);
        behind.has_looked();
        assert_eq!(behind.of_before(10), none(10));
        assert!(!behind.fails_again(account(1)));
        behind.fails(account(1), 5);
        assert_eq!(behind.of_before(4), none(4));
        assert_eq!(behind.of_before(5), None);
        assert!(behind.fails_again(account(1)));
        let one = Some(NotLearning {
            accounts: 1,
            since_unix_ms: 5,
        });
        assert_eq!(behind.of_before(5), one);
        // One that failed once says nothing yet.
        behind.fails(account(2), 3);
        assert_eq!(behind.of_before(5), one);
        behind.is_read(account(2));
        behind.is_read(account(1));
        assert_eq!(behind.of_before(5), none(5));
    }
}

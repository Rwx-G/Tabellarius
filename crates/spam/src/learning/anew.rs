//! How many examples are written for each account in a day.
//!
//! What an account keeps is bounded, and what is written for it is not by that: a message
//! that is taken back and moved again is learned anew, with all its tokens in the log.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tabellarius_types::clock::DAY_MS;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::SPAM_LEARNED_ANEW_PER_DAY_MAX;

#[derive(Default)]
struct Day {
    number: i64,
    written: HashMap<AccountId, usize>,
}

/// The examples written since the day began or the server started: no User can have it
/// start again.
#[derive(Default)]
pub(super) struct Anew(Mutex<Day>);

impl Anew {
    fn day(&self, now_unix_ms: i64) -> MutexGuard<'_, Day> {
        let mut day = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let number = now_unix_ms.div_euclid(DAY_MS);
        if day.number != number {
            *day = Day {
                number,
                written: HashMap::new(),
            };
        }
        day
    }

    /// How many more `account` may have on the day of `now_unix_ms`.
    pub(super) fn left(&self, account: AccountId, now_unix_ms: i64) -> usize {
        let written = self.day(now_unix_ms).written.get(&account).copied();
        SPAM_LEARNED_ANEW_PER_DAY_MAX.saturating_sub(written.unwrap_or(0))
    }

    /// Notes `count` more.
    pub(super) fn add(&self, account: AccountId, now_unix_ms: i64, count: usize) {
        if count > 0 {
            let mut day = self.day(now_unix_ms);
            let written = day.written.entry(account).or_default();
            *written = written.saturating_add(count);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    #[test]
    fn each_account_has_so_many_a_day() {
        let account =
            |number| AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"));
        let anew = Anew::default();
        anew.add(account(1), DAY_MS, SPAM_LEARNED_ANEW_PER_DAY_MAX - 1);
        assert_eq!(anew.left(account(1), DAY_MS + 5), 1);
        anew.add(account(1), DAY_MS, 2);
        assert_eq!(anew.left(account(1), 2 * DAY_MS - 1), 0);
        assert_eq!(anew.left(account(2), DAY_MS), SPAM_LEARNED_ANEW_PER_DAY_MAX);
        assert_eq!(
            anew.left(account(1), 2 * DAY_MS),
            SPAM_LEARNED_ANEW_PER_DAY_MAX
        );
    }
}

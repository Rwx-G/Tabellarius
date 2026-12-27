//! When the learner takes which account, and when it counts the list of texts.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{SPAM_LEARNER_QUIET, SPAM_LEARNER_WAIT_MAX};
use tokio::time::Instant;

/// An account that waits for its turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Waiting {
    pub(super) account: AccountId,
    /// Whether the mail nobody moved is to be looked at too.
    pub(super) is_daily: bool,
    /// Whether it waits because something was moved there.
    is_moved: bool,
}

/// The accounts where something was moved, and since when.
#[derive(Default)]
pub(super) struct Moved(BTreeMap<AccountId, (Instant, Instant)>);

impl Moved {
    pub(super) fn note(&mut self, account: AccountId, now: Instant) {
        self.0.entry(account).or_insert((now, now)).1 = now;
    }

    /// Leaves `account` alone until `later`.
    pub(super) fn put_off(&mut self, account: AccountId, later: Instant) {
        self.0.insert(account, (later, later));
    }

    fn due((first, last): (Instant, Instant)) -> Instant {
        (last + SPAM_LEARNER_QUIET).min(first + SPAM_LEARNER_WAIT_MAX)
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        self.0.values().copied().map(Self::due).min()
    }

    pub(super) fn take_due(&mut self, now: Instant) -> Vec<AccountId> {
        let due = self.0.extract_if(.., |_, since| Self::due(*since) <= now);
        due.map(|(account, _)| account).collect()
    }
}

/// The accounts that wait, each once in a line. Those where something was moved and
/// those of the round have their turns alternately: nobody who moves mail all day keeps
/// the round waiting, nor the round them.
#[derive(Default)]
pub(super) struct Queue {
    moved: VecDeque<Waiting>,
    of_the_round: VecDeque<Waiting>,
    was_moved: bool,
}

impl Queue {
    pub(super) fn is_empty(&self) -> bool {
        self.moved.is_empty() && self.of_the_round.is_empty()
    }

    /// Whether every account of the round had its turns.
    pub(super) fn is_round_over(&self) -> bool {
        self.of_the_round.is_empty()
    }

    pub(super) fn add_moved(&mut self, account: AccountId) {
        self.add(Waiting {
            account,
            is_daily: false,
            is_moved: true,
        });
    }

    /// Adds `account` to the round, with a look at its days when it is open.
    pub(super) fn add_to_the_round(&mut self, (account, is_open): (AccountId, bool)) {
        self.add(Waiting {
            account,
            is_daily: is_open,
            is_moved: false,
        });
    }

    /// Adds `waiting` behind the others of its line.
    pub(super) fn add(&mut self, waiting: Waiting) {
        let line = match waiting.is_moved {
            true => &mut self.moved,
            false => &mut self.of_the_round,
        };
        if line.iter().all(|other| other.account != waiting.account) {
            line.push_back(waiting);
        }
    }

    pub(super) fn next(&mut self) -> Option<Waiting> {
        let (first, other) = match self.was_moved {
            true => (&mut self.of_the_round, &mut self.moved),
            false => (&mut self.moved, &mut self.of_the_round),
        };
        let next = first.pop_front().or_else(|| other.pop_front())?;
        self.was_moved = next.is_moved;
        Some(next)
    }
}

/// How many times as long as the last count of the texts took the next one waits.
const REST: u32 = 10;

/// When the texts are counted. A count reads the votes of every account, so whoever
/// changes one text after the other has the learner count for a small part of its time.
pub(super) struct Pace {
    is_wanted: bool,
    earliest: Instant,
}

impl Pace {
    pub(super) const fn new(now: Instant) -> Self {
        Self {
            is_wanted: false,
            earliest: now,
        }
    }

    pub(super) const fn want(&mut self) {
        self.is_wanted = true;
    }

    /// When the texts are to be counted, if they are.
    pub(super) fn due(&self) -> Option<Instant> {
        self.is_wanted.then_some(self.earliest)
    }

    /// Notes a count that ended at `now` and took so long.
    pub(super) fn counted(&mut self, now: Instant, took: Duration) {
        self.is_wanted = false;
        self.earliest = now + took * REST;
    }

    /// Notes one that failed.
    pub(super) const fn put_off(&mut self, later: Instant) {
        self.earliest = later;
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::compute::now as instant;

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    /// An account waits until nobody moves anything there, and not for ever.
    #[tokio::test]
    async fn an_account_has_its_turn_after_a_pause_or_a_while() {
        let start = instant();
        let mut moved = Moved::default();
        assert_eq!(moved.next_due(), None);
        moved.note(account(1), start);
        let later = start + SPAM_LEARNER_QUIET / 2;
        moved.note(account(1), later);
        assert_eq!(moved.next_due(), Some(later + SPAM_LEARNER_QUIET));
        moved.note(account(2), later);
        // Someone empties a folder one message after the other.
        let mut now = later;
        while now < start + SPAM_LEARNER_WAIT_MAX {
            assert!(!moved.take_due(now).contains(&account(1)));
            now += SPAM_LEARNER_QUIET / 2;
            moved.note(account(1), now);
        }
        assert_eq!(moved.take_due(start + SPAM_LEARNER_WAIT_MAX), [account(1)]);
        assert_eq!(moved.next_due(), None);
    }

    /// One who has much to read and one who moves mail all the time both leave turns to
    /// the others.
    #[test]
    fn every_account_has_its_turn() {
        let mut queue = Queue::default();
        for number in 1..=3 {
            queue.add_to_the_round((account(number), true));
        }
        // The first one moves mail all the time, and always has more.
        let mut turns = Vec::new();
        for _ in 0..8 {
            queue.add_moved(account(1));
            let next = queue.next().expect("one waits");
            turns.push((next.account, next.is_daily));
            if next.account == account(1) {
                queue.add(next);
            }
        }
        for number in 1..=3 {
            assert!(turns.contains(&(account(number), true)), "{turns:?}");
        }
        assert_eq!(turns[0], (account(1), false));
        // It waits once in each line, however often something was moved.
        assert_eq!((queue.moved.len(), queue.of_the_round.len()), (1, 1));
    }

    #[tokio::test]
    async fn the_texts_are_counted_for_a_small_part_of_the_time() {
        let start = instant();
        let mut pace = Pace::new(start);
        assert_eq!(pace.due(), None);
        pace.want();
        assert_eq!(pace.due(), Some(start));
        let (took, mut now) = (Duration::from_secs(8), start);
        let mut spent = Duration::ZERO;
        while now < start + Duration::from_secs(3_600) {
            // Somebody changes a text at once each time.
            pace.want();
            now = pace.due().expect("wanted") + took;
            spent += took;
            pace.counted(now, took);
            assert_eq!(pace.due(), None);
        }
        assert!(spent * REST <= now - start, "{spent:?}");
    }
}

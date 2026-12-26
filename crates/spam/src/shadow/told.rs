//! Which weeks may be told of: what their numbers say, what differs in them, and
//! the list of what is left of them.
//!
//! Each of these tells what the filter decided of the messages behind it. So a week
//! waits until it is over and the queue has none of its messages. What is left
//! without a label then is what the filter would have left in every Inbox, by which
//! rule everybody knows: nothing more is told of it.

use serde::{Deserialize, Serialize};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::limits::SHADOW_WEEK_SETTLES;

use super::labeling::Queue;
use super::{DAY_MS, week_of};
use crate::family::SpamFamily;

pub(super) const WEEK_MS: i64 = 7 * DAY_MS;

/// The first moment that is of no week that is over at `now_unix_ms`. A copy is
/// counted in the week it came in, though its verdict comes later: a week is over
/// once no verdict can be under way.
pub(super) fn over_before(now_unix_ms: i64) -> i64 {
    let settles = i64::try_from(SHADOW_WEEK_SETTLES.as_millis()).unwrap_or(i64::MAX);
    week_of(now_unix_ms.saturating_sub(settles))
}

/// Why nothing is told of a week yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Waits {
    /// Copies still come for it.
    UnderWay,
    /// A message of it is in the queue without a label.
    Queue,
}

/// What a week has that nothing may be told of.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Untold {
    /// Whether a message is in the queue without a label.
    pub(super) is_queued: bool,
    /// Whether a message came since [`mark`]: a label it gets now would change
    /// later without anybody knowing why.
    pub(super) is_unmarked: bool,
}

/// Why the week that began at `week_unix_ms` waits; none when it may be told of.
pub(super) fn waits(week_unix_ms: i64, over_before: i64, untold: Untold) -> Option<Waits> {
    if week_unix_ms >= over_before {
        return Some(Waits::UnderWay);
    }
    if untold.is_queued {
        return Some(Waits::Queue);
    }
    untold.is_unmarked.then_some(Waits::UnderWay)
}

/// Keeps that what the filter decided is told of every message of the weeks that
/// may be told of, whoever has a label among them or not: a label that changes
/// from then on is counted as such, one that is given afterwards too.
pub(super) async fn mark(store: &Store, over_before: i64) -> Result<(), StoreError> {
    let queue = Queue::read(store).await?;
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        // The week of a message, by its Monday, as `week_of` has it.
        tx.execute(
            "UPDATE spam_shadow_messages SET is_told = 1
             WHERE NOT is_told AND at < ?1
                 AND at - (at + ?2) % ?3 NOT IN (
                     SELECT at - (at + ?2) % ?3 FROM spam_shadow_messages
                     WHERE label IS NULL AND (is_caught OR draw < ?4))",
            (over_before, 3 * DAY_MS, WEEK_MS, queue.rest_end()),
        )?;
        Ok(())
    });
    write.await
}

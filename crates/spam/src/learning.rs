//! What teaches the filter (FR-30, FR-31): the moves of messages into and out of Junk
//! a User makes with any client, the mail they kept, and the spam nobody has to say
//! is.
//!
//! - The [`Learner`] reads the op log of each account, as the durable consumer
//!   [`SPAM_LEARNER`]: the last word of the User on a message makes it an example of
//!   their account, takes the status of Known correspondent from its author or gives
//!   it back, and is a vote on that author when authentication proves them, and on the
//!   text. The texts enough accounts called spam are on the list of the server.
//! - Once a day it also looks at the mail nobody moved.
//! - [`Votes`] is the layer of the filter that reads the votes, and that part of the list.
//!
//! Only what the User did counts: a message that is only received teaches nothing,
//! and what an account says gives others few points, never enough for Junk beside what
//! honest mail has.

mod anew;
mod behind;
#[cfg(test)]
mod joined_tests;
mod kept;
mod layer;
mod learner;
mod obvious;
mod passing;
mod reading;
mod schedule;
pub(crate) mod state;
mod unreadable;
pub(crate) mod voted;
pub(crate) mod votes;
pub(crate) mod word;

use tabellarius_store::{Consumer, DatabaseKind, LoggedOp};
use tabellarius_types::limits::{SPAM_LEARNER_PAGE_BYTES, SPAM_LEARNER_PAGE_ENTRIES};

pub use behind::NotLearning;
pub use layer::Votes;
pub(crate) use learner::Now;
pub use learner::{Counted, Forget, Learner, LearningError, Reading};

/// The consumer of the op logs of the accounts that learns. It passes over what it
/// writes itself, which no User did.
pub const SPAM_LEARNER: Consumer = Consumer {
    id: "spam-learner",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Account, DatabaseKind::Global],
};

/// Whether there may be more of a log after the page `entries`.
pub(crate) fn is_full(entries: &[LoggedOp]) -> bool {
    let bytes: usize = entries.iter().map(|entry| entry.payload.len()).sum();
    entries.len() >= SPAM_LEARNER_PAGE_ENTRIES || bytes >= SPAM_LEARNER_PAGE_BYTES
}

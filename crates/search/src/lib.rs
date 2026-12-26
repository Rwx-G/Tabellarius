//! The full-text index of each account and the searches of its mail (AD-21).
//!
//! # The index
//!
//! It is two FTS5 tables of `account.db`, keyed by the message, which hold no
//! text: `search_words`, the words of the headers, of the names of the files
//! and of the body, and `search_parts`, each run of three characters of the
//! same without the body. Both are derived tables ([`SearchFamily`]): no op
//! holds what is in them, and they are built again from the messages.
//!
//! - A batch that adds or destroys messages carries their rows ([`carry`]),
//!   and is refused without them.
//! - [`run`] looks after each account each day ([`tend`]). It builds the index
//!   of one that has none, the newest messages first, in steps that go on
//!   after a restart. And it merges the index of one with deletions, which is
//!   when the words of a destroyed message leave the database: once the oldest
//!   deletion is [`SEARCH_MERGE_AFTER`] old, or the deletions are more than one
//!   message in [`SEARCH_MERGE_FRACTION`].
//!
//! [`IndexedText`] is what is indexed of a message. At most
//! [`SEARCH_BODY_MAX_BYTES`] of its text and [`SEARCH_FIELD_MAX_BYTES`] of each
//! header are.
//!
//! # Who wrote
//!
//! Beside it is a derived table of the author of each message, which the same batches
//! carry and the same upkeep builds. [`author_history`] reads in it whether somebody
//! wrote to the account before.
//!
//! # A search
//!
//! [`Search::find`] gives the UIDs a [`Query`](tabellarius_query::Query) finds
//! in a Mailbox. A text is found so:
//!
//! - case and accents do not matter, and what shows nothing is not there;
//! - in the body, or anywhere at once, it is words in a row, of which the last
//!   may be the start of a word when it has three letters;
//! - in a header or in the name of a file, a text of three characters is found
//!   wherever it is; a shorter one is a whole word;
//! - a header that is not in the index is read from the messages the other
//!   conditions leave. There an accent matters.
//!
//! A text that cannot be found so is refused, and is never said to be nowhere:
//! a search that denies it would name every message. It is one without a
//! letter where words are searched ([`SearchError::NoWord`]), or one that is
//! too long ([`SearchError::TextTooLong`]).
//!
//! While the index is built, a search of a text has no answer
//! ([`SearchError::Unavailable`]). A search is stopped at [`SEARCH_DEADLINE`],
//! one account has one at a time and the server [`SEARCHES_AT_ONCE`].
//!
//! [`Search::sort`] and [`Search::thread`] give what a search finds in the order
//! of some keys and by Conversation, at the cost of one search.
//!
//! No error, log line or `Debug` form of the crate holds a text of a message
//! or one that is searched.
//!
//! [`SEARCH_MERGE_AFTER`]: tabellarius_types::limits::SEARCH_MERGE_AFTER
//! [`SEARCH_MERGE_FRACTION`]: tabellarius_types::limits::SEARCH_MERGE_FRACTION
//! [`SEARCH_BODY_MAX_BYTES`]: tabellarius_types::limits::SEARCH_BODY_MAX_BYTES
//! [`SEARCH_FIELD_MAX_BYTES`]: tabellarius_types::limits::SEARCH_FIELD_MAX_BYTES
//! [`SEARCH_DEADLINE`]: tabellarius_types::limits::SEARCH_DEADLINE
//! [`SEARCHES_AT_ONCE`]: tabellarius_types::limits::SEARCHES_AT_ONCE

#![forbid(unsafe_code)]

// The helpers of the integration tests, which a test of a module uses, name
// the crate.
#[cfg(test)]
extern crate self as tabellarius_search;

mod authors;
mod carry;
mod case;
mod classes;
mod evaluation;
mod family;
mod merge;
mod search;
mod segments;
mod sort;
mod terms;
mod text;
mod thread;
mod upkeep;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

pub use authors::{AuthorHistory, KeptMail, Wrote, author_history, kept_mail_of};
pub use carry::carry;
pub use family::{IndexError, SearchFamily, is_carrier};
pub use search::{FoundMessage, Held, Known, Search, SearchError, SearchMemory, Sorted};
pub use sort::{SortBy, SortKey};
pub use text::IndexedText;
pub use thread::ThreadedMessage;
pub use upkeep::{ReadingTurns, Tended, run, tend};

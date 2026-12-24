//! What a search asks for (AD-21): one tree of conditions, which the crate
//! `search` alone turns into SQL. It has those of IMAP SEARCH. The filters of
//! JMAP will come to it too, and some have no condition here yet: a date there
//! is an instant, and [`Days`] are whole days.
//!
//! A [`Query`] is built from conditions, and [`Query::and`], [`Query::or`] and
//! [`Query::denied`] put them together. It is within the limits of
//! [`tabellarius_types::limits`] at each step, so there is none that is not.
//! [`Query::key`] is how it is read.
//!
//! The numbers of messages are UIDs alone: a [`NumberSet`] is what a client
//! writes, and it has to be resolved against the messages its session knows,
//! by [`NumberSet::uids`] or by [`NumberSet::sequence_numbers`], to become the
//! [`UidSet`] a query takes. In the same way, what depends on the session (the
//! IMAP keys `RECENT`, `NEW` and `OLD`) is for the caller to turn into UIDs.
//!
//! Texts are folded by [`fold`], which the index has to use too. The crate is
//! pure, and no `Debug` form of it shows a text that is searched.
//!
//! ```
//! use tabellarius_query::{AddressField, Flag, Query};
//!
//! // FROM martin UNSEEN OR SUBJECT lunch BODY lunch
//! let query = Query::and([
//!     Query::address(AddressField::From, "martin"),
//!     Query::flag(Flag::Seen).denied()?,
//!     Query::or([Query::subject("lunch"), Query::body("lunch")])?,
//! ])?;
//! assert!(query.searches_text());
//! # Ok::<(), tabellarius_query::LimitPassed>(())
//! ```

#![forbid(unsafe_code)]

mod day;
mod names;
mod numbers;
mod query;
mod text;

pub use day::Day;
pub use names::{HeaderName, Keyword, NameError};
pub use numbers::{Number, NumberSet, Uid, UidSet};
pub use query::{AddressField, Days, Flag, Key, LimitPassed, Query, TextField};
pub use text::{SearchedText, fold};

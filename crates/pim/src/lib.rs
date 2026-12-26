//! The address books of an account (FR-28): for now the Collected recipients,
//! the addresses a User wrote to.
//!
//! An address of a book makes its holder a **Known correspondent** of the
//! account, whose mail the spam filter protects once authentication proves
//! it. [`is_known`] tells it, with one read of an index, over every book.
//!
//! # What changes it
//!
//! Whoever changes a book pushes an op of this crate in a batch of its own, so
//! that a book and what it follows from commit together:
//!
//! - [`PimOp::record`]: a message is sent. Each recipient is added, or vouched
//!   for again.
//! - [`PimOp::demote`]: a message is moved to Junk. Its author keeps the entry
//!   and loses the status, until the User writes to it again.
//! - [`PimOp::restore`]: a message is taken out of Junk. Its author has the status
//!   again, when a book has the address.
//!
//! The learner that demotes and restores runs after the fact. So no op sets the status:
//! an entry keeps the position in the op log of the last act of each kind, and
//! the later act counts, whichever op comes last.
//!
//! # Who looks like somebody
//!
//! [`resembling`] tells whether a name or a domain is one a reader may take for that
//! of a Known correspondent. It reads a derived table with what the names and the
//! domains of the contacts are compared by
//! ([`lookalike`](tabellarius_types::lookalike)), so a batch with a [`PimOp::record`]
//! has to [`carry`] its rows.
//!
//! # What is never shown
//!
//! No error and no `Debug` form holds an address or a name.

#![forbid(unsafe_code)]

mod family;
mod index;

pub use family::{
    DemoteAddress, PimError, PimFamily, PimOp, Recipient, RecordRecipients, RestoreAddress,
};
pub use index::{Likeness, Resemblance, Resembling, carry, resembling};

pub use tabellarius_types::address_key::AddressKey;

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::id::AccountId;

const IS_KNOWN: &str = "SELECT EXISTS (
         SELECT 1 FROM contact_addresses WHERE key = ?1 AND vouched_seq > junked_seq
     )";

/// Whether `account` knows the holder of `address`: one of its books has the
/// address, and the User vouched for it after the last time mail of it went to
/// Junk by the hand of the User.
pub async fn is_known(
    store: &Store,
    account: AccountId,
    address: AddressKey,
) -> Result<bool, StoreError> {
    ask(store, account, address, IS_KNOWN).await
}

const HAS: &str = "SELECT EXISTS (SELECT 1 FROM contact_addresses WHERE key = ?1)";

/// Whether a book of `account` has `address`, known or not: no other can lose the
/// status of its holder, or have it back.
pub async fn has(
    store: &Store,
    account: AccountId,
    address: AddressKey,
) -> Result<bool, StoreError> {
    ask(store, account, address, HAS).await
}

/// Asking is no use of the account.
async fn ask(
    store: &Store,
    account: AccountId,
    address: AddressKey,
    question: &'static str,
) -> Result<bool, StoreError> {
    let answer = store.read_aside(DatabaseName::Account(account), move |connection| {
        connection.query_row(question, [address.as_str()], |row| row.get(0))
    });
    answer.await
}

#[cfg(test)]
mod tests;

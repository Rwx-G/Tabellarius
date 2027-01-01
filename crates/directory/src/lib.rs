//! The directory of Tabellarius (layer L2, AD-4): the Hosted domains with
//! their client host names, the accounts, the Aliases, what an address leads
//! to, and the one set of the names of the server (AD-16).
//!
//! # Reading
//!
//! [`Directory::load`] reads the tables once, before any service starts.
//! From then on a reader takes the [`Snapshot`] in use, which never changes:
//! what it finds in one is from before or from after a change, whole. A
//! holder of [`Directory::hosts`] is told of each new host set.
//!
//! # Changing
//!
//! A change commits its op with its audit entry in one batch, then publishes
//! the snapshot and the host set, in the order of the commits. What it is
//! refused for (a domain hosted already, one still used) is decided in the
//! `prepare` of the op, which the writer runs one at a time: two changes
//! made at once cannot both win.
//!
//! # Accounts
//!
//! An account is its id: its primary address is what it has at the moment,
//! and a closed one keeps its address from any other. The batch that creates
//! it wraps its keys and starts the flow that creates its store
//! ([`CreateAccountStore`]), so an account that exists has its store or is
//! about to. Other crates join what an account is to have from the start to
//! that batch ([`Directory::create_account`]), so there is never one without
//! it. Addresses stay in the tables, the snapshot and the answers: the
//! audit entries name accounts, and the addresses they are given, by
//! pseudonyms.
//!
//! The mail of the [`RESERVED_LOCAL_PARTS`] of a domain goes to its
//! postmaster account: the one chosen, or the first one the domain gets while
//! it has none that is open. It is not closed while another account can take
//! its place: for its own domain another account of that domain, for any
//! other domain another account of the server. The choice is no use of the
//! domain, and goes with it.
//!
//! An address an account may send as is nobody's to get, since the grant would
//! go on for the address of an account that never made it. It is created or
//! renamed to once the grants are revoked.
//!
//! # Aliases and the Catch-all
//!
//! An Alias is an address that leads to accounts, held by their ids so that a
//! rename changes nothing, and never to another Alias. An address has one
//! holder, an account or an Alias: whatever gets one, created or renamed, is
//! held to the same rules. The address of a deleted Alias is nobody's, and
//! goes to a new holder once no account may send as it. The Catch-all of a
//! domain is the one account that gets the mail for its addresses that lead
//! nowhere else.
//!
//! A closed account stays the target or the Catch-all it was, and is passed
//! over: it gets its mail again once it is undeleted. While every account of
//! an Alias is closed, the Alias is as a closed account.
//!
//! # What an address leads to
//!
//! [`Snapshot::resolve`] reads an envelope address in any form an SMTP peer
//! may write it in, on one snapshot, by the steps of [`Step::ORDER`]. What is
//! after the first `+` of a plus-address is given back with the accounts. No
//! account or Alias has a character outside ASCII in its local part, so an
//! address with one before the `+` is nobody's: only the Catch-all gets its
//! mail. A tag may hold any.
//!
//! # Uses of a domain
//!
//! A domain is removed only once nothing uses it, and the refusal shows each
//! kind of use ([`Uses`]). Its Catch-all is no use of it, and goes with it. A
//! crate whose rows name a domain gives the binary a [`UsageHook`] reading
//! them, so this crate depends on none of its users.
//!
//! # MTA-STS
//!
//! A Hosted domain has the mode of the policy it is served with (RFC 8461),
//! [`MtaStsMode::Testing`](tabellarius_types::mta_sts::MtaStsMode::Testing)
//! until somebody chooses another, and loses it with the domain.
//!
//! # Names of the server itself
//!
//! A name serves one thing. A domain is refused when a name derived from it
//! is one of the server itself, as is such a client host name. The mail host
//! can become one of them later, since the bootstrap file is changed while
//! the server is stopped: the server starts nevertheless, the name keeps
//! what it serves for the server, and the log says what it does no longer.

#![forbid(unsafe_code)]

mod account_store;
mod accounts;
mod aliases;
mod ids;
mod load;
mod ops;
mod service;
mod snapshot;

#[cfg(test)]
mod tests;

pub use account_store::{CreateAccountStore, NewAccountStore};
pub use accounts::{AccountChange, AccountState};
pub use aliases::AliasChange;
pub use ids::{hosted_ids, still_hosted};
pub use load::{LoadError, RowProblem};
pub use ops::{
    DirectoryError, DirectoryFamily, DirectoryOp, Refusal, UsageHook, Uses, is_hosted,
    is_hosted_still,
};
pub use service::{ChangeError, Changed, ChangedAccount, Directory, JoinError, NewAccount};
pub use snapshot::{
    Account, Alias, RESERVED_LOCAL_PARTS, Recipient, Recipients, Resolution, Snapshot, Step,
};

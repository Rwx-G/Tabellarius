//! Certificates for the names of the server (layer L2, AD-16): one per
//! group of the host set, from a certification authority that speaks ACME
//! (RFC 8555), kept in `global.db` and put in use through `tls`.
//!
//! # Groups
//!
//! The names of the server share a certificate, and so do those of each
//! Hosted domain; a group with more names than
//! [`CERTIFICATE_NAMES_MAX`](tabellarius_types::limits::CERTIFICATE_NAMES_MAX)
//! is split. A name without an address in the DNS is left out of the
//! certificate, and so is one the certification authority refuses: the
//! others, the mail host first among them, never wait for it. It is tried
//! again later, and the certificate replaced once it is ready.
//!
//! A replacement is for a name more, or for another certification authority
//! than the one the certificate in use came from. One that would lose a name
//! the server still has is held back, unless it brings the mail host. A name
//! is only given up when the DNS says that it has no address, when it is not
//! the mail host, and when the certificate in use is
//! [`ACME_NAME_LOSS_INTERVAL`](tabellarius_types::limits::ACME_NAME_LOSS_INTERVAL)
//! old: names that come and go would otherwise order certificates without
//! end.
//!
//! # The job
//!
//! [`Issuance::run`] makes one order at a time. What failed is tried again
//! after a wait that doubles, kept for each group and for each name, and no
//! shorter than a `Retry-After`. A change of the contact or of the
//! certification authority tries at once.
//!
//! An attempt is committed before it is made, then with its outcome. After a
//! start, a group whose last one did not end well waits
//! [`ACME_RETRY_MIN`](tabellarius_types::limits::ACME_RETRY_MIN) from it at
//! least, so a server that stops again and again does not order each time;
//! the doubling starts over.
//!
//! A certificate is put in use as soon as it is issued, then committed with
//! its chain and its key in one op; when the store refuses that op, it alone
//! is tried again. An order whose certificate was requested is asked for its
//! certificate again rather than made again, for as long as the process
//! lives; one cut by a stop is made again from its start.
//!
//! # The certification authority
//!
//! None is contacted while the setting of the contact is empty. The key of
//! the account is committed before the account is made with it, and the
//! account is then found by its key, so a certification authority sees one
//! account however often the server stops. Its URLs must be of HTTPS, its
//! host is resolved by the lookup the binary injects, through `dns`, and its
//! redirections are refused. What it sends is bounded in size and in time,
//! as is the whole of an attempt, and a panic in an attempt is a failed one.
//!
//! A message of the certification authority is shown and logged without the
//! contact and without the answer to a challenge, both of which it may
//! repeat.

#![forbid(unsafe_code)]

mod client;
mod groups;
mod http01;
mod job;
mod ops;
mod order;
mod retry;
mod settings;
mod stored;

#[cfg(test)]
mod tests;

pub use client::{Lookup, LookupError, addresses_through};
pub use groups::{InvalidPosition, Position};
pub use http01::{HttpAnswer, HttpChallenges};
pub use job::{
    Attempt, CertificateStatus, Environment, GroupStatus, Issuance, LeftOut, State, Status,
};
pub use ops::{
    AcmeError, AcmeFamily, AcmeOp, AttemptOutcome, RemoveAccount, RemoveAttempt, RemoveCertificate,
    StoreAccount, StoreAttempt, StoreCertificate,
};
pub use order::Challenge;
pub use retry::retry_after;
pub use settings::{
    DEFAULT_DIRECTORY, DEFAULT_KEY_TYPE, Settings, SettingsSource, allows_contact,
    allows_directory, allows_key_type, describe_contact, describe_directory, describe_key_type,
};

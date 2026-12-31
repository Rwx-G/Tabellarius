//! The Sending identities of Tabellarius (layer L2, AD-4, FR-47): the
//! applications that send without an account, each with the addresses it may
//! send as, the networks it signs in from and its limits.
//!
//! An identity is its id. Its name, which is its login, and its type never
//! change; the name is free again once it is deleted, the id is not.
//!
//! [`Identities::load`] reads the tables once, before any service starts. From
//! then on a reader takes the [`Snapshot`] in use, which never changes. A
//! change commits its op with its audit entry in one batch, then publishes the
//! snapshot, then tells who is to end the sessions. What it is refused for is
//! decided in the `prepare` of the op, which the writer runs one at a time:
//! the domain of a sender cannot go between the look and the commit, and
//! [`uses_of_domain`] keeps it there afterwards.
//!
//! The credentials are rows of `auth`, which signs identities in through
//! [`SendingIdentities`](tabellarius_auth::SendingIdentities). They are
//! created and revoked here, under the same turn as the changes, so none
//! outlives its identity.

#![forbid(unsafe_code)]

mod load;
mod ops;
mod service;
mod snapshot;
#[cfg(test)]
mod tests;

pub use load::LoadError;
pub use ops::{
    Attributes, ChangeIdentity, CreateIdentity, IdentityError, IdentityFamily, IdentityOp,
    OfIdentity, Refusal, uses_of_domain,
};
pub use service::{
    ChangeError, CredentialError, Identities, LimitsAsked, NewIdentity, Replacement,
};
pub use snapshot::{SendingIdentity, Snapshot};

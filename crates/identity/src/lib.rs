//! Who sends and signs on a Tabellarius server (layer L2, AD-4): the Sending
//! identities (FR-47) and the DKIM keys of the Hosted domains (FR-40).
//!
//! # Sending identities
//!
//! The applications that send without an account, each with the addresses it may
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
//!
//! # DKIM keys
//!
//! A domain has an Ed25519 and an RSA key. A new one waits until its record is
//! confirmed, and then signs in the place of the one of its type, whose private
//! key goes with that change while its record stays in the DNS for a time. So a
//! domain that signs goes on signing, with one key or the other, wherever a
//! rotation stops.
//!
//! [`DkimKeys`] keeps no copy of the table: each look reads the store, but for
//! the few domains whose keys are open ([`DkimKeys::signing`]), and every
//! change forgets those. What is not known of a commit is so what the store
//! says of it. The private keys are sealed for their row; one that does not
//! open is shown as such, signs nothing and stays until a rotation retires it.
//!
//! Keys belong to the id of their domain and do not hold it back.
//! [`DkimKeys::forget_removed`] deletes those of a domain that is gone, and one
//! that is added again has another id.

#![forbid(unsafe_code)]

mod changes;
mod dkim;
mod dkim_ops;
mod load;
mod ops;
mod service;
mod snapshot;
#[cfg(test)]
mod tests;

pub use dkim::{DkimKeyShown, DkimKeys, DkimSigner, DkimSigning, WaitingKeys};
pub use dkim_ops::{
    AddDkimKeys, ConfirmDkimKeys, DiscardDkimKeys, DkimKeyState, DkimRefusal, OfDomain,
    PruneDkimKeys, SealDkimKey, StoredDkimKey,
};
pub use load::LoadError;
pub use ops::{
    Attributes, ChangeIdentity, CreateIdentity, IdentityError, IdentityFamily, IdentityOp,
    OfIdentity, Refusal, uses_of_domain,
};
pub use service::{
    ChangeError, CredentialError, Identities, LimitsAsked, NewIdentity, Replacement,
};
pub use snapshot::{SendingIdentity, Snapshot};

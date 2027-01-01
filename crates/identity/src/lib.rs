//! Who sends and signs on a Tabellarius server (layer L2, AD-4): the Sending
//! identities (FR-47), the DKIM keys of the Hosted domains (FR-40), and the keys
//! of the bounce tokens (FR-49).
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
//!
//! # Suppression lists
//!
//! Each identity has a list of the recipients it writes to no more (FR-50), in
//! `queue.db`, so that an entry is in the commit of the failure that makes it.
//! `queue` judges the failure and gives the cause; nothing here looks at a code.
//!
//! - An entry is committed with its failure ([`Identities::submit_failures`])
//!   while no identity can go, so none appears once its identity did. The first
//!   one of a recipient stays until it ends.
//! - It counts for as long as a setting says from when it was made
//!   ([`SuppressionPeriod`]), if it is one that ends
//!   ([`SuppressionCause::expires`]), whether or not [`prune_suppressions`]
//!   deleted it.
//! - [`Identities::suppression`] finds the one of a recipient by an index.
//!   Nothing holds a list in memory.
//! - The deletion of an identity starts a flow ([`RemoveSuppressionList`]). The
//!   list counts no more from then on, and goes in bounded commits, which
//!   [`remove_deleted_lists`] makes when the deletion could not.
//!
//! # Keys of the bounce tokens
//!
//! Each recipient of the mail of an identity has a return path of its own, a
//! [`BounceToken`](tabellarius_types::bounce::BounceToken). [`BounceKeys`] signs
//! them with the newest of its keys, and takes the bounces of those before for a
//! time. No key is stored: its row names its version and the generation of the
//! server DEK it is derived from, which the row holds back. So a rotation of that
//! DEK is followed by another key ([`BounceKeys::keep`]), and the older
//! generation is free once the bounces of the key before are taken no more.
//!
//! # List mail
//!
//! Each copy of the mail of an identity of the type List carries an
//! [`UnsubscribeToken`](tabellarius_types::unsubscribe::UnsubscribeToken). It
//! names the recipient by a row of `queue.db`, which the commit of the message
//! writes ([`KnowRecipients`]) and which outlives the Delivery record
//! ([`prune_known_recipients`]).
//!
//! [`UnsubscribeKeys`] signs them. Its keys are random and stored sealed, unlike
//! those of the bounces: a link works for half a year, and a key derived from a
//! generation of the server DEK would hold that back as long.
//!
//! [`Identities::unsubscribe`] puts a recipient on the list for good: that entry
//! has no end, takes the place of one a bounce made, and never the reverse.

#![forbid(unsafe_code)]

mod bounce;
mod bounce_ops;
mod changes;
mod dkim;
mod dkim_ops;
mod load;
mod ops;
mod recipient_ops;
mod recipients;
mod service;
mod snapshot;
mod suppression;
mod suppression_ops;
#[cfg(test)]
mod suppression_tests;
#[cfg(test)]
mod tests;
mod unsubscribe;
mod unsubscribe_ops;
#[cfg(test)]
mod unsubscribe_tests;

pub use bounce::{BounceKeyShown, BounceKeys, BounceTokenCheck};
pub use bounce_ops::{BounceKeyRefusal, MakeBounceKey, PruneBounceKeys};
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
pub use recipient_ops::{DeleteKnownRecipients, KnowRecipients, PruneKnownRecipients};
pub use recipients::{KnownRecipient, ListRecipients, known_recipient, prune_known_recipients};
pub use service::{
    ChangeError, CredentialError, Identities, LimitsAsked, NewIdentity, Replacement,
};
pub use snapshot::{SendingIdentity, Snapshot};
pub use suppression::{
    Failure, Suppression, SuppressionError, SuppressionPage, SuppressionPeriod, SuppressionQuery,
    prune_suppressions, remove_deleted_lists,
};
pub use suppression_ops::{
    DeleteSuppressionList, PruneSuppressions, RemoveSuppression, RemoveSuppressionList,
    SuppressRecipient, SuppressionCause,
};
pub use unsubscribe::{UnsubscribeKeys, Unsubscribed};
pub use unsubscribe_ops::{
    MakeUnsubscribeKey, PruneUnsubscribeKeys, SealUnsubscribeKey, UnsubscribeRecipient,
};

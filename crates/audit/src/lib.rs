//! The audit log of Tabellarius (layer L2, AD-18): who changed what, when
//! and why, in entries of `global.db` nobody can alter or remove without it
//! showing, short of holding the server DEK.
//!
//! # Writing entries
//!
//! This crate alone writes entries. An action that is an op of `global.db`
//! adds [`entry`] to its own batch, so the action and its entry commit
//! together or not at all. Any other action calls [`record`] first, which
//! returns once the entry is durable; the action does not run when it fails.
//! Either way the actor, its reason, its client and the time are those of
//! the batch, so an entry never names another actor than the op beside it.
//!
//! ```
//! use tabellarius_audit::{Action, AuditFamily, Target, entry};
//! use tabellarius_store::Batch;
//! use tabellarius_types::actor::{Actor, Origin, Principal};
//!
//! let actor = Actor::new(Principal::LocalPeer { uid: 0 });
//! let mut batch = Batch::new(actor, Origin::Administrator, 0);
//! // The op of the action itself goes in the same batch.
//! batch.push::<AuditFamily>(entry(
//!     Action::SettingChange {
//!         old: Some("1500ms".to_owned()),
//!         new: Some("3s".to_owned()),
//!         weakens_security: false,
//!     },
//!     Target::Setting("server.drain_deadline".to_owned()),
//! ));
//! ```
//!
//! # The chain
//!
//! Entries are numbered from 1 without a gap. The MAC of each covers every
//! field of it and the MAC of the one before, under the audit key of the
//! newest server DEK generation, which the entry names and thereby keeps
//! live. One more row records the last entry, under a MAC of its own, so a
//! log cut short does not look like a shorter log. The writer computes both
//! in the op's `prepare` and the logged op carries them: replay writes the
//! same rows without a key.
//!
//! An entry is appended only behind an end that verifies: appending to a
//! log someone cut would record the cut as its end. An audited action is
//! then refused with it, which is the price of the guarantee:
//! [`refuses_for_its_end`] tells that failure from the others, and
//! [`end_verifies`] foresees it.
//!
//! [`verify`] walks the whole chain and names the first entry that fails.
//! What it cannot see is stated in `docs/security/threat-model.md`.
//!
//! # Pseudonyms
//!
//! An entry never holds an account id. An account, as the actor, as the
//! target or as a value, gets a keyed pseudonym the first time an entry
//! names it, kept in a table of its own; deleting that row
//! ([`delete_pseudonym`]) leaves the entries, and their MACs, as they are.
//! The pseudonym also covers the position of the entry it was made for, so
//! an account named again after its row went gets another one.
//!
//! An address goes by a pseudonym made the same way, for the account it is
//! recorded about ([`OwnedAddress`]): an address has one for each. Another
//! table tells which address each stands for, and its rows about an account
//! go with the pseudonym of the account.
//!
//! [`delete_pseudonym`] belongs to the destruction of an account, and to
//! nothing else. It records no entry of its own, which could not name the
//! account: the entry of the destruction, in the same batch or before it,
//! is what tells that it happened.
//!
//! An Alias goes by a pseudonym made the same way, whose row, in a third
//! table, holds the id of the Alias, never its address. It belongs to no
//! account, so the row goes with the Alias itself: [`delete_alias_pseudonym`]
//! stands after the entry of the deletion, in its batch. From then on the
//! entries about it do not tell which address it had, and an Alias created
//! again at that address has another pseudonym. An entry about a grant or a
//! rename that names the same address keeps it, in the table of the
//! addresses. The operation log keeps the id and the address until it is
//! truncated, and nothing truncates it yet.
//!
//! A Sending identity is an application and no person: an entry names it by
//! its id and its name, which stay in the log once it is deleted. What it may
//! send as and from where are told by their numbers alone.
//!
//! No MAC covers those tables: whoever can write `global.db` can have an
//! entry point to another account, address or Alias, and [`verify`] does not
//! see it.

#![forbid(unsafe_code)]

mod chain;
mod end;
mod family;
mod verify;

#[cfg(test)]
mod tests;

use std::fmt;

use tabellarius_store::{Batch, DatabaseName, OpFailure, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::address::Address;
use tabellarius_types::dkim::{DkimKeyType, Selector};
use tabellarius_types::id::{
    AccountId, AliasId, AppPasswordId, DeliveryId, SendingCredentialId, SendingIdentityId,
};
use tabellarius_types::sending::{SendingIdentityName, SendingIdentityType, SendingLimits};

pub use family::{
    AuditError, AuditFamily, AuditOp, DeleteAliasPseudonym, DeletePseudonym, RecordEntry,
};
pub use verify::{Failure, Verification, end_verifies, verify};

/// An address an entry names, by a pseudonym.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedAddress {
    /// The account whose destruction makes the pseudonym unreadable.
    pub account: AccountId,
    /// The address, which may be another's.
    pub address: Address,
}

/// An App password as an entry names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPasswordNamed {
    /// Its id, never given to another.
    pub id: AppPasswordId,
    /// The names of the protocols it opens, in order.
    pub scopes: Vec<&'static str>,
}

/// `<id> <scope>, <scope>`: the id is of a fixed length and has no space.
impl fmt::Display for AppPasswordNamed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.id, self.scopes.join(", "))
    }
}

/// A DKIM key as an entry names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimKeyNamed {
    /// Its selector, which another key of the domain may have once it is
    /// deleted.
    pub selector: Selector,
    /// Its type.
    pub key_type: DkimKeyType,
}

/// `<selector> (<type>)`.
impl fmt::Display for DkimKeyNamed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.selector, self.key_type)
    }
}

/// What an entry tells of a Sending identity: how many senders and sources it
/// has, and none of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendingIdentityDescribed {
    /// Its type.
    pub kind: SendingIdentityType,
    /// How many addresses and patterns it may send as.
    pub senders: usize,
    /// How many networks it may sign in from; 0 for all there are.
    pub sources: usize,
    /// Its limits.
    pub limits: SendingLimits,
}

impl fmt::Display for SendingIdentityDescribed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            kind,
            senders,
            sources,
            limits,
        } = self;
        write!(formatter, "{kind}, senders: {senders}, sources: ")?;
        match sources {
            0 => write!(formatter, "any")?,
            _ => write!(formatter, "{sources}")?,
        }
        write!(formatter, ", {limits}")
    }
}

/// What was done. The list is closed: a service that audits something new
/// adds its action here, so no two of them invent a format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// A setting got a new value.
    SettingChange {
        /// What the change overwrote: the text stored before, as it was,
        /// even one the build refused and did not use. Nothing in it is
        /// checked, so whoever shows it escapes it. None when nothing was
        /// stored, which means the default of that build, and None when `new`
        /// is.
        old: Option<String>,
        /// The value after, in text form. None when the setting is about a
        /// person: the entry then says that it changed and neither value,
        /// since the log outlives them.
        new: Option<String>,
        /// Whether a change of this setting can weaken the security of the
        /// server.
        weakens_security: bool,
    },
    /// A secret of the server, such as the key of a service, was set. The
    /// entry holds nothing of it.
    SecretSet,
    /// A secret of the server was removed.
    SecretRemove,
    /// A Hosted domain was added.
    DomainCreate,
    /// A Hosted domain was removed, its client host names with it: they are
    /// the old value of the entry, so that the log tells what is to add again.
    DomainRemove {
        /// The client host names, in order.
        host_names: Vec<String>,
    },
    /// A client host name was added to a Hosted domain.
    DomainHostNameAdd {
        /// The host name.
        host_name: String,
    },
    /// A client host name was removed from a Hosted domain.
    DomainHostNameRemove {
        /// The host name.
        host_name: String,
    },
    /// The account that gets the mail of the reserved addresses of a Hosted
    /// domain was chosen, by somebody or as the first of the domain. The
    /// entry holds pseudonyms.
    DomainPostmasterSet {
        /// The account that got it before.
        old: Option<AccountId>,
        /// The account that gets it.
        new: AccountId,
    },
    /// The Catch-all of a Hosted domain was set. The entry holds pseudonyms.
    DomainCatchAllSet {
        /// The account that was the Catch-all before.
        old: Option<AccountId>,
        /// The account that is.
        new: AccountId,
    },
    /// A Hosted domain has no Catch-all any more.
    DomainCatchAllClear {
        /// The account that was the Catch-all. The entry holds its pseudonym.
        old: AccountId,
    },
    /// An account was created.
    AccountCreate,
    /// An account was suspended.
    AccountSuspend,
    /// A suspended account was resumed.
    AccountResume,
    /// An account was closed.
    AccountDelete,
    /// A closed account got back the state it had.
    AccountUndelete,
    /// An account got another address.
    AccountRename {
        /// The address before.
        old: OwnedAddress,
        /// The address after.
        new: OwnedAddress,
    },
    /// An account got another quota.
    AccountQuotaSet {
        /// The bytes before; none for no quota.
        old: Option<u64>,
        /// The bytes after.
        new: Option<u64>,
    },
    /// An account may send as an address beside its own.
    AccountSendAsGrant {
        /// That address.
        send_as: OwnedAddress,
    },
    /// An account may no longer send as an address.
    AccountSendAsRevoke {
        /// That address.
        send_as: OwnedAddress,
    },
    /// An Activation link was issued for an account, and the one before
    /// stopped working. The entry holds nothing of the link.
    AccountActivationLinkIssue,
    /// The password of an account was set. The entry holds nothing of it.
    AccountPasswordSet,
    /// The password of an account, if it had one, was revoked: none works
    /// until its holder sets another.
    AccountPasswordRevoke,
    /// An App password was created for an account. The entry holds neither its
    /// label nor its secret.
    AccountAppPasswordCreate {
        /// Which one, and what it opens.
        app_password: AppPasswordNamed,
    },
    /// An App password of an account was revoked.
    AccountAppPasswordRevoke {
        /// Which one, and what it opened.
        app_password: AppPasswordNamed,
    },
    /// The mode of the MTA-STS policy of a Hosted domain was set.
    DomainMtaStsMode {
        /// The mode before, by its name in a policy.
        old: String,
        /// The mode after.
        new: String,
        /// Whether mail to the domain is less protected with the new one.
        weakens_security: bool,
    },
    /// An Alias was created. The entry holds the pseudonyms of the accounts.
    AliasCreate {
        /// The accounts it leads to.
        accounts: Vec<AccountId>,
    },
    /// An Alias leads to one more account.
    AliasTargetAdd {
        /// That account. The entry holds its pseudonym.
        account: AccountId,
    },
    /// An Alias no longer leads to an account.
    AliasTargetRemove {
        /// That account. The entry holds its pseudonym.
        account: AccountId,
    },
    /// An Alias was deleted. The entry holds the pseudonyms of the accounts.
    AliasDelete {
        /// The accounts it led to.
        accounts: Vec<AccountId>,
    },
    /// Somebody read why messages of an account are where they are. The entry
    /// does not tell which messages.
    SpamVerdictRead,
    /// Somebody read the log of the messages the spam filter refused, which
    /// names who wrote to whom. The entry does not tell what was looked for.
    SpamRejectionLogRead,
    /// A text was put on the list of those the spam filter knows again.
    SpamTextAdd,
    /// A text was taken off this list.
    SpamTextRemove,
    /// The Shadow mode was ended, and its sample destroyed with the labels: by
    /// somebody, or by the server at the end of its time. The entry does not say
    /// what was found, which the report keeps.
    ShadowEnd,
    /// Somebody used the link that opens the labeling of the sample.
    ShadowLabelingOpen,
    /// Somebody is about to be shown messages of the sample. One entry covers
    /// several, and does not tell which.
    ShadowSampleRead {
        /// How many at most.
        messages: usize,
    },
    /// The time the store had recorded was set back to the clock of the host.
    ClockReset {
        /// The time it had recorded, UTC Unix milliseconds.
        recorded_unix_ms: i64,
        /// What the clock read.
        clock_unix_ms: i64,
    },
    /// What the spam filter learned in an account was to be forgotten.
    SpamLearningForget {
        /// Whether only what it learned from obvious spam was.
        only_obvious: bool,
    },
    /// A Sending identity was created.
    SendingIdentityCreate {
        /// What it is.
        new: SendingIdentityDescribed,
    },
    /// The senders, the sources or the limits of a Sending identity were
    /// replaced. Without a source any more, it signs in from everywhere.
    SendingIdentityChange {
        /// What it was.
        old: SendingIdentityDescribed,
        /// What it is.
        new: SendingIdentityDescribed,
    },
    /// A Sending identity was suspended.
    SendingIdentitySuspend,
    /// A suspended Sending identity was resumed.
    SendingIdentityResume,
    /// A Sending identity was deleted, all its credentials with it.
    SendingIdentityDelete {
        /// What it was.
        old: SendingIdentityDescribed,
    },
    /// A credential was created for a Sending identity. The entry holds neither
    /// its label nor its secret.
    SendingCredentialCreate {
        /// Which one.
        credential: SendingCredentialId,
    },
    /// A credential of a Sending identity was revoked.
    SendingCredentialRevoke {
        /// Which one.
        credential: SendingCredentialId,
    },
    /// DKIM keys were made for a domain, which wait for their records.
    DkimKeysCreate {
        /// Which ones.
        keys: Vec<DkimKeyNamed>,
    },
    /// DKIM keys were made to take the place of those of a domain, and wait for
    /// their records.
    DkimKeysRotate {
        /// Which ones.
        keys: Vec<DkimKeyNamed>,
    },
    /// The DKIM keys of a domain that waited sign from now on.
    DkimKeysConfirm {
        /// Those that signed before.
        retired: Vec<DkimKeyNamed>,
        /// Which ones.
        keys: Vec<DkimKeyNamed>,
        /// Whether their records were found right on every nameserver; else
        /// nobody looked.
        is_checked: bool,
    },
    /// The DKIM keys of a domain that waited were deleted.
    DkimKeysDiscard {
        /// Which ones.
        keys: Vec<DkimKeyNamed>,
    },
    /// A DKIM key made elsewhere signs for a domain.
    DkimKeyImport {
        /// Which one.
        key: DkimKeyNamed,
    },
    /// The Suppression list of a Sending identity was read, or searched. The
    /// entry does not say for what.
    SendingSuppressionListRead,
    /// A recipient is taken off the Suppression list of a Sending identity. The
    /// entry does not have its address.
    SendingSuppressionRemove {
        /// The Delivery record of the failure that put it there.
        delivery: DeliveryId,
    },
    /// The Delivery history was searched. The entry does not say for what, but for
    /// the identity its [`Target::DeliveryHistory`] has.
    DeliveryHistorySearch,
    /// A Delivery record was opened.
    DeliveryRecordRead,
    /// Another key signs the bounce tokens.
    BounceKeyRotate {
        /// The version of the one that signed before.
        old: u16,
        /// The version of the one that signs.
        new: u16,
    },
}

impl Action {
    /// The name entries hold: stable, never reused for another action.
    pub const fn name(&self) -> &'static str {
        match self {
            Action::SettingChange { .. } => "setting.change",
            Action::SecretSet => "secret.set",
            Action::SecretRemove => "secret.remove",
            Action::DomainCreate => "domain.create",
            Action::DomainRemove { .. } => "domain.remove",
            Action::DomainHostNameAdd { .. } => "domain.host_name.add",
            Action::DomainHostNameRemove { .. } => "domain.host_name.remove",
            Action::DomainPostmasterSet { .. } => "domain.postmaster.set",
            Action::DomainCatchAllSet { .. } => "domain.catch_all.set",
            Action::DomainCatchAllClear { .. } => "domain.catch_all.clear",
            Action::AccountCreate => "account.create",
            Action::AccountSuspend => "account.suspend",
            Action::AccountResume => "account.resume",
            Action::AccountDelete => "account.delete",
            Action::AccountUndelete => "account.undelete",
            Action::AccountRename { .. } => "account.rename",
            Action::AccountQuotaSet { .. } => "account.quota.set",
            Action::AccountSendAsGrant { .. } => "account.send_as.grant",
            Action::AccountSendAsRevoke { .. } => "account.send_as.revoke",
            Action::AccountActivationLinkIssue => "account.activation_link.issue",
            Action::AccountPasswordSet => "account.password.set",
            Action::AccountPasswordRevoke => "account.password.revoke",
            Action::AccountAppPasswordCreate { .. } => "account.app_password.create",
            Action::AccountAppPasswordRevoke { .. } => "account.app_password.revoke",
            Action::DomainMtaStsMode { .. } => "domain.mta_sts_mode.set",
            Action::AliasCreate { .. } => "alias.create",
            Action::AliasTargetAdd { .. } => "alias.target.add",
            Action::AliasTargetRemove { .. } => "alias.target.remove",
            Action::AliasDelete { .. } => "alias.delete",
            Action::SpamVerdictRead => "spam.verdict.read",
            Action::SpamRejectionLogRead => "spam.rejection_log.read",
            Action::SpamTextAdd => "spam.text.add",
            Action::SpamTextRemove => "spam.text.remove",
            Action::ShadowEnd => "shadow.end",
            Action::ShadowLabelingOpen => "shadow.labeling.open",
            Action::ShadowSampleRead { .. } => "shadow.sample.read",
            Action::ClockReset { .. } => "clock.reset",
            Action::SpamLearningForget { .. } => "spam.learning.forget",
            Action::SendingIdentityCreate { .. } => "sending_identity.create",
            Action::SendingIdentityChange { .. } => "sending_identity.change",
            Action::SendingIdentitySuspend => "sending_identity.suspend",
            Action::SendingIdentityResume => "sending_identity.resume",
            Action::SendingIdentityDelete { .. } => "sending_identity.delete",
            Action::SendingCredentialCreate { .. } => "sending_identity.credential.create",
            Action::SendingCredentialRevoke { .. } => "sending_identity.credential.revoke",
            Action::DkimKeysCreate { .. } => "domain.dkim.create",
            Action::DkimKeysRotate { .. } => "domain.dkim.rotate",
            Action::DkimKeysConfirm { .. } => "domain.dkim.confirm",
            Action::DkimKeysDiscard { .. } => "domain.dkim.discard",
            Action::DkimKeyImport { .. } => "domain.dkim.import",
            Action::SendingSuppressionListRead => "sending_identity.suppression.read",
            Action::SendingSuppressionRemove { .. } => "sending_identity.suppression.remove",
            Action::DeliveryHistorySearch => "delivery_history.search",
            Action::DeliveryRecordRead => "delivery_record.read",
            Action::BounceKeyRotate { .. } => "bounce_key.rotate",
        }
    }
}

/// What it was done to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A setting or a secret, by its key.
    Setting(String),
    /// An account. The entry holds its pseudonym.
    Account(AccountId),
    /// A Hosted domain, by its name in the form the DNS holds.
    Domain(String),
    /// An Alias. The entry holds its pseudonym.
    Alias(AliasId),
    /// The log of the messages the spam filter refused.
    SpamRejectionLog,
    /// A text of the list of the spam filter, by its fuzzy hash.
    SpamText(String),
    /// The sample of the Shadow mode.
    ShadowSample,
    /// The time the store has recorded.
    Clock,
    /// The keys of the bounce tokens.
    BounceKeys,
    /// A Sending identity.
    SendingIdentity {
        /// Its id, never given to another.
        id: SendingIdentityId,
        /// Its name, which another may have later.
        name: SendingIdentityName,
    },
    /// The Delivery history: that of one Sending identity, which may be gone, or
    /// all of it.
    DeliveryHistory(Option<SendingIdentityId>),
    /// A Delivery record.
    DeliveryRecord(DeliveryId),
}

/// The op recording that `action` was done to `target`, for a batch of
/// `global.db`: the one that holds the op of the action.
pub fn entry(action: Action, target: Target) -> AuditOp {
    AuditOp::RecordEntry(RecordEntry::new(action, target))
}

/// The op that forgets which account a pseudonym stands for, and which
/// addresses those recorded about it do, for the destruction of the account
/// alone, whose own entry records it. An account no entry named has none, and
/// the op then changes nothing.
pub fn delete_pseudonym(account: AccountId) -> AuditOp {
    AuditOp::DeletePseudonym(DeletePseudonym { account })
}

/// The op that forgets which Alias a pseudonym stands for, for the deletion
/// of the Alias: it follows the entry of that deletion in its batch. An Alias
/// no entry named has none, and the op then changes nothing.
pub fn delete_alias_pseudonym(alias: AliasId) -> AuditOp {
    AuditOp::DeleteAliasPseudonym(DeleteAliasPseudonym { alias })
}

/// An action was not recorded, so it must not run.
#[derive(Debug, thiserror::Error)]
#[error("the audit log did not record the action, which must not run: {0}")]
pub struct NotRecorded(#[from] pub StoreError);

/// Whether a batch failed with `error` because the end of the log was
/// altered, so that nothing is added to it and no audited action runs. The
/// caller should hear it: only `tabellarius admin audit verify` tells more.
pub fn refuses_for_its_end(error: &StoreError) -> bool {
    match error {
        StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } => matches!(source.downcast_ref(), Some(AuditError::EndAltered)),
        _ => false,
    }
}

/// Records, in a batch of its own, that `actor` is about to do `action` to
/// `target`, and returns once the entry is durable. For an action that is
/// not an op of `global.db`: the caller acts only after this succeeds.
pub async fn record(
    store: &Store,
    actor: Actor,
    origin: Origin,
    at_unix_ms: i64,
    action: Action,
    target: Target,
) -> Result<(), NotRecorded> {
    let mut batch = Batch::new(actor, origin, at_unix_ms);
    batch.push::<AuditFamily>(entry(action, target));
    store.submit(DatabaseName::Global, batch).await?;
    Ok(())
}

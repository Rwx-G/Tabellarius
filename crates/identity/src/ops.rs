//! The `identity` op family and its tables in `global.db`. Those of the
//! Suppression lists are in `suppression_ops.rs`.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::CryptoError;
use tabellarius_directory::{Uses, is_hosted};
use tabellarius_store::{
    CodecError, DatabaseKind, OpFamily, Prepare, StorageEffect, Table, TableLifecycle, Tx, TxError,
    Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DomainId, SendingIdentityId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::{
    DOMAIN_USES_LISTED_MAX, SENDING_DOMAIN_MAX_LEN, SENDING_IDENTITIES_MAX,
    SENDING_IDENTITY_SENDERS_MAX, SENDING_IDENTITY_SOURCES_MAX,
};
use tabellarius_types::sending::{
    AllowedSender, InvalidSendingLimits, SendingIdentityName, SendingIdentityType, SendingLimits,
    SourceNetwork,
};

use crate::bounce_ops::{self, BOUNCE_KEYS, BounceKeyRefusal, MakeBounceKey, PruneBounceKeys};
use crate::dkim_ops;
use crate::dkim_ops::{
    AddDkimKeys, ConfirmDkimKeys, DKIM_KEYS, DiscardDkimKeys, DkimKeyState, DkimRefusal, OfDomain,
    PruneDkimKeys, SealDkimKey,
};
use crate::recipient_ops::{self, DeleteKnownRecipients, KnowRecipients, PruneKnownRecipients};
use crate::suppression_ops::{
    self, DeleteSuppressionList, PruneSuppressions, RemoveSuppression, SuppressRecipient,
};
use crate::unsubscribe_ops::{
    self, MakeUnsubscribeKey, PruneUnsubscribeKeys, SealUnsubscribeKey, UNSUBSCRIBE_KEYS,
    UnsubscribeRecipient,
};

/// The Sending identities.
pub(crate) const IDENTITIES: &str = "sending_identities";
/// What each may send as.
pub(crate) const SENDERS: &str = "sending_identity_senders";
/// Where each that has any signs in from.
pub(crate) const SOURCES: &str = "sending_identity_sources";

/// What an Administrator can change of a Sending identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attributes {
    /// The addresses and patterns it may send as, one at least.
    pub senders: BTreeSet<AllowedSender>,
    /// The networks it signs in from; everywhere without one.
    pub sources: BTreeSet<SourceNetwork>,
    /// How much it sends.
    pub limits: SendingLimits,
}

impl Attributes {
    /// Refuses what no identity can have, whatever the server hosts.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        if self.senders.is_empty() {
            return Err(Refusal::NoSender);
        }
        if self.senders.len() > SENDING_IDENTITY_SENDERS_MAX {
            return Err(Refusal::TooManySenders);
        }
        if self.sources.len() > SENDING_IDENTITY_SOURCES_MAX {
            return Err(Refusal::TooManySources);
        }
        Ok(self.limits.check()?)
    }
}

/// Why a change is refused, in words for an Administrator.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Another identity has the name.
    #[error("there is a Sending identity `{name}` already")]
    NameTaken {
        /// The name.
        name: SendingIdentityName,
    },
    /// There is no identity of that name.
    #[error("there is no Sending identity `{name}`")]
    NoneSuch {
        /// The name.
        name: SendingIdentityName,
    },
    /// The server has as many as it may.
    #[error("the server has {SENDING_IDENTITIES_MAX} Sending identities, the most it may have")]
    TooMany,
    /// It could send as nobody.
    #[error("a Sending identity needs one address at least that it may send as")]
    NoSender,
    /// It has too many senders.
    #[error(
        "a Sending identity may send as {SENDING_IDENTITY_SENDERS_MAX} addresses and patterns at most"
    )]
    TooManySenders,
    /// It has too many sources.
    #[error("a Sending identity has {SENDING_IDENTITY_SOURCES_MAX} sources at most")]
    TooManySources,
    /// A limit is outside what it can be.
    #[error(transparent)]
    Limits(#[from] InvalidSendingLimits),
    /// A sender is in a domain the server does not host.
    #[error("{domain} is not a Hosted domain: a subdomain needs to be one itself")]
    NotHosted {
        /// The domain.
        domain: DomainName,
    },
    /// The domain of a sender leaves no room for the return path of its mail.
    #[error(
        "{domain} is too long a domain to send as: with the address bounces come back to, it may have {SENDING_DOMAIN_MAX_LEN} characters"
    )]
    DomainTooLong {
        /// The domain.
        domain: DomainName,
    },
    /// A change of DKIM keys is refused.
    #[error(transparent)]
    Dkim(#[from] DkimRefusal),
    /// No other key of the bounce tokens is made.
    #[error(transparent)]
    BounceKey(#[from] BounceKeyRefusal),
}

/// Why an op of the family failed.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The change is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The change was decided on what is no longer so.
    #[error("what this change is about changed since it was decided")]
    Outdated,
    /// A recipient unsubscribes who did before.
    #[error("the recipient unsubscribed already")]
    AlreadyUnsubscribed,
    /// The key generation an op names cannot exist.
    #[error(transparent)]
    Generation(#[from] CryptoError),
}

/// Creates a Sending identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateIdentity {
    /// Its id, the next one of its table.
    pub id: SendingIdentityId,
    /// Its name.
    pub name: SendingIdentityName,
    /// Its type.
    pub kind: SendingIdentityType,
    /// What it may do.
    pub attributes: Attributes,
    /// When it was created, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
}

/// Replaces what a Sending identity may do, as a whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeIdentity {
    /// Its id.
    pub id: SendingIdentityId,
    /// What it may do from now on.
    pub attributes: Attributes,
}

/// Names the Sending identity an op is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfIdentity {
    /// Its id.
    pub id: SendingIdentityId,
}

/// The ops of [`IdentityFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityOp {
    /// Variant 1.
    Create(CreateIdentity),
    /// Variant 2.
    Change(ChangeIdentity),
    /// Variant 3.
    Suspend(OfIdentity),
    /// Variant 4.
    Resume(OfIdentity),
    /// Variant 5.
    Delete(OfIdentity),
    /// Variant 6: keys that wait.
    CreateDkimKeys(AddDkimKeys),
    /// Variant 7: a key that signs at once.
    ImportDkimKey(AddDkimKeys),
    /// Variant 8.
    ConfirmDkimKeys(ConfirmDkimKeys),
    /// Variant 9.
    DiscardDkimKeys(DiscardDkimKeys),
    /// Variant 10.
    SealDkimKey(SealDkimKey),
    /// Variant 11.
    PruneDkimKeys(PruneDkimKeys),
    /// Variant 12.
    DeleteDkimKeys(OfDomain),
    /// Variant 13, in `queue.db` as those after it.
    Suppress(Box<SuppressRecipient>),
    /// Variant 14.
    RemoveSuppression(RemoveSuppression),
    /// Variant 15.
    PruneSuppressions(PruneSuppressions),
    /// Variant 16: what follows the deletion of the identity.
    DeleteSuppressionList(DeleteSuppressionList),
    /// Variant 17, in `global.db` as the one after it.
    MakeBounceKey(MakeBounceKey),
    /// Variant 18.
    PruneBounceKeys(PruneBounceKeys),
    /// Variant 19, in `queue.db` as those up to 22.
    KnowRecipients(Box<KnowRecipients>),
    /// Variant 20.
    PruneKnownRecipients(PruneKnownRecipients),
    /// Variant 21: what follows the deletion of the identity.
    DeleteKnownRecipients(DeleteKnownRecipients),
    /// Variant 22.
    UnsubscribeRecipient(Box<UnsubscribeRecipient>),
    /// Variant 23, in `global.db` as those after it.
    MakeUnsubscribeKey(MakeUnsubscribeKey),
    /// Variant 24.
    SealUnsubscribeKey(SealUnsubscribeKey),
    /// Variant 25.
    PruneUnsubscribeKeys(PruneUnsubscribeKeys),
}

/// The family owning the Sending identities, the DKIM keys, the Suppression
/// lists, the recipients of List mail, and the keys of the bounce tokens and of
/// those of an unsubscribe (AD-4).
pub struct IdentityFamily;

const fn variant(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Global,
        storage,
        derived: &[],
    }
}

const fn lifecycle(table: &'static str, residue: &'static str) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Identity,
            retention: Retention::UntilEvent(LifecycleEvent::SendingIdentityDeleted),
            deletion: &[DeletionHook::OwningOp],
        },
        residue: Some(OpLogResidue {
            what: residue,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

impl OpFamily for IdentityFamily {
    const ID: FamilyId = FamilyId::IDENTITY;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "CreateSendingIdentity", StorageEffect::Grows),
        variant(2, "ChangeSendingIdentity", StorageEffect::Grows),
        variant(3, "SuspendSendingIdentity", StorageEffect::DoesNotGrow),
        variant(4, "ResumeSendingIdentity", StorageEffect::DoesNotGrow),
        variant(5, "DeleteSendingIdentity", StorageEffect::DoesNotGrow),
        variant(6, "CreateDkimKeys", StorageEffect::Grows),
        variant(7, "ImportDkimKey", StorageEffect::Grows),
        variant(8, "ConfirmDkimKeys", StorageEffect::DoesNotGrow),
        variant(9, "DiscardDkimKeys", StorageEffect::DoesNotGrow),
        variant(10, "SealDkimKey", StorageEffect::DoesNotGrow),
        variant(11, "PruneDkimKeys", StorageEffect::DoesNotGrow),
        variant(12, "DeleteDkimKeys", StorageEffect::DoesNotGrow),
        suppression_ops::variant(13, "SuppressRecipient"),
        suppression_ops::variant(14, "RemoveSuppression"),
        suppression_ops::variant(15, "PruneSuppressions"),
        suppression_ops::variant(16, "DeleteSuppressionList"),
        variant(17, "MakeBounceKey", StorageEffect::Grows),
        variant(18, "PruneBounceKeys", StorageEffect::DoesNotGrow),
        recipient_ops::KNOW_VARIANT,
        suppression_ops::variant(20, "PruneKnownRecipients"),
        suppression_ops::variant(21, "DeleteKnownRecipients"),
        // It takes room, but whoever asked for no more mail is heard all the same.
        suppression_ops::variant(22, "UnsubscribeRecipient"),
        variant(23, "MakeUnsubscribeKey", StorageEffect::Grows),
        variant(24, "SealUnsubscribeKey", StorageEffect::DoesNotGrow),
        variant(25, "PruneUnsubscribeKeys", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: IDENTITIES,
            database: DatabaseKind::Global,
            // An id is never given again.
            schema: "CREATE TABLE sending_identities (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         name TEXT NOT NULL UNIQUE,
                         type TEXT NOT NULL,
                         suspended INTEGER NOT NULL,
                         per_minute INTEGER NOT NULL,
                         per_hour INTEGER NOT NULL,
                         per_day INTEGER NOT NULL,
                         per_message INTEGER NOT NULL,
                         queue_expiry_seconds INTEGER NOT NULL,
                         created_at INTEGER NOT NULL
                     ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: SENDERS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE sending_identity_senders (
                         identity INTEGER NOT NULL,
                         domain TEXT NOT NULL,
                         local_part TEXT NOT NULL,
                         PRIMARY KEY (identity, domain, local_part)
                     ) STRICT, WITHOUT ROWID;
                     CREATE INDEX sending_identity_senders_domain
                         ON sending_identity_senders (domain, identity);",
            keyed_hash: None,
        },
        Table {
            name: SOURCES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE sending_identity_sources (
                         identity INTEGER NOT NULL,
                         network TEXT NOT NULL,
                         PRIMARY KEY (identity, network)
                     ) STRICT, WITHOUT ROWID;",
            keyed_hash: None,
        },
        DKIM_KEYS,
        suppression_ops::TABLE,
        BOUNCE_KEYS,
        recipient_ops::TABLE,
        UNSUBSCRIBE_KEYS,
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        lifecycle(
            IDENTITIES,
            "the ops that created, changed, suspended, resumed and deleted a Sending identity, with their actor, its id and its name",
        ),
        lifecycle(
            SENDERS,
            "the ops that created or changed a Sending identity, with each address and pattern it could send as",
        ),
        lifecycle(
            SOURCES,
            "the ops that created or changed a Sending identity, with each address and network it could sign in from",
        ),
        dkim_ops::LIFECYCLE,
        suppression_ops::LIFECYCLE,
        bounce_ops::LIFECYCLE,
        recipient_ops::LIFECYCLE,
        unsubscribe_ops::LIFECYCLE,
    ];

    type Op = IdentityOp;
    type Error = IdentityError;

    fn variant(op: &IdentityOp) -> u16 {
        match op {
            IdentityOp::Create(_) => 1,
            IdentityOp::Change(_) => 2,
            IdentityOp::Suspend(_) => 3,
            IdentityOp::Resume(_) => 4,
            IdentityOp::Delete(_) => 5,
            IdentityOp::CreateDkimKeys(_) => 6,
            IdentityOp::ImportDkimKey(_) => 7,
            IdentityOp::ConfirmDkimKeys(_) => 8,
            IdentityOp::DiscardDkimKeys(_) => 9,
            IdentityOp::SealDkimKey(_) => 10,
            IdentityOp::PruneDkimKeys(_) => 11,
            IdentityOp::DeleteDkimKeys(_) => 12,
            IdentityOp::Suppress(_) => 13,
            IdentityOp::RemoveSuppression(_) => 14,
            IdentityOp::PruneSuppressions(_) => 15,
            IdentityOp::DeleteSuppressionList(_) => 16,
            IdentityOp::MakeBounceKey(_) => 17,
            IdentityOp::PruneBounceKeys(_) => 18,
            IdentityOp::KnowRecipients(_) => 19,
            IdentityOp::PruneKnownRecipients(_) => 20,
            IdentityOp::DeleteKnownRecipients(_) => 21,
            IdentityOp::UnsubscribeRecipient(_) => 22,
            IdentityOp::MakeUnsubscribeKey(_) => 23,
            IdentityOp::SealUnsubscribeKey(_) => 24,
            IdentityOp::PruneUnsubscribeKeys(_) => 25,
        }
    }

    fn encode(op: &IdentityOp) -> Result<Vec<u8>, CodecError> {
        match op {
            IdentityOp::Create(payload) => encode_payload(payload),
            IdentityOp::Change(payload) => encode_payload(payload),
            IdentityOp::Suspend(payload)
            | IdentityOp::Resume(payload)
            | IdentityOp::Delete(payload) => encode_payload(payload),
            IdentityOp::CreateDkimKeys(payload) | IdentityOp::ImportDkimKey(payload) => {
                encode_payload(payload)
            }
            IdentityOp::ConfirmDkimKeys(payload) => encode_payload(payload),
            IdentityOp::DiscardDkimKeys(payload) => encode_payload(payload),
            IdentityOp::SealDkimKey(payload) => encode_payload(payload),
            IdentityOp::PruneDkimKeys(payload) => encode_payload(payload),
            IdentityOp::DeleteDkimKeys(payload) => encode_payload(payload),
            IdentityOp::DeleteSuppressionList(payload) => encode_payload(payload),
            IdentityOp::Suppress(payload) => encode_payload(payload),
            IdentityOp::RemoveSuppression(payload) => encode_payload(payload),
            IdentityOp::PruneSuppressions(payload) => encode_payload(payload),
            IdentityOp::MakeBounceKey(payload) => encode_payload(payload),
            IdentityOp::PruneBounceKeys(payload) => encode_payload(payload),
            IdentityOp::KnowRecipients(payload) => encode_payload(payload),
            IdentityOp::PruneKnownRecipients(payload) => encode_payload(payload),
            IdentityOp::DeleteKnownRecipients(payload) => encode_payload(payload),
            IdentityOp::UnsubscribeRecipient(payload) => encode_payload(payload),
            IdentityOp::MakeUnsubscribeKey(payload) => encode_payload(payload),
            IdentityOp::SealUnsubscribeKey(payload) => encode_payload(payload),
            IdentityOp::PruneUnsubscribeKeys(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<IdentityOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(IdentityOp::Create),
            (2, 1) => decode_payload(payload).map(IdentityOp::Change),
            (3, 1) => decode_payload(payload).map(IdentityOp::Suspend),
            (4, 1) => decode_payload(payload).map(IdentityOp::Resume),
            (5, 1) => decode_payload(payload).map(IdentityOp::Delete),
            (6, 1) => decode_payload(payload).map(IdentityOp::CreateDkimKeys),
            (7, 1) => decode_payload(payload).map(IdentityOp::ImportDkimKey),
            (8, 1) => decode_payload(payload).map(IdentityOp::ConfirmDkimKeys),
            (9, 1) => decode_payload(payload).map(IdentityOp::DiscardDkimKeys),
            (10, 1) => decode_payload(payload).map(IdentityOp::SealDkimKey),
            (11, 1) => decode_payload(payload).map(IdentityOp::PruneDkimKeys),
            (12, 1) => decode_payload(payload).map(IdentityOp::DeleteDkimKeys),
            (13, 1) => decode_payload(payload).map(IdentityOp::Suppress),
            (14, 1) => decode_payload(payload).map(IdentityOp::RemoveSuppression),
            (15, 1) => decode_payload(payload).map(IdentityOp::PruneSuppressions),
            (16, 1) => decode_payload(payload).map(IdentityOp::DeleteSuppressionList),
            (17, 1) => decode_payload(payload).map(IdentityOp::MakeBounceKey),
            (18, 1) => decode_payload(payload).map(IdentityOp::PruneBounceKeys),
            (19, 1) => decode_payload(payload).map(IdentityOp::KnowRecipients),
            (20, 1) => decode_payload(payload).map(IdentityOp::PruneKnownRecipients),
            (21, 1) => decode_payload(payload).map(IdentityOp::DeleteKnownRecipients),
            (22, 1) => decode_payload(payload).map(IdentityOp::UnsubscribeRecipient),
            (23, 1) => decode_payload(payload).map(IdentityOp::MakeUnsubscribeKey),
            (24, 1) => decode_payload(payload).map(IdentityOp::SealUnsubscribeKey),
            (25, 1) => decode_payload(payload).map(IdentityOp::PruneUnsubscribeKeys),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: IdentityOp, prepare: &mut Prepare<'_>) -> Result<IdentityOp, IdentityError> {
        let op = match op {
            IdentityOp::KnowRecipients(know) => {
                return Ok(IdentityOp::KnowRecipients(Box::new(know.prepare(prepare)?)));
            }
            other => other,
        };
        match &op {
            IdentityOp::Create(create) => {
                check(prepare, &create.attributes)?;
                let taken = prepare.query_optional(
                    "SELECT 1 FROM sending_identities WHERE name = ?1",
                    [create.name.as_str()],
                    |_| Ok(()),
                )?;
                if taken.is_some() {
                    let name = create.name.clone();
                    return Err(Refusal::NameTaken { name }.into());
                }
                let count: Option<u32> = prepare.query_optional(
                    "SELECT count(*) FROM sending_identities",
                    [],
                    |row| row.get(0),
                )?;
                if count.unwrap_or(0) as usize >= SENDING_IDENTITIES_MAX {
                    return Err(Refusal::TooMany.into());
                }
                if prepare.allocate::<SendingIdentityId>(IDENTITIES)? != create.id {
                    return Err(IdentityError::Outdated);
                }
            }
            IdentityOp::Change(change) => {
                check_is_there(prepare, change.id)?;
                check(prepare, &change.attributes)?;
            }
            IdentityOp::Suspend(of) | IdentityOp::Resume(of) | IdentityOp::Delete(of) => {
                check_is_there(prepare, of.id)?;
            }
            IdentityOp::CreateDkimKeys(add) => add.check(prepare, DkimKeyState::Waiting)?,
            IdentityOp::ImportDkimKey(add) => add.check(prepare, DkimKeyState::Signing)?,
            IdentityOp::ConfirmDkimKeys(confirm) => confirm.check(prepare)?,
            IdentityOp::DiscardDkimKeys(discard) => discard.check(prepare)?,
            IdentityOp::SealDkimKey(seal) => seal.check(prepare)?,
            IdentityOp::MakeBounceKey(make) => make.check(prepare)?,
            IdentityOp::UnsubscribeRecipient(unsubscribe) => unsubscribe.check(prepare)?,
            IdentityOp::MakeUnsubscribeKey(make) => make.check(prepare)?,
            IdentityOp::SealUnsubscribeKey(seal) => seal.check(prepare)?,
            IdentityOp::PruneDkimKeys(_)
            | IdentityOp::DeleteDkimKeys(_)
            | IdentityOp::PruneBounceKeys(_)
            | IdentityOp::PruneUnsubscribeKeys(_) => {}
            // `queue.db` does not have the identities: who adds an entry holds
            // the turn of their changes. Who adds a recipient does not, and those
            // that come after their identity went count for nothing.
            IdentityOp::Suppress(_)
            | IdentityOp::RemoveSuppression(_)
            | IdentityOp::PruneSuppressions(_)
            | IdentityOp::DeleteSuppressionList(_)
            | IdentityOp::KnowRecipients(_)
            | IdentityOp::PruneKnownRecipients(_)
            | IdentityOp::DeleteKnownRecipients(_) => {}
        }
        Ok(op)
    }

    fn apply(op: &IdentityOp, tx: &Tx<'_>) -> Result<(), IdentityError> {
        match op {
            IdentityOp::Create(create) => {
                let limits = &create.attributes.limits;
                tx.execute(
                    "INSERT INTO sending_identities
                         (id, name, type, suspended, per_minute, per_hour, per_day, per_message,
                          queue_expiry_seconds, created_at)
                     VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9)",
                    (
                        number(create.id),
                        create.name.as_str(),
                        create.kind.name(),
                        limits.per_minute,
                        limits.per_hour,
                        limits.per_day,
                        limits.per_message,
                        limits.queue_expiry_seconds,
                        create.created_at_unix_ms,
                    ),
                )?;
                insert_lists(tx, create.id, &create.attributes)?;
            }
            IdentityOp::Change(change) => {
                let limits = &change.attributes.limits;
                tx.execute(
                    "UPDATE sending_identities
                     SET per_minute = ?2, per_hour = ?3, per_day = ?4, per_message = ?5,
                         queue_expiry_seconds = ?6
                     WHERE id = ?1",
                    (
                        number(change.id),
                        limits.per_minute,
                        limits.per_hour,
                        limits.per_day,
                        limits.per_message,
                        limits.queue_expiry_seconds,
                    ),
                )?;
                delete_lists(tx, change.id)?;
                insert_lists(tx, change.id, &change.attributes)?;
            }
            IdentityOp::Suspend(of) => set_suspended(tx, of.id, true)?,
            IdentityOp::Resume(of) => set_suspended(tx, of.id, false)?,
            IdentityOp::Delete(of) => {
                delete_lists(tx, of.id)?;
                tx.execute(
                    "DELETE FROM sending_identities WHERE id = ?1",
                    [number(of.id)],
                )?;
            }
            IdentityOp::CreateDkimKeys(add) => add.apply(tx, DkimKeyState::Waiting)?,
            IdentityOp::ImportDkimKey(add) => add.apply(tx, DkimKeyState::Signing)?,
            IdentityOp::ConfirmDkimKeys(confirm) => confirm.apply(tx)?,
            IdentityOp::DiscardDkimKeys(discard) => discard.apply(tx)?,
            IdentityOp::SealDkimKey(seal) => seal.apply(tx)?,
            IdentityOp::PruneDkimKeys(prune) => prune.apply(tx)?,
            IdentityOp::DeleteDkimKeys(of) => of.apply(tx)?,
            IdentityOp::Suppress(suppress) => suppress.apply(tx)?,
            IdentityOp::RemoveSuppression(remove) => remove.apply(tx)?,
            IdentityOp::PruneSuppressions(prune) => prune.apply(tx)?,
            IdentityOp::DeleteSuppressionList(delete) => delete.apply(tx)?,
            IdentityOp::MakeBounceKey(make) => make.apply(tx)?,
            IdentityOp::PruneBounceKeys(prune) => prune.apply(tx)?,
            IdentityOp::KnowRecipients(op) => op.apply(tx)?,
            IdentityOp::PruneKnownRecipients(op) => op.apply(tx)?,
            IdentityOp::DeleteKnownRecipients(op) => op.apply(tx)?,
            IdentityOp::UnsubscribeRecipient(op) => op.apply(tx)?,
            IdentityOp::MakeUnsubscribeKey(op) => op.apply(tx)?,
            IdentityOp::SealUnsubscribeKey(op) => op.apply(tx)?,
            IdentityOp::PruneUnsubscribeKeys(op) => op.apply(tx)?,
        }
        Ok(())
    }

    fn golden_samples() -> Vec<IdentityOp> {
        let id = SendingIdentityId::from_allocated(NonZeroU64::MIN);
        let of = OfIdentity { id };
        let attributes = |senders: &[&str], sources: &[&str]| Attributes {
            senders: senders
                .iter()
                .filter_map(|text| AllowedSender::parse_typed(text).ok())
                .collect(),
            sources: sources
                .iter()
                .filter_map(|text| SourceNetwork::parse_typed(text).ok())
                .collect(),
            // Not the defaults, which may change: these are in the fixtures.
            limits: SendingLimits {
                per_minute: 30,
                per_hour: 300,
                per_day: 1000,
                per_message: 50,
                queue_expiry_seconds: 432_000,
            },
        };
        let created = SendingIdentityName::parse_typed("shop").map(|name| {
            IdentityOp::Create(CreateIdentity {
                id,
                name,
                kind: SendingIdentityType::Transactional,
                attributes: attributes(
                    &["shop@example.org", "bounce-*@example.org"],
                    &["192.0.2.1", "2001:db8::/32"],
                ),
                created_at_unix_ms: 1_796_515_200_000,
            })
        });
        let mut samples: Vec<_> = created.into_iter().collect();
        samples.extend([
            IdentityOp::Change(ChangeIdentity {
                id,
                attributes: attributes(&["*@example.org"], &[]),
            }),
            IdentityOp::Suspend(of),
            IdentityOp::Resume(of),
            IdentityOp::Delete(of),
        ]);
        samples.extend(dkim_ops::golden_samples());
        samples.extend(suppression_ops::golden_samples(id));
        samples.extend(bounce_ops::golden_samples());
        samples.extend(recipient_ops::golden_samples(id));
        samples.extend(unsubscribe_ops::golden_samples(id));
        samples
    }
}

/// Refuses `attributes` that no identity can have on this server.
fn check(prepare: &Prepare<'_>, attributes: &Attributes) -> Result<(), IdentityError> {
    attributes.check()?;
    let domains: BTreeSet<&DomainName> = attributes
        .senders
        .iter()
        .map(AllowedSender::domain)
        .collect();
    for domain in domains {
        if domain.as_str().len() > SENDING_DOMAIN_MAX_LEN {
            let domain = domain.clone();
            return Err(Refusal::DomainTooLong { domain }.into());
        }
        if !is_hosted(prepare, domain)? {
            let domain = domain.clone();
            return Err(Refusal::NotHosted { domain }.into());
        }
    }
    Ok(())
}

fn check_is_there(prepare: &Prepare<'_>, id: SendingIdentityId) -> Result<(), IdentityError> {
    prepare
        .query_optional(
            "SELECT 1 FROM sending_identities WHERE id = ?1",
            [number(id)],
            |_| Ok(()),
        )?
        .ok_or(IdentityError::Outdated)
}

fn set_suspended(tx: &Tx<'_>, id: SendingIdentityId, suspended: bool) -> Result<(), TxError> {
    tx.execute(
        "UPDATE sending_identities SET suspended = ?2 WHERE id = ?1",
        (number(id), suspended),
    )?;
    Ok(())
}

fn insert_lists(
    tx: &Tx<'_>,
    id: SendingIdentityId,
    attributes: &Attributes,
) -> Result<(), TxError> {
    for sender in &attributes.senders {
        tx.execute(
            "INSERT INTO sending_identity_senders (identity, domain, local_part)
             VALUES (?1, ?2, ?3)",
            (number(id), sender.domain().as_str(), sender.local_part()),
        )?;
    }
    for source in &attributes.sources {
        tx.execute(
            "INSERT INTO sending_identity_sources (identity, network) VALUES (?1, ?2)",
            (number(id), source.to_string()),
        )?;
    }
    Ok(())
}

fn delete_lists(tx: &Tx<'_>, id: SendingIdentityId) -> Result<(), TxError> {
    for table in [SENDERS, SOURCES] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE identity = ?1"),
            [number(id)],
        )?;
    }
    Ok(())
}

/// The Sending identities that may send as an address of `domain`, which keep
/// it from being removed (FR-9): a
/// [`UsageHook`](tabellarius_directory::UsageHook).
pub fn uses_of_domain(
    prepare: &Prepare<'_>,
    _: DomainId,
    domain: &DomainName,
) -> Result<Uses, TxError> {
    let found: Option<(u32, Option<String>)> = prepare.query_optional(
        "SELECT (SELECT count(DISTINCT identity) FROM sending_identity_senders WHERE domain = ?1),
                (SELECT group_concat(name, ' ') FROM (
                     SELECT name FROM sending_identities
                     WHERE id IN (SELECT identity FROM sending_identity_senders WHERE domain = ?1)
                     ORDER BY name LIMIT ?2))",
        (domain.as_str(), DOMAIN_USES_LISTED_MAX as i64),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (total, names) = found.unwrap_or_default();
    // No name has a space.
    let names = names.unwrap_or_default();
    let texts = names
        .split_whitespace()
        .map(|name| format!("the Sending identity `{name}`"));
    Ok(Uses::new(total.into(), texts))
}

/// `id` as the tables have it: SQLite allocates ids as `i64`.
pub(crate) fn number(id: SendingIdentityId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The id a row has as `number`.
pub(crate) fn id_of(number: i64) -> Option<SendingIdentityId> {
    NonZeroU64::new(u64::try_from(number).ok()?).map(SendingIdentityId::from_allocated)
}

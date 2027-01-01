//! The ops of the Suppression lists, and their table in `queue.db`: a failure
//! puts its recipient there in the commit that records it. The op of a recipient
//! who unsubscribes is in `unsubscribe_ops.rs`. No `Debug` shows an address or
//! what a receiver answered.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    DatabaseKind, IntentHome, IntentId, IntentIdError, OwnedFlow, StorageEffect, Table,
    TableLifecycle, Tx, TxError, Variant,
};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::SUPPRESSIONS_PER_PRUNE;

use crate::ops::{IdentityOp, OfIdentity, number};

/// The entries of the Suppression lists.
const SUPPRESSIONS: &str = "sending_suppressions";

/// Why a recipient is on a Suppression list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuppressionCause {
    /// Its server said for good that there is no such address, or that it takes
    /// no mail.
    InvalidAddress,
    /// The recipient asked for no more mail, by a link of a message or by mail.
    Unsubscribed,
}

impl SuppressionCause {
    /// Every cause.
    pub const ALL: [Self; 2] = [Self::InvalidAddress, Self::Unsubscribed];

    /// The code a row has of it.
    pub(crate) const fn code(self) -> u8 {
        match self {
            // The statements below name it.
            Self::InvalidAddress => 1,
            Self::Unsubscribed => 2,
        }
    }

    /// Whether an entry made for it ends by itself. A dead address may come back
    /// to life; who asked for no more mail has to be asked anew.
    pub const fn expires(self) -> bool {
        match self {
            Self::InvalidAddress => true,
            Self::Unsubscribed => false,
        }
    }

    /// Whether an entry made for it counts for a domain this server hosts by now.
    /// What another server said of an address says nothing of who is here; what a
    /// person asked for holds wherever their mail is.
    pub const fn counts_where_hosted(self) -> bool {
        match self {
            Self::InvalidAddress => false,
            Self::Unsubscribed => true,
        }
    }

    pub(crate) fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| cause.code() == code)
    }

    /// What answers and commands call it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid-address",
            Self::Unsubscribed => "unsubscribed",
        }
    }
}

impl fmt::Display for SuppressionCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Puts a recipient on the Suppression list of an identity. An entry that is
/// there and did not expire stays as it is.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressRecipient {
    /// The identity.
    pub(crate) identity: SendingIdentityId,
    /// What the recipient is found by.
    pub(crate) address: AddressKey,
    /// The recipient, as the submitter gave it.
    pub(crate) recipient: String,
    /// Why.
    pub(crate) cause: SuppressionCause,
    /// The Delivery record of the failure.
    pub(crate) delivery: DeliveryId,
    /// The code of the answer.
    pub(crate) code: Option<u16>,
    /// Its enhanced code.
    pub(crate) enhanced: Option<String>,
    /// Its text.
    pub(crate) answer: Option<String>,
    /// When it failed, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    /// An entry made by a bounce at this time or before expired, UTC Unix
    /// milliseconds: this one takes its place.
    pub(crate) expired_to_unix_ms: i64,
}

impl fmt::Debug for SuppressRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SuppressRecipient")
            .field("identity", &self.identity)
            .field("cause", &self.cause)
            .field("delivery", &self.delivery)
            .field("code", &self.code)
            .field("enhanced", &self.enhanced)
            .finish_non_exhaustive()
    }
}

/// Takes one entry off a Suppression list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveSuppression {
    /// The identity.
    pub(crate) identity: SendingIdentityId,
    /// What the recipient is found by.
    pub(crate) address: AddressKey,
    /// The Delivery record that made the entry: another entry stays.
    pub(crate) delivery: DeliveryId,
}

/// Deletes the entries made by a bounce that expired, the oldest first, and
/// corrects the time of those of the future.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSuppressions {
    /// Those made at this time or before expired, UTC Unix milliseconds.
    pub(crate) expired_to_unix_ms: i64,
    /// Those made after this time are of the future, UTC Unix milliseconds: they
    /// were made at this one from now on.
    pub(crate) wall_time_unix_ms: i64,
    /// How many go at most, and how many get another time.
    pub(crate) most: u32,
}

/// Deletes entries of an identity that is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSuppressionList {
    /// The identity.
    pub(crate) identity: SendingIdentityId,
    /// How many go at most.
    pub(crate) most: u32,
}

/// The entries of a bounce alone expire ([`SuppressionCause::expires`]), whose
/// cause is [`SuppressionCause::InvalidAddress`]. So no failure takes the place of
/// an unsubscribe.
const SUPPRESS: &str = "INSERT INTO sending_suppressions
         (identity, address, recipient, cause, delivery, code, enhanced, answer, at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
     ON CONFLICT (identity, address) DO UPDATE SET
         recipient = excluded.recipient, cause = excluded.cause, delivery = excluded.delivery,
         code = excluded.code, enhanced = excluded.enhanced, answer = excluded.answer,
         at = excluded.at
     WHERE sending_suppressions.cause = 1 AND sending_suppressions.at <= ?10";
const REMOVE: &str =
    "DELETE FROM sending_suppressions WHERE identity = ?1 AND address = ?2 AND delivery = ?3";
const PRUNE: &str = "DELETE FROM sending_suppressions WHERE (identity, address) IN (
         SELECT identity, address FROM sending_suppressions
         WHERE cause = 1 AND at <= ?1 ORDER BY at, identity, address LIMIT ?2)";
const CORRECT: &str = "UPDATE sending_suppressions SET at = ?1 WHERE (identity, address) IN (
         SELECT identity, address FROM sending_suppressions
         WHERE cause = 1 AND at > ?1 ORDER BY at, identity, address LIMIT ?2)";
const REMOVE_LIST: &str = "DELETE FROM sending_suppressions WHERE identity = ?1 AND address IN (
         SELECT address FROM sending_suppressions
         WHERE identity = ?1 ORDER BY address LIMIT ?2)";
/// The first entry that expired, and the first one of the future.
pub(crate) const FIRST_DUE: &str = "SELECT * FROM (
         SELECT identity, address FROM sending_suppressions
         WHERE cause = 1 AND at <= ?1 ORDER BY at, identity, address LIMIT 1)
     UNION ALL SELECT * FROM (
         SELECT identity, address FROM sending_suppressions
         WHERE cause = 1 AND at > ?2 ORDER BY at, identity, address LIMIT 1)";
/// The first address of an identity.
pub(crate) const FIRST_LEFT: &str =
    "SELECT address FROM sending_suppressions WHERE identity = ?1 ORDER BY address LIMIT 1";
/// The entry of one recipient.
pub(crate) const ONE: &str =
    "SELECT address, recipient, cause, delivery, code, enhanced, answer, at
     FROM sending_suppressions WHERE identity = ?1 AND address = ?2";
/// The entries of an identity after an address, in the order of these.
pub(crate) const AFTER: &str =
    "SELECT address, recipient, cause, delivery, code, enhanced, answer, at
     FROM sending_suppressions WHERE identity = ?1 AND address > ?2 ORDER BY address";

/// Every statement, for the test of how SQLite finds their rows.
#[cfg(test)]
pub(crate) const STATEMENTS: [&str; 9] = [
    SUPPRESS,
    REMOVE,
    PRUNE,
    CORRECT,
    REMOVE_LIST,
    FIRST_DUE,
    FIRST_LEFT,
    ONE,
    AFTER,
];

pub(crate) const TABLE: Table = Table {
    name: SUPPRESSIONS,
    database: DatabaseKind::Queue,
    schema: "CREATE TABLE sending_suppressions (
                 identity INTEGER NOT NULL,
                 address TEXT NOT NULL,
                 recipient TEXT NOT NULL,
                 cause INTEGER NOT NULL,
                 delivery INTEGER NOT NULL,
                 code INTEGER,
                 enhanced TEXT,
                 answer TEXT,
                 at INTEGER NOT NULL,
                 PRIMARY KEY (identity, address)
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX sending_suppressions_by_time
                 ON sending_suppressions (at, identity, address) WHERE cause = 1;",
    keyed_hash: None,
};

pub(crate) const LIFECYCLE: TableLifecycle = TableLifecycle {
    table: SUPPRESSIONS,
    database: DatabaseKind::Queue,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Mixed,
        retention: Retention::UntilEvent(LifecycleEvent::SuppressionEnded),
        deletion: &[DeletionHook::OwningOp, DeletionHook::RetentionPrune],
    },
    residue: Some(OpLogResidue {
        what: "the ops that put a recipient on a Suppression list and took it off, with its address and what its server answered",
        bounded_by: &ResidueBound::REQUIRED,
    }),
};

/// A variant of `queue.db`. None is declared to grow storage: an entry goes in
/// the commit that ends a recipient, which the reserve of free disk space lets
/// pass.
pub(crate) const fn variant(number: u16, name: &'static str) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Queue,
        storage: StorageEffect::DoesNotGrow,
        derived: &[],
    }
}

/// `delivery` as the table has it.
pub(crate) fn delivery_number(delivery: DeliveryId) -> i64 {
    delivery.allocated().get().cast_signed()
}

impl SuppressRecipient {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            SUPPRESS,
            (
                number(self.identity),
                self.address.as_str(),
                &self.recipient,
                self.cause.code(),
                delivery_number(self.delivery),
                self.code,
                &self.enhanced,
                &self.answer,
                self.at_unix_ms,
                self.expired_to_unix_ms,
            ),
        )?;
        Ok(())
    }
}

impl RemoveSuppression {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let (identity, delivery) = (number(self.identity), delivery_number(self.delivery));
        tx.execute(REMOVE, (identity, self.address.as_str(), delivery))?;
        Ok(())
    }
}

impl PruneSuppressions {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(PRUNE, (self.expired_to_unix_ms, self.most))?;
        tx.execute(CORRECT, (self.wall_time_unix_ms, self.most))?;
        Ok(())
    }
}

impl DeleteSuppressionList {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(REMOVE_LIST, (number(self.identity), self.most))?;
        Ok(())
    }
}

pub(crate) fn golden_samples(identity: SendingIdentityId) -> Vec<IdentityOp> {
    const AT: i64 = 1_796_515_200_000;
    let delivery = DeliveryId::from_allocated(NonZeroU64::MIN);
    let recipient = "User01@example.net";
    let mut samples = Vec::new();
    if let Some(address) = AddressKey::of(recipient) {
        samples.extend([
            IdentityOp::Suppress(Box::new(SuppressRecipient {
                identity,
                address: address.clone(),
                recipient: recipient.to_owned(),
                cause: SuppressionCause::InvalidAddress,
                delivery,
                code: Some(550),
                enhanced: Some("5.1.1".to_owned()),
                answer: Some("No such user".to_owned()),
                at_unix_ms: AT,
                expired_to_unix_ms: AT - 1,
            })),
            IdentityOp::RemoveSuppression(RemoveSuppression {
                identity,
                address,
                delivery,
            }),
        ]);
    }
    samples.extend([
        IdentityOp::PruneSuppressions(PruneSuppressions {
            expired_to_unix_ms: AT,
            wall_time_unix_ms: AT + 1,
            most: SUPPRESSIONS_PER_PRUNE,
        }),
        IdentityOp::DeleteSuppressionList(DeleteSuppressionList {
            identity,
            most: SUPPRESSIONS_PER_PRUNE,
        }),
    ]);
    samples
}

/// The flow of [`IntentKind::REMOVE_SUPPRESSION_LIST`]: the Suppression list of
/// an identity and the recipients known for it go once the identity did (AD-27),
/// in as many commits as it takes. What is open after a stop is for
/// [`remove_deleted_lists`](crate::remove_deleted_lists), so that a long list
/// holds no start back.
pub struct RemoveSuppressionList;

impl OwnedFlow for RemoveSuppressionList {
    const KIND: IntentKind = IntentKind::REMOVE_SUPPRESSION_LIST;
    const HOME: IntentHome = IntentHome::Global;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Global;

    type Payload = OfIdentity;
}

/// The id of the flow about `identity`, which has one ever.
pub(crate) fn intent_id(identity: SendingIdentityId) -> Result<IntentId, IntentIdError> {
    IntentId::new(identity.to_string())
}

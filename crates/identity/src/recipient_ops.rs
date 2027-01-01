//! The ops and the table of the recipients each Sending identity sent List mail
//! to. No `Debug` shows an address.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    DatabaseKind, Prepare, StorageEffect, Table, TableLifecycle, Tx, TxError, Variant,
};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AllocatedId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::{SENDING_RECIPIENT_DATED_EVERY, SENDING_RECIPIENTS_PER_PRUNE};

use crate::ops::{IdentityOp, number};
use crate::suppression_ops;

const RECIPIENTS: &str = "sending_recipients";

/// One recipient of an identity, by the address.
pub(crate) const KNOWN: &str =
    "SELECT id, submitted_at FROM sending_recipients WHERE identity = ?1 AND address = ?2";
const KNOW: &str = "INSERT INTO sending_recipients (id, identity, address, recipient, submitted_at)
     VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT (identity, address) DO UPDATE SET
         recipient = excluded.recipient, submitted_at = excluded.submitted_at";
const PRUNE: &str = "DELETE FROM sending_recipients WHERE id IN (
         SELECT id FROM sending_recipients
         WHERE submitted_at < ?1 ORDER BY submitted_at, id LIMIT ?2)";
const CORRECT: &str = "UPDATE sending_recipients SET submitted_at = ?1 WHERE id IN (
         SELECT id FROM sending_recipients
         WHERE submitted_at > ?1 ORDER BY submitted_at, id LIMIT ?2)";
const DELETE: &str = "DELETE FROM sending_recipients WHERE id IN (
         SELECT id FROM sending_recipients WHERE identity = ?1 ORDER BY address LIMIT ?2)";
/// Whom an id is of.
pub(crate) const BY_ID: &str =
    "SELECT identity, address, recipient FROM sending_recipients WHERE id = ?1";
/// The first one last written to before a time, and the first one of the future.
pub(crate) const FIRST_DUE: &str = "SELECT * FROM (
         SELECT id FROM sending_recipients
         WHERE submitted_at < ?1 ORDER BY submitted_at, id LIMIT 1)
     UNION ALL SELECT * FROM (
         SELECT id FROM sending_recipients
         WHERE submitted_at > ?2 ORDER BY submitted_at, id LIMIT 1)";
/// The first address known for an identity.
pub(crate) const FIRST_LEFT: &str =
    "SELECT address FROM sending_recipients WHERE identity = ?1 ORDER BY address LIMIT 1";

/// Every statement, for the test of how SQLite finds their rows.
#[cfg(test)]
pub(crate) const STATEMENTS: [&str; 8] = [
    KNOWN, KNOW, PRUNE, CORRECT, DELETE, BY_ID, FIRST_DUE, FIRST_LEFT,
];

pub(crate) const TABLE: Table = Table {
    name: RECIPIENTS,
    database: DatabaseKind::Queue,
    // An id is never given again: the links that left name it.
    schema: "CREATE TABLE sending_recipients (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 identity INTEGER NOT NULL,
                 address TEXT NOT NULL,
                 recipient TEXT NOT NULL,
                 submitted_at INTEGER NOT NULL,
                 UNIQUE (identity, address)
             ) STRICT;
             CREATE INDEX sending_recipients_by_time ON sending_recipients (submitted_at, id);",
    keyed_hash: None,
};

pub(crate) const LIFECYCLE: TableLifecycle = TableLifecycle {
    table: RECIPIENTS,
    database: DatabaseKind::Queue,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Identity,
        retention: Retention::UntilEvent(LifecycleEvent::SendingRecipientForgotten),
        deletion: &[DeletionHook::OwningOp, DeletionHook::RetentionPrune],
    },
    residue: Some(OpLogResidue {
        what: "the ops of the List mail that was sent to a recipient, with its address",
        bounded_by: &ResidueBound::REQUIRED,
    }),
};

/// As the op that adds their message, it waits for room on the disk.
pub(crate) const KNOW_VARIANT: Variant = Variant {
    storage: StorageEffect::Grows,
    ..suppression_ops::variant(19, "KnowRecipients")
};

/// Notes whom an identity sends List mail to, in the commit that adds the mail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowRecipients {
    pub(crate) identity: SendingIdentityId,
    /// When the mail was submitted by the wall time of the store, UTC Unix
    /// milliseconds.
    pub(crate) at_unix_ms: i64,
    /// Each address once. `prepare` leaves out those dated about that time.
    pub(crate) recipients: Vec<ListRecipient>,
}

/// A recipient of a [`KnowRecipients`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ListRecipient {
    /// Set by `prepare`: the id it has, or the next one.
    id: Option<SendingRecipientId>,
    /// What it is found by.
    address: AddressKey,
    /// The recipient, as the submitter gave it.
    recipient: String,
}

impl fmt::Debug for ListRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListRecipient")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Deletes the recipients last written to before a time, the oldest first, and
/// corrects the date of those of the future.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneKnownRecipients {
    /// That time, UTC Unix milliseconds.
    pub(crate) submitted_before_unix_ms: i64,
    /// Those last written to after this time are of the future, UTC Unix
    /// milliseconds: they were written to at this one from now on.
    pub(crate) wall_time_unix_ms: i64,
    /// How many go at most, and how many get another date.
    pub(crate) most: u32,
}

/// Deletes recipients of an identity that is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteKnownRecipients {
    pub(crate) identity: SendingIdentityId,
    /// How many go at most.
    pub(crate) most: u32,
}

impl KnowRecipients {
    /// Notes `recipients`, as the submitter gave them, for mail of `identity`
    /// submitted at `at_unix_ms` (UTC Unix milliseconds). `None` when there is
    /// nobody to note. One without an [`AddressKey`] is left out.
    ///
    /// The time is that of [`Store::wall_time_unix_ms`](tabellarius_store::Store::wall_time_unix_ms),
    /// which a clock that was set back does not take back: a date moves back for
    /// one of the future alone, and nobody is pruned before their time.
    pub fn of<'a>(
        identity: SendingIdentityId,
        at_unix_ms: i64,
        recipients: impl IntoIterator<Item = &'a str>,
    ) -> Option<Self> {
        let keyed = recipients
            .into_iter()
            .filter_map(|recipient| Some((AddressKey::of(recipient)?, recipient)));
        let once: BTreeMap<AddressKey, &str> = keyed.collect();
        let recipients = once.into_iter().map(|(address, recipient)| ListRecipient {
            id: None,
            address,
            recipient: recipient.to_owned(),
        });
        let recipients: Vec<_> = recipients.collect();
        (!recipients.is_empty()).then_some(Self {
            identity,
            at_unix_ms,
            recipients,
        })
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, TxError> {
        let Self {
            identity,
            at_unix_ms,
            recipients,
        } = self;
        let is_dated = |submitted_at: i64| {
            let apart = submitted_at.abs_diff(at_unix_ms);
            apart < milliseconds(SENDING_RECIPIENT_DATED_EVERY).unsigned_abs()
        };
        let mut to_note = Vec::new();
        for recipient in recipients {
            let of = (number(identity), recipient.address.as_str());
            let known: Option<(i64, i64)> =
                prepare.query_optional(KNOWN, of, |row| Ok((row.get(0)?, row.get(1)?)))?;
            let id = match known {
                Some((_, submitted_at)) if is_dated(submitted_at) => continue,
                Some((id, _)) => recipient_id(id),
                None => Some(prepare.allocate(RECIPIENTS)?),
            };
            to_note.push(ListRecipient { id, ..recipient });
        }
        Ok(Self {
            identity,
            at_unix_ms,
            recipients: to_note,
        })
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        for recipient in &self.recipients {
            tx.execute(
                KNOW,
                (
                    recipient.id.map(recipient_number),
                    number(self.identity),
                    recipient.address.as_str(),
                    &recipient.recipient,
                    self.at_unix_ms,
                ),
            )?;
        }
        Ok(())
    }
}

impl PruneKnownRecipients {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(PRUNE, (self.submitted_before_unix_ms, self.most))?;
        tx.execute(CORRECT, (self.wall_time_unix_ms, self.most))?;
        Ok(())
    }
}

impl DeleteKnownRecipients {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(DELETE, (number(self.identity), self.most))?;
        Ok(())
    }
}

/// `id` as the table has it.
pub(crate) fn recipient_number(id: SendingRecipientId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The id a row has as `number`.
pub(crate) fn recipient_id(number: i64) -> Option<SendingRecipientId> {
    NonZeroU64::new(u64::try_from(number).ok()?).map(SendingRecipientId::from_allocated)
}

pub(crate) fn golden_samples(identity: SendingIdentityId) -> Vec<IdentityOp> {
    const AT: i64 = 1_796_515_200_000;
    let know = KnowRecipients::of(identity, AT, ["User01@example.net", "user02@example.net"]);
    let mut samples: Vec<_> = know
        .map(|mut know| {
            for (recipient, id) in know.recipients.iter_mut().zip(1..) {
                recipient.id = recipient_id(id);
            }
            IdentityOp::KnowRecipients(Box::new(know))
        })
        .into_iter()
        .collect();
    samples.extend([
        IdentityOp::PruneKnownRecipients(PruneKnownRecipients {
            submitted_before_unix_ms: AT,
            wall_time_unix_ms: AT + 1,
            most: SENDING_RECIPIENTS_PER_PRUNE,
        }),
        IdentityOp::DeleteKnownRecipients(DeleteKnownRecipients {
            identity,
            most: SENDING_RECIPIENTS_PER_PRUNE,
        }),
    ]);
    samples
}

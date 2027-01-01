//! The op of an unsubscribe, and those of the keys that sign its tokens, with
//! their table.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::KeyGeneration;
use tabellarius_store::{
    DatabaseKind, KeyedHashColumns, Prepare, Table, TableLifecycle, Tx, TxError,
};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass, OpLogResidue, ResidueBound};

use crate::bounce_ops::Allocated;
use crate::ops::number;
use crate::suppression_ops::{SuppressionCause, delivery_number};
use crate::{IdentityError, IdentityOp};

/// Whether a recipient unsubscribed from an identity.
pub(crate) const IS_UNSUBSCRIBED: &str = "SELECT 1 FROM sending_suppressions
     WHERE identity = ?1 AND address = ?2 AND cause = ?3";
const UNSUBSCRIBE: &str = "INSERT INTO sending_suppressions
         (identity, address, recipient, cause, delivery, at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT (identity, address) DO UPDATE SET
         recipient = excluded.recipient, cause = excluded.cause, delivery = excluded.delivery,
         code = NULL, enhanced = NULL, answer = NULL, at = excluded.at";

/// Every statement on the Suppression lists, for the test of how SQLite finds
/// their rows.
#[cfg(test)]
pub(crate) const STATEMENTS: [&str; 2] = [IS_UNSUBSCRIBED, UNSUBSCRIBE];

/// The keys of the tokens of an unsubscribe. They are random, so what one signed
/// holds after the server DEK it was sealed under retired.
pub(crate) const UNSUBSCRIBE_KEYS: Table = Table {
    name: "unsubscribe_keys",
    database: DatabaseKind::Global,
    // A version is never given again. The one that signs has not stopped.
    schema: "CREATE TABLE unsubscribe_keys (
                 version INTEGER PRIMARY KEY AUTOINCREMENT,
                 key_generation INTEGER NOT NULL,
                 sealed_key BLOB NOT NULL,
                 created_at INTEGER NOT NULL,
                 stopped_at INTEGER
             ) STRICT;",
    keyed_hash: Some(KeyedHashColumns {
        generation: "key_generation",
        expires_at: None,
    }),
};

/// Keys of the server: nothing about a person.
pub(crate) const LIFECYCLE: TableLifecycle = TableLifecycle {
    table: UNSUBSCRIBE_KEYS.name,
    database: DatabaseKind::Global,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle::NO_PERSONAL_DATA,
    residue: Some(OpLogResidue {
        what: "the ops that made a key of the tokens of an unsubscribe and sealed it again, with its sealed form, which one that is deleted has nowhere else",
        bounded_by: &ResidueBound::REQUIRED,
    }),
};

/// What a key is sealed for: its row.
pub(crate) fn context(version: u16) -> Vec<u8> {
    format!("{}/{version}", UNSUBSCRIBE_KEYS.name).into_bytes()
}

/// Puts a recipient who asked for it on the Suppression list of an identity,
/// where the entry has no end. One made by a bounce gives way to it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeRecipient {
    pub(crate) identity: SendingIdentityId,
    /// What the recipient is found by.
    pub(crate) address: AddressKey,
    /// The recipient, as the submitter gave it.
    pub(crate) recipient: String,
    /// The Delivery record of the message whose link it was.
    pub(crate) delivery: DeliveryId,
    /// When, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
}

/// Does not show the address.
impl fmt::Debug for UnsubscribeRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnsubscribeRecipient")
            .field("identity", &self.identity)
            .field("delivery", &self.delivery)
            .finish_non_exhaustive()
    }
}

/// Stores the next key, which signs from then on in the place of the one that
/// did.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakeUnsubscribeKey {
    /// Its version, the next one of its table.
    pub(crate) version: u16,
    /// The generation of the server DEK it is sealed under.
    pub(crate) key_generation: u32,
    pub(crate) sealed_key: Vec<u8>,
    /// When that is, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
}

/// Replaces the sealed form of a key with one under a newer generation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealUnsubscribeKey {
    pub(crate) version: u16,
    /// The generation of the server DEK it is sealed under now.
    pub(crate) key_generation: u32,
    pub(crate) sealed_key: Vec<u8>,
}

/// Deletes the keys that stopped before a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneUnsubscribeKeys {
    /// That time, UTC Unix milliseconds.
    pub(crate) stopped_before_unix_ms: i64,
}

impl fmt::Debug for MakeUnsubscribeKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MakeUnsubscribeKey")
            .field("version", &self.version)
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SealUnsubscribeKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealUnsubscribeKey")
            .field("version", &self.version)
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}

impl UnsubscribeRecipient {
    /// Refuses a second one, and with it the batch: of two at once, one writes.
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), IdentityError> {
        let (identity, address) = (number(self.identity), self.address.as_str());
        let cause = SuppressionCause::Unsubscribed.code();
        let there =
            prepare.query_optional(IS_UNSUBSCRIBED, (identity, address, cause), |_| Ok(()))?;
        there.map_or(Ok(()), |()| Err(IdentityError::AlreadyUnsubscribed))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            UNSUBSCRIBE,
            (
                number(self.identity),
                self.address.as_str(),
                &self.recipient,
                SuppressionCause::Unsubscribed.code(),
                delivery_number(self.delivery),
                self.at_unix_ms,
            ),
        )?;
        Ok(())
    }
}

impl MakeUnsubscribeKey {
    pub(crate) fn check(&self, prepare: &mut Prepare<'_>) -> Result<(), IdentityError> {
        let next: Allocated = prepare.allocate(UNSUBSCRIBE_KEYS.name)?;
        if next.allocated().get() != u64::from(self.version) {
            return Err(IdentityError::Outdated);
        }
        prepare.check_server_generation(KeyGeneration::new(self.key_generation)?)?;
        Ok(())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            "UPDATE unsubscribe_keys SET stopped_at = ?1 WHERE stopped_at IS NULL",
            [self.at_unix_ms],
        )?;
        tx.execute(
            "INSERT INTO unsubscribe_keys (version, key_generation, sealed_key, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            (
                self.version,
                self.key_generation,
                &self.sealed_key,
                self.at_unix_ms,
            ),
        )?;
        Ok(())
    }
}

impl SealUnsubscribeKey {
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), IdentityError> {
        let there = prepare.query_optional(
            "SELECT 1 FROM unsubscribe_keys WHERE version = ?1",
            [self.version],
            |_| Ok(()),
        )?;
        there.ok_or(IdentityError::Outdated)?;
        prepare.check_server_generation(KeyGeneration::new(self.key_generation)?)?;
        Ok(())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            "UPDATE unsubscribe_keys SET key_generation = ?2, sealed_key = ?3 WHERE version = ?1",
            (self.version, self.key_generation, &self.sealed_key),
        )?;
        Ok(())
    }
}

impl PruneUnsubscribeKeys {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            "DELETE FROM unsubscribe_keys WHERE stopped_at < ?1",
            [self.stopped_before_unix_ms],
        )?;
        Ok(())
    }
}

pub(crate) fn golden_samples(identity: SendingIdentityId) -> Vec<IdentityOp> {
    const AT: i64 = 1_796_515_200_000;
    let recipient = "User01@example.net";
    let asked = AddressKey::of(recipient).map(|address| {
        IdentityOp::UnsubscribeRecipient(Box::new(UnsubscribeRecipient {
            identity,
            address,
            recipient: recipient.to_owned(),
            delivery: DeliveryId::from_allocated(std::num::NonZeroU64::MIN),
            at_unix_ms: AT,
        }))
    });
    let mut samples: Vec<_> = asked.into_iter().collect();
    samples.extend([
        IdentityOp::MakeUnsubscribeKey(MakeUnsubscribeKey {
            version: 2,
            key_generation: 1,
            sealed_key: vec![0xa5; 4],
            at_unix_ms: AT,
        }),
        IdentityOp::SealUnsubscribeKey(SealUnsubscribeKey {
            version: 2,
            key_generation: 2,
            sealed_key: vec![0x5a; 4],
        }),
        IdentityOp::PruneUnsubscribeKeys(PruneUnsubscribeKeys {
            stopped_before_unix_ms: AT,
        }),
    ]);
    samples
}

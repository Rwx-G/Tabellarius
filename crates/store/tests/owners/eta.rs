//! The `test-eta` family: messages of an account naming account blobs, and
//! queue entries naming queue blobs, each row with an id its `prepare`
//! allocates after checking that the blob it names exists (AD-8).

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    BlobKind, BlobReference, CodecError, DatabaseKind, OpFamily, Prepare, StorageEffect, Table,
    TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

/// The messages of an account, each naming its body's account blob.
pub const MESSAGES: &str = "eta_messages";
/// The queue entries, each naming its body's queue blob.
pub const QUEUE_ENTRIES: &str = "eta_queue_entries";

/// Why an op of [`Eta`] failed.
#[derive(Debug, thiserror::Error)]
pub enum EtaError {
    /// A statement failed or was refused, or a blob the op names was.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A row reached `apply` without the id `prepare` allocates.
    #[error("the row has no id")]
    MissingId,
    /// The op names a blob by text that is not a blob id.
    #[error("{0} is not a blob id")]
    NotABlobId(String),
}

/// The id of a message or a queue entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RowId(NonZeroU64);

impl AllocatedId for RowId {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

impl RowId {
    /// The stored value: allocated ids come from SQLite's high-water mark,
    /// an `i64`.
    pub fn sql(self) -> i64 {
        self.0.get() as i64
    }
}

/// Adds a row naming a blob by its id's text form; `prepare` checks the
/// blob and allocates the row's id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddRow {
    /// The id, set by `prepare`.
    pub id: Option<RowId>,
    /// The blob's id, as text.
    pub blob: String,
}

/// Removes a row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveRow {
    /// The row.
    pub id: RowId,
}

/// The ops of [`Eta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtaOp {
    /// Variant 1, in an account database.
    StoreMessage(AddRow),
    /// Variant 2, in an account database.
    RemoveMessage(RemoveRow),
    /// Variant 3, in `queue.db`.
    QueueEntry(AddRow),
    /// Variant 4, in `queue.db`.
    DequeueEntry(RemoveRow),
}

/// The family owning `eta_messages` and `eta_queue_entries`.
pub struct Eta;

const fn variant(
    number: u16,
    name: &'static str,
    database: DatabaseKind,
    storage: StorageEffect,
) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database,
        storage,
        derived: &[],
    }
}

const fn user_rows(table: &'static str, database: DatabaseKind) -> TableLifecycle {
    TableLifecycle {
        table,
        database,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Metadata,
            retention: Retention::UntilUserDeletes,
            deletion: &[DeletionHook::OwningOp],
        },
        residue: Some(OpLogResidue {
            what: "the ops that added a removed row, with the blob it named",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

impl OpFamily for Eta {
    const ID: FamilyId = FamilyId::TEST_ETA;
    const VARIANTS: &'static [Variant] = &[
        variant(
            1,
            "StoreMessage",
            DatabaseKind::Account,
            StorageEffect::Grows,
        ),
        variant(
            2,
            "RemoveMessage",
            DatabaseKind::Account,
            StorageEffect::DoesNotGrow,
        ),
        variant(3, "QueueEntry", DatabaseKind::Queue, StorageEffect::Grows),
        variant(
            4,
            "DequeueEntry",
            DatabaseKind::Queue,
            StorageEffect::DoesNotGrow,
        ),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: MESSAGES,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE eta_messages (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         blob TEXT NOT NULL
                     ) STRICT;
                     CREATE INDEX eta_messages_blob ON eta_messages (blob);",
            keyed_hash: None,
        },
        Table {
            name: QUEUE_ENTRIES,
            database: DatabaseKind::Queue,
            schema: "CREATE TABLE eta_queue_entries (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         blob TEXT NOT NULL
                     ) STRICT;
                     CREATE INDEX eta_queue_entries_blob ON eta_queue_entries (blob);",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        user_rows(MESSAGES, DatabaseKind::Account),
        user_rows(QUEUE_ENTRIES, DatabaseKind::Queue),
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = &[
        BlobReference {
            table: MESSAGES,
            column: "blob",
            kind: BlobKind::Account,
        },
        BlobReference {
            table: QUEUE_ENTRIES,
            column: "blob",
            kind: BlobKind::Queue,
        },
    ];

    type Op = EtaOp;
    type Error = EtaError;

    fn variant(op: &EtaOp) -> u16 {
        match op {
            EtaOp::StoreMessage(_) => 1,
            EtaOp::RemoveMessage(_) => 2,
            EtaOp::QueueEntry(_) => 3,
            EtaOp::DequeueEntry(_) => 4,
        }
    }

    fn encode(op: &EtaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            EtaOp::StoreMessage(payload) | EtaOp::QueueEntry(payload) => encode_payload(payload),
            EtaOp::RemoveMessage(payload) | EtaOp::DequeueEntry(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<EtaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(EtaOp::StoreMessage),
            (2, 1) => decode_payload(payload).map(EtaOp::RemoveMessage),
            (3, 1) => decode_payload(payload).map(EtaOp::QueueEntry),
            (4, 1) => decode_payload(payload).map(EtaOp::DequeueEntry),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: EtaOp, prepare: &mut Prepare<'_>) -> Result<EtaOp, EtaError> {
        let not_a_blob_id = |blob: &str| EtaError::NotABlobId(blob.to_owned());
        match op {
            EtaOp::StoreMessage(AddRow { id: None, blob }) => {
                let parsed = blob.parse().map_err(|_| not_a_blob_id(&blob))?;
                prepare.reference_account_blob(&parsed)?;
                Ok(EtaOp::StoreMessage(AddRow {
                    id: Some(prepare.allocate(MESSAGES)?),
                    blob,
                }))
            }
            EtaOp::QueueEntry(AddRow { id: None, blob }) => {
                let parsed = blob.parse().map_err(|_| not_a_blob_id(&blob))?;
                prepare.reference_queue_blob(&parsed)?;
                Ok(EtaOp::QueueEntry(AddRow {
                    id: Some(prepare.allocate(QUEUE_ENTRIES)?),
                    blob,
                }))
            }
            op => Ok(op),
        }
    }

    fn apply(op: &EtaOp, tx: &Tx<'_>) -> Result<(), EtaError> {
        match op {
            EtaOp::StoreMessage(AddRow { id, blob }) => {
                let id = id.ok_or(EtaError::MissingId)?;
                tx.execute(
                    "INSERT INTO eta_messages (id, blob) VALUES (?1, ?2)",
                    (id.sql(), blob),
                )?;
            }
            EtaOp::RemoveMessage(RemoveRow { id }) => {
                tx.execute("DELETE FROM eta_messages WHERE id = ?1", [id.sql()])?;
            }
            EtaOp::QueueEntry(AddRow { id, blob }) => {
                let id = id.ok_or(EtaError::MissingId)?;
                tx.execute(
                    "INSERT INTO eta_queue_entries (id, blob) VALUES (?1, ?2)",
                    (id.sql(), blob),
                )?;
            }
            EtaOp::DequeueEntry(RemoveRow { id }) => {
                tx.execute("DELETE FROM eta_queue_entries WHERE id = ?1", [id.sql()])?;
            }
        }
        Ok(())
    }

    fn golden_samples() -> Vec<EtaOp> {
        let blob = "a".repeat(52);
        vec![
            EtaOp::StoreMessage(AddRow {
                id: Some(RowId(NonZeroU64::MIN)),
                blob: blob.clone(),
            }),
            EtaOp::RemoveMessage(RemoveRow {
                id: RowId(NonZeroU64::MIN),
            }),
            EtaOp::QueueEntry(AddRow {
                id: Some(RowId(NonZeroU64::MIN)),
                blob,
            }),
            EtaOp::DequeueEntry(RemoveRow {
                id: RowId(NonZeroU64::MIN),
            }),
        ]
    }
}

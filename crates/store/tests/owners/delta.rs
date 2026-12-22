//! The `test-delta` family: folders in `global.db`, each with an id its
//! `prepare` allocates.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    Batch, CodecError, Committed, DatabaseKind, DatabaseName, OpFamily, Prepare, StorageEffect,
    Store, StoreError, Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

/// The table of folders, which ids are allocated from.
pub const FOLDERS: &str = "delta_folders";

/// Why an op of [`Delta`] failed.
#[derive(Debug, thiserror::Error)]
pub enum DeltaError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// [`RenameFolder`] named a folder that does not exist.
    #[error("folder {0} does not exist")]
    NoSuchFolder(u64),
    /// A folder reached `apply` without the id `prepare` allocates.
    #[error("the folder has no id")]
    MissingId,
}

/// The id of a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FolderId(NonZeroU64);

impl AllocatedId for FolderId {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

impl FolderId {
    /// The stored value: allocated ids come from SQLite's high-water mark,
    /// an `i64`.
    pub fn sql(self) -> i64 {
        self.0.get() as i64
    }
}

/// Creates a folder; `prepare` allocates its id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFolder {
    /// The id, set by `prepare`.
    pub id: Option<FolderId>,
    /// The folder's name.
    pub name: String,
}

/// Renames a folder; fails in `apply` when the folder does not exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameFolder {
    /// The folder.
    pub id: FolderId,
    /// Its new name.
    pub name: String,
}

/// The ops of [`Delta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaOp {
    /// Variant 1.
    CreateFolder(CreateFolder),
    /// Variant 2.
    RenameFolder(RenameFolder),
}

/// The family owning `delta_folders`.
pub struct Delta;

impl OpFamily for Delta {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "CreateFolder",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "RenameFolder",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[Table {
        name: FOLDERS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE delta_folders (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name TEXT NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[TableLifecycle {
        table: FOLDERS,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::UntilUserDeletes,
            deletion: &[DeletionHook::OwningOp],
        },
        residue: Some(OpLogResidue {
            what: "the ops that created and renamed a deleted folder, with its names",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }];

    type Op = DeltaOp;
    type Error = DeltaError;

    fn variant(op: &DeltaOp) -> u16 {
        match op {
            DeltaOp::CreateFolder(_) => 1,
            DeltaOp::RenameFolder(_) => 2,
        }
    }

    fn encode(op: &DeltaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            DeltaOp::CreateFolder(payload) => encode_payload(payload),
            DeltaOp::RenameFolder(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<DeltaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(DeltaOp::CreateFolder),
            (2, 1) => decode_payload(payload).map(DeltaOp::RenameFolder),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: DeltaOp, prepare: &mut Prepare<'_>) -> Result<DeltaOp, DeltaError> {
        match op {
            DeltaOp::CreateFolder(CreateFolder { id: None, name }) => {
                Ok(DeltaOp::CreateFolder(CreateFolder {
                    id: Some(prepare.allocate(FOLDERS)?),
                    name,
                }))
            }
            op => Ok(op),
        }
    }

    fn apply(op: &DeltaOp, tx: &Tx<'_>) -> Result<(), DeltaError> {
        match op {
            DeltaOp::CreateFolder(CreateFolder { id, name }) => {
                let id = id.ok_or(DeltaError::MissingId)?;
                tx.execute(
                    "INSERT INTO delta_folders (id, name) VALUES (?1, ?2)",
                    (id.sql(), name),
                )?;
            }
            DeltaOp::RenameFolder(RenameFolder { id, name }) => {
                let renamed = tx.execute(
                    "UPDATE delta_folders SET name = ?2 WHERE id = ?1",
                    (id.sql(), name),
                )?;
                if renamed == 0 {
                    return Err(DeltaError::NoSuchFolder(id.0.get()));
                }
            }
        }
        Ok(())
    }

    fn golden_samples() -> Vec<DeltaOp> {
        vec![
            DeltaOp::CreateFolder(CreateFolder {
                id: Some(FolderId(NonZeroU64::MIN)),
                name: "inbox".to_owned(),
            }),
            DeltaOp::RenameFolder(RenameFolder {
                id: FolderId(NonZeroU64::MIN),
                name: "archive".to_owned(),
            }),
        ]
    }
}

/// An op creating folder `name`, for a caller's batch.
pub fn create_folder(name: &str) -> DeltaOp {
    DeltaOp::CreateFolder(CreateFolder {
        id: None,
        name: name.to_owned(),
    })
}

/// An op renaming folder `id` to `name`, for a caller's batch.
pub fn rename_folder(id: FolderId, name: &str) -> DeltaOp {
    DeltaOp::RenameFolder(RenameFolder {
        id,
        name: name.to_owned(),
    })
}

/// The folder op `index` of `committed` created, when it is a
/// [`CreateFolder`].
pub fn created_folder(committed: &Committed, index: usize) -> Option<FolderId> {
    match committed.op::<Delta>(index)? {
        DeltaOp::CreateFolder(CreateFolder { id, .. }) => *id,
        DeltaOp::RenameFolder(_) => None,
    }
}

/// Creates folder `name` in a batch of its own, made by `actor` at
/// `at_unix_ms`.
pub async fn submit_create_folder(
    store: &Store,
    actor: Actor,
    at_unix_ms: i64,
    name: &str,
) -> Result<Committed, StoreError> {
    let mut batch = Batch::new(actor, Origin::User, at_unix_ms);
    batch.push::<Delta>(create_folder(name));
    store.submit(DatabaseName::Global, batch).await
}

//! The `test-epsilon` family: entries of a journal in `global.db`, each at
//! the position after the last one, and the derived table of their words.
//! An entry's `prepare` reads the entries already applied, those of earlier
//! ops of the same batch included, to find its position.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    Batch, CodecError, Committed, DatabaseKind, DatabaseName, DerivedForm, DerivedTable, DerivedTx,
    OpFamily, Prepare, Rebuild, StorageEffect, Store, StoreError, Table, TableLifecycle, Tx,
    TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

/// What an entry, and the words derived from it, hold.
const ENTRY_LIFECYCLE: Lifecycle = Lifecycle {
    personal_data: PersonalData::Content,
    retention: Retention::UntilUserDeletes,
    deletion: &[DeletionHook::OwningOp],
};

/// The table of entries, which ids are allocated from.
pub const ENTRIES: &str = "epsilon_entries";
/// The derived table of the words of each entry.
pub const ENTRY_WORDS: &str = "epsilon_entry_words";
/// The builder of [`ENTRY_WORDS`].
pub const WORDS_BUILDER: &str = "epsilon-entry-words";

/// Why an op of [`Epsilon`] failed.
#[derive(Debug, thiserror::Error)]
pub enum EpsilonError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// [`RemoveLastEntry`] found no entry to remove.
    #[error("the journal has no entry")]
    NoEntry,
    /// An op reached `apply` without what `prepare` resolves.
    #[error("the op was not prepared")]
    NotPrepared,
}

/// The id of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntryId(NonZeroU64);

impl AllocatedId for EntryId {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

impl EntryId {
    /// The stored value: allocated ids come from SQLite's high-water mark,
    /// an `i64`.
    pub fn sql(self) -> i64 {
        self.0.get() as i64
    }
}

/// Appends an entry; `prepare` allocates its id and gives it the position
/// after the last entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendEntry {
    /// The id, set by `prepare`.
    pub id: Option<EntryId>,
    /// The position, set by `prepare`.
    pub position: Option<i64>,
    /// The entry's text.
    pub text: String,
}

/// Removes the last entry; `prepare` finds it, and fails when there is
/// none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveLastEntry {
    /// The entry removed, set by `prepare`.
    pub id: Option<EntryId>,
}

/// The ops of [`Epsilon`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpsilonOp {
    /// Variant 1.
    AppendEntry(AppendEntry),
    /// Variant 2.
    RemoveLastEntry(RemoveLastEntry),
}

/// The family owning `epsilon_entries` and the derived
/// `epsilon_entry_words`.
pub struct Epsilon;

impl OpFamily for Epsilon {
    const ID: FamilyId = FamilyId::TEST_EPSILON;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "AppendEntry",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[ENTRY_WORDS],
        },
        Variant {
            number: 2,
            name: "RemoveLastEntry",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[ENTRY_WORDS],
        },
    ];
    const TABLES: &'static [Table] = &[Table {
        name: ENTRIES,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE epsilon_entries (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     position INTEGER NOT NULL UNIQUE,
                     text TEXT NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    }];
    const DERIVED: &'static [DerivedTable<EpsilonError>] = &[DerivedTable {
        name: ENTRY_WORDS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE epsilon_entry_words (
                     entry INTEGER NOT NULL,
                     word TEXT NOT NULL
                 ) STRICT;
                 CREATE INDEX epsilon_entry_words_entry ON epsilon_entry_words (entry);",
        builder: WORDS_BUILDER,
        builder_version: 1,
        rebuild: Rebuild::AtOnce(build_words),
        companions: &[],
        form: DerivedForm::Rows,
        carried_by: &[],
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: ENTRIES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: ENTRY_LIFECYCLE,
            residue: Some(OpLogResidue {
                what: "the op that appended a removed entry, with its text",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: ENTRY_WORDS,
            database: DatabaseKind::Global,
            class: LifecycleClass::Derived,
            lifecycle: Lifecycle {
                deletion: &[DeletionHook::BuilderRebuild],
                ..ENTRY_LIFECYCLE
            },
            residue: None,
        },
    ];

    type Op = EpsilonOp;
    type Error = EpsilonError;

    fn variant(op: &EpsilonOp) -> u16 {
        match op {
            EpsilonOp::AppendEntry(_) => 1,
            EpsilonOp::RemoveLastEntry(_) => 2,
        }
    }

    fn encode(op: &EpsilonOp) -> Result<Vec<u8>, CodecError> {
        match op {
            EpsilonOp::AppendEntry(payload) => encode_payload(payload),
            EpsilonOp::RemoveLastEntry(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<EpsilonOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(EpsilonOp::AppendEntry),
            (2, 1) => decode_payload(payload).map(EpsilonOp::RemoveLastEntry),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: EpsilonOp, prepare: &mut Prepare<'_>) -> Result<EpsilonOp, EpsilonError> {
        match op {
            EpsilonOp::AppendEntry(AppendEntry {
                id: None,
                position: None,
                text,
            }) => {
                let last: Option<i64> = prepare
                    .query_optional("SELECT max(position) FROM epsilon_entries", [], |row| {
                        row.get(0)
                    })?
                    .flatten();
                let position = last.map_or(1, |last| last.saturating_add(1));
                Ok(EpsilonOp::AppendEntry(AppendEntry {
                    id: Some(prepare.allocate(ENTRIES)?),
                    position: Some(position),
                    text,
                }))
            }
            EpsilonOp::RemoveLastEntry(RemoveLastEntry { id: None }) => {
                let last: Option<i64> = prepare.query_optional(
                    "SELECT id FROM epsilon_entries ORDER BY position DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )?;
                let id = last
                    .and_then(|id| NonZeroU64::new(id.unsigned_abs()))
                    .ok_or(EpsilonError::NoEntry)?;
                Ok(EpsilonOp::RemoveLastEntry(RemoveLastEntry {
                    id: Some(EntryId(id)),
                }))
            }
            op => Ok(op),
        }
    }

    fn apply(op: &EpsilonOp, tx: &Tx<'_>) -> Result<(), EpsilonError> {
        match op {
            EpsilonOp::AppendEntry(AppendEntry {
                id: Some(id),
                position: Some(position),
                text,
            }) => {
                tx.execute(
                    "INSERT INTO epsilon_entries (id, position, text) VALUES (?1, ?2, ?3)",
                    (id.sql(), position, text),
                )?;
            }
            EpsilonOp::RemoveLastEntry(RemoveLastEntry { id: Some(id) }) => {
                tx.execute("DELETE FROM epsilon_entries WHERE id = ?1", [id.sql()])?;
            }
            _ => return Err(EpsilonError::NotPrepared),
        }
        Ok(())
    }

    fn golden_samples() -> Vec<EpsilonOp> {
        vec![
            EpsilonOp::AppendEntry(AppendEntry {
                id: Some(EntryId(NonZeroU64::MIN)),
                position: Some(1),
                text: "first words".to_owned(),
            }),
            EpsilonOp::RemoveLastEntry(RemoveLastEntry {
                id: Some(EntryId(NonZeroU64::MIN)),
            }),
        ]
    }
}

/// The words of an entry's text, as stored in [`ENTRY_WORDS`].
pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split_whitespace()
}

fn insert_words(tx: &DerivedTx<'_>, entry: i64, text: &str) -> Result<(), TxError> {
    for word in words(text) {
        tx.execute(
            "INSERT INTO epsilon_entry_words (entry, word) VALUES (?1, ?2)",
            (entry, word),
        )?;
    }
    Ok(())
}

/// The builder of [`ENTRY_WORDS`]: the words of every entry.
fn build_words(tx: &DerivedTx<'_>) -> Result<(), EpsilonError> {
    let entries: Vec<(i64, String)> =
        tx.query_rows("SELECT id, text FROM epsilon_entries", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    for (entry, text) in entries {
        insert_words(tx, entry, &text)?;
    }
    Ok(())
}

/// The derived rows of the batch's ops of this family: the words of each
/// appended entry, and none left for a removed one.
fn write_words(committed: &Committed, tx: &DerivedTx<'_>) -> Result<(), EpsilonError> {
    for index in 0..committed.len() {
        match committed.op::<Epsilon>(index) {
            Some(EpsilonOp::AppendEntry(AppendEntry {
                id: Some(id), text, ..
            })) => insert_words(tx, id.sql(), text)?,
            Some(EpsilonOp::RemoveLastEntry(RemoveLastEntry { id: Some(id) })) => {
                tx.execute(
                    "DELETE FROM epsilon_entry_words WHERE entry = ?1",
                    [id.sql()],
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// An op appending an entry of `text`, for a caller's batch.
pub fn append_entry(text: &str) -> EpsilonOp {
    EpsilonOp::AppendEntry(AppendEntry {
        id: None,
        position: None,
        text: text.to_owned(),
    })
}

/// An op removing the last entry, for a caller's batch.
pub fn remove_last_entry() -> EpsilonOp {
    EpsilonOp::RemoveLastEntry(RemoveLastEntry { id: None })
}

/// Makes `batch` carry the derived rows of its ops of this family; a
/// caller adds it once to a batch holding them.
pub fn derive_words(batch: &mut Batch) -> &mut Batch {
    batch.derive::<Epsilon>(ENTRY_WORDS, write_words)
}

/// The id and position of the entry op `index` of `committed` appended,
/// when it is an [`AppendEntry`].
pub fn appended_entry(committed: &Committed, index: usize) -> Option<(EntryId, i64)> {
    match committed.op::<Epsilon>(index)? {
        EpsilonOp::AppendEntry(AppendEntry {
            id: Some(id),
            position: Some(position),
            ..
        }) => Some((*id, *position)),
        _ => None,
    }
}

/// Appends an entry of `text`, with its words, in a batch of its own made
/// by `actor` at `at_unix_ms`.
pub async fn submit_entry(
    store: &Store,
    actor: Actor,
    at_unix_ms: i64,
    text: &str,
) -> Result<Committed, StoreError> {
    let mut batch = Batch::new(actor, Origin::User, at_unix_ms);
    batch.push::<Epsilon>(append_entry(text));
    derive_words(&mut batch);
    store.submit(DatabaseName::Global, batch).await
}

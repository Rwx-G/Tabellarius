//! Op families for tests only (the `test-families` feature, or the crate's
//! own tests): [`Alpha`] writes widgets in `global.db` and has variants
//! that fail, panic or run any statement; [`Beta`] writes notes in every
//! kind of database; [`Gamma`] holds keyed-hash lookup rows, which
//! [`keyed_lookups_survive_rotation`] checks across a server DEK rotation;
//! [`Zeta`] keeps a dated Delivery history pruned by an absolute cutoff,
//! with an op log residue, and a journal of delivery attempts. Their family
//! ids exist only under the `test-families` feature of `tabellarius-types`.
//!
//! The intent handlers [`GlobalNotes`], [`QueueNotes`] and [`FlakyNotes`]
//! fan a [`Beta`] note out from `global.db` or `queue.db` to account
//! databases and the other server database (AD-27); their kinds exist only
//! under the same feature.
//!
//! [`fresh_store_lifecycle_gaps`] opens fresh stores of every kind with a
//! registry and lists the tables its lifecycle registry misses: the PR-tier
//! check of AD-17, which the binary runs with its own families.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tabellarius_crypto::{
    CREDENTIAL_NAME, CredentialError, CredentialLabel, CredentialName, KeyGeneration, MasterKeys,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::DELIVERY_HISTORY_RETENTION;
use tabellarius_types::{Clock, SystemClock};

use crate::intents::{IntentHandler, IntentHome};
use crate::lifecycle::{LifecycleGap, LifecycleRegistry, TableLifecycle};
use crate::ops::{
    BlobKind, BlobReference, CodecError, DatabaseKind, JournalTable, KeyedHashColumns, OpFamily,
    StorageEffect, Table, Variant, decode_payload, encode_payload,
};
use crate::registry::Registry;
use crate::tx::{JournalTx, Prepare, Tx, TxError};
use crate::{Batch, DatabaseName, JournalRows, KeyringFamily, Store, StoreError};

pub use crate::blobs::blob_reference_statements;

/// A test table holding no personal data.
const fn no_personal_data(table: &'static str, database: DatabaseKind) -> TableLifecycle {
    TableLifecycle {
        table,
        database,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    }
}

/// A test table of notes a user writes and deletes.
const fn user_notes(table: &'static str, database: DatabaseKind) -> TableLifecycle {
    TableLifecycle {
        table,
        database,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::UntilUserDeletes,
            deletion: &[DeletionHook::OwningOp],
        },
        residue: Some(OpLogResidue {
            what: "the ops that kept a deleted note, with its text",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

/// Why an op of a test family failed.
#[derive(Debug, thiserror::Error)]
pub enum TestFamilyError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// [`RejectWidget`] always fails with its reason.
    #[error("rejected: {0}")]
    Rejected(String),
    /// A widget reached `apply` without the id `prepare` allocates.
    #[error("the widget has no id")]
    MissingId,
}

/// The id of a widget, allocated from `alpha_widgets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WidgetId(NonZeroU64);

impl AllocatedId for WidgetId {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

/// Creates a widget; `prepare` allocates its id when the caller left it
/// out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWidget {
    /// The id, set by `prepare`.
    pub id: Option<WidgetId>,
    /// The widget's label.
    pub label: String,
}

/// Deletes a widget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteWidget {
    /// The widget.
    pub id: WidgetId,
}

/// An op whose `apply` returns an error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectWidget {
    /// The error's reason.
    pub reason: String,
}

/// An op whose `apply` panics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashWidget {
    /// The panic's message.
    pub message: String,
}

/// An op that runs `sql` in its `prepare` or its `apply`, to show what the
/// write connection refuses there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStatement {
    /// The statements.
    pub sql: String,
    /// Run them in `prepare` instead of `apply`.
    pub during_prepare: bool,
}

/// The ops of [`Alpha`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlphaOp {
    /// Variant 1.
    CreateWidget(CreateWidget),
    /// Variant 2.
    DeleteWidget(DeleteWidget),
    /// Variant 3.
    RejectWidget(RejectWidget),
    /// Variant 4.
    CrashWidget(CrashWidget),
    /// Variant 5.
    RunStatement(RunStatement),
}

/// A test family owning `alpha_widgets` in `global.db`.
pub struct Alpha;

/// The table [`Alpha`] allocates widget ids from.
pub const ALPHA_WIDGETS: &str = "alpha_widgets";

impl OpFamily for Alpha {
    const ID: FamilyId = FamilyId::TEST_ALPHA;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "CreateWidget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "DeleteWidget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "RejectWidget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 4,
            name: "CrashWidget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 5,
            name: "RunStatement",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[Table {
        name: ALPHA_WIDGETS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE alpha_widgets (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     label TEXT NOT NULL
                 ) STRICT;
                 CREATE INDEX alpha_widgets_label ON alpha_widgets (label);",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] =
        &[no_personal_data(ALPHA_WIDGETS, DatabaseKind::Global)];

    type Op = AlphaOp;
    type Error = TestFamilyError;

    fn variant(op: &AlphaOp) -> u16 {
        match op {
            AlphaOp::CreateWidget(_) => 1,
            AlphaOp::DeleteWidget(_) => 2,
            AlphaOp::RejectWidget(_) => 3,
            AlphaOp::CrashWidget(_) => 4,
            AlphaOp::RunStatement(_) => 5,
        }
    }

    fn encode(op: &AlphaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AlphaOp::CreateWidget(payload) => encode_payload(payload),
            AlphaOp::DeleteWidget(payload) => encode_payload(payload),
            AlphaOp::RejectWidget(payload) => encode_payload(payload),
            AlphaOp::CrashWidget(payload) => encode_payload(payload),
            AlphaOp::RunStatement(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<AlphaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(AlphaOp::CreateWidget),
            (2, 1) => decode_payload(payload).map(AlphaOp::DeleteWidget),
            (3, 1) => decode_payload(payload).map(AlphaOp::RejectWidget),
            (4, 1) => decode_payload(payload).map(AlphaOp::CrashWidget),
            (5, 1) => decode_payload(payload).map(AlphaOp::RunStatement),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AlphaOp, prepare: &mut Prepare<'_>) -> Result<AlphaOp, TestFamilyError> {
        match op {
            AlphaOp::CreateWidget(CreateWidget { id: None, label }) => {
                let id = prepare.allocate(ALPHA_WIDGETS)?;
                Ok(AlphaOp::CreateWidget(CreateWidget {
                    id: Some(id),
                    label,
                }))
            }
            AlphaOp::RunStatement(RunStatement {
                ref sql,
                during_prepare: true,
            }) => {
                prepare.query_rows(sql, [], |_| Ok(()))?;
                Ok(op)
            }
            op => Ok(op),
        }
    }

    fn apply(op: &AlphaOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match op {
            AlphaOp::CreateWidget(CreateWidget { id, label }) => {
                let id = id.ok_or(TestFamilyError::MissingId)?;
                tx.execute(
                    "INSERT INTO alpha_widgets (id, label) VALUES (?1, ?2)",
                    (id.allocated().get() as i64, label),
                )?;
            }
            AlphaOp::DeleteWidget(DeleteWidget { id }) => {
                tx.execute(
                    "DELETE FROM alpha_widgets WHERE id = ?1",
                    [id.allocated().get() as i64],
                )?;
            }
            AlphaOp::RejectWidget(RejectWidget { reason }) => {
                return Err(TestFamilyError::Rejected(reason.clone()));
            }
            AlphaOp::CrashWidget(CrashWidget { message }) => panic!("{message}"),
            AlphaOp::RunStatement(RunStatement {
                sql,
                during_prepare: false,
            }) => tx.execute_batch(sql)?,
            AlphaOp::RunStatement(_) => {}
        }
        Ok(())
    }

    fn golden_samples() -> Vec<AlphaOp> {
        vec![
            AlphaOp::CreateWidget(CreateWidget {
                id: Some(WidgetId(NonZeroU64::MIN)),
                label: "first".to_owned(),
            }),
            AlphaOp::DeleteWidget(DeleteWidget {
                id: WidgetId(NonZeroU64::MIN),
            }),
            AlphaOp::RejectWidget(RejectWidget {
                reason: "never".to_owned(),
            }),
            AlphaOp::CrashWidget(CrashWidget {
                message: "boom".to_owned(),
            }),
            AlphaOp::RunStatement(RunStatement {
                sql: "SELECT 1".to_owned(),
                during_prepare: false,
            }),
        ]
    }
}

/// Adds a note to `beta_notes` in `global.db` (variant 1), to
/// `beta_queue_notes` in `queue.db` (variant 2), or to
/// `beta_account_notes` in an account database (variant 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// The note.
    pub text: String,
}

/// The ops of [`Beta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BetaOp {
    /// Variant 1, in `global.db`.
    AddNote(Note),
    /// Variant 2, in `queue.db`.
    QueueNote(Note),
    /// Variant 3, in an account database.
    KeepNote(Note),
}

/// A test family owning `beta_notes` in `global.db`, `beta_queue_notes`
/// in `queue.db` and `beta_account_notes` in each account database.
pub struct Beta;

impl OpFamily for Beta {
    const ID: FamilyId = FamilyId::TEST_BETA;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "AddNote",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "QueueNote",
            version: 1,
            database: DatabaseKind::Queue,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "KeepNote",
            version: 1,
            database: DatabaseKind::Account,
            storage: StorageEffect::Grows,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: "beta_notes",
            database: DatabaseKind::Global,
            schema: "CREATE TABLE beta_notes (text TEXT NOT NULL) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: "beta_queue_notes",
            database: DatabaseKind::Queue,
            schema: "CREATE TABLE beta_queue_notes (text TEXT NOT NULL) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: "beta_account_notes",
            database: DatabaseKind::Account,
            schema: "CREATE TABLE beta_account_notes (text TEXT NOT NULL) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        user_notes("beta_notes", DatabaseKind::Global),
        user_notes("beta_queue_notes", DatabaseKind::Queue),
        user_notes("beta_account_notes", DatabaseKind::Account),
    ];

    type Op = BetaOp;
    type Error = TestFamilyError;

    fn variant(op: &BetaOp) -> u16 {
        match op {
            BetaOp::AddNote(_) => 1,
            BetaOp::QueueNote(_) => 2,
            BetaOp::KeepNote(_) => 3,
        }
    }

    fn encode(op: &BetaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            BetaOp::AddNote(note) | BetaOp::QueueNote(note) | BetaOp::KeepNote(note) => {
                encode_payload(note)
            }
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<BetaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(BetaOp::AddNote),
            (2, 1) => decode_payload(payload).map(BetaOp::QueueNote),
            (3, 1) => decode_payload(payload).map(BetaOp::KeepNote),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &BetaOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match op {
            BetaOp::AddNote(Note { text }) => {
                tx.execute("INSERT INTO beta_notes (text) VALUES (?1)", [text])?
            }
            BetaOp::QueueNote(Note { text }) => {
                tx.execute("INSERT INTO beta_queue_notes (text) VALUES (?1)", [text])?
            }
            BetaOp::KeepNote(Note { text }) => {
                tx.execute("INSERT INTO beta_account_notes (text) VALUES (?1)", [text])?
            }
        };
        Ok(())
    }

    fn golden_samples() -> Vec<BetaOp> {
        vec![
            BetaOp::AddNote(Note {
                text: "a note".to_owned(),
            }),
            BetaOp::QueueNote(Note {
                text: "a queued note".to_owned(),
            }),
            BetaOp::KeepNote(Note {
                text: "an account note".to_owned(),
            }),
        ]
    }
}

/// Records a token: a bounded-life keyed hash under a server DEK
/// generation (variant 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordToken {
    /// The keyed hash.
    pub hash: Vec<u8>,
    /// The server DEK generation it was computed under.
    pub generation: u32,
    /// When the token expires, UTC Unix milliseconds.
    pub expires_at: i64,
}

/// Re-hashes a token found under an older generation (variant 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehashToken {
    /// The hash the row holds.
    pub old_hash: Vec<u8>,
    /// The hash under the newest generation.
    pub hash: Vec<u8>,
    /// The newest generation.
    pub generation: u32,
}

/// Records a permanent lookup row under the server lookup key, such as a
/// refusal record (variant 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRefusal {
    /// The keyed hash.
    pub hash: Vec<u8>,
}

/// The ops of [`Gamma`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GammaOp {
    /// Variant 1.
    RecordToken(RecordToken),
    /// Variant 2.
    RehashToken(RehashToken),
    /// Variant 3.
    RecordRefusal(RecordRefusal),
}

/// A test family holding keyed-hash lookup rows in `global.db`: tokens
/// with a bounded life under the server DEK, and permanent refusal records
/// under the server lookup key.
pub struct Gamma;

impl OpFamily for Gamma {
    const ID: FamilyId = FamilyId::TEST_GAMMA;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "RecordToken",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "RehashToken",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "RecordRefusal",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: "gamma_tokens",
            database: DatabaseKind::Global,
            schema: "CREATE TABLE gamma_tokens (
                         hash BLOB PRIMARY KEY,
                         generation INTEGER NOT NULL,
                         expires_at INTEGER NOT NULL
                     ) STRICT;",
            keyed_hash: Some(KeyedHashColumns {
                generation: "generation",
                expires_at: Some("expires_at"),
            }),
        },
        Table {
            name: "gamma_refusals",
            database: DatabaseKind::Global,
            schema: "CREATE TABLE gamma_refusals (hash BLOB PRIMARY KEY) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: "gamma_tokens",
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Credentials,
                retention: Retention::UntilUsedOrExpired,
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: Some(OpLogResidue {
                what: "the op that recorded a used or expired token, with its keyed hash",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: "gamma_refusals",
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::UntilUserDeletes,
                deletion: &[DeletionHook::OwningOp],
            },
            residue: Some(OpLogResidue {
                what: "the op that recorded a removed refusal, with its keyed hash",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
    ];

    type Op = GammaOp;
    type Error = TestFamilyError;

    fn variant(op: &GammaOp) -> u16 {
        match op {
            GammaOp::RecordToken(_) => 1,
            GammaOp::RehashToken(_) => 2,
            GammaOp::RecordRefusal(_) => 3,
        }
    }

    fn encode(op: &GammaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            GammaOp::RecordToken(payload) => encode_payload(payload),
            GammaOp::RehashToken(payload) => encode_payload(payload),
            GammaOp::RecordRefusal(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<GammaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(GammaOp::RecordToken),
            (2, 1) => decode_payload(payload).map(GammaOp::RehashToken),
            (3, 1) => decode_payload(payload).map(GammaOp::RecordRefusal),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &GammaOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match op {
            GammaOp::RecordToken(RecordToken {
                hash,
                generation,
                expires_at,
            }) => tx.execute(
                "INSERT INTO gamma_tokens (hash, generation, expires_at) VALUES (?1, ?2, ?3)",
                (hash, generation, expires_at),
            )?,
            GammaOp::RehashToken(RehashToken {
                old_hash,
                hash,
                generation,
            }) => tx.execute(
                "UPDATE gamma_tokens SET hash = ?2, generation = ?3 WHERE hash = ?1",
                (old_hash, hash, generation),
            )?,
            GammaOp::RecordRefusal(RecordRefusal { hash }) => {
                tx.execute("INSERT INTO gamma_refusals (hash) VALUES (?1)", [hash])?
            }
        };
        Ok(())
    }

    fn golden_samples() -> Vec<GammaOp> {
        vec![
            GammaOp::RecordToken(RecordToken {
                hash: vec![0x0a; 4],
                generation: 1,
                expires_at: 1_796_515_200_000,
            }),
            GammaOp::RehashToken(RehashToken {
                old_hash: vec![0x0a; 4],
                hash: vec![0x0b; 4],
                generation: 2,
            }),
            GammaOp::RecordRefusal(RecordRefusal {
                hash: vec![0x0c; 4],
            }),
        ]
    }
}

/// A table of keyed-hash lookup rows, as
/// [`keyed_lookups_survive_rotation`] drives it: a credential story
/// implements it for its own family and table and runs the same check.
pub trait KeyedLookupCase {
    /// The database holding the rows.
    const DATABASE: DatabaseName;
    /// The label of the case's keyed hasher.
    const LABEL: CredentialLabel;
    /// The scope of the case's keyed hasher.
    const SCOPE: &'static [u8];
    /// Counts the bounded-life rows with `generation = ?1 AND hash = ?2`.
    const FIND_BOUNDED: &'static str;
    /// Counts the permanent rows with `hash = ?1`.
    const FIND_PERMANENT: &'static str;

    /// A batch recording a bounded-life row of `hash` under `generation`,
    /// expiring at `expires_at` (UTC Unix milliseconds).
    fn record_bounded(&self, generation: KeyGeneration, hash: &[u8], expires_at: i64) -> Batch;

    /// A batch replacing the bounded-life row of `old_hash` with `hash`
    /// under `generation`.
    fn rehash_bounded(&self, old_hash: &[u8], generation: KeyGeneration, hash: &[u8]) -> Batch;

    /// A batch recording a permanent row of `hash`, made with the server
    /// lookup key.
    fn record_permanent(&self, hash: &[u8]) -> Batch;
}

/// The [`KeyedLookupCase`] of [`Gamma`].
pub struct GammaTokens;

/// The actor of the batches the checks of this module make.
fn check_batch() -> Batch {
    Batch::new(
        Actor {
            principal: Principal::System,
            reason: Some("test family check".to_owned()),
            client: None,
        },
        Origin::System,
        0,
    )
}

impl KeyedLookupCase for GammaTokens {
    const DATABASE: DatabaseName = DatabaseName::Global;
    const LABEL: CredentialLabel = CredentialLabel::ServerToken;
    const SCOPE: &'static [u8] = b"gamma token";
    const FIND_BOUNDED: &'static str =
        "SELECT count(*) FROM gamma_tokens WHERE generation = ?1 AND hash = ?2";
    const FIND_PERMANENT: &'static str = "SELECT count(*) FROM gamma_refusals WHERE hash = ?1";

    fn record_bounded(&self, generation: KeyGeneration, hash: &[u8], expires_at: i64) -> Batch {
        let mut batch = check_batch();
        batch.push::<Gamma>(GammaOp::RecordToken(RecordToken {
            hash: hash.to_vec(),
            generation: generation.get(),
            expires_at,
        }));
        batch
    }

    fn rehash_bounded(&self, old_hash: &[u8], generation: KeyGeneration, hash: &[u8]) -> Batch {
        let mut batch = check_batch();
        batch.push::<Gamma>(GammaOp::RehashToken(RehashToken {
            old_hash: old_hash.to_vec(),
            hash: hash.to_vec(),
            generation: generation.get(),
        }));
        batch
    }

    fn record_permanent(&self, hash: &[u8]) -> Batch {
        let mut batch = check_batch();
        batch.push::<Gamma>(GammaOp::RecordRefusal(RecordRefusal {
            hash: hash.to_vec(),
        }));
        batch
    }
}

/// Why [`keyed_lookups_survive_rotation`] failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyedLookupCheckFailed {
    /// A store call failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A step did not do what AD-9 Keyed lookups requires.
    #[error("{0}")]
    Broken(&'static str),
}

/// The generation under which a bounded-life row of `secret` matches,
/// trying every live generation newest first.
async fn find_bounded<C: KeyedLookupCase>(
    store: &Store,
    secret: &'static [u8],
) -> Result<Option<(KeyGeneration, Vec<u8>)>, StoreError> {
    let hasher = store.keyed_hasher(C::LABEL, C::SCOPE)?;
    for (generation, hash) in hasher.candidates(secret) {
        let hash = hash.to_vec();
        let probe = hash.clone();
        let rows: i64 = store
            .read(C::DATABASE, move |connection| {
                connection.query_row(C::FIND_BOUNDED, (generation.get(), probe), |row| row.get(0))
            })
            .await?;
        if rows > 0 {
            return Ok(Some((generation, hash)));
        }
    }
    Ok(None)
}

async fn permanent_matches<C: KeyedLookupCase>(
    store: &Store,
    secret: &'static [u8],
) -> Result<bool, StoreError> {
    let hash = store.lookup_key().sign(secret).to_vec();
    let rows: i64 = store
        .read(C::DATABASE, move |connection| {
            connection.query_row(C::FIND_PERMANENT, [hash], |row| row.get(0))
        })
        .await?;
    Ok(rows > 0)
}

/// AD-9 Keyed lookups across a server DEK rotation, for any table: writes
/// a bounded-life row (expiring after `now_unix_ms`) and a permanent
/// lookup row, rotates the server DEK, and checks that the generation the
/// bounded row names cannot be retired, that the bounded row still matches
/// under it and is re-hashed under the newest on that use, that every
/// generation the rules allow is then retired, and that both rows still
/// match. `store` must have a single live server DEK generation.
pub async fn keyed_lookups_survive_rotation<C: KeyedLookupCase>(
    store: &Store,
    case: &C,
    now_unix_ms: i64,
) -> Result<(), KeyedLookupCheckFailed> {
    const BOUNDED: &[u8] = b"a session token";
    const PERMANENT: &[u8] = b"a deleted masked alias";
    let broken = KeyedLookupCheckFailed::Broken;
    let (first, hash) = store.keyed_hasher(C::LABEL, C::SCOPE)?.newest(BOUNDED);
    store
        .submit(
            C::DATABASE,
            case.record_bounded(first, &hash, now_unix_ms.saturating_add(3_600_000)),
        )
        .await?;
    let permanent = store.lookup_key().sign(PERMANENT);
    store
        .submit(C::DATABASE, case.record_permanent(&permanent))
        .await?;

    let rotated = store.rotate_server_dek().await?;
    match store.retire_server_dek(first).await {
        Err(StoreError::ServerDekNamed { generation, .. }) if generation == first => {}
        Err(other) => return Err(other.into()),
        Ok(()) => return Err(broken("a generation a live row names was retired")),
    }
    let Some((found_under, old_hash)) = find_bounded::<C>(store, BOUNDED).await? else {
        return Err(broken("the bounded row does not match after the rotation"));
    };
    if found_under != first {
        return Err(broken("the bounded row matched under another generation"));
    }
    let (newest, new_hash) = store.keyed_hasher(C::LABEL, C::SCOPE)?.newest(BOUNDED);
    if newest != rotated {
        return Err(broken("the newest generation is not the rotated one"));
    }
    store
        .submit(
            C::DATABASE,
            case.rehash_bounded(&old_hash, newest, &new_hash),
        )
        .await?;

    store.retire_server_dek(first).await?;
    match find_bounded::<C>(store, BOUNDED).await? {
        Some((generation, _)) if generation == rotated => {}
        _ => {
            return Err(broken(
                "the bounded row does not match after the retirement",
            ));
        }
    }
    if !permanent_matches::<C>(store, PERMANENT).await? {
        return Err(broken(
            "the permanent row does not match after the retirement",
        ));
    }
    match store.retire_server_dek(rotated).await {
        Err(StoreError::ServerDekNotRetirable { .. }) => Ok(()),
        _ => Err(broken("the newest generation was not refused")),
    }
}

/// The op-logged Delivery history of [`Zeta`].
pub const ZETA_DELIVERIES: &str = "zeta_deliveries";
/// The journal of delivery attempts of [`Zeta`].
pub const ZETA_ATTEMPTS: &str = "zeta_attempts";
/// The journal of sign-ins of [`Zeta`], in each account database.
pub const ZETA_SIGN_INS: &str = "zeta_sign_ins";
/// The journal of [`Zeta`] in the sample of Shadow mode, whose rows name blobs.
pub const ZETA_SAMPLES: &str = "zeta_samples";

/// Records a delivery to `recipient` at `at_unix_ms` (variant 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordDelivery {
    /// Who received it.
    pub recipient: String,
    /// When, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Deletes every delivery recorded before `before_unix_ms` (variant 2): a
/// retention prune whose absolute cutoff the caller computed from its
/// clock, so `apply` reads no clock and replay deletes the same rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneDeliveries {
    /// The cutoff, UTC Unix milliseconds: older rows go.
    pub before_unix_ms: i64,
}

/// The ops of [`Zeta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZetaOp {
    /// Variant 1.
    RecordDelivery(RecordDelivery),
    /// Variant 2.
    PruneDeliveries(PruneDeliveries),
}

/// A test family keeping a Delivery history in `global.db`, op-logged and
/// pruned after [`DELIVERY_HISTORY_RETENTION`] by [`PruneDeliveries`], a
/// journal of delivery attempts pruned by a cutoff, and a journal of
/// sign-ins in each account database, kept like security events.
pub struct Zeta;

impl Zeta {
    /// The prune a caller builds at `now_unix_ms`: the cutoff is
    /// [`DELIVERY_HISTORY_RETENTION`] before it.
    pub fn prune_at(now_unix_ms: i64) -> ZetaOp {
        let retention = milliseconds(DELIVERY_HISTORY_RETENTION);
        ZetaOp::PruneDeliveries(PruneDeliveries {
            before_unix_ms: now_unix_ms.saturating_sub(retention),
        })
    }

    /// Journal rows recording an attempt to deliver to `recipient` at
    /// `at_unix_ms`.
    pub fn attempt(recipient: &str, at_unix_ms: i64) -> JournalRows {
        let recipient = recipient.to_owned();
        JournalRows::new::<Zeta>(ZETA_ATTEMPTS, move |tx: &JournalTx<'_>| {
            tx.execute(
                "INSERT INTO zeta_attempts (recipient, at) VALUES (?1, ?2)",
                (recipient, at_unix_ms),
            )?;
            Ok(())
        })
    }

    /// Journal rows deleting every attempt recorded before
    /// `before_unix_ms`, a cutoff the caller computed: a journal retention
    /// prune, outside the op log like the rows it deletes.
    pub fn prune_attempts(before_unix_ms: i64) -> JournalRows {
        JournalRows::new::<Zeta>(ZETA_ATTEMPTS, move |tx: &JournalTx<'_>| {
            tx.execute("DELETE FROM zeta_attempts WHERE at < ?1", [before_unix_ms])?;
            Ok(())
        })
    }

    /// Journal rows recording a sign-in from `address` at `at_unix_ms`,
    /// for an account database.
    pub fn sign_in(address: &str, at_unix_ms: i64) -> JournalRows {
        let address = address.to_owned();
        JournalRows::new::<Zeta>(ZETA_SIGN_INS, move |tx: &JournalTx<'_>| {
            tx.execute(
                "INSERT INTO zeta_sign_ins (address, at) VALUES (?1, ?2)",
                (address, at_unix_ms),
            )?;
            Ok(())
        })
    }
}

impl OpFamily for Zeta {
    const ID: FamilyId = FamilyId::TEST_ZETA;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "RecordDelivery",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "PruneDeliveries",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[Table {
        name: ZETA_DELIVERIES,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE zeta_deliveries (
                     recipient TEXT NOT NULL,
                     at INTEGER NOT NULL
                 ) STRICT;
                 CREATE INDEX zeta_deliveries_at ON zeta_deliveries (at);",
        keyed_hash: None,
    }];
    const JOURNAL: &'static [JournalTable] = &[
        JournalTable {
            name: ZETA_ATTEMPTS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE zeta_attempts (recipient TEXT NOT NULL, at INTEGER NOT NULL) STRICT;",
        },
        JournalTable {
            name: ZETA_SIGN_INS,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE zeta_sign_ins (address TEXT NOT NULL, at INTEGER NOT NULL) STRICT;",
        },
        JournalTable {
            name: ZETA_SAMPLES,
            database: DatabaseKind::Shadow,
            schema: "CREATE TABLE zeta_samples (id INTEGER PRIMARY KEY, blob TEXT) STRICT;
                 CREATE INDEX zeta_samples_blob ON zeta_samples (blob);",
        },
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = &[BlobReference {
        table: ZETA_SAMPLES,
        column: "blob",
        kind: BlobKind::Shadow,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: ZETA_SAMPLES,
            database: DatabaseKind::Shadow,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Content,
                retention: Retention::UntilEvent(LifecycleEvent::ShadowModeEnds),
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: None,
        },
        TableLifecycle {
            table: ZETA_DELIVERIES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Metadata,
                retention: Retention::Fixed(DELIVERY_HISTORY_RETENTION),
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: Some(OpLogResidue {
                what: "the RecordDelivery op of a pruned delivery, with its recipient and actor",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: ZETA_ATTEMPTS,
            database: DatabaseKind::Global,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Metadata,
                retention: Retention::Fixed(DELIVERY_HISTORY_RETENTION),
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: None,
        },
        TableLifecycle {
            table: ZETA_SIGN_INS,
            database: DatabaseKind::Account,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Activity,
                retention: Retention::SECURITY_EVENTS,
                deletion: &[
                    DeletionHook::RetentionPrune,
                    DeletionHook::AccountDestruction,
                ],
            },
            residue: None,
        },
    ];

    type Op = ZetaOp;
    type Error = TestFamilyError;

    fn variant(op: &ZetaOp) -> u16 {
        match op {
            ZetaOp::RecordDelivery(_) => 1,
            ZetaOp::PruneDeliveries(_) => 2,
        }
    }

    fn encode(op: &ZetaOp) -> Result<Vec<u8>, CodecError> {
        match op {
            ZetaOp::RecordDelivery(payload) => encode_payload(payload),
            ZetaOp::PruneDeliveries(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<ZetaOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(ZetaOp::RecordDelivery),
            (2, 1) => decode_payload(payload).map(ZetaOp::PruneDeliveries),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &ZetaOp, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match op {
            ZetaOp::RecordDelivery(RecordDelivery {
                recipient,
                at_unix_ms,
            }) => tx.execute(
                "INSERT INTO zeta_deliveries (recipient, at) VALUES (?1, ?2)",
                (recipient, at_unix_ms),
            )?,
            ZetaOp::PruneDeliveries(PruneDeliveries { before_unix_ms }) => tx.execute(
                "DELETE FROM zeta_deliveries WHERE at < ?1",
                [before_unix_ms],
            )?,
        };
        Ok(())
    }

    fn golden_samples() -> Vec<ZetaOp> {
        vec![
            ZetaOp::RecordDelivery(RecordDelivery {
                recipient: "user01@example.com".to_owned(),
                at_unix_ms: 1_796_515_200_000,
            }),
            ZetaOp::PruneDeliveries(PruneDeliveries {
                before_unix_ms: 1_793_923_200_000,
            }),
        ]
    }
}

/// What a note fan-out writes: the note `text` into each account of
/// `accounts` (an account given twice is a target given twice), into the
/// server database that is not its home when `server` is set, and into
/// its home when `home` is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteFanOut {
    /// The note.
    pub text: String,
    /// The accounts receiving it.
    pub accounts: Vec<AccountId>,
    /// Whether the other server database receives it too.
    pub server: bool,
    /// Whether the flow's home receives it in a follow-up too.
    pub home: bool,
}

/// Why a note fan-out handler failed.
#[derive(Debug, thiserror::Error)]
pub enum NoteFanOutError {
    /// The test made the handler fail.
    #[error("the test makes this handler fail")]
    Failing,
}

/// The targets of `fan_out` from `home`: its accounts, then the other
/// server database and `home` when they are set.
fn note_targets(fan_out: &NoteFanOut, home: IntentHome) -> Vec<DatabaseName> {
    let other = match home {
        IntentHome::Global => DatabaseName::Queue,
        IntentHome::Queue => DatabaseName::Global,
    };
    fan_out
        .accounts
        .iter()
        .map(|&account| DatabaseName::Account(account))
        .chain(fan_out.server.then_some(other))
        .chain(fan_out.home.then_some(home.database()))
        .collect()
}

/// The note op of `fan_out` for `target`.
fn note_follow_up(fan_out: &NoteFanOut, target: DatabaseName, batch: &mut Batch) {
    let note = Note {
        text: fan_out.text.clone(),
    };
    batch.push::<Beta>(match target {
        DatabaseName::Global => BetaOp::AddNote(note),
        DatabaseName::Queue => BetaOp::QueueNote(note),
        DatabaseName::Account(_) => BetaOp::KeepNote(note),
        DatabaseName::Shadow => panic!("no op applies to the sample"),
    });
}

/// Fans a note out from `global.db`, which is authoritative for it.
pub struct GlobalNotes;

impl IntentHandler for GlobalNotes {
    const KIND: IntentKind = IntentKind::TEST_GLOBAL_NOTES;
    const HOME: IntentHome = IntentHome::Global;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Global;

    type Payload = NoteFanOut;
    type Error = NoteFanOutError;

    fn targets(&self, fan_out: &NoteFanOut) -> Result<Vec<DatabaseName>, NoteFanOutError> {
        Ok(note_targets(fan_out, Self::HOME))
    }

    fn follow_up(
        &self,
        fan_out: &NoteFanOut,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), NoteFanOutError> {
        note_follow_up(fan_out, target, batch);
        Ok(())
    }
}

/// Fans a note out from `queue.db`, which is authoritative for it.
pub struct QueueNotes;

impl IntentHandler for QueueNotes {
    const KIND: IntentKind = IntentKind::TEST_QUEUE_NOTES;
    const HOME: IntentHome = IntentHome::Queue;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Queue;

    type Payload = NoteFanOut;
    type Error = NoteFanOutError;

    fn targets(&self, fan_out: &NoteFanOut) -> Result<Vec<DatabaseName>, NoteFanOutError> {
        Ok(note_targets(fan_out, Self::HOME))
    }

    fn follow_up(
        &self,
        fan_out: &NoteFanOut,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), NoteFanOutError> {
        note_follow_up(fan_out, target, batch);
        Ok(())
    }
}

/// Fans a note out from `global.db` like [`GlobalNotes`], but fails the
/// follow-up of every account database while `failing` is set, and panics
/// instead while `panicking` is set.
#[derive(Default)]
pub struct FlakyNotes {
    /// Makes the account follow-ups fail.
    pub failing: Arc<AtomicBool>,
    /// Makes the account follow-ups panic.
    pub panicking: Arc<AtomicBool>,
}

impl IntentHandler for FlakyNotes {
    const KIND: IntentKind = IntentKind::TEST_FLAKY_NOTES;
    const HOME: IntentHome = IntentHome::Global;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Global;

    type Payload = NoteFanOut;
    type Error = NoteFanOutError;

    fn targets(&self, fan_out: &NoteFanOut) -> Result<Vec<DatabaseName>, NoteFanOutError> {
        Ok(note_targets(fan_out, Self::HOME))
    }

    fn follow_up(
        &self,
        fan_out: &NoteFanOut,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), NoteFanOutError> {
        if matches!(target, DatabaseName::Account(_)) {
            assert!(
                !self.panicking.load(Ordering::Relaxed),
                "the test makes this handler panic"
            );
            if self.failing.load(Ordering::Relaxed) {
                return Err(NoteFanOutError::Failing);
            }
        }
        note_follow_up(fan_out, target, batch);
        Ok(())
    }
}

/// Why [`fresh_store_lifecycle_gaps`] could not run its check.
#[derive(Debug, thiserror::Error)]
pub enum FreshStoreCheckFailed {
    /// The scratch directory could not be prepared.
    #[error("cannot prepare {}: {source}", path.display())]
    Scratch {
        /// The path.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The test KEK did not load.
    #[error(transparent)]
    Keys(#[from] CredentialError),
    /// A store call failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A test KEK, in credential form.
pub const TEST_KEK_HEX: &str = "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";

fn scratch_error(path: &Path) -> impl FnOnce(std::io::Error) -> FreshStoreCheckFailed {
    let path = path.to_path_buf();
    move |source| FreshStoreCheckFailed::Scratch { path, source }
}

/// Writes the credential holding [`TEST_KEK_HEX`] into `directory`, created
/// when missing, and loads it.
pub fn test_master_keys(directory: &Path) -> Result<Arc<MasterKeys>, FreshStoreCheckFailed> {
    std::fs::create_dir_all(directory).map_err(scratch_error(directory))?;
    let credential = directory.join(CREDENTIAL_NAME);
    std::fs::write(&credential, format!("1 {TEST_KEK_HEX}\n"))
        .map_err(scratch_error(&credential))?;
    Ok(Arc::new(MasterKeys::load(
        Some(directory),
        &CredentialName::default(),
    )?))
}

/// Records the keys of the new account `account` in `store`, whose registry
/// must hold [`KeyringFamily`], and opens its database.
pub async fn create_test_account(store: &Store, account: AccountId) -> Result<(), StoreError> {
    let mut batch = check_batch();
    batch.push::<KeyringFamily>(store.new_account_keys(account)?);
    store.submit(DatabaseName::Global, batch).await?;
    store.blob_id_key(account).await?;
    Ok(())
}

/// Opens a fresh store in `scratch` (an empty directory of the caller's,
/// absolute) with `registry`, which must hold [`KeyringFamily`] so an
/// account database can be created, opens one account database, and
/// returns what [`Store::lifecycle_gaps`] finds in `global.db`, `queue.db`
/// and the `account.db` against `lifecycle`; the store is closed before it
/// returns.
pub fn fresh_store_lifecycle_gaps(
    registry: Arc<Registry>,
    lifecycle: &LifecycleRegistry,
    scratch: &Path,
) -> Result<Vec<LifecycleGap>, FreshStoreCheckFailed> {
    let master_keys = test_master_keys(&scratch.join("credentials"))?;
    let data = scratch.join("data");
    std::fs::create_dir_all(&data).map_err(scratch_error(&data))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(scratch_error(scratch))?;
    runtime.block_on(async {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Store::open(&data, master_keys, registry, clock).await?;
        let gaps = async {
            create_test_account(&store, AccountId::from_allocated(NonZeroU64::MIN)).await?;
            store.lifecycle_gaps(lifecycle).await
        }
        .await;
        let closed = store.close().await;
        let gaps = gaps?;
        closed?;
        Ok(gaps)
    })
}

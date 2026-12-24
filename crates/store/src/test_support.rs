//! Helpers of the unit tests: scratch directories, test KEK credentials,
//! running blocking code on a pool, registries, families shaped to break
//! one registry rule each, and a family with derived tables whose builders
//! keep or break the derived-table rules.

use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, MasterKeys};
use tabellarius_types::family::FamilyId;
use tabellarius_types::{Clock, SystemClock};

use crate::error::StoreError;
use crate::keyring::KeyringFamily;
use crate::ops::{
    CodecError, DatabaseKind, DerivedForm, DerivedTable, KeyedHashColumns, OpFamily, Rebuild,
    StorageEffect, Table, Variant, decode_payload, encode_payload,
};
use crate::pool::{BlockingPool, OnPool};
use crate::registry::Registry;
use crate::test_families::{ALPHA_WIDGETS, Alpha, Beta, Gamma, TestFamilyError, WidgetId, Zeta};
use crate::tx::{DerivedTx, Prepare, Tx};

#[path = "../tests/common/files.rs"]
mod files;

pub(crate) use files::{kek_hex, snapshot};

/// A directory of its own under the system temporary directory, removed on
/// drop.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tabellarius-store-unit-{name}-{}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("stale scratch directory removed");
        }
        fs::create_dir_all(&path).expect("scratch directory created");
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The KEK generations `generations` (each with the KEK of its own seed,
/// the generation number), loaded through a credential file in `scratch`.
pub(crate) fn master_keys(scratch: &Path, generations: &[u32]) -> MasterKeys {
    let name = generations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let directory = scratch.join(format!("credentials-{name}"));
    fs::create_dir_all(&directory).expect("credentials directory");
    let credential: String = generations
        .iter()
        .map(|&generation| format!("{generation} {}\n", kek_hex(generation)))
        .collect();
    fs::write(directory.join(CREDENTIAL_NAME), credential).expect("credential written");
    MasterKeys::load(Some(&directory), &CredentialName::default()).expect("test KEKs load")
}

pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread runtime")
}

/// Runs `work` on a blocking pool of its own and waits for it.
pub(crate) fn on_pool<T: Send + 'static>(
    work: impl FnOnce(&OnPool) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    let pool = BlockingPool::new(NonZeroUsize::MIN);
    runtime().block_on(pool.run(work))
}

/// The system clock, for tests that do not drive time.
pub(crate) fn system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

/// A registry without any family.
pub(crate) fn empty_registry() -> Arc<Registry> {
    Arc::new(Registry::builder().build().expect("an empty registry"))
}

/// A registry of the test families only, as their committed id list
/// holds them.
pub(crate) fn test_families_registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<Alpha>()
            .family::<Beta>()
            .family::<Gamma>()
            .family::<Zeta>()
            .build()
            .expect("the test families register"),
    )
}

/// A registry of the test families and the keyring, for stores with
/// account databases.
pub(crate) fn test_registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Alpha>()
            .family::<Beta>()
            .family::<Gamma>()
            .family::<Zeta>()
            .build()
            .expect("the test families register"),
    )
}

/// What a [`Shaped`] family registers: its id, variants and tables.
pub(crate) struct Shape {
    pub(crate) id: FamilyId,
    pub(crate) variants: &'static [Variant],
    pub(crate) tables: &'static [Table],
}

/// A variant of a shaped family; these families only probe registry and
/// open rules, so their ops are all declared as growing storage.
const fn variant(number: u16, name: &'static str, version: u16, database: DatabaseKind) -> Variant {
    Variant {
        number,
        name,
        version,
        database,
        storage: StorageEffect::Grows,
        derived: &[],
    }
}

const fn table(name: &'static str, database: DatabaseKind, schema: &'static str) -> Table {
    Table {
        name,
        database,
        schema,
        keyed_hash: None,
    }
}

const BETA_TABLES: &[Table] = &[
    table(
        "beta_notes",
        DatabaseKind::Global,
        "CREATE TABLE beta_notes (text TEXT NOT NULL) STRICT;",
    ),
    table(
        "beta_queue_notes",
        DatabaseKind::Queue,
        "CREATE TABLE beta_queue_notes (text TEXT NOT NULL) STRICT;",
    ),
];

pub(crate) const DUPLICATE_NUMBER: usize = 0;
pub(crate) const DUPLICATE_NAME: usize = 1;
pub(crate) const NOT_PASCAL_CASE: usize = 2;
pub(crate) const ZERO_VERSION: usize = 3;
pub(crate) const RESERVED_TABLE: usize = 4;
pub(crate) const TABLE_LISTED_TWICE: usize = 5;
pub(crate) const BETA_TAKING_ALPHA_TABLE: usize = 6;
pub(crate) const SCHEMA_CREATING_A_FOREIGN_TABLE: usize = 7;
pub(crate) const SCHEMA_CREATING_NOTHING: usize = 8;
pub(crate) const BETA_WITHOUT_QUEUE_NOTE: usize = 9;
pub(crate) const BETA_EMITTING_VERSION_2: usize = 10;
pub(crate) const KEYED_HASH_IN_AN_ACCOUNT: usize = 11;
pub(crate) const KEYED_HASH_COLUMN_NOT_AN_IDENTIFIER: usize = 12;
pub(crate) const KEYED_EXPIRY_NOT_AN_IDENTIFIER: usize = 13;
pub(crate) const BETA_WITHOUT_ACCOUNT_NOTE: usize = 14;
pub(crate) const SCHEMA_WITH_A_RANDOM_DEFAULT: usize = 15;
pub(crate) const SCHEMA_WITH_A_DATED_GENERATED_COLUMN: usize = 16;
pub(crate) const SCHEMA_CASCADING_INTO_A_FOREIGN_TABLE: usize = 17;
pub(crate) const SCHEMA_OF_ANOTHER_CASE: usize = 18;
pub(crate) const RESERVED_IN_ANOTHER_CASE: usize = 19;
pub(crate) const BETA_UPGRADED_TO_VERSION_2: usize = 20;

const fn keyed(
    database: DatabaseKind,
    generation: &'static str,
    expires_at: Option<&'static str>,
) -> Table {
    Table {
        name: "beta_notes",
        database,
        schema: "",
        keyed_hash: Some(KeyedHashColumns {
            generation,
            expires_at,
        }),
    }
}

/// The shapes of [`Shaped`] families, by the constants above.
pub(crate) const SHAPES: &[Shape] = &[
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[
            variant(1, "AddNote", 1, DatabaseKind::Global),
            variant(1, "QueueNote", 1, DatabaseKind::Queue),
        ],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[
            variant(1, "AddNote", 1, DatabaseKind::Global),
            variant(2, "AddNote", 1, DatabaseKind::Global),
        ],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "Notes", 1, DatabaseKind::Global)],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 0, DatabaseKind::Global)],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table("oplog", DatabaseKind::Global, "")],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[
            table("beta_notes", DatabaseKind::Global, ""),
            table("beta_notes", DatabaseKind::Global, ""),
        ],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(ALPHA_WIDGETS, DatabaseKind::Global, "")],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(
            "beta_notes",
            DatabaseKind::Global,
            "CREATE TABLE beta_notes (text TEXT) STRICT; CREATE TABLE beta_spare (text TEXT) STRICT;",
        )],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table("beta_notes", DatabaseKind::Global, "SELECT 1;")],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 2, DatabaseKind::Global)],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Account)],
        tables: &[keyed(DatabaseKind::Account, "generation", None)],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[keyed(DatabaseKind::Global, "generation; DROP", None)],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[keyed(DatabaseKind::Global, "generation", Some("Expires"))],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[
            variant(1, "AddNote", 1, DatabaseKind::Global),
            variant(2, "QueueNote", 1, DatabaseKind::Queue),
        ],
        tables: BETA_TABLES,
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(
            "beta_notes",
            DatabaseKind::Global,
            "CREATE TABLE beta_notes (text TEXT, salt BLOB DEFAULT (random())) STRICT;",
        )],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(
            "beta_notes",
            DatabaseKind::Global,
            "CREATE TABLE beta_notes (
                 text TEXT,
                 day TEXT GENERATED ALWAYS AS (date(text, 'start of day')) VIRTUAL
             ) STRICT;",
        )],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(
            "beta_notes",
            DatabaseKind::Global,
            "CREATE TABLE beta_notes (
                 text TEXT,
                 widget INTEGER REFERENCES alpha_widgets (id) ON DELETE CASCADE
             ) STRICT;",
        )],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table(
            "Alpha_Widgets",
            DatabaseKind::Global,
            "CREATE TABLE Alpha_Widgets (text TEXT) STRICT;",
        )],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[variant(1, "AddNote", 1, DatabaseKind::Global)],
        tables: &[table("OpLog", DatabaseKind::Global, "")],
    },
    Shape {
        id: FamilyId::TEST_BETA,
        variants: &[
            variant(1, "AddNote", 2, DatabaseKind::Global),
            variant(2, "QueueNote", 1, DatabaseKind::Queue),
            variant(3, "KeepNote", 1, DatabaseKind::Account),
        ],
        tables: BETA_TABLES,
    },
];

/// The table an [`Allocating`] family owns and the one it allocates from.
pub(crate) struct AllocatingShape {
    pub(crate) schema: &'static str,
    pub(crate) target: &'static str,
}

pub(crate) const ALLOCATING_FROM_A_FOREIGN_TABLE: usize = 0;
pub(crate) const ALLOCATING_WITHOUT_AUTOINCREMENT: usize = 1;
pub(crate) const ALLOCATING_WITH_THE_WORD_ONLY_IN_TEXT: usize = 2;

pub(crate) const ALLOCATING_SHAPES: &[AllocatingShape] = &[
    AllocatingShape {
        schema: "CREATE TABLE beta_counters (id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;",
        target: ALPHA_WIDGETS,
    },
    AllocatingShape {
        schema: "CREATE TABLE beta_counters (id INTEGER PRIMARY KEY) STRICT;",
        target: "beta_counters",
    },
    AllocatingShape {
        schema: "CREATE TABLE beta_counters (
                     id INTEGER PRIMARY KEY, -- not AUTOINCREMENT
                     note TEXT DEFAULT 'AUTOINCREMENT'
                 ) STRICT;",
        target: "beta_counters",
    },
];

/// A family owning `beta_counters` whose `prepare` allocates an id from
/// the target table of `ALLOCATING_SHAPES[SHAPE]`.
pub(crate) struct Allocating<const SHAPE: usize>;

impl<const SHAPE: usize> OpFamily for Allocating<SHAPE> {
    const ID: FamilyId = FamilyId::TEST_BETA;
    const VARIANTS: &'static [Variant] = &[variant(1, "CountNote", 1, DatabaseKind::Global)];
    const TABLES: &'static [Table] = &[table(
        "beta_counters",
        DatabaseKind::Global,
        ALLOCATING_SHAPES[SHAPE].schema,
    )];

    type Op = u16;
    type Error = TestFamilyError;

    fn variant(_op: &u16) -> u16 {
        1
    }

    fn encode(op: &u16) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<u16, CodecError> {
        decode_payload(payload)
    }

    fn prepare(op: u16, prepare: &mut Prepare<'_>) -> Result<u16, TestFamilyError> {
        prepare.allocate::<WidgetId>(ALLOCATING_SHAPES[SHAPE].target)?;
        Ok(op)
    }

    fn apply(_op: &u16, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        Ok(())
    }

    fn golden_samples() -> Vec<u16> {
        vec![1]
    }
}

/// A family of `SHAPES[SHAPE]` whose op is its variant number and whose
/// `apply` writes nothing: for registry refusals, and for ops a later
/// registry no longer knows.
pub(crate) struct Shaped<const SHAPE: usize>;

impl<const SHAPE: usize> OpFamily for Shaped<SHAPE> {
    const ID: FamilyId = SHAPES[SHAPE].id;
    const VARIANTS: &'static [Variant] = SHAPES[SHAPE].variants;
    const TABLES: &'static [Table] = SHAPES[SHAPE].tables;

    type Op = u16;
    type Error = TestFamilyError;

    fn variant(op: &u16) -> u16 {
        *op
    }

    fn encode(op: &u16) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<u16, CodecError> {
        decode_payload(payload)
    }

    fn apply(_op: &u16, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        Ok(())
    }

    fn golden_samples() -> Vec<u16> {
        Self::VARIANTS
            .iter()
            .map(|variant| variant.number)
            .collect()
    }
}

/// The op-logged table of [`Deriving`] families.
pub(crate) const NOTES: &str = "beta_notes";
/// The derived table most [`Deriving`] shapes register: each note's text
/// and length.
pub(crate) const NOTE_LENGTHS: &str = "beta_note_lengths";
/// A second derived table, built from the first.
pub(crate) const NOTE_ECHOES: &str = "beta_note_echoes";
/// A derived table named like an SQL keyword.
pub(crate) const KEYWORD_TABLE: &str = "order";
/// The builder of [`NOTE_LENGTHS`].
pub(crate) const LENGTHS_BUILDER: &str = "beta-note-lengths";
/// The builder of [`NOTE_LENGTHS`] under another name, at the same version.
pub(crate) const RENAMED_LENGTHS_BUILDER: &str = "beta-note-lengths-renamed";
/// The longest note [`BUILDER_DELETING`] keeps.
pub(crate) const LONGEST_KEPT_NOTE: i64 = 5;

const LENGTHS_SCHEMA: &str =
    "CREATE TABLE beta_note_lengths (text TEXT NOT NULL, length INTEGER NOT NULL) STRICT;";

/// The rows of [`NOTE_LENGTHS`], from the notes.
fn build_lengths(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        "INSERT INTO beta_note_lengths (text, length) SELECT text, length(text) FROM beta_notes",
        [],
    )?;
    Ok(())
}

/// The rows of [`NOTE_LENGTHS`] with the byte count the wider schema adds.
fn build_wider_lengths(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        "INSERT INTO beta_note_lengths (text, length, bytes)
         SELECT text, length(text), length(CAST(text AS BLOB)) FROM beta_notes",
        [],
    )?;
    Ok(())
}

/// Every length, then the long ones removed again: a builder reading and
/// rewriting its own table.
fn build_then_delete(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    build_lengths(tx)?;
    tx.execute(
        "DELETE FROM beta_note_lengths WHERE length > ?1",
        [LONGEST_KEPT_NOTE],
    )?;
    Ok(())
}

fn build_failing(_tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    Err(TestFamilyError::Rejected("the builder fails".to_owned()))
}

fn build_into_the_notes(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        "INSERT INTO beta_notes (text) VALUES ('written by a builder')",
        [],
    )?;
    Ok(())
}

fn build_from_the_oplog(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        "INSERT INTO beta_note_lengths (text, length) SELECT 'op', seq FROM oplog",
        [],
    )?;
    Ok(())
}

fn build_echoes(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        "INSERT INTO beta_note_echoes (length) SELECT length FROM beta_note_lengths",
        [],
    )?;
    Ok(())
}

fn build_keyword(tx: &DerivedTx<'_>) -> Result<(), TestFamilyError> {
    tx.execute(
        r#"INSERT INTO "order" (text, length) SELECT text, length(text) FROM beta_notes"#,
        [],
    )?;
    Ok(())
}

const fn lengths(
    builder_version: u32,
    rebuild: fn(&DerivedTx<'_>) -> Result<(), TestFamilyError>,
) -> DerivedTable<TestFamilyError> {
    DerivedTable {
        name: NOTE_LENGTHS,
        database: DatabaseKind::Global,
        schema: LENGTHS_SCHEMA,
        builder: LENGTHS_BUILDER,
        builder_version,
        rebuild: Rebuild::AtOnce(rebuild),
        companions: &[],
        form: DerivedForm::Rows,
        carried_by: &[],
    }
}

const fn misnamed(
    name: &'static str,
    builder: &'static str,
    builder_version: u32,
) -> DerivedTable<TestFamilyError> {
    DerivedTable {
        name,
        database: DatabaseKind::Global,
        schema: "",
        builder,
        builder_version,
        rebuild: Rebuild::AtOnce(build_lengths),
        companions: &[],
        form: DerivedForm::Rows,
        carried_by: &[],
    }
}

pub(crate) const NO_DERIVED_TABLE: usize = 0;
pub(crate) const LENGTHS: usize = 1;
pub(crate) const LENGTHS_VERSION_2: usize = 2;
pub(crate) const BUILDER_WRITING_ELSEWHERE: usize = 3;
pub(crate) const BUILDER_READING_THE_OPLOG: usize = 4;
pub(crate) const BUILDER_READING_A_DERIVED_TABLE: usize = 5;
pub(crate) const DERIVED_NOT_AN_IDENTIFIER: usize = 6;
pub(crate) const DERIVED_WITHOUT_BUILDER: usize = 7;
pub(crate) const DERIVED_BUILDER_VERSION_0: usize = 8;
pub(crate) const DERIVED_RESERVED: usize = 9;
pub(crate) const DERIVED_NAMED_LIKE_AN_OP_LOGGED_TABLE: usize = 10;
pub(crate) const LENGTHS_RENAMED_BUILDER: usize = 11;
pub(crate) const LENGTHS_WIDER_SCHEMA: usize = 12;
pub(crate) const BUILDER_DELETING: usize = 13;
pub(crate) const BUILDER_FAILING: usize = 14;
pub(crate) const KEYWORD_NAMED: usize = 15;
pub(crate) const ACCOUNT_LENGTHS: usize = 16;
pub(crate) const VARIANT_CHANGING_AN_UNREGISTERED_TABLE: usize = 17;

/// The derived tables of [`Deriving`] families, by the constants above.
pub(crate) const DERIVED_SHAPES: &[&[DerivedTable<TestFamilyError>]] = &[
    &[],
    &[lengths(1, build_lengths)],
    &[lengths(2, build_lengths)],
    &[lengths(1, build_into_the_notes)],
    &[lengths(1, build_from_the_oplog)],
    &[
        lengths(1, build_lengths),
        DerivedTable {
            name: NOTE_ECHOES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE beta_note_echoes (length INTEGER NOT NULL) STRICT;",
            builder: "beta-note-echoes",
            builder_version: 1,
            rebuild: Rebuild::AtOnce(build_echoes),
            companions: &[],
            form: DerivedForm::Rows,
            carried_by: &[],
        },
    ],
    &[misnamed("Beta_Lengths", LENGTHS_BUILDER, 1)],
    &[misnamed(NOTE_LENGTHS, "", 1)],
    &[misnamed(NOTE_LENGTHS, LENGTHS_BUILDER, 0)],
    &[misnamed("store_lengths", LENGTHS_BUILDER, 1)],
    &[misnamed(NOTES, LENGTHS_BUILDER, 1)],
    &[DerivedTable {
        builder: RENAMED_LENGTHS_BUILDER,
        ..lengths(1, build_lengths)
    }],
    &[DerivedTable {
        schema: "CREATE TABLE beta_note_lengths (
                     text TEXT NOT NULL,
                     length INTEGER NOT NULL,
                     bytes INTEGER NOT NULL DEFAULT 0
                 ) STRICT;",
        ..lengths(2, build_wider_lengths)
    }],
    &[lengths(1, build_then_delete)],
    &[lengths(2, build_failing)],
    &[DerivedTable {
        name: KEYWORD_TABLE,
        schema: r#"CREATE TABLE "order" (text TEXT NOT NULL, length INTEGER NOT NULL) STRICT;"#,
        ..lengths(1, build_keyword)
    }],
    &[DerivedTable {
        database: DatabaseKind::Account,
        ..lengths(1, build_lengths)
    }],
    &[lengths(1, build_lengths)],
];

/// The derived tables `AddNote` changes, by shape.
const ADD_NOTE_CHANGES: &[&[&str]] = &[
    &[],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[],
    &[],
    &[],
    &[],
    &[],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[NOTE_LENGTHS],
    &[KEYWORD_TABLE],
    &[NOTE_LENGTHS],
    &[NOTE_ECHOES],
];

const _: () = assert!(ADD_NOTE_CHANGES.len() == DERIVED_SHAPES.len());

/// The kind of database a [`Deriving`] shape lives in.
const fn deriving_database(shape: usize) -> DatabaseKind {
    if shape == ACCOUNT_LENGTHS {
        DatabaseKind::Account
    } else {
        DatabaseKind::Global
    }
}

/// A family owning `beta_notes` (its op is the note's text) and the
/// derived tables of `DERIVED_SHAPES[SHAPE]`, which its one variant
/// changes as `ADD_NOTE_CHANGES[SHAPE]` says.
pub(crate) struct Deriving<const SHAPE: usize>;

impl<const SHAPE: usize> OpFamily for Deriving<SHAPE> {
    const ID: FamilyId = FamilyId::TEST_BETA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "AddNote",
        version: 1,
        database: deriving_database(SHAPE),
        storage: StorageEffect::Grows,
        derived: ADD_NOTE_CHANGES[SHAPE],
    }];
    const TABLES: &'static [Table] = &[table(
        NOTES,
        deriving_database(SHAPE),
        "CREATE TABLE beta_notes (text TEXT NOT NULL) STRICT;",
    )];
    const DERIVED: &'static [DerivedTable<TestFamilyError>] = DERIVED_SHAPES[SHAPE];

    type Op = String;
    type Error = TestFamilyError;

    fn variant(_op: &String) -> u16 {
        1
    }

    fn encode(op: &String) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<String, CodecError> {
        decode_payload(payload)
    }

    fn apply(op: &String, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        tx.execute("INSERT INTO beta_notes (text) VALUES (?1)", [op])?;
        Ok(())
    }

    fn golden_samples() -> Vec<String> {
        vec!["a note".to_owned()]
    }
}

/// A registry of [`Alpha`] and `Deriving<SHAPE>`.
pub(crate) fn deriving_registry<const SHAPE: usize>() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<Alpha>()
            .family::<Deriving<SHAPE>>()
            .build()
            .expect("the deriving family registers"),
    )
}

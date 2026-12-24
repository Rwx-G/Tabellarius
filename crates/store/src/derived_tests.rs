//! Derived tables (matrix rows Derived rows and Derived misuse): rows a
//! batch carries, committed with it and never logged; a rebuild by the
//! builder giving the same rows; what the write connection refuses to a
//! derived-row writer and to a builder; the builder record, the stale
//! report at open, and what an open drops.

use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_crypto::MasterKeys;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;

use crate::account_tests::account;
use crate::keyring::KeyringFamily;
use crate::ops::{
    CodecError, DatabaseKind, DerivedTable, OpFamily, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
use crate::registry::{OPLOG_TABLE, Registry};
use crate::test_families::{Alpha, AlphaOp, CreateWidget, TestFamilyError};
use crate::test_support::{
    ACCOUNT_LENGTHS, BUILDER_DELETING, BUILDER_FAILING, BUILDER_READING_A_DERIVED_TABLE,
    BUILDER_READING_THE_OPLOG, BUILDER_WRITING_ELSEWHERE, Deriving, KEYWORD_NAMED, KEYWORD_TABLE,
    LENGTHS, LENGTHS_BUILDER, LENGTHS_RENAMED_BUILDER, LENGTHS_VERSION_2, LENGTHS_WIDER_SCHEMA,
    LONGEST_KEPT_NOTE, NO_DERIVED_TABLE, NOTE_ECHOES, NOTE_LENGTHS, NOTES, RENAMED_LENGTHS_BUILDER,
    Scratch, deriving_registry, master_keys, runtime, system_clock,
};
use crate::tx::{Denial, DerivedTx, Prepare, Tx};
use crate::writer::{OpFailure, Step};
use crate::{Batch, Committed, DatabaseName, StaleDerived, Store, StoreError};

const AT_UNIX_MS: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

struct Fixture {
    scratch: Scratch,
    keys: Arc<MasterKeys>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("derived-{name}"));
        std::fs::create_dir(scratch.path().join("data")).expect("data directory");
        let keys = Arc::new(master_keys(scratch.path(), &[1]));
        Self {
            scratch,
            keys,
            runtime: runtime(),
        }
    }

    fn data(&self) -> PathBuf {
        self.scratch.path().join("data")
    }

    fn open(&self, registry: Arc<Registry>) -> Store {
        self.runtime
            .block_on(Store::open(
                self.data(),
                Arc::clone(&self.keys),
                registry,
                system_clock(),
            ))
            .expect("opened")
    }

    fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    fn submit(&self, store: &Store, batch: Batch) -> Result<Committed, StoreError> {
        self.runtime.block_on(store.submit(GLOBAL, batch))
    }

    fn rebuild(&self, store: &Store, table: &str) -> Result<(), StoreError> {
        self.runtime.block_on(store.rebuild_derived(GLOBAL, table))
    }

    fn rows<T: Send + 'static>(
        &self,
        store: &Store,
        sql: &str,
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T> + Send + 'static,
    ) -> Vec<T> {
        self.rows_in(store, GLOBAL, sql, map)
    }

    fn rows_in<T: Send + 'static>(
        &self,
        store: &Store,
        name: DatabaseName,
        sql: &str,
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T> + Send + 'static,
    ) -> Vec<T> {
        let sql = sql.to_owned();
        self.runtime
            .block_on(store.read(name, move |connection| {
                connection
                    .prepare(&sql)?
                    .query_map([], |row| map(row))?
                    .collect()
            }))
            .expect("read")
    }

    fn has_table(&self, store: &Store, name: DatabaseName, table: &str) -> bool {
        let table = table.to_owned();
        self.runtime
            .block_on(store.read(name, move |connection| {
                connection.query_row(
                    "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
            }))
            .expect("read")
    }

    /// Opens the store with `Deriving<SHAPE>`, commits `notes` with their
    /// lengths, and closes it.
    fn write_notes<const SHAPE: usize>(&self, notes: &[&str]) {
        let store = self.open(deriving_registry::<SHAPE>());
        self.submit(&store, notes_with_lengths::<SHAPE>(notes))
            .expect("committed");
        self.close(store);
    }

    fn count(&self, store: &Store, table: &str) -> i64 {
        self.rows(store, &format!("SELECT count(*) FROM {table}"), |row| {
            row.get(0)
        })[0]
    }

    fn lengths(&self, store: &Store) -> Vec<(String, i64)> {
        self.lengths_in(store, GLOBAL)
    }

    fn lengths_in(&self, store: &Store, name: DatabaseName) -> Vec<(String, i64)> {
        self.rows_in(
            store,
            name,
            "SELECT text, length FROM beta_note_lengths ORDER BY text, length",
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    fn builders(&self, store: &Store) -> Vec<(String, String, u32)> {
        self.builders_in(store, GLOBAL)
    }

    fn builders_in(&self, store: &Store, name: DatabaseName) -> Vec<(String, String, u32)> {
        self.rows_in(
            store,
            name,
            "SELECT derived_table, builder, builder_version FROM store_derived_builders
             ORDER BY derived_table",
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
    }

    fn last_seq(&self, store: &Store) -> i64 {
        self.rows(
            store,
            &format!(
                "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = '{OPLOG_TABLE}'"
            ),
            |row| row.get(0),
        )[0]
    }
}

fn batch() -> Batch {
    Batch::new(
        Actor::new(Principal::System)
            .with_reason("derived test")
            .expect("a short reason"),
        Origin::System,
        AT_UNIX_MS,
    )
}

/// Inserts the length of every note of the batch, as the builder of
/// `beta_note_lengths` computes it.
fn note_lengths<const SHAPE: usize>(
    committed: &Committed,
    tx: &DerivedTx<'_>,
) -> Result<(), TestFamilyError> {
    for index in 0..committed.len() {
        if let Some(text) = committed.op::<Deriving<SHAPE>>(index) {
            let length = i64::try_from(text.chars().count()).expect("a short note");
            tx.execute(
                "INSERT INTO beta_note_lengths (text, length) VALUES (?1, ?2)",
                (text, length),
            )?;
        }
    }
    Ok(())
}

/// The rows the builder of `beta_note_lengths` gives for `notes`, in the
/// order [`Fixture::lengths`] reads them.
fn lengths_of(notes: &[&str]) -> Vec<(String, i64)> {
    let mut lengths: Vec<(String, i64)> = notes
        .iter()
        .map(|note| {
            let length = i64::try_from(note.chars().count()).expect("a short note");
            ((*note).to_owned(), length)
        })
        .collect();
    lengths.sort();
    lengths
}

/// The stale report of `beta_note_lengths` of the test family.
fn stale_lengths(
    builder: &'static str,
    builder_version: u32,
    recorded: Option<(&str, u32)>,
) -> StaleDerived {
    StaleDerived {
        family: FamilyId::TEST_BETA,
        table: NOTE_LENGTHS,
        builder,
        builder_version,
        recorded: recorded.map(|(builder, version)| (builder.to_owned(), version)),
    }
}

/// A batch of `notes` carrying their lengths.
fn notes_with_lengths<const SHAPE: usize>(notes: &[&str]) -> Batch {
    let mut batch = batch();
    for note in notes {
        batch.push::<Deriving<SHAPE>>((*note).to_owned());
    }
    batch.derive::<Deriving<SHAPE>>(NOTE_LENGTHS, note_lengths::<SHAPE>);
    batch
}

fn derived_failure(result: Result<impl Sized, StoreError>) -> (FamilyId, String, OpFailure) {
    match result {
        Err(StoreError::DerivedFailed {
            family,
            table,
            source,
            ..
        }) => (family, table, source),
        Err(other) => panic!("not a derived failure: {other}"),
        Ok(_) => panic!("it succeeded"),
    }
}

#[test]
fn derived_rows_commit_with_their_batch_unlogged_and_a_rebuild_gives_the_same_rows() {
    let fixture = Fixture::new("commit-and-rebuild");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    // A new database records the builder of its (empty) derived tables in
    // the transaction creating them.
    assert_eq!(
        fixture.builders(&store),
        vec![(NOTE_LENGTHS.to_owned(), LENGTHS_BUILDER.to_owned(), 1)]
    );
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);

    let committed = fixture
        .submit(
            &store,
            notes_with_lengths::<LENGTHS>(&["first", "the second", "3"]),
        )
        .expect("committed");
    assert_eq!(committed.len(), 3);
    let mut second = notes_with_lengths::<LENGTHS>(&["fourth"]);
    second.push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
        id: None,
        label: "beside".to_owned(),
    }));
    fixture.submit(&store, second).expect("committed");

    let expected: Vec<(String, i64)> = [("3", 1), ("first", 5), ("fourth", 6), ("the second", 10)]
        .iter()
        .map(|(text, length)| ((*text).to_owned(), *length))
        .collect();
    assert_eq!(fixture.lengths(&store), expected);
    // The oplog holds the ops and nothing else: no derived row is logged.
    let logged = fixture.rows(
        &store,
        "SELECT family, variant FROM oplog ORDER BY seq",
        |row| Ok((row.get::<_, u16>(0)?, row.get::<_, u16>(1)?)),
    );
    let beta = FamilyId::TEST_BETA.code();
    let alpha = FamilyId::TEST_ALPHA.code();
    assert_eq!(
        logged,
        vec![(beta, 1), (beta, 1), (beta, 1), (beta, 1), (alpha, 1)]
    );
    assert_eq!(fixture.builders(&store).len(), 1, "rows leave the record");

    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(fixture.lengths(&store), expected);
    assert_eq!(
        fixture.count(&store, OPLOG_TABLE),
        5,
        "a rebuild logs nothing"
    );
    assert_eq!(store.op_failures(GLOBAL).expect("count"), 0);
    fixture.close(store);
}

#[test]
fn derived_rows_that_reach_another_table_fail_or_panic_roll_their_batch_back() {
    let fixture = Fixture::new("rows-refused");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    let seq_before = fixture.last_seq(&store);
    type Rows = fn(&Committed, &DerivedTx<'_>) -> Result<(), TestFamilyError>;
    type Expected = Box<dyn Fn(&OpFailure) -> bool>;
    let cases: [(&str, Rows, Expected); 6] = [
        (
            "writes an op-logged table",
            |_, tx| {
                tx.execute("INSERT INTO beta_notes (text) VALUES ('sneaked')", [])?;
                Ok(())
            },
            Box::new(|failure| {
                matches!(failure, OpFailure::Refused { step: Step::DeriveRows, denial: Denial::ForeignTable { table } }
                    if table == NOTES)
            }),
        ),
        (
            "reads the oplog",
            |_, tx| {
                tx.query_rows("SELECT seq FROM oplog", [], |_| Ok(()))?;
                Ok(())
            },
            Box::new(|failure| {
                matches!(failure, OpFailure::Refused { denial: Denial::ForeignRead { table }, .. }
                    if table == OPLOG_TABLE)
            }),
        ),
        (
            "reads an op-logged table",
            |_, tx| {
                tx.query_rows("SELECT text FROM beta_notes", [], |_| Ok(()))?;
                Ok(())
            },
            Box::new(|failure| {
                matches!(failure, OpFailure::Refused { denial: Denial::ForeignRead { table }, .. }
                    if table == NOTES)
            }),
        ),
        (
            "calls randomness",
            |_, tx| {
                tx.execute(
                    "INSERT INTO beta_note_lengths (text, length) VALUES ('r', random())",
                    [],
                )?;
                Ok(())
            },
            Box::new(|failure| {
                matches!(
                    failure,
                    OpFailure::Refused {
                        denial: Denial::Nondeterministic { .. },
                        ..
                    }
                )
            }),
        ),
        (
            "returns an error",
            |_, _| Err(TestFamilyError::Rejected("no rows today".to_owned())),
            Box::new(|failure| {
                matches!(failure, OpFailure::Derived { step: Step::DeriveRows, source }
                    if source.to_string().contains("no rows today"))
            }),
        ),
        (
            "panics",
            |_, _| panic!("the rows panic"),
            Box::new(|failure| {
                matches!(failure, OpFailure::Panicked { step: Step::DeriveRows, message }
                    if message == "the rows panic")
            }),
        ),
    ];
    for (attempt, (case, rows, expected)) in cases.into_iter().enumerate() {
        let mut doomed = batch();
        doomed.push::<Deriving<LENGTHS>>("lost".to_owned());
        doomed.derive::<Deriving<LENGTHS>>(NOTE_LENGTHS, move |committed, tx| {
            note_lengths::<LENGTHS>(committed, tx)?;
            rows(committed, tx)
        });
        let (family, table, failure) = derived_failure(fixture.submit(&store, doomed));
        assert_eq!(
            (family, table.as_str()),
            (FamilyId::TEST_BETA, NOTE_LENGTHS),
            "{case}"
        );
        assert!(expected(&failure), "{case}: {failure}");
        assert_eq!(fixture.count(&store, NOTES), 0, "{case}: op rows kept");
        assert_eq!(
            fixture.count(&store, NOTE_LENGTHS),
            0,
            "{case}: derived rows kept"
        );
        assert_eq!(fixture.count(&store, OPLOG_TABLE), 0, "{case}: ops logged");
        assert_eq!(fixture.last_seq(&store), seq_before, "{case}: seq moved");
        assert_eq!(
            store.op_failures(GLOBAL).expect("count"),
            attempt as u64 + 1,
            "{case}"
        );
    }
    fixture.close(store);
}

#[test]
fn derived_rows_for_an_unregistered_table_or_a_family_without_ops_are_refused() {
    let fixture = Fixture::new("rows-unregistered");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    let widget = || {
        AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "widget".to_owned(),
        })
    };
    // An op-logged table, an unknown name, and the derived table of
    // another family than the one named.
    for (table, rows_of_alpha) in [
        (NOTES, false),
        ("beta_nothing", false),
        (NOTE_LENGTHS, true),
    ] {
        let mut refused = batch();
        refused
            .push::<Deriving<LENGTHS>>("lost".to_owned())
            .push::<Alpha>(widget());
        if rows_of_alpha {
            refused.derive::<Alpha>(table, |_, _| Ok(()));
        } else {
            refused.derive::<Deriving<LENGTHS>>(table, note_lengths::<LENGTHS>);
        }
        let family = if rows_of_alpha {
            FamilyId::TEST_ALPHA
        } else {
            FamilyId::TEST_BETA
        };
        assert!(
            matches!(
                fixture.submit(&store, refused),
                Err(StoreError::DerivedTableNotRegistered { family: refused_family, table: refused_table, database: GLOBAL })
                    if refused_family == family && refused_table == table
            ),
            "{table}"
        );
    }
    // A family with no op in the batch carries no rows.
    let mut without_notes = batch();
    without_notes.push::<Alpha>(widget());
    without_notes.derive::<Deriving<LENGTHS>>(NOTE_LENGTHS, note_lengths::<LENGTHS>);
    assert!(matches!(
        fixture.submit(&store, without_notes),
        Err(StoreError::DerivedFamilyNotInBatch { family, table, database: GLOBAL })
            if family == FamilyId::TEST_BETA && table == NOTE_LENGTHS
    ));
    // Another type than the registered one claiming the family's id.
    let mut impostor = batch();
    impostor.push::<Deriving<LENGTHS>>("lost".to_owned());
    impostor.derive::<Deriving<LENGTHS_VERSION_2>>(NOTE_LENGTHS, |_, _| Ok(()));
    assert!(matches!(
        fixture.submit(&store, impostor),
        Err(StoreError::DerivedTableNotRegistered { .. })
    ));
    for table in [NOTES, NOTE_LENGTHS, OPLOG_TABLE, "alpha_widgets"] {
        assert_eq!(fixture.count(&store, table), 0, "{table}");
    }
    assert!(matches!(
        fixture.rebuild(&store, NOTES),
        Err(StoreError::UnknownDerivedTable { table, database: GLOBAL }) if table == NOTES
    ));
    fixture.close(store);
}

/// Opens a store of `Deriving<SHAPE>`, writes a note with its length, and
/// checks that a rebuild of `table` is refused with a denial `expected`
/// accepts and changes nothing.
fn rebuild_is_refused<const SHAPE: usize>(
    name: &str,
    table: &str,
    expected: impl Fn(&Denial) -> bool,
) {
    let fixture = Fixture::new(name);
    let store = fixture.open(deriving_registry::<SHAPE>());
    fixture
        .submit(&store, notes_with_lengths::<SHAPE>(&["kept"]))
        .expect("committed");
    let builders = fixture.builders(&store);
    let (family, refused_table, failure) = derived_failure(fixture.rebuild(&store, table));
    assert_eq!(
        (family, refused_table.as_str()),
        (FamilyId::TEST_BETA, table)
    );
    assert!(
        matches!(&failure, OpFailure::Refused { step: Step::Rebuild, denial } if expected(denial)),
        "{name}: {failure}"
    );
    // Rolled back: the rows emptied before the builder ran are back.
    assert_eq!(fixture.lengths(&store), vec![("kept".to_owned(), 4)]);
    assert_eq!(fixture.count(&store, NOTES), 1);
    assert_eq!(fixture.builders(&store), builders);
    // A rebuild is not a submission.
    assert_eq!(store.op_failures(GLOBAL).expect("count"), 0);
    fixture.close(store);
}

#[test]
fn a_builder_writing_elsewhere_is_refused_and_rolled_back() {
    rebuild_is_refused::<BUILDER_WRITING_ELSEWHERE>(
        "builder-writes-notes",
        NOTE_LENGTHS,
        |denial| {
            *denial
                == Denial::ForeignTable {
                    table: NOTES.to_owned(),
                }
        },
    );
}

#[test]
fn a_builder_reading_a_table_that_is_not_op_logged_is_refused_and_rolled_back() {
    rebuild_is_refused::<BUILDER_READING_THE_OPLOG>(
        "builder-reads-oplog",
        NOTE_LENGTHS,
        |denial| {
            *denial
                == Denial::ForeignRead {
                    table: OPLOG_TABLE.to_owned(),
                }
        },
    );
    rebuild_is_refused::<BUILDER_READING_A_DERIVED_TABLE>(
        "builder-reads-derived",
        NOTE_ECHOES,
        |denial| {
            *denial
                == Denial::ForeignRead {
                    table: NOTE_LENGTHS.to_owned(),
                }
        },
    );
}

/// What is recorded for a table that waits for its builder.
fn unfinished() -> Vec<(String, String, u32)> {
    vec![(NOTE_LENGTHS.to_owned(), "unfinished".to_owned(), 0)]
}

#[test]
fn a_changed_builder_or_a_derived_table_added_to_a_database_with_data_is_reported_at_open() {
    let fixture = Fixture::new("stale");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    fixture
        .submit(&store, notes_with_lengths::<LENGTHS>(&["one", "three"]))
        .expect("committed");
    fixture.close(store);

    let store = fixture.open(deriving_registry::<LENGTHS_VERSION_2>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![StaleDerived {
            family: FamilyId::TEST_BETA,
            table: NOTE_LENGTHS,
            builder: LENGTHS_BUILDER,
            builder_version: 2,
            recorded: Some((LENGTHS_BUILDER.to_owned(), 1)),
        }]
    );
    // Not rebuilt: the table is created again, empty, and no builder is
    // recorded until a rebuild, but the mark that it waits for one.
    assert_eq!(fixture.lengths(&store), []);
    assert_eq!(fixture.builders(&store), unfinished());
    // Rows a batch carries do not record one, and stay at the next open,
    // which reports the table again.
    fixture
        .submit(&store, notes_with_lengths::<LENGTHS_VERSION_2>(&["seven"]))
        .expect("committed");
    assert_eq!(fixture.builders(&store), unfinished());
    fixture.close(store);
    let store = fixture.open(deriving_registry::<LENGTHS_VERSION_2>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![stale_lengths(LENGTHS_BUILDER, 2, None)]
    );
    assert_eq!(fixture.lengths(&store), lengths_of(&["seven"]));
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    assert_eq!(
        fixture.builders(&store),
        vec![(NOTE_LENGTHS.to_owned(), LENGTHS_BUILDER.to_owned(), 2)]
    );
    assert_eq!(fixture.lengths(&store).len(), 3);
    fixture.close(store);
    let store = fixture.open(deriving_registry::<LENGTHS_VERSION_2>());
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    fixture.close(store);

    let fixture = Fixture::new("added");
    let store = fixture.open(deriving_registry::<NO_DERIVED_TABLE>());
    let mut notes = batch();
    notes.push::<Deriving<NO_DERIVED_TABLE>>("before".to_owned());
    fixture.submit(&store, notes).expect("committed");
    fixture.close(store);
    let store = fixture.open(deriving_registry::<LENGTHS>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![StaleDerived {
            family: FamilyId::TEST_BETA,
            table: NOTE_LENGTHS,
            builder: LENGTHS_BUILDER,
            builder_version: 1,
            recorded: None,
        }]
    );
    assert_eq!(fixture.lengths(&store), []);
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(fixture.lengths(&store), vec![("before".to_owned(), 6)]);
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    fixture.close(store);
}

#[test]
fn a_derived_table_no_longer_registered_is_dropped_and_stale_once_registered_again() {
    let fixture = Fixture::new("unregistered");
    fixture.write_notes::<LENGTHS>(&["one"]);

    let store = fixture.open(deriving_registry::<NO_DERIVED_TABLE>());
    assert!(!fixture.has_table(&store, GLOBAL, NOTE_LENGTHS));
    assert_eq!(fixture.builders(&store), []);
    let mut unchanged = batch();
    unchanged.push::<Deriving<NO_DERIVED_TABLE>>("two".to_owned());
    fixture.submit(&store, unchanged).expect("committed");
    fixture.close(store);

    // The record went with the table, so the rows the second note never
    // got are reported rather than taken as current.
    let store = fixture.open(deriving_registry::<LENGTHS>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![stale_lengths(LENGTHS_BUILDER, 1, None)]
    );
    assert_eq!(fixture.lengths(&store), []);
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(fixture.lengths(&store), lengths_of(&["one", "two"]));
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    fixture.close(store);
}

#[test]
fn a_builder_version_change_recreates_the_table_from_its_new_schema_before_the_rebuild() {
    let fixture = Fixture::new("schema");
    fixture.write_notes::<LENGTHS>(&["one", "naïve"]);

    let store = fixture.open(deriving_registry::<LENGTHS_WIDER_SCHEMA>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![stale_lengths(
            LENGTHS_BUILDER,
            2,
            Some((LENGTHS_BUILDER, 1))
        )]
    );
    // The column the new schema adds is there before the rebuild.
    let before: Vec<i64> = fixture.rows(&store, "SELECT bytes FROM beta_note_lengths", |row| {
        row.get(0)
    });
    assert_eq!(before, []);
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    let rebuilt: Vec<(String, i64, i64)> = fixture.rows(
        &store,
        "SELECT text, length, bytes FROM beta_note_lengths ORDER BY text",
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    );
    assert_eq!(
        rebuilt,
        vec![("naïve".to_owned(), 5, 6), ("one".to_owned(), 3, 3)]
    );
    assert_eq!(
        fixture.builders(&store),
        vec![(NOTE_LENGTHS.to_owned(), LENGTHS_BUILDER.to_owned(), 2)]
    );
    fixture.close(store);
}

#[test]
fn a_builder_renamed_at_the_same_version_is_stale_until_a_rebuild_records_its_name() {
    let fixture = Fixture::new("renamed");
    fixture.write_notes::<LENGTHS>(&["one"]);

    let store = fixture.open(deriving_registry::<LENGTHS_RENAMED_BUILDER>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![stale_lengths(
            RENAMED_LENGTHS_BUILDER,
            1,
            Some((LENGTHS_BUILDER, 1))
        )]
    );
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(
        fixture.builders(&store),
        vec![(
            NOTE_LENGTHS.to_owned(),
            RENAMED_LENGTHS_BUILDER.to_owned(),
            1
        )]
    );
    assert_eq!(fixture.lengths(&store), lengths_of(&["one"]));
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    fixture.close(store);
}

#[test]
fn a_failed_rebuild_of_a_stale_table_leaves_it_stale() {
    let fixture = Fixture::new("failed-rebuild");
    fixture.write_notes::<LENGTHS>(&["one"]);

    let store = fixture.open(deriving_registry::<BUILDER_FAILING>());
    let stale = vec![stale_lengths(
        LENGTHS_BUILDER,
        2,
        Some((LENGTHS_BUILDER, 1)),
    )];
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), stale);
    let (_, _, failure) = derived_failure(fixture.rebuild(&store, NOTE_LENGTHS));
    assert!(
        matches!(&failure, OpFailure::Derived { step: Step::Rebuild, source }
            if source.to_string().contains("the builder fails")),
        "{failure}"
    );
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), stale);
    assert_eq!(fixture.builders(&store), unfinished());
    fixture.close(store);
    // The builder that wrote the rows the open dropped does not take the
    // empty table for its own.
    let store = fixture.open(deriving_registry::<LENGTHS>());
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        vec![stale_lengths(LENGTHS_BUILDER, 1, None)]
    );
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(fixture.lengths(&store), lengths_of(&["one"]));
    fixture.close(store);
}

#[test]
fn a_builder_reads_and_rewrites_its_own_table() {
    let fixture = Fixture::new("builder-deletes");
    let store = fixture.open(deriving_registry::<BUILDER_DELETING>());
    let notes = ["short", "much longer"];
    fixture
        .submit(&store, notes_with_lengths::<BUILDER_DELETING>(&notes))
        .expect("committed");
    assert_eq!(fixture.lengths(&store), lengths_of(&notes));
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    let kept: Vec<(String, i64)> = lengths_of(&notes)
        .into_iter()
        .filter(|(_, length)| *length <= LONGEST_KEPT_NOTE)
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(fixture.lengths(&store), kept);
    fixture.close(store);
}

#[test]
fn a_derived_table_named_like_an_sql_keyword_is_written_rebuilt_and_dropped() {
    let fixture = Fixture::new("keyword");
    let store = fixture.open(deriving_registry::<KEYWORD_NAMED>());
    let mut notes = batch();
    notes.push::<Deriving<KEYWORD_NAMED>>("kept".to_owned());
    notes.derive::<Deriving<KEYWORD_NAMED>>(KEYWORD_TABLE, |committed, tx| {
        for index in 0..committed.len() {
            if let Some(text) = committed.op::<Deriving<KEYWORD_NAMED>>(index) {
                tx.execute(
                    r#"INSERT INTO "order" (text, length) VALUES (?1, length(?1))"#,
                    [text],
                )?;
            }
        }
        Ok(())
    });
    fixture.submit(&store, notes).expect("committed");
    fixture.rebuild(&store, KEYWORD_TABLE).expect("rebuilt");
    let rows: Vec<(String, i64)> =
        fixture.rows(&store, r#"SELECT text, length FROM "order""#, |row| {
            Ok((row.get(0)?, row.get(1)?))
        });
    assert_eq!(rows, lengths_of(&["kept"]));
    fixture.close(store);

    let store = fixture.open(deriving_registry::<NO_DERIVED_TABLE>());
    assert!(!fixture.has_table(&store, GLOBAL, KEYWORD_TABLE));
    assert_eq!(fixture.builders(&store), []);
    fixture.close(store);
}

#[test]
fn a_derived_table_of_an_account_database_is_written_and_rebuilt_there() {
    let fixture = Fixture::new("account");
    let store = fixture.open(Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Deriving<ACCOUNT_LENGTHS>>()
            .build()
            .expect("registry"),
    ));
    let id = account(3);
    let name = DatabaseName::Account(id);
    let mut keys = batch();
    keys.push::<KeyringFamily>(store.new_account_keys(id).expect("keys"));
    fixture.submit(&store, keys).expect("account keys recorded");

    let notes = notes_with_lengths::<ACCOUNT_LENGTHS>(&["held", "here too"]);
    assert!(matches!(
        store.storage_effect(GLOBAL, &notes),
        Err(StoreError::WrongDatabase { family, variant: "AddNote", database: GLOBAL })
            if family == FamilyId::TEST_BETA
    ));
    assert_eq!(
        store.storage_effect(name, &notes).expect("registered"),
        StorageEffect::Grows
    );
    fixture
        .runtime
        .block_on(store.submit(name, notes))
        .expect("committed");
    assert_eq!(
        fixture.lengths_in(&store, name),
        lengths_of(&["held", "here too"])
    );
    assert_eq!(
        fixture.builders_in(&store, name),
        vec![(NOTE_LENGTHS.to_owned(), LENGTHS_BUILDER.to_owned(), 1)]
    );
    assert_eq!(store.stale_derived(name).expect("open"), []);
    assert!(!fixture.has_table(&store, GLOBAL, NOTE_LENGTHS));

    fixture
        .runtime
        .block_on(store.rebuild_derived(name, NOTE_LENGTHS))
        .expect("rebuilt");
    assert_eq!(
        fixture.lengths_in(&store, name),
        lengths_of(&["held", "here too"])
    );
    assert!(matches!(
        fixture.rebuild(&store, NOTE_LENGTHS),
        Err(StoreError::UnknownDerivedTable {
            database: GLOBAL,
            ..
        })
    ));
    fixture.close(store);
}

#[test]
fn a_rebuild_concurrent_with_submissions_is_serialized_with_them() {
    let fixture = Fixture::new("concurrent");
    let store = Arc::new(fixture.open(deriving_registry::<LENGTHS>()));
    let notes: Vec<String> = (0..24).map(|index| format!("note {index}")).collect();
    let outcomes = fixture.runtime.block_on(async {
        let tasks: Vec<_> = notes
            .iter()
            .enumerate()
            .map(|(index, note)| {
                let store = Arc::clone(&store);
                let note = note.clone();
                tokio::spawn(async move {
                    if index % 3 == 0 {
                        store.rebuild_derived(GLOBAL, NOTE_LENGTHS).await?;
                    }
                    store
                        .submit(GLOBAL, notes_with_lengths::<LENGTHS>(&[note.as_str()]))
                        .await
                        .map(|_| ())
                })
            })
            .collect();
        let mut outcomes = Vec::with_capacity(tasks.len());
        for task in tasks {
            outcomes.push(task.await.expect("the task ran"));
        }
        outcomes
    });
    for outcome in outcomes {
        outcome.expect("committed or rebuilt");
    }
    // Each note's length once: no rebuild ran between an op and its rows.
    let all: Vec<&str> = notes.iter().map(String::as_str).collect();
    assert_eq!(fixture.lengths(&store), lengths_of(&all));
    fixture.rebuild(&store, NOTE_LENGTHS).expect("rebuilt");
    assert_eq!(fixture.lengths(&store), lengths_of(&all));
    let store = Arc::try_unwrap(store).unwrap_or_else(|_| panic!("the tasks are done"));
    fixture.close(store);
}

#[test]
fn a_rebuild_after_writes_stopped_is_refused() {
    let fixture = Fixture::new("stopped");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    fixture
        .submit(&store, notes_with_lengths::<LENGTHS>(&["kept"]))
        .expect("committed");
    let global = store
        .state()
        .expect("open")
        .open_database(GLOBAL)
        .expect("open");
    global.stop_writes("stopped by this test".to_owned());
    assert!(matches!(
        fixture.rebuild(&store, NOTE_LENGTHS),
        Err(StoreError::WritesStopped { reason, .. }) if reason == "stopped by this test"
    ));
    assert_eq!(fixture.lengths(&store), lengths_of(&["kept"]));
    global.resume_writes();
    // Closing waits for every handle on the database to go.
    drop(global);
    fixture.close(store);
}

/// A family whose `prepare` turns a note starting with `loud ` into an
/// `AddLoudNote`, the one variant changing `beta_note_lengths`.
struct Promoting;

impl OpFamily for Promoting {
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
            name: "AddLoudNote",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[NOTE_LENGTHS],
        },
    ];
    const TABLES: &'static [Table] = Deriving::<LENGTHS>::TABLES;
    const DERIVED: &'static [DerivedTable<TestFamilyError>] = Deriving::<LENGTHS>::DERIVED;

    type Op = String;
    type Error = TestFamilyError;

    fn variant(op: &String) -> u16 {
        if op.ends_with('!') { 2 } else { 1 }
    }

    fn encode(op: &String) -> Result<Vec<u8>, CodecError> {
        encode_payload(op)
    }

    fn decode(_variant: u16, _version: u16, payload: &[u8]) -> Result<String, CodecError> {
        decode_payload(payload)
    }

    fn prepare(op: String, _prepare: &mut Prepare<'_>) -> Result<String, TestFamilyError> {
        Ok(if op.starts_with("loud ") {
            format!("{op}!")
        } else {
            op
        })
    }

    fn apply(op: &String, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        tx.execute("INSERT INTO beta_notes (text) VALUES (?1)", [op])?;
        Ok(())
    }

    fn golden_samples() -> Vec<String> {
        vec!["a note".to_owned(), "a note!".to_owned()]
    }
}

#[test]
fn an_op_its_prepare_turns_into_a_variant_changing_a_derived_table_needs_its_rows() {
    let fixture = Fixture::new("promoted");
    let store = fixture.open(Arc::new(
        Registry::builder()
            .family::<Promoting>()
            .build()
            .expect("registry"),
    ));
    let mut quiet = batch();
    quiet.push::<Promoting>("quiet".to_owned());
    fixture.submit(&store, quiet).expect("committed");

    let mut promoted = batch();
    promoted.push::<Promoting>("loud news".to_owned());
    assert!(matches!(
        fixture.submit(&store, promoted),
        Err(StoreError::DerivedRowsMissing {
            family,
            variant: "AddLoudNote",
            table: NOTE_LENGTHS,
            database: GLOBAL,
        }) if family == FamilyId::TEST_BETA
    ));
    assert_eq!(fixture.count(&store, NOTES), 1, "rolled back");
    assert_eq!(fixture.count(&store, OPLOG_TABLE), 1, "rolled back");

    let mut carried = batch();
    carried.push::<Promoting>("loud news".to_owned());
    carried.derive::<Promoting>(NOTE_LENGTHS, |committed, tx| {
        for index in 0..committed.len() {
            if let Some(text) = committed.op::<Promoting>(index) {
                tx.execute(
                    "INSERT INTO beta_note_lengths (text, length) VALUES (?1, length(?1))",
                    [text],
                )?;
            }
        }
        Ok(())
    });
    fixture.submit(&store, carried).expect("committed");
    assert_eq!(fixture.lengths(&store), lengths_of(&["loud news!"]));
    fixture.close(store);
}

#[test]
fn derived_rows_missing_or_carried_twice_are_refused_before_anything_runs() {
    let fixture = Fixture::new("missing-or-twice");
    let store = fixture.open(deriving_registry::<LENGTHS>());
    let mut missing = batch();
    missing.push::<Deriving<LENGTHS>>("lost".to_owned());
    assert!(matches!(
        fixture.submit(&store, missing),
        Err(StoreError::DerivedRowsMissing {
            family,
            variant: "AddNote",
            table: NOTE_LENGTHS,
            database: GLOBAL,
        }) if family == FamilyId::TEST_BETA
    ));
    let mut twice = notes_with_lengths::<LENGTHS>(&["lost"]);
    twice.derive::<Deriving<LENGTHS>>(NOTE_LENGTHS, note_lengths::<LENGTHS>);
    assert!(matches!(
        fixture.submit(&store, twice),
        Err(StoreError::DerivedRowsTwice {
            family,
            table: NOTE_LENGTHS,
            database: GLOBAL,
        }) if family == FamilyId::TEST_BETA
    ));
    for table in [NOTES, NOTE_LENGTHS, OPLOG_TABLE] {
        assert_eq!(fixture.count(&store, table), 0, "{table}");
    }
    assert_eq!(store.op_failures(GLOBAL).expect("count"), 0);
    fixture.close(store);
}

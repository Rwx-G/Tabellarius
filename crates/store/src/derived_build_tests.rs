//! Full-text derived tables, rows that follow the ops of another family, and
//! builds in steps: what a batch must carry, what FTS5 is let do and what it
//! is not, where a build goes on after a restart, and what a replay leaves.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_crypto::MasterKeys;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};

use crate::ops::{
    CodecError, DatabaseKind, DerivedForm, DerivedTable, OpFamily, OpKind, Rebuild, Variant,
};
use crate::registry::{Registry, RegistryError};
use crate::test_families::{Alpha, AlphaOp, CreateWidget, TestFamilyError};
use crate::test_support::{
    Deriving, NO_DERIVED_TABLE, NOTES, Scratch, deriving_registry, master_keys, runtime,
    system_clock,
};
use crate::tx::{Denial, DerivedTx, Tx, TxError, shadows_of};
use crate::writer::{OpFailure, Step};
use crate::{
    Batch, Committed, DatabaseName, DerivedBuild, LifecycleRegistry, Reached, StaleDerived, Store,
    StoreError, TableLifecycle,
};

const AT_UNIX_MS: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

/// The family whose notes [`Indexing`] indexes, which knows nothing of it.
type Notes = Deriving<NO_DERIVED_TABLE>;

const WORDS: &str = "eta_words";
const PARTS: &str = "eta_parts";
const BUILDER: &str = "eta-words";

const INDEX_SCHEMA: &str = "
    CREATE VIRTUAL TABLE eta_words USING fts5(
        text, content = '', contentless_delete = 1,
        tokenize = 'unicode61 remove_diacritics 2'
    );
    INSERT INTO eta_words (eta_words, rank) VALUES ('hashsize', 65536);
    CREATE VIRTUAL TABLE eta_parts USING fts5(
        text, content = '', contentless_delete = 1, tokenize = 'trigram remove_diacritics 1'
    );";

const NOTE_ADDED: OpKind = OpKind {
    family: FamilyId::TEST_BETA,
    variant: 1,
};

const INDEX: DerivedTable<TestFamilyError> = DerivedTable {
    name: WORDS,
    companions: &[PARTS],
    database: DatabaseKind::Global,
    form: DerivedForm::FullText,
    schema: INDEX_SCHEMA,
    builder: BUILDER,
    builder_version: 1,
    rebuild: Rebuild::InSteps,
    carried_by: &[NOTE_ADDED],
};

const CURRENT: usize = 0;
const VERSION_2: usize = 1;
const COMPANION_NAMED_LIKE_A_SHADOW: usize = 2;
const CARRIED_BY_NO_OP: usize = 3;
const CARRIED_IN_ANOTHER_DATABASE: usize = 4;
const CARRIED_BY_ITS_OWN_FAMILY: usize = 5;
const OTHER_MODULE: usize = 6;
const FOREIGN_INDEX: usize = 7;
const INDEX_REGISTERED_AS_ROWS: usize = 8;
const COMPANION_NOT_CREATED: usize = 9;

const SHAPES: &[&[DerivedTable<TestFamilyError>]] = &[
    &[INDEX],
    &[DerivedTable {
        builder_version: 2,
        ..INDEX
    }],
    &[DerivedTable {
        companions: &["eta_words_data"],
        ..INDEX
    }],
    &[DerivedTable {
        carried_by: &[OpKind {
            variant: 2,
            ..NOTE_ADDED
        }],
        ..INDEX
    }],
    &[DerivedTable {
        database: DatabaseKind::Queue,
        ..INDEX
    }],
    &[DerivedTable {
        carried_by: &[OpKind {
            family: FamilyId::TEST_ETA,
            variant: 1,
        }],
        ..INDEX
    }],
    &[DerivedTable {
        schema: "CREATE VIRTUAL TABLE eta_words USING fts5vocab('eta_parts', 'row');",
        ..INDEX
    }],
    &[DerivedTable {
        schema: "CREATE VIRTUAL TABLE eta_others USING fts5(text);",
        ..INDEX
    }],
    &[DerivedTable {
        form: DerivedForm::Rows,
        ..INDEX
    }],
    &[DerivedTable {
        schema: "CREATE VIRTUAL TABLE eta_words USING fts5(text);",
        ..INDEX
    }],
];

const fn registered(table: &'static str) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::Derived,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::FollowsContents,
            deletion: &[DeletionHook::OwningOp],
        },
        residue: None,
    }
}

/// A family with no op of its own, whose index follows the notes of
/// [`Notes`].
struct Indexing<const SHAPE: usize>;

impl<const SHAPE: usize> OpFamily for Indexing<SHAPE> {
    const ID: FamilyId = FamilyId::TEST_ETA;
    const VARIANTS: &'static [Variant] = &[];
    const TABLES: &'static [crate::Table] = &[];
    const DERIVED: &'static [DerivedTable<TestFamilyError>] = SHAPES[SHAPE];
    const LIFECYCLE: &'static [TableLifecycle] = &[registered(WORDS), registered(PARTS)];

    type Op = Infallible;
    type Error = TestFamilyError;

    fn variant(op: &Infallible) -> u16 {
        match *op {}
    }

    fn encode(op: &Infallible) -> Result<Vec<u8>, CodecError> {
        match *op {}
    }

    fn decode(variant: u16, version: u16, _payload: &[u8]) -> Result<Infallible, CodecError> {
        Err(CodecError::UnknownVariant { variant, version })
    }

    fn apply(op: &Infallible, _tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        match *op {}
    }

    fn golden_samples() -> Vec<Infallible> {
        Vec::new()
    }
}

fn registry_of<const SHAPE: usize>() -> Result<Arc<Registry>, RegistryError> {
    Registry::builder()
        .family::<Alpha>()
        .family::<Notes>()
        .family::<Indexing<SHAPE>>()
        .build()
        .map(Arc::new)
}

fn indexing_registry<const SHAPE: usize>() -> Arc<Registry> {
    registry_of::<SHAPE>().expect("registry")
}

struct Fixture {
    scratch: Scratch,
    keys: Arc<MasterKeys>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("derived-build-{name}"));
        let keys = Arc::new(master_keys(scratch.path(), &[1]));
        Self {
            scratch,
            keys,
            runtime: runtime(),
        }
    }

    fn try_open_in(&self, directory: &str, registry: Arc<Registry>) -> Result<Store, StoreError> {
        let data: PathBuf = self.scratch.path().join(directory);
        std::fs::create_dir_all(&data).expect("data directory");
        self.runtime.block_on(Store::open(
            data,
            Arc::clone(&self.keys),
            registry,
            system_clock(),
        ))
    }

    fn open(&self, registry: Arc<Registry>) -> Store {
        self.try_open_in("data", registry).expect("opened")
    }

    fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    fn submit(&self, store: &Store, batch: Batch) -> Result<Committed, StoreError> {
        self.runtime.block_on(store.submit(GLOBAL, batch))
    }

    /// Commits notes 1 to `texts.len()` in a store that has no index yet.
    fn write_notes_before_the_index(&self, texts: &[&str]) {
        let store = self.open(deriving_registry::<NO_DERIVED_TABLE>());
        let mut notes = batch();
        for text in texts {
            notes.push::<Notes>((*text).to_owned());
        }
        self.submit(&store, notes).expect("committed");
        self.close(store);
    }

    /// The ids `table` finds for `query`.
    fn found(&self, store: &Store, table: &str, query: &str) -> Vec<i64> {
        let sql = format!("SELECT rowid FROM {table} WHERE {table} MATCH ?1 ORDER BY rowid");
        let query = query.to_owned();
        self.runtime
            .block_on(store.read(GLOBAL, move |connection| {
                connection
                    .prepare(&sql)?
                    .query_map([query], |row| row.get(0))?
                    .collect()
            }))
            .expect("searched")
    }

    /// The tables of the index the database holds, shadow tables included.
    fn index_tables(&self, store: &Store) -> Vec<String> {
        self.runtime
            .block_on(store.read(GLOBAL, |connection| {
                connection
                    .prepare(
                        "SELECT name FROM sqlite_schema
                         WHERE type = 'table' AND name LIKE 'eta%' ORDER BY name",
                    )?
                    .query_map([], |row| row.get(0))?
                    .collect()
            }))
            .expect("read")
    }

    fn build(&self, store: &Store) -> DerivedBuild {
        self.runtime
            .block_on(store.derived_build::<Indexing<CURRENT>>(GLOBAL, WORDS))
            .expect("read")
    }

    /// Indexes the newest note below `from`, as a builder does: read it
    /// first, then write its row in a step, unless it is the last one.
    fn step(&self, store: &Store, from: Option<i64>) -> Result<Reached, StoreError> {
        let next: Option<(i64, String)> = self
            .runtime
            .block_on(store.read(GLOBAL, move |connection| {
                connection
                    .prepare(
                        "SELECT rowid, text FROM beta_notes WHERE rowid < ?1
                         ORDER BY rowid DESC LIMIT 1",
                    )?
                    .query_map([from.unwrap_or(i64::MAX)], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })?
                    .next()
                    .transpose()
            }))
            .expect("read");
        let reached = match &next {
            Some((id, _)) => Reached::Position(*id),
            None => Reached::End,
        };
        self.runtime
            .block_on(store.step_derived_build::<Indexing<CURRENT>>(
                GLOBAL,
                WORDS,
                from,
                reached,
                move |tx| match next {
                    Some((id, text)) => index(tx, id, &text),
                    None => Ok(()),
                },
            ))
            .map(|()| reached)
    }

    /// Runs steps from where the build is to its end; returns how many.
    fn build_to_the_end(&self, store: &Store) -> usize {
        let mut steps = 0;
        while let DerivedBuild::Waiting { position } = self.build(store) {
            self.step(store, position).expect("stepped");
            steps += 1;
        }
        steps
    }
}

fn batch() -> Batch {
    Batch::new(
        Actor::new(Principal::System)
            .with_reason("derived build test")
            .expect("a short reason"),
        Origin::System,
        AT_UNIX_MS,
    )
}

/// Writes the rows of note `id` in both indexes, over any it has.
fn index(tx: &DerivedTx<'_>, id: i64, text: &str) -> Result<(), TestFamilyError> {
    for table in [WORDS, PARTS] {
        tx.execute(
            &format!("INSERT OR REPLACE INTO {table} (rowid, text) VALUES (?1, ?2)"),
            (id, text),
        )?;
    }
    Ok(())
}

/// A batch adding a note with its rows; `id` is the one it will get.
fn indexed_note(id: i64, text: &'static str) -> Batch {
    let mut note = batch();
    note.push::<Notes>(text.to_owned())
        .derive::<Indexing<CURRENT>>(WORDS, move |_, tx| index(tx, id, text));
    note
}

/// Submits a note whose rows are written by `write` and returns why it
/// failed.
fn rows_failure(
    fixture: &Fixture,
    store: &Store,
    write: impl FnOnce(&DerivedTx<'_>) -> Result<(), TestFamilyError> + Send + 'static,
) -> OpFailure {
    let mut note = batch();
    note.push::<Notes>("refused".to_owned())
        .derive::<Indexing<CURRENT>>(WORDS, |_, tx| write(tx));
    match fixture.submit(store, note).map(drop) {
        Err(StoreError::DerivedFailed { source, .. }) => source,
        other => panic!("not a failure of the rows: {other:?}"),
    }
}

#[test]
fn a_batch_carries_the_rows_of_an_index_that_follows_the_ops_of_another_family() {
    let fixture = Fixture::new("carried");
    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(fixture.build(&store), DerivedBuild::Done);

    let mut bare = batch();
    bare.push::<Notes>("without rows".to_owned());
    assert!(matches!(
        fixture.submit(&store, bare).map(drop),
        Err(StoreError::DerivedRowsMissing {
            family: FamilyId::TEST_BETA,
            variant: "AddNote",
            table: WORDS,
            database: GLOBAL,
        })
    ));

    let mut unconcerned = batch();
    unconcerned
        .push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "widget".to_owned(),
        }))
        .derive::<Indexing<CURRENT>>(WORDS, |_, tx| index(tx, 1, "stray"));
    assert!(matches!(
        fixture.submit(&store, unconcerned).map(drop),
        Err(StoreError::DerivedFamilyNotInBatch {
            family: FamilyId::TEST_ETA,
            ..
        })
    ));

    fixture
        .submit(&store, indexed_note(1, "Un café crème"))
        .expect("committed");
    fixture
        .submit(&store, indexed_note(2, "a second café"))
        .expect("committed");
    assert_eq!(fixture.found(&store, WORDS, "cafe"), [1, 2]);
    assert_eq!(fixture.found(&store, WORDS, "caf"), []);
    assert_eq!(fixture.found(&store, PARTS, "caf"), [1, 2]);

    // A row replaced, one deleted, and an index FTS5 finds whole.
    let mut changed = batch();
    changed
        .push::<Notes>("third".to_owned())
        .derive::<Indexing<CURRENT>>(WORDS, |_, tx| {
            index(tx, 1, "tea")?;
            let mut check = Vec::new();
            for table in [WORDS, PARTS] {
                tx.execute(&format!("DELETE FROM {table} WHERE rowid = ?1"), [2])?;
                check.push(format!(
                    "INSERT INTO {table} ({table}, rank) VALUES ('integrity-check', 0)"
                ));
            }
            for sql in check {
                tx.execute(&sql, [])?;
            }
            Ok(())
        });
    fixture.submit(&store, changed).expect("committed");
    assert_eq!(fixture.found(&store, WORDS, "cafe"), []);
    assert_eq!(fixture.found(&store, WORDS, "tea"), [1]);
    assert_eq!(fixture.found(&store, PARTS, "caf"), []);
    fixture.close(store);
}

#[test]
fn the_rows_of_an_index_reach_nothing_but_the_index() {
    let fixture = Fixture::new("confined");
    let store = fixture.open(indexing_registry::<CURRENT>());
    let refused = |failure: OpFailure| match failure {
        OpFailure::Refused { denial, .. } => denial,
        other => panic!("not a refusal: {other}"),
    };
    let run = |sql: &'static str| {
        rows_failure(&fixture, &store, move |tx| {
            index(tx, 1, "refused")?;
            tx.execute(sql, [])?;
            Ok(())
        })
    };
    assert_eq!(
        refused(run("INSERT INTO beta_notes (text) VALUES ('foreign')")),
        Denial::ForeignTable {
            table: NOTES.to_owned()
        }
    );
    assert_eq!(
        refused(run(
            "DELETE FROM eta_words WHERE rowid IN (SELECT rowid FROM beta_notes)"
        )),
        Denial::ForeignRead {
            table: NOTES.to_owned()
        }
    );
    for sql in ["PRAGMA data_version = 1", "PRAGMA user_version"] {
        assert_eq!(
            refused(run(sql)),
            Denial::Statement {
                statement: "PRAGMA"
            },
            "{sql}"
        );
    }
    // The shadow tables are FTS5's: SQLite refuses them to other writers.
    let failure = run("DELETE FROM eta_words_data");
    assert!(
        matches!(&failure, OpFailure::Derived { source, .. }
            if source.to_string().contains("may not be modified")),
        "{failure}"
    );
    // Nothing of a refused batch stays, in the index either.
    assert_eq!(fixture.found(&store, WORDS, "refused"), []);
    fixture.close(store);
}

#[test]
fn a_build_in_steps_goes_on_where_it_stopped_while_batches_commit() {
    let fixture = Fixture::new("steps");
    fixture.write_notes_before_the_index(&["old one", "old two", "old three"]);

    let store = fixture.open(indexing_registry::<CURRENT>());
    let stale = StaleDerived {
        family: FamilyId::TEST_ETA,
        table: WORDS,
        builder: BUILDER,
        builder_version: 1,
        recorded: None,
    };
    assert_eq!(
        store.stale_derived(GLOBAL).expect("open"),
        std::slice::from_ref(&stale)
    );
    assert_eq!(
        fixture.build(&store),
        DerivedBuild::Waiting { position: None }
    );
    assert_eq!(
        fixture.step(&store, None).expect("stepped"),
        Reached::Position(3)
    );
    // A note that arrives meanwhile brings its own rows.
    fixture
        .submit(&store, indexed_note(4, "new four"))
        .expect("committed");
    assert_eq!(fixture.found(&store, WORDS, "old OR new"), [3, 4]);

    // A step from a position the build left writes nothing.
    for from in [None, Some(2)] {
        assert!(matches!(
            fixture.step(&store, from),
            Err(StoreError::DerivedBuildMoved {
                table: WORDS,
                database: GLOBAL,
            })
        ));
    }
    // Nor does one that fails, which leaves the build where it was.
    let failed = fixture
        .runtime
        .block_on(store.step_derived_build::<Indexing<CURRENT>>(
            GLOBAL,
            WORDS,
            Some(3),
            Reached::Position(1),
            |tx| {
                index(tx, 2, "half")?;
                Err(TestFamilyError::Rejected("the step fails".to_owned()))
            },
        ));
    assert!(matches!(failed, Err(StoreError::DerivedFailed { .. })));
    assert_eq!(fixture.found(&store, WORDS, "half"), []);
    let waiting = DerivedBuild::Waiting { position: Some(3) };
    assert_eq!(fixture.build(&store), waiting);
    fixture.close(store);

    // The next open keeps the rows and the position, and still reports it.
    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), [stale]);
    assert_eq!(fixture.build(&store), waiting);
    assert_eq!(fixture.found(&store, WORDS, "old OR new"), [3, 4]);
    // Notes 2 and 1, then the end.
    assert_eq!(fixture.build_to_the_end(&store), 3);
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    assert_eq!(fixture.found(&store, WORDS, "old OR new"), [1, 2, 3, 4]);
    assert_eq!(fixture.found(&store, PARTS, "old"), [1, 2, 3]);
    assert!(matches!(
        fixture.step(&store, Some(1)),
        Err(StoreError::DerivedBuildMoved { .. })
    ));
    fixture.close(store);

    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(fixture.build(&store), DerivedBuild::Done);
    assert_eq!(store.stale_derived(GLOBAL).expect("open"), []);
    fixture.close(store);
}

#[test]
fn a_step_reads_what_its_rows_are_about_and_writes_the_index_only() {
    let fixture = Fixture::new("step-scope");
    fixture.write_notes_before_the_index(&["one"]);
    let store = fixture.open(indexing_registry::<CURRENT>());
    let step = |sql: &'static str| {
        fixture
            .runtime
            .block_on(store.step_derived_build::<Indexing<CURRENT>>(
                GLOBAL,
                WORDS,
                None,
                Reached::Position(1),
                move |tx| {
                    tx.execute(sql, [])?;
                    Ok(())
                },
            ))
    };
    assert!(matches!(
        step("DELETE FROM beta_notes"),
        Err(StoreError::DerivedFailed {
            source: OpFailure::Refused {
                denial: Denial::ForeignTable { .. },
                ..
            },
            ..
        })
    ));
    step("INSERT INTO eta_words (rowid, text) SELECT rowid, text FROM beta_notes")
        .expect("a step may read the op-logged tables");
    assert_eq!(fixture.found(&store, WORDS, "one"), [1]);
    fixture.close(store);
}

#[test]
fn another_builder_starts_over_and_an_index_no_longer_registered_goes_whole() {
    let fixture = Fixture::new("builders");
    fixture.write_notes_before_the_index(&["one", "two"]);
    let store = fixture.open(indexing_registry::<VERSION_2>());
    fixture
        .runtime
        .block_on(store.step_derived_build::<Indexing<VERSION_2>>(
            GLOBAL,
            WORDS,
            None,
            Reached::Position(2),
            |tx| index(tx, 2, "two"),
        ))
        .expect("stepped");
    fixture.close(store);

    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(
        fixture.build(&store),
        DerivedBuild::Waiting { position: None }
    );
    assert_eq!(fixture.found(&store, WORDS, "two"), []);
    // Every table the database holds is registered, and the other way round.
    let lifecycle = LifecycleRegistry::builder(&indexing_registry::<CURRENT>())
        .family_table(
            FamilyId::TEST_BETA,
            TableLifecycle {
                class: LifecycleClass::OpLogged,
                lifecycle: Lifecycle::NO_PERSONAL_DATA,
                ..registered(NOTES)
            },
        )
        .build()
        .expect("lifecycle");
    let gaps = fixture
        .runtime
        .block_on(store.lifecycle_gaps(&lifecycle))
        .expect("gaps");
    assert!(
        gaps.iter().all(|gap| !gap.table.starts_with("eta")),
        "{gaps:?}"
    );
    let tables = fixture.index_tables(&store);
    assert!([WORDS, PARTS].iter().all(|index| {
        tables.iter().any(|table| table == index)
            && shadows_of(index).any(|shadow| tables.contains(&shadow))
    }));
    // The names the registry reserves are the ones FTS5 uses.
    assert!(
        tables.iter().all(|table| [WORDS, PARTS]
            .iter()
            .any(|index| table == index || shadows_of(index).any(|shadow| shadow == *table))),
        "{tables:?}"
    );
    fixture.close(store);

    // Waiting still, and dropped all the same, with its companion.
    let store = fixture.open(deriving_registry::<NO_DERIVED_TABLE>());
    assert_eq!(fixture.index_tables(&store), Vec::<String>::new());
    fixture.close(store);
    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(fixture.build_to_the_end(&store), 3);
    fixture.close(store);
}

/// A version of before the builds in steps goes by the builders recorded for
/// each table alone: it drops the tables recorded there that it does not have,
/// and leaves everything else, where a build got to included.
#[test]
fn a_build_starts_over_once_an_older_version_ran_in_between() {
    let fixture = Fixture::new("downgrade");
    fixture.write_notes_before_the_index(&["one", "two"]);
    let store = fixture.open(indexing_registry::<CURRENT>());
    fixture.step(&store, None).expect("stepped");

    let recorded: Vec<String> = fixture
        .runtime
        .block_on(store.read(GLOBAL, |connection| {
            connection
                .prepare("SELECT derived_table FROM store_derived_builders")?
                .query_map([], |row| row.get(0))?
                .collect()
        }))
        .expect("read");
    let of_the_index = recorded.iter().filter(|table| table.starts_with("eta"));
    let mut older: String = of_the_index
        .map(|table| {
            format!(
                "DROP TABLE {table};
                 DELETE FROM store_derived_builders WHERE derived_table = '{table}';"
            )
        })
        .collect();
    older.push_str("INSERT INTO beta_notes (text) VALUES ('late');");
    fixture
        .runtime
        .block_on(store.tamper(GLOBAL, older))
        .expect("what an older version does");
    fixture.close(store);

    let store = fixture.open(indexing_registry::<CURRENT>());
    assert_eq!(
        fixture.build(&store),
        DerivedBuild::Waiting { position: None }
    );
    fixture.build_to_the_end(&store);
    assert_eq!(
        fixture.found(&store, WORDS, "one OR two OR late"),
        [1, 2, 3]
    );
    fixture.close(store);
}

#[test]
fn a_replay_leaves_an_index_built_in_steps_to_build() {
    let fixture = Fixture::new("replay");
    let store = fixture.open(indexing_registry::<CURRENT>());
    fixture
        .submit(&store, indexed_note(1, "first"))
        .expect("committed");
    let recorded: Vec<Vec<u8>> = fixture
        .runtime
        .block_on(store.recorded_oplog(GLOBAL))
        .expect("the log");
    fixture.close(store);

    let replayed = fixture
        .try_open_in("replayed", indexing_registry::<CURRENT>())
        .expect("opened");
    assert_eq!(fixture.build(&replayed), DerivedBuild::Done);
    fixture
        .runtime
        .block_on(replayed.replay(GLOBAL, recorded))
        .expect("replayed");
    assert_eq!(replayed.stale_derived(GLOBAL).expect("open").len(), 1);
    assert_eq!(fixture.found(&replayed, WORDS, "first"), []);
    fixture.close(replayed);

    let replayed = fixture
        .try_open_in("replayed", indexing_registry::<CURRENT>())
        .expect("opened again");
    assert_eq!(fixture.build_to_the_end(&replayed), 2);
    assert_eq!(fixture.found(&replayed, WORDS, "first"), [1]);
    fixture.close(replayed);
}

#[test]
fn an_index_registered_wrongly_is_refused() {
    for refused in [
        registry_of::<COMPANION_NAMED_LIKE_A_SHADOW>(),
        registry_of::<CARRIED_BY_NO_OP>(),
        registry_of::<CARRIED_IN_ANOTHER_DATABASE>(),
        registry_of::<CARRIED_BY_ITS_OWN_FAMILY>(),
    ] {
        match refused.map(drop) {
            Err(
                RegistryError::DerivedTable {
                    family: FamilyId::TEST_ETA,
                    ..
                }
                | RegistryError::TableOwnedTwice {
                    table: "eta_words_data",
                    ..
                },
            ) => {}
            other => panic!("not refused: {other:?}"),
        }
    }
    // The family it follows is missing.
    assert!(matches!(
        Registry::builder()
            .family::<Indexing<CURRENT>>()
            .build()
            .map(drop),
        Err(RegistryError::DerivedTable { table: WORDS, .. })
    ));
}

#[test]
fn a_schema_creates_the_indexes_it_registers_and_no_other_virtual_table() {
    let fixture = Fixture::new("schemas");
    let error = |directory: &str, registry| match fixture.try_open_in(directory, registry) {
        Err(error) => error,
        Ok(_) => panic!("{directory} opened"),
    };
    let denial = |error: StoreError| match error {
        StoreError::TableSchema { source, .. } => match *source {
            TxError::Refused(denial) => denial,
            other => panic!("not a refusal: {other}"),
        },
        other => panic!("not a schema: {other}"),
    };
    let virtual_table = Denial::Statement {
        statement: "CREATE VIRTUAL TABLE",
    };
    assert_eq!(
        denial(error("module", indexing_registry::<OTHER_MODULE>())),
        virtual_table
    );
    assert_eq!(
        denial(error(
            "rows",
            indexing_registry::<INDEX_REGISTERED_AS_ROWS>()
        )),
        virtual_table
    );
    assert_eq!(
        denial(error("foreign", indexing_registry::<FOREIGN_INDEX>())),
        Denial::ForeignTable {
            table: "eta_others".to_owned()
        }
    );
    assert!(matches!(
        error("companion", indexing_registry::<COMPANION_NOT_CREATED>()),
        StoreError::TableNotCreated { table: PARTS, .. }
    ));
}

/// What tends a table writes to it alone, follows no op, and gives back what
/// it read there.
#[test]
fn a_table_is_tended_outside_of_its_builds() {
    let fixture = Fixture::new("tended");
    let store = fixture.open(indexing_registry::<CURRENT>());
    fixture
        .submit(&store, indexed_note(1, "a note"))
        .expect("committed");
    let logged = |store: &Store| {
        let entries = fixture.runtime.block_on(store.recorded_oplog(GLOBAL));
        entries.expect("read").len()
    };
    let before = logged(&store);
    let tend = |write: fn(&DerivedTx<'_>) -> Result<Option<String>, TestFamilyError>| {
        fixture
            .runtime
            .block_on(store.tend_derived::<Indexing<CURRENT>, _>(GLOBAL, WORDS, write))
    };
    let read = tend(|tx| {
        index(tx, 1, "other words")?;
        let note = "SELECT text FROM beta_notes WHERE rowid = 1";
        Ok(tx.query_optional(note, [], |row| row.get(0))?)
    });
    assert_eq!(read.expect("tended").as_deref(), Some("a note"));
    assert_eq!(fixture.found(&store, WORDS, "other"), [1]);
    assert_eq!(logged(&store), before);

    let refused = tend(|tx| {
        index(tx, 1, "lost")?;
        tx.execute("DELETE FROM beta_notes", [])?;
        Ok(None)
    });
    assert!(
        matches!(
            &refused,
            Err(StoreError::DerivedFailed {
                source: OpFailure::Refused {
                    step: Step::Tend,
                    ..
                },
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(fixture.found(&store, WORDS, "lost"), []);
    fixture.close(store);
}

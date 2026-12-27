//! The writer through the store's API and internals (matrix rows Batch,
//! Commit, Failing apply, Foreign table, Unknown op, Ids), with the test
//! families.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::Connection;
use rusqlite::config::DbConfig;
use tabellarius_crypto::{KeyGeneration, MasterKeys};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::STORE_SUBMISSION_CHANNEL_DEPTH;

use crate::database::lock as lock_mutex;
use crate::keyring::KeyringFamily;
use crate::ops::OpFamily;
use crate::registry::{OPLOG_TABLE, Registry, RegistryError};
use crate::test_families::{
    Alpha, AlphaOp, Beta, BetaOp, CrashWidget, CreateWidget, DeleteWidget, Gamma, Note,
    RejectWidget, RunStatement, TestFamilyError, WidgetId, Zeta,
};
use crate::test_support::{
    ALLOCATING_FROM_A_FOREIGN_TABLE, ALLOCATING_WITH_THE_WORD_ONLY_IN_TEXT,
    ALLOCATING_WITHOUT_AUTOINCREMENT, Allocating, BETA_EMITTING_VERSION_2,
    BETA_UPGRADED_TO_VERSION_2, BETA_WITHOUT_ACCOUNT_NOTE, BETA_WITHOUT_QUEUE_NOTE,
    SCHEMA_CASCADING_INTO_A_FOREIGN_TABLE, SCHEMA_CREATING_A_FOREIGN_TABLE,
    SCHEMA_CREATING_NOTHING, SCHEMA_OF_ANOTHER_CASE, SCHEMA_WITH_A_DATED_GENERATED_COLUMN,
    SCHEMA_WITH_A_RANDOM_DEFAULT, Scratch, Shaped, empty_registry, master_keys, runtime, snapshot,
    system_clock, test_registry,
};
use crate::tx::{Denial, NONDETERMINISTIC_FUNCTIONS, TxError};
use crate::writer::{OpFailure, Step, Submission, WriterQueue, read_envelope};
use crate::{Batch, Committed, DatabaseName, Store, StoreError, WriterStopped};

const AT_UNIX_MS: i64 = 1_796_515_200_000;

struct Fixture {
    scratch: Scratch,
    keys: Arc<MasterKeys>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(&format!("writer-{name}"));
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

    fn open_with(&self, registry: Arc<Registry>) -> Result<Store, StoreError> {
        self.runtime.block_on(Store::open(
            self.data(),
            Arc::clone(&self.keys),
            registry,
            system_clock(),
        ))
    }

    fn open(&self) -> Store {
        self.open_with(test_registry()).expect("opened")
    }

    fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    fn submit(
        &self,
        store: &Store,
        name: DatabaseName,
        batch: Batch,
    ) -> Result<Committed, StoreError> {
        self.runtime.block_on(store.submit(name, batch))
    }

    fn query<T: Send + 'static>(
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

    fn count(&self, store: &Store, name: DatabaseName, table: &str) -> i64 {
        self.query(
            store,
            name,
            &format!("SELECT count(*) FROM {table}"),
            |row| row.get(0),
        )[0]
    }

    /// The highest `seq` the `oplog` of `name` ever gave, deleted rows and
    /// rolled-back batches aside.
    fn last_seq(&self, store: &Store, name: DatabaseName) -> i64 {
        self.query(
            store,
            name,
            &format!(
                "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = '{OPLOG_TABLE}'"
            ),
            |row| row.get(0),
        )[0]
    }

    /// Drops `store` as a crash would: no connection checkpoints.
    fn crash(&self, store: Store) {
        let state = Arc::clone(store.state().expect("open"));
        self.runtime
            .block_on(store.pool.run(move |_| {
                for name in DatabaseName::SERVER {
                    let database = state.database(name);
                    keep_wal(&lock_mutex(&database.writer));
                    lock_mutex(&database.readers).iter().for_each(keep_wal);
                }
                drop(state);
                Ok(())
            }))
            .expect("connections keep their WAL");
        let released = store.data_directory().join(".lock");
        drop(store);
        let lock = std::fs::File::open(released).expect(".lock");
        for _ in 0..1000 {
            if lock.try_lock().is_ok() {
                lock.unlock().expect("unlock");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the lock was not released within 10 s");
    }
}

fn keep_wal(connection: &Connection) {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .expect("no checkpoint on close");
}

fn actor() -> Actor {
    Actor::new(Principal::System)
        .with_reason("writer test")
        .expect("a short reason")
}

fn batch() -> Batch {
    Batch::new(actor(), Origin::System, AT_UNIX_MS)
}

fn create(label: &str) -> AlphaOp {
    AlphaOp::CreateWidget(CreateWidget {
        id: None,
        label: label.to_owned(),
    })
}

fn note(text: &str) -> BetaOp {
    BetaOp::AddNote(Note {
        text: text.to_owned(),
    })
}

fn widget_id(committed: &Committed, index: usize) -> u64 {
    match committed.op::<Alpha>(index) {
        Some(AlphaOp::CreateWidget(CreateWidget { id: Some(id), .. })) => id.allocated().get(),
        other => panic!("op {index} is not a prepared CreateWidget: {other:?}"),
    }
}

fn op_failure(result: Result<Committed, StoreError>) -> (usize, FamilyId, OpFailure) {
    match result {
        Err(StoreError::OpFailed {
            index,
            family,
            source,
            ..
        }) => (index, family, source),
        Err(other) => panic!("not an op failure: {other}"),
        Ok(_) => panic!("the batch committed"),
    }
}

#[test]
fn a_batch_of_two_families_commits_in_one_transaction_in_batch_order() {
    let fixture = Fixture::new("batch");
    let store = fixture.open();
    let mut mixed = batch();
    mixed
        .push::<Alpha>(create("first"))
        .push::<Beta>(note("between"))
        .push::<Alpha>(create("second"));
    let committed = fixture
        .submit(&store, DatabaseName::Global, mixed)
        .expect("committed");

    assert_eq!(committed.len(), 3);
    let seqs: Vec<u64> = (0..3)
        .map(|index| committed.seq(index).expect("a seq").get())
        .collect();
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]), "{seqs:?}");
    assert_eq!(widget_id(&committed, 0), 1);
    assert_eq!(widget_id(&committed, 2), 2);
    assert!(committed.op::<Beta>(0).is_none(), "op 0 is an Alpha op");

    let logged = fixture.query(
        &store,
        DatabaseName::Global,
        "SELECT seq, family, variant FROM oplog ORDER BY seq",
        |row| {
            Ok((
                row.get::<_, i64>(0)?.unsigned_abs(),
                row.get::<_, u16>(1)?,
                row.get::<_, u16>(2)?,
            ))
        },
    );
    let alpha = FamilyId::TEST_ALPHA.code();
    let beta = FamilyId::TEST_BETA.code();
    assert_eq!(
        logged,
        vec![(seqs[0], alpha, 1), (seqs[1], beta, 1), (seqs[2], alpha, 1)]
    );
    let widgets = fixture.query(
        &store,
        DatabaseName::Global,
        "SELECT id, label FROM alpha_widgets ORDER BY id",
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    );
    assert_eq!(
        widgets,
        vec![(1, "first".to_owned()), (2, "second".to_owned())]
    );
    assert_eq!(fixture.count(&store, DatabaseName::Global, "beta_notes"), 1);

    // The logged envelope is the prepared op, with the batch's actor,
    // origin and time.
    let envelope = fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, move |connection| {
            read_envelope(connection, seqs[2])
        }));
    let envelope = envelope.expect("envelope");
    assert_eq!(envelope.actor, actor());
    assert_eq!(envelope.origin, Origin::System);
    assert_eq!(envelope.at, AT_UNIX_MS);
    assert_eq!(envelope.version, Alpha::VARIANTS[0].version);
    assert_eq!(
        Alpha::decode(envelope.variant, envelope.version, &envelope.payload).expect("decoded"),
        AlphaOp::CreateWidget(CreateWidget {
            id: Some(WidgetId::from_allocated(
                std::num::NonZeroU64::new(2).expect("2")
            )),
            label: "second".to_owned(),
        })
    );
    fixture.close(store);
}

#[test]
fn each_database_keeps_its_own_oplog_and_seq() {
    let fixture = Fixture::new("per-database");
    let store = fixture.open();
    for _ in 0..3 {
        let mut global = batch();
        global.push::<Beta>(note("global"));
        fixture
            .submit(&store, DatabaseName::Global, global)
            .expect("global committed");
    }
    let mut queued = batch();
    queued.push::<Beta>(BetaOp::QueueNote(Note {
        text: "queued".to_owned(),
    }));
    let committed = fixture
        .submit(&store, DatabaseName::Queue, queued)
        .expect("queue committed");
    assert_eq!(committed.seq(0).expect("seq").get(), 1);
    assert_eq!(fixture.count(&store, DatabaseName::Global, OPLOG_TABLE), 3);
    assert_eq!(fixture.count(&store, DatabaseName::Queue, OPLOG_TABLE), 1);
    assert_eq!(
        fixture.count(&store, DatabaseName::Queue, "beta_queue_notes"),
        1
    );
    fixture.close(store);
}

#[test]
fn an_op_is_refused_by_a_database_of_another_kind_or_when_not_registered() {
    let fixture = Fixture::new("wrong-database");
    let store = fixture.open();
    let mut to_queue = batch();
    to_queue.push::<Alpha>(create("misplaced"));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Queue, to_queue),
        Err(StoreError::WrongDatabase { family, variant: "CreateWidget", database: DatabaseName::Queue })
            if family == FamilyId::TEST_ALPHA
    ));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, batch()),
        Err(StoreError::EmptyBatch)
    ));
    fixture.close(store);

    let only_alpha = Arc::new(
        Registry::builder()
            .family::<Alpha>()
            .build()
            .expect("registry"),
    );
    // Another store: this one's earlier registry recorded more op kinds.
    let fixture = Fixture::new("wrong-database-only-alpha");
    let store = fixture.open_with(only_alpha).expect("opened");
    let mut unregistered = batch();
    unregistered.push::<Beta>(note("unregistered"));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, unregistered),
        Err(StoreError::OpNotRegistered { family, variant: 1 }) if family == FamilyId::TEST_BETA
    ));
    // Another type claiming a registered family's id is not that family.
    let mut impostor = batch();
    impostor.push::<Shaped<BETA_WITHOUT_QUEUE_NOTE>>(1);
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, impostor),
        Err(StoreError::OpNotRegistered { .. })
    ));
    fixture.close(store);
}

#[test]
fn a_submission_resolves_only_once_its_commit_is_durable() {
    let fixture = Fixture::new("durable");
    let store = fixture.open();
    let synchronous: i64 = {
        let state = store.state().expect("open");
        lock_mutex(&state.database(DatabaseName::Global).writer)
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .expect("synchronous")
    };
    assert_eq!(
        synchronous, 2,
        "the write connection runs synchronous = FULL"
    );
    let mut durable = batch();
    durable.push::<Alpha>(create("durable"));
    fixture
        .submit(&store, DatabaseName::Global, durable)
        .expect("committed");
    // Visible from another connection at once, and kept by a crash that
    // leaves every frame in the WAL.
    assert_eq!(
        fixture.count(&store, DatabaseName::Global, "alpha_widgets"),
        1
    );
    fixture.crash(store);
    let store = fixture.open();
    assert_eq!(
        fixture.count(&store, DatabaseName::Global, "alpha_widgets"),
        1
    );
    assert_eq!(fixture.count(&store, DatabaseName::Global, OPLOG_TABLE), 1);
    fixture.close(store);
}

#[test]
fn a_failing_apply_rolls_back_its_batch_is_counted_and_the_writer_serves_the_next() {
    let fixture = Fixture::new("failing-apply");
    let store = fixture.open();
    let name = DatabaseName::Global;
    let mut first = batch();
    first.push::<Alpha>(create("kept"));
    fixture.submit(&store, name, first).expect("committed");
    let seq_before = fixture.last_seq(&store, name);

    let failing = [
        AlphaOp::RejectWidget(RejectWidget {
            reason: "not today".to_owned(),
        }),
        AlphaOp::CrashWidget(CrashWidget {
            message: "the apply panics".to_owned(),
        }),
    ];
    for (attempt, op) in failing.into_iter().enumerate() {
        let mut doomed = batch();
        doomed
            .push::<Alpha>(create("lost"))
            .push::<Beta>(note("lost"))
            .push::<Alpha>(op.clone());
        let (index, family, failure) = op_failure(fixture.submit(&store, name, doomed));
        assert_eq!((index, family), (2, FamilyId::TEST_ALPHA));
        match (&op, &failure) {
            (AlphaOp::RejectWidget(_), OpFailure::Apply(error)) => {
                assert!(error.to_string().contains("not today"), "{error}");
            }
            (
                AlphaOp::CrashWidget(_),
                OpFailure::Panicked {
                    step: Step::Apply,
                    message,
                },
            ) => {
                assert_eq!(message, "the apply panics");
            }
            _ => panic!("{op:?} failed with {failure}"),
        }
        assert_eq!(fixture.count(&store, name, "alpha_widgets"), 1, "rows kept");
        assert_eq!(fixture.count(&store, name, "beta_notes"), 0, "rows kept");
        assert_eq!(fixture.count(&store, name, OPLOG_TABLE), 1, "ops logged");
        assert_eq!(fixture.last_seq(&store, name), seq_before, "seq moved");
        assert_eq!(store.op_failures(name).expect("count"), attempt as u64 + 1);
    }

    let mut next = batch();
    next.push::<Alpha>(create("served"));
    let committed = fixture
        .submit(&store, name, next)
        .expect("the next one is served");
    assert_eq!(committed.seq(0).expect("seq").get(), seq_before as u64 + 1);
    assert!(store.writers_alive().expect("alive"));
    assert_eq!(store.op_failures(DatabaseName::Queue).expect("count"), 0);
    fixture.close(store);
}

fn refusal(fixture: &Fixture, store: &Store, sql: &str, during_prepare: bool) -> (Step, Denial) {
    let mut refused = batch();
    refused.push::<Alpha>(AlphaOp::RunStatement(RunStatement {
        sql: sql.to_owned(),
        during_prepare,
    }));
    match op_failure(fixture.submit(store, DatabaseName::Global, refused)) {
        (_, _, OpFailure::Refused { step, denial }) => (step, denial),
        (_, _, other) => panic!("{sql}: not refused but {other}"),
    }
}

#[test]
fn a_family_writing_a_table_it_does_not_own_is_refused_and_rolled_back() {
    let fixture = Fixture::new("foreign-table");
    let store = fixture.open();
    let name = DatabaseName::Global;
    for table in [
        "beta_notes",
        OPLOG_TABLE,
        "store_versions",
        "sqlite_sequence",
    ] {
        let (step, denial) = refusal(&fixture, &store, &format!("DELETE FROM {table}"), false);
        assert_eq!(step, Step::Apply);
        assert_eq!(
            denial,
            Denial::ForeignTable {
                table: table.to_owned()
            }
        );
    }
    // A refusal the family's code swallows still fails the op.
    let mut sneaky = batch();
    sneaky.push::<Alpha>(create("before"));
    sneaky.push::<Alpha>(AlphaOp::RunStatement(RunStatement {
        sql: "INSERT INTO beta_notes (text) VALUES ('smuggled')".to_owned(),
        during_prepare: false,
    }));
    let (index, _, failure) = op_failure(fixture.submit(&store, name, sneaky));
    assert_eq!(index, 1);
    assert!(matches!(failure, OpFailure::Refused { .. }), "{failure}");
    assert_eq!(fixture.count(&store, name, "beta_notes"), 0);
    assert_eq!(fixture.count(&store, name, "alpha_widgets"), 0);
    assert_eq!(fixture.count(&store, name, OPLOG_TABLE), 0);
    assert_eq!(store.op_failures(name).expect("count"), 5);
    fixture.close(store);
}

#[test]
fn statements_an_op_may_not_run_are_refused() {
    let fixture = Fixture::new("refused-statements");
    let store = fixture.open();
    // DDL is refused at whichever of its authorizations SQLite asks
    // first, a schema-table write or the DDL action itself.
    for ddl in [
        "CREATE TABLE alpha_more (x INTEGER)",
        "CREATE TEMP TABLE alpha_scratch (x INTEGER)",
        "CREATE INDEX alpha_more ON alpha_widgets (id)",
        "CREATE TRIGGER alpha_more AFTER INSERT ON alpha_widgets BEGIN SELECT 1; END",
        "DROP TABLE alpha_widgets",
        "ALTER TABLE alpha_widgets ADD COLUMN x INTEGER",
    ] {
        for during_prepare in [false, true] {
            let (_, denial) = refusal(&fixture, &store, ddl, during_prepare);
            assert!(
                matches!(denial, Denial::Statement { .. }),
                "{ddl}: {denial:?}"
            );
        }
    }
    let statement = |statement| Denial::Statement { statement };
    let cases = [
        ("PRAGMA user_version = 7", statement("PRAGMA")),
        ("COMMIT", statement("transaction control")),
        ("SAVEPOINT inner_step", statement("SAVEPOINT")),
        ("ATTACH 'elsewhere.db' AS elsewhere", statement("ATTACH")),
        (
            "INSERT INTO alpha_widgets (label) VALUES (CURRENT_TIMESTAMP)",
            Denial::Nondeterministic {
                function: "current_timestamp".to_owned(),
            },
        ),
    ];
    for (sql, expected) in cases {
        assert_eq!(
            refusal(&fixture, &store, sql, false),
            (Step::Apply, expected),
            "{sql}"
        );
    }
    // SQLite checks a function's argument count before authorizing the
    // call, so each one is called with the first count it accepts.
    for function in NONDETERMINISTIC_FUNCTIONS {
        let refused = ["", "'now'", "'now', 'now'"]
            .into_iter()
            .find_map(|arguments| {
                let mut call = batch();
                call.push::<Alpha>(AlphaOp::RunStatement(RunStatement {
                    sql: format!("SELECT {function}({arguments})"),
                    during_prepare: false,
                }));
                match fixture.submit(&store, DatabaseName::Global, call) {
                    Err(StoreError::OpFailed {
                        source: OpFailure::Refused { step, denial },
                        ..
                    }) => Some((step, denial)),
                    _ => None,
                }
            });
        assert_eq!(
            refused,
            Some((
                Step::Apply,
                Denial::Nondeterministic {
                    function: (*function).to_owned()
                }
            )),
            "{function}"
        );
    }
    assert_eq!(
        refusal(
            &fixture,
            &store,
            "INSERT INTO alpha_widgets (label) VALUES ('in prepare') RETURNING id",
            true
        ),
        (
            Step::Prepare,
            Denial::WriteInPrepare {
                table: "alpha_widgets".to_owned()
            }
        )
    );
    assert_eq!(
        fixture.count(&store, DatabaseName::Global, "alpha_widgets"),
        0
    );
    assert_eq!(fixture.count(&store, DatabaseName::Global, OPLOG_TABLE), 0);
    // Reads are allowed in both steps.
    for during_prepare in [true, false] {
        let mut reads = batch();
        reads.push::<Alpha>(AlphaOp::RunStatement(RunStatement {
            sql: "SELECT count(*) FROM beta_notes".to_owned(),
            during_prepare,
        }));
        fixture
            .submit(&store, DatabaseName::Global, reads)
            .expect("a read is allowed");
    }
    fixture.close(store);
}

#[test]
fn ids_are_never_reused_even_after_the_highest_is_deleted() {
    let fixture = Fixture::new("ids");
    let store = fixture.open();
    let name = DatabaseName::Global;
    let mut three = batch();
    three
        .push::<Alpha>(create("one"))
        .push::<Alpha>(create("two"))
        .push::<Alpha>(create("three"));
    let committed = fixture.submit(&store, name, three).expect("created");
    let ids: Vec<u64> = (0..3).map(|index| widget_id(&committed, index)).collect();
    assert_eq!(ids, [1, 2, 3]);

    let highest = WidgetId::from_allocated(std::num::NonZeroU64::new(3).expect("3"));
    let mut delete = batch();
    delete.push::<Alpha>(AlphaOp::DeleteWidget(DeleteWidget { id: highest }));
    fixture.submit(&store, name, delete).expect("deleted");
    let mut again = batch();
    again.push::<Alpha>(create("four"));
    let committed = fixture.submit(&store, name, again).expect("created");
    assert_eq!(widget_id(&committed, 0), 4);

    // The high-water mark is in the database, so it survives a restart.
    fixture.close(store);
    let store = fixture.open();
    let mut after_restart = batch();
    after_restart.push::<Alpha>(create("five"));
    let committed = fixture
        .submit(&store, name, after_restart)
        .expect("created");
    assert_eq!(widget_id(&committed, 0), 5);
    fixture.close(store);
}

#[test]
fn concurrent_submissions_are_serialized_in_arrival_order_per_caller() {
    let fixture = Fixture::new("concurrent");
    let store = Arc::new(fixture.open());
    let callers = 6;
    let per_caller = 8;
    std::thread::scope(|scope| {
        for caller in 0..callers {
            let store = Arc::clone(&store);
            scope.spawn(move || {
                let runtime = runtime();
                for index in 0..per_caller {
                    let mut one = batch();
                    one.push::<Alpha>(create(&format!("{caller}-{index}")));
                    runtime
                        .block_on(store.submit(DatabaseName::Global, one))
                        .expect("committed");
                }
            });
        }
    });
    let labels = fixture.query(
        &store,
        DatabaseName::Global,
        "SELECT w.label FROM alpha_widgets w ORDER BY w.id",
        |row| row.get::<_, String>(0),
    );
    assert_eq!(labels.len(), callers * per_caller);
    for caller in 0..callers {
        let order: Vec<usize> = labels
            .iter()
            .filter_map(|label| {
                let (who, index) = label.split_once('-')?;
                (who == caller.to_string()).then(|| index.parse().expect("an index"))
            })
            .collect();
        assert_eq!(
            order,
            (0..per_caller).collect::<Vec<_>>(),
            "caller {caller}"
        );
    }
    let seqs = fixture.query(
        &store,
        DatabaseName::Global,
        "SELECT seq FROM oplog ORDER BY rowid",
        |row| row.get::<_, i64>(0),
    );
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]));
    let store = Arc::into_inner(store).expect("the last holder");
    fixture.close(store);
}

#[test]
fn a_writer_that_cannot_go_on_stops_and_is_reported() {
    let fixture = Fixture::new("writer-stops");
    let store = fixture.open();
    assert!(store.writers_alive().expect("alive"));
    store
        .state()
        .expect("open")
        .database(DatabaseName::Global)
        .stop_writes("a rollback failed in this test".to_owned());
    let mut stopped = batch();
    stopped.push::<Beta>(note("never"));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, stopped),
        Err(StoreError::WritesStopped { .. })
    ));
    let reported = fixture
        .runtime
        .block_on(store.stopped_writer())
        .expect("reported");
    assert_eq!(
        reported,
        WriterStopped {
            database: DatabaseName::Global,
            reason: "a rollback failed in this test".to_owned(),
        }
    );
    assert!(!store.writers_alive().expect("probe"));
    let mut later = batch();
    later.push::<Beta>(note("later"));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, later),
        Err(StoreError::WriterStopped { .. })
    ));
    // The other database's writer keeps serving.
    let mut queued = batch();
    queued.push::<Beta>(BetaOp::QueueNote(Note {
        text: "still served".to_owned(),
    }));
    fixture
        .submit(&store, DatabaseName::Queue, queued)
        .expect("the queue writer serves");
    fixture.crash(store);
}

fn open_error(fixture: &Fixture, registry: Arc<Registry>) -> StoreError {
    match fixture.open_with(registry) {
        Ok(_) => panic!("the store opened"),
        Err(error) => error,
    }
}

#[test]
fn an_oplog_holding_an_op_the_registry_does_not_know_refuses_to_open() {
    let fixture = Fixture::new("unknown-op");
    let store = fixture.open();
    let mut global = batch();
    global.push::<Beta>(note("global"));
    fixture
        .submit(&store, DatabaseName::Global, global)
        .expect("committed");
    let mut queued = batch();
    queued.push::<Beta>(BetaOp::QueueNote(Note {
        text: "queued".to_owned(),
    }));
    fixture
        .submit(&store, DatabaseName::Queue, queued)
        .expect("committed");
    fixture.close(store);
    let before = snapshot(&fixture.data());
    let beta = FamilyId::TEST_BETA.code();

    let only_alpha = Arc::new(
        Registry::builder()
            .family::<Alpha>()
            .build()
            .expect("registry"),
    );
    let error = open_error(&fixture, only_alpha);
    assert!(
        matches!(&error, StoreError::UnknownOp { database, family, variant: 1, version: 1 }
            if database.ends_with(DatabaseName::Global.relative_path()) && *family == beta),
        "{error}"
    );
    let message = error.to_string();
    assert!(
        message.contains("global.db") && message.contains("test-beta"),
        "{message}"
    );

    let without_queue_note = || {
        Arc::new(
            Registry::builder()
                .family::<KeyringFamily>()
                .family::<Alpha>()
                .family::<Shaped<BETA_WITHOUT_QUEUE_NOTE>>()
                .family::<Gamma>()
                .build()
                .expect("registry"),
        )
    };
    // `global.db` records every op kind an earlier build could emit.
    let error = open_error(&fixture, without_queue_note());
    assert!(
        matches!(&error, StoreError::UnknownOp { database, family, variant: 2, version: 1 }
            if database.ends_with(DatabaseName::Global.relative_path()) && *family == beta),
        "{error}"
    );
    assert_eq!(snapshot(&fixture.data()), before, "a refused open wrote");

    // Without that record (a store older than it), the `oplog` of each
    // database is still read.
    let store = fixture.open();
    let state = Arc::clone(store.state().expect("open"));
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            state.global.write(on_pool, |transaction| {
                transaction
                    .execute("DELETE FROM store_op_kinds", [])
                    .map(drop)
                    .map_err(StoreError::sql(state.global.path()))
            })
        }))
        .expect("record removed");
    fixture.close(store);
    let error = open_error(&fixture, without_queue_note());
    assert!(
        matches!(&error, StoreError::UnknownOp { database, family, variant: 2, version: 1 }
            if database.ends_with(DatabaseName::Queue.relative_path()) && *family == beta),
        "{error}"
    );
    let store = fixture.open();
    fixture.close(store);
}

#[test]
fn an_op_kind_only_an_account_database_holds_refuses_the_store_before_any_account_opens() {
    let fixture = Fixture::new("downgrade");
    let store = fixture.open();
    let account = AccountId::from_allocated(std::num::NonZeroU64::MIN);
    let mut keys = batch();
    keys.push::<KeyringFamily>(store.new_account_keys(account).expect("keys"));
    fixture
        .submit(&store, DatabaseName::Global, keys)
        .expect("account keys");
    let mut kept = batch();
    kept.push::<Beta>(BetaOp::KeepNote(Note {
        text: "only in the account".to_owned(),
    }));
    fixture
        .submit(&store, DatabaseName::Account(account), kept)
        .expect("kept");
    fixture.close(store);
    let before = snapshot(&fixture.data());
    let downgraded = Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Alpha>()
            .family::<Shaped<BETA_WITHOUT_ACCOUNT_NOTE>>()
            .family::<Gamma>()
            .build()
            .expect("registry"),
    );
    let error = open_error(&fixture, downgraded);
    assert!(
        matches!(&error, StoreError::UnknownOp { database, family, variant: 3, version: 1 }
            if database.ends_with(DatabaseName::Global.relative_path())
                && *family == FamilyId::TEST_BETA.code()),
        "{error}"
    );
    assert_eq!(snapshot(&fixture.data()), before, "a refused open wrote");
}

#[test]
fn an_origin_or_principal_this_build_does_not_decode_refuses_to_open() {
    // A principal is stored as its kind code, then its value.
    for (what, value, unknown_code) in [("origin", "200", 200), ("principal", "x'0900'", 9)] {
        let fixture = Fixture::new(&format!("unknown-{what}"));
        let store = fixture.open();
        let mut written = batch();
        written.push::<Alpha>(create("by a later build"));
        fixture
            .submit(&store, DatabaseName::Global, written)
            .expect("committed");
        let state = Arc::clone(store.state().expect("open"));
        let sql = format!("UPDATE oplog SET {what} = {value}");
        fixture
            .runtime
            .block_on(store.pool.run(move |on_pool| {
                state.global.write(on_pool, |transaction| {
                    transaction
                        .execute(&sql, [])
                        .map(drop)
                        .map_err(StoreError::sql(state.global.path()))
                })
            }))
            .expect("rewritten as a later build would");
        fixture.close(store);
        let error = open_error(&fixture, test_registry());
        assert!(
            matches!(&error, StoreError::UnknownActor { what: found, code, database }
                if *found == what
                    && *code == unknown_code
                    && database.ends_with(DatabaseName::Global.relative_path())),
            "{error}"
        );
    }
}

#[test]
fn a_store_written_at_version_1_opens_under_a_build_emitting_version_2() {
    let fixture = Fixture::new("upgrade");
    let store = fixture.open();
    let mut written = batch();
    written.push::<Beta>(note("at version 1"));
    fixture
        .submit(&store, DatabaseName::Global, written)
        .expect("committed");
    fixture.close(store);
    let upgraded = Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Alpha>()
            .family::<Shaped<BETA_UPGRADED_TO_VERSION_2>>()
            .family::<Gamma>()
            .family::<Zeta>()
            .build()
            .expect("registry"),
    );
    let store = fixture.open_with(upgraded).expect("an upgrade opens");
    assert_eq!(fixture.count(&store, DatabaseName::Global, "beta_notes"), 1);
    fixture.close(store);
}

#[test]
fn an_op_of_a_newer_version_than_this_build_emits_refuses_to_open() {
    let fixture = Fixture::new("newer-op");
    let newer = Arc::new(
        Registry::builder()
            .family::<Shaped<BETA_EMITTING_VERSION_2>>()
            .build()
            .expect("registry"),
    );
    let store = fixture.open_with(newer).expect("opened");
    let mut written = batch();
    written.push::<Shaped<BETA_EMITTING_VERSION_2>>(1);
    fixture
        .submit(&store, DatabaseName::Global, written)
        .expect("committed");
    fixture.close(store);
    let error = open_error(&fixture, test_registry());
    assert!(
        matches!(
            &error,
            StoreError::UnknownOp {
                variant: 1,
                version: 2,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn a_schema_may_create_only_the_tables_its_family_owns() {
    let fixture = Fixture::new("schema");
    let foreign = Arc::new(
        Registry::builder()
            .family::<Alpha>()
            .family::<Shaped<SCHEMA_CREATING_A_FOREIGN_TABLE>>()
            .build()
            .expect("registry"),
    );
    let error = open_error(&fixture, foreign);
    assert!(
        matches!(&error, StoreError::TableSchema {
            table: "beta_notes",
            source,
            ..
        } if matches!(source.as_ref(), TxError::Refused(Denial::ForeignTable { table }) if table == "beta_spare")),
        "{error}"
    );
    let nothing = Arc::new(
        Registry::builder()
            .family::<Shaped<SCHEMA_CREATING_NOTHING>>()
            .build()
            .expect("registry"),
    );
    assert!(matches!(
        open_error(&fixture, nothing),
        StoreError::TableNotCreated {
            table: "beta_notes",
            ..
        }
    ));
    // What `apply` would run past the authorizer: a default or a generated
    // column calling a banned function, a foreign key whose actions write
    // another family's table.
    let refusals: [(Arc<Registry>, Denial); 3] = [
        (
            Arc::new(
                Registry::builder()
                    .family::<Shaped<SCHEMA_WITH_A_RANDOM_DEFAULT>>()
                    .build()
                    .expect("registry"),
            ),
            Denial::Nondeterministic {
                function: "random".to_owned(),
            },
        ),
        (
            Arc::new(
                Registry::builder()
                    .family::<Shaped<SCHEMA_WITH_A_DATED_GENERATED_COLUMN>>()
                    .build()
                    .expect("registry"),
            ),
            Denial::Nondeterministic {
                function: "date".to_owned(),
            },
        ),
        (
            Arc::new(
                Registry::builder()
                    .family::<Alpha>()
                    .family::<Shaped<SCHEMA_CASCADING_INTO_A_FOREIGN_TABLE>>()
                    .build()
                    .expect("registry"),
            ),
            Denial::ForeignTable {
                table: "alpha_widgets".to_owned(),
            },
        ),
    ];
    for (registry, expected) in refusals {
        let error = open_error(&fixture, registry);
        assert!(
            matches!(&error, StoreError::TableSchema { table: "beta_notes", source, .. }
                if matches!(source.as_ref(), TxError::Refused(denial) if *denial == expected)),
            "{error}"
        );
    }
    // SQLite names are case-insensitive: another case is the same table.
    assert!(matches!(
        Registry::builder()
            .family::<Alpha>()
            .family::<Shaped<SCHEMA_OF_ANOTHER_CASE>>()
            .build(),
        Err(RegistryError::TableOwnedTwice { .. })
    ));
    // A store opened without families has no family table, and gets them
    // when a registry with families opens it.
    let store = fixture.open_with(empty_registry()).expect("opened");
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(
        fixture.count(&store, DatabaseName::Global, "alpha_widgets"),
        0
    );
    fixture.close(store);
}

#[test]
fn a_batch_whose_future_is_dropped_after_its_first_poll_still_commits() {
    let fixture = Fixture::new("dropped-future");
    let store = fixture.open();
    let mut dropped = batch();
    dropped.push::<Alpha>(create("dropped"));
    {
        let _context = fixture.runtime.enter();
        let mut future = Box::pin(store.submit(DatabaseName::Global, dropped));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = future.as_mut().poll(&mut context);
    }
    let mut awaited = batch();
    awaited.push::<Alpha>(create("awaited"));
    fixture
        .submit(&store, DatabaseName::Global, awaited)
        .expect("committed");
    let labels = fixture.query(
        &store,
        DatabaseName::Global,
        "SELECT label FROM alpha_widgets ORDER BY id",
        |row| row.get::<_, String>(0),
    );
    assert_eq!(labels, ["dropped", "awaited"]);
    fixture.close(store);
}

#[test]
#[expect(
    clippy::await_holding_lock,
    reason = "holding the write connection is how the test keeps the writer busy"
)]
fn a_full_queue_makes_submitters_wait_without_failing_or_growing() {
    let fixture = Fixture::new("bounded");
    let store = Arc::new(fixture.open());
    let depth = usize::try_from(STORE_SUBMISSION_CHANNEL_DEPTH).expect("a small depth");
    let state = Arc::clone(store.state().expect("open"));
    let global = state.open_database(DatabaseName::Global).expect("open");
    fixture.runtime.block_on(async {
        // The writer blocks on its connection with one submission taken,
        // so the queue fills behind it.
        let held = lock_mutex(&global.writer);
        let submitters: Vec<_> = (0..depth + 2)
            .map(|index| {
                let store = Arc::clone(&store);
                let mut queued = batch();
                queued.push::<Alpha>(create(&format!("queued {index}")));
                tokio::spawn(async move { store.submit(DatabaseName::Global, queued).await })
            })
            .collect();
        let mut settled = false;
        for _ in 0..10_000 {
            tokio::task::yield_now().await;
            if global.queue.queued() == depth && global.queue.slots.available_permits() == 0 {
                settled = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            settled,
            "the queue holds {} submissions",
            global.queue.queued()
        );
        // The writer may take its first one only now, and leave a place for a moment.
        for _ in 0..100 {
            tokio::task::yield_now().await;
            let queued = global.queue.queued();
            assert!(queued <= depth, "the queue grew past its depth: {queued}");
        }
        assert!(
            submitters.iter().all(|submitter| !submitter.is_finished()),
            "a submitter of a full queue waits; it does not fail"
        );
        drop(held);
        for submitter in submitters {
            submitter
                .await
                .expect("joined")
                .expect("committed once the writer frees");
        }
    });
    drop(global);
    drop(state);
    assert_eq!(
        fixture.count(&store, DatabaseName::Global, "alpha_widgets"),
        i64::try_from(depth + 2).expect("a small count")
    );
    let store = Arc::into_inner(store).expect("the last handle");
    fixture.close(store);
}

#[test]
fn a_submission_racing_a_close_is_refused_and_the_queue_goes_idle() {
    let runtime = runtime();
    let database = std::path::Path::new("/nonexistent/global.db");
    let queue = WriterQueue::new();
    let submission = |slot| {
        let (reply, outcome) = tokio::sync::oneshot::channel();
        (
            Submission {
                batch: batch(),
                reply,
                slot,
            },
            outcome,
        )
    };
    // A submitter holding its slot when the queue closes is refused, not
    // queued behind the close where nothing would ever answer it.
    let slot = runtime.block_on(queue.slot(database)).expect("a slot");
    let (late, _outcome) = submission(slot);
    queue.close(database);
    assert!(matches!(
        queue.enqueue(late, database),
        Err(StoreError::Closed)
    ));
    assert!(queue.idle());

    // A submission queued whose step was never scheduled (the pool refused
    // it): stopping the writer answers it and leaves the queue idle, so an
    // idle close can take the database.
    let queue = WriterQueue::new();
    let slot = runtime.block_on(queue.slot(database)).expect("a slot");
    let (queued, outcome) = submission(slot);
    assert!(queue.enqueue(queued, database).expect("queued"));
    assert!(!queue.idle());
    queue.stop_after_death("the pool refused the step".to_owned(), database);
    assert!(queue.idle());
    assert!(matches!(
        runtime.block_on(outcome).expect("answered"),
        Err(StoreError::WriterStopped { .. })
    ));
}

#[test]
fn an_actor_past_the_text_cap_is_refused() {
    let fixture = Fixture::new("actor-cap");
    let store = fixture.open();
    let mut actor = actor();
    actor.client = Some("c".repeat(tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES + 1));
    let mut long = Batch::new(actor, Origin::System, AT_UNIX_MS);
    long.push::<Alpha>(create("too long"));
    assert!(matches!(
        fixture.submit(&store, DatabaseName::Global, long),
        Err(StoreError::ActorTextTooLong)
    ));
    assert_eq!(fixture.count(&store, DatabaseName::Global, OPLOG_TABLE), 0);
    fixture.close(store);
}

#[test]
fn a_negative_oplog_high_water_mark_is_an_error_not_a_restart() {
    let fixture = Fixture::new("negative-seq");
    let store = fixture.open();
    let mut first = batch();
    first.push::<Alpha>(create("first"));
    fixture
        .submit(&store, DatabaseName::Global, first)
        .expect("committed");
    let state = Arc::clone(store.state().expect("open"));
    fixture
        .runtime
        .block_on(store.pool.run(move |on_pool| {
            state.global.write(on_pool, |transaction| {
                transaction
                    .execute(
                        "UPDATE sqlite_sequence SET seq = -5 WHERE name = 'oplog'",
                        [],
                    )
                    .map(drop)
                    .map_err(StoreError::sql(state.global.path()))
            })
        }))
        .expect("damaged");
    let mut second = batch();
    second.push::<Alpha>(create("second"));
    let refused = fixture.submit(&store, DatabaseName::Global, second);
    assert!(
        matches!(&refused, Err(StoreError::Vfs { .. })),
        "{:?}",
        refused.as_ref().err()
    );
    assert_eq!(fixture.count(&store, DatabaseName::Global, OPLOG_TABLE), 1);
    fixture.close(store);
}

#[test]
fn allocate_refuses_a_foreign_table_or_one_without_autoincrement_and_moves_no_sequence() {
    fn sequences(fixture: &Fixture, store: &Store) -> Vec<(String, i64)> {
        fixture.query(
            store,
            DatabaseName::Global,
            "SELECT name, seq FROM sqlite_sequence ORDER BY name",
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }
    fn refusal<F: OpFamily<Op = u16>>(name: &str) -> TxError {
        let fixture = Fixture::new(name);
        let store = fixture
            .open_with(Arc::new(
                Registry::builder()
                    .family::<Alpha>()
                    .family::<F>()
                    .build()
                    .expect("registry"),
            ))
            .expect("opened");
        let mut widget = batch();
        widget.push::<Alpha>(create("allocated"));
        fixture
            .submit(&store, DatabaseName::Global, widget)
            .expect("committed");
        let before = sequences(&fixture, &store);
        assert_eq!(
            before.len(),
            2,
            "alpha_widgets and oplog have a sequence row"
        );
        let mut counting = batch();
        counting.push::<F>(1);
        let error = match fixture.submit(&store, DatabaseName::Global, counting) {
            Err(StoreError::OpFailed {
                source: OpFailure::Prepare(error),
                ..
            }) => match *error
                .downcast::<TestFamilyError>()
                .expect("a test family error")
            {
                TestFamilyError::Tx(error) => error,
                other => panic!("{other}"),
            },
            Err(other) => panic!("{other}"),
            Ok(_) => panic!("allocated"),
        };
        assert_eq!(sequences(&fixture, &store), before, "a sequence moved");
        fixture.close(store);
        error
    }
    assert!(matches!(
        refusal::<Allocating<ALLOCATING_FROM_A_FOREIGN_TABLE>>("allocate-foreign"),
        TxError::Refused(Denial::ForeignTable { table }) if table == "alpha_widgets"
    ));
    for refused in [
        refusal::<Allocating<ALLOCATING_WITHOUT_AUTOINCREMENT>>("allocate-plain"),
        refusal::<Allocating<ALLOCATING_WITH_THE_WORD_ONLY_IN_TEXT>>("allocate-text"),
    ] {
        assert!(
            matches!(&refused, TxError::NotAllocating { table } if table == "beta_counters"),
            "{refused}"
        );
    }
}

/// The answers of a probe of every open database.
fn probe_all(fixture: &Fixture, store: &Store) -> Vec<(DatabaseName, Result<(), StoreError>)> {
    let probes = store.probe_writers().expect("open");
    fixture.runtime.block_on(async {
        let mut answers = Vec::new();
        for probe in probes {
            answers.push((probe.database, probe.answered().await));
        }
        answers
    })
}

#[test]
fn a_probe_goes_through_every_open_writer_and_commits_nothing() {
    let fixture = Fixture::new("probe");
    let store = fixture.open();
    let changes = |name| {
        fixture.query(&store, name, "PRAGMA data_version", |row| {
            row.get::<_, i64>(0)
        })[0]
    };
    let before: Vec<i64> = DatabaseName::SERVER.map(changes).to_vec();
    let answers = probe_all(&fixture, &store);
    let probed: Vec<DatabaseName> = answers.iter().map(|(name, _)| *name).collect();
    assert_eq!(probed, store.open_databases().expect("open"));
    for (name, answer) in answers {
        answer.unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    let after: Vec<i64> = DatabaseName::SERVER.map(changes).to_vec();
    assert_eq!(before, after, "a probe commits nothing");
    fixture.close(store);
}

#[test]
fn a_held_writer_does_not_answer_a_probe_while_the_others_do() {
    let fixture = Fixture::new("probe-held");
    let store = fixture.open();
    let state = Arc::clone(store.state().expect("open"));
    let held = lock_mutex(&state.global.writer);
    // Behind the held writer, abandoned probes do not pile up.
    for _ in 0..3 {
        drop(store.probe_writers().expect("open"));
    }
    let mut probes = store.probe_writers().expect("open");
    let queue = probes.pop().expect("queue.db");
    let mut global = probes.pop().expect("global.db");
    assert_eq!(
        (global.database, queue.database),
        (DatabaseName::Global, DatabaseName::Queue)
    );
    fixture
        .runtime
        .block_on(queue.answered())
        .expect("the free writer answers");
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(matches!(
        global.answer.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    drop(held);
    fixture
        .runtime
        .block_on(global.answered())
        .expect("the writer answers once it is free");
    drop(state);
    fixture.close(store);
}

#[test]
fn a_probe_of_a_dead_writer_fails_and_one_of_a_closed_writer_does_not() {
    let runtime = runtime();
    let database = std::path::Path::new("/nonexistent/global.db");
    let answer_after = |stop: &dyn Fn(&WriterQueue)| {
        let waiting = WriterQueue::new();
        let (reply, waited) = tokio::sync::oneshot::channel();
        assert!(waiting.enqueue_probe(reply, database), "a step is due");
        assert!(!waiting.idle());
        stop(&waiting);
        assert!(waiting.idle());
        let (reply, late) = tokio::sync::oneshot::channel();
        assert!(!waiting.enqueue_probe(reply, database), "nothing to run");
        [waited, late].map(|answer| runtime.block_on(answer).expect("answered"))
    };
    for answer in answer_after(&|queue| queue.close(database)) {
        assert!(answer.is_ok(), "{answer:?}");
    }
    for answer in answer_after(&|queue| queue.stop_after_death("gone".to_owned(), database)) {
        assert!(
            matches!(answer, Err(StoreError::WriterStopped { .. })),
            "{answer:?}"
        );
    }
}

#[test]
fn the_key_of_a_url_is_of_its_scope_and_of_its_generation() {
    let fixture = Fixture::new("url-key");
    let store = fixture.open();
    let first = store.newest_server_dek_generation().expect("one");
    let sign = |generation, scope: &[u8]| {
        store
            .url_key(generation, scope)
            .map(|key| key.sign(b"what it names"))
    };
    let signed = sign(first, b"content").expect("live");
    assert_eq!(sign(first, b"content").expect("live"), signed);
    assert_ne!(sign(first, b"unsubscribe").expect("live"), signed);
    let unknown = KeyGeneration::new(first.get() + 1).expect("small");
    assert!(matches!(sign(unknown, b"content"), Err(StoreError::Key(_))));
    fixture.close(store);
}

#[test]
fn the_log_pseudonym_key_changes_with_the_day() {
    let fixture = Fixture::new("log-pseudonym");
    let store = fixture.open();
    let sign = |day| {
        store
            .log_pseudonym_key(day)
            .expect("a server DEK")
            .sign(b"192.0.2.10")
    };
    assert_eq!(sign(20_000), sign(20_000));
    assert_ne!(sign(20_000), sign(20_001));
    fixture.close(store);
}

#[test]
fn the_greylist_key_is_the_same_at_each_start_and_that_of_nothing_else() {
    let fixture = Fixture::new("greylist-key");
    let store = fixture.open();
    let sign = |store: &Store| {
        let hasher = store.greylist_hasher().expect("a server DEK");
        hasher.newest(b"192.0.2.10").1
    };
    let first = sign(&store);
    let pseudonym = store.log_pseudonym_key(0).expect("a server DEK");
    assert_ne!(pseudonym.sign(b"192.0.2.10"), first);
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(sign(&store), first);
    fixture.close(store);
}

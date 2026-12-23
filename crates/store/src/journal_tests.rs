//! Tests of the journal class: group commits paced by the clock's
//! monotonic reading, rows confined to their table and kept out of the op
//! log, and the registry rules that keep replay away from journal rows.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_types::family::FamilyId;
use tabellarius_types::limits::{DELIVERY_HISTORY_RETENTION, JOURNAL_PENDING_ROWS_MAX};

use crate::account_tests::{Fixture, account, batch};
use crate::journal::JOURNAL_COMMIT_INTERVAL;
use crate::ops::{
    CodecError, DatabaseKind, JournalTable, OpFamily, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
use crate::registry::{OPLOG_TABLE, Registry, RegistryError};
use crate::test_families::{
    ALPHA_WIDGETS, Alpha, RecordDelivery, TestFamilyError, ZETA_ATTEMPTS, ZETA_DELIVERIES,
    ZETA_SIGN_INS, Zeta, ZetaOp,
};
use crate::test_support::{Scratch, master_keys, runtime, system_clock};
use crate::tx::{Denial, JournalTx, Tx};
use crate::writer::{OpFailure, Step};
use crate::{ACCOUNT_IDLE_CLOSE, DatabaseName, JournalFailures, JournalRows, Store, StoreError};

const AT: i64 = 1_796_515_200_000;

fn attempts(fixture: &Fixture, store: &Store) -> i64 {
    fixture.count(
        store,
        DatabaseName::Global,
        "SELECT count(*) FROM zeta_attempts",
    )
}

fn logged(fixture: &Fixture, store: &Store) -> i64 {
    fixture.count(
        store,
        DatabaseName::Global,
        &format!("SELECT count(*) FROM {OPLOG_TABLE}"),
    )
}

fn journal(fixture: &Fixture, store: &Store, rows: JournalRows) -> Result<(), StoreError> {
    fixture
        .runtime
        .block_on(store.journal(DatabaseName::Global, rows))
}

fn global_journal(store: &Store) -> (u64, usize) {
    let state = store.state().expect("open");
    let journal = &state.database(DatabaseName::Global).journal;
    (journal.commits(), journal.waiting())
}

#[test]
fn journal_rows_commit_together_once_an_interval_passed_and_never_reach_the_oplog() {
    let fixture = Fixture::new("journal-group");
    let store = fixture.open();
    let mut recorded = batch();
    recorded.push::<Zeta>(ZetaOp::RecordDelivery(RecordDelivery {
        recipient: "user01@example.com".to_owned(),
        at_unix_ms: AT,
    }));
    fixture
        .runtime
        .block_on(store.submit(DatabaseName::Global, recorded))
        .expect("recorded");
    let ops = logged(&fixture, &store);

    journal(&fixture, &store, Zeta::attempt("user01@example.com", AT)).expect("buffered");
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL / 2);
    journal(&fixture, &store, Zeta::attempt("user02@example.com", AT)).expect("buffered");
    assert_eq!(attempts(&fixture, &store), 0);
    assert_eq!(global_journal(&store), (0, 2));

    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL / 2);
    journal(&fixture, &store, Zeta::attempt("user03@example.com", AT)).expect("committed");
    assert_eq!(attempts(&fixture, &store), 3);
    assert_eq!(global_journal(&store), (1, 0));

    journal(&fixture, &store, Zeta::attempt("user04@example.com", AT)).expect("buffered");
    assert_eq!(attempts(&fixture, &store), 3);
    assert_eq!(global_journal(&store), (1, 1));
    assert_eq!(logged(&fixture, &store), ops);
    assert_eq!(
        store.journal_failures(DatabaseName::Global).expect("open"),
        JournalFailures::default()
    );
    fixture.close(store);
}

#[test]
fn a_wall_clock_jump_does_not_pace_the_group_commit() {
    let fixture = Fixture::new("journal-wall");
    let store = fixture.open();
    fixture
        .clock
        .advance(i64::try_from(JOURNAL_COMMIT_INTERVAL.as_millis()).expect("ms") * 60);
    journal(&fixture, &store, Zeta::attempt("user01@example.com", AT)).expect("buffered");
    assert_eq!(global_journal(&store), (0, 1));
    fixture.close(store);
}

#[test]
fn the_maintenance_tick_commits_due_rows_and_closing_commits_the_rest() {
    let fixture = Fixture::new("journal-tick");
    let store = fixture.open();
    journal(&fixture, &store, Zeta::attempt("user01@example.com", AT)).expect("buffered");
    fixture
        .runtime
        .block_on(store.commit_due_journals())
        .expect("nothing due");
    assert_eq!(global_journal(&store), (0, 1));
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    fixture
        .runtime
        .block_on(store.commit_due_journals())
        .expect("committed");
    assert_eq!(global_journal(&store), (1, 0));
    assert_eq!(attempts(&fixture, &store), 1);

    journal(&fixture, &store, Zeta::attempt("user02@example.com", AT)).expect("buffered");
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(attempts(&fixture, &store), 2);
    fixture.close(store);
}

#[test]
fn rows_for_a_table_that_is_not_a_journal_table_of_their_family_are_refused() {
    let fixture = Fixture::new("journal-unregistered");
    let store = fixture.open();
    let into_deliveries = JournalRows::new::<Zeta>(ZETA_DELIVERIES, |_tx: &JournalTx<'_>| Ok(()));
    assert!(matches!(
        journal(&fixture, &store, into_deliveries),
        Err(StoreError::JournalTableNotRegistered { table, .. }) if table == ZETA_DELIVERIES
    ));
    let in_the_queue = fixture
        .runtime
        .block_on(store.journal(DatabaseName::Queue, Zeta::attempt("user01@example.com", AT)));
    assert!(matches!(
        in_the_queue,
        Err(StoreError::JournalTableNotRegistered {
            database: DatabaseName::Queue,
            ..
        })
    ));
    let as_peeking = JournalRows::new::<Peeking<WITHOUT_REFERENCE>>(ZETA_ATTEMPTS, |_tx| Ok(()));
    assert!(matches!(
        journal(&fixture, &store, as_peeking),
        Err(StoreError::JournalTableNotRegistered { .. })
    ));
    let as_impostor = JournalRows::new::<Impostor>(ZETA_ATTEMPTS, |_tx| Ok(()));
    assert!(matches!(
        journal(&fixture, &store, as_impostor),
        Err(StoreError::JournalTableNotRegistered { family, .. }) if family == Zeta::ID
    ));
    let unknown = account(11);
    let before_opening = fixture.runtime.block_on(store.journal(
        DatabaseName::Account(unknown),
        Zeta::attempt("user01@example.com", AT),
    ));
    assert!(
        matches!(
            before_opening,
            Err(StoreError::JournalTableNotRegistered { .. })
        ),
        "checked before the account database opens: {before_opening:?}"
    );
    assert_eq!(global_journal(&store), (0, 0));
    fixture.close(store);
}

/// A family carrying the test family Zeta's id, under another Rust type.
struct Impostor;

impl OpFamily for Impostor {
    const ID: FamilyId = FamilyId::TEST_ZETA;
    const VARIANTS: &'static [Variant] = &[];
    const TABLES: &'static [Table] = &[];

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
        Vec::new()
    }
}

#[test]
fn a_journal_row_may_count_and_prune_its_own_table() {
    let fixture = Fixture::new("journal-own");
    let store = fixture.open();
    let day = i64::try_from(Duration::from_secs(24 * 60 * 60).as_millis()).expect("ms");
    let ages = [40 * day, 31 * day, day, 0];
    for (index, age) in ages.iter().enumerate() {
        journal(
            &fixture,
            &store,
            Zeta::attempt(&format!("user{index:02}@example.com"), AT - age),
        )
        .expect("buffered");
    }
    let counting = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |tx: &JournalTx<'_>| {
        let before = tx
            .query_optional("SELECT count(*) FROM zeta_attempts", (), |row| {
                row.get::<_, i64>(0)
            })?
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO zeta_attempts (recipient, at) VALUES (?1, ?2)",
            (format!("counted {before}"), AT),
        )?;
        Ok(())
    });
    journal(&fixture, &store, counting).expect("buffered");
    let retention = i64::try_from(DELIVERY_HISTORY_RETENTION.as_millis()).expect("ms");
    let cutoff = AT - retention;
    journal(&fixture, &store, Zeta::prune_attempts(cutoff)).expect("buffered");
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    fixture
        .runtime
        .block_on(store.commit_due_journals())
        .expect("committed");
    assert_eq!(
        store.journal_failures(DatabaseName::Global).expect("open"),
        JournalFailures::default()
    );
    let kept: Vec<(String, i64)> = fixture
        .runtime
        .block_on(store.read(DatabaseName::Global, |connection| {
            connection
                .prepare("SELECT recipient, at FROM zeta_attempts ORDER BY rowid")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        }))
        .expect("read");
    let survivors: Vec<i64> = ages
        .iter()
        .map(|age| AT - age)
        .filter(|at| *at >= cutoff)
        .collect();
    let counted = format!("counted {}", ages.len());
    let kept_times: Vec<i64> = kept
        .iter()
        .filter(|(recipient, _)| *recipient != counted)
        .map(|(_, at)| *at)
        .collect();
    assert_eq!(kept_times, survivors);
    assert!(kept.contains(&(counted, AT)), "{kept:?}");
    fixture.close(store);
}

#[test]
fn an_account_journal_commits_at_idle_close_and_its_failures_outlive_the_database() {
    let fixture = Fixture::new("journal-account");
    let store = fixture.open();
    let id = account(9);
    let name = DatabaseName::Account(id);
    fixture.create_account(&store, id);
    let sign_in = |at| Zeta::sign_in("192.0.2.10", at);
    fixture
        .runtime
        .block_on(store.journal(name, sign_in(AT)))
        .expect("buffered");
    let panicking = JournalRows::new::<Zeta>(ZETA_SIGN_INS, |_tx: &JournalTx<'_>| {
        panic!("a sign-in write panics")
    });
    fixture
        .runtime
        .block_on(store.journal(name, panicking))
        .expect("buffered");
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    fixture
        .runtime
        .block_on(store.journal(name, sign_in(AT + 1)))
        .expect("committed");
    fixture
        .runtime
        .block_on(store.journal(name, sign_in(AT + 2)))
        .expect("buffered");

    store.wait_released(id);
    fixture.clock.elapse(ACCOUNT_IDLE_CLOSE);
    let closed = fixture
        .runtime
        .block_on(store.close_idle_accounts())
        .expect("closed");
    assert_eq!(closed.closed, [id]);
    assert_eq!(store.open_accounts().expect("open"), []);
    let failures = store.journal_failures(name).expect("kept by the store");
    assert_eq!(failures.count, 1);
    assert!(failures.last.is_some());
    assert_eq!(
        fixture.count(&store, name, "SELECT count(*) FROM zeta_sign_ins"),
        3
    );
    fixture.close(store);
}

#[test]
fn a_failed_group_commit_is_returned_and_counts_every_waiting_write() {
    let fixture = Fixture::new("journal-group-fails");
    let store = fixture.open();
    for index in 0..2 {
        journal(
            &fixture,
            &store,
            Zeta::attempt(&format!("user{index:02}@example.com"), AT),
        )
        .expect("buffered");
    }
    store
        .state()
        .expect("open")
        .database(DatabaseName::Global)
        .stop_writes("a test stops the writes".to_owned());
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    let failed = journal(&fixture, &store, Zeta::attempt("user02@example.com", AT));
    assert!(
        matches!(failed, Err(StoreError::WritesStopped { .. })),
        "{failed:?}"
    );
    let failures = store.journal_failures(DatabaseName::Global).expect("open");
    assert_eq!(failures.count, 3);
    assert!(
        failures
            .last
            .as_deref()
            .is_some_and(|last| last.contains("group commit")),
        "{failures:?}"
    );

    journal(&fixture, &store, Zeta::attempt("user03@example.com", AT)).expect("buffered");
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    let tick = fixture.runtime.block_on(store.commit_due_journals());
    assert!(
        matches!(&tick, Err(StoreError::JournalCommitsFailed { failed })
            if failed.len() == 1 && failed[0].0 == DatabaseName::Global),
        "{tick:?}"
    );
    journal(&fixture, &store, Zeta::attempt("user04@example.com", AT)).expect("buffered");
    let reserved = store
        .page_key_state(DatabaseName::Global)
        .expect("open")
        .seals_reserved;
    let closed = fixture.runtime.block_on(store.close());
    assert!(
        matches!(closed, Err(StoreError::WritesStopped { .. })),
        "the closing journal commit fails: {closed:?}"
    );
    let wal = fixture.data().join("global.db-wal");
    assert!(
        std::fs::metadata(&wal).map_or(true, |metadata| metadata.len() == 0),
        "the close still checkpoints"
    );
    let store = fixture.open();
    let made = store
        .page_key_state(DatabaseName::Global)
        .expect("open")
        .seals_made;
    for (generation, count) in made {
        assert!(
            count < reserved[&generation],
            "the close still saves the exact seal count: {count} after {reserved:?}"
        );
    }
    assert_eq!(attempts(&fixture, &store), 0);
    fixture.close(store);
}

const JOURNALING_ROWS: &str = "journaling_rows";

const NAMED_OPLOG: usize = 0;
const NAMED_OPLOG_IN_ANOTHER_CASE: usize = 1;
const NAMED_AFTER_A_TABLE_OF_ANOTHER_FAMILY: usize = 2;
const NAMED_AFTER_ITS_OWN_TABLE: usize = 3;

const JOURNAL_NAMES: [&str; 4] = [OPLOG_TABLE, "OpLog", ALPHA_WIDGETS, JOURNALING_ROWS];

const JOURNALS: [&[JournalTable]; 4] = [
    &[journal_named(JOURNAL_NAMES[NAMED_OPLOG])],
    &[journal_named(JOURNAL_NAMES[NAMED_OPLOG_IN_ANOTHER_CASE])],
    &[journal_named(
        JOURNAL_NAMES[NAMED_AFTER_A_TABLE_OF_ANOTHER_FAMILY],
    )],
    &[journal_named(JOURNAL_NAMES[NAMED_AFTER_ITS_OWN_TABLE])],
];

const fn journal_named(name: &'static str) -> JournalTable {
    JournalTable {
        name,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE unused (id INTEGER) STRICT;",
    }
}

/// A family owning `journaling_rows` and the journal table `JOURNALS[CASE]`.
struct Journaling<const CASE: usize>;

impl<const CASE: usize> OpFamily for Journaling<CASE> {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "KeepJournal",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[Table {
        name: JOURNALING_ROWS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE journaling_rows (id INTEGER) STRICT;",
        keyed_hash: None,
    }];
    const JOURNAL: &'static [JournalTable] = JOURNALS[CASE];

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
        vec![1]
    }
}

fn register<F: OpFamily>() -> Result<Registry, RegistryError> {
    Registry::builder().family::<Alpha>().family::<F>().build()
}

#[test]
fn a_journal_table_may_not_take_a_reserved_name_or_one_already_owned() {
    let delta = FamilyId::TEST_DELTA;
    for (refused, name) in [
        (
            register::<Journaling<NAMED_OPLOG>>(),
            JOURNAL_NAMES[NAMED_OPLOG],
        ),
        (
            register::<Journaling<NAMED_OPLOG_IN_ANOTHER_CASE>>(),
            JOURNAL_NAMES[NAMED_OPLOG_IN_ANOTHER_CASE],
        ),
    ] {
        assert!(
            matches!(&refused, Err(RegistryError::ReservedTable { family, table })
                if *family == delta && *table == name),
            "{name}: {:?}",
            refused.map(drop)
        );
    }
    let taken = register::<Journaling<NAMED_AFTER_A_TABLE_OF_ANOTHER_FAMILY>>();
    assert!(
        matches!(&taken, Err(RegistryError::TableOwnedTwice { table, first, second, .. })
            if *table == ALPHA_WIDGETS && *first == Alpha::ID && *second == delta),
        "{:?}",
        taken.map(drop)
    );
    let its_own = register::<Journaling<NAMED_AFTER_ITS_OWN_TABLE>>();
    assert!(
        matches!(&its_own, Err(RegistryError::TableOwnedTwice { table, first, second, .. })
            if *table == JOURNALING_ROWS && *first == delta && *second == delta),
        "{:?}",
        its_own.map(drop)
    );
}

#[test]
fn a_journal_row_reaches_only_its_table_and_fails_alone() {
    let fixture = Fixture::new("journal-confined");
    let store = fixture.open();
    let sneaky = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |tx: &JournalTx<'_>| {
        tx.execute(
            "INSERT INTO zeta_attempts (recipient, at) VALUES ('user01@example.com', 1)",
            (),
        )?;
        tx.execute(
            "INSERT INTO zeta_deliveries (recipient, at) VALUES ('user01@example.com', 1)",
            (),
        )?;
        Ok(())
    });
    let peeking = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |tx: &JournalTx<'_>| {
        tx.query_optional("SELECT recipient FROM zeta_deliveries", (), |row| {
            row.get::<_, String>(0)
        })?;
        Ok(())
    });
    let counting = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |tx: &JournalTx<'_>| {
        tx.query_optional("SELECT count(*) FROM zeta_deliveries", (), |row| {
            row.get::<_, i64>(0)
        })?;
        Ok(())
    });
    let ignoring = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |tx: &JournalTx<'_>| {
        let _ignored = tx.execute("DELETE FROM oplog", ());
        Ok(())
    });
    let panicking = JournalRows::new::<Zeta>(ZETA_ATTEMPTS, |_tx: &JournalTx<'_>| {
        panic!("a journal row panics")
    });
    let failing = [sneaky, peeking, counting, ignoring, panicking];
    let failures = u64::try_from(failing.len()).expect("a count");
    for rows in failing {
        journal(&fixture, &store, rows).expect("buffered");
    }
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    journal(&fixture, &store, Zeta::attempt("user02@example.com", AT)).expect("committed");
    assert_eq!(attempts(&fixture, &store), 1);
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            "SELECT count(*) FROM zeta_deliveries"
        ),
        0
    );
    let recorded = store.journal_failures(DatabaseName::Global).expect("open");
    assert_eq!(recorded.count, failures);
    assert!(
        recorded
            .last
            .as_deref()
            .is_some_and(|last| last.contains("panicked")),
        "{recorded:?}"
    );
    fixture.close(store);
}

#[test]
fn a_full_journal_buffer_refuses_rows_until_the_next_commit() {
    let fixture = Fixture::new("journal-full");
    let store = fixture.open();
    for _ in 0..JOURNAL_PENDING_ROWS_MAX {
        journal(&fixture, &store, Zeta::attempt("user01@example.com", AT)).expect("buffered");
    }
    assert!(matches!(
        journal(&fixture, &store, Zeta::attempt("user01@example.com", AT)),
        Err(StoreError::JournalFull { .. })
    ));
    assert_eq!(
        store.journal_failures(DatabaseName::Global).expect("open"),
        JournalFailures::default(),
        "a refused write is returned, not counted"
    );
    fixture.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    journal(&fixture, &store, Zeta::attempt("user01@example.com", AT))
        .expect("a full buffer whose commit is due commits, then takes the write");
    assert_eq!(
        attempts(&fixture, &store),
        i64::try_from(JOURNAL_PENDING_ROWS_MAX).expect("a count")
    );
    assert_eq!(global_journal(&store), (1, 1));
    fixture.close(store);
}

const PEEKING_ROWS: &str = "peeking_rows";
const PEEKING_JOURNAL: &str = "peeking_journal";

const WITHOUT_REFERENCE: usize = 0;
const REFERENCING_THE_JOURNAL: usize = 1;
const REFERENCING_THE_JOURNAL_QUOTED: usize = 2;

const PEEKING_TABLES: [&[Table]; 3] = [
    &[Table {
        name: PEEKING_ROWS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE peeking_rows (seen INTEGER NOT NULL) STRICT;",
        keyed_hash: None,
    }],
    &[Table {
        name: PEEKING_ROWS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE peeking_rows (
                     seen INTEGER NOT NULL REFERENCES peeking_journal (rowid)
                 ) STRICT;",
        keyed_hash: None,
    }],
    &[Table {
        name: PEEKING_ROWS,
        database: DatabaseKind::Global,
        schema: r#"CREATE TABLE peeking_rows (
                       seen INTEGER NOT NULL,
                       FOREIGN KEY (seen) REFERENCES main."Peeking_Journal" (id)
                   ) STRICT;"#,
        keyed_hash: None,
    }],
];

/// A family whose `apply` counts the rows of its own journal table.
struct Peeking<const SHAPE: usize>;

impl<const SHAPE: usize> OpFamily for Peeking<SHAPE> {
    const ID: FamilyId = FamilyId::TEST_DELTA;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "PeekJournal",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = PEEKING_TABLES[SHAPE];
    const JOURNAL: &'static [JournalTable] = &[JournalTable {
        name: PEEKING_JOURNAL,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE peeking_journal (id INTEGER PRIMARY KEY) STRICT;",
    }];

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

    fn apply(_op: &u16, tx: &Tx<'_>) -> Result<(), TestFamilyError> {
        tx.execute(
            "INSERT INTO peeking_rows (seen) SELECT count(*) FROM peeking_journal",
            (),
        )?;
        Ok(())
    }

    fn golden_samples() -> Vec<u16> {
        vec![1]
    }
}

#[test]
fn an_op_logged_table_referencing_a_journal_table_is_refused_at_registry_build() {
    for shape in [REFERENCING_THE_JOURNAL, REFERENCING_THE_JOURNAL_QUOTED] {
        let refused = match shape {
            REFERENCING_THE_JOURNAL => Registry::builder()
                .family::<Peeking<REFERENCING_THE_JOURNAL>>()
                .build(),
            _ => Registry::builder()
                .family::<Peeking<REFERENCING_THE_JOURNAL_QUOTED>>()
                .build(),
        };
        assert!(
            matches!(
                &refused,
                Err(RegistryError::ReferencesJournal { table, journal, .. })
                    if *table == PEEKING_ROWS && *journal == PEEKING_JOURNAL
            ),
            "shape {shape}: {:?}",
            refused.map(drop)
        );
    }
    Registry::builder()
        .family::<Peeking<WITHOUT_REFERENCE>>()
        .build()
        .expect("no reference, no refusal");
}

#[test]
fn apply_may_not_read_a_journal_table() {
    let scratch = Scratch::new("journal-apply");
    std::fs::create_dir(scratch.path().join("data")).expect("data directory");
    let registry = Arc::new(
        Registry::builder()
            .family::<Peeking<WITHOUT_REFERENCE>>()
            .build()
            .expect("registry"),
    );
    let runtime = runtime();
    let store = runtime
        .block_on(Store::open(
            scratch.path().join("data"),
            Arc::new(master_keys(scratch.path(), &[1])),
            registry,
            system_clock(),
        ))
        .expect("opened");
    let mut peek = batch();
    peek.push::<Peeking<WITHOUT_REFERENCE>>(1);
    let refused = runtime.block_on(store.submit(DatabaseName::Global, peek));
    assert!(
        matches!(
            &refused,
            Err(StoreError::OpFailed {
                source: OpFailure::Refused {
                    step: Step::Apply,
                    denial: Denial::ForeignRead { table },
                },
                ..
            }) if table == PEEKING_JOURNAL
        ),
        "{:?}",
        refused.map(drop)
    );
    runtime.block_on(store.close()).expect("closed");
}

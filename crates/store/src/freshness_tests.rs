//! Stale copies (story 1.20, matrix rows Old account copy, Old global
//! copy, Rollback inside the window, Whole directory rolled back, Database
//! rebuilt by replay or restore): a database put back from an older copy
//! is refused at open once another database records it past that copy, and
//! the cases the design leaves open are pinned as they behave.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use tabellarius_types::actor::Origin;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::FRESHNESS_RECORD_POSITIONS;

use crate::account_tests::{AT_UNIX_MS, Fixture, account, actor, batch};
use crate::accounts::FreshnessCheck;
use crate::database::lock as lock_mutex;
use crate::freshness::write_restore_epoch;
use crate::test_families::{Alpha, AlphaOp, Beta, BetaOp, Note, RejectWidget};
use crate::tests::keep_wal_on_close;
use crate::{DatabaseName, MaintenanceStep, Store, StoreError};

/// The files of a database at one moment: the database and its WAL, when
/// there is one.
struct Copy(Vec<(PathBuf, Option<Vec<u8>>)>);

fn wal_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

/// Copies the files of `name`, the store being closed.
fn copy_of(fixture: &Fixture, name: DatabaseName) -> Copy {
    let path = fixture.data().join(name.relative_path());
    let files = [wal_of(&path), path]
        .into_iter()
        .map(|file| {
            let bytes = fs::read(&file).ok();
            (file, bytes)
        })
        .collect();
    Copy(files)
}

/// Puts `copy` back in place of the database's current files.
fn put_back(copy: &Copy) {
    for (file, bytes) in &copy.0 {
        match bytes {
            Some(bytes) => fs::write(file, bytes).expect("copy put back"),
            None => {
                if file.exists() {
                    fs::remove_file(file).expect("a WAL the copy did not have removed");
                }
            }
        }
    }
}

fn submit(fixture: &Fixture, store: &Store, name: DatabaseName, count: u64) {
    for index in 0..count {
        let text = format!("note {index}");
        let op = match name {
            DatabaseName::Global => BetaOp::AddNote(Note { text }),
            DatabaseName::Queue => BetaOp::QueueNote(Note { text }),
            DatabaseName::Account(_) => BetaOp::KeepNote(Note { text }),
            DatabaseName::Shadow => panic!("no op applies to the sample"),
        };
        let mut batch = batch();
        batch.push::<Beta>(op);
        fixture
            .runtime
            .block_on(store.submit(name, batch))
            .expect("committed");
    }
}

fn notes(fixture: &Fixture, store: &Store, name: DatabaseName) -> i64 {
    let table = match name {
        DatabaseName::Global => "beta_notes",
        DatabaseName::Queue => "beta_queue_notes",
        DatabaseName::Account(_) => "beta_account_notes",
        DatabaseName::Shadow => panic!("no note is in the sample"),
    };
    fixture.count(store, name, &format!("SELECT count(*) FROM {table}"))
}

fn head(fixture: &Fixture, store: &Store, name: DatabaseName) -> i64 {
    fixture.count(
        store,
        name,
        "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = 'oplog'",
    )
}

/// The position `recorder` records for `subject`, 0 without a record.
fn recorded(
    fixture: &Fixture,
    store: &Store,
    recorder: DatabaseName,
    subject: DatabaseName,
) -> i64 {
    fixture.count(
        store,
        recorder,
        &format!(
            "SELECT coalesce(max(position), 0) FROM store_freshness WHERE subject = '{}'",
            subject.scope()
        ),
    )
}

fn stale(result: Result<impl std::fmt::Debug, StoreError>) -> (DatabaseName, DatabaseName) {
    match result {
        Err(StoreError::StaleCopy {
            database,
            head,
            recorded,
            recorded_in,
            ..
        }) => {
            assert!(head < recorded, "{head} is not below {recorded}");
            (database, recorded_in)
        }
        // A copy from before its op log's first entry.
        Err(StoreError::EmptyBelowRecord {
            database,
            recorded_in,
            ..
        }) => (database, recorded_in),
        other => panic!("expected a stale copy, got {other:?}"),
    }
}

/// More than enough positions for a record to be written: past twice the
/// granularity, so a record stands above any copy taken at the start.
fn past_a_record() -> u64 {
    2 * FRESHNESS_RECORD_POSITIONS + 3
}

const ID: u64 = 7;

fn id() -> AccountId {
    account(ID)
}

fn account_name() -> DatabaseName {
    DatabaseName::Account(id())
}

/// A store with account [`ID`] created and `notes` of its notes kept, then
/// closed.
fn set_up(fixture: &Fixture, notes: u64) {
    let store = fixture.open();
    fixture.create_account(&store, id());
    submit(fixture, &store, account_name(), notes);
    fixture.close(store);
}

#[test]
fn an_old_account_copy_past_the_granularity_is_refused_and_the_current_one_opens_again() {
    let fixture = Fixture::new("fresh-account");
    set_up(&fixture, 3);
    let old = copy_of(&fixture, account_name());
    let store = fixture.open();
    submit(&fixture, &store, account_name(), past_a_record());
    let current_head = head(&fixture, &store, account_name());
    let record = recorded(&fixture, &store, DatabaseName::Global, account_name());
    assert!(record > 0, "recorded");
    assert!(record <= current_head, "a record is never above the head");
    fixture.close(store);
    let current = copy_of(&fixture, account_name());

    put_back(&old);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |connection| {
            connection.query_row("SELECT count(*) FROM beta_account_notes", [], |row| {
                row.get::<_, i64>(0)
            })
        }));
    assert_eq!(
        stale(refused),
        (account_name(), DatabaseName::Global),
        "named, with the database holding the record"
    );
    assert_eq!(store.open_accounts().expect("open"), [], "left closed");
    fixture.close(store);

    put_back(&current);
    let store = fixture.open();
    assert_eq!(
        notes(&fixture, &store, account_name()),
        i64::try_from(3 + past_a_record()).expect("small")
    );
    fixture.close(store);
}

#[test]
fn an_old_global_or_queue_copy_is_refused_at_store_open() {
    for name in DatabaseName::SERVER {
        let fixture = Fixture::new(&format!("fresh-{name}").replace(['/', '.'], "-"));
        set_up(&fixture, 1);
        let old = copy_of(&fixture, name);
        let store = fixture.open();
        submit(&fixture, &store, name, past_a_record());
        fixture.close(store);

        put_back(&old);
        let refused = fixture.open_with_keys(&[1]).map(|_| ());
        let recorder = crate::freshness::recorder(name);
        assert_eq!(stale(refused), (name, recorder), "{name}");
    }
}

#[test]
fn global_and_queue_put_back_together_are_refused_by_what_an_account_records_of_them() {
    let fixture = Fixture::new("fresh-servers");
    set_up(&fixture, 1);
    let old_global = copy_of(&fixture, DatabaseName::Global);
    let old_queue = copy_of(&fixture, DatabaseName::Queue);
    let store = fixture.open();
    submit(&fixture, &store, DatabaseName::Global, past_a_record());
    submit(&fixture, &store, DatabaseName::Queue, past_a_record());
    // The account's next commit records the server databases' heads.
    submit(&fixture, &store, account_name(), 1);
    assert!(recorded(&fixture, &store, account_name(), DatabaseName::Global) > 0);
    assert!(recorded(&fixture, &store, account_name(), DatabaseName::Queue) > 0);
    fixture.close(store);

    put_back(&old_global);
    put_back(&old_queue);
    // Each records the other as it was: the pair opens.
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert_eq!(stale(refused), (DatabaseName::Global, account_name()));
    // The store runs on a stale `global.db`: its writes stop, reported as
    // a writer's death is, not only to this account's caller.
    let state = Arc::clone(store.state().expect("open"));
    assert_eq!(
        state
            .stops
            .borrow()
            .as_ref()
            .map(|stopped| stopped.database),
        Some(DatabaseName::Global)
    );
    assert!(state.global.writes_stopped().is_some());
    let mut one = batch();
    one.push::<Beta>(BetaOp::AddNote(Note {
        text: "on a stale copy".to_owned(),
    }));
    assert!(
        fixture
            .runtime
            .block_on(store.submit(DatabaseName::Global, one))
            .is_err(),
        "no write reaches the stale copy"
    );
    drop(state);
    fixture.close(store);
}

#[test]
fn a_rollback_inside_the_granularity_is_not_seen_the_documented_residual() {
    let fixture = Fixture::new("fresh-window");
    set_up(&fixture, 3);
    let store = fixture.open();
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        0,
        "no record yet"
    );
    fixture.close(store);
    let old = copy_of(&fixture, account_name());
    let store = fixture.open();
    submit(
        &fixture,
        &store,
        account_name(),
        FRESHNESS_RECORD_POSITIONS - 4,
    );
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        0,
        "still below the granularity: no record"
    );
    fixture.close(store);

    put_back(&old);
    let store = fixture.open();
    // The commits after the copy are lost without a word: the residual
    // risk the granularity sets.
    assert_eq!(notes(&fixture, &store, account_name()), 3);
    fixture.close(store);
}

#[test]
fn a_whole_data_directory_put_back_opens_the_documented_residual() {
    let fixture = Fixture::new("fresh-directory");
    set_up(&fixture, 3);
    let names = [DatabaseName::Global, DatabaseName::Queue, account_name()];
    let old: Vec<Copy> = names.iter().map(|&name| copy_of(&fixture, name)).collect();
    let store = fixture.open();
    for name in names {
        submit(&fixture, &store, name, past_a_record());
    }
    fixture.close(store);

    old.iter().for_each(put_back);
    let store = fixture.open();
    // Every record moved back with what it records: nothing is seen.
    assert_eq!(notes(&fixture, &store, account_name()), 3);
    assert_eq!(notes(&fixture, &store, DatabaseName::Global), 0);
    fixture.close(store);
}

#[test]
fn an_account_rebuilt_by_replay_opens_and_its_record_stays_consistent() {
    let fixture = Fixture::new("fresh-replay");
    set_up(&fixture, past_a_record());
    let store = fixture.open();
    let log = fixture
        .runtime
        .block_on(store.recorded_oplog(account_name()))
        .expect("the account's log");
    let head_before = head(&fixture, &store, account_name());
    let record = recorded(&fixture, &store, DatabaseName::Global, account_name());
    assert!(record > 0 && record <= head_before);
    fixture.close(store);

    // The account database is lost; an empty one replaces it.
    let path = fixture.data().join(account_name().relative_path());
    fs::remove_file(&path).expect("database lost");
    let _ = fs::remove_file(wal_of(&path));

    let store = fixture.open();
    // Ordinary use does not take an empty database below its record.
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(
        matches!(&refused, Err(StoreError::EmptyBelowRecord { database, .. })
            if *database == account_name()),
        "{refused:?}"
    );
    // A log older than the record does not rebuild it either.
    let short: Vec<Vec<u8>> = log[..3].to_vec();
    let refused = fixture
        .runtime
        .block_on(store.replay(account_name(), short));
    assert_eq!(stale(refused), (account_name(), DatabaseName::Global));
    // Nothing serves the database the refused replay opened below its
    // record: the next use opens it again, with every check.
    assert_eq!(store.open_accounts().expect("open"), [], "closed again");
    let read = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(read.is_err(), "{read:?}");
    let mut one = batch();
    one.push::<Beta>(BetaOp::KeepNote(Note {
        text: "after a refused replay".to_owned(),
    }));
    let submitted = fixture.runtime.block_on(store.submit(account_name(), one));
    assert!(submitted.is_err(), "the submission was served");
    fixture.close(store);
    let store = fixture.open();
    assert!(
        matches!(
            fixture
                .runtime
                .block_on(store.read(account_name(), |_| Ok(()))),
            Err(StoreError::ReplayUnfinished { .. })
        ),
        "the refused replay left its mark"
    );
    fixture.close(store);
    fs::remove_file(&path).expect("discarded");
    let _ = fs::remove_file(wal_of(&path));

    // A replay that set up the new database and stopped before its first
    // transaction: named as an empty database, and the replay still runs.
    let store = fixture.open();
    fixture
        .runtime
        .block_on(store.account_database_checked(id(), true, FreshnessCheck::AcceptEmpty))
        .expect("set up");
    fixture.close(store);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(
        matches!(refused, Err(StoreError::EmptyBelowRecord { .. })),
        "{refused:?}"
    );
    assert!(record < head_before, "the replay ends past the record");
    fixture
        .runtime
        .block_on(store.replay(account_name(), log))
        .expect("replayed");
    assert_eq!(head(&fixture, &store, account_name()), head_before);
    let after = recorded(&fixture, &store, DatabaseName::Global, account_name());
    assert_eq!(after, head_before, "the replay records the head it reached");
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(
        notes(&fixture, &store, account_name()),
        i64::try_from(past_a_record()).expect("small")
    );
    fixture.close(store);
}

/// Drops `store` as a crash would leave it, every WAL of the server
/// databases kept with its frames; returns once the lock is released.
fn crash(fixture: &Fixture, store: Store) {
    let state = Arc::clone(store.state().expect("open"));
    fixture
        .runtime
        .block_on(store.pool.run(move |_| {
            for name in DatabaseName::SERVER {
                let database = state.database(name);
                keep_wal_on_close(&lock_mutex(&database.writer));
                lock_mutex(&database.readers)
                    .iter()
                    .for_each(keep_wal_on_close);
            }
            drop(state);
            Ok(())
        }))
        .expect("connections set up to keep their WAL");
    drop(store);
    let lock = File::open(fixture.data().join(".lock")).expect(".lock");
    for _ in 0..1000 {
        if lock.try_lock().is_ok() {
            lock.unlock().expect("unlock");
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the lock was not released within 10 s");
}

/// Byte 16 of a WAL file header: its first salt.
const WAL_SALT: usize = 16;

#[test]
fn a_wal_cut_off_or_ignored_past_the_granularity_is_refused() {
    type Tampering = (&'static str, fn(&Path));
    let tamperings: [Tampering; 2] = [
        ("deleted", |wal| fs::remove_file(wal).expect("WAL deleted")),
        ("salt changed", |wal| {
            let mut bytes = fs::read(wal).expect("WAL");
            bytes[WAL_SALT] ^= 1;
            fs::write(wal, bytes).expect("WAL header changed");
        }),
    ];
    for (tampering, tamper) in tamperings {
        let fixture = Fixture::new(&format!("fresh-wal-{}", tampering.replace(' ', "-")));
        set_up(&fixture, 1);
        let store = fixture.open();
        submit(&fixture, &store, DatabaseName::Queue, past_a_record());
        crash(&fixture, store);
        let wal = wal_of(&fixture.data().join(DatabaseName::Queue.relative_path()));
        let frames = fs::metadata(&wal).expect("the queue's WAL was kept").len();
        assert!(frames > 0, "{tampering}: the commits are in the WAL");

        // Without the WAL's frames, `queue.db` reads as it was before the
        // commits: the vfs cannot tell, the record in `global.db` does.
        tamper(&wal);
        let refused = fixture.open_with_keys(&[1]).map(|_| ());
        assert_eq!(
            stale(refused),
            (DatabaseName::Queue, DatabaseName::Global),
            "{tampering}"
        );
    }
}

/// Plays the restore story's part: opens the account without its check and
/// gives it restore epoch `epoch`, which counts from its next open.
fn give_restore_epoch(fixture: &Fixture, store: &Store, epoch: u64) {
    fixture
        .runtime
        .block_on(async {
            let database = store
                .account_database_checked(id(), true, FreshnessCheck::Accept)
                .await?
                .0;
            store
                .pool
                .run(move |on_pool| {
                    database.write(on_pool, |transaction| {
                        write_restore_epoch(transaction, epoch)
                            .map_err(StoreError::sql(database.path()))
                    })
                })
                .await
        })
        .expect("restore epoch written");
}

#[test]
fn a_copy_restored_under_a_new_epoch_opens_and_a_copy_from_before_it_is_refused() {
    let fixture = Fixture::new("fresh-epoch");
    set_up(&fixture, 3);
    let before_restore = copy_of(&fixture, account_name());
    let store = fixture.open();
    submit(&fixture, &store, account_name(), past_a_record());
    fixture.close(store);
    let last_before_restore = copy_of(&fixture, account_name());

    // The restore puts the old copy back under epoch 1.
    put_back(&before_restore);
    let store = fixture.open();
    give_restore_epoch(&fixture, &store, 1);
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(notes(&fixture, &store, account_name()), 3, "opens");
    // Its first commit records it under its epoch, below the old record.
    submit(&fixture, &store, account_name(), 1);
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            &format!(
                "SELECT epoch FROM store_freshness WHERE subject = '{}'",
                account_name().scope()
            )
        ),
        1
    );
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        4
    );
    fixture.close(store);

    // The last copy from before the restore, epoch 0, is refused even
    // though its head is above the record.
    put_back(&last_before_restore);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    match refused {
        Err(StoreError::StaleCopy {
            database,
            epoch: 0,
            recorded_epoch: 1,
            ..
        }) => assert_eq!(database, account_name()),
        other => panic!("expected a stale copy from before the restore, got {other:?}"),
    }
    fixture.close(store);
}

#[test]
fn a_replay_at_a_new_restore_epoch_opens_below_a_record_of_an_older_one() {
    let fixture = Fixture::new("fresh-replay-epoch");
    set_up(&fixture, past_a_record());
    let store = fixture.open();
    let log = fixture
        .runtime
        .block_on(store.recorded_oplog(account_name()))
        .expect("the account's log");
    assert!(recorded(&fixture, &store, DatabaseName::Global, account_name()) > 3);
    fixture.close(store);
    let path = fixture.data().join(account_name().relative_path());
    fs::remove_file(&path).expect("database lost");
    let _ = fs::remove_file(wal_of(&path));

    // The restore story writes a new epoch into the database it rebuilds
    // before the replay's checks: here before its first transaction.
    let store = fixture.open();
    give_restore_epoch(&fixture, &store, 1);
    fixture
        .runtime
        .block_on(store.replay(account_name(), log[..3].to_vec()))
        .expect("a log at the new epoch rebuilds it below the older record");
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(
        fixture.count(
            &store,
            DatabaseName::Global,
            &format!(
                "SELECT epoch FROM store_freshness WHERE subject = '{}'",
                account_name().scope()
            )
        ),
        1
    );
    assert_eq!(head(&fixture, &store, account_name()), 3);
    fixture.close(store);
}

#[test]
fn a_copy_exactly_one_granularity_behind_is_refused() {
    let fixture = Fixture::new("fresh-boundary");
    set_up(&fixture, 5);
    let old = copy_of(&fixture, account_name());
    let store = fixture.open();
    let target = head(&fixture, &store, account_name())
        + i64::try_from(FRESHNESS_RECORD_POSITIONS).expect("small");
    while head(&fixture, &store, account_name()) < target {
        submit(&fixture, &store, account_name(), 1);
    }
    assert_eq!(
        head(&fixture, &store, account_name()),
        target,
        "one position per commit"
    );
    fixture.close(store);

    put_back(&old);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert_eq!(stale(refused), (account_name(), DatabaseName::Global));
    fixture.close(store);
}

#[test]
fn a_busy_global_writer_does_not_delay_an_account_commit() {
    let fixture = Fixture::new("fresh-busy");
    set_up(&fixture, 1);
    let store = fixture.open();
    let state = Arc::clone(store.state().expect("open"));
    let (held, holding) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _writer = lock_mutex(&state.global.writer);
        held.send(()).expect("held");
        let _ = released.recv_timeout(Duration::from_secs(60));
    });
    holding.recv().expect("the writer is held");
    submit(&fixture, &store, account_name(), past_a_record());
    assert!(
        !holder.is_finished(),
        "the commits were acknowledged while the writer was still held"
    );
    release.send(()).expect("released");
    holder.join().expect("holder");
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        0,
        "the record waits for a later point"
    );
    let report = fixture
        .runtime
        .block_on(store.maintain(&NoAlerts))
        .expect("maintained");
    assert!(!report.failed(MaintenanceStep::FreshnessRecord));
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        head(&fixture, &store, account_name()),
        "maintenance writes the record left behind"
    );
    fixture.close(store);
}

#[test]
fn nothing_is_recorded_in_a_closed_recorder() {
    let fixture = Fixture::new("fresh-closed-recorder");
    set_up(&fixture, 1);
    let store = fixture.open();
    let state = Arc::clone(store.state().expect("open"));
    state.global.queue.close(state.global.path());
    submit(&fixture, &store, account_name(), past_a_record());
    assert_eq!(
        recorded(&fixture, &store, DatabaseName::Global, account_name()),
        0
    );
    drop(state);
    fixture.close(store);
}

#[test]
fn a_refused_record_is_counted_and_a_recorder_it_stopped_is_reported_at_once() {
    let fixture = Fixture::new("fresh-refused-record");
    set_up(&fixture, 1);
    let store = fixture.open();
    let state = Arc::clone(store.state().expect("open"));
    state.global.stop_writes("forced".to_owned());
    submit(&fixture, &store, account_name(), past_a_record());
    assert_eq!(
        state
            .stops
            .borrow()
            .as_ref()
            .map(|stopped| stopped.database),
        Some(DatabaseName::Global),
        "reported when the record failed, not at the recorder's next commit"
    );
    let report = fixture
        .runtime
        .block_on(store.maintain(&NoAlerts))
        .expect("maintained");
    assert_eq!(report.freshness_records_failed, 1, "{report:?}");
    drop(state);
    drop(store);
}

#[test]
fn an_account_database_under_a_generation_global_db_lacks_names_global_db_as_the_likely_cause() {
    let fixture = Fixture::new("fresh-keyring-behind");
    set_up(&fixture, 1);
    let old_global = copy_of(&fixture, DatabaseName::Global);
    let store = fixture.open();
    fixture
        .runtime
        .block_on(store.rotate_account_dek(id(), actor(), Origin::Administrator, AT_UNIX_MS))
        .expect("rotated");
    submit(&fixture, &store, account_name(), 3);
    fixture.close(store);

    // Inside the window, the older global.db opens; the account does not.
    put_back(&old_global);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(
        matches!(&refused, Err(StoreError::KeyringBehind { database, .. })
            if *database == account_name()),
        "{refused:?}"
    );
    fixture.close(store);
}

#[test]
fn a_batch_failing_after_logging_ops_leaves_no_record_above_the_head() {
    let fixture = Fixture::new("fresh-failed-batch");
    set_up(&fixture, 1);
    let store = fixture.open();
    let mut failing = batch();
    failing.push::<Beta>(BetaOp::AddNote(Note {
        text: "logged, then rolled back".to_owned(),
    }));
    failing.push::<Alpha>(AlphaOp::RejectWidget(RejectWidget {
        reason: "forced after an op was logged".to_owned(),
    }));
    assert!(
        fixture
            .runtime
            .block_on(store.submit(DatabaseName::Global, failing))
            .is_err(),
        "the batch fails inside its transaction"
    );
    submit(&fixture, &store, DatabaseName::Global, past_a_record());
    let head_now = head(&fixture, &store, DatabaseName::Global);
    let record = recorded(&fixture, &store, DatabaseName::Queue, DatabaseName::Global);
    assert!(record > 0, "recorded");
    assert!(record <= head_now, "{record} is above the head {head_now}");
    fixture.close(store);
    let store = fixture.open();
    assert_eq!(
        notes(&fixture, &store, DatabaseName::Global),
        i64::try_from(past_a_record()).expect("small")
    );
    fixture.close(store);
}

#[test]
fn an_operator_accepts_stale_copies_and_the_store_opens_on_them() {
    let fixture = Fixture::new("fresh-accept");
    set_up(&fixture, 3);
    let old_account = copy_of(&fixture, account_name());
    let old_queue = copy_of(&fixture, DatabaseName::Queue);
    let store = fixture.open();
    submit(&fixture, &store, account_name(), past_a_record());
    submit(&fixture, &store, DatabaseName::Queue, past_a_record());
    fixture.close(store);
    let newer_account = copy_of(&fixture, account_name());

    put_back(&old_account);
    put_back(&old_queue);
    assert!(fixture.open_with_keys(&[1]).is_err(), "queue.db is refused");
    let (store, accepted) = fixture
        .runtime
        .block_on(Store::open_accepting(
            fixture.data(),
            Arc::new(fixture.keys(&[1])),
            crate::test_support::test_registry(),
            Arc::new(crate::IntentRegistry::empty()),
            Arc::clone(&fixture.clock) as Arc<dyn tabellarius_types::Clock>,
            vec![DatabaseName::Queue, account_name()],
        ))
        .expect("opens on the accepted copies");
    assert_eq!(accepted.len(), 2);
    for copy in &accepted {
        let (recorded, _) = copy.recorded.expect("a record above the copy");
        assert!(copy.head < recorded, "{copy:?}");
        assert!(copy.epoch > copy.previous_epoch, "{copy:?}");
    }
    assert_eq!(notes(&fixture, &store, account_name()), 3);
    fixture.close(store);

    // Accepted, they open as any other database; the newer copy of the
    // account, from before the acceptance, is refused now.
    let store = fixture.open();
    assert_eq!(notes(&fixture, &store, account_name()), 3);
    fixture.close(store);
    put_back(&newer_account);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(
        matches!(refused, Err(StoreError::StaleCopy { epoch: 0, .. })),
        "{refused:?}"
    );
    fixture.close(store);
}

#[test]
fn an_account_database_global_db_does_not_know_names_global_db_as_the_likely_cause() {
    let fixture = Fixture::new("fresh-unknown-account");
    fixture.close(fixture.open());
    let before_the_account = copy_of(&fixture, DatabaseName::Global);
    set_up(&fixture, 3);

    // Inside the window, the older global.db opens; the account does not.
    put_back(&before_the_account);
    let store = fixture.open();
    let refused = fixture
        .runtime
        .block_on(store.read(account_name(), |_| Ok(())));
    assert!(
        matches!(&refused, Err(StoreError::AccountUnknownToGlobal { database })
            if *database == account_name()),
        "{refused:?}"
    );
    fixture.close(store);
}

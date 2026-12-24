//! Store tests that need the crate's internals: bookkeeping rows written
//! behind the API, crashes that leave a WAL behind, the read pool, the
//! reservation and the closing checkpoint.

use std::fs::{File, TryLockError};
use std::future::poll_fn;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rusqlite::Connection;
use rusqlite::config::DbConfig;
use tabellarius_crypto::{KeyGeneration, MasterKeys};
use tabellarius_types::limits::STORE_READ_POOL_CONNECTIONS;
use tabellarius_vfs::VfsError;

use crate::database::{lock as lock_mutex, room};
use crate::intents::{IntentHome, IntentSweep};
use crate::seams::PausePoint;
use crate::test_support::{Scratch, empty_registry, master_keys, runtime, snapshot, system_clock};
use crate::{DatabaseName, PageKeyState, SCHEMA_VERSION, SEAL_RESERVATION, Store, StoreError};

/// The data directory and credential directory of the child process of
/// the SIGKILL test; a plain test run has neither and the child test
/// returns at once.
const CHILD_DATA: &str = "TABELLARIUS_STORE_UNIT_CHILD_DATA";
const CHILD_CREDENTIALS: &str = "TABELLARIUS_STORE_UNIT_CHILD_CREDENTIALS";
/// What starts the child's report, apart from the test harness's output.
const CHILD_REPORT: &str = "child report: ";

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("a 24-bit generation")
}

struct Fixture {
    scratch: Scratch,
    keys: Arc<MasterKeys>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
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

    fn open(&self) -> Result<Store, StoreError> {
        self.runtime.block_on(Store::open(
            self.data(),
            Arc::clone(&self.keys),
            empty_registry(),
            system_clock(),
        ))
    }

    fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    /// Runs `sql` in a write transaction of `name` behind the API.
    fn write(&self, store: &Store, name: DatabaseName, sql: &str) -> Result<(), StoreError> {
        let state = Arc::clone(store.state().expect("open"));
        let sql = sql.to_owned();
        self.runtime.block_on(store.pool.run(move |on_pool| {
            let database = state.database(name);
            database.write(on_pool, |transaction| {
                transaction
                    .execute_batch(&sql)
                    .map_err(StoreError::sql(database.path()))
            })
        }))
    }

    fn state(store: &Store, name: DatabaseName) -> PageKeyState {
        store.page_key_state(name).expect("state")
    }

    fn pages(&self, store: &Store, name: DatabaseName) -> u64 {
        let pages: i64 = self
            .runtime
            .block_on(store.read(name, |connection| {
                connection.pragma_query_value(None, "page_count", |row| row.get(0))
            }))
            .expect("page count");
        u64::try_from(pages).expect("a page count")
    }

    /// Drops `store` as a crash would leave it: no connection checkpoints
    /// when it closes, so every WAL stays with its frames. Returns once the
    /// lock is released.
    fn crash(&self, store: Store) {
        let state = Arc::clone(store.state().expect("open"));
        self.runtime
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
        self.wait_for_the_lock();
    }

    /// Waits, a bounded time, until no one holds the data directory's lock.
    fn wait_for_the_lock(&self) {
        let lock = File::open(self.data().join(".lock")).expect(".lock");
        for _ in 0..1000 {
            match lock.try_lock() {
                Ok(()) => {
                    lock.unlock().expect("unlock");
                    return;
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
                Err(TryLockError::Error(error)) => panic!("lock: {error}"),
            }
        }
        panic!("the lock was not released within 10 s");
    }
}

pub(crate) fn keep_wal_on_close(connection: &Connection) {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .expect("checkpoint on close disabled");
}

fn wal_len(fixture: &Fixture, name: DatabaseName) -> u64 {
    let wal = fixture
        .data()
        .join(format!("{}-wal", name.relative_path().display()));
    std::fs::metadata(wal).map_or(0, |metadata| metadata.len())
}

fn error_of<T>(result: Result<T, StoreError>) -> StoreError {
    match result {
        Ok(_) => panic!("the store opened"),
        Err(error) => error,
    }
}

#[test]
fn a_database_needing_a_newer_reader_is_refused_before_any_write() {
    let fixture = Fixture::new("newer-reader");
    let store = fixture.open().expect("opened");
    let required = SCHEMA_VERSION + 1;
    fixture
        .write(
            &store,
            DatabaseName::Global,
            &format!("UPDATE store_versions SET min_reader_version = {required}"),
        )
        .expect("written");
    fixture.close(store);
    let before = snapshot(&fixture.data());

    let error = error_of(fixture.open());
    assert!(
        matches!(&error, StoreError::NewerReaderVersion { database, required: found, supported }
            if database.ends_with(DatabaseName::Global.relative_path())
                && *found == required && *supported == SCHEMA_VERSION),
        "{error}"
    );
    let message = error.to_string();
    assert!(message.contains(&required.to_string()), "{message}");
    assert!(message.contains(&SCHEMA_VERSION.to_string()), "{message}");
    assert_eq!(snapshot(&fixture.data()), before, "a file changed");
}

#[test]
fn a_newer_reader_in_a_wal_left_by_a_crash_is_refused_with_every_file_unchanged() {
    let fixture = Fixture::new("newer-reader-wal");
    let store = fixture.open().expect("opened");
    fixture
        .write(
            &store,
            DatabaseName::Global,
            &format!(
                "UPDATE store_versions SET min_reader_version = {}",
                SCHEMA_VERSION + 1
            ),
        )
        .expect("written");
    fixture.crash(store);
    assert!(
        wal_len(&fixture, DatabaseName::Global) > 0,
        "no WAL was left"
    );
    let before = snapshot(&fixture.data());

    let error = error_of(fixture.open());
    assert!(
        matches!(error, StoreError::NewerReaderVersion { .. }),
        "{error}"
    );
    assert_eq!(snapshot(&fixture.data()), before, "a file changed");
}

#[test]
fn a_reopen_after_a_crash_counts_the_checkpoint_of_the_left_wal() {
    let fixture = Fixture::new("crash-count");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    for round in 0..8 {
        fixture
            .write(
                &store,
                name,
                &format!("UPDATE store_versions SET schema_version = {SCHEMA_VERSION} + {round} - {round}"),
            )
            .expect("written");
    }
    let at_crash = Fixture::state(&store, name);
    let made = at_crash.seals_made[&generation(1)];
    let stored = at_crash.seals_reserved[&generation(1)];
    assert!(made < stored, "the reservation fell behind: {at_crash:?}");
    fixture.crash(store);
    assert!(wal_len(&fixture, name) > 0, "no WAL was left");

    let store = fixture.open().expect("reopened");
    let reopened = Fixture::state(&store, name).seals_made[&generation(1)];
    assert!(
        reopened > stored,
        "the checkpoint of the left WAL was not counted: {reopened} after a stored {stored}"
    );
    fixture.close(store);
}

#[test]
fn a_store_dropped_without_close_never_under_counts() {
    let fixture = Fixture::new("drop");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    fixture
        .write(
            &store,
            name,
            "UPDATE store_versions SET schema_version = schema_version",
        )
        .expect("written");
    let pages = fixture.pages(&store, name);
    let at_drop = Fixture::state(&store, name);
    let made = at_drop.seals_made[&generation(1)];
    let stored = at_drop.seals_reserved[&generation(1)];
    // The checkpoint each connection runs as it closes fits in the room.
    assert!(made + room(pages) <= stored, "{at_drop:?}");
    drop(store);
    fixture.wait_for_the_lock();

    let store = fixture.open().expect("reopened");
    let reopened = Fixture::state(&store, name).seals_made[&generation(1)];
    assert!(
        reopened >= stored,
        "count {reopened} below the stored {stored}"
    );
    fixture.close(store);
}

#[test]
fn every_damaged_bookkeeping_is_refused_with_every_file_unchanged() {
    let cases = [
        (
            "DROP TABLE store_versions",
            "table store_versions is missing",
        ),
        ("DELETE FROM store_versions", "store_versions has no row"),
        (
            "UPDATE store_versions SET schema_version = -1",
            "schema_version is out of range",
        ),
        (
            "UPDATE store_versions SET min_reader_version = -1",
            "min_reader_version is out of range",
        ),
        (
            "DROP TABLE store_page_keys",
            "table store_page_keys is missing",
        ),
        (
            "INSERT INTO store_page_keys VALUES (16777216, 0, 0)",
            "a page-key generation is out of range",
        ),
        (
            "CREATE TABLE loose_page_keys AS SELECT * FROM store_page_keys;
             DROP TABLE store_page_keys;
             CREATE TABLE store_page_keys (generation INTEGER PRIMARY KEY,
                 seals_reserved INTEGER NOT NULL, retired INTEGER NOT NULL) STRICT;
             INSERT INTO store_page_keys SELECT * FROM loose_page_keys;
             DROP TABLE loose_page_keys;
             INSERT INTO store_page_keys VALUES (2, -1, 0);",
            "a seal reservation is out of range",
        ),
        (
            "DELETE FROM store_page_keys",
            "has no store_page_keys row for live DEK generation 1",
        ),
    ];
    for (index, (damage, reason)) in cases.into_iter().enumerate() {
        let fixture = Fixture::new(&format!("bookkeeping-{index}"));
        let store = fixture.open().expect("opened");
        fixture
            .write(&store, DatabaseName::Queue, damage)
            .expect("damaged");
        fixture.crash(store);
        let before = snapshot(&fixture.data());
        let error = error_of(fixture.open());
        assert!(
            matches!(&error, StoreError::Bookkeeping { database, reason: found }
                if database.ends_with(DatabaseName::Queue.relative_path()) && found == reason),
            "{damage}: {error}"
        );
        assert_eq!(
            snapshot(&fixture.data()),
            before,
            "{damage}: a file changed"
        );
    }
}

#[test]
fn retired_generations_reach_vfs_at_open() {
    let fixture = Fixture::new("retired");
    let store = fixture.open().expect("opened");
    fixture
        .write(
            &store,
            DatabaseName::Queue,
            "INSERT INTO store_page_keys (generation, seals_reserved, retired) VALUES (9, 0, 1)",
        )
        .expect("written");
    fixture.close(store);

    let store = fixture.open().expect("reopened");
    let state = Fixture::state(&store, DatabaseName::Queue);
    assert_eq!(
        state.retired.into_iter().collect::<Vec<_>>(),
        vec![generation(9)]
    );
    assert!(
        Fixture::state(&store, DatabaseName::Global)
            .retired
            .is_empty()
    );
    // The live server DEK generation marked retired, as a retirement that
    // stopped before `server.keys` was rewritten leaves it: live again.
    fixture
        .write(
            &store,
            DatabaseName::Queue,
            "UPDATE store_page_keys SET retired = 1 WHERE generation = 1",
        )
        .expect("written");
    fixture.close(store);
    let store = fixture.open().expect("reopened");
    assert_eq!(
        Fixture::state(&store, DatabaseName::Queue)
            .retired
            .into_iter()
            .collect::<Vec<_>>(),
        vec![generation(9)]
    );
    // `vfs` refuses to add a generation it was given as retired.
    fixture
        .write(
            &store,
            DatabaseName::Queue,
            "INSERT INTO store_page_keys (generation, seals_reserved, retired) VALUES (2, 0, 1)",
        )
        .expect("written");
    fixture.close(store);
    let store = fixture.open().expect("reopened");
    let refused = fixture.runtime.block_on(store.rotate_server_dek());
    assert!(
        matches!(&refused, Err(StoreError::Vfs { database, source: VfsError::GenerationRetired(retired) })
            if *retired == generation(2) && database.ends_with(DatabaseName::Queue.relative_path())),
        "{:?}",
        refused.err()
    );
    drop(store);
}

#[test]
fn a_write_renews_a_reservation_half_used_and_persists_it() {
    let fixture = Fixture::new("renewal");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    let pages = fixture.pages(&store, name);
    let opened = Fixture::state(&store, name);
    let made = opened.seals_made[&generation(1)];
    let reserved = opened.seals_reserved[&generation(1)];
    assert!(
        reserved >= made + SEAL_RESERVATION / 2 + room(pages),
        "{opened:?}"
    );

    // Leave just under half a reservation past the room: the next write
    // fits, then renews.
    let nearly_due = made + room(pages) + SEAL_RESERVATION / 2 - 1;
    lock_mutex(&store.state().expect("open").database(name).reserved)
        .insert(generation(1), nearly_due);
    fixture
        .write(
            &store,
            name,
            "UPDATE store_versions SET schema_version = schema_version",
        )
        .expect("written");
    let renewed = Fixture::state(&store, name);
    let renewed_value = renewed.seals_reserved[&generation(1)];
    assert!(renewed_value >= renewed.seals_made[&generation(1)] + SEAL_RESERVATION);
    let stored: i64 = fixture
        .runtime
        .block_on(store.read(name, |connection| {
            connection.query_row(
                "SELECT seals_reserved FROM store_page_keys WHERE generation = 1",
                [],
                |row| row.get(0),
            )
        }))
        .expect("read");
    assert_eq!(u64::try_from(stored).expect("a count"), renewed_value);
    fixture.close(store);
}

#[test]
fn a_write_the_reservation_does_not_cover_is_rolled_back() {
    let fixture = Fixture::new("too-large");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    let made = Fixture::state(&store, name).seals_made[&generation(1)];
    lock_mutex(&store.state().expect("open").database(name).reserved).insert(generation(1), made);
    let refused = fixture.write(
        &store,
        name,
        "UPDATE store_versions SET schema_version = 99",
    );
    assert!(
        matches!(&refused, Err(StoreError::WriteTooLarge { generation: short, .. }) if *short == generation(1)),
        "{refused:?}"
    );
    let schema_version: i64 = fixture
        .runtime
        .block_on(store.read(name, |connection| {
            connection.query_row("SELECT schema_version FROM store_versions", [], |row| {
                row.get(0)
            })
        }))
        .expect("read");
    assert_eq!(schema_version, i64::from(SCHEMA_VERSION));
    fixture.close(store);
}

#[test]
fn a_renewal_that_fails_after_a_commit_keeps_the_commit_and_stops_writes() {
    let fixture = Fixture::new("renewal-fails");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    let pages = fixture.pages(&store, name);
    let made = Fixture::state(&store, name).seals_made[&generation(1)];
    lock_mutex(&store.state().expect("open").database(name).reserved)
        .insert(generation(1), made + room(pages) + SEAL_RESERVATION / 2 - 1);
    // Without its table, the renewal after this commit fails.
    fixture
        .write(&store, name, "DROP TABLE store_page_keys")
        .expect("the committed write returns its value");
    let stopped = fixture.write(&store, name, "UPDATE store_versions SET schema_version = 1");
    assert!(
        matches!(&stopped, Err(StoreError::WritesStopped { database, .. }) if database.ends_with(name.relative_path())),
        "{stopped:?}"
    );
    let tables: i64 = fixture
        .runtime
        .block_on(store.read(name, |connection| {
            connection.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'store_page_keys'",
                [],
                |row| row.get(0),
            )
        }))
        .expect("read");
    assert_eq!(tables, 0, "the committed write was not kept");
    fixture.crash(store);
}

#[test]
fn a_reader_goes_back_to_the_pool_rolled_back_and_query_only() {
    let fixture = Fixture::new("reader-reset");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    fixture
        .runtime
        .block_on(store.read(name, |connection| {
            connection.pragma_update(None, "query_only", false)?;
            connection.execute_batch("BEGIN")?;
            connection.query_row("SELECT count(*) FROM store_versions", [], |row| {
                row.get::<_, i64>(0)
            })
        }))
        .expect("read");
    for _ in 0..STORE_READ_POOL_CONNECTIONS {
        let (autocommit, query_only, wrote) = fixture
            .runtime
            .block_on(store.read(name, |connection| {
                let query_only: i64 =
                    connection.pragma_query_value(None, "query_only", |row| row.get(0))?;
                let wrote = connection
                    .execute("UPDATE store_versions SET schema_version = 99", [])
                    .is_ok();
                Ok((connection.is_autocommit(), query_only, wrote))
            }))
            .expect("read");
        assert!(autocommit, "a reader came back inside a transaction");
        assert_eq!(query_only, 1);
        assert!(!wrote, "a reader wrote");
    }
    fixture.close(store);
}

/// Every connection of the pool runs a statement that never ends, and each is
/// there for the next read once its caller left.
#[test]
fn a_read_stops_when_its_caller_leaves() {
    const ENDLESS: &str = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
         SELECT count(*) FROM n";
    let fixture = Fixture::new("stoppable-read");
    let store = fixture.open().expect("opened");
    let name = DatabaseName::Global;
    fixture.runtime.block_on(async {
        for _ in 0..2 * STORE_READ_POOL_CONNECTIONS {
            let (runs, running) = tokio::sync::oneshot::channel();
            let read = store.read_snapshot(name, |snapshot| {
                let _ = runs.send(());
                snapshot.each_key(ENDLESS, [], |_| {})
            });
            let (mut read, mut running) = (pin!(read), pin!(running));
            poll_fn(|context| {
                assert!(read.as_mut().poll(context).is_pending(), "it ended");
                running.as_mut().poll(context)
            })
            .await
            .expect("begun");
        }
        let count = store
            .read_snapshot(name, |snapshot| {
                let mut count = 0;
                let sql =
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 10000)
                           SELECT i FROM n";
                snapshot.each_key(sql, [], |_| count += 1)?;
                Ok(count)
            })
            .await
            .expect("read");
        assert_eq!(count, 10_000);
    });
    fixture.close(store);
}

#[test]
fn a_busy_closing_checkpoint_is_reported_and_the_other_database_still_closes() {
    let fixture = Fixture::new("busy-close");
    let store = fixture.open().expect("opened");
    for name in DatabaseName::SERVER {
        fixture
            .write(
                &store,
                name,
                "UPDATE store_versions SET schema_version = schema_version",
            )
            .expect("written");
    }
    let reserved = DatabaseName::SERVER
        .map(|name| Fixture::state(&store, name).seals_reserved[&generation(1)]);
    // A reader of `global.db` holding a snapshot that includes WAL frames
    // keeps the TRUNCATE checkpoint from finishing.
    let holder = store
        .state()
        .expect("open")
        .database(DatabaseName::Global)
        .encrypted
        .connect()
        .expect("connect");
    holder.execute_batch("BEGIN").expect("begin");
    let _: i64 = holder
        .query_row("SELECT count(*) FROM store_versions", [], |row| row.get(0))
        .expect("read");

    let closed = fixture.runtime.block_on(store.close());
    assert!(
        matches!(&closed, Err(StoreError::CheckpointBusy { database }) if database.ends_with(DatabaseName::Global.relative_path())),
        "{closed:?}"
    );
    drop(holder);

    let store = fixture.open().expect("reopened");
    let reopened =
        DatabaseName::SERVER.map(|name| Fixture::state(&store, name).seals_made[&generation(1)]);
    assert!(
        reopened[0] >= reserved[0],
        "global.db kept its reservation: {reopened:?} after {reserved:?}"
    );
    assert!(
        reopened[1] < reserved[1],
        "queue.db persisted its exact count: {reopened:?} after {reserved:?}"
    );
    fixture.close(store);
}

#[test]
fn every_database_has_its_read_pool() {
    let fixture = Fixture::new("read-pool");
    let store = fixture.open().expect("opened");
    let state = Arc::clone(store.state().expect("open"));
    for name in DatabaseName::SERVER {
        let database = state.database(name);
        assert_eq!(
            lock_mutex(&database.readers).len(),
            STORE_READ_POOL_CONNECTIONS
        );
        assert_eq!(
            database.read_permits.available_permits(),
            STORE_READ_POOL_CONNECTIONS
        );
    }
    drop(state);
    fixture.close(store);
}

/// The maintenance reads with the connections the sessions have. It waits for
/// one when they are all in use: with none it would fail, and with one it took
/// unasked, the session that has its turn would.
#[test]
fn the_maintenance_waits_for_a_read_connection() {
    let fixture = Fixture::new("read-pool-turns");
    let store = fixture.open().expect("opened");
    let queue = Arc::clone(&store.state().expect("open").queue);
    fixture.runtime.block_on(async {
        let every = u32::try_from(STORE_READ_POOL_CONNECTIONS).expect("few");
        let permits = Arc::clone(&queue.read_permits).acquire_many_owned(every);
        let permits = permits.await.expect("open");
        let readers = std::mem::take(&mut *lock_mutex(&queue.readers));
        let mut sweep = IntentSweep::default();
        let mut collection = pin!(store.collect_blobs(DatabaseName::Queue));
        let mut intents = pin!(store.run_open_intents(IntentHome::Queue, 0, 1, &mut sweep));
        // One that did not wait has failed by the second look.
        for pause in [Duration::ZERO, Duration::from_millis(100)] {
            std::thread::sleep(pause);
            poll_fn(|context| {
                assert!(collection.as_mut().poll(context).is_pending());
                assert!(intents.as_mut().poll(context).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        *lock_mutex(&queue.readers) = readers;
        drop(permits);
        collection.await.expect("collected");
        intents.await.expect("read");
    });
    assert_eq!(
        queue.read_permits.available_permits(),
        STORE_READ_POOL_CONNECTIONS
    );
    drop(queue);
    fixture.close(store);
}

/// Listing the directories of the blobs takes long in a large account: the
/// sessions have every connection meanwhile, and a blob whose row came after
/// the listing is no candidate.
#[test]
fn a_collection_lists_the_blobs_before_it_takes_a_read_connection() {
    let fixture = Fixture::new("listed-before-read");
    let store = fixture.open().expect("opened");
    let queue = Arc::clone(&store.state().expect("open").queue);
    fixture.runtime.block_on(async {
        store.arm_pause(PausePoint::BlobsListed).expect("armed");
        let mut collection = pin!(store.collect_blobs(DatabaseName::Queue));
        poll_fn(|context| {
            assert!(collection.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        let is_paused = store.wait_paused(PausePoint::BlobsListed, Duration::from_secs(120));
        assert!(is_paused.expect("open"), "it lists the blobs first");
        assert_eq!(
            queue.read_permits.available_permits(),
            STORE_READ_POOL_CONNECTIONS
        );
        store
            .release_pause(PausePoint::BlobsListed)
            .expect("released");
        collection.await.expect("collected");
    });
    drop(queue);
    fixture.close(store);
}

/// The child of the SIGKILL test: opens the store, writes, reports its
/// count and reservation of `global.db`, and waits to be killed.
#[test]
fn child_writes_then_waits_to_be_killed() {
    let (Some(data), Some(credentials)) = (
        std::env::var_os(CHILD_DATA),
        std::env::var_os(CHILD_CREDENTIALS),
    ) else {
        return;
    };
    let keys = MasterKeys::load(
        Some(PathBuf::from(credentials).as_path()),
        &tabellarius_crypto::CredentialName::default(),
    )
    .expect("KEKs");
    let runtime = runtime();
    let store = runtime
        .block_on(Store::open(
            PathBuf::from(data),
            Arc::new(keys),
            empty_registry(),
            system_clock(),
        ))
        .expect("opened");
    let state = Arc::clone(store.state().expect("open"));
    runtime
        .block_on(store.pool.run(move |on_pool| {
            let database = state.database(DatabaseName::Global);
            database.write(on_pool, |transaction| {
                transaction
                    .execute_batch("UPDATE store_versions SET schema_version = schema_version")
                    .map_err(StoreError::sql(database.path()))
            })
        }))
        .expect("written");
    let at_kill = Fixture::state(&store, DatabaseName::Global);
    let mut stdout = std::io::stdout();
    writeln!(
        stdout,
        "{CHILD_REPORT}{} {}",
        at_kill.seals_made[&generation(1)],
        at_kill.seals_reserved[&generation(1)]
    )
    .expect("report");
    stdout.flush().expect("flush");
    loop {
        std::thread::park();
    }
}

#[test]
fn a_holder_killed_after_a_write_never_under_counts() {
    let fixture = Fixture::new("sigkill-count");
    fixture.close(fixture.open().expect("set up"));
    let mut child = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "tests::child_writes_then_waits_to_be_killed",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_DATA, fixture.data())
        .env(
            CHILD_CREDENTIALS,
            fixture.scratch.path().join("credentials-1"),
        )
        .stdout(Stdio::piped())
        .spawn()
        .expect("child started");
    let report = BufReader::new(child.stdout.take().expect("child stdout"))
        .lines()
        .find_map(|line| {
            // The harness may have written its own text earlier on the line.
            line.expect("child output")
                .split_once(CHILD_REPORT)
                .map(|(_, report)| report.to_owned())
        })
        .unwrap_or_default();
    let numbers: Vec<u64> = report
        .split_whitespace()
        .map(|number| number.parse().expect("a count"))
        .collect();
    let [made, stored] = numbers[..] else {
        panic!("child: {report}");
    };
    // `Child::kill` sends SIGKILL on Unix.
    child.kill().expect("child killed");
    child.wait().expect("child reaped");
    assert!(
        made < stored,
        "the reservation fell behind before the kill: {report}"
    );
    assert!(
        wal_len(&fixture, DatabaseName::Global) > 0,
        "the killed holder left no WAL"
    );

    let store = fixture.open().expect("opened after the kill");
    let reopened = Fixture::state(&store, DatabaseName::Global).seals_made[&generation(1)];
    assert!(
        reopened > stored,
        "count {reopened} not above the killed holder's reservation {stored}"
    );
    fixture.close(store);
}

/// The open's second inspection, between the lock and anything written
/// (story 1.20, the seam story 1.10 left): a directory changed while the
/// open waited for the lock is refused there, with nothing created.
#[test]
fn an_open_pause_dropped_unreached_is_disarmed() {
    let fixture = Fixture::new("open-pause-dropped");
    let data = fixture.data();
    drop(crate::seams::OpenPause::arm(&data));
    assert!(!crate::seams::OpenPause::armed(&data), "nothing leaks");
    let store = fixture.open().expect("the next open is not paused");
    fixture.close(store);
}

#[test]
fn a_directory_changed_between_the_two_inspections_is_refused_by_the_second() {
    use std::os::unix::fs::PermissionsExt;

    type Change = (&'static str, fn(&std::path::Path));
    let changes: [Change; 2] = [
        ("foreign file in a fresh directory", |data| {
            std::fs::write(data.join("planted"), b"not the store's").expect("planted");
        }),
        ("data directory opened to its group", |data| {
            std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o750))
                .expect("mode changed");
        }),
    ];
    for (index, (change, make)) in changes.into_iter().enumerate() {
        let fixture = Fixture::new(&format!("second-inspection-{index}"));
        let data = fixture.data();
        let existing = change.starts_with("data directory");
        if existing {
            let store = fixture.open().expect("set up");
            fixture.close(store);
        }
        let before: Vec<_> = std::fs::read_dir(&data)
            .expect("listed")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        let pause = crate::seams::OpenPause::arm(&data);
        let opening = {
            let data = data.clone();
            let keys = Arc::clone(&fixture.keys);
            std::thread::spawn(move || {
                runtime()
                    .block_on(Store::open(data, keys, empty_registry(), system_clock()))
                    .map(|_| ())
            })
        };
        assert!(
            pause.wait(Duration::from_secs(10)),
            "{change}: the open did not reach its pause"
        );
        make(&data);
        drop(pause);
        let refused = opening.join().expect("the open ran");
        match (existing, refused) {
            (false, Err(StoreError::ForeignDirectory { path })) => assert_eq!(path, data),
            (true, Err(StoreError::Permissions { path, mode })) => {
                assert_eq!(path, data);
                assert_eq!(mode & 0o777, 0o750);
            }
            (_, other) => panic!("{change}: refused otherwise: {other:?}"),
        }
        let mut after: Vec<_> = std::fs::read_dir(&data)
            .expect("listed")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name != "planted" && name != ".lock")
            .collect();
        after.sort();
        let mut expected: Vec<_> = before.into_iter().filter(|name| name != ".lock").collect();
        expected.sort();
        assert_eq!(after, expected, "{change}: something was created");
    }
}

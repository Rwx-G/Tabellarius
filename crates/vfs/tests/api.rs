//! The errors of the public API that guard keys and connections, the
//! one-at-a-time setup of new connections, and the per-thread failure
//! record.

#![deny(unsafe_code)]
#![cfg(not(miri))]

mod common;

use std::sync::{Arc, Barrier};
use std::thread;

use common::{Fixture, keep_wal_on_close, value_of, wal_path};
use rusqlite::Connection;
use tabellarius_crypto::KeyGeneration;
use tabellarius_vfs::{
    EncryptedDatabase, OpenOptions, PageFailure, RefusedFile, VfsError, take_page_failure,
};

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("generation")
}

#[test]
fn a_generation_cannot_be_added_twice_or_brought_back_after_retirement() {
    let mut fixture = Fixture::new("generations");
    let keyring = fixture.keyring(&[1]);
    let database = EncryptedDatabase::open(
        fixture.path("generations.db"),
        "account/1",
        &keyring,
        &OpenOptions::new().retired(generation(2)),
    )
    .expect("open");
    assert!(matches!(
        database.add_generation(&fixture.dek(1), 0),
        Err(VfsError::GenerationAlreadyLive(g)) if g == generation(1)
    ));
    assert!(matches!(
        database.add_generation(&fixture.dek(2), 0),
        Err(VfsError::GenerationRetired(g)) if g == generation(2)
    ));
    let both = EncryptedDatabase::open(
        fixture.path("both.db"),
        "account/1",
        &keyring,
        &OpenOptions::new().retired(generation(1)),
    );
    assert!(matches!(
        both,
        Err(VfsError::GenerationLiveAndRetired(g)) if g == generation(1)
    ));
}

#[test]
fn a_connection_of_another_database_is_refused_by_the_sweep() {
    let mut fixture = Fixture::new("foreign");
    let first = fixture.open("first.db", "account/1", &[1]);
    let second = fixture.open("second.db", "account/2", &[1]);
    let first_connection = first.connect().expect("connect");
    first_connection
        .execute_batch("CREATE TABLE t(x)")
        .expect("create");
    let second_connection = second.connect().expect("connect");
    assert!(matches!(
        first.sweep_step(&second_connection, 16),
        Err(VfsError::ForeignConnection)
    ));
    let plain = Connection::open(fixture.path("plain.db")).expect("a database outside the VFS");
    plain.execute_batch("CREATE TABLE t(x)").expect("create");
    assert!(matches!(
        first.sweep_step(&plain, 16),
        Err(VfsError::ForeignConnection)
    ));
}

#[test]
fn a_database_sqlite_cannot_put_in_wal_mode_is_refused() {
    let mut fixture = Fixture::new("not-wal");
    let keyring = fixture.keyring(&[1]);
    let database = EncryptedDatabase::open(":memory:", "account/1", &keyring, &OpenOptions::new())
        .expect("open");
    assert!(matches!(database.connect(), Err(VfsError::NotWalMode(_))));
}

#[test]
fn connections_to_a_new_database_opened_at_once_all_succeed() {
    const THREADS: usize = 8;
    let mut fixture = Fixture::new("concurrent");
    let database = Arc::new(fixture.open("concurrent.db", "account/1", &[1]));
    let start = Arc::new(Barrier::new(THREADS));
    let connecting: Vec<_> = (0..THREADS)
        .map(|_| {
            let (database, start) = (Arc::clone(&database), Arc::clone(&start));
            thread::spawn(move || -> Result<(), VfsError> {
                start.wait();
                let connection = database.connect()?;
                connection
                    .execute_batch("CREATE TABLE IF NOT EXISTS t(x); INSERT INTO t VALUES (1);")?;
                Ok(())
            })
        })
        .collect();
    for thread in connecting {
        thread
            .join()
            .expect("connecting thread")
            .expect("every connection succeeds");
    }
    let connection = database.connect().expect("connect");
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, THREADS as i64);
}

#[test]
fn a_failure_sqlite_swallowed_is_not_attached_to_a_later_call() {
    let mut fixture = Fixture::new("stale-failure");
    let database = fixture.open("stale.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    connection
        .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")
        .expect("create");
    let swallow_a_refusal = || {
        // Through rusqlite alone, the refusal's reason stays recorded.
        let refused = connection.pragma_update_and_check(None, "journal_mode", "DELETE", |row| {
            row.get::<_, String>(0)
        });
        assert!(refused.is_err());
    };
    swallow_a_refusal();
    connection
        .execute("INSERT INTO t VALUES (2)", [])
        .expect("a write through the VFS");
    assert_eq!(take_page_failure(), None, "the write forgot the old reason");
    swallow_a_refusal();
    let second = database.connect().expect("an unrelated call succeeds");
    assert_eq!(take_page_failure(), None, "connect forgot the old reason");
    drop(second);

    // A refusal converted at once still carries its reason.
    let converted = connection
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| {
            row.get::<_, String>(0)
        })
        .map_err(VfsError::from);
    assert!(matches!(
        converted.map_err(|error| error.page_failure()),
        Err(Some(PageFailure::RefusedFile(RefusedFile::MainJournal)))
    ));
}

#[test]
fn an_inspection_reads_a_left_wal_and_changes_no_file() {
    let mut fixture = Fixture::new("inspect");
    let path = fixture.path("inspect.db");
    let keyring = fixture.keyring(&[1]);
    {
        let database =
            EncryptedDatabase::open(&path, "global", &keyring, &OpenOptions::new()).expect("open");
        let connection = database.connect().expect("connect");
        connection
            .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'kept in the wal');")
            .expect("write");
        keep_wal_on_close(&connection);
    }
    let files =
        || [path.clone(), wal_path(&path)].map(|file| std::fs::read(file).expect("read the file"));
    let before = files();
    assert!(!before[1].is_empty(), "the WAL was not left");

    let database =
        EncryptedDatabase::open(&path, "global", &keyring, &OpenOptions::new()).expect("open");
    {
        let inspection = database.inspect().expect("inspect");
        assert_eq!(value_of(&inspection, 1), "kept in the wal");
        assert!(inspection.execute("DELETE FROM t", []).is_err());
    }
    assert_eq!(files(), before, "the inspection changed a file");
    assert_eq!(database.seal_counts()[&generation(1)], 0);

    let connection = database.connect().expect("connect after the inspection");
    assert_eq!(value_of(&connection, 1), "kept in the wal");
    assert!(
        database.seal_counts()[&generation(1)] > 0,
        "connect did not checkpoint"
    );
}

#[test]
fn an_inspection_of_a_database_without_pages_reads_it_empty() {
    let mut fixture = Fixture::new("inspect-empty");
    let path = fixture.path("empty.db");
    std::fs::write(&path, b"").expect("an empty file");
    let database = fixture.open("empty.db", "global", &[1]);
    {
        let inspection = database.inspect().expect("inspect");
        let tables: i64 = inspection
            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
            .expect("read");
        assert_eq!(tables, 0);
    }
    assert_eq!(std::fs::metadata(&path).expect("metadata").len(), 0);
}

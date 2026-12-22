//! The rotation row of the story 1.9 matrix: generation 2 added and
//! switched to while a reader and a steady writer keep going, the sweep
//! down to zero old pages while the reader keeps reading and the writer
//! writes between its steps, generation 1 retired, and a page under the
//! retired generation refused by name; then a sweep run before the
//! switch, a pass of bounded ranges (story 1.19), and a retirement asked
//! for before the sweep ends.

#![deny(unsafe_code)]
#![cfg(not(miri))]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::{Fixture, GENERATION_BYTES, PAGE_SIZE, page_failure, read_every_page};
use tabellarius_crypto::KeyGeneration;
use tabellarius_vfs::{EncryptedDatabase, OpenOptions, PageFailure, RangeSweep, VfsError};

const ROWS: i64 = 3000;
const RETRIES: usize = 5000;
/// Pauses of a millisecond the switch may take under a steady writer.
const SWITCH_POLLS: usize = 30_000;
/// Sweep steps refused past SQLite's busy timeout each before the test
/// fails: with the writer aside, nothing else of the test takes the write
/// lock, so a refused step means one was left held.
const BUSY_STEPS: usize = 20;
/// Pauses of a millisecond the sweep waits for the writer to step aside,
/// or to write again between two steps, before it calls the writer stuck.
const WRITER_POLLS: usize = 60_000;

/// The turn between the writer and the sweep. The store runs every write
/// and every sweep step on one writer connection under one lock, so they
/// never race for SQLite's write lock. Here they are two connections, and
/// SQLite's busy handler is not fair: a writer that never pauses can keep a
/// step's `BEGIN IMMEDIATE` out for as long as the scheduler favours it,
/// which a 2-core runner did. So the writer steps aside, between two of its
/// own transactions, while a step is wanted.
#[derive(Default)]
struct Turn {
    step_wanted: AtomicBool,
    writer_aside: AtomicBool,
    written: AtomicU64,
}

/// Waits until `ready` holds; false when the writer ended first or
/// [`WRITER_POLLS`] pauses passed.
fn wait_for<T>(writer: &JoinHandle<T>, ready: impl Fn() -> bool) -> bool {
    for _ in 0..WRITER_POLLS {
        if ready() {
            return true;
        }
        if writer.is_finished() {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
    ready()
}

fn generation(value: u32) -> KeyGeneration {
    KeyGeneration::new(value).expect("generation")
}

/// Retries `attempt` while other connections keep the WAL busy.
fn retry<T>(mut attempt: impl FnMut() -> Result<T, VfsError>) -> T {
    for _ in 0..RETRIES {
        match attempt() {
            Ok(value) => return value,
            Err(VfsError::CheckpointBusy) => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("{error}"),
        }
    }
    panic!("still busy after {RETRIES} attempts");
}

/// Whether `error` is SQLite's refusal to wait any longer for a lock.
fn is_busy(error: &VfsError) -> bool {
    matches!(
        error,
        VfsError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseBusy,
                ..
            },
            _,
        ))
    )
}

/// Table `t` with [`ROWS`] rows, all of it under generation 1.
fn populated(fixture: &mut Fixture, name: &str) -> Arc<EncryptedDatabase> {
    let keyring = fixture.keyring(&[1]);
    let database = Arc::new(
        EncryptedDatabase::open(
            fixture.path(name),
            "account/7",
            &keyring,
            &OpenOptions::new(),
        )
        .expect("open"),
    );
    let connection = database.connect().expect("connect");
    connection
        .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
        .expect("create");
    let transaction = connection.unchecked_transaction().expect("begin");
    for id in 0..ROWS {
        transaction
            .execute(
                "INSERT INTO t(id, v) VALUES (?1, ?2)",
                (id, "y".repeat(200)),
            )
            .expect("insert");
    }
    transaction.commit().expect("commit");
    database
}

#[test]
fn rotation_under_load_sweeps_every_old_page_and_retires_the_generation() {
    let mut fixture = Fixture::new("rotation");
    let path = fixture.path("rotation.db");
    let database = populated(&mut fixture, "rotation.db");
    // Every connection is closed, so the file can be copied safely: a
    // database file entirely under generation 1.
    let generation_1_file = std::fs::read(&path).expect("copy under generation 1");
    let pages_before = generation_1_file.len() / PAGE_SIZE;
    assert!(pages_before > 100);

    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicU64::new(0));
    let reader = {
        let (database, stop, reads) =
            (Arc::clone(&database), Arc::clone(&stop), Arc::clone(&reads));
        thread::spawn(move || -> Result<(), VfsError> {
            let connection = database.connect()?;
            while !stop.load(Ordering::SeqCst) {
                let rows: i64 = connection.query_row(
                    "SELECT count(*) FROM t WHERE length(v) > 0",
                    [],
                    |row| row.get(0),
                )?;
                assert!(rows >= ROWS);
                reads.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    };
    let turn = Arc::new(Turn::default());
    let writer = {
        let (database, stop, turn) = (Arc::clone(&database), Arc::clone(&stop), Arc::clone(&turn));
        thread::spawn(move || -> Result<i64, VfsError> {
            let connection = database.connect()?;
            while !stop.load(Ordering::SeqCst) {
                if turn.step_wanted.load(Ordering::SeqCst) {
                    turn.writer_aside.store(true, Ordering::SeqCst);
                    while turn.step_wanted.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
                        thread::yield_now();
                    }
                    turn.writer_aside.store(false, Ordering::SeqCst);
                    continue;
                }
                connection.execute(
                    "INSERT INTO t(v) VALUES ('written during the rotation')",
                    [],
                )?;
                turn.written.fetch_add(1, Ordering::SeqCst);
            }
            Ok(i64::try_from(turn.written.load(Ordering::SeqCst)).expect("a row count"))
        })
    };

    let connection = database.connect().expect("connect");
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    database
        .switch_to_newest(&connection)
        .expect("ask for the switch");
    let mut polls = 0;
    while database.current_generation() != generation(2) {
        polls += 1;
        assert!(
            polls < SWITCH_POLLS,
            "the writer kept the switch from happening"
        );
        thread::sleep(Duration::from_millis(1));
    }

    let mut steps = 0;
    let mut busy = 0;
    let mut reads_during_sweep = Vec::new();
    loop {
        let before = reads.load(Ordering::SeqCst);
        turn.step_wanted.store(true, Ordering::SeqCst);
        if !wait_for(&writer, || turn.writer_aside.load(Ordering::SeqCst)) {
            stop.store(true, Ordering::SeqCst);
            panic!("the writer did not step aside: {:?}", writer.join());
        }
        let outcome = database.sweep_step(&connection, 16);
        turn.step_wanted.store(false, Ordering::SeqCst);
        let written_before_resuming = turn.written.load(Ordering::SeqCst);
        // A refused step is tried again whole, as a caller would.
        let report = match outcome {
            Ok(report) => report,
            Err(error) if is_busy(&error) => {
                busy += 1;
                assert!(busy < BUSY_STEPS, "the writer kept every step out");
                continue;
            }
            Err(error) => panic!("sweep step: {error:?}"),
        };
        steps += 1;
        reads_during_sweep.push(reads.load(Ordering::SeqCst) - before);
        if report.remaining() == 0 {
            assert_eq!(report.newest, generation(2));
            break;
        }
        assert!(steps < 10_000, "the sweep does not converge");
        if !wait_for(&writer, || {
            turn.written.load(Ordering::SeqCst) > written_before_resuming
        }) {
            stop.store(true, Ordering::SeqCst);
            panic!(
                "the writer wrote nothing between two sweep steps: {:?}",
                writer.join()
            );
        }
    }
    assert!(steps > 2, "the sweep ran in several small steps");
    assert!(
        reads_during_sweep.iter().sum::<u64>() > 0,
        "the reader kept reading while the sweep ran"
    );

    stop.store(true, Ordering::SeqCst);
    reader
        .join()
        .expect("reader thread")
        .expect("the reader never failed");
    let written = writer
        .join()
        .expect("writer thread")
        .expect("the writer never failed");
    assert!(written > 0);

    let newest = database.retire(&connection, generation(2));
    assert!(matches!(newest, Err(VfsError::RetiringNewestGeneration(_))));
    retry(|| database.retire(&connection, generation(1)));
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, ROWS + written);
    assert!(read_every_page(&connection).expect("every page opens") >= pages_before);
    drop(connection);

    let swept = std::fs::read(&path).expect("database file");
    for (index, page) in swept.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
        assert_eq!(page[GENERATION_BYTES], [0, 0, 2], "page {}", index + 1);
    }

    // Put back page 2 as it was under generation 1, in its own slot.
    let page_2 = PAGE_SIZE..2 * PAGE_SIZE;
    let mut restored = swept.clone();
    restored[page_2.clone()].copy_from_slice(&generation_1_file[page_2]);
    std::fs::write(&path, &restored).expect("restore an old page");
    let expected = |failure: PageFailure| matches!(failure, PageFailure::RetiredGeneration { generation: 1, offset, .. } if offset == PAGE_SIZE as u64);
    let failure = page_failure(
        database
            .connect()
            .and_then(|connection| read_every_page(&connection)),
    );
    assert!(expected(failure), "{failure:?}");

    let keyring_2 = fixture.keyring(&[2]);
    let reopened = EncryptedDatabase::open(
        &path,
        "account/7",
        &keyring_2,
        &OpenOptions::new().retired(generation(1)),
    )
    .expect("reopen");
    let failure = page_failure(
        reopened
            .connect()
            .and_then(|connection| read_every_page(&connection)),
    );
    assert!(expected(failure), "{failure:?}");
}

#[test]
fn a_sweep_before_the_switch_moves_every_page_to_the_newest_generation() {
    let mut fixture = Fixture::new("sweep-first");
    let database = populated(&mut fixture, "sweep-first.db");
    let connection = database.connect().expect("connect");
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    let mut steps = 0;
    let report = loop {
        let report = database.sweep_step(&connection, 64).expect("sweep step");
        steps += 1;
        if report.remaining() == 0 {
            break report;
        }
        assert!(
            steps < 1000,
            "the sweep does not converge before the switch"
        );
    };
    assert_eq!(report.newest, generation(2));
    assert_eq!(database.current_generation(), generation(1));
    assert!(matches!(
        database.retire(&connection, generation(1)),
        Err(VfsError::RetiringCurrentGeneration(_))
    ));
    database.switch_to_newest(&connection).expect("switch");
    assert_eq!(database.current_generation(), generation(2));
    database
        .retire(&connection, generation(1))
        .expect("nothing is left under generation 1");
    assert!(read_every_page(&connection).expect("every page opens") > 0);
}

#[test]
fn a_pass_of_bounded_ranges_moves_every_page_to_the_newest_generation() {
    const RANGE: u32 = 32;
    let mut fixture = Fixture::new("sweep-range");
    let database = populated(&mut fixture, "sweep-range.db");
    let connection = database.connect().expect("connect");
    let page_count: u32 = connection
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .expect("page count");
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    database.switch_to_newest(&connection).expect("switch");

    let mut next = Some(1);
    let (mut steps, mut rewritten) = (0, 0);
    while let Some(first_page) = next {
        let step = database
            .sweep_range(&connection, first_page, RANGE)
            .expect("sweep step");
        assert!(step.rewritten <= RANGE as usize);
        assert_eq!(step.newest, generation(2));
        rewritten += step.rewritten;
        steps += 1;
        next = step.next_page;
    }
    assert_eq!(steps, page_count.div_ceil(RANGE));
    assert!(rewritten > 0 && rewritten <= page_count as usize);
    let again = database
        .sweep_range(&connection, 1, RANGE)
        .expect("a second pass");
    assert_eq!(again.rewritten, 0);
    assert_eq!(
        database
            .sweep_range(&connection, page_count + 1, RANGE)
            .expect("past the end"),
        RangeSweep {
            rewritten: 0,
            newest: generation(2),
            next_page: None,
        }
    );
    database
        .retire(&connection, generation(1))
        .expect("nothing is left under generation 1");
    assert!(read_every_page(&connection).expect("every page opens") > 0);
}

#[test]
fn a_range_sweep_finishes_while_readers_hold_a_snapshot_and_keep_reading() {
    const RANGE: u32 = 32;
    let mut fixture = Fixture::new("sweep-range-readers");
    let database = populated(&mut fixture, "sweep-range-readers.db");
    let connection = database.connect().expect("connect");
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    database.switch_to_newest(&connection).expect("switch");

    // One reader holds a read transaction open for the whole pass.
    let held = database.connect().expect("connect");
    held.execute_batch("BEGIN").expect("begin");
    let count = |connection: &rusqlite::Connection| -> i64 {
        connection
            .query_row("SELECT count(*) FROM t WHERE length(v) > 0", [], |row| {
                row.get(0)
            })
            .expect("a read")
    };
    assert_eq!(count(&held), ROWS);
    // Another keeps reading on its own thread.
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicU64::new(0));
    let reader = {
        let (database, stop, reads) =
            (Arc::clone(&database), Arc::clone(&stop), Arc::clone(&reads));
        thread::spawn(move || -> Result<(), VfsError> {
            let connection = database.connect()?;
            while !stop.load(Ordering::SeqCst) {
                let rows: i64 = connection.query_row(
                    "SELECT count(*) FROM t WHERE length(v) > 0",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(rows, ROWS);
                reads.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    };

    let wait_for_read_past = |seen: u64| {
        while reads.load(Ordering::SeqCst) <= seen {
            thread::yield_now();
        }
        reads.load(Ordering::SeqCst)
    };
    let before = wait_for_read_past(0);

    let mut next = Some(1);
    let mut rewritten = 0;
    while let Some(first_page) = next {
        let step = database
            .sweep_range(&connection, first_page, RANGE)
            .expect("a step with readers");
        rewritten += step.rewritten;
        next = step.next_page;
        assert_eq!(count(&held), ROWS, "the held snapshot still reads");
    }
    assert!(rewritten > 0);
    // The other reader still makes progress after the pass.
    wait_for_read_past(before);
    stop.store(true, Ordering::SeqCst);
    reader
        .join()
        .expect("no panic")
        .expect("every read completed");

    // The pages the pass rewrote wait in the WAL for the held snapshot.
    let busy = database.retire(&connection, generation(1));
    assert!(matches!(busy, Err(VfsError::CheckpointBusy)), "{busy:?}");
    held.execute_batch("COMMIT").expect("end the snapshot");
    database
        .retire(&connection, generation(1))
        .expect("nothing is left under generation 1");
    assert!(read_every_page(&connection).expect("every page opens") > 0);
}

#[test]
fn retiring_before_the_sweep_ends_is_refused_and_every_page_still_reads() {
    let mut fixture = Fixture::new("retire-early");
    let database = populated(&mut fixture, "retire-early.db");
    let connection = database.connect().expect("connect");
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    database.switch_to_newest(&connection).expect("switch");
    let report = database
        .sweep_step(&connection, 16)
        .expect("one sweep step");
    assert!(report.remaining() > 0);
    let early = database.retire(&connection, generation(1));
    assert!(
        matches!(
            early,
            Err(VfsError::GenerationStillUsed { generation: g, pages }) if g == generation(1) && pages > 0
        ),
        "{early:?}"
    );
    assert!(read_every_page(&connection).expect("every page still opens") > 0);
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, ROWS);
}

//! The page and WAL rows of the story 1.9 matrix: sentinels, bit flips,
//! header tampering, torn tails, checksum rewrites, wrong keys, temporary
//! storage, refused files and the seal ceiling.

#![deny(unsafe_code)]
#![cfg(not(miri))]

mod common;

use common::{
    FRAME_HEADER_LEN, FRAME_LEN, Fixture, PAGE_SIZE, WAL_HEADER_LEN, connect_and_read, contains,
    keep_wal_on_close, page_failure, read_every_page, shm_path, value_of, wal_path,
};
use rusqlite::hooks::{AuthContext, Authorization};
use rusqlite::{Connection, ErrorCode};
use tabellarius_crypto::{KeyGeneration, SealCeiling};
use tabellarius_vfs::{
    EncryptedDatabase, FileRole, OpenFailure, OpenOptions, PageFailure, RefusedFile, VfsError,
    take_page_failure,
};

const ROW_SENTINEL: &str = "ROW-SENTINEL-7d1f0c";
const SEARCH_SENTINEL: &str = "searchsentinelquokka";
const SECRET_SENTINEL: &[u8] = b"SECRET-SENTINEL-b04e";

/// Table `t` with `rows` rows of about 300 bytes, checkpointed into the
/// database file with an empty WAL.
fn populate(connection: &Connection, rows: i64) {
    connection
        .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
        .expect("create t");
    let transaction = connection.unchecked_transaction().expect("begin");
    for id in 0..rows {
        transaction
            .execute(
                "INSERT INTO t(id, v) VALUES (?1, ?2)",
                (id, format!("{id:>6}-{}", "x".repeat(300))),
            )
            .expect("insert");
    }
    transaction.commit().expect("commit");
    connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .expect("checkpoint");
}

/// A database with `rows` rows checkpointed, then `updates` committed
/// transactions of one row each left in the WAL, closed without a
/// checkpoint. Returns the WAL bytes.
fn database_with_wal(fixture: &mut Fixture, name: &str, rows: i64, updates: i64) -> Vec<u8> {
    let database = fixture.open(name, "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, rows);
    for update in 0..updates {
        connection
            .execute(
                "UPDATE t SET v = ?1 WHERE id = 1",
                [format!("update {update}")],
            )
            .expect("update");
    }
    keep_wal_on_close(&connection);
    drop(connection);
    std::fs::read(wal_path(&fixture.path(name))).expect("read the WAL")
}

/// Rows `1` and `LAST_ROW_PAGE_ID` of a table from [`populate`] with
/// [`ROWS_ON_SEVERAL_PAGES`] rows sit on two different leaf pages.
const ROWS_ON_SEVERAL_PAGES: i64 = 200;
const LAST_ROW_PAGE_ID: i64 = 150;

/// Updates rows 1 and [`LAST_ROW_PAGE_ID`] to `label` followed by the id.
fn update_two_leaves(connection: &Connection, label: &str) {
    connection
        .execute(
            "UPDATE t SET v = ?1 || id WHERE id IN (1, ?2)",
            (label, LAST_ROW_PAGE_ID),
        )
        .expect("update two leaves");
}

fn frame_count(wal: &[u8]) -> usize {
    (wal.len() - WAL_HEADER_LEN) / FRAME_LEN
}

fn frame_offset(index: usize) -> usize {
    WAL_HEADER_LEN + index * FRAME_LEN
}

#[test]
fn sentinels_never_reach_the_disk_in_clear() {
    let mut fixture = Fixture::new("sentinels");
    let path = fixture.path("sentinels.db");
    let database = fixture.open("sentinels.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    connection
        .execute_batch(
            "CREATE TABLE messages(id INTEGER PRIMARY KEY, subject TEXT);
             CREATE VIRTUAL TABLE search USING fts5(body);
             CREATE TABLE secrets(name TEXT, value BLOB);",
        )
        .expect("schema");
    let write = |round: i64| {
        let transaction = connection.unchecked_transaction().expect("begin");
        for id in 0..200 {
            transaction
                .execute(
                    "INSERT INTO messages(subject) VALUES (?1)",
                    [format!("{ROW_SENTINEL} round {round} message {id}")],
                )
                .expect("row");
            transaction
                .execute(
                    "INSERT INTO search(body) VALUES (?1)",
                    [format!("hello {SEARCH_SENTINEL} number {id}")],
                )
                .expect("search row");
        }
        transaction
            .execute(
                "INSERT INTO secrets(name, value) VALUES ('key', ?1)",
                [SECRET_SENTINEL],
            )
            .expect("secret");
        transaction.commit().expect("commit");
    };
    write(0);
    connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .expect("checkpoint");
    write(1);
    let found: i64 = connection
        .query_row(
            "SELECT count(*) FROM search WHERE search MATCH ?1",
            [SEARCH_SENTINEL],
            |row| row.get(0),
        )
        .expect("search");
    assert_eq!(found, 400);
    keep_wal_on_close(&connection);
    drop(connection);
    drop(database);

    let main = std::fs::read(&path).expect("database file");
    let wal = std::fs::read(wal_path(&path)).expect("WAL");
    assert!(
        main.len() >= 10 * PAGE_SIZE,
        "the rows reached the database file"
    );
    assert!(frame_count(&wal) >= 10, "the second round is in the WAL");
    for (file, bytes) in [("database", &main), ("WAL", &wal)] {
        for sentinel in [
            ROW_SENTINEL.as_bytes(),
            SEARCH_SENTINEL.as_bytes(),
            SECRET_SENTINEL,
        ] {
            assert!(
                !contains(bytes, sentinel),
                "{} in clear in the {file}",
                String::from_utf8_lossy(sentinel)
            );
        }
    }
    assert!(!contains(&main, b"SQLite format 3"), "page 1 is sealed");
    assert!(!shm_path(&path).exists(), "no shared-memory file");
    let mut files: Vec<String> = std::fs::read_dir(fixture.data_directory())
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    assert_eq!(files, ["sentinels.db", "sentinels.db-wal"]);

    let database = fixture.open("sentinels.db", "account/1", &[1]);
    let connection = database.connect().expect("reconnect");
    let secret: Vec<u8> = connection
        .query_row("SELECT value FROM secrets LIMIT 1", [], |row| row.get(0))
        .expect("secret");
    assert_eq!(secret, SECRET_SENTINEL);
}

#[test]
fn a_flipped_bit_in_any_page_of_the_database_file_fails_the_read() {
    let mut fixture = Fixture::new("flip-main");
    let path = fixture.path("flip.db");
    {
        let database = fixture.open("flip.db", "account/1", &[1]);
        let connection = database.connect().expect("connect");
        populate(&connection, 60);
    }
    let original = std::fs::read(&path).expect("database file");
    assert!(!wal_path(&path).exists(), "the WAL was checkpointed away");
    let pages = original.len() / PAGE_SIZE;
    assert!(pages >= 5);
    let positions = (0..PAGE_SIZE)
        .step_by(1021)
        .chain((PAGE_SIZE - 32..PAGE_SIZE).step_by(3));
    let positions: Vec<usize> = positions.collect();
    for page in 0..pages {
        for (round, &position) in positions.iter().enumerate() {
            let mut tampered = original.clone();
            tampered[page * PAGE_SIZE + position] ^= 1 << (round % 8);
            std::fs::write(&path, &tampered).expect("tamper");
            let database = fixture.open("flip.db", "account/1", &[1]);
            let failure = page_failure(connect_and_read(&database));
            assert!(
                matches!(
                    failure,
                    PageFailure::Authentication {
                        role: FileRole::Database,
                        ..
                    } | PageFailure::UnknownFormat { .. }
                        | PageFailure::UnknownGeneration { .. }
                ),
                "page {page} byte {position}: {failure:?}"
            );
        }
    }
    std::fs::write(&path, &original).expect("restore");
    let database = fixture.open("flip.db", "account/1", &[1]);
    assert_eq!(connect_and_read(&database).expect("intact"), pages);
}

/// Commits of one frame each that [`database_with_wal`] leaves in the WAL.
const UPDATES: i64 = 4;

#[test]
fn a_flipped_bit_in_a_wal_frame_page_fails_the_read_except_in_the_torn_tail() {
    let mut fixture = Fixture::new("flip-wal");
    let wal = database_with_wal(&mut fixture, "flip.db", 30, UPDATES);
    let wal_file = wal_path(&fixture.path("flip.db"));
    let frames = frame_count(&wal);
    assert_eq!(frames, UPDATES as usize, "one frame per update");
    // A frame that opens after a later commit proves damage: every frame
    // but the last two.
    for frame in 0..frames - 2 {
        for (round, position) in (FRAME_HEADER_LEN..FRAME_LEN).step_by(1031).enumerate() {
            let mut tampered = wal.clone();
            tampered[frame_offset(frame) + position] ^= 1 << (round % 8);
            std::fs::write(&wal_file, &tampered).expect("tamper");
            let database = fixture.open("flip.db", "account/1", &[1]);
            let failure = page_failure(connect_and_read(&database));
            assert!(
                matches!(
                    failure,
                    PageFailure::Authentication {
                        role: FileRole::Wal,
                        ..
                    }
                ),
                "frame {frame} byte {position}: {failure:?}"
            );
        }
    }
    // Nothing proves the last commit was synced, so a flip in it, or in
    // the commit before when the last one opens, cannot be told from a
    // torn write: the WAL ends at the commit before the flipped frame, and
    // no altered data is returned.
    for frame in frames - 2..frames {
        let mut tampered = wal.clone();
        tampered[frame_offset(frame) + FRAME_HEADER_LEN + 100] ^= 1;
        std::fs::write(&wal_file, &tampered).expect("tamper");
        let database = fixture.open("flip.db", "account/1", &[1]);
        let connection = database.connect().expect("connect");
        assert_eq!(value_of(&connection, 1), format!("update {}", frame - 1));
        assert_eq!(database.torn_frames(), 1);
    }
}

#[test]
fn a_changed_wal_frame_header_field_is_an_error_not_a_shorter_wal() {
    let mut fixture = Fixture::new("header");
    let wal = database_with_wal(&mut fixture, "header.db", 30, UPDATES);
    let wal_file = wal_path(&fixture.path("header.db"));
    let frames = frame_count(&wal);
    // The last two frames follow the torn-tail rule, as above.
    for frame in 0..frames - 2 {
        // Page number, commit size, both salts and both checksum words.
        for field in (0..FRAME_HEADER_LEN).step_by(4) {
            for bit in [0, 7] {
                let mut tampered = wal.clone();
                tampered[frame_offset(frame) + field + 3] ^= 1 << bit;
                std::fs::write(&wal_file, &tampered).expect("tamper");
                let database = fixture.open("header.db", "account/1", &[1]);
                let failure = page_failure(connect_and_read(&database));
                assert!(
                    matches!(
                        failure,
                        PageFailure::Authentication {
                            role: FileRole::Wal,
                            ..
                        }
                    ),
                    "frame {frame} field {field}: {failure:?}"
                );
            }
        }
    }
    std::fs::write(&wal_file, &wal).expect("restore");
    let database = fixture.open("header.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    assert_eq!(value_of(&connection, 1), "update 3");
}

/// The vfs cannot tell this WAL from a shorter one; the store's freshness
/// records can, past their granularity (`tabellarius-store`,
/// `freshness_tests::a_wal_cut_off_or_ignored_past_the_granularity_is_refused`).
#[test]
fn a_changed_wal_file_header_reads_as_a_shorter_wal_which_the_store_records_cover() {
    let mut fixture = Fixture::new("wal-header");
    let wal = database_with_wal(&mut fixture, "wal-header.db", 30, 2);
    let mut tampered = wal.clone();
    tampered[16] ^= 1;
    std::fs::write(wal_path(&fixture.path("wal-header.db")), &tampered).expect("tamper");
    let database = fixture.open("wal-header.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    assert_eq!(
        value_of(&connection, 1),
        format!("{:>6}-{}", 1, "x".repeat(300)),
        "the WAL is ignored: a known limit of this layer, listed under freshness"
    );
}

#[test]
fn a_torn_last_frame_ends_the_wal_at_the_previous_commit() {
    let mut fixture = Fixture::new("torn");
    let wal = database_with_wal(&mut fixture, "torn.db", 30, 3);
    let wal_file = wal_path(&fixture.path("torn.db"));
    let last_page = frame_offset(frame_count(&wal) - 1) + FRAME_HEADER_LEN;
    let first_page = frame_offset(0) + FRAME_HEADER_LEN;
    let older_second_half = wal[first_page + PAGE_SIZE / 2..first_page + PAGE_SIZE].to_vec();
    let tears: [(&str, Vec<u8>); 3] = [
        ("second half never written", vec![0; PAGE_SIZE / 2]),
        (
            "second half left from an older sealed page",
            older_second_half,
        ),
        ("never written", vec![0; PAGE_SIZE]),
    ];
    for (tear, tail) in tears {
        let mut torn = wal.clone();
        let page_end = last_page + PAGE_SIZE;
        torn[page_end - tail.len()..page_end].copy_from_slice(&tail);
        std::fs::write(&wal_file, &torn).expect("tear");
        let database = fixture.open("torn.db", "account/1", &[1]);
        let connection = database
            .connect()
            .unwrap_or_else(|error| panic!("{tear}: {error}"));
        assert_eq!(value_of(&connection, 1), "update 1", "{tear}");
        assert_eq!(database.torn_frames(), 1, "{tear}");
        assert_eq!(
            read_every_page(&connection).map(|_| ()).ok(),
            Some(()),
            "{tear}"
        );
        drop(connection);
    }
}

#[test]
fn a_torn_first_frame_ends_the_wal_before_it() {
    let mut fixture = Fixture::new("torn-first");
    let wal = database_with_wal(&mut fixture, "torn.db", 30, 1);
    assert_eq!(frame_count(&wal), 1);
    let mut torn = wal.clone();
    let page_end = frame_offset(0) + FRAME_LEN;
    torn[page_end - PAGE_SIZE / 2..page_end].fill(0);
    std::fs::write(wal_path(&fixture.path("torn.db")), &torn).expect("tear");
    let database = fixture.open("torn.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    assert_eq!(
        value_of(&connection, 1),
        format!("{:>6}-{}", 1, "x".repeat(300))
    );
    assert_eq!(database.torn_frames(), 1);
}

#[test]
fn a_torn_frame_before_intact_frames_of_an_unfinished_transaction_is_a_torn_tail() {
    let mut fixture = Fixture::new("out-of-order");
    let path = fixture.path("order.db");
    let unfinished = {
        let database = fixture.open("order.db", "account/1", &[1]);
        let connection = database.connect().expect("connect");
        populate(&connection, ROWS_ON_SEVERAL_PAGES);
        update_two_leaves(&connection, "committed ");
        let committed_frames = frame_count(&std::fs::read(wal_path(&path)).expect("WAL"));
        let transaction = connection.unchecked_transaction().expect("begin");
        update_two_leaves(&transaction, "unfinished ");
        connection.cache_flush().expect("spill the transaction");
        // The WAL file carries no lock, so it can be read while open: as
        // a power cut would leave it, before the commit.
        let wal = std::fs::read(wal_path(&path)).expect("WAL mid-transaction");
        drop(transaction);
        keep_wal_on_close(&connection);
        (wal, committed_frames)
    };
    let (mut wal, committed_frames) = unfinished;
    assert!(
        frame_count(&wal) >= committed_frames + 2,
        "two frames of the unfinished transaction"
    );
    let torn_page_end = frame_offset(committed_frames) + FRAME_LEN;
    wal[torn_page_end - PAGE_SIZE / 2..torn_page_end].fill(0);
    std::fs::write(wal_path(&path), &wal).expect("tear the first frame");
    let database = fixture.open("order.db", "account/1", &[1]);
    let connection = database
        .connect()
        .expect("an intact later frame proves nothing");
    assert_eq!(value_of(&connection, 1), "committed 1");
    assert_eq!(
        value_of(&connection, LAST_ROW_PAGE_ID),
        format!("committed {LAST_ROW_PAGE_ID}")
    );
    assert_eq!(database.torn_frames(), 1);
}

#[test]
fn a_commit_that_rewrites_checksums_is_whole_on_disk_when_it_returns() {
    let mut fixture = Fixture::new("recksum");
    let path = fixture.path("recksum.db");
    let database = fixture.open("recksum.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, ROWS_ON_SEVERAL_PAGES);
    // Without a sync at the commit, only the writes themselves put the
    // rewritten headers on disk.
    connection
        .pragma_update(None, "synchronous", "NORMAL")
        .expect("no sync at commit");
    let transaction = connection.unchecked_transaction().expect("begin");
    update_two_leaves(&transaction, "first ");
    connection
        .cache_flush()
        .expect("write both leaves to the WAL");
    // Both leaves change again: at the commit SQLite rewrites the first
    // one in place, then every frame header from it on.
    update_two_leaves(&transaction, "second ");
    transaction.commit().expect("commit");
    let wal_at_commit = std::fs::read(wal_path(&path)).expect("WAL after the commit");
    keep_wal_on_close(&connection);
    drop(connection);
    drop(database);
    // As if the process died right after the commit returned.
    std::fs::write(wal_path(&path), &wal_at_commit).expect("restore the WAL at the commit");
    let database = fixture.open("recksum.db", "account/1", &[1]);
    let connection = database.connect().expect("reconnect");
    assert_eq!(value_of(&connection, 1), "second 1");
    assert_eq!(
        value_of(&connection, LAST_ROW_PAGE_ID),
        format!("second {LAST_ROW_PAGE_ID}")
    );
    assert_eq!(database.torn_frames(), 0);
}

#[test]
fn a_transaction_that_spills_and_rewrites_its_pages_keeps_its_rows() {
    let mut fixture = Fixture::new("spill");
    let rows = 3000;
    {
        let database = fixture.open("spill.db", "account/1", &[1]);
        let connection = database.connect().expect("connect");
        connection
            .pragma_update(None, "cache_size", 8)
            .expect("a cache that spills");
        connection
            .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            .expect("create");
        let transaction = connection.unchecked_transaction().expect("begin");
        for id in 0..rows {
            transaction
                .execute(
                    "INSERT INTO t(id, v) VALUES (?1, ?2)",
                    (id, "s".repeat(300)),
                )
                .expect("insert");
        }
        transaction
            .execute("UPDATE t SET v = 'rewritten ' || id", [])
            .expect("rewrite every page written so far");
        transaction.commit().expect("commit");
        keep_wal_on_close(&connection);
    }
    let database = fixture.open("spill.db", "account/1", &[1]);
    let connection = database.connect().expect("reconnect");
    let rewritten: i64 = connection
        .query_row(
            "SELECT count(*) FROM t WHERE v = 'rewritten ' || id",
            [],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(rewritten, rows);
    assert_eq!(database.torn_frames(), 0);
}

#[test]
fn page_one_committed_over_a_frame_of_a_rolled_back_transaction_keeps_its_rows() {
    let mut fixture = Fixture::new("reused-frame");
    let path = fixture.path("reused.db");
    let rows = 3000;
    let database = fixture.open("reused.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, rows);
    connection
        .pragma_update(None, "cache_size", 8)
        .expect("a cache that spills");
    // Leaves rewritten in place, page one untouched: they spill to the
    // WAL, then the transaction rolls back and leaves its frames there.
    let transaction = connection.unchecked_transaction().expect("begin");
    transaction
        .execute("UPDATE t SET v = upper(v)", [])
        .expect("rewrite every leaf");
    let spilled = frame_count(&std::fs::read(wal_path(&path)).expect("WAL"));
    assert!(spilled > 0, "the update spilled no frame");
    transaction.rollback().expect("roll back");
    // The next commit grows the file, so its first frame, which takes the
    // first index the rolled-back transaction used, is page one.
    connection
        .execute(
            "INSERT INTO t(id, v) VALUES (?1, ?2)",
            (rows, "g".repeat(3000)),
        )
        .expect("a commit whose first frame is page one");
    drop(connection);
    drop(database);
    let database = fixture.open("reused.db", "account/1", &[1]);
    let connection = database.connect().expect("reconnect");
    let kept: i64 = connection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("count");
    assert_eq!(kept, rows + 1);
}

#[test]
fn a_page_rewritten_over_a_damaged_frame_of_its_transaction_fails_the_commit() {
    let mut fixture = Fixture::new("frame-rewrite");
    let path = fixture.path("rewrite.db");
    let database = fixture.open("rewrite.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, ROWS_ON_SEVERAL_PAGES);
    let transaction = connection.unchecked_transaction().expect("begin");
    update_two_leaves(&transaction, "first ");
    connection
        .cache_flush()
        .expect("write both leaves to the WAL");
    let mut wal = std::fs::read(wal_path(&path)).expect("WAL");
    for frame in 0..frame_count(&wal) {
        wal[frame_offset(frame) + FRAME_HEADER_LEN + 100] ^= 1;
    }
    std::fs::write(wal_path(&path), &wal).expect("damage the transaction's frames");
    update_two_leaves(&transaction, "second ");
    let failure = page_failure(transaction.commit().map_err(VfsError::from));
    assert!(
        matches!(
            failure,
            PageFailure::FrameRewrite {
                failure: OpenFailure::Authentication,
                ..
            }
        ),
        "{failure:?}"
    );
}

#[test]
fn a_wrong_key_scope_or_generation_fails_before_any_row() {
    let mut fixture = Fixture::new("wrong-key");
    database_with_wal(&mut fixture, "keys.db", 20, 2);
    let path = fixture.path("keys.db");

    let mut other = Fixture::new("wrong-key-other");
    let other_keyring = other.keyring(&[1]);
    let database = EncryptedDatabase::open(&path, "account/1", &other_keyring, &OpenOptions::new())
        .expect("open");
    assert!(matches!(
        page_failure(database.connect()),
        PageFailure::Authentication { .. }
    ));

    let database = fixture.open("keys.db", "account/2", &[1]);
    assert!(matches!(
        page_failure(database.connect()),
        PageFailure::Authentication { .. }
    ));

    let database = fixture.open("keys.db", "account/1", &[2]);
    assert!(matches!(
        page_failure(database.connect()),
        PageFailure::UnknownGeneration { generation: 1, .. }
    ));

    let database = fixture.open("keys.db", "account/1", &[1]);
    let connection = database.connect().expect("the right keys open");
    assert_eq!(value_of(&connection, 1), "update 1");
}

#[test]
fn sorts_and_index_builds_stay_in_memory() {
    let mut fixture = Fixture::new("temp");
    let database = fixture.open("temp.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    let temp_store: i64 = connection
        .pragma_query_value(None, "temp_store", |row| row.get(0))
        .expect("temp_store");
    assert_eq!(temp_store, 2, "PRAGMA temp_store reports memory");
    // Even asked for files, SQLITE_TEMP_STORE=3 keeps temporary data in
    // memory: a temporary file would reach the VFS, which refuses it.
    connection
        .pragma_update(None, "temp_store", "FILE")
        .expect("ask for files");
    connection
        .pragma_update(None, "cache_size", 16)
        .expect("small cache");
    connection
        .execute_batch(
            "CREATE TABLE big(a INTEGER, b TEXT);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
             INSERT INTO big SELECT i, hex(randomblob(40)) FROM n;
             CREATE INDEX big_b ON big(b);
             CREATE TEMP TABLE scratch AS SELECT * FROM big;",
        )
        .expect("index build and temporary table");
    let sorted: i64 = connection
        .query_row(
            "SELECT count(*) FROM (SELECT b, a FROM big ORDER BY substr(b, 7), a DESC)",
            [],
            |row| row.get(0),
        )
        .expect("large sort");
    assert_eq!(sorted, 60000);
    assert_eq!(take_page_failure(), None, "the VFS refused nothing");
    let files: Vec<_> = std::fs::read_dir(fixture.data_directory())
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(files.len(), 2, "only the database and its WAL: {files:?}");
}

#[test]
fn a_rollback_journal_an_attached_file_and_a_second_opener_are_refused() {
    let mut fixture = Fixture::new("refused");
    let database = fixture.open("refused.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, 5);

    let attached = fixture.path("attached.db").display().to_string();
    let copy = fixture.path("copy.db").display().to_string();
    let uri = |name: &str, parameters: &str| format!("file:{name}?{parameters}");
    let statements = [
        format!("ATTACH '{attached}' AS other"),
        format!("ATTACH '{}' AS other", uri(&attached, "vfs=unix")),
        format!("ATTACH '{}' AS other", uri(&attached, "psow=0")),
        format!("VACUUM INTO '{copy}'"),
        format!("VACUUM INTO '{}'", uri(&copy, "vfs=unix")),
    ];
    for statement in &statements {
        let refused = connection
            .execute_batch(statement)
            .expect_err("the authorizer refuses");
        assert_eq!(
            refused.sqlite_error_code(),
            Some(ErrorCode::AuthorizationForStatementDenied),
            "{statement}"
        );
    }
    let plain_vacuum = connection.execute_batch("VACUUM");
    assert!(plain_vacuum.is_ok(), "{plain_vacuum:?}");
    // The VFS refuses the file too, should the authorizer be replaced.
    let mut unguarded = database.connect().expect("connect");
    unguarded
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .expect("drop the authorizer");
    let attached_anyway = unguarded
        .execute_batch(&statements[0])
        .map_err(VfsError::from);
    assert_eq!(
        page_failure(attached_anyway),
        PageFailure::RefusedFile(RefusedFile::WithoutKeys)
    );
    drop(unguarded);
    assert!(
        !fixture.path("attached.db").exists() && !fixture.path("copy.db").exists(),
        "no file was written outside the VFS"
    );
    let uri_path = std::path::PathBuf::from(uri(
        &fixture.path("uri.db").display().to_string(),
        "vfs=unix",
    ));
    let keyring = fixture.keyring(&[1]);
    assert!(matches!(
        EncryptedDatabase::open(&uri_path, "account/1", &keyring, &OpenOptions::new()),
        Err(VfsError::UriPath { .. })
    ));

    let second = fixture.open("refused.db", "account/1", &[1]);
    assert!(matches!(
        second.connect(),
        Err(VfsError::OpenUnderOtherKeys { .. })
    ));

    let rollback_mode: Result<String, VfsError> = connection
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .map_err(VfsError::from);
    assert_eq!(
        page_failure(rollback_mode),
        PageFailure::RefusedFile(RefusedFile::MainJournal)
    );
}

#[test]
fn a_temporary_database_lives_in_memory_and_creates_no_file() {
    let mut fixture = Fixture::new("temp-db");
    let database = fixture.open("temp-db.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    connection
        .execute_batch(
            "ATTACH '' AS scratch;
             CREATE TABLE scratch.notes(body TEXT);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
             INSERT INTO scratch.notes SELECT hex(randomblob(64)) FROM n;",
        )
        .expect("a temporary database in memory");
    assert_eq!(take_page_failure(), None);
    let files = std::fs::read_dir(fixture.data_directory())
        .expect("list")
        .count();
    assert_eq!(files, 2, "only the database and its WAL");
}

#[test]
fn sqlite_dbpage_is_read_only_outside_the_sweep() {
    let mut fixture = Fixture::new("defensive");
    let database = fixture.open("defensive.db", "account/1", &[1]);
    let connection = database.connect().expect("connect");
    populate(&connection, 5);
    let write_page = "UPDATE sqlite_dbpage SET data = data WHERE pgno = 1";
    assert!(connection.execute(write_page, []).is_err());
    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    let report = database
        .sweep_step(&connection, 16)
        .expect("the sweep runs on the same connection");
    assert!(report.rewritten > 0);
    assert!(
        connection.execute(write_page, []).is_err(),
        "the sweep puts the guard back"
    );
    assert!(read_every_page(&connection).expect("reading stays allowed") > 0);
}

#[test]
fn a_write_after_the_seal_ceiling_of_a_resumed_count_fails() {
    let mut fixture = Fixture::new("resumed-count");
    let keyring = fixture.keyring(&[1]);
    let generation_1 = KeyGeneration::new(1).expect("generation");
    let ceiling = 1000;
    let left = 30;
    let options = OpenOptions::new()
        .seal_ceiling(SealCeiling::new(ceiling).expect("ceiling"))
        .seals_made(generation_1, ceiling - left);
    let database =
        EncryptedDatabase::open(fixture.path("resumed.db"), "account/1", &keyring, &options)
            .expect("open");
    assert_eq!(database.seal_counts()[&generation_1], ceiling - left);
    let connection = database.connect().expect("connect");
    connection
        .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
        .expect("create");
    let mut inserted: u64 = 0;
    let failure = loop {
        match connection
            .execute("INSERT INTO t(v) VALUES ('row')", [])
            .map_err(VfsError::from)
        {
            Ok(_) => inserted += 1,
            Err(error) => break error.page_failure(),
        }
        assert!(inserted <= left, "more writes than seals left");
    };
    assert_eq!(
        failure,
        Some(PageFailure::SealCeilingReached {
            generation: 1,
            ceiling
        })
    );
    assert!(inserted > 0);
    assert_eq!(database.seal_counts()[&generation_1], ceiling);
}

#[test]
fn the_seal_ceiling_stops_writes_with_a_typed_error_until_a_new_generation() {
    let mut fixture = Fixture::new("ceiling");
    let keyring = fixture.keyring(&[1]);
    let ceiling = 40;
    let options = OpenOptions::new().seal_ceiling(SealCeiling::new(ceiling).expect("ceiling"));
    let database =
        EncryptedDatabase::open(fixture.path("ceiling.db"), "account/1", &keyring, &options)
            .expect("open");
    let connection = database.connect().expect("connect");
    connection
        .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
        .expect("create");
    let mut inserted = 0;
    let failure = loop {
        let result = connection
            .execute("INSERT INTO t(v) VALUES ('row')", [])
            .map_err(VfsError::from);
        match result {
            Ok(_) => inserted += 1,
            Err(error) => break error.page_failure(),
        }
        assert!(inserted < 1000, "the ceiling never stopped a write");
    };
    assert_eq!(
        failure,
        Some(PageFailure::SealCeilingReached {
            generation: 1,
            ceiling
        })
    );
    let generation_1 = KeyGeneration::new(1).expect("generation");
    assert_eq!(database.seal_counts()[&generation_1], ceiling);
    let again = connection
        .execute("INSERT INTO t(v) VALUES ('again')", [])
        .map_err(VfsError::from);
    assert!(matches!(
        page_failure(again),
        PageFailure::SealCeilingReached { generation: 1, .. }
    ));
    assert_eq!(database.seal_counts()[&generation_1], ceiling, "no wrap");

    database
        .add_generation(&fixture.dek(2), 0)
        .expect("add generation 2");
    database
        .switch_to_newest(&connection)
        .expect("switch despite the exhausted key");
    connection
        .execute("INSERT INTO t(v) VALUES ('after the switch')", [])
        .expect("writes resume under generation 2");
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, inserted + 1);
}

/// Breaks the first half of page 1 of the database file, as a checkpoint
/// torn while writing it would.
fn tear_page_one(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).expect("database file");
    for byte in &mut bytes[..PAGE_SIZE / 2] {
        *byte ^= 0x5a;
    }
    std::fs::write(path, &bytes).expect("page 1 torn");
}

/// The page numbers of the frames of `wal`.
fn frame_pages(wal: &[u8]) -> Vec<u32> {
    (0..(wal.len() - WAL_HEADER_LEN) / FRAME_LEN)
        .map(|frame| {
            let start = WAL_HEADER_LEN + frame * FRAME_LEN;
            u32::from_be_bytes(wal[start..start + 4].try_into().expect("page number"))
        })
        .collect()
}

/// Story 1.20, found by the torn writes of the forced kills: SQLite reads
/// the database header from the file itself before it looks at the WAL.
#[test]
fn a_checkpoint_torn_at_page_one_reads_page_one_from_the_wal_and_writes_it_back() {
    let mut fixture = Fixture::new("torn-page-one");
    let path = fixture.path("torn.db");
    {
        let database = fixture.open("torn.db", "global", &[1]);
        let connection = database.connect().expect("connect");
        populate(&connection, 30);
        connection
            .execute_batch("CREATE TABLE u(x); INSERT INTO u VALUES ('after the checkpoint');")
            .expect("schema change in the WAL");
        keep_wal_on_close(&connection);
    }
    let wal = std::fs::read(wal_path(&path)).expect("WAL");
    assert!(frame_pages(&wal).contains(&1), "the WAL holds page 1");
    tear_page_one(&path);

    // A wrong scope fails page 2 too, so it fails before the WAL is read
    // and leaves it as it is.
    let wrong = fixture.open("torn.db", "queue", &[1]);
    assert!(matches!(
        page_failure(wrong.connect()),
        PageFailure::Authentication { offset: 0, .. }
    ));
    drop(wrong);
    assert_eq!(std::fs::read(wal_path(&path)).expect("WAL"), wal);

    let database = fixture.open("torn.db", "global", &[1]);
    let inspection = database.inspect().expect("inspect");
    let rows: i64 = inspection
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .expect("read through the inspection");
    assert_eq!(rows, 30);
    drop(inspection);
    let connection = database
        .connect()
        .expect("connect: the checkpoint writes page 1 back");
    let kept: String = connection
        .query_row("SELECT x FROM u", [], |row| row.get(0))
        .expect("the change in the WAL");
    assert_eq!(kept, "after the checkpoint");
    drop(connection);
    drop(database);
    assert_eq!(
        std::fs::metadata(wal_path(&path)).map_or(0, |wal| wal.len()),
        0,
        "checkpointed away"
    );
    let database = fixture.open("torn.db", "global", &[1]);
    assert!(connect_and_read(&database).expect("page 1 authenticates again") > 1);
}

#[test]
fn a_damaged_page_one_the_wal_does_not_hold_fails_the_read() {
    let mut fixture = Fixture::new("damaged-page-one");
    let wal = database_with_wal(&mut fixture, "damaged.db", 30, 2);
    assert!(
        !frame_pages(&wal).contains(&1),
        "the WAL does not hold page 1"
    );
    tear_page_one(&fixture.path("damaged.db"));
    let database = fixture.open("damaged.db", "account/1", &[1]);
    assert_eq!(
        page_failure(connect_and_read(&database)),
        PageFailure::Authentication {
            role: FileRole::Database,
            offset: 0,
        }
    );
}

/// Story 1.20: a database whose file holds page 1 alone, torn at its first
/// checkpoint, proves its keys by the WAL's first frame.
#[test]
fn a_young_database_torn_at_its_first_checkpoint_opens_from_its_wal() {
    let mut fixture = Fixture::new("young-page-one");
    let path = fixture.path("young.db");
    {
        let database = fixture.open("young.db", "global", &[1]);
        drop(database.connect().expect("an empty database"));
    }
    assert_eq!(
        std::fs::metadata(&path).expect("file").len(),
        PAGE_SIZE as u64,
        "page 1 alone"
    );
    {
        let database = fixture.open("young.db", "global", &[1]);
        let connection = database.connect().expect("connect");
        connection
            .execute_batch("CREATE TABLE u(x); INSERT INTO u VALUES ('young');")
            .expect("its first rows, in the WAL");
        keep_wal_on_close(&connection);
    }
    let wal = std::fs::read(wal_path(&path)).expect("WAL");
    assert!(frame_pages(&wal).contains(&1), "the WAL holds page 1");
    tear_page_one(&path);

    for (scope, keys) in [("queue", &[1][..]), ("global", &[2][..])] {
        let wrong = fixture.open("young.db", scope, keys);
        assert!(
            matches!(
                page_failure(wrong.connect()),
                PageFailure::Authentication { offset: 0, .. }
                    | PageFailure::UnknownGeneration { offset: 0, .. }
            ),
            "{scope} {keys:?} fails at page 1"
        );
        drop(wrong);
        assert_eq!(
            std::fs::read(wal_path(&path)).expect("WAL"),
            wal,
            "{scope} {keys:?} leaves the WAL as it is"
        );
    }

    let database = fixture.open("young.db", "global", &[1]);
    let connection = database.connect().expect("opens from the WAL");
    let kept: String = connection
        .query_row("SELECT x FROM u", [], |row| row.get(0))
        .expect("its rows");
    assert_eq!(kept, "young");
}

#[test]
fn a_damaged_page_one_without_a_wal_fails_the_read() {
    let mut fixture = Fixture::new("young-no-wal");
    let path = fixture.path("young.db");
    {
        let database = fixture.open("young.db", "global", &[1]);
        drop(database.connect().expect("an empty database"));
    }
    assert!(
        !wal_path(&path).exists() || std::fs::metadata(wal_path(&path)).expect("WAL").len() == 0
    );
    tear_page_one(&path);
    let database = fixture.open("young.db", "global", &[1]);
    assert_eq!(
        page_failure(database.connect()),
        PageFailure::Authentication {
            role: FileRole::Database,
            offset: 0,
        }
    );
}

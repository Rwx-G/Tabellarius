//! A database opened for the first time on a full disk (story 1.20): the
//! switch to WAL mode writes page 1, and when that write fails the open
//! reports a full disk, never a refused rollback journal.

#![deny(unsafe_code)]
#![cfg(not(miri))]

mod common;

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use common::Fixture;
use rusqlite::ErrorCode;
use tabellarius_vfs::{EncryptedDatabase, OpenOptions, VfsError};

/// The environment variable naming a size-capped file system;
/// `scripts/check.sh` mounts one.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
/// Set by `scripts/check.sh` so the test fails, rather than skips, without
/// [`SMALL_FS`]; the `CI` variable has the same effect.
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";

/// Fills the file system holding `directory` until a write fails with no
/// space left; returns the filler.
fn fill(directory: &Path) -> PathBuf {
    let filler = directory.join("filler");
    let mut file = File::create(&filler).expect("filler");
    let block = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        match file.write(&block) {
            Ok(0) => break,
            Ok(count) => written += count as u64,
            Err(error) if error.kind() == io::ErrorKind::StorageFull => break,
            Err(error) => panic!("filling failed: {error}"),
        }
    }
    file.set_len(written).expect("filler length");
    file.sync_all().expect("filler synced");
    filler
}

fn is_disk_full(error: &VfsError) -> bool {
    matches!(
        error,
        VfsError::Sqlite(rusqlite::Error::SqliteFailure(failure, _))
            if failure.code == ErrorCode::DiskFull
    )
}

#[test]
fn the_first_open_on_a_full_disk_reports_a_full_disk_and_opens_once_there_is_space() {
    let Some(small_fs) = std::env::var_os(SMALL_FS) else {
        let required =
            std::env::var_os(REQUIRE_SMALL_FS).is_some() || std::env::var_os("CI").is_some();
        assert!(
            !required,
            "{SMALL_FS} must name a size-capped file system: scripts/check.sh mounts one"
        );
        eprintln!("skipped: {SMALL_FS} is not set; scripts/check.sh runs this test");
        return;
    };
    let mut fixture = Fixture::new("full-disk");
    let keyring = fixture.keyring(&[1]);
    let directory = PathBuf::from(small_fs).join(format!("vfs-full-disk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("directory on the small file system");
    // No space left at all. Story 1.15 measured 0 to 3 KiB left; tmpfs
    // counts its free space in whole 4 KiB pages, so freeing less than a
    // page of the filler frees nothing and those cases are this one: a
    // part of a page left free exists only on a block file system with
    // smaller blocks, which the nearly full runs of the forced kills reach
    // on ext4 (1 KiB blocks at that size).
    {
        let path = directory.join("full.db");
        // The store creates the file empty before it opens it.
        File::create(&path).expect("empty database file");
        let filler = fill(&directory);
        let database = EncryptedDatabase::open(&path, "account/1", &keyring, &OpenOptions::new())
            .expect("open");
        let refused = database
            .connect()
            .and_then(|connection| Ok(connection.execute_batch("CREATE TABLE t (v TEXT)")?));
        let error = refused.expect_err("no space left for page 1");
        assert!(is_disk_full(&error), "{error} ({:?})", error.page_failure());
        assert_eq!(error.page_failure(), None, "{error}");

        fs::remove_file(filler).expect("space back");
        let connection = database.connect().expect("opens once there is space");
        connection
            .execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('kept');")
            .expect("written once there is space");
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("journal mode");
        assert_eq!(mode, "wal");
        drop(connection);
        drop(database);
        fs::remove_file(&path).expect("database removed");
        let _ = fs::remove_file(common::wal_path(&path));
    }
    let _ = fs::remove_dir_all(&directory);
}

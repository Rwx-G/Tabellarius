//! Refusals that only a connection opened without [`configure`] can reach:
//! SQLite's own defaults (rollback journal) and a page 1 SQLite builds with
//! another page size or no reserved bytes; and the count of torn frames.

use std::path::PathBuf;

use tabellarius_crypto::{KeyGeneration, KeyKind, Keyring, MasterKeys, WrappedKey};

use super::*;
use crate::layout::LayoutError;

/// A KEK credential with one generation of 32 non-zero bytes.
fn kek_line() -> String {
    let key: String = (1..=32u8).map(|byte| format!("{byte:02x}")).collect();
    format!("1 {key}\n")
}

fn scratch(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "tabellarius-vfs-unit-{name}-{}",
        std::process::id()
    ));
    if directory.exists() {
        std::fs::remove_dir_all(&directory).expect("clear the scratch directory");
    }
    std::fs::create_dir_all(&directory).expect("create the scratch directory");
    directory
}

fn keyring(directory: &std::path::Path) -> Keyring {
    let credentials = directory.join("credentials");
    std::fs::create_dir_all(&credentials).expect("credentials directory");
    std::fs::write(credentials.join("tabellarius-master-key"), kek_line()).expect("credential");
    let master_keys = MasterKeys::load(
        Some(&credentials),
        &tabellarius_crypto::CredentialName::default(),
    )
    .expect("load the test KEK");
    let generation = KeyGeneration::new(1).expect("generation");
    let wrapped = master_keys
        .create_key(KeyKind::AccountDek, generation, b"unit")
        .expect("create a DEK");
    let wrapped = WrappedKey::from_bytes(&wrapped.to_bytes()).expect("wrapped DEK");
    let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
    keyring
        .insert(master_keys.unwrap_dek(&wrapped, b"unit").expect("unwrap"))
        .expect("insert");
    keyring
}

fn failure_of(result: Result<(), VfsError>) -> PageFailure {
    match result {
        Err(error) => error
            .page_failure()
            .unwrap_or_else(|| panic!("a VFS refusal, got {error}")),
        Ok(()) => panic!("the VFS should refuse"),
    }
}

fn write_table(connection: &Connection) -> Result<(), VfsError> {
    Ok(connection.execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")?)
}

#[test]
#[cfg_attr(miri, ignore = "calls into SQLite")]
fn a_rollback_journal_is_refused() {
    let directory = scratch("journal");
    let database = EncryptedDatabase::open(
        directory.join("journal.db"),
        "unit",
        &keyring(&directory),
        &OpenOptions::new(),
    )
    .expect("open");
    let connection = database.open_unconfigured().expect("connection");
    connection
        .pragma_update(None, "page_size", 4096)
        .expect("page size");
    assert_eq!(set_reserved_bytes(&connection, 32), ffi::SQLITE_OK);
    assert_eq!(
        failure_of(write_table(&connection)),
        PageFailure::RefusedFile(RefusedFile::MainJournal)
    );
    drop(connection);
    std::fs::remove_dir_all(&directory).expect("clean up");
}

#[test]
#[cfg_attr(miri, ignore = "calls into SQLite")]
fn a_page_one_without_the_sealed_layout_is_refused() {
    let directory = scratch("layout");
    let keyring = keyring(&directory);
    let cases = [
        ("large-pages.db", 8192, 32, LayoutError::PageSize(8192)),
        ("no-reserve.db", 4096, 0, LayoutError::ReservedBytes(0)),
    ];
    for (name, page_size, reserved, expected) in cases {
        let database =
            EncryptedDatabase::open(directory.join(name), "unit", &keyring, &OpenOptions::new())
                .expect("open");
        let connection = database.open_unconfigured().expect("connection");
        connection
            .pragma_update(None, "page_size", page_size)
            .expect("page size");
        assert_eq!(set_reserved_bytes(&connection, reserved), ffi::SQLITE_OK);
        connection
            .pragma_update_and_check(None, "journal_mode", "OFF", |row| row.get::<_, String>(0))
            .expect("no journal");
        assert_eq!(
            failure_of(write_table(&connection)),
            PageFailure::PageLayout(expected),
            "{name}"
        );
    }
    std::fs::remove_dir_all(&directory).expect("clean up");
}

#[test]
#[cfg_attr(miri, ignore = "calls into SQLite")]
fn a_torn_frame_found_again_by_a_later_recovery_counts_once() {
    let directory = scratch("torn-count");
    let database = EncryptedDatabase::open(
        directory.join("torn.db"),
        "unit",
        &keyring(&directory),
        &OpenOptions::new(),
    )
    .expect("open");
    let salts = [1, 2, 3, 4, 5, 6, 7, 8];
    database.state.count_torn_frame(salts, 3);
    database.state.count_torn_frame(salts, 3);
    assert_eq!(database.torn_frames(), 1);
    database.state.count_torn_frame(salts, 4);
    database.state.count_torn_frame([0; 8], 3);
    assert_eq!(database.torn_frames(), 3, "another frame, or another WAL");
    std::fs::remove_dir_all(&directory).expect("clean up");
}

/// SQLite alone reports the first failure and not the second.
#[cfg(feature = "fault-injection")]
#[test]
#[cfg_attr(miri, ignore = "calls into SQLite")]
fn a_commit_fails_when_its_wal_or_the_directory_that_names_it_is_not_synced() {
    use crate::faults::{WalSync, fail_sync};

    let directory = scratch("sync").canonicalize().expect("a path");
    let keyring = keyring(&directory);
    for (name, sync, code) in [
        ("file", WalSync::File, ffi::SQLITE_IOERR_FSYNC),
        ("directory", WalSync::Directory, ffi::SQLITE_IOERR_DIR_FSYNC),
    ] {
        let path = directory.join(format!("{name}.db"));
        let database =
            EncryptedDatabase::open(&path, "unit", &keyring, &OpenOptions::new()).expect("open");
        let connection = database.connect().expect("connection");
        fail_sync(&directory.join(format!("{name}.db-wal")), sync);
        let error = connection
            .execute_batch("CREATE TABLE t(x)")
            .expect_err("not synced");
        let reported = error.sqlite_error().map(|error| error.extended_code);
        assert_eq!(reported, Some(code), "{name}");
        connection
            .execute_batch("CREATE TABLE t(x)")
            .expect("synced");
    }
    std::fs::remove_dir_all(&directory).expect("clean up");
}

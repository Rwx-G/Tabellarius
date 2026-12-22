//! Helpers shared by the integration tests: a scratch directory with a
//! test KEK, DEK generations that can be unwrapped again, and file
//! inspection. Files are read and written only while no connection has
//! them open: closing any descriptor of a file drops the POSIX locks
//! SQLite holds on it in this process.

#![allow(
    dead_code,
    reason = "each test binary includes this module and uses part of it"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use rusqlite::config::DbConfig;
use tabellarius_crypto::{Dek, KeyGeneration, KeyKind, Keyring, MasterKeys, WrappedKey};
use tabellarius_vfs::{EncryptedDatabase, OpenOptions, PageFailure, VfsError};

pub const PAGE_SIZE: usize = 4096;
pub const WAL_HEADER_LEN: usize = 32;
pub const FRAME_HEADER_LEN: usize = 24;
pub const FRAME_LEN: usize = FRAME_HEADER_LEN + PAGE_SIZE;
/// Where the page format keeps the DEK generation: the last three bytes.
pub const GENERATION_BYTES: std::ops::Range<usize> = PAGE_SIZE - 3..PAGE_SIZE;

const DEK_CONTEXT: &[u8] = b"vfs integration test DEK";

pub struct Fixture {
    directory: PathBuf,
    master_keys: MasterKeys,
    wrapped: BTreeMap<u32, Vec<u8>>,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("tabellarius-vfs-it-{name}-{}", std::process::id()));
        if directory.exists() {
            std::fs::remove_dir_all(&directory).expect("clear the scratch directory");
        }
        let credentials = directory.join("credentials");
        std::fs::create_dir_all(&credentials).expect("credentials directory");
        std::fs::create_dir_all(directory.join("data")).expect("data directory");
        let key: String = (1..=32u8).map(|byte| format!("{byte:02x}")).collect();
        std::fs::write(
            credentials.join(tabellarius_crypto::CREDENTIAL_NAME),
            format!("1 {key}\n"),
        )
        .expect("write the test KEK");
        let master_keys = MasterKeys::load(
            Some(&credentials),
            &tabellarius_crypto::CredentialName::default(),
        )
        .expect("load the test KEK");
        Self {
            directory,
            master_keys,
            wrapped: BTreeMap::new(),
        }
    }

    pub fn data_directory(&self) -> PathBuf {
        self.directory.join("data")
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.data_directory().join(name)
    }

    /// The DEK of `generation`, created on first use and unwrapped again
    /// from its wrapped form on every call.
    pub fn dek(&mut self, generation: u32) -> Dek {
        let master_keys = &self.master_keys;
        let wrapped = self.wrapped.entry(generation).or_insert_with(|| {
            master_keys
                .create_key(
                    KeyKind::AccountDek,
                    KeyGeneration::new(generation).expect("generation"),
                    DEK_CONTEXT,
                )
                .expect("create a DEK")
                .to_bytes()
                .to_vec()
        });
        let wrapped = WrappedKey::from_bytes(wrapped).expect("wrapped DEK");
        self.master_keys
            .unwrap_dek(&wrapped, DEK_CONTEXT)
            .expect("unwrap the DEK")
    }

    /// A keyring holding `generations`.
    pub fn keyring(&mut self, generations: &[u32]) -> Keyring {
        let mut keyring = Keyring::new(KeyKind::AccountDek).expect("keyring");
        for &generation in generations {
            keyring.insert(self.dek(generation)).expect("insert a DEK");
        }
        keyring
    }

    /// Opens `name` under `generations` and `scope`.
    pub fn open(&mut self, name: &str, scope: &str, generations: &[u32]) -> EncryptedDatabase {
        let keyring = self.keyring(generations);
        EncryptedDatabase::open(self.path(name), scope, &keyring, &OpenOptions::new())
            .expect("open the database")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub fn wal_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

pub fn shm_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push("-shm");
    PathBuf::from(name)
}

/// Leaves the WAL in place when `connection` closes, as a crash would.
pub fn keep_wal_on_close(connection: &Connection) {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .expect("disable the checkpoint on close");
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Reads every page of the database through SQLite.
pub fn read_every_page(connection: &Connection) -> Result<usize, VfsError> {
    let mut statement = connection.prepare("SELECT data FROM sqlite_dbpage")?;
    let mut rows = statement.query([])?;
    let mut pages = 0;
    while let Some(row) = rows.next()? {
        let data: Vec<u8> = row.get(0)?;
        assert_eq!(data.len(), PAGE_SIZE);
        pages += 1;
    }
    Ok(pages)
}

/// The VFS reason behind `result`'s error.
pub fn page_failure<T: std::fmt::Debug>(result: Result<T, VfsError>) -> PageFailure {
    match result {
        Err(error) => error
            .page_failure()
            .unwrap_or_else(|| panic!("expected a VFS failure, got {error}")),
        Ok(value) => panic!("expected a VFS failure, got {value:?}"),
    }
}

/// Connects and reads every page.
pub fn connect_and_read(database: &EncryptedDatabase) -> Result<usize, VfsError> {
    let connection = database.connect()?;
    read_every_page(&connection)
}

/// The value of the row `id` of table `t`.
pub fn value_of(connection: &Connection, id: i64) -> String {
    connection
        .query_row("SELECT v FROM t WHERE id = ?1", [id], |row| row.get(0))
        .expect("read the row")
}

//! One database of the store (`global.db`, `queue.db`, an account's
//! `account.db` or the sample of Shadow mode): its write connection and writer queue, its read pool,
//! its journal buffer, its bookkeeping tables (versions, page-key state,
//! `oplog`, derived-table builders) and the tables of the families
//! registered for it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OptionalExtension, Transaction, TransactionBehavior};
use tabellarius_crypto::{Dek, KeyGeneration, Keyring, SealCeiling};
use tabellarius_types::actor::{Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    PAGE_KEY_ROTATION_SEALS, SNAPSHOT_READ_BLOCK_BYTES, SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION,
    STOPPABLE_READ_STEPS, STORE_READ_POOL_CONNECTIONS, STORE_WRITE_CONNECTIONS,
};
use tabellarius_vfs::{EncryptedDatabase, OpenOptions, PAGE_SIZE, Retirement, VfsError};
use tokio::sync::Semaphore;

use crate::blobs;
use crate::error::StoreError;
use crate::freshness::{self, CREATE_FRESHNESS, Found, Freshness};
use crate::intents::{CREATE_APPLIED_INTENTS, CREATE_INTENTS, records_intents};
use crate::journal::{CommitWhen, Journal, JournalFailureLog};
use crate::lock::DataDirectoryLock;
use crate::ops::{BlobKind, DatabaseKind};
use crate::pool::OnPool;
use crate::registry::{DerivedEntry, OPLOG_TABLE, Registry, quoted};
use crate::snapshot::Snapshot;
use crate::tree::{self, FileAccess};
use crate::tx::{Denial, Scope, TxError, WriteGuard, Written, nondeterministic_call, owns};
use crate::wall_clock::CREATE_WALL_CLOCK;
use crate::writer::WriterQueue;

/// The schema version this build writes, and the highest
/// `min_reader_version` it reads.
pub const SCHEMA_VERSION: u32 = 1;
/// The `min_reader_version` this build records in a new database: the
/// oldest build that reads what it writes.
pub const MIN_READER_VERSION: u32 = 1;

/// Seals reserved ahead of the count, beyond the room one commit needs,
/// each time the page-key state is persisted. A write renews the
/// reservation once less than half of it is left.
pub const SEAL_RESERVATION: u64 = 1 << 20;
/// Seals reserved ahead of the exact count by a clean close, enough for
/// the closing transaction and the checkpoint when its connection closes,
/// so a restart costs a few seals instead of a reservation.
pub const CLEAN_CLOSE_MARGIN: u64 = 256;

/// The page keys' seal ceiling, given to `vfs` at open; a reservation never
/// goes past it, since no page key seals past it.
const SEAL_CEILING: SealCeiling = SealCeiling::DEFAULT;

const _: () = assert!(
    PAGE_KEY_ROTATION_SEALS < SEAL_CEILING.get() - SEAL_RESERVATION,
    "AD-9: a page key rotates with a seal reservation to spare below its ceiling"
);

const _: () = assert!(
    STORE_WRITE_CONNECTIONS == 1,
    "AD-3: one write connection per database"
);
const _: () = assert!(
    STORE_READ_POOL_CONNECTIONS > 0,
    "a database needs at least one read connection"
);

/// The bookkeeping table of schema versions.
pub(crate) const VERSIONS_TABLE: &str = "store_versions";
/// The bookkeeping table of page-key seal counts.
pub(crate) const PAGE_KEYS_TABLE: &str = "store_page_keys";
/// The bookkeeping table of derived-table builders.
pub(crate) const DERIVED_BUILDERS_TABLE: &str = "store_derived_builders";

/// The bookkeeping table of the derived tables that wait for their builder:
/// which builder, and how far a build in steps got.
pub(crate) const DERIVED_BUILDS_TABLE: &str = "store_derived_builds";

/// The builder recorded for a derived table that waits for its own, or that
/// it is not done with. A build of before the builds in steps does not know
/// [`DERIVED_BUILDS_TABLE`], but drops each table recorded here that it does
/// not have, with the record: when it opened the database in between, and
/// committed ops without the rows of the table, the build starts again.
const UNFINISHED_BUILDER: (&str, u32) = ("unfinished", 0);

/// `PRAGMA cache_size` of every connection: negative values count KiB.
const CACHE_SIZE: i64 = -((SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION / 1024) as i64);

const CREATE_BOOKKEEPING: &str = "
    CREATE TABLE IF NOT EXISTS store_versions (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0),
        schema_version INTEGER NOT NULL,
        min_reader_version INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_page_keys (
        generation INTEGER PRIMARY KEY,
        seals_reserved INTEGER NOT NULL CHECK (seals_reserved >= 0),
        retired INTEGER NOT NULL CHECK (retired IN (0, 1))
    ) STRICT;
    CREATE TABLE IF NOT EXISTS oplog (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        family INTEGER NOT NULL,
        variant INTEGER NOT NULL,
        version INTEGER NOT NULL,
        origin INTEGER NOT NULL,
        principal BLOB NOT NULL,
        reason TEXT,
        client TEXT,
        at INTEGER NOT NULL,
        payload BLOB NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS oplog_kinds ON oplog (family, variant, version);
    CREATE INDEX IF NOT EXISTS oplog_actors ON oplog (origin, principal);
    CREATE TABLE IF NOT EXISTS store_derived_builders (
        derived_table TEXT PRIMARY KEY,
        builder TEXT NOT NULL,
        builder_version INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_derived_builds (
        derived_table TEXT PRIMARY KEY,
        builder TEXT NOT NULL,
        builder_version INTEGER NOT NULL,
        position INTEGER
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_consumer_watermarks (
        consumer TEXT NOT NULL,
        source TEXT NOT NULL,
        position INTEGER NOT NULL CHECK (position >= 0),
        PRIMARY KEY (consumer, source)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_snapshot_position (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0),
        position INTEGER NOT NULL CHECK (position >= 0)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_oplog_truncated (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0),
        floor INTEGER NOT NULL CHECK (floor >= 0)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_replay_in_progress (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0)
    ) STRICT;
";

/// The bookkeeping table of the latest verified backup snapshot position.
pub(crate) const SNAPSHOT_TABLE: &str = "store_snapshot_position";
/// The bookkeeping table of the position below which retention truncated
/// the `oplog`.
pub(crate) const TRUNCATION_TABLE: &str = "store_oplog_truncated";
/// The bookkeeping table marking a replay that has not finished.
pub(crate) const REPLAY_MARK_TABLE: &str = "store_replay_in_progress";

/// Records that the rows of `table` are what its registered builder gives,
/// in the transaction that built them (the one creating a new database's
/// tables, a rebuild, or the last step of a build in steps).
pub(crate) fn record_builder(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    table: &DerivedEntry,
) -> rusqlite::Result<()> {
    for name in table.tables() {
        forget_derived(transaction, name)?;
        transaction.execute(
            "INSERT INTO store_derived_builders (derived_table, builder, builder_version)
             VALUES (?1, ?2, ?3)",
            (name, table.builder, table.builder_version),
        )?;
    }
    Ok(())
}

/// Records that `table`, empty, waits for its registered builder, whatever
/// was recorded of it before.
pub(crate) fn record_awaited_build(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    table: &DerivedEntry,
) -> rusqlite::Result<()> {
    for name in table.tables() {
        forget_derived(transaction, name)?;
        transaction.execute(
            "INSERT INTO store_derived_builds (derived_table, builder, builder_version)
             VALUES (?1, ?2, ?3)",
            (name, table.builder, table.builder_version),
        )?;
        transaction.execute(
            "INSERT INTO store_derived_builders (derived_table, builder, builder_version)
             VALUES (?1, ?2, ?3)",
            (name, UNFINISHED_BUILDER.0, UNFINISHED_BUILDER.1),
        )?;
    }
    Ok(())
}

/// Deletes what the bookkeeping says of the derived table `name`.
fn forget_derived(transaction: &Transaction<'_>, name: &str) -> rusqlite::Result<()> {
    for table in [DERIVED_BUILDERS_TABLE, DERIVED_BUILDS_TABLE] {
        transaction.execute(
            &format!("DELETE FROM {table} WHERE derived_table = ?1"),
            [name],
        )?;
    }
    Ok(())
}

/// A derived table whose rows the registered builder did not build (AD-17):
/// a build with another builder name or version built them, or the table
/// was added to an existing database. It is reported at each open until its
/// builder built it; at the first one its table is dropped and created again
/// from the registered schema (which may have changed with the builder), so
/// it holds only the rows batches carry and those of the steps of a build in
/// steps until then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleDerived {
    /// The family owning the table.
    pub family: FamilyId,
    /// The table.
    pub table: &'static str,
    /// The registered builder's name.
    pub builder: &'static str,
    /// The registered builder's version.
    pub builder_version: u32,
    /// The builder name and version recorded with the rows that this open
    /// dropped; `None` when no builder had built them.
    pub recorded: Option<(String, u32)>,
}

impl StaleDerived {
    pub(crate) fn of(
        family: FamilyId,
        table: &DerivedEntry,
        recorded: Option<(String, u32)>,
    ) -> Self {
        Self {
            family,
            table: table.name,
            builder: table.builder,
            builder_version: table.builder_version,
            recorded,
        }
    }
}

/// The op kinds every build that opened the store could emit, in
/// `global.db`: a later open by a build that cannot read one of them is
/// refused, whichever database holds the op.
pub(crate) const OP_KINDS_TABLE: &str = "store_op_kinds";

const CREATE_OP_KINDS: &str = "
    CREATE TABLE IF NOT EXISTS store_op_kinds (
        family INTEGER NOT NULL,
        variant INTEGER NOT NULL,
        version INTEGER NOT NULL,
        PRIMARY KEY (family, variant, version)
    ) STRICT;
";

/// The blob collection marks of a database naming blobs (see
/// [`names_blobs`], AD-8): when the collection first found each
/// blob or temporary file unreferenced, by its path in the blob directory.
pub(crate) const BLOB_MARKS_TABLE: &str = "store_blob_marks";

const CREATE_BLOB_MARKS: &str = "
    CREATE TABLE IF NOT EXISTS store_blob_marks (
        name TEXT PRIMARY KEY,
        first_seen_unreferenced INTEGER NOT NULL
    ) STRICT;
";

/// Whether databases of kind `kind` name blobs, and so hold
/// [`BLOB_MARKS_TABLE`].
pub(crate) fn names_blobs(kind: DatabaseKind) -> bool {
    BlobKind::ALL
        .into_iter()
        .any(|blob| blob.database() == kind)
}

/// The databases of a data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DatabaseName {
    /// `global.db`: server-wide state, under the server DEK.
    Global,
    /// `queue.db`: outbound and inbound transit state, under the server
    /// DEK.
    Queue,
    /// `accounts/<id>/account.db`: one account, under its own DEK, opened
    /// on first use and closed when idle.
    Account(AccountId),
    /// `shadow/sample.db`: the sample of Shadow mode, under the Shadow DEK,
    /// there from the first copy to the end of the mode.
    Shadow,
}

impl DatabaseName {
    /// The databases open as long as the store is, in the order they open.
    pub const SERVER: [Self; 2] = [DatabaseName::Global, DatabaseName::Queue];

    /// Its file, relative to the data directory.
    pub fn relative_path(self) -> PathBuf {
        match self {
            DatabaseName::Global => PathBuf::from("global.db"),
            DatabaseName::Queue => PathBuf::from("queue.db"),
            DatabaseName::Account(account) => Path::new(tree::ACCOUNTS)
                .join(account.to_string())
                .join(ACCOUNT_DATABASE),
            DatabaseName::Shadow => Path::new(tree::SHADOW).join(SHADOW_DATABASE),
        }
    }

    /// The database scope its page keys are derived with.
    pub fn scope(self) -> String {
        match self {
            DatabaseName::Global => "global".to_owned(),
            DatabaseName::Queue => "queue".to_owned(),
            DatabaseName::Account(account) => format!("account/{account}"),
            DatabaseName::Shadow => "shadow".to_owned(),
        }
    }

    /// The kind of database it is, which decides the ops and tables it
    /// holds.
    pub const fn kind(self) -> DatabaseKind {
        match self {
            DatabaseName::Global => DatabaseKind::Global,
            DatabaseName::Queue => DatabaseKind::Queue,
            DatabaseName::Account(_) => DatabaseKind::Account,
            DatabaseName::Shadow => DatabaseKind::Shadow,
        }
    }
}

impl fmt::Display for DatabaseName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.relative_path().display())
    }
}

/// The file name of an account's database in its directory.
const ACCOUNT_DATABASE: &str = "account.db";
/// The file name of the database of the Shadow mode sample.
const SHADOW_DATABASE: &str = "sample.db";

/// The versions a database records in its bookkeeping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// The schema version of the database.
    pub schema_version: u32,
    /// The oldest reader version that may open it.
    pub min_reader_version: u32,
}

/// The page-key state of a database (story 1.9's deferred item): seals
/// made per live DEK generation, the reservation persisted for each, and
/// the generations retired from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageKeyState {
    /// Seals counted so far per live generation, the stored count given
    /// back at open included.
    pub seals_made: BTreeMap<KeyGeneration, u64>,
    /// The value persisted per generation, at or above the true count.
    pub seals_reserved: BTreeMap<KeyGeneration, u64>,
    /// Generations retired from the database, handed to `vfs` at open.
    pub retired: BTreeSet<KeyGeneration>,
}

/// What a database's bookkeeping holds, read by [`Database::inspect`]
/// before anything is written to any database.
pub(crate) struct Inspected {
    name: DatabaseName,
    path: PathBuf,
    /// None for a database nothing was committed in yet.
    pub(crate) versions: Option<Versions>,
    reserved: BTreeMap<KeyGeneration, u64>,
    retired: BTreeSet<KeyGeneration>,
    pub(crate) freshness: Found,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The most seals one commit can make on a database of `page_count`
/// pages: each page once as a WAL frame, once more when SQLite rewrites
/// the checksums of the transaction's frames at the commit, and once when
/// the checkpoint that may follow copies it into the database file; plus
/// [`CLEAN_CLOSE_MARGIN`] for the pages a commit adds.
fn commit_seals(page_count: u64) -> u64 {
    page_count
        .saturating_mul(3)
        .saturating_add(CLEAN_CLOSE_MARGIN)
}

/// The room kept between the count and the persisted value between
/// writes: one commit, and the renewal commit that may follow it.
pub(crate) fn room(page_count: u64) -> u64 {
    commit_seals(page_count).saturating_mul(2)
}

/// Where the re-seal sweep of a database stands (AD-9, story 1.19): a pass
/// walks the database file from page 1 in bounded ranges while the newest
/// generation stays the one it started under. Kept in memory: a restart
/// starts the pass again.
#[derive(Debug, Default)]
struct SweepCursor {
    /// The newest generation of the pass under way.
    newest: Option<KeyGeneration>,
    /// The page the next step starts at.
    next_page: u32,
    /// Whether the pass reached the end of the file.
    complete: bool,
}

/// What [`Database::sweep_pass`] did in one call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepProgress {
    /// Pages rewritten under the newest generation.
    pub(crate) rewritten: u64,
    /// Whether a pass under the newest generation has reached the end of
    /// the file: no page of the file is left under an older generation
    /// once the WAL is checkpointed.
    pub(crate) complete: bool,
}

/// A database open through `vfs` with its connections.
pub(crate) struct Database {
    name: DatabaseName,
    path: PathBuf,
    versions: Versions,
    retired: Mutex<BTreeSet<KeyGeneration>>,
    /// Generations whose keys `vfs` dropped while recording their
    /// retirement failed (a full disk): the next retirement of one records
    /// it instead of asking `vfs` again, which no longer holds it.
    retired_unrecorded: Mutex<BTreeSet<KeyGeneration>>,
    /// The monotonic reading, in milliseconds, of its last use.
    last_used_ms: AtomicU64,
    pub(crate) reserved: Mutex<BTreeMap<KeyGeneration, u64>>,
    /// Set when the database must take no further write: a renewal failed
    /// after a committed write, a rollback failed, or the writer died.
    writes_stopped: Mutex<Option<String>>,
    /// The derived tables found stale at open and not rebuilt since.
    stale_derived: Mutex<Vec<StaleDerived>>,
    /// What the blob collection passes on this open database saw.
    pub(crate) blob_sightings: Mutex<blobs::Sightings>,
    /// The monotonic reading of the last collection pass a maintenance
    /// call ran on it.
    pub(crate) last_collection: Mutex<Option<Duration>>,
    /// Where its re-seal sweep stands.
    sweep: Mutex<SweepCursor>,
    /// Its progress and the records of it (story 1.20).
    pub(crate) freshness: Freshness,
    /// The writer's queue of submissions.
    pub(crate) queue: WriterQueue,
    /// Journal rows waiting for their group commit.
    pub(crate) journal: Journal,
    /// The write connection's authorizer.
    guard: Arc<WriteGuard>,
    pub(crate) read_permits: Arc<Semaphore>,
    // Connections close before the database they belong to.
    pub(crate) readers: Mutex<Vec<Connection>>,
    pub(crate) writer: Mutex<Connection>,
    pub(crate) encrypted: EncryptedDatabase,
    /// The data directory's lock, released only once every database and
    /// the store's state are gone, so a job still holding a database keeps
    /// another process out.
    _lock: Arc<DataDirectoryLock>,
}

impl Database {
    /// Reads the bookkeeping of `name` without writing anything: the file
    /// is created empty (mode 0600) when missing, then read through a
    /// `vfs` inspection connection, which neither checkpoints a WAL left by
    /// a crash nor seals a page. A database that needs a newer reader, or
    /// whose bookkeeping is damaged, is refused here. What is left of one
    /// whose first page was not written whole is emptied.
    ///
    /// A live generation without a `store_page_keys` row is accepted only
    /// when it is newer than a generation that has one: a rotation records
    /// the key before the database learns it, and a database records the
    /// row before it seals anything under the generation, so such a
    /// generation sealed nothing yet.
    pub(crate) fn inspect(
        on_pool: &OnPool,
        data_directory: &Path,
        name: DatabaseName,
        keyring: &Keyring,
        registry: &Registry,
        user: u32,
    ) -> Result<Inspected, StoreError> {
        let path = data_directory.join(name.relative_path());
        let file = tree::open_private_file(on_pool, &path, user, FileAccess::CreateOrOpen)?;
        let wal = wal_path(&path);
        let wal_existed = fs::symlink_metadata(&wal).is_ok();
        // A database has its first page, synced, before it has a WAL: without
        // both, the power failed while it was made, and it holds nothing yet.
        let length = file.metadata().map_err(StoreError::io("inspect", &path))?;
        if (1..PAGE_SIZE as u64).contains(&length.len()) && !wal_existed {
            file.set_len(0).map_err(StoreError::io("empty", &path))?;
        }
        drop(file);
        let read = read_without_writing(on_pool, &path, name, keyring, registry);
        if !wal_existed {
            remove_empty_wal(on_pool, &wal)?;
        }
        let Bookkeeping {
            versions,
            reserved,
            retired,
            unknown_op,
            unknown_actor,
            freshness,
        } = read?;
        let invalid = |reason: String| StoreError::Bookkeeping {
            database: path.clone(),
            reason,
        };
        if let Some(versions) = versions {
            if versions.min_reader_version > SCHEMA_VERSION {
                return Err(StoreError::NewerReaderVersion {
                    database: path,
                    required: versions.min_reader_version,
                    supported: SCHEMA_VERSION,
                });
            }
            let newest_recorded = reserved.keys().chain(&retired).max().copied();
            if let Some(missing) = keyring.generations().find(|generation| {
                !reserved.contains_key(generation)
                    && !retired.contains(generation)
                    && newest_recorded.is_none_or(|recorded| *generation <= recorded)
            }) {
                return Err(invalid(format!(
                    "has no store_page_keys row for live DEK generation {missing}"
                )));
            }
        }
        if let Some((family, variant, version)) = unknown_op {
            return Err(StoreError::UnknownOp {
                database: path,
                family,
                variant,
                version,
            });
        }
        if let Some((what, code)) = unknown_actor {
            return Err(StoreError::UnknownActor {
                database: path,
                what,
                code,
            });
        }
        Ok(Inspected {
            name,
            path,
            versions,
            reserved,
            retired,
            freshness,
        })
    }

    /// Opens an inspected database under its DEK `keyring`, every
    /// generation's count starting from its stored reservation, so the
    /// checkpoint of a WAL left by a crash is counted too. One transaction
    /// then creates the bookkeeping tables of a new database and persists a
    /// fresh reservation. `now` is the monotonic reading of its first use;
    /// its journal failures go to the store's `journal_failures`.
    pub(crate) fn open(
        on_pool: &OnPool,
        inspected: Inspected,
        keyring: &Keyring,
        registry: &Registry,
        now: Duration,
        directory_lock: &Arc<DataDirectoryLock>,
        journal_failures: &Arc<JournalFailureLog>,
    ) -> Result<Self, StoreError> {
        let Inspected {
            name,
            path,
            versions,
            mut reserved,
            mut retired,
            freshness: found,
        } = inspected;
        // A generation recorded retired that the keyring still holds is
        // one whose retirement stopped before its key was dropped: it is
        // live again, from its stored reservation, until the retirement
        // runs again; `set_up` records it live.
        retired.retain(|generation| keyring.get(*generation).is_err());
        reserved.retain(|generation, _| !retired.contains(generation));
        let mut options = OpenOptions::new().seal_ceiling(SEAL_CEILING);
        for generation in keyring.generations() {
            let stored = reserved.get(&generation).copied().unwrap_or(0);
            options = options.seals_made(generation, stored);
        }
        for &generation in &retired {
            options = options.retired(generation);
        }
        let encrypted = EncryptedDatabase::open(&path, &name.scope(), keyring, &options)
            .map_err(StoreError::vfs(&path))?;
        let mut writer = encrypted.connect().map_err(StoreError::vfs(&path))?;
        configure(on_pool, &writer, &path, Access::Write)?;
        let guard = WriteGuard::new();
        guard.install(&mut writer).map_err(StoreError::sql(&path))?;
        let fresh = versions.is_none();
        let database = Self {
            name,
            versions: versions.unwrap_or(Versions {
                schema_version: SCHEMA_VERSION,
                min_reader_version: MIN_READER_VERSION,
            }),
            retired: Mutex::new(retired),
            retired_unrecorded: Mutex::new(BTreeSet::new()),
            last_used_ms: AtomicU64::new(monotonic_ms(now)),
            reserved: Mutex::new(reserved),
            writes_stopped: Mutex::new(None),
            stale_derived: Mutex::new(Vec::new()),
            blob_sightings: Mutex::new(blobs::Sightings::default()),
            last_collection: Mutex::new(None),
            sweep: Mutex::new(SweepCursor::default()),
            freshness: Freshness::new(name, &found),
            queue: WriterQueue::new(),
            journal: Journal::new(now, Arc::clone(journal_failures)),
            guard,
            read_permits: Arc::new(Semaphore::new(STORE_READ_POOL_CONNECTIONS)),
            readers: Mutex::new(Vec::with_capacity(STORE_READ_POOL_CONNECTIONS)),
            writer: Mutex::new(writer),
            encrypted,
            path,
            _lock: Arc::clone(directory_lock),
        };
        database.set_up(on_pool, registry, fresh)?;
        for _ in 0..STORE_READ_POOL_CONNECTIONS {
            let reader = database.new_reader(on_pool)?;
            lock(&database.readers).push(reader);
        }
        Ok(database)
    }

    /// One transaction creates the bookkeeping tables of a new database,
    /// drops the derived tables the registry no longer registers and the
    /// stale ones, creates the missing tables of the families registered
    /// for its kind, records the builders of a `fresh` database's derived
    /// tables (empty, as their builders give them from empty op-logged
    /// tables), and persists a fresh reservation.
    fn set_up(&self, on_pool: &OnPool, registry: &Registry, fresh: bool) -> Result<(), StoreError> {
        let writer = lock(&self.writer);
        let sql = StoreError::sql(&self.path);
        let transaction = begin(on_pool, &writer).map_err(StoreError::sql(&self.path))?;
        transaction
            .execute_batch(CREATE_BOOKKEEPING)
            .and_then(|()| transaction.execute_batch(CREATE_FRESHNESS))
            .and_then(|()| transaction.execute_batch(CREATE_APPLIED_INTENTS))
            .and_then(|()| {
                if records_intents(self.name.kind()) {
                    transaction.execute_batch(CREATE_INTENTS)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| {
                if names_blobs(self.name.kind()) {
                    transaction.execute_batch(CREATE_BLOB_MARKS)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| {
                if self.name == DatabaseName::Global {
                    transaction.execute_batch(CREATE_WALL_CLOCK)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| self.record_op_kinds(&transaction, registry))
            .and_then(|()| {
                transaction.execute(
                    "INSERT OR IGNORE INTO store_versions (singleton, schema_version, min_reader_version)
                     VALUES (0, ?1, ?2)",
                    [SCHEMA_VERSION, MIN_READER_VERSION],
                )
            })
            .map_err(StoreError::sql(&self.path))?;
        let stale = self
            .settle_derived(on_pool, &transaction, registry, fresh)
            .map_err(StoreError::sql(&self.path))?;
        self.create_family_tables(on_pool, &transaction, registry)?;
        blobs::watch_references(
            on_pool,
            &transaction,
            &self.path,
            &blobs::references_of(registry, self.name.kind()),
        )?;
        if fresh {
            registry
                .derived_tables(self.name.kind())
                .try_for_each(|(_, table)| record_builder(on_pool, &transaction, table))
                .map_err(StoreError::sql(&self.path))?;
        }
        let persisted = page_count(on_pool, &transaction)
            .and_then(|pages| {
                let reservations = self.renewals(pages, |_, _| true);
                persist_reservations(on_pool, &transaction, &reservations)?;
                transaction.commit()?;
                Ok(reservations)
            })
            .map_err(sql)?;
        self.remember(persisted);
        *lock(&self.stale_derived) = stale;
        Ok(())
    }

    /// Drops every derived table, and its records, that the registry no
    /// longer registers for this kind of database: its rows are rebuildable
    /// (AD-17), and a later registration of the same table must not find a
    /// record calling it current. Then, unless the database is `fresh`,
    /// finds the registered derived tables whose recorded builder is not the
    /// registered one. Those that do not wait for that builder yet are
    /// dropped too, so they are created again from the registered schema, and
    /// recorded as waiting: an older build that opens the database then does
    /// not take them for its own ([`UNFINISHED_BUILDER`]).
    fn settle_derived(
        &self,
        on_pool: &OnPool,
        transaction: &Transaction<'_>,
        registry: &Registry,
        fresh: bool,
    ) -> rusqlite::Result<Vec<StaleDerived>> {
        let kind = self.name.kind();
        let builders_in = |table: &str| -> rusqlite::Result<BTreeMap<String, (String, u32)>> {
            transaction
                .prepare(&format!(
                    "SELECT derived_table, builder, builder_version FROM {table}"
                ))?
                .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?
                .collect()
        };
        let recorded = builders_in(DERIVED_BUILDERS_TABLE)?;
        let awaited = builders_in(DERIVED_BUILDS_TABLE)?;
        let drop_table = |table: &str| {
            transaction.execute(&format!("DROP TABLE IF EXISTS {}", quoted(table)), [])
        };
        for table in recorded.keys().chain(awaited.keys()) {
            if !registry.derives(kind, table) {
                drop_table(table)?;
                forget_derived(transaction, table)?;
            }
        }
        if fresh {
            return Ok(Vec::new());
        }
        let is_unfinished = |builder: Option<&(String, u32)>| {
            builder.is_some_and(|(name, version)| (name.as_str(), *version) == UNFINISHED_BUILDER)
        };
        let mut stale = Vec::new();
        for (family, table) in registry.derived_tables(kind) {
            let all_under = |builders: &BTreeMap<String, (String, u32)>| {
                table.tables().all(|name| {
                    builders.get(name).is_some_and(|(builder, version)| {
                        builder == table.builder && *version == table.builder_version
                    })
                })
            };
            if all_under(&recorded) {
                continue;
            }
            // An older build that opened the database since took the mark away.
            let is_marked = table.tables().all(|name| is_unfinished(recorded.get(name)));
            if !(is_marked && all_under(&awaited)) {
                table
                    .tables()
                    .try_for_each(|name| drop_table(name).map(drop))?;
                record_awaited_build(on_pool, transaction, table)?;
            }
            stale.push(StaleDerived::of(
                family,
                table,
                recorded
                    .get(table.name)
                    .filter(|builder| !is_unfinished(Some(builder)))
                    .cloned(),
            ));
        }
        Ok(stale)
    }

    /// The derived tables found stale at open and not rebuilt since.
    pub(crate) fn stale_derived(&self) -> Vec<StaleDerived> {
        lock(&self.stale_derived).clone()
    }

    /// Notes that a table was just emptied and waits for its builder.
    pub(crate) fn awaits_build(&self, stale: StaleDerived) {
        let mut waiting = lock(&self.stale_derived);
        waiting.retain(|other| other.table != stale.table);
        waiting.push(stale);
    }

    /// Notes that `table` was just rebuilt by its registered builder.
    pub(crate) fn built(&self, table: &str) {
        lock(&self.stale_derived).retain(|stale| stale.table != table);
    }

    /// Records in `global.db` every op kind `registry` emits.
    fn record_op_kinds(
        &self,
        transaction: &Transaction<'_>,
        registry: &Registry,
    ) -> rusqlite::Result<()> {
        if self.name != DatabaseName::Global {
            return Ok(());
        }
        transaction.execute_batch(CREATE_OP_KINDS)?;
        let mut insert = transaction.prepare(
            "INSERT OR IGNORE INTO store_op_kinds (family, variant, version) VALUES (?1, ?2, ?3)",
        )?;
        for kind in registry.emitted() {
            insert.execute(kind)?;
        }
        Ok(())
    }

    /// Creates each table, op-logged, derived or journal, a registered
    /// family owns in this kind of database and the database lacks.
    fn create_family_tables(
        &self,
        _on_pool: &OnPool,
        transaction: &Transaction<'_>,
        registry: &Registry,
    ) -> Result<(), StoreError> {
        let kind = self.name.kind();
        for entry in registry.families() {
            for table in entry.tables.iter().filter(|table| table.database == kind) {
                self.create_table(
                    transaction,
                    entry.id,
                    table.name,
                    table.schema,
                    &Written::rows(entry.owned(kind)),
                )?;
            }
            for table in entry.derived.iter().filter(|table| table.database == kind) {
                let written = table.written();
                self.create_table(transaction, entry.id, table.name, table.schema, &written)?;
                for companion in table.tables().skip(1) {
                    self.check_created(transaction, entry.id, companion, &written)?;
                }
            }
            for table in entry.journal.iter().filter(|table| table.database == kind) {
                self.create_table(
                    transaction,
                    entry.id,
                    table.name,
                    table.schema,
                    &Written::rows(Arc::new(BTreeSet::from([table.name]))),
                )?;
            }
        }
        Ok(())
    }

    /// Creates `table` of `family` when the database lacks it, under the
    /// schema scope of `owned`: its statements may create the tables of
    /// `owned` and indexes on them, nothing else.
    fn create_table(
        &self,
        transaction: &Transaction<'_>,
        family: FamilyId,
        table: &'static str,
        schema: &'static str,
        owned: &Written,
    ) -> Result<(), StoreError> {
        if table_exists(transaction, table).map_err(StoreError::sql(&self.path))? {
            return Ok(());
        }
        self.guard.clear_denial();
        let created = {
            let _scope = self.guard.enter(Scope::Schema(owned.clone()));
            transaction.execute_batch(schema)
        };
        if let Err(error) = created {
            let source = match self.guard.denial() {
                Some(denial) => TxError::Refused(denial),
                None => TxError::Sql(error),
            };
            return Err(self.schema_failed(family, table, source));
        }
        self.check_created(transaction, family, table, owned)
    }

    fn schema_failed(&self, family: FamilyId, table: &'static str, source: TxError) -> StoreError {
        StoreError::TableSchema {
            database: self.path.clone(),
            family,
            table,
            source: Box::new(source),
        }
    }

    /// Refuses a schema of `family` that did not create `table`, or that
    /// gave it what [`schema_denial`] refuses.
    fn check_created(
        &self,
        transaction: &Transaction<'_>,
        family: FamilyId,
        table: &'static str,
        owned: &Written,
    ) -> Result<(), StoreError> {
        if !table_exists(transaction, table).map_err(StoreError::sql(&self.path))? {
            return Err(StoreError::TableNotCreated {
                database: self.path.clone(),
                family,
                table,
            });
        }
        if let Some(denial) =
            schema_denial(transaction, table, &owned.tables).map_err(StoreError::sql(&self.path))?
        {
            return Err(self.schema_failed(family, table, TxError::Refused(denial)));
        }
        Ok(())
    }

    /// Which database this is.
    pub(crate) fn name(&self) -> DatabaseName {
        self.name
    }

    /// Its file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The write connection's authorizer.
    pub(crate) fn guard(&self) -> &WriteGuard {
        &self.guard
    }

    /// Why the database takes no further write, once it does not.
    pub(crate) fn writes_stopped(&self) -> Option<String> {
        lock(&self.writes_stopped).clone()
    }

    fn refuse_if_writes_stopped(&self) -> Result<(), StoreError> {
        match self.writes_stopped() {
            Some(reason) => Err(StoreError::WritesStopped {
                database: self.path.clone(),
                reason,
            }),
            None => Ok(()),
        }
    }

    /// Lets writes go on after [`Database::stop_writes`], for tests that
    /// force one failure.
    #[cfg(test)]
    pub(crate) fn resume_writes(&self) {
        lock(&self.writes_stopped).take();
    }

    /// Counts the sweep pass of the newest generation as complete without
    /// running it, for the tests of a retirement that finds pages the pass
    /// left under an older generation.
    #[cfg(test)]
    pub(crate) fn skip_sweep_pass(&self) {
        *lock(&self.sweep) = SweepCursor {
            newest: self.live_generations().last().copied(),
            next_page: 1,
            complete: true,
        };
    }

    /// Stops every later write, keeping the first reason given.
    pub(crate) fn stop_writes(&self, reason: String) {
        lock(&self.writes_stopped).get_or_insert(reason);
    }

    /// The versions recorded in the bookkeeping.
    pub(crate) fn versions(&self) -> Versions {
        self.versions
    }

    /// Records a use at the monotonic reading `now`.
    pub(crate) fn touch(&self, now: Duration) {
        self.last_used_ms
            .fetch_max(monotonic_ms(now), Ordering::Relaxed);
    }

    /// How long it has gone unused at the monotonic reading `now`.
    pub(crate) fn idle_for(&self, now: Duration) -> Duration {
        Duration::from_millis(
            monotonic_ms(now).saturating_sub(self.last_used_ms.load(Ordering::Relaxed)),
        )
    }

    /// The page-key state, from memory.
    pub(crate) fn page_key_state(&self) -> PageKeyState {
        PageKeyState {
            seals_made: self.encrypted.seal_counts(),
            seals_reserved: lock(&self.reserved).clone(),
            retired: lock(&self.retired).clone(),
        }
    }

    /// Adds a new DEK generation to the open database: its
    /// `store_page_keys` row is recorded first, then pages open under it
    /// and the next WAL is sealed under it. The caller has made the key
    /// durable (in `server.keys` or the keyring) before.
    pub(crate) fn add_generation(&self, on_pool: &OnPool, dek: &Dek) -> Result<(), StoreError> {
        let writer = lock(&self.writer);
        self.refuse_if_writes_stopped()?;
        let generation = dek.generation();
        if self.has_generation(generation) {
            // A rotation run again after it failed on another database.
            return Ok(());
        }
        let pages = page_count(on_pool, &writer).map_err(StoreError::sql(&self.path))?;
        let reservation = BTreeMap::from([(
            generation,
            capped(SEAL_RESERVATION.saturating_add(room(pages))),
        )]);
        in_transaction(on_pool, &writer, |transaction| {
            persist_reservations(on_pool, transaction, &reservation)
        })
        .map_err(StoreError::sql(&self.path))?;
        self.remember(reservation);
        self.encrypted
            .add_generation(dek, 0)
            .map_err(StoreError::vfs(&self.path))?;
        self.encrypted
            .switch_to_newest(&writer)
            .map_err(StoreError::vfs(&self.path))
    }

    /// Whether `generation` is live in it.
    pub(crate) fn has_generation(&self, generation: KeyGeneration) -> bool {
        self.encrypted.seal_counts().contains_key(&generation)
    }

    /// Its live generations, oldest first.
    pub(crate) fn live_generations(&self) -> Vec<KeyGeneration> {
        self.encrypted.seal_counts().into_keys().collect()
    }

    /// The newest live generation and the seals its page key made so far.
    pub(crate) fn newest_seals(&self) -> Option<(KeyGeneration, u64)> {
        self.encrypted.seal_counts().pop_last()
    }

    /// Runs up to `steps` steps of the re-seal sweep pass under way, each
    /// rewriting the pages of a range of `pages` pages that are sealed
    /// under an older generation than the newest, in one write transaction
    /// of its own on the write connection, which is held for that step
    /// only. A pass starts at page 1 when the newest generation changes,
    /// and stays complete once it reached the end of the file under the
    /// same newest generation: a checkpoint seals every page it writes
    /// under the newest, so a page left behind the pass never goes back to
    /// an older one. With a single live generation there is nothing to
    /// sweep and the pass counts as complete. The seal reservation is
    /// checked before each step and renewed after it, as a write does.
    pub(crate) fn sweep_pass(
        &self,
        on_pool: &OnPool,
        steps: usize,
        pages: u32,
    ) -> Result<SweepProgress, StoreError> {
        let mut cursor = lock(&self.sweep);
        let mut progress = SweepProgress::default();
        let live = self.live_generations();
        let Some(&newest) = live.last() else {
            return Ok(progress);
        };
        if cursor.newest != Some(newest) {
            *cursor = SweepCursor {
                newest: Some(newest),
                next_page: 1,
                complete: live.len() == 1,
            };
        }
        for _ in 0..steps {
            if cursor.complete {
                break;
            }
            let writer = lock(&self.writer);
            self.refuse_if_writes_stopped()?;
            let page_count = page_count(on_pool, &writer).map_err(StoreError::sql(&self.path))?;
            if let Some(generation) = self.short_reservation(page_count) {
                return Err(StoreError::WriteTooLarge {
                    database: self.path.clone(),
                    generation,
                });
            }
            let step = self
                .encrypted
                .sweep_range(&writer, cursor.next_page, pages)
                .map_err(StoreError::vfs(&self.path))?;
            if let Err(error) = self.renew_if_due(on_pool, &writer) {
                self.stop_writes(error.to_string());
                return Err(error);
            }
            if step.newest != newest {
                // A rotation between two steps: the next call starts the
                // pass of the new generation.
                cursor.newest = None;
                break;
            }
            progress.rewritten = progress
                .rewritten
                .saturating_add(u64::try_from(step.rewritten).unwrap_or(u64::MAX));
            match step.next_page {
                Some(next_page) => cursor.next_page = next_page,
                None => cursor.complete = true,
            }
        }
        progress.complete = cursor.complete;
        Ok(progress)
    }

    /// Re-seals every page still under `generation` under the newest
    /// generation, then retires it: its keys are dropped and its
    /// `store_page_keys` row is marked retired.
    pub(crate) fn retire_generation(
        &self,
        on_pool: &OnPool,
        generation: KeyGeneration,
        check_before_retiring: impl FnOnce(&Connection) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let writer = lock(&self.writer);
        self.refuse_if_writes_stopped()?;
        if lock(&self.retired).contains(&generation) {
            // A retirement run again after it failed on another database.
            return Ok(());
        }
        if lock(&self.retired_unrecorded).contains(&generation) {
            check_before_retiring(&writer)?;
            return self.mark_retired(on_pool, &writer, generation);
        }
        loop {
            let report = self
                .encrypted
                .sweep_step(&writer, RETIRE_SWEEP_PAGES)
                .map_err(StoreError::vfs(&self.path))?;
            if !report.pages_by_generation.contains_key(&generation) {
                break;
            }
            if report.rewritten == 0 {
                // Pages are left that this step could not reach: their
                // rewrite waits for a checkpoint that readers hold back.
                return Err(StoreError::CheckpointBusy {
                    database: self.path.clone(),
                });
            }
        }
        // Holding the write connection, no batch runs between this check
        // and the retirement.
        check_before_retiring(&writer)?;
        self.encrypted
            .retire(&writer, generation)
            .map_err(StoreError::vfs(&self.path))?;
        lock(&self.retired_unrecorded).insert(generation);
        self.mark_retired(on_pool, &writer, generation)
    }

    /// Retires `generation` without sweeping first: refused, nothing
    /// changed, while a page of the file or a frame of the WAL is still
    /// sealed under it, so the caller has run a sweep pass to its end
    /// before. The write connection is held for a `TRUNCATE` checkpoint,
    /// then released while a read connection counts every page of the file
    /// (`vfs` seals nothing under the generation once that checkpoint is
    /// done, so writes going on meanwhile cannot add one), then held again
    /// to run `check_before_retiring`, drop its keys and mark its
    /// `store_page_keys` row retired: writers never wait for the count.
    /// When the count finds pages under it, the sweep pass starts again
    /// from page 1. One retired already is left as it is. In two calls,
    /// this one under the write connection, then
    /// [`Database::finish_swept_retirement`], which needs a permit of
    /// [`Database::read_permits`]; `None` when it is retired already.
    pub(crate) fn begin_swept_retirement(
        &self,
        generation: KeyGeneration,
    ) -> Result<Option<Retirement>, StoreError> {
        let writer = lock(&self.writer);
        self.refuse_if_writes_stopped()?;
        if lock(&self.retired).contains(&generation) {
            return Ok(None);
        }
        self.encrypted
            .begin_retirement(&writer, generation)
            .map(Some)
            .map_err(StoreError::vfs(&self.path))
    }

    /// The count, without the write connection, and the retirement, with
    /// it, of [`Database::begin_swept_retirement`]. The caller holds a
    /// permit of [`Database::read_permits`].
    pub(crate) fn finish_swept_retirement(
        &self,
        on_pool: &OnPool,
        retirement: Retirement,
        check_before_retiring: impl FnOnce(&Connection) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let generation = retirement.generation();
        let counted = self.read(on_pool, |connection| {
            Ok(self.encrypted.count_retiring(connection, retirement))
        })?;
        let counted = match counted {
            Ok(counted) => counted,
            Err(error) => {
                if matches!(error, VfsError::GenerationStillUsed { .. }) {
                    *lock(&self.sweep) = SweepCursor::default();
                }
                return Err(StoreError::vfs(&self.path)(error));
            }
        };
        let writer = lock(&self.writer);
        self.refuse_if_writes_stopped()?;
        check_before_retiring(&writer)?;
        self.encrypted
            .finish_retirement(counted)
            .map_err(StoreError::vfs(&self.path))?;
        lock(&self.retired_unrecorded).insert(generation);
        self.mark_retired(on_pool, &writer, generation)
    }

    /// Records the retirement of `generation` when `vfs` made it and
    /// recording it failed, after `check_before_retiring` passes again on
    /// the write connection; whether it was such a retirement.
    pub(crate) fn record_unrecorded_retirement(
        &self,
        on_pool: &OnPool,
        generation: KeyGeneration,
        check_before_retiring: impl FnOnce(&Connection) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        let writer = lock(&self.writer);
        self.refuse_if_writes_stopped()?;
        if !lock(&self.retired_unrecorded).contains(&generation) {
            return Ok(false);
        }
        check_before_retiring(&writer)?;
        self.mark_retired(on_pool, &writer, generation)?;
        Ok(true)
    }

    /// Records the retirement of `generation`, whose keys `vfs` dropped.
    fn mark_retired(
        &self,
        on_pool: &OnPool,
        writer: &Connection,
        generation: KeyGeneration,
    ) -> Result<(), StoreError> {
        let updated = in_transaction(on_pool, writer, |transaction| {
            transaction.execute(
                "UPDATE store_page_keys SET retired = 1 WHERE generation = ?1",
                [generation.get()],
            )
        })
        .map_err(StoreError::sql(&self.path))?;
        if updated != 1 {
            return Err(StoreError::Bookkeeping {
                database: self.path.clone(),
                reason: format!(
                    "has no store_page_keys row for retired DEK generation {generation}"
                ),
            });
        }
        lock(&self.reserved).remove(&generation);
        lock(&self.retired).insert(generation);
        lock(&self.retired_unrecorded).remove(&generation);
        Ok(())
    }

    /// Runs `work` in one write transaction on the write connection, and
    /// returns once the commit (`synchronous = FULL`) has.
    ///
    /// When `work` fails, the transaction is rolled back and its error
    /// returned. Before the commit, the reservation must cover the count
    /// plus the room of this commit and of a renewal; otherwise the
    /// transaction is rolled back ([`StoreError::WriteTooLarge`]). After
    /// the commit, a reservation with less than half of
    /// [`SEAL_RESERVATION`] left is renewed; if that fails, the committed
    /// value is still returned and the database refuses every later write
    /// ([`StoreError::WritesStopped`]). A rollback that fails, or a failed
    /// commit that leaves the transaction open, stops writes the same way,
    /// since the connection's state is no longer known. So does a commit
    /// that fails once its last frame may be in the WAL
    /// ([`StoreError::CommitUnknown`]): the transaction may come back at the
    /// next start, and another one must not have been built without it.
    pub(crate) fn write<T>(
        &self,
        on_pool: &OnPool,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.write_holding(on_pool, lock(&self.writer), work)
    }

    /// [`Database::write`], or `None` at once when another write holds the
    /// write connection.
    pub(crate) fn try_write<T>(
        &self,
        on_pool: &OnPool,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Option<Result<T, StoreError>> {
        let writer = match self.writer.try_lock() {
            Ok(writer) => writer,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(self.write_holding(on_pool, writer, work))
    }

    fn write_holding<T>(
        &self,
        on_pool: &OnPool,
        writer: MutexGuard<'_, Connection>,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Some(reason) = self.writes_stopped() {
            return Err(StoreError::WritesStopped {
                database: self.path.clone(),
                reason,
            });
        }
        let transaction = begin(on_pool, &writer).map_err(StoreError::sql(&self.path))?;
        let outcome = work(&transaction).and_then(|value| {
            let pages = page_count(on_pool, &transaction).map_err(StoreError::sql(&self.path))?;
            match self.short_reservation(pages) {
                Some(generation) => Err(StoreError::WriteTooLarge {
                    database: self.path.clone(),
                    generation,
                }),
                None => Ok(value),
            }
        });
        let value = match outcome {
            Ok(value) => value,
            Err(error) => {
                if let Err(rollback) = transaction.rollback() {
                    self.stop_writes(format!("a rollback failed: {rollback}"));
                }
                return Err(error);
            }
        };
        if let Err(error) = transaction.commit() {
            if !writer.is_autocommit() {
                let rolled_back = writer.execute_batch("ROLLBACK");
                if let Err(rollback) = rolled_back {
                    self.stop_writes(format!(
                        "a failed commit could not be rolled back: {rollback}"
                    ));
                }
            }
            if !may_have_committed(&error) {
                return Err(StoreError::sql(&self.path)(error));
            }
            let error = StoreError::CommitUnknown {
                database: self.path.clone(),
                source: VfsError::from(error),
            };
            self.stop_writes(error.to_string());
            return Err(error);
        }
        if let Err(error) = self.renew_if_due(on_pool, &writer) {
            self.stop_writes(error.to_string());
        }
        Ok(value)
    }

    /// Runs `query` on a connection of the read pool. The caller holds a
    /// permit of [`Database::read_permits`], so a connection is free. The
    /// connection goes back to the pool rolled back and `query_only` again,
    /// whatever `query` did to it.
    pub(crate) fn read<T>(
        &self,
        on_pool: &OnPool,
        query: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let borrowed = self.borrow_reader(on_pool);
        let connection = borrowed.connection.as_ref().ok_or(StoreError::Closed)?;
        query(connection).map_err(StoreError::sql(&self.path))
    }

    /// Reads one state of the database, by blocks of
    /// [`SNAPSHOT_READ_BLOCK_BYTES`], with statements that fail within
    /// [`STOPPABLE_READ_STEPS`] steps once `stopped` is set.
    pub(crate) fn read_until<T>(
        &self,
        on_pool: &OnPool,
        stopped: Arc<AtomicBool>,
        query: impl FnOnce(&Snapshot<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut borrowed = self.borrow_reader(on_pool);
        let connection = borrowed.connection.as_mut().ok_or(StoreError::Closed)?;
        connection
            .progress_handler(
                STOPPABLE_READ_STEPS,
                Some(move || stopped.load(Ordering::Relaxed)),
            )
            .map_err(StoreError::sql(&self.path))?;
        self.encrypted
            .read_by_blocks(connection, SNAPSHOT_READ_BLOCK_BYTES)
            .map_err(StoreError::vfs(&self.path))?;
        query(&Snapshot::begin(connection, &self.path)?)
    }

    fn borrow_reader<'a>(&'a self, on_pool: &'a OnPool) -> BorrowedReader<'a> {
        BorrowedReader {
            database: self,
            on_pool,
            connection: lock(&self.readers).pop(),
        }
    }

    /// Commits the journal rows still waiting, closes the read pool,
    /// checkpoints the WAL away and persists the exact seal counts plus
    /// [`CLEAN_CLOSE_MARGIN`], so a clean restart does not spend a whole
    /// reservation. A checkpoint that cannot finish is
    /// [`StoreError::CheckpointBusy`], and the reservation stays. A failed
    /// journal commit does not stop the close: its error is returned, with
    /// the checkpoint's or the seal counts' own when they fail too
    /// ([`StoreError::JournalAndCloseFailed`]).
    pub(crate) fn close_cleanly(&self, on_pool: &OnPool) -> Result<(), StoreError> {
        let journal = self.commit_journal(on_pool, CommitWhen::Closing);
        let closed = self.checkpoint_and_save_seal_counts(on_pool);
        match (journal, closed) {
            (Ok(_), closed) => closed,
            (Err(journal), Ok(())) => Err(journal),
            (Err(journal), Err(close)) => Err(StoreError::JournalAndCloseFailed {
                journal: Box::new(journal),
                close: Box::new(close),
            }),
        }
    }

    /// The part of [`Database::close_cleanly`] after the journal commit.
    fn checkpoint_and_save_seal_counts(&self, on_pool: &OnPool) -> Result<(), StoreError> {
        lock(&self.readers).clear();
        let writer = lock(&self.writer);
        let busy: i64 = writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .map_err(StoreError::sql(&self.path))?;
        if busy != 0 {
            return Err(StoreError::CheckpointBusy {
                database: self.path.clone(),
            });
        }
        let exact: BTreeMap<KeyGeneration, u64> = self
            .encrypted
            .seal_counts()
            .into_iter()
            .map(|(generation, made)| (generation, capped(made.saturating_add(CLEAN_CLOSE_MARGIN))))
            .collect();
        in_transaction(on_pool, &writer, |transaction| {
            persist_reservations(on_pool, transaction, &exact)
        })
        .map_err(StoreError::sql(&self.path))?;
        self.remember(exact);
        Ok(())
    }

    /// A live generation whose reservation does not cover its count plus
    /// the room of a database of `page_count` pages (a reservation at the
    /// ceiling always does: no page key seals past it).
    fn short_reservation(&self, page_count: u64) -> Option<KeyGeneration> {
        let reserved = lock(&self.reserved);
        self.encrypted
            .seal_counts()
            .into_iter()
            .find(|(generation, made)| {
                let reserved = reserved.get(generation).copied().unwrap_or(0);
                reserved < SEAL_CEILING.get() && made.saturating_add(room(page_count)) > reserved
            })
            .map(|(generation, _)| generation)
    }

    /// Persists a new reservation for every generation with less than half
    /// of [`SEAL_RESERVATION`] left beyond the room.
    fn renew_if_due(&self, on_pool: &OnPool, writer: &Connection) -> Result<(), StoreError> {
        let pages = page_count(on_pool, writer).map_err(StoreError::sql(&self.path))?;
        let due = self.renewals(pages, |made, reserved| {
            made.saturating_add(SEAL_RESERVATION / 2)
                .saturating_add(room(pages))
                > reserved
        });
        if due.is_empty() {
            return Ok(());
        }
        in_transaction(on_pool, writer, |transaction| {
            persist_reservations(on_pool, transaction, &due)
        })
        .map_err(StoreError::sql(&self.path))?;
        self.remember(due);
        Ok(())
    }

    /// The new reservation, [`SEAL_RESERVATION`] plus the room past the
    /// count and capped at the ceiling, of each live generation whose
    /// (count, persisted value) pair `due` selects and whose value it
    /// raises.
    fn renewals(
        &self,
        page_count: u64,
        due: impl Fn(u64, u64) -> bool,
    ) -> BTreeMap<KeyGeneration, u64> {
        let reserved = lock(&self.reserved);
        self.encrypted
            .seal_counts()
            .into_iter()
            .filter_map(|(generation, made)| {
                let stored = reserved.get(&generation).copied().unwrap_or(0);
                let renewed = capped(
                    made.saturating_add(SEAL_RESERVATION)
                        .saturating_add(room(page_count)),
                );
                (due(made, stored) && renewed > stored).then_some((generation, renewed))
            })
            .collect()
    }

    fn remember(&self, persisted: BTreeMap<KeyGeneration, u64>) {
        lock(&self.reserved).extend(persisted);
    }

    fn new_reader(&self, on_pool: &OnPool) -> Result<Connection, StoreError> {
        let reader = self
            .encrypted
            .connect()
            .map_err(StoreError::vfs(&self.path))?;
        configure(on_pool, &reader, &self.path, Access::Read)?;
        Ok(reader)
    }
}

fn capped(seals: u64) -> u64 {
    seals.min(SEAL_CEILING.get())
}

/// Pages one sweep step re-seals while a generation is retired.
const RETIRE_SWEEP_PAGES: usize = 256;

fn monotonic_ms(reading: Duration) -> u64 {
    u64::try_from(reading.as_millis()).unwrap_or(u64::MAX)
}

/// A read connection taken from the pool, put back on drop (even when the
/// query panics) once it is rolled back and `query_only` again.
struct BorrowedReader<'a> {
    database: &'a Database,
    on_pool: &'a OnPool,
    connection: Option<Connection>,
}

impl Drop for BorrowedReader<'_> {
    /// A connection that cannot be reset is replaced by a new one; when
    /// that fails too, the pool shrinks by one connection and one permit,
    /// so no read ever gets a connection that writes.
    fn drop(&mut self) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        let database = self.database;
        let reads_pages = database.encrypted.read_by_blocks(&connection, 0);
        if reads_pages.is_ok()
            && reset_reader(self.on_pool, &mut connection, &database.path).is_ok()
        {
            lock(&database.readers).push(connection);
            return;
        }
        drop(connection);
        match database.new_reader(self.on_pool) {
            Ok(replacement) => lock(&database.readers).push(replacement),
            Err(_) => {
                database.read_permits.forget_permits(1);
            }
        }
    }
}

fn reset_reader(
    on_pool: &OnPool,
    connection: &mut Connection,
    path: &Path,
) -> Result<(), StoreError> {
    // First, for it may stop the statements below.
    connection
        .progress_handler(0, None::<fn() -> bool>)
        .map_err(StoreError::sql(path))?;
    if !connection.is_autocommit() {
        connection
            .execute_batch("ROLLBACK")
            .map_err(StoreError::sql(path))?;
    }
    configure(on_pool, connection, path, Access::Read)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// The page cache size of every connection; read connections are also
/// `query_only`, so nothing but the writer writes.
fn configure(
    _on_pool: &OnPool,
    connection: &Connection,
    path: &Path,
    access: Access,
) -> Result<(), StoreError> {
    connection
        .pragma_update(None, "cache_size", CACHE_SIZE)
        .map_err(StoreError::sql(path))?;
    connection
        .pragma_update(None, "query_only", access == Access::Read)
        .map_err(StoreError::sql(path))?;
    Ok(())
}

fn begin<'a>(_on_pool: &OnPool, connection: &'a Connection) -> rusqlite::Result<Transaction<'a>> {
    Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
}

fn in_transaction<T>(
    on_pool: &OnPool,
    connection: &Connection,
    work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    let transaction = begin(on_pool, connection)?;
    let value = work(&transaction)?;
    transaction.commit()?;
    Ok(value)
}

/// Whether the transaction may be there at the next start though its
/// `COMMIT` failed with `error`. SQLite writes the frame that ends it last,
/// then syncs the WAL, then notes the frames in the wal-index: a failure of
/// the last two leaves a WAL that may be whole. The errors named here come
/// before that frame is whole. Any other one counts as late.
fn may_have_committed(error: &rusqlite::Error) -> bool {
    let Some(error) = error.sqlite_error() else {
        return true;
    };
    let early = matches!(
        error.code,
        ErrorCode::DiskFull | ErrorCode::DatabaseBusy | ErrorCode::ConstraintViolation
    );
    !early && error.extended_code != rusqlite::ffi::SQLITE_IOERR_WRITE
}

fn page_count(_on_pool: &OnPool, connection: &Connection) -> rusqlite::Result<u64> {
    let pages: i64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
    u64::try_from(pages).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn persist_reservations(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    reservations: &BTreeMap<KeyGeneration, u64>,
) -> rusqlite::Result<()> {
    let mut upsert = transaction.prepare(
        "INSERT INTO store_page_keys (generation, seals_reserved, retired) VALUES (?1, ?2, 0)
         ON CONFLICT (generation) DO UPDATE SET seals_reserved = excluded.seals_reserved, retired = 0",
    )?;
    for (generation, &seals) in reservations {
        let seals = i64::try_from(seals)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        upsert.execute((generation.get(), seals))?;
    }
    Ok(())
}

fn wal_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

/// SQLite creates an empty WAL when an inspection reads a database in WAL
/// mode that has none; it is removed so a refused open leaves no file.
fn remove_empty_wal(_on_pool: &OnPool, wal: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(wal) {
        Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {
            fs::remove_file(wal).map_err(StoreError::io("remove the empty", wal))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StoreError::io("inspect", wal)(error)),
    }
}

/// An op the registry does not know: family code, variant, version.
type UnknownOp = (u16, u16, u16);

/// An origin or principal code the build does not decode: what, code.
type UnknownActor = (&'static str, u8);

/// What [`read_without_writing`] finds in a database; [`read_bookkeeping`]
/// fills every field but `unknown_op`, `unknown_actor` and `freshness`.
struct Bookkeeping {
    versions: Option<Versions>,
    reserved: BTreeMap<KeyGeneration, u64>,
    retired: BTreeSet<KeyGeneration>,
    unknown_op: Option<UnknownOp>,
    unknown_actor: Option<UnknownActor>,
    freshness: Found,
}

fn read_without_writing(
    on_pool: &OnPool,
    path: &Path,
    name: DatabaseName,
    keyring: &Keyring,
    registry: &Registry,
) -> Result<Bookkeeping, StoreError> {
    let encrypted = EncryptedDatabase::open(path, &name.scope(), keyring, &OpenOptions::new())
        .map_err(StoreError::vfs(path))?;
    let connection = encrypted.inspect().map_err(StoreError::vfs(path))?;
    let mut bookkeeping = read_bookkeeping(on_pool, &connection, path)?;
    bookkeeping.freshness = freshness::read(&connection, path)?;
    if replay_unfinished(&connection).map_err(StoreError::sql(path))? {
        return Err(StoreError::ReplayUnfinished {
            database: path.to_path_buf(),
        });
    }
    if table_exists(&connection, OPLOG_TABLE).map_err(StoreError::sql(path))? {
        bookkeeping.unknown_op =
            first_unknown_op(on_pool, &connection, path, registry, name.kind())?;
        bookkeeping.unknown_actor = first_unknown_actor(&connection, path)?;
    }
    if bookkeeping.unknown_op.is_none()
        && table_exists(&connection, OP_KINDS_TABLE).map_err(StoreError::sql(path))?
    {
        bookkeeping.unknown_op = first_unknown_op_kind(&connection, path, registry)?;
    }
    Ok(bookkeeping)
}

/// The first op kind `global.db` records that `registry` cannot read.
fn first_unknown_op_kind(
    connection: &Connection,
    path: &Path,
    registry: &Registry,
) -> Result<Option<UnknownOp>, StoreError> {
    let recorded: Vec<(i64, i64, i64)> = connection
        .prepare("SELECT family, variant, version FROM store_op_kinds ORDER BY 1, 2, 3")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<_>>()
        })
        .map_err(StoreError::sql(path))?;
    for (family, variant, version) in recorded {
        let (Ok(family), Ok(variant), Ok(version)) = (
            u16::try_from(family),
            u16::try_from(variant),
            u16::try_from(version),
        ) else {
            return Err(StoreError::Bookkeeping {
                database: path.to_path_buf(),
                reason: format!(
                    "{OP_KINDS_TABLE} holds family {family}, variant {variant}, version {version}, out of range"
                ),
            });
        };
        if !registry.reads(family, variant, version) {
            return Ok(Some((family, variant, version)));
        }
    }
    Ok(None)
}

/// The first origin code, then the first principal code, of the `oplog`
/// that this build does not decode, found by walking the distinct values
/// of the `oplog_actors` index: one seek each, not a scan of the log.
fn first_unknown_actor(
    connection: &Connection,
    path: &Path,
) -> Result<Option<UnknownActor>, StoreError> {
    let mut next_origin = connection
        .prepare("SELECT origin FROM oplog WHERE origin > ?1 ORDER BY origin LIMIT 1")
        .map_err(StoreError::sql(path))?;
    let mut origins = Vec::new();
    let mut after: i64 = -1;
    while let Some(origin) = next_origin
        .query_row([after], |row| row.get::<_, i64>(0))
        .optional()
        .map_err(StoreError::sql(path))?
    {
        match u8::try_from(origin).ok().and_then(Origin::from_code) {
            Some(_) => {
                origins.push(origin);
                after = origin;
            }
            None => {
                return Ok(Some(("origin", u8::try_from(origin).unwrap_or(u8::MAX))));
            }
        }
    }
    // A principal is stored with its kind code as its first byte; blobs
    // compare bytewise, so the first principal at or above `[code]` is the
    // smallest of the next code. The index has them origin by origin: without
    // the origin each question would read all of it.
    let mut next_principal = connection
        .prepare(
            "SELECT principal FROM oplog WHERE origin = ?1 AND principal >= ?2
             ORDER BY principal LIMIT 1",
        )
        .map_err(StoreError::sql(path))?;
    for origin in origins {
        let mut from: Vec<u8> = Vec::new();
        while let Some(principal) = next_principal
            .query_row((origin, &from), |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(StoreError::sql(path))?
        {
            let Some(&code) = principal.first() else {
                return Ok(Some(("principal", u8::MAX)));
            };
            if crate::ops::decode_payload::<Principal>(&principal).is_err() {
                return Ok(Some(("principal", code)));
            }
            match code.checked_add(1) {
                Some(next) => from = vec![next],
                None => break,
            }
        }
    }
    Ok(None)
}

/// What a family's new `table` holds that an op's `apply` would run
/// without the authorizer seeing it: a default, generated column or index
/// expression calling a function an op may not call, or a foreign key into
/// a table the family does not own (whose actions would write there).
fn schema_denial(
    connection: &Connection,
    table: &str,
    owned: &BTreeSet<&'static str>,
) -> rusqlite::Result<Option<Denial>> {
    let statements: Vec<String> = connection
        .prepare("SELECT sql FROM sqlite_schema WHERE tbl_name = ?1 AND sql IS NOT NULL")?
        .query_map([table], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if let Some(function) = statements.iter().find_map(|sql| nondeterministic_call(sql)) {
        return Ok(Some(Denial::Nondeterministic {
            function: function.to_owned(),
        }));
    }
    let parents: Vec<String> = connection
        .prepare("SELECT DISTINCT \"table\" FROM pragma_foreign_key_list(?1)")?
        .query_map([table], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(parents
        .into_iter()
        .find(|parent| !owns(owned, parent))
        .map(|parent| Denial::ForeignTable { table: parent }))
}

/// Whether the database carries the mark of a replay that did not finish:
/// it holds part of a log, and only a new replay onto an empty database
/// makes it whole.
fn replay_unfinished(connection: &Connection) -> rusqlite::Result<bool> {
    if !table_exists(connection, REPLAY_MARK_TABLE)? {
        return Ok(false);
    }
    connection.query_row(
        "SELECT count(*) > 0 FROM store_replay_in_progress",
        [],
        |row| row.get(0),
    )
}

fn table_exists(connection: &Connection, table: &str) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )
}

/// The first `(family, variant, version)` of the `oplog` that `registry`
/// cannot read in a database of kind `kind`, found by walking the distinct
/// triples of the `oplog_kinds` index: three seeks per triple, not a scan of
/// the log. A comparison of the three together would be one: SQLite looks for
/// the first entry that is not less, then passes every entry of the last
/// triple.
fn first_unknown_op(
    _on_pool: &OnPool,
    connection: &Connection,
    path: &Path,
    registry: &Registry,
    kind: DatabaseKind,
) -> Result<Option<UnknownOp>, StoreError> {
    let mut next = connection
        .prepare(
            "SELECT * FROM (SELECT family, variant, version FROM oplog
                            WHERE family = ?1 AND variant = ?2 AND version > ?3
                            ORDER BY version LIMIT 1)
             UNION ALL
             SELECT * FROM (SELECT family, variant, version FROM oplog
                            WHERE family = ?1 AND variant > ?2
                            ORDER BY variant, version LIMIT 1)
             UNION ALL
             SELECT * FROM (SELECT family, variant, version FROM oplog
                            WHERE family > ?1
                            ORDER BY family, variant, version LIMIT 1)
             ORDER BY 1, 2, 3 LIMIT 1",
        )
        .map_err(StoreError::sql(path))?;
    let mut after: (i64, i64, i64) = (-1, -1, -1);
    loop {
        let found: Option<(i64, i64, i64)> = next
            .query_row(after, |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .optional()
            .map_err(StoreError::sql(path))?;
        let Some(triple) = found else {
            return Ok(None);
        };
        let (family, variant, version) = triple;
        let parsed = (
            u16::try_from(family),
            u16::try_from(variant),
            u16::try_from(version),
        );
        let (Ok(family), Ok(variant), Ok(version)) = parsed else {
            return Err(StoreError::Bookkeeping {
                database: path.to_path_buf(),
                reason: format!(
                    "oplog holds family {family}, variant {variant}, version {version}, out of range"
                ),
            });
        };
        if !registry.knows(kind, family, variant, version) {
            return Ok(Some((family, variant, version)));
        }
        after = triple;
    }
}

fn read_bookkeeping(
    _on_pool: &OnPool,
    connection: &Connection,
    path: &Path,
) -> Result<Bookkeeping, StoreError> {
    let invalid = |reason: &str| StoreError::Bookkeeping {
        database: path.to_path_buf(),
        reason: reason.to_owned(),
    };
    let tables: BTreeSet<String> = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        })
        .map_err(StoreError::sql(path))?;
    let mut reserved = BTreeMap::new();
    let mut retired = BTreeSet::new();
    if !tables.contains("store_versions") {
        if tables.is_empty() {
            return Ok(Bookkeeping {
                versions: None,
                reserved,
                retired,
                unknown_op: None,
                unknown_actor: None,
                freshness: Found::empty(),
            });
        }
        return Err(invalid("table store_versions is missing"));
    }
    let (schema_version, min_reader_version): (i64, i64) = connection
        .query_row(
            "SELECT schema_version, min_reader_version FROM store_versions WHERE singleton = 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(StoreError::sql(path))?
        .ok_or_else(|| invalid("store_versions has no row"))?;
    let versions = Versions {
        schema_version: u32::try_from(schema_version)
            .map_err(|_| invalid("schema_version is out of range"))?,
        min_reader_version: u32::try_from(min_reader_version)
            .map_err(|_| invalid("min_reader_version is out of range"))?,
    };
    if !tables.contains("store_page_keys") {
        return Err(invalid("table store_page_keys is missing"));
    }
    let rows: Vec<(i64, i64, i64)> = connection
        .prepare("SELECT generation, seals_reserved, retired FROM store_page_keys")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<_>>()
        })
        .map_err(StoreError::sql(path))?;
    for (generation, seals_reserved, is_retired) in rows {
        let generation = u32::try_from(generation)
            .ok()
            .and_then(|generation| KeyGeneration::new(generation).ok())
            .ok_or_else(|| invalid("a page-key generation is out of range"))?;
        let seals = u64::try_from(seals_reserved)
            .map_err(|_| invalid("a seal reservation is out of range"))?;
        // A retired generation keeps its reservation here: it counts again
        // if the generation is revived at open.
        reserved.insert(generation, seals);
        if is_retired != 0 {
            retired.insert(generation);
        }
    }
    Ok(Bookkeeping {
        versions: Some(versions),
        reserved,
        retired,
        unknown_op: None,
        unknown_actor: None,
        freshness: Found::empty(),
    })
}

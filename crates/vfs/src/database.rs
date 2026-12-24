//! The public face of the crate: an encrypted database, its connections,
//! the generation switch and the re-seal sweep; and the process-wide table
//! that tells the VFS which keys an opened file belongs to.

use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsString, c_int};
use std::io::{Read, Seek, SeekFrom};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, LazyLock, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

use libsqlite3_sys as ffi;
use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tabellarius_crypto::{Dek, KeyGeneration, Keyring, SealCeiling};

use crate::error::{PageFailure, RefusedFile, VfsError, clear_page_failure};
use crate::ffi::{VFS_NAME, read_by_blocks, register, run_census, set_reserved_bytes};
use crate::file::{Census, CensusRequest};
use crate::keys::KeySet;
use crate::layout::{self, FRAME_LEN, Frame, PAGE_SIZE, RESERVED_BYTES, Salts};
use crate::shm::SharedMemory;

/// The state the VFS shares between every file of one database.
pub(crate) struct DatabaseState {
    keys: RwLock<KeySet>,
    pub(crate) shm: SharedMemory,
    /// The frames recovery dropped as a torn tail, by WAL salts and frame:
    /// rebuilding the wal-index again finds the same ones.
    torn_frames: Mutex<BTreeSet<(Salts, u64)>>,
    /// Whether a connection checkpointed the WAL away; held while each new
    /// connection is configured, so a new database is set up once.
    first_connection_done: Mutex<bool>,
    /// Pages the sweep rewrote into the WAL that may not have reached the
    /// database file yet.
    rewritten: Mutex<BTreeSet<u32>>,
    /// The path of the database's WAL.
    wal: PathBuf,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DatabaseState {
    fn new(keys: KeySet, wal: PathBuf) -> Self {
        Self {
            keys: RwLock::new(keys),
            shm: SharedMemory::new(),
            torn_frames: Mutex::new(BTreeSet::new()),
            first_connection_done: Mutex::new(false),
            rewritten: Mutex::new(BTreeSet::new()),
            wal,
        }
    }

    /// Whether the first frame of the WAL file opens under these keys,
    /// read outside SQLite, which has not opened the WAL yet when it asks
    /// (see `file::DATABASE_HEADER_LEN`). Any frame sealed under them
    /// proves the keys and the scope right, whatever its salts.
    pub(crate) fn first_wal_frame_opens(&self) -> bool {
        let start = layout::frame_offset(0);
        let mut frame: Box<Frame> = Box::new([0; FRAME_LEN]);
        let read = std::fs::File::open(&self.wal).and_then(|mut file| {
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut frame[..])
        });
        read.is_ok() && self.keys().open_frame(start, &mut frame).is_ok()
    }

    pub(crate) fn keys(&self) -> RwLockReadGuard<'_, KeySet> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn keys_mut(&self) -> RwLockWriteGuard<'_, KeySet> {
        self.keys.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn count_torn_frame(&self, salts: Salts, frame: u64) {
        lock(&self.torn_frames).insert((salts, frame));
    }
}

/// A main database file open through the VFS, by the name SQLite gave it.
struct OpenDatabase {
    state: Arc<DatabaseState>,
    main_files: usize,
}

static OPEN_DATABASES: LazyLock<Mutex<HashMap<Vec<u8>, OpenDatabase>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

thread_local! {
    /// The database [`EncryptedDatabase::connect`] is opening on this
    /// thread; SQLite opens the main file inside `sqlite3_open_v2`, on the
    /// calling thread.
    static PENDING: RefCell<Option<Arc<DatabaseState>>> = const { RefCell::new(None) };
}

/// The keys for a main database file SQLite opens: those of the
/// [`EncryptedDatabase`] connecting on this thread. Any other open (an
/// `ATTACH`, a `VACUUM INTO`) has none.
pub(crate) fn attach_main(name: &[u8]) -> Result<Arc<DatabaseState>, RefusedFile> {
    let state = PENDING
        .with(|pending| pending.borrow_mut().take())
        .ok_or(RefusedFile::WithoutKeys)?;
    match lock(&OPEN_DATABASES).entry(name.to_vec()) {
        Entry::Occupied(mut open) => {
            if !Arc::ptr_eq(&open.get().state, &state) {
                return Err(RefusedFile::OtherKeys);
            }
            open.get_mut().main_files += 1;
        }
        Entry::Vacant(slot) => {
            slot.insert(OpenDatabase {
                state: Arc::clone(&state),
                main_files: 1,
            });
        }
    }
    Ok(state)
}

/// The keys of the database whose WAL SQLite opens.
pub(crate) fn find_for_wal(database_name: &[u8]) -> Result<Arc<DatabaseState>, RefusedFile> {
    lock(&OPEN_DATABASES)
        .get(database_name)
        .map(|open| Arc::clone(&open.state))
        .ok_or(RefusedFile::OrphanWal)
}

/// Forgets one main file of `name`; the database leaves the table with its
/// last one.
pub(crate) fn detach_main(name: &[u8]) {
    let mut open = lock(&OPEN_DATABASES);
    if let Some(database) = open.get_mut(name) {
        database.main_files -= 1;
        if database.main_files == 0 {
            open.remove(name);
        }
    }
}

/// How a database's keys are set up beyond its keyring: the seal ceiling
/// of every page key, the seals each generation's page key already made
/// (persisted by the caller from [`EncryptedDatabase::seal_counts`], so
/// the count survives a restart), and the generations retired from it
/// earlier, which pages may still name after an offline restore.
#[derive(Clone, Debug)]
pub struct OpenOptions {
    ceiling: SealCeiling,
    seals_made: BTreeMap<KeyGeneration, u64>,
    retired: BTreeSet<KeyGeneration>,
}

impl OpenOptions {
    /// The default ceiling, no seal made yet, nothing retired.
    pub fn new() -> Self {
        Self {
            ceiling: SealCeiling::DEFAULT,
            seals_made: BTreeMap::new(),
            retired: BTreeSet::new(),
        }
    }

    /// Sets the seal ceiling of every page key.
    #[must_use]
    pub fn seal_ceiling(mut self, ceiling: SealCeiling) -> Self {
        self.ceiling = ceiling;
        self
    }

    /// Records that `generation`'s page key already made `seals` seals.
    #[must_use]
    pub fn seals_made(mut self, generation: KeyGeneration, seals: u64) -> Self {
        self.seals_made.insert(generation, seals);
        self
    }

    /// Records that `generation` was retired from this database.
    #[must_use]
    pub fn retired(mut self, generation: KeyGeneration) -> Self {
        self.retired.insert(generation);
        self
    }

    fn seals_made_under(&self, generation: KeyGeneration) -> u64 {
        self.seals_made.get(&generation).copied().unwrap_or(0)
    }
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// One step of a sweep pass over a range of the database file
/// ([`EncryptedDatabase::sweep_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeSweep {
    /// Pages this step rewrote.
    pub rewritten: usize,
    /// The generation database pages are sealed under: the newest live
    /// one, when the step started. A pass whose steps saw another newest
    /// generation starts again from page 1.
    pub newest: KeyGeneration,
    /// The first page after the range, where the next step starts, or
    /// `None` when the range reached the end of the database file.
    pub next_page: Option<u32>,
}

/// A retirement under way ([`EncryptedDatabase::begin_retirement`]): the
/// WAL was checkpointed away and is sealed under another generation, so
/// no page or frame is sealed under the retiring one any more, wherever
/// the census of the file still finds one.
pub struct Retirement {
    database: Arc<DatabaseState>,
    generation: KeyGeneration,
}

impl std::fmt::Debug for Retirement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Retirement")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Retirement {
    /// The generation being retired.
    pub fn generation(&self) -> KeyGeneration {
        self.generation
    }
}

/// A retirement whose census found no page of the file under the
/// generation ([`EncryptedDatabase::count_retiring`]).
#[derive(Debug)]
pub struct CountedRetirement(Retirement);

/// Pages of the database file per DEK generation, after a sweep step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepReport {
    /// Pages this step rewrote.
    pub rewritten: usize,
    /// The generation database pages are sealed under: the newest live
    /// one.
    pub newest: KeyGeneration,
    /// Pages per generation, counting pages already rewritten into the WAL
    /// under the newest generation.
    pub pages_by_generation: BTreeMap<KeyGeneration, u64>,
}

impl SweepReport {
    /// Pages still sealed under an older generation than the newest.
    pub fn remaining(&self) -> u64 {
        self.pages_by_generation
            .iter()
            .filter(|&(&generation, _)| generation != self.newest)
            .map(|(_, pages)| pages)
            .sum()
    }
}

/// One database encrypted page by page (see the crate documentation),
/// opened with every live DEK generation of its owner. Connections come
/// from [`EncryptedDatabase::connect`]; a database is open through one
/// `EncryptedDatabase` at a time in the process.
pub struct EncryptedDatabase {
    path: PathBuf,
    state: Arc<DatabaseState>,
}

impl std::fmt::Debug for EncryptedDatabase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncryptedDatabase")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn sqlite_error(code: c_int) -> VfsError {
    VfsError::Sqlite(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
}

/// The three numbers `PRAGMA wal_checkpoint` returns.
struct Checkpoint {
    busy: bool,
    frames_in_wal: i64,
    frames_checkpointed: i64,
}

fn checkpoint(connection: &Connection, mode: &str) -> Result<Checkpoint, VfsError> {
    let sql = format!("PRAGMA wal_checkpoint({mode})");
    Ok(connection.query_row(&sql, [], |row| {
        Ok(Checkpoint {
            busy: row.get::<_, i64>(0)? != 0,
            frames_in_wal: row.get(1)?,
            frames_checkpointed: row.get(2)?,
        })
    })?)
}

impl EncryptedDatabase {
    /// The database at `path`, sealed under keys derived from each DEK of
    /// `keyring` and the database `scope` (for example `global`, `queue`
    /// or `account/<id>`). New pages are sealed under the newest
    /// generation. Nothing is read or written until the first connection.
    /// The caller holds the AD-30 data-directory lock (see the crate
    /// documentation). A path SQLite would read as a URI (starting with
    /// `file:`) is refused.
    pub fn open(
        path: impl Into<PathBuf>,
        scope: &str,
        keyring: &Keyring,
        options: &OpenOptions,
    ) -> Result<Self, VfsError> {
        clear_page_failure();
        let path = path.into();
        if path.as_os_str().as_encoded_bytes().starts_with(b"file:") {
            return Err(VfsError::UriPath { path });
        }
        register()?;
        let mut generations = keyring.generations();
        let first = generations.next().ok_or(VfsError::EmptyKeyring)?;
        let mut keys = KeySet::new(
            scope,
            options.ceiling,
            keyring.get(first)?,
            options.seals_made_under(first),
        )?;
        for generation in generations {
            keys.add(
                keyring.get(generation)?,
                options.seals_made_under(generation),
            )?;
        }
        for &generation in &options.retired {
            keys.mark_retired(generation)?;
        }
        keys.switch_to_newest();
        let mut wal = OsString::from(path.as_os_str());
        wal.push("-wal");
        Ok(Self {
            path,
            state: Arc::new(DatabaseState::new(keys, PathBuf::from(wal))),
        })
    }

    /// The database file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A new connection, configured by `configure`: a database without
    /// pages is created with 4096-byte pages, 32 reserved bytes and WAL
    /// mode. The first connection checkpoints with `TRUNCATE`, so the WAL
    /// starts empty. Connections are set up one at a time.
    pub fn connect(&self) -> Result<Connection, VfsError> {
        clear_page_failure();
        let mut first_connection_done = lock(&self.state.first_connection_done);
        let mut connection = self.open_unconfigured()?;
        configure(&mut connection)?;
        if !*first_connection_done {
            if checkpoint(&connection, "TRUNCATE")?.busy {
                return Err(VfsError::CheckpointBusy);
            }
            *first_connection_done = true;
        }
        Ok(connection)
    }

    /// A read-only connection to look at the database before anything is
    /// written to it. It is opened with `SQLITE_OPEN_READ_ONLY` and
    /// checkpoints neither when it opens nor when it closes
    /// (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`), so a WAL left by a crash is
    /// read through the in-memory wal-index and stays where it is, and no
    /// page is sealed. A database without pages is not set up and reads as
    /// empty. SQLite creates an empty WAL when a database in WAL mode has
    /// none; the caller removes it if it must leave no file behind. It does
    /// not count as the first connection: the next
    /// [`EncryptedDatabase::connect`] still checkpoints with `TRUNCATE`.
    pub fn inspect(&self) -> Result<Connection, VfsError> {
        clear_page_failure();
        let _connections_one_at_a_time = lock(&self.state.first_connection_done);
        let mut connection = self
            .open_with_flags(OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        // Set before the first read, which is what opens the WAL.
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        connection.pragma_update(None, "temp_store", "MEMORY")?;
        connection.authorizer(Some(refuse_attaching_files))?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        Ok(connection)
    }

    /// A connection through the VFS with SQLite's own defaults, before
    /// [`configure`].
    fn open_unconfigured(&self) -> Result<Connection, VfsError> {
        self.open_with_flags(
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }

    /// A connection through the VFS opened with `flags`. URIs are not asked
    /// for; the path was checked not to be one, since this SQLite build
    /// reads URIs whatever the flags.
    fn open_with_flags(&self, flags: OpenFlags) -> Result<Connection, VfsError> {
        PENDING.with(|pending| *pending.borrow_mut() = Some(Arc::clone(&self.state)));
        let opened = Connection::open_with_flags_and_vfs(&self.path, flags, VFS_NAME);
        PENDING.with(|pending| pending.borrow_mut().take());
        opened.map_err(|error| match VfsError::from(error) {
            VfsError::Page {
                failure: PageFailure::RefusedFile(RefusedFile::OtherKeys),
                ..
            } => VfsError::OpenUnderOtherKeys {
                path: self.path.clone(),
            },
            other => other,
        })
    }

    /// The generation WAL frames are sealed under.
    pub fn current_generation(&self) -> KeyGeneration {
        self.state.keys().current()
    }

    /// Seals made so far under each live generation's page key, for the
    /// caller to persist and give back through [`OpenOptions::seals_made`].
    pub fn seal_counts(&self) -> BTreeMap<KeyGeneration, u64> {
        self.state.keys().seal_counts().collect()
    }

    /// WAL frames that recovery dropped as a torn tail since this database
    /// was opened, each counted once however often the wal-index is
    /// rebuilt.
    pub fn torn_frames(&self) -> u64 {
        lock(&self.state.torn_frames).len() as u64
    }

    /// Adds a new DEK generation: pages under it open from now on,
    /// checkpoints seal database pages under it, and
    /// [`EncryptedDatabase::switch_to_newest`] makes it seal WAL frames.
    pub fn add_generation(&self, dek: &Dek, seals_made: u64) -> Result<(), VfsError> {
        clear_page_failure();
        self.state.keys_mut().add(dek, seals_made)
    }

    /// Seals WAL frames under the newest live generation from the next
    /// WAL on, so a WAL never mixes generations: the switch happens when
    /// SQLite starts a WAL (writes its header or truncates it to nothing),
    /// which this call tries to bring about at once with a `TRUNCATE`
    /// checkpoint. When other connections keep that checkpoint busy, the
    /// switch waits for the next WAL reset, which a steady writer cannot
    /// prevent; [`EncryptedDatabase::current_generation`] tells when it
    /// happened.
    pub fn switch_to_newest(&self, connection: &Connection) -> Result<(), VfsError> {
        clear_page_failure();
        self.state.keys_mut().request_switch();
        checkpoint(connection, "TRUNCATE")?;
        Ok(())
    }

    /// Has `connection` read the database file by blocks of `bytes` from now
    /// on, or by pages again for zero: what a query with many pages to wait
    /// for costs a disk, when they are near each other and in no order. The
    /// block is held in memory once. The WAL is read as before.
    pub fn read_by_blocks(&self, connection: &Connection, bytes: usize) -> Result<(), VfsError> {
        match read_by_blocks(connection, bytes) {
            ffi::SQLITE_OK => Ok(()),
            // The file control reached a file outside this VFS.
            ffi::SQLITE_NOTFOUND => Err(VfsError::ForeignConnection),
            code => Err(sqlite_error(code)),
        }
    }

    fn census(
        &self,
        connection: &Connection,
        rewritten: &BTreeSet<u32>,
        max_candidates: usize,
    ) -> Result<Census, VfsError> {
        let page_count = page_count(connection)?;
        self.census_of(connection, rewritten, 1..=page_count, max_candidates)
    }

    /// The census of the pages of `range`, as [`EncryptedDatabase::census`]
    /// does for the whole file.
    fn census_of(
        &self,
        connection: &Connection,
        rewritten: &BTreeSet<u32>,
        range: RangeInclusive<u32>,
        max_candidates: usize,
    ) -> Result<Census, VfsError> {
        let mut request = CensusRequest {
            database: Arc::as_ptr(&self.state),
            first_page: u64::from(*range.start()),
            last_page: u64::from(*range.end()),
            rewritten,
            max_candidates,
            result: Err(ffi::SQLITE_NOTFOUND),
        };
        let code = run_census(connection, &mut request);
        if code == ffi::SQLITE_NOTFOUND {
            // The file control reached a file outside this VFS.
            return Err(VfsError::ForeignConnection);
        }
        if code != ffi::SQLITE_OK {
            return Err(sqlite_error(code));
        }
        match request.result {
            Ok(census) => Ok(census),
            Err(ffi::SQLITE_MISUSE) => Err(VfsError::ForeignConnection),
            Err(code) => Err(sqlite_error(code)),
        }
    }

    fn report(&self, census: Census, rewritten: usize) -> SweepReport {
        SweepReport {
            rewritten,
            newest: self.state.keys().newest(),
            pages_by_generation: census.pages_by_generation,
        }
    }

    /// One step of the re-seal sweep: rewrites up to `max_pages` pages of
    /// the database file that are sealed under an older generation than
    /// the newest, in one short write transaction (`BEGIN IMMEDIATE`, so
    /// it waits for other writers but never for readers), and reports the
    /// pages left per generation. The rewritten pages reach the database
    /// file at the next checkpoint; each step first runs a `PASSIVE` one.
    /// `connection` writes `sqlite_dbpage` for the step only: every
    /// connection is otherwise defensive.
    pub fn sweep_step(
        &self,
        connection: &Connection,
        max_pages: usize,
    ) -> Result<SweepReport, VfsError> {
        clear_page_failure();
        let mut rewritten = lock(&self.state.rewritten);
        let done = checkpoint(connection, "PASSIVE")?;
        if !done.busy && done.frames_in_wal == done.frames_checkpointed {
            rewritten.clear();
        }
        let mut census = self.census(connection, &rewritten, max_pages)?;
        if census.candidates.is_empty() {
            return Ok(self.report(census, 0));
        }
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)?;
        let rewrite = rewrite_pages(connection, &census.candidates);
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        rewrite?;
        let newest = self.state.keys().newest();
        for &(page_number, generation) in &census.candidates {
            rewritten.insert(page_number);
            if let Some(pages) = census.pages_by_generation.get_mut(&generation) {
                *pages -= 1;
            }
            *census.pages_by_generation.entry(newest).or_default() += 1;
        }
        census.pages_by_generation.retain(|_, pages| *pages > 0);
        let candidates = census.candidates.len();
        Ok(self.report(census, candidates))
    }

    /// One step of a sweep pass that walks the database file in ranges,
    /// so that no step reads more than `pages` pages, unlike
    /// [`EncryptedDatabase::sweep_step`], whose census reads the whole
    /// file: rewrites every page from `first_page` (counted from 1) to
    /// `first_page + pages - 1` that is sealed under an older generation
    /// than the newest, in one short write transaction as `sweep_step`
    /// does, after a `PASSIVE` checkpoint. A pass that starts at page 1
    /// and follows [`RangeSweep::next_page`] to its end, while the newest
    /// generation stays the same, leaves no page of the database file
    /// under an older one once a checkpoint has copied the rewritten
    /// pages back: a checkpoint seals every page it writes under the
    /// newest generation, so a page only ever moves toward it.
    pub fn sweep_range(
        &self,
        connection: &Connection,
        first_page: u32,
        pages: u32,
    ) -> Result<RangeSweep, VfsError> {
        clear_page_failure();
        let mut rewritten = lock(&self.state.rewritten);
        let done = checkpoint(connection, "PASSIVE")?;
        if !done.busy && done.frames_in_wal == done.frames_checkpointed {
            rewritten.clear();
        }
        let newest = self.state.keys().newest();
        let page_count = page_count(connection)?;
        let first_page = first_page.max(1);
        if first_page > page_count || pages == 0 {
            return Ok(RangeSweep {
                rewritten: 0,
                newest,
                next_page: (first_page <= page_count).then_some(first_page),
            });
        }
        let last_page = first_page.saturating_add(pages - 1).min(page_count);
        let census = self.census_of(
            connection,
            &rewritten,
            first_page..=last_page,
            pages as usize,
        )?;
        if !census.candidates.is_empty() {
            connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)?;
            let rewrite = rewrite_pages(connection, &census.candidates);
            connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
            rewrite?;
            rewritten.extend(
                census
                    .candidates
                    .iter()
                    .map(|&(page_number, _)| page_number),
            );
        }
        Ok(RangeSweep {
            rewritten: census.candidates.len(),
            newest,
            next_page: (last_page < page_count).then(|| last_page + 1),
        })
    }

    /// Drops the keys of `generation` once no page of the database is
    /// sealed under it; a page that still names it then fails with
    /// [`PageFailure::RetiredGeneration`]. The newest generation cannot be
    /// retired, nor the current one (switch first). Checkpoints with
    /// `TRUNCATE` first, so the count covers every page and a requested
    /// switch applies. Runs the three steps of
    /// [`EncryptedDatabase::begin_retirement`] on `connection` in a row.
    pub fn retire(
        &self,
        connection: &Connection,
        generation: KeyGeneration,
    ) -> Result<(), VfsError> {
        let retirement = self.begin_retirement(connection, generation)?;
        let counted = self.count_retiring(connection, retirement)?;
        self.finish_retirement(counted)
    }

    /// Starts the retirement of `generation`, on `connection` holding the
    /// database's writes: refused when it is not live or is the newest;
    /// checkpoints with `TRUNCATE` (refused while readers hold the WAL
    /// back), which applies a requested switch, and is refused when the
    /// generation is still the current one. From then on nothing is sealed
    /// under it any more: new frames are sealed under the current
    /// generation, and a checkpoint only copies them. So the census of
    /// [`EncryptedDatabase::count_retiring`] can run on any connection
    /// while writes go on, and a page it finds under another generation
    /// never goes back to this one; [`EncryptedDatabase::finish_retirement`]
    /// then drops the keys. The census reads every page header of the file,
    /// which is why it is a step of its own.
    pub fn begin_retirement(
        &self,
        connection: &Connection,
        generation: KeyGeneration,
    ) -> Result<Retirement, VfsError> {
        clear_page_failure();
        {
            let keys = self.state.keys();
            if !keys.is_live(generation) {
                return Err(VfsError::GenerationNotLive(generation));
            }
            if keys.newest() == generation {
                return Err(VfsError::RetiringNewestGeneration(generation));
            }
        }
        let mut rewritten = lock(&self.state.rewritten);
        if checkpoint(connection, "TRUNCATE")?.busy {
            return Err(VfsError::CheckpointBusy);
        }
        if self.state.keys().current() == generation {
            return Err(VfsError::RetiringCurrentGeneration(generation));
        }
        rewritten.clear();
        Ok(Retirement {
            database: Arc::clone(&self.state),
            generation,
        })
    }

    /// Counts the pages of the database file still sealed under the
    /// generation `retirement` retires, on `connection`, any connection of
    /// the database, without the database's writes: refused with the
    /// count ([`VfsError::GenerationStillUsed`]) while one is left. A page
    /// the sweep rewrote into the WAL is counted under the generation the
    /// file still holds, so it waits for a checkpoint.
    pub fn count_retiring(
        &self,
        connection: &Connection,
        retirement: Retirement,
    ) -> Result<CountedRetirement, VfsError> {
        if !Arc::ptr_eq(&retirement.database, &self.state) {
            return Err(VfsError::ForeignConnection);
        }
        clear_page_failure();
        let generation = retirement.generation;
        let census = self.census(connection, &BTreeSet::new(), 0)?;
        let pages = census
            .pages_by_generation
            .get(&generation)
            .copied()
            .unwrap_or(0);
        if pages > 0 {
            return Err(VfsError::GenerationStillUsed { generation, pages });
        }
        Ok(CountedRetirement(retirement))
    }

    /// Drops the keys of the generation `retirement` retires, whose census
    /// found no page under it; a page that still names it then fails with
    /// [`PageFailure::RetiredGeneration`]. Nothing is sealed under it since
    /// the retirement started, so it needs no connection.
    pub fn finish_retirement(&self, retirement: CountedRetirement) -> Result<(), VfsError> {
        let CountedRetirement(retirement) = retirement;
        if !Arc::ptr_eq(&retirement.database, &self.state) {
            return Err(VfsError::ForeignConnection);
        }
        self.state.keys_mut().retire(retirement.generation)
    }
}

/// The pages of the database, as SQLite counts them.
fn page_count(connection: &Connection) -> Result<u32, VfsError> {
    Ok(connection.pragma_query_value(None, "page_count", |row| row.get(0))?)
}

/// Rewrites `candidates` through `sqlite_dbpage`, each page sealed again
/// under the newest generation when a checkpoint copies it back.
fn rewrite_pages(
    connection: &Connection,
    candidates: &[(u32, KeyGeneration)],
) -> Result<(), VfsError> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    {
        let mut rewrite =
            transaction.prepare("UPDATE sqlite_dbpage SET data = data WHERE pgno = ?1")?;
        for &(page_number, _) in candidates {
            rewrite.execute([page_number])?;
        }
    }
    transaction.commit()?;
    Ok(())
}

/// Refuses every `ATTACH` but of an in-memory database (an empty name),
/// which `VACUUM INTO` also goes through: an attached file would have no
/// keys, and a `file:` URI could name another VFS and write in clear.
///
/// Every connection carries this authorizer. A caller that installs its
/// own in its place (SQLite keeps one per connection) must deny whatever
/// this one denies, by calling it first.
pub fn refuse_attaching_files(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Attach { filename: "" } => Authorization::Allow,
        AuthAction::Attach { .. } => Authorization::Deny,
        AuthAction::Unknown {
            code: ffi::SQLITE_ATTACH,
            ..
        } => Authorization::Deny,
        _ => Authorization::Allow,
    }
}

/// Sets up a connection: temporary storage in memory; `synchronous =
/// FULL`, which the torn-tail rule relies on (a commit is synced before
/// any later frame is written); `secure_delete`, which writes zeros over
/// what is deleted; page size, reserved bytes and WAL mode for a database
/// without pages; an authorizer that refuses to attach
/// files; and the defensive flag, which keeps `sqlite_dbpage`,
/// `writable_schema` and `journal_mode = OFF` out of reach.
fn configure(connection: &mut Connection) -> Result<(), VfsError> {
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    let overwrites: i64 =
        connection.pragma_update_and_check(None, "secure_delete", "ON", |row| row.get(0))?;
    if overwrites != 1 {
        return Err(VfsError::KeepsDeleted(overwrites));
    }
    let page_count: u32 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
    if page_count == 0 {
        connection.pragma_update(None, "page_size", PAGE_SIZE as i64)?;
        let reserved =
            c_int::try_from(RESERVED_BYTES).map_err(|_| sqlite_error(ffi::SQLITE_RANGE))?;
        let code = set_reserved_bytes(connection, reserved);
        if code != ffi::SQLITE_OK {
            return Err(sqlite_error(code));
        }
        // Without a journal, the switch to WAL below writes page 1 without
        // opening the rollback journal the VFS refuses.
        set_journal_mode(connection, "OFF")?;
    }
    let mode = set_journal_mode(connection, "WAL")?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(VfsError::NotWalMode(mode));
    }
    connection.authorizer(Some(refuse_attaching_files))?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    Ok(())
}

/// Sets `PRAGMA journal_mode` and returns the mode SQLite reports, after
/// running the statement to its end.
///
/// On a database without pages, the switch to WAL writes page 1 in a
/// transaction that commits only when the statement ends, after the row
/// naming the new mode. Reading that row alone and dropping the statement
/// would drop a failed commit's error (a full disk): the file would stay
/// empty, SQLite would take the database back to rollback-journal mode at
/// its next lock, since a database without pages and without a WAL file
/// is not in WAL mode, and the first write would then ask for the
/// rollback journal the VFS refuses. Running the statement to its end
/// reports the failed commit itself (`SQLITE_FULL` on a full disk).
fn set_journal_mode(connection: &Connection, mode: &str) -> Result<String, VfsError> {
    let mut statement = connection.prepare(&format!("PRAGMA journal_mode = {mode}"))?;
    let mut rows = statement.query([])?;
    let reported: String = rows
        .next()?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?
        .get(0)?;
    while rows.next()?.is_some() {}
    Ok(reported)
}

#[cfg(test)]
mod tests;

//! Blob files (AD-8): account blobs under `accounts/<id>/blobs/ab/cd/`,
//! sealed under the account DEK and named by their content-keyed
//! [`BlobId`]; queue blobs under `queue/blobs/`, sealed under the server
//! DEK and named by a random [`QueueBlobId`]; those of the Shadow mode sample
//! under `shadow/blobs/` ([`crate::Store::write_shadow_blob`]).
//!
//! A write seals to a temporary file in the blob directory, fsyncs it, renames it to its final path and
//! fsyncs the directories it changed, all before the caller builds the op
//! naming the blob. The checks a family's `prepare` makes on the blobs an
//! op names, and the collection of blobs no row names, run inside the
//! database's writer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::{OptionalExtension, Transaction};
use tabellarius_crypto::{
    BLOB_HEADER_LEN, BlobError, BlobHeader, BlobId, BlobSealer, CryptoError, KeyGeneration,
    KeyKind, Keyring, MacKey, QueueBlobSealer, new_queue_blob_id, open_blob, open_queue_blob,
    reseal_blob,
};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId, QueueBlobId};
use tabellarius_types::limits::{
    BLOB_COLLECTION_FILES_PER_TRANSACTION, BLOB_COLLECTION_GRACE, BLOB_COLLECTION_MIN_INTERVAL,
};
use tokio::sync::OwnedSemaphorePermit;

use crate::database::{BLOB_MARKS_TABLE, Database, DatabaseName, lock};
use crate::error::StoreError;
use crate::ops::{BlobKind, BlobReference, DatabaseKind};
use crate::pool::OnPool;
use crate::registry::{Registry, quoted};
use crate::spool::Spooled;
use crate::tree::{self, FILE_MODE, FileAccess};
use crate::{OpenState, Store};

/// The first characters of the name of every temporary file of a blob
/// write. A hyphen is outside the base32 alphabet of blob ids, so no blob
/// is ever taken for a temporary file, nor the reverse.
pub(crate) const TEMPORARY_PREFIX: &str = "tmp-";

/// Characters of each of the two fan-out directories of an account blob.
const FAN_OUT_LEN: usize = 2;

/// Numbers the temporary files of this process; a name left by a stopped
/// process is skipped.
static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A blob written and synced: its id, the length of its plaintext, and
/// whether a blob with that id was stored already, in which case the file
/// was left as it was and the new one discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrittenBlob<Id> {
    /// The id the op names the blob by.
    pub id: Id,
    /// The length of the plaintext.
    pub length: u64,
    /// Whether the blob existed already (an account blob of the same
    /// content); it was not rewritten.
    pub already_stored: bool,
}

/// Why `prepare` refused a blob an op names. The writer fails the op with
/// [`StoreError::BlobRefused`] even when the family's code ignores the
/// error it got.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlobRefusal {
    /// No blob of that id is stored where the database's blobs are.
    #[error("{kind} {blob} does not exist")]
    Missing {
        /// The kind of blob.
        kind: BlobKind,
        /// The id's text form.
        blob: String,
    },

    /// A kind of blob the database may not name: account blobs only in an
    /// account database, queue blobs only in `queue.db`.
    #[error("a {database} database cannot name {kind} {blob}")]
    WrongDatabase {
        /// The kind of blob.
        kind: BlobKind,
        /// The id's text form.
        blob: String,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// Whether the blob exists could not be read, or what its path holds
    /// is not a regular file.
    #[error("cannot inspect {kind} {blob}: {reason}")]
    Unreadable {
        /// The kind of blob.
        kind: BlobKind,
        /// The id's text form.
        blob: String,
        /// The error of the file system, or what the path holds.
        reason: String,
    },

    /// `apply` wrote into a registered blob reference column a value that
    /// is not the text form of a blob of that column's kind its `prepare`
    /// checked: an id it never checked, another form of one, or not text.
    /// A column whose value an update leaves unchanged is not checked.
    #[error("apply wrote into {table}.{column} a value that is not a {kind} its prepare checked")]
    Unchecked {
        /// The kind of blob the column names.
        kind: BlobKind,
        /// The table.
        table: &'static str,
        /// The column.
        column: &'static str,
    },
}

/// What a collection pass found and did ([`Store::collect_blobs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CollectedBlobs {
    /// Blobs a registered column names: kept, any mark cleared.
    pub(crate) referenced: u64,
    /// Blobs and temporary files seen unreferenced for the first time:
    /// marked with the wall time of their step.
    pub(crate) marked: u64,
    /// Blobs and temporary files still unreferenced and inside the grace.
    pub(crate) waiting: u64,
    /// Blobs deleted: unreferenced when re-checked, past the grace and seen
    /// unreferenced by an earlier pass at least the minimum interval
    /// before.
    pub(crate) deleted_blobs: u64,
    /// Temporary files deleted, on the same conditions.
    pub(crate) deleted_temporary: u64,
    /// Marks dated after the wall time of the pass, set back to it.
    pub(crate) reset: u64,
}

impl CollectedBlobs {
    /// Adds what one writer step of the pass found and did.
    fn add(&mut self, step: CollectedBlobs) {
        self.referenced += step.referenced;
        self.marked += step.marked;
        self.waiting += step.waiting;
        self.deleted_blobs += step.deleted_blobs;
        self.deleted_temporary += step.deleted_temporary;
        self.reset += step.reset;
    }
}

/// The directory of the blobs of `name` in `data_directory`; `global.db`
/// has none.
pub(crate) fn blob_root(data_directory: &Path, name: DatabaseName) -> Option<PathBuf> {
    match name {
        DatabaseName::Global => None,
        DatabaseName::Queue => Some(data_directory.join(tree::QUEUE_BLOBS)),
        DatabaseName::Account(account) => Some(account_blob_root(data_directory, account)),
        DatabaseName::Shadow => Some(data_directory.join(tree::SHADOW_BLOBS)),
    }
}

pub(crate) fn account_blob_root(data_directory: &Path, account: AccountId) -> PathBuf {
    data_directory
        .join(tree::ACCOUNTS)
        .join(account.to_string())
        .join(tree::ACCOUNT_BLOBS)
}

/// The data directory of the database `name` whose file is `path`.
fn data_directory_of(name: DatabaseName, path: &Path) -> Option<&Path> {
    path.ancestors()
        .nth(name.relative_path().components().count())
}

/// The kind of blob the database `name` may name, if any.
fn blob_kind_of(name: DatabaseName) -> Option<BlobKind> {
    BlobKind::ALL
        .into_iter()
        .find(|kind| kind.database() == name.kind())
}

/// The path of account blob `id` in its account's blob directory:
/// `ab/cd/<id>`, the first two pairs of characters of the id naming the
/// fan-out directories.
pub(crate) fn account_blob_relative(id: &BlobId) -> String {
    let text = id.to_string();
    format!(
        "{}/{}/{text}",
        &text[..FAN_OUT_LEN],
        &text[FAN_OUT_LEN..2 * FAN_OUT_LEN]
    )
}

/// Whether a regular file is stored at `path`; a link is not one.
fn stored_file(on_pool: &OnPool, path: &Path) -> io::Result<bool> {
    stored_entry(on_pool, path).map(|entry| entry == Some(true))
}

/// What `path` holds: nothing, a regular file (`true`), or anything else,
/// a link or a directory included (`false`).
fn stored_entry(_on_pool: &OnPool, path: &Path) -> io::Result<Option<bool>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata.is_file())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The blob checks of one `prepare`: where the database's blobs are, the
/// blobs the op named, and the first refusal.
pub(crate) struct BlobScope {
    root: Option<PathBuf>,
    database: DatabaseKind,
    referenced: Vec<String>,
    checked: Vec<(BlobKind, String)>,
    refusal: Option<BlobRefusal>,
}

/// What the blob checks of one `prepare` found: the paths, relative to the
/// blob directory, of the blobs the op names, the kind and text form of
/// each, and the first refusal.
pub(crate) struct BlobCheck {
    pub(crate) referenced: Vec<String>,
    pub(crate) checked: Vec<(BlobKind, String)>,
    pub(crate) refusal: Option<BlobRefusal>,
}

impl BlobScope {
    /// The scope of an op of `database`.
    pub(crate) fn of(database: &Database) -> Self {
        let name = database.name();
        Self {
            root: data_directory_of(name, database.path())
                .and_then(|data_directory| blob_root(data_directory, name)),
            database: name.kind(),
            referenced: Vec::new(),
            checked: Vec::new(),
            refusal: None,
        }
    }

    /// Checks that the blob `blob` of kind `kind`, at `relative` in the
    /// blob directory, exists and that this database may name it.
    pub(crate) fn reference(
        &mut self,
        on_pool: &OnPool,
        kind: BlobKind,
        blob: String,
        relative: String,
    ) -> Result<(), BlobRefusal> {
        let outcome = match &self.root {
            Some(root) if kind.database() == self.database => {
                match stored_entry(on_pool, &root.join(&relative)) {
                    Ok(Some(true)) => Ok(()),
                    Ok(Some(false)) => Err(BlobRefusal::Unreadable {
                        kind,
                        blob: blob.clone(),
                        reason: "its path holds something other than a regular file".to_owned(),
                    }),
                    Ok(None) => Err(BlobRefusal::Missing {
                        kind,
                        blob: blob.clone(),
                    }),
                    Err(error) => Err(BlobRefusal::Unreadable {
                        kind,
                        blob: blob.clone(),
                        reason: error.to_string(),
                    }),
                }
            }
            _ => Err(BlobRefusal::WrongDatabase {
                kind,
                blob: blob.clone(),
                database: self.database,
            }),
        };
        match outcome {
            Ok(()) => {
                self.referenced.push(relative);
                self.checked.push((kind, blob));
                Ok(())
            }
            Err(refusal) => {
                self.refusal.get_or_insert_with(|| refusal.clone());
                Err(refusal)
            }
        }
    }

    pub(crate) fn finish(self) -> BlobCheck {
        BlobCheck {
            referenced: self.referenced,
            checked: self.checked,
            refusal: self.refusal,
        }
    }
}

/// Removes the collection marks of the blobs at `referenced`: a write
/// naming a blob inside the grace keeps it.
pub(crate) fn clear_marks(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    referenced: &[String],
) -> rusqlite::Result<()> {
    for relative in referenced {
        transaction.execute(
            &format!("DELETE FROM {BLOB_MARKS_TABLE} WHERE name = ?1"),
            [relative],
        )?;
    }
    Ok(())
}

/// The temporary table of the write connection its triggers record each
/// value an op's `apply` writes into a registered blob reference column
/// in, with the column's position in [`references_of`].
const REFERENCE_WRITES_TABLE: &str = "tabellarius_blob_reference_writes";

/// The temporary table holding a row while an op's `apply` runs, the only
/// time the triggers record: replay and the store's own writes are not
/// checked.
const REFERENCE_WATCH_TABLE: &str = "tabellarius_blob_reference_watch";

/// The first characters of the name of each of those triggers.
const REFERENCE_TRIGGER_PREFIX: &str = "tabellarius_blob_reference_trigger_";

/// Whether an insert into `table` of schema `database`, made by the
/// trigger or view `accessor`, is one of a blob reference trigger: the
/// only write an op's `apply` makes outside its own tables.
pub(crate) fn records_reference_write(
    database: Option<&str>,
    table: &str,
    accessor: Option<&str>,
) -> bool {
    database == Some("temp")
        && table == REFERENCE_WRITES_TABLE
        && accessor.is_some_and(|trigger| trigger.starts_with(REFERENCE_TRIGGER_PREFIX))
}

/// The registered blob reference columns of databases of kind `kind`, with
/// their family, in the order the triggers number them.
pub(crate) fn references_of(
    registry: &Registry,
    kind: DatabaseKind,
) -> Vec<(FamilyId, &'static BlobReference)> {
    registry
        .families()
        .flat_map(|entry| {
            entry
                .blob_references
                .iter()
                .filter(move |reference| reference.kind.database() == kind)
                .map(move |reference| (entry.id, reference))
        })
        .collect()
}

/// Checks that each of `references` names a column its table has, then
/// creates, on the write connection only, the temporary tables and the
/// triggers recording what an op's `apply` writes into those columns: a
/// new row's non-null value, and an update's value when it differs from
/// the row's old one.
pub(crate) fn watch_references(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    database: &Path,
    references: &[(FamilyId, &'static BlobReference)],
) -> Result<(), StoreError> {
    if references.is_empty() {
        return Ok(());
    }
    let sql = StoreError::sql(database);
    for &(family, reference) in references {
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2 COLLATE NOCASE)",
                [reference.table, reference.column],
                |row| row.get(0),
            )
            .map_err(StoreError::sql(database))?;
        if !exists {
            return Err(StoreError::BlobReferenceColumn {
                database: database.to_path_buf(),
                family,
                table: reference.table,
                column: reference.column,
            });
        }
    }
    if references
        .iter()
        .all(|(_, reference)| !reference.kind.database().is_op_logged())
    {
        // No `apply` writes there.
        return Ok(());
    }
    let mut statements = format!(
        "CREATE TEMP TABLE {REFERENCE_WRITES_TABLE} (reference INTEGER NOT NULL, value ANY) STRICT;
         CREATE TEMP TABLE {REFERENCE_WATCH_TABLE} (watching INTEGER NOT NULL) STRICT;"
    );
    for (position, (_, reference)) in references.iter().enumerate() {
        let table = quoted(reference.table);
        let column = quoted(reference.column);
        let record = format!(
            "EXISTS (SELECT 1 FROM {REFERENCE_WATCH_TABLE})
             BEGIN INSERT INTO {REFERENCE_WRITES_TABLE} (reference, value)
             VALUES ({position}, NEW.{column}); END;"
        );
        statements.push_str(&format!(
            "CREATE TEMP TRIGGER {REFERENCE_TRIGGER_PREFIX}insert_{position}
             AFTER INSERT ON main.{table}
             WHEN NEW.{column} IS NOT NULL AND {record}
             CREATE TEMP TRIGGER {REFERENCE_TRIGGER_PREFIX}update_{position}
             AFTER UPDATE OF {column} ON main.{table}
             WHEN NEW.{column} IS NOT OLD.{column} AND NEW.{column} IS NOT NULL AND {record}"
        ));
    }
    transaction.execute_batch(&statements).map_err(sql)
}

/// Starts recording what the next `apply` writes into the blob reference
/// columns.
pub(crate) fn watch_apply(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
) -> rusqlite::Result<()> {
    transaction.execute_batch(&format!(
        "DELETE FROM {REFERENCE_WRITES_TABLE};
         INSERT INTO {REFERENCE_WATCH_TABLE} (watching) VALUES (1);"
    ))
}

/// Stops recording and returns the first value the `apply` wrote into one
/// of `references` that is not the text form of a blob of the column's
/// kind in `checked`, the blobs its `prepare` checked.
pub(crate) fn unchecked_write(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    references: &[(FamilyId, &'static BlobReference)],
    checked: &[(BlobKind, String)],
) -> rusqlite::Result<Option<BlobRefusal>> {
    transaction.execute(&format!("DELETE FROM {REFERENCE_WATCH_TABLE}"), [])?;
    let written: Vec<(i64, rusqlite::types::Value)> = transaction
        .prepare(&format!(
            "SELECT reference, value FROM {REFERENCE_WRITES_TABLE} ORDER BY rowid"
        ))?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    transaction.execute(&format!("DELETE FROM {REFERENCE_WRITES_TABLE}"), [])?;
    Ok(written.into_iter().find_map(|(position, value)| {
        let (_, reference) = references.get(usize::try_from(position).ok()?)?;
        let was_checked = matches!(
            &value,
            rusqlite::types::Value::Text(text)
                if checked.iter().any(|(kind, blob)| *kind == reference.kind && blob == text)
        );
        (!was_checked).then_some(BlobRefusal::Unchecked {
            kind: reference.kind,
            table: reference.table,
            column: reference.column,
        })
    }))
}

/// A temporary file of a blob write: removed on drop unless it was
/// renamed. While it lives, its path is in the store's set of blob writes
/// in flight, which the collection never deletes, however long the write
/// takes.
pub(crate) struct Temporary<'state> {
    pub(crate) path: PathBuf,
    pub(crate) file: File,
    published: bool,
    in_flight: &'state Mutex<BTreeSet<PathBuf>>,
}

impl<'state> Temporary<'state> {
    /// Creates a new private temporary file in `directory`, exclusively:
    /// a name taken already, by a stopped process or a link, is skipped.
    fn create(
        _on_pool: &OnPool,
        state: &'state OpenState,
        directory: &Path,
    ) -> Result<Self, StoreError> {
        let process = std::process::id();
        loop {
            let number = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!("{TEMPORARY_PREFIX}{process}-{number}"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(FILE_MODE)
                .open(&path)
            {
                Ok(file) => {
                    lock(&state.blob_writes_in_flight).insert(path.clone());
                    return Ok(Self {
                        path,
                        file,
                        published: false,
                        in_flight: &state.blob_writes_in_flight,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(StoreError::io("create", &path)(error)),
            }
        }
    }

    /// Fsyncs the sealed content.
    pub(crate) fn sync(&self) -> Result<(), StoreError> {
        self.file
            .sync_all()
            .map_err(StoreError::io("sync", &self.path))
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        lock(self.in_flight).remove(&self.path);
        if !self.published {
            // Best effort: a temporary file left behind is collected after
            // the grace. Emptied first: a child process that starts has the
            // file open for a moment, and would keep its room on a full disk.
            let _ = self.file.set_len(0);
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A sealing failure of the blob written to `path`.
pub(crate) fn blob_error(path: &Path) -> impl FnOnce(BlobError) -> StoreError {
    let path = path.to_path_buf();
    move |source| StoreError::Blob { path, source }
}

/// What to do when the final path of a blob holds a file already.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhenStored {
    /// Keep it: an account blob of the same content.
    Keep,
    /// Fail: a queue blob id is never drawn twice.
    Refuse,
}

/// Makes sure the blob directory `root` exists, private, and that its
/// entry and its parents' are durable, once per open store and directory.
fn ensure_root(on_pool: &OnPool, state: &OpenState, root: &Path) -> Result<(), StoreError> {
    if lock(&state.synced_blob_roots).contains(root) {
        return Ok(());
    }
    tree::ensure_synced_directory(on_pool, root, state.user)?;
    // The account directory and `queue/` were created without a sync of
    // their parents; the blob directory is only durable once they are.
    let mut directory = root;
    while let Some(parent) = directory.parent() {
        tree::sync_directory(on_pool, parent)?;
        if parent == state.data_directory {
            break;
        }
        directory = parent;
    }
    lock(&state.synced_blob_roots).insert(root.to_path_buf());
    Ok(())
}

/// A new temporary file in the blob directory `root`, made sure of first.
/// A directory removed since this store synced it is made again.
pub(crate) fn create_temporary<'state>(
    on_pool: &OnPool,
    state: &'state OpenState,
    root: &Path,
) -> Result<Temporary<'state>, StoreError> {
    ensure_root(on_pool, state, root)?;
    match Temporary::create(on_pool, state, root) {
        Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            lock(&state.synced_blob_roots).remove(root);
            ensure_root(on_pool, state, root)?;
            Temporary::create(on_pool, state, root)
        }
        created => created,
    }
}

/// The publishing lock of the blob directory `root`.
pub(crate) fn publish_lock(state: &OpenState, root: &Path) -> Arc<Mutex<()>> {
    Arc::clone(
        lock(&state.blob_publish)
            .entry(root.to_path_buf())
            .or_default(),
    )
}

/// Renames the synced temporary file to `relative` in `root` and fsyncs
/// each directory it changed (AD-8), under the publishing lock of `root`
/// so two writes of one blob never both rename. Returns whether the blob
/// was stored already.
pub(crate) fn publish(
    on_pool: &OnPool,
    state: &OpenState,
    root: &Path,
    mut temporary: Temporary,
    relative: &str,
    when_stored: WhenStored,
) -> Result<bool, StoreError> {
    let root_lock = publish_lock(state, root);
    let _publishing = lock(&root_lock);
    let target = root.join(relative);
    if stored_file(on_pool, &target).map_err(StoreError::io("inspect", &target))? {
        if when_stored == WhenStored::Refuse {
            return Err(StoreError::io("create", &target)(io::Error::from(
                io::ErrorKind::AlreadyExists,
            )));
        }
        // Not rewritten; synced again in case the write that stored it
        // stopped before its own syncs. An account blob is deleted under this
        // lock, so it is gone only if removed from outside the store: the
        // new file then takes its place.
        match File::open(&target).and_then(|file| file.sync_all()) {
            Ok(()) => {
                sync_parents(on_pool, root, &target)?;
                return Ok(true);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io("sync", &target)(error)),
        }
    }
    let mut directory = root.to_path_buf();
    if let Some(parent) = Path::new(relative).parent() {
        for component in parent.components() {
            directory.push(component);
            tree::ensure_synced_directory(on_pool, &directory, state.user)?;
        }
    }
    fs::rename(&temporary.path, &target).map_err(StoreError::io("rename into", &target))?;
    temporary.published = true;
    sync_parents(on_pool, root, &target)?;
    Ok(false)
}

/// Fsyncs every directory from the parent of `target` up to `root`.
fn sync_parents(on_pool: &OnPool, root: &Path, target: &Path) -> Result<(), StoreError> {
    for directory in target.ancestors().skip(1) {
        tree::sync_directory(on_pool, directory)?;
        if directory == root {
            break;
        }
    }
    Ok(())
}

/// Whether blobs of `account` sealed under `generation` may still be
/// published: the generation is live in the account's keyring and no
/// retirement of it has started. The caller holds the account blob writes
/// lock.
fn account_generation_writable(
    state: &OpenState,
    account: AccountId,
    generation: KeyGeneration,
) -> bool {
    lock(&state.accounts).get(&account).is_some_and(|open| {
        open.keyring().generations().any(|live| live == generation)
            && !lock(&open.retiring).contains(generation)
    })
}

/// Seals `plaintext` as an account blob of `account` into a temporary
/// file of `root` and publishes it under its id. It seals without any
/// lock; then, holding the account blob writes lock, it checks that the
/// generation it sealed under is still writable and publishes, so a
/// retirement either finds the blob or makes the write fail before it is
/// published.
fn write_account_blob_file(
    on_pool: &OnPool,
    state: &OpenState,
    account: AccountId,
    root: &Path,
    keyring: &Keyring,
    blob_id_key: &MacKey,
    plaintext: impl Read,
) -> Result<WrittenBlob<BlobId>, StoreError> {
    let generation =
        keyring
            .newest_generation()
            .ok_or(StoreError::Key(CryptoError::EmptyKeyring(
                KeyKind::AccountDek,
            )))?;
    let temporary = create_temporary(on_pool, state, root)?;
    let failed = blob_error(&temporary.path);
    let mut sealer = BlobSealer::new(keyring, blob_id_key, &temporary.file).map_err(failed)?;
    let length = sealer
        .read_from(plaintext)
        .map_err(blob_error(&temporary.path))?;
    let (id, _) = sealer.finish().map_err(blob_error(&temporary.path))?;
    temporary.sync()?;
    #[cfg(any(test, feature = "test-families"))]
    state
        .seams
        .pause_here(crate::seams::PausePoint::AccountBlobSealed);
    #[cfg(any(test, feature = "test-families"))]
    state
        .hangs
        .hang_here(crate::seams::Hanging::AccountBlobs(account));
    let _publishing = state
        .account_blob_writes
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    if !account_generation_writable(state, account, generation) {
        return Err(StoreError::AccountBlobKeyRetired {
            account,
            generation,
        });
    }
    let relative = account_blob_relative(&id);
    let already_stored = publish(on_pool, state, root, temporary, &relative, WhenStored::Keep)?;
    Ok(WrittenBlob {
        id,
        length,
        already_stored,
    })
}

/// Seals `plaintext` as a new queue blob into a temporary file of `root`
/// and publishes it under a random id. It seals without any lock; then,
/// holding the queue blob writes lock, it checks that the generation it
/// sealed under is still live and not retiring and publishes, so a
/// retirement either finds the blob or makes the write fail before it is
/// published.
fn write_queue_blob_file(
    on_pool: &OnPool,
    state: &OpenState,
    root: &Path,
    plaintext: impl Read,
) -> Result<WrittenBlob<QueueBlobId>, StoreError> {
    let keyring = Arc::clone(&lock(&state.server_deks));
    let generation =
        keyring
            .newest_generation()
            .ok_or(StoreError::Key(CryptoError::EmptyKeyring(
                KeyKind::ServerDek,
            )))?;
    let id = new_queue_blob_id().map_err(StoreError::Key)?;
    let temporary = create_temporary(on_pool, state, root)?;
    let mut sealer =
        QueueBlobSealer::new(&keyring, id, &temporary.file).map_err(blob_error(&temporary.path))?;
    let length = sealer
        .read_from(plaintext)
        .map_err(blob_error(&temporary.path))?;
    sealer.finish().map_err(blob_error(&temporary.path))?;
    temporary.sync()?;
    #[cfg(any(test, feature = "test-families"))]
    state
        .seams
        .pause_here(crate::seams::PausePoint::QueueBlobSealed);
    let _publishing = state
        .queue_blob_writes
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let live = lock(&state.server_deks)
        .generations()
        .any(|live| live == generation);
    if !live || lock(&state.queue_retiring).contains(&generation) {
        return Err(StoreError::QueueBlobKeyRetired { generation });
    }
    publish(
        on_pool,
        state,
        root,
        temporary,
        &id.to_string(),
        WhenStored::Refuse,
    )?;
    Ok(WrittenBlob {
        id,
        length,
        already_stored: false,
    })
}

/// The server DEK generations the queue blobs of `root` (`queue/blobs/`)
/// are sealed under, read from their headers. Temporary files are skipped:
/// the caller marked the generation it retires first, so a temporary file
/// sealed under it is never published, and one a stopped write left is
/// never opened.
pub(crate) fn queue_blob_generations(
    on_pool: &OnPool,
    root: &Path,
) -> Result<BTreeSet<KeyGeneration>, StoreError> {
    let mut generations = BTreeSet::new();
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(generations),
        Err(error) => return Err(StoreError::io("list", root)(error)),
    };
    for entry in entries {
        let entry = entry.map_err(StoreError::io("list", root))?;
        let path = entry.path();
        let temporary = entry
            .file_name()
            .to_str()
            .is_none_or(|name| name.starts_with(TEMPORARY_PREFIX));
        if temporary || !stored_file(on_pool, &path).map_err(StoreError::io("inspect", &path))? {
            continue;
        }
        generations.extend(blob_generation(&path, KeyKind::ServerDek)?);
    }
    Ok(generations)
}

/// The generation of the key of `kind` the blob at `path` is sealed under,
/// read from its header; `None` for a file that is not a blob sealed under
/// such a key, or that was deleted since it was listed.
pub(crate) fn blob_generation(
    path: &Path,
    kind: KeyKind,
) -> Result<Option<KeyGeneration>, StoreError> {
    let mut header = Vec::with_capacity(BLOB_HEADER_LEN);
    match File::open(path)
        .and_then(|file| file.take(BLOB_HEADER_LEN as u64).read_to_end(&mut header))
    {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StoreError::io("read", path)(error)),
    }
    Ok(BlobHeader::parse(&header)
        .ok()
        .filter(|header| header.key_kind() == kind)
        .map(|header| header.key_generation()))
}

/// The fan-out directories of an account blob directory, `ab` or `cd`:
/// the names of the subdirectories of `directory` of the fan-out length,
/// sorted.
fn fan_out_directories(directory: &Path) -> Result<Vec<String>, StoreError> {
    let mut names: Vec<String> = entries(directory)?
        .into_iter()
        .filter(|(name, file_type)| file_type.is_dir() && name.len() == FAN_OUT_LEN)
        .map(|(name, _)| name)
        .collect();
    names.sort();
    Ok(names)
}

/// The blobs of the fan-out directory `first/second` of the account blob
/// directory `root`: each id with its path relative to `root`.
fn account_blobs_in(
    root: &Path,
    first: &str,
    second: &str,
) -> Result<Vec<(BlobId, String)>, StoreError> {
    let mut blobs = Vec::new();
    for (file, file_type) in entries(&root.join(first).join(second))? {
        let Ok(id) = file.parse::<BlobId>() else {
            continue;
        };
        let relative = account_blob_relative(&id);
        if file_type.is_file() && relative == format!("{first}/{second}/{file}") {
            blobs.push((id, relative));
        }
    }
    Ok(blobs)
}

/// The account DEK generations the blobs of the account blob directory
/// `root` are sealed under, read from every header. Temporary files are
/// skipped: a write publishing one sealed under a generation being
/// retired is refused.
pub(crate) fn account_blob_generations(
    _on_pool: &OnPool,
    root: &Path,
) -> Result<BTreeSet<KeyGeneration>, StoreError> {
    let mut generations = BTreeSet::new();
    for first in fan_out_directories(root)? {
        for second in fan_out_directories(&root.join(&first))? {
            for (_, relative) in account_blobs_in(root, &first, &second)? {
                generations.extend(blob_generation(&root.join(relative), KeyKind::AccountDek)?);
            }
        }
    }
    Ok(generations)
}

/// Where the re-seal walk of an account's blobs stands (AD-9, story
/// 1.19): the walk goes through the fan-out directories in order,
/// re-sealing every blob under an older DEK generation than the newest
/// under the newest, in place and under the same id. Kept in memory with
/// the open account: a restart, or a new newest generation, starts it
/// again.
#[derive(Debug, Default)]
pub(crate) struct ResealWalk {
    /// The newest generation of the walk under way.
    newest: Option<KeyGeneration>,
    /// The epoch of the account's retiring marks when the walk started
    /// (see [`RetiringMarks`](crate::accounts::RetiringMarks)).
    started_at: u64,
    /// The last fan-out directory, `ab` and `cd`, the walk went through.
    done_through: Option<(String, String)>,
    /// Whether it went through every one.
    complete: bool,
}

impl ResealWalk {
    /// Starts the walk again from the first fan-out directory, with the
    /// retiring marks at `epoch`.
    pub(crate) fn restart(&mut self, epoch: u64) {
        *self = Self {
            started_at: epoch,
            ..Self::default()
        };
    }
}

/// What one call of the re-seal walk did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resealed {
    /// The blobs re-sealed under the newest generation.
    pub(crate) resealed: u64,
    /// Whether the walk went through every fan-out directory under the
    /// same newest generation.
    pub(crate) complete: bool,
    /// The epoch of the account's retiring marks when the walk started: a
    /// generation marked under it at the latest was marked for the whole
    /// walk, so a complete walk left no blob sealed under it.
    pub(crate) started_at: u64,
}

/// What became of one blob the walk re-sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reseal {
    /// Re-sealed in place.
    Published,
    /// Deleted meanwhile, by the collection: left deleted.
    Gone,
    /// The generation it was re-sealed under is no longer writable (a
    /// newer one came and a retirement of it started): not published, and
    /// the walk stops, to start again under the new newest generation.
    Stale,
}

/// Re-seals the account blob `id` of `account` at `relative` in `root`
/// under `newest`, the newest generation of `keyring`: into a temporary
/// file of `root`, fsynced, then, holding the account blob writes lock
/// and with `newest` still writable, renamed over the blob under the
/// publishing lock of `root` if the blob is still there, and its
/// directories fsynced, like every blob write. The collection deletes
/// under the same publishing lock, so a blob it deleted is never
/// published again.
#[expect(
    clippy::too_many_arguments,
    reason = "the walk's context, passed down unchanged"
)]
fn reseal_account_blob(
    on_pool: &OnPool,
    state: &OpenState,
    account: AccountId,
    root: &Path,
    keyring: &Keyring,
    newest: KeyGeneration,
    id: &BlobId,
    relative: &str,
) -> Result<Reseal, StoreError> {
    let path = root.join(relative);
    let sealed = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Reseal::Gone),
        Err(error) => return Err(StoreError::io("open", &path)(error)),
    };
    let mut temporary = create_temporary(on_pool, state, root)?;
    reseal_blob(keyring, id, sealed, &temporary.file).map_err(blob_error(&path))?;
    temporary.sync()?;
    #[cfg(any(test, feature = "test-families"))]
    state
        .seams
        .pause_here(crate::seams::PausePoint::AccountBlobResealed);
    let _publishing = state
        .account_blob_writes
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    if !account_generation_writable(state, account, newest) {
        return Ok(Reseal::Stale);
    }
    let root_lock = publish_lock(state, root);
    let _publishing_here = lock(&root_lock);
    if !stored_file(on_pool, &path).map_err(StoreError::io("inspect", &path))? {
        return Ok(Reseal::Gone);
    }
    #[cfg(any(test, feature = "test-families"))]
    state
        .seams
        .pause_here(crate::seams::PausePoint::AccountBlobResealChecked);
    fs::rename(&temporary.path, &path).map_err(StoreError::io("rename into", &path))?;
    temporary.published = true;
    sync_parents(on_pool, root, &path)?;
    Ok(Reseal::Published)
}

/// One call of the re-seal walk of the blob directory `root` of `account`
/// under `keyring`: goes on through the fan-out directories from where
/// `walk` stands until it examined `max_files` blobs (finishing the
/// directory it is in), re-sealing each blob under an older generation
/// than the newest of `keyring`. A walk under another newest generation
/// starts again, with the retiring marks at `epoch`; one whose newest
/// generation stopped being writable meanwhile stops where it is.
#[expect(
    clippy::too_many_arguments,
    reason = "the walk's context, passed down unchanged"
)]
pub(crate) fn reseal_walk_step(
    on_pool: &OnPool,
    state: &OpenState,
    account: AccountId,
    root: &Path,
    keyring: &Keyring,
    walk: &mut ResealWalk,
    epoch: u64,
    max_files: usize,
) -> Result<Resealed, StoreError> {
    let newest = keyring
        .newest_generation()
        .ok_or(StoreError::Key(CryptoError::EmptyKeyring(
            KeyKind::AccountDek,
        )))?;
    if walk.newest != Some(newest) {
        walk.restart(epoch);
        walk.newest = Some(newest);
    }
    let mut done = Resealed::default();
    let mut examined = 0;
    if !walk.complete {
        'walk: for first in fan_out_directories(root)? {
            if walk
                .done_through
                .as_ref()
                .is_some_and(|(done_first, _)| first < *done_first)
            {
                continue;
            }
            for second in fan_out_directories(&root.join(&first))? {
                if walk
                    .done_through
                    .as_ref()
                    .is_some_and(|done| (&first, &second) <= (&done.0, &done.1))
                {
                    continue;
                }
                for (id, relative) in account_blobs_in(root, &first, &second)? {
                    examined += 1;
                    let generation = blob_generation(&root.join(&relative), KeyKind::AccountDek)?;
                    if generation.is_none_or(|generation| generation == newest) {
                        continue;
                    }
                    let resealed = reseal_account_blob(
                        on_pool, state, account, root, keyring, newest, &id, &relative,
                    )?;
                    match resealed {
                        Reseal::Published => done.resealed += 1,
                        Reseal::Gone => {}
                        Reseal::Stale => {
                            done.started_at = walk.started_at;
                            return Ok(done);
                        }
                    }
                }
                walk.done_through = Some((first.clone(), second));
                if examined >= max_files {
                    break 'walk;
                }
            }
        }
        walk.complete = examined < max_files;
    }
    done.complete = walk.complete;
    done.started_at = walk.started_at;
    Ok(done)
}

/// A file of a blob directory the collection knows.
enum Listed {
    /// A blob, at its path relative to the blob directory, with its id's
    /// text form.
    Blob { relative: String, id: String },
    /// A temporary file of a blob write.
    Temporary(String),
}

impl Listed {
    fn relative(&self) -> &str {
        match self {
            Listed::Blob { relative, .. } | Listed::Temporary(relative) => relative,
        }
    }
}

/// The entries of `directory`, with their names; nothing when it is
/// missing. A name that is not UTF-8 is none the store wrote.
fn entries(directory: &Path) -> Result<Vec<(String, fs::FileType)>, StoreError> {
    let listed = match fs::read_dir(directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(StoreError::io("list", directory)(error)),
    };
    let mut found = Vec::new();
    for entry in listed {
        let entry = entry.map_err(StoreError::io("list", directory))?;
        let file_type = entry
            .file_type()
            .map_err(StoreError::io("inspect", entry.path()))?;
        if let Ok(name) = entry.file_name().into_string() {
            found.push((name, file_type));
        }
    }
    Ok(found)
}

/// The blobs and temporary files of the blob directory `root` of a
/// database naming blobs of `kind`. Other entries are left alone.
fn list_blob_directory(
    _on_pool: &OnPool,
    root: &Path,
    kind: BlobKind,
) -> Result<Vec<Listed>, StoreError> {
    let mut listed = Vec::new();
    for (name, file_type) in entries(root)? {
        if file_type.is_file() && name.starts_with(TEMPORARY_PREFIX) {
            listed.push(Listed::Temporary(name));
            continue;
        }
        match kind {
            BlobKind::Queue => {
                if file_type.is_file() && name.parse::<QueueBlobId>().is_ok() {
                    listed.push(Listed::Blob {
                        relative: name.clone(),
                        id: name,
                    });
                }
            }
            BlobKind::Shadow => {
                if file_type.is_file() && name.parse::<BlobId>().is_ok() {
                    listed.push(Listed::Blob {
                        relative: name.clone(),
                        id: name,
                    });
                }
            }
            BlobKind::Account => {
                if !file_type.is_dir() || name.len() != FAN_OUT_LEN {
                    continue;
                }
                for (inner, inner_type) in entries(&root.join(&name))? {
                    if !inner_type.is_dir() || inner.len() != FAN_OUT_LEN {
                        continue;
                    }
                    for (file, file_type) in entries(&root.join(&name).join(&inner))? {
                        let Ok(id) = file.parse::<BlobId>() else {
                            continue;
                        };
                        let relative = account_blob_relative(&id);
                        if file_type.is_file() && relative == format!("{name}/{inner}/{file}") {
                            listed.push(Listed::Blob { relative, id: file });
                        }
                    }
                }
            }
        }
    }
    Ok(listed)
}

/// Asks whether a row names the blob `?1` in the column `reference`.
fn names_blob_sql(reference: &BlobReference) -> String {
    format!(
        "SELECT EXISTS (SELECT 1 FROM {} WHERE {} = ?1)",
        quoted(reference.table),
        quoted(reference.column)
    )
}

/// Lists the blobs the rows name in the column `reference`.
fn named_blobs_sql(reference: &BlobReference) -> String {
    let column = quoted(reference.column);
    format!(
        "SELECT DISTINCT {column} FROM {} WHERE {column} IS NOT NULL",
        quoted(reference.table)
    )
}

/// The statements the deletion and the collection run on the column
/// `reference`, for its family to test that an index answers them.
#[cfg(any(test, feature = "test-families"))]
pub fn blob_reference_statements(reference: &BlobReference) -> [String; 2] {
    [names_blob_sql(reference), named_blobs_sql(reference)]
}

/// Whether a column of `registry` naming blobs of `kind` holds `id`.
fn referenced(
    transaction: &Transaction<'_>,
    registry: &Registry,
    kind: BlobKind,
    id: &str,
) -> rusqlite::Result<bool> {
    for reference in registry.blob_references(kind) {
        let sql = names_blob_sql(reference);
        if transaction.query_row(&sql, [id], |row| row.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Deletes the blob `name` of `kind` in `root`, whose file has its name,
/// unless a row of `database` names it; returns whether it is gone. The rows
/// are read in the write transaction, so none can begin to name it meanwhile.
pub(crate) fn delete_released_blob(
    on_pool: &OnPool,
    database: &Database,
    state: &OpenState,
    kind: BlobKind,
    root: &Path,
    name: String,
) -> Result<bool, StoreError> {
    let path = root.join(&name);
    database.write(on_pool, |transaction| {
        if referenced(transaction, &state.registry, kind, &name)
            .map_err(StoreError::sql(database.path()))?
        {
            return Ok(false);
        }
        delete_blob_file(state, kind, root, &path)?;
        clear_marks(on_pool, transaction, &[name]).map_err(StoreError::sql(database.path()))?;
        Ok(true)
    })
}

/// Deletes the file at `path` of the blob directory `root`, which holds
/// blobs of `kind`; one that is gone already is no error.
///
/// For an account blob it holds the publishing lock: a blob re-sealed in
/// place checks that it is still there and renames over it under the same
/// lock, so it never brings back a blob deleted here. Any other blob is written
/// once, under an id of its own, and never re-sealed: nothing brings one
/// back, and the write transaction this runs in does not wait for the syncs
/// of the blobs being published.
fn delete_blob_file(
    state: &OpenState,
    kind: BlobKind,
    root: &Path,
    path: &Path,
) -> Result<(), StoreError> {
    let root_lock = match kind {
        BlobKind::Account => Some(publish_lock(state, root)),
        BlobKind::Queue | BlobKind::Shadow => None,
    };
    let _publishing = root_lock.as_deref().map(lock);
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(StoreError::io("delete", path)(error))
        }
        _ => Ok(()),
    }
}

/// How a collection pass decides, and how many files one of its writer
/// transactions handles.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CollectionSettings {
    /// How long a file stays marked, by the wall clock, before it may go.
    pub(crate) grace: Duration,
    /// How long before, by the monotonic clock, an earlier pass of this
    /// process must have seen the file unreferenced.
    pub(crate) min_interval: Duration,
    /// The files one writer transaction re-checks.
    pub(crate) files_per_transaction: usize,
}

impl CollectionSettings {
    /// The settings of [`Store::maintain`].
    pub(crate) const DEFAULT: Self = Self {
        grace: BLOB_COLLECTION_GRACE,
        min_interval: BLOB_COLLECTION_MIN_INTERVAL,
        files_per_transaction: BLOB_COLLECTION_FILES_PER_TRANSACTION,
    };
}

/// What the collection passes over one open database saw, in memory: a
/// restart forgets it, so a file then waits for the minimum interval
/// again.
#[derive(Debug, Default)]
pub(crate) struct Sightings {
    /// The passes run so far.
    passes: u64,
    /// For each file seen unreferenced, the pass that first saw it so and
    /// the monotonic time of that pass.
    first_seen: BTreeMap<String, (u64, Duration)>,
}

/// The work of a collection pass on one file, done in a writer step.
enum Work {
    /// A file seen unreferenced: re-checked, then marked, waited on or
    /// deleted.
    Candidate(Listed),
    /// A marked blob a row names: its mark goes.
    Unmark(String),
    /// A mark whose file was not listed: it goes once the file is still
    /// gone.
    Gone(String),
}

/// The text form of every blob id a registered column of `kind` holds,
/// one query per column, and the names of the marked files.
fn referenced_and_marked(
    connection: &rusqlite::Connection,
    registry: &Registry,
    kind: BlobKind,
) -> rusqlite::Result<(BTreeSet<String>, BTreeSet<String>)> {
    let mut referenced = BTreeSet::new();
    for reference in registry.blob_references(kind) {
        let mut statement = connection.prepare(&named_blobs_sql(reference))?;
        for value in statement.query_map([], |row| row.get::<_, rusqlite::types::Value>(0))? {
            if let rusqlite::types::Value::Text(id) = value? {
                referenced.insert(id);
            }
        }
    }
    let marked = connection
        .prepare(&format!("SELECT name FROM {BLOB_MARKS_TABLE}"))?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok((referenced, marked))
}

/// What a pass found in the blob directory `root` of a database naming blobs
/// of `kind`.
struct Listing {
    kind: BlobKind,
    root: PathBuf,
    listed: Vec<Listed>,
}

/// One collection pass over the blob directory `root` of `database`, whose
/// files were `listed` before: a blob whose row came after the listing is
/// then among the referenced ones. These and the marks are read outside the
/// writer; then writer transactions of at most
/// `files_per_transaction` files re-check each file that looked
/// unreferenced against the rows before marking or deleting it. A file is
/// deleted only when its mark is older than the grace by the wall clock
/// and an earlier pass of this process saw it unreferenced at least the
/// minimum interval before by the monotonic clock; a mark in the future is
/// set back to now. Marks of files that are gone are dropped.
fn collect(
    on_pool: &OnPool,
    database: &Database,
    read_permit: OwnedSemaphorePermit,
    state: &OpenState,
    Listing { kind, root, listed }: Listing,
    settings: CollectionSettings,
) -> Result<CollectedBlobs, StoreError> {
    let registry = state.registry.as_ref();
    let clock = state.clock.as_ref();
    let (referenced_ids, marked) = database.read(on_pool, |connection| {
        referenced_and_marked(connection, registry, kind)
    })?;
    drop(read_permit);
    let mut collected = CollectedBlobs::default();
    let mut work = Vec::new();
    let mut present = BTreeSet::new();
    let mut candidates = BTreeSet::new();
    for entry in listed {
        present.insert(entry.relative().to_owned());
        match &entry {
            Listed::Blob { relative, id } if referenced_ids.contains(id) => {
                collected.referenced += 1;
                if marked.contains(relative) {
                    work.push(Work::Unmark(relative.clone()));
                }
            }
            _ => {
                candidates.insert(entry.relative().to_owned());
                work.push(Work::Candidate(entry));
            }
        }
    }
    work.extend(
        marked
            .into_iter()
            .filter(|name| !present.contains(name))
            .map(Work::Gone),
    );
    let pass = {
        let mut sightings = lock(&database.blob_sightings);
        sightings.passes += 1;
        sightings
            .first_seen
            .retain(|relative, _| candidates.contains(relative));
        sightings.passes
    };
    let grace_ms = milliseconds(settings.grace);
    for step in work.chunks(settings.files_per_transaction.max(1)) {
        let now_unix_ms = clock.now_unix_ms();
        let now = clock.monotonic();
        let done = database.write(on_pool, |transaction| {
            let mut done = CollectedBlobs::default();
            let mut sightings = lock(&database.blob_sightings);
            let unmark = |relative: &str| {
                transaction.execute(
                    &format!("DELETE FROM {BLOB_MARKS_TABLE} WHERE name = ?1"),
                    [relative],
                )
            };
            for item in step {
                let entry = match item {
                    Work::Unmark(relative) => {
                        unmark(relative).map_err(StoreError::sql(database.path()))?;
                        continue;
                    }
                    Work::Gone(relative) => {
                        let path = root.join(relative);
                        if !stored_file(on_pool, &path).map_err(StoreError::io("inspect", &path))? {
                            unmark(relative).map_err(StoreError::sql(database.path()))?;
                        }
                        continue;
                    }
                    Work::Candidate(entry) => entry,
                };
                let relative = entry.relative();
                let path = root.join(relative);
                if lock(&state.blob_writes_in_flight).contains(&path) {
                    done.waiting += 1;
                    continue;
                }
                if !stored_file(on_pool, &path).map_err(StoreError::io("inspect", &path))? {
                    unmark(relative).map_err(StoreError::sql(database.path()))?;
                    sightings.first_seen.remove(relative);
                    continue;
                }
                if let Listed::Blob { id, .. } = entry
                    && referenced(transaction, registry, kind, id)
                        .map_err(StoreError::sql(database.path()))?
                {
                    unmark(relative).map_err(StoreError::sql(database.path()))?;
                    sightings.first_seen.remove(relative);
                    done.referenced += 1;
                    continue;
                }
                let mark: Option<i64> = transaction
                    .query_row(
                        &format!(
                            "SELECT first_seen_unreferenced FROM {BLOB_MARKS_TABLE} WHERE name = ?1"
                        ),
                        [relative],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(StoreError::sql(database.path()))?;
                match mark {
                    None => {
                        transaction
                            .execute(
                                &format!(
                                    "INSERT INTO {BLOB_MARKS_TABLE} (name, first_seen_unreferenced) VALUES (?1, ?2)"
                                ),
                                (relative, now_unix_ms),
                            )
                            .map_err(StoreError::sql(database.path()))?;
                        sightings.first_seen.insert(relative.to_owned(), (pass, now));
                        done.marked += 1;
                    }
                    Some(first_seen) if first_seen > now_unix_ms => {
                        transaction
                            .execute(
                                &format!(
                                    "UPDATE {BLOB_MARKS_TABLE} SET first_seen_unreferenced = ?2 WHERE name = ?1"
                                ),
                                (relative, now_unix_ms),
                            )
                            .map_err(StoreError::sql(database.path()))?;
                        sightings.first_seen.insert(relative.to_owned(), (pass, now));
                        done.reset += 1;
                    }
                    Some(first_seen) => {
                        let &mut (seen_in, seen_at) = sightings
                            .first_seen
                            .entry(relative.to_owned())
                            .or_insert((pass, now));
                        let past_grace = now_unix_ms.saturating_sub(first_seen) >= grace_ms;
                        let seen_before =
                            seen_in < pass && now.saturating_sub(seen_at) >= settings.min_interval;
                        if past_grace && seen_before {
                            delete_blob_file(state, kind, &root, &path)?;
                            unmark(relative).map_err(StoreError::sql(database.path()))?;
                            sightings.first_seen.remove(relative);
                            match entry {
                                Listed::Blob { .. } => done.deleted_blobs += 1,
                                Listed::Temporary(_) => done.deleted_temporary += 1,
                            }
                        } else {
                            done.waiting += 1;
                        }
                    }
                }
            }
            Ok(done)
        })?;
        collected.add(done);
    }
    Ok(collected)
}

/// Writes what `edit` makes of what is written to it.
struct Edited<W, E> {
    output: W,
    edit: E,
}

impl<W: Write, E: FnMut(Option<&[u8]>, &mut dyn FnMut(&[u8]))> Edited<W, E> {
    fn pass(&mut self, piece: Option<&[u8]>) -> io::Result<()> {
        let mut written = Ok(());
        (self.edit)(piece, &mut |kept| {
            if written.is_ok() {
                written = self.output.write_all(kept);
            }
        });
        written
    }
}

impl<W: Write, E: FnMut(Option<&[u8]>, &mut dyn FnMut(&[u8]))> Write for Edited<W, E> {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.pass(Some(piece))?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

impl Store {
    /// Writes `plaintext` as a blob of `account` (AD-8): sealed under the
    /// account's newest DEK generation into a temporary file of its blob
    /// directory, fsynced, renamed to `blobs/ab/cd/<blob id>`, and the
    /// directories it changed fsynced, all on the blocking pool. A blob of
    /// the same content stored already is not rewritten: the new file is
    /// discarded and the existing one synced. On any error, a full disk
    /// included, the temporary file is removed, nothing is renamed and the
    /// error is returned. Only then does the caller build the op naming
    /// the blob and submit it; the blob counts as written once that op
    /// commits. The account's database opens on first use.
    pub async fn write_account_blob(
        &self,
        account: AccountId,
        plaintext: impl Read + Send + 'static,
    ) -> Result<WrittenBlob<BlobId>, StoreError> {
        // Held until the blob is published, so the account stays open.
        let database = self.account_database(account).await?;
        let (keyring, blob_id_key) = self.account_blob_keys(account).await?;
        let state = Arc::clone(self.state()?);
        let root = account_blob_root(&state.data_directory, account);
        self.pool
            .run(move |on_pool| {
                let written = write_account_blob_file(
                    on_pool,
                    &state,
                    account,
                    &root,
                    &keyring,
                    &blob_id_key,
                    plaintext,
                );
                drop(database);
                written
            })
            .await
    }

    /// Writes `plaintext` as a new queue blob (AD-8, AD-9): sealed under
    /// the newest server DEK generation, bound to a random
    /// [`QueueBlobId`], written to `queue/blobs/<id>` in the same order as
    /// [`Store::write_account_blob`]. The caller then submits the
    /// `queue.db` op naming it.
    pub async fn write_queue_blob(
        &self,
        plaintext: impl Read + Send + 'static,
    ) -> Result<WrittenBlob<QueueBlobId>, StoreError> {
        let state = Arc::clone(self.state()?);
        let root = state.data_directory.join(tree::QUEUE_BLOBS);
        self.pool
            .run(move |on_pool| write_queue_blob_file(on_pool, &state, &root, plaintext))
            .await
    }

    /// Opens account blob `id` of `account` into `output`, each chunk
    /// written once it authenticates (see
    /// [`tabellarius_crypto::open_blob`]), and returns the
    /// plaintext length with `output`. On an error the plaintext written
    /// is part of an invalid blob and must be discarded.
    pub async fn open_account_blob<W: Write + Send + 'static>(
        &self,
        account: AccountId,
        id: BlobId,
        output: W,
    ) -> Result<(u64, W), StoreError> {
        self.open_account_blob_counted(account, id, output, true)
            .await
    }

    /// Opens the bytes of message `id` of `account` into `output`, as
    /// [`Store::open_account_blob`] does. `None` when the account has no such
    /// message, or no longer. It is for the work of the server itself: it does
    /// not count as a use of the account, as [`Store::read_aside`] does not.
    pub async fn open_message_aside<W: Write + Send + 'static>(
        &self,
        account: AccountId,
        id: MessageId,
        output: W,
    ) -> Result<Option<(u64, W)>, StoreError> {
        let name = DatabaseName::Account(account);
        let key = id.allocated().get().cast_signed();
        let blob = self
            .read_aside(name, move |connection| {
                let blob = "SELECT blob_id FROM messages WHERE id = ?1";
                connection
                    .query_row(blob, [key], |row| {
                        let blob: String = row.get(0)?;
                        blob.parse::<BlobId>().map_err(|error| {
                            let kind = rusqlite::types::Type::Text;
                            rusqlite::Error::FromSqlConversionFailure(0, kind, Box::new(error))
                        })
                    })
                    .optional()
            })
            .await?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        self.open_account_blob_counted(account, blob, output, false)
            .await
            .map(Some)
    }

    async fn open_account_blob_counted<W: Write + Send + 'static>(
        &self,
        account: AccountId,
        id: BlobId,
        output: W,
        counts_as_use: bool,
    ) -> Result<(u64, W), StoreError> {
        let (keyring, _) = self
            .account_blob_keys_counted(account, counts_as_use)
            .await?;
        let state = Arc::clone(self.state()?);
        let path =
            account_blob_root(&state.data_directory, account).join(account_blob_relative(&id));
        self.pool
            .run(move |on_pool| {
                let file = tree::open_private_file(on_pool, &path, state.user, FileAccess::Read)?;
                let mut output = output;
                let length =
                    open_blob(&keyring, &id, file, &mut output).map_err(blob_error(&path))?;
                Ok((length, output))
            })
            .await
    }

    /// Opens queue blob `id` into `output`, as
    /// [`Store::open_account_blob`] opens an account blob, under the live
    /// server DEK generations.
    pub async fn open_queue_blob<W: Write + Send + 'static>(
        &self,
        id: QueueBlobId,
        output: W,
    ) -> Result<(u64, W), StoreError> {
        let state = Arc::clone(self.state()?);
        let path = state
            .data_directory
            .join(tree::QUEUE_BLOBS)
            .join(id.to_string());
        self.pool
            .run(move |on_pool| {
                #[cfg(any(test, feature = "test-families"))]
                state.hangs.hang_here(crate::seams::Hanging::QueueBlob(id));
                let file = tree::open_private_file(on_pool, &path, state.user, FileAccess::Read)?;
                let keyring = Arc::clone(&lock(&state.server_deks));
                let mut output = output;
                let length =
                    open_queue_blob(&keyring, &id, file, &mut output).map_err(blob_error(&path))?;
                Ok((length, output))
            })
            .await
    }

    /// Opens queue blob `id`, whole and checked, into
    /// [`Store::outbound_spool`], as `edit` has it: it is called for each piece in
    /// order, and once without one at the end, each time with who takes what is to
    /// be kept.
    pub async fn spool_queue_blob<E>(&self, id: QueueBlobId, edit: E) -> Result<Spooled, StoreError>
    where
        E: FnMut(Option<&[u8]>, &mut dyn FnMut(&[u8])) + Send + 'static,
    {
        let state = Arc::clone(self.state()?);
        let path = state
            .data_directory
            .join(tree::QUEUE_BLOBS)
            .join(id.to_string());
        let spool = self.outbound_spool().clone();
        self.pool
            .run(move |on_pool| {
                let file = tree::open_private_file(on_pool, &path, state.user, FileAccess::Read)?;
                let keyring = Arc::clone(&lock(&state.server_deks));
                let mut sink = spool.sink(on_pool);
                let mut edited = Edited {
                    output: &mut sink,
                    edit,
                };
                let opened = open_queue_blob(&keyring, &id, file, &mut edited)
                    .and_then(|_| Ok(edited.pass(None)?));
                match opened {
                    Ok(()) => sink.finish(),
                    Err(error) => Err(sink.failure().unwrap_or_else(|| blob_error(&path)(error))),
                }
            })
            .await
    }

    /// Deletes the queue blob `id` at once, without the grace of the
    /// collection, unless a row of `queue.db` names it; returns whether it is
    /// gone.
    ///
    /// Only for a blob that nothing will name: once the batch that removed
    /// its last reference committed, or the one that was to name it failed.
    /// Its id is never drawn again, so nothing else can. An op that names it
    /// all the same is refused ([`BlobRefusal::Missing`]).
    ///
    /// It does not list the directory. A blob whose deletion a crash
    /// prevents, or undoes, is left to the collection. Deletions run one at a
    /// time, and those that wait hold no thread of the pool.
    pub async fn delete_queue_blob(&self, id: QueueBlobId) -> Result<bool, StoreError> {
        let database = self.database(DatabaseName::Queue).await?;
        let state = Arc::clone(self.state()?);
        let root = state.data_directory.join(tree::QUEUE_BLOBS);
        let turn = Arc::clone(&state.queue_blob_deletion).lock_owned().await;
        self.pool
            .run(move |on_pool| {
                let (kind, name) = (BlobKind::Queue, id.to_string());
                let deleted = delete_released_blob(on_pool, &database, &state, kind, &root, name);
                // Kept by the job, which goes on when its caller is dropped.
                drop(turn);
                deleted
            })
            .await
    }

    /// The live DEK generations and the blob-id key of `account`, opening
    /// its database on first use.
    pub(crate) async fn account_blob_keys(
        &self,
        account: AccountId,
    ) -> Result<(Arc<Keyring>, Arc<MacKey>), StoreError> {
        self.account_blob_keys_counted(account, true).await
    }

    async fn account_blob_keys_counted(
        &self,
        account: AccountId,
        counts_as_use: bool,
    ) -> Result<(Arc<Keyring>, Arc<MacKey>), StoreError> {
        self.account_database_counted(account, counts_as_use)
            .await?;
        lock(&self.state()?.accounts)
            .get(&account)
            .map(|open| (open.keyring(), Arc::clone(&open.blob_id_key)))
            .ok_or(StoreError::AccountNotOpen { account })
    }

    /// Runs one collection pass on the blobs of `name` (AD-8): each blob
    /// file no registered column names is marked with the wall time of the
    /// store's clock the first time a pass finds it so, and deleted by a
    /// pass that finds it still unreferenced once [`BLOB_COLLECTION_GRACE`]
    /// has passed since by the wall clock and
    /// [`BLOB_COLLECTION_MIN_INTERVAL`] by the monotonic clock since an
    /// earlier pass of this process saw it so; a write naming it in between
    /// clears the mark, so it stays. Temporary files of blob writes are
    /// deleted the same way. The pass holds the database's writer only for
    /// steps of [`BLOB_COLLECTION_FILES_PER_TRANSACTION`] files. An account
    /// database opens for the pass; `global.db` has no blobs.
    /// [`Store::maintain`] runs the same pass on every open database that
    /// has blobs, spaced by the minimum interval.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the maintenance call runs the pass on open databases"
        )
    )]
    pub(crate) async fn collect_blobs(
        &self,
        name: DatabaseName,
    ) -> Result<CollectedBlobs, StoreError> {
        self.collect_blobs_with(name, CollectionSettings::DEFAULT)
            .await
    }

    /// One blob collection pass on `name` (AD-8, the `store` crate docs,
    /// Blobs) with `grace` and `min_interval` in place of the defaults,
    /// for the durability tests, which collect between writes and kills. Returns the files it deleted, blobs and temporary
    /// files.
    #[cfg(feature = "test-families")]
    pub async fn collect_blobs_for_tests(
        &self,
        name: DatabaseName,
        grace: Duration,
        min_interval: Duration,
    ) -> Result<u64, StoreError> {
        let settings = CollectionSettings {
            grace,
            min_interval,
            ..CollectionSettings::DEFAULT
        };
        let collected = self.collect_blobs_with(name, settings).await?;
        Ok(collected.deleted_blobs + collected.deleted_temporary)
    }

    /// [`Store::collect_blobs`] under `settings`.
    pub(crate) async fn collect_blobs_with(
        &self,
        name: DatabaseName,
        settings: CollectionSettings,
    ) -> Result<CollectedBlobs, StoreError> {
        blob_kind_of(name).ok_or(StoreError::NoBlobs { database: name })?;
        let database = self.database(name).await?;
        self.collect_blobs_in(database, settings).await
    }

    /// [`Store::collect_blobs`] on the open `database`, under `settings`.
    pub(crate) async fn collect_blobs_in(
        &self,
        database: Arc<Database>,
        settings: CollectionSettings,
    ) -> Result<CollectedBlobs, StoreError> {
        let name = database.name();
        let kind = blob_kind_of(name).ok_or(StoreError::NoBlobs { database: name })?;
        let state = Arc::clone(self.state()?);
        let root =
            blob_root(&state.data_directory, name).ok_or(StoreError::NoBlobs { database: name })?;
        // The listing reads a directory per few blobs: it takes no connection
        // from the sessions meanwhile.
        #[cfg(any(test, feature = "test-families"))]
        let paused = Arc::clone(&state);
        let listing = self
            .pool
            .run(move |on_pool| {
                let listed = list_blob_directory(on_pool, &root, kind)?;
                #[cfg(any(test, feature = "test-families"))]
                paused
                    .seams
                    .pause_here(crate::seams::PausePoint::BlobsListed);
                Ok::<_, StoreError>(Listing { kind, root, listed })
            })
            .await?;
        let permit = Arc::clone(&database.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        self.pool
            .run(move |on_pool| collect(on_pool, &database, permit, &state, listing, settings))
            .await
    }
}

/// When the collection first found the file at `relative` unreferenced,
/// if it holds a mark, for the tests.
#[cfg(test)]
pub(crate) fn marked_since(
    connection: &rusqlite::Connection,
    relative: &str,
) -> rusqlite::Result<Option<i64>> {
    connection
        .query_row(
            &format!("SELECT first_seen_unreferenced FROM {BLOB_MARKS_TABLE} WHERE name = ?1"),
            [relative],
            |row| row.get(0),
        )
        .optional()
}

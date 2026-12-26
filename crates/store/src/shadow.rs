//! The sample of Shadow mode: `shadow/sample.db`, which holds journal tables
//! only, and the messages it names in `shadow/blobs/`, all under the Shadow
//! DEK. It is there from the first copy to the end of the mode, and nothing
//! else is: no op log, backup, dump, replay or freshness record has any of it.
//!
//! Its key is what makes it exist. [`Store::begin_shadow`] records one, and
//! [`Store::end_shadow`] destroys it in the batch that keeps what the mode
//! found, then removes the files. A process killed in between leaves files
//! that no key opens, which the next open of the store removes. The wrapped
//! key stays in the op log of `global.db` until it is truncated, and in the
//! backups until they expire: it opens nothing that is left.
//!
//! Its page key is not rotated: hundreds of pages would have to be sealed each
//! second, for as long as the mode may last, to reach the bound of one key, and
//! no page is sealed past it.
//!
//! What goes wrong with the sample is answered to who asks for it. It stops
//! neither the store nor the server.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tabellarius_crypto::{BlobId, BlobSealer, Keyring, MacKey, open_blob, random_number};
use tabellarius_types::actor::{Actor, Origin};
use tokio::sync::{Mutex as AsyncMutex, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

use crate::blobs::{self, WhenStored, WrittenBlob, blob_error};
use crate::database::{Database, DatabaseName, lock};
use crate::error::StoreError;
use crate::keyring::{self, DestroyShadowDek, KeyringFamily, KeyringOp};
use crate::message_reads::MessageBytes;
use crate::ops::{BlobKind, DatabaseKind, OpFamily};
use crate::pool::OnPool;
use crate::tree::{self, FileAccess};
use crate::tx::{ConfinedAccess, JournalTx, OwnedTables, Scope, Written};
use crate::writer::{Batch, Committed};
use crate::{OpenState, Store, now};

/// How long a sample that opens waits until nothing reads the one that ended:
/// closing it late would take away the write-ahead log of the new one, which
/// has the same name.
const RELEASE_WAIT: Duration = Duration::from_secs(5);
/// How long it sleeps between two looks.
const RELEASE_POLL: Duration = Duration::from_millis(5);

/// The file that is there from before the key of a mode to [`Store::shadow_began`].
/// No backup has it, so a sample that is empty without it was restored.
const BEGINNING: &str = "beginning";

/// The open sample.
#[derive(Clone)]
pub(crate) struct OpenShadow {
    pub(crate) database: Arc<Database>,
    keyring: Arc<Keyring>,
}

/// The sample of an open store.
#[derive(Default)]
pub(crate) struct ShadowSlot {
    open: Mutex<Option<OpenShadow>>,
    /// Held by each write, and alone by a beginning and an end.
    uses: Arc<RwLock<()>>,
    /// Held while the sample is opened or taken away.
    opening: Arc<AsyncMutex<()>>,
    /// The database of the mode that ended last, while something reads it.
    ended: Mutex<Weak<Database>>,
}

impl ShadowSlot {
    fn get(&self) -> Option<OpenShadow> {
        lock(&self.open).clone()
    }

    /// The database, when it is open.
    pub(crate) fn database(&self) -> Result<Arc<Database>, StoreError> {
        let open = self.get().ok_or(StoreError::NoShadowSample)?;
        Ok(open.database)
    }

    /// Lets go of it, for the store closes.
    pub(crate) fn forget(&self) {
        lock(&self.open).take();
    }

    /// Waits until nothing reads the sample that ended.
    fn wait_released(&self, _on_pool: &OnPool) -> Result<(), StoreError> {
        let mut waited = Duration::ZERO;
        while lock(&self.ended).strong_count() > 0 {
            if waited >= RELEASE_WAIT {
                return Err(StoreError::ShadowSampleInUse);
            }
            std::thread::sleep(RELEASE_POLL);
            waited += RELEASE_POLL;
        }
        Ok(())
    }
}

/// Tells the open sample from any other: one that ended and one that begins
/// after it are not the same.
#[derive(Clone, Debug)]
pub struct ShadowMark(Weak<Database>);

#[cfg(feature = "test-families")]
impl ShadowMark {
    /// That of no sample, for a test that has none.
    pub fn of_no_sample() -> Self {
        Self(Weak::new())
    }
}

impl PartialEq for ShadowMark {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

/// What [`Store::begin_shadow`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowBegun {
    /// The mode begins: there is a key, and an empty sample.
    /// [`Store::shadow_began`] is to be called once the sample has what it begins
    /// with.
    Now,
    /// It had begun, and what followed was cut before [`Store::shadow_began`].
    Cut,
    /// It had begun.
    Before,
}

/// The sample of a Shadow mode that ends: nobody writes to it while this lives.
/// Once it is dropped the mode goes on, unless [`Store::end_shadow`] had it.
pub struct EndingShadow {
    #[expect(dead_code, reason = "it is held, and never read")]
    alone: OwnedRwLockWriteGuard<()>,
}

/// What [`Store::end_shadow`] did.
pub struct ShadowEnded {
    /// The batch, committed with the destruction of the key.
    pub committed: Committed,
    /// Why files are left, if any is: no key opens them, and the next open of
    /// the store removes them.
    pub files_left: Option<StoreError>,
}

/// Whether `global` has a key of the sample.
fn has_key(on_pool: &OnPool, global: &Database) -> Result<bool, StoreError> {
    let copies = global.read(on_pool, |connection| {
        keyring::recorded_copies(connection, None)
    })?;
    Ok(copies.is_some_and(|copies| !copies.is_empty()))
}

/// Removes the files of the sample in `data_directory` when no key opens them:
/// what a process killed while the mode ended left.
pub(crate) fn sweep(
    on_pool: &OnPool,
    data_directory: &Path,
    global: &Database,
) -> Result<(), StoreError> {
    if has_key(on_pool, global)? {
        return Ok(());
    }
    remove_files(on_pool, data_directory)
}

/// Whether what a mode begins with may be missing.
fn is_cut(_on_pool: &OnPool, data_directory: &Path) -> Result<bool, StoreError> {
    let path = data_directory.join(tree::SHADOW).join(BEGINNING);
    path.try_exists().map_err(StoreError::io("inspect", &path))
}

/// Empties the directory of the sample.
fn remove_files(on_pool: &OnPool, data_directory: &Path) -> Result<(), StoreError> {
    let directory = data_directory.join(tree::SHADOW);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(StoreError::io("list", &directory)(error)),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry.map_err(StoreError::io("list", &directory))?;
        let path = entry.path();
        let is_directory = entry
            .file_type()
            .map_err(StoreError::io("inspect", &path))?
            .is_dir();
        let gone = if is_directory {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match gone {
            // The database that closes takes its write-ahead log away.
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(StoreError::io("delete", &path)(error));
            }
            _ => removed = true,
        }
    }
    if removed {
        tree::sync_directory(on_pool, &directory)?;
    }
    Ok(())
}

/// Opens the sample, whose files are made when they are not there: at the
/// first copy, or when a backup was restored, which has the key alone.
fn open(on_pool: &OnPool, state: &OpenState) -> Result<OpenShadow, StoreError> {
    let copies = state.global.read(on_pool, |connection| {
        keyring::recorded_copies(connection, None)
    })?;
    let keyring = keyring::shadow_keyring(copies, &state.master_keys)?;
    let keyring = keyring.ok_or(StoreError::NoShadowSample)?;
    state.shadow.wait_released(on_pool)?;
    let directory = state.data_directory.join(tree::SHADOW);
    tree::ensure_directory(on_pool, &directory, state.user)?;
    let inspected = Database::inspect(
        on_pool,
        &state.data_directory,
        DatabaseName::Shadow,
        &keyring,
        &state.registry,
        state.user,
    )?;
    if inspected.versions.is_none() {
        tree::sync_directory(on_pool, &state.data_directory)?;
        tree::sync_directory(on_pool, &directory)?;
    }
    let database = Database::open(
        on_pool,
        inspected,
        &keyring,
        &state.registry,
        now(state.clock.as_ref()),
        &state.lock,
        &state.journal_failures,
    )?;
    let open = OpenShadow {
        database: Arc::new(database),
        keyring: Arc::new(keyring),
    };
    *lock(&state.shadow.open) = Some(open.clone());
    Ok(open)
}

/// Seals `plaintext` into a file of the sample. Its id is drawn: the key that
/// computes it from the content serves once, so the same message kept twice is
/// two files, and either can go.
fn write_blob_file(
    on_pool: &OnPool,
    state: &OpenState,
    keyring: &Keyring,
    plaintext: impl io::Read,
) -> Result<WrittenBlob<BlobId>, StoreError> {
    let root = state.data_directory.join(tree::SHADOW_BLOBS);
    let temporary = blobs::create_temporary(on_pool, state, &root)?;
    let id_key = MacKey::ephemeral().map_err(StoreError::Key)?;
    let sealer = BlobSealer::new(keyring, &id_key, &temporary.file);
    let mut sealer = sealer.map_err(blob_error(&temporary.path))?;
    let length = sealer
        .read_from(plaintext)
        .map_err(blob_error(&temporary.path))?;
    let (id, _) = sealer.finish().map_err(blob_error(&temporary.path))?;
    temporary.sync()?;
    let relative = id.to_string();
    let when_stored = WhenStored::Refuse;
    blobs::publish(on_pool, state, &root, temporary, &relative, when_stored)?;
    Ok(WrittenBlob {
        id,
        length,
        already_stored: false,
    })
}

/// Runs `write` in one transaction of the sample `database`, where it reaches
/// `tables` and nothing else.
fn write_rows<F: OpFamily, T>(
    on_pool: &OnPool,
    database: &Database,
    tables: OwnedTables,
    write: impl FnOnce(&JournalTx<'_>) -> Result<T, F::Error>,
) -> Result<T, StoreError> {
    let guard = database.guard();
    database.write(on_pool, |transaction| {
        guard.clear_denial();
        let written = {
            let _scope = guard.enter(Scope::Journal(ConfinedAccess {
                writes: Written::rows(tables),
                reads: OwnedTables::default(),
            }));
            write(&JournalTx::new(transaction, guard))
        };
        match (written, guard.denial()) {
            (_, Some(denial)) => Err(StoreError::ShadowWrite(Box::new(denial))),
            (Err(error), None) => Err(StoreError::ShadowWrite(Box::new(error))),
            (Ok(value), None) => Ok(value),
        }
    })
}

impl Store {
    /// The open sample, opened on first use.
    pub(crate) async fn open_shadow(&self) -> Result<OpenShadow, StoreError> {
        let state = Arc::clone(self.state()?);
        if let Some(open) = state.shadow.get() {
            return Ok(open);
        }
        let held = Arc::clone(&state.shadow.opening).lock_owned().await;
        if let Some(open) = state.shadow.get() {
            return Ok(open);
        }
        let permit = Arc::clone(&state.global.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        self.pool
            .run(move |on_pool| {
                let opened = open(on_pool, &state);
                drop(permit);
                drop(held);
                opened
            })
            .await
    }

    /// The open sample, with what the end of the mode waits for.
    pub(crate) async fn use_shadow(
        &self,
    ) -> Result<(OwnedRwLockReadGuard<()>, OpenShadow), StoreError> {
        let in_use = Arc::clone(&self.state()?.shadow.uses).read_owned().await;
        Ok((in_use, self.open_shadow().await?))
    }

    /// Whether there is a sample of Shadow mode, from its key alone: the mode
    /// began and did not end.
    pub async fn has_shadow_sample(&self) -> Result<bool, StoreError> {
        let copies = self
            .read(DatabaseName::Global, |connection| {
                keyring::recorded_copies(connection, None)
            })
            .await?;
        Ok(copies.is_some_and(|copies| !copies.is_empty()))
    }

    /// The sample that is open now, if one is: what reads it opens it, and the
    /// end of the mode takes it away. It reads nothing, for whoever sends what
    /// the sample had to ask before each piece.
    pub fn shadow_mark(&self) -> Option<ShadowMark> {
        let open = self.state().ok()?.shadow.get()?;
        Some(ShadowMark(Arc::downgrade(&open.database)))
    }

    /// What `look` makes of the bytes of the blob `id` of the sample, which has
    /// `size` of them, as [`Store::look_at_blob`] does of one of an account.
    pub async fn look_at_shadow_blob<P: Send + 'static, T: Send + 'static>(
        &self,
        id: BlobId,
        size: u64,
        place: P,
        look: impl FnOnce(&mut MessageBytes<'_>, P) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (in_use, open) = self.use_shadow().await?;
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let _in_use = in_use;
                let path = state.data_directory.join(tree::SHADOW_BLOBS);
                let path = path.join(id.to_string());
                let blob = (id, size);
                let mut bytes = MessageBytes::new(on_pool, open.keyring, path, state.user, blob);
                look(&mut bytes, place)
            })
            .await
    }

    /// Begins Shadow mode, unless it has: records the key of its sample, and
    /// makes the sample. [`Store::read`] of [`DatabaseName::Shadow`] reads it
    /// from then on; before, it is [`StoreError::NoShadowSample`].
    pub async fn begin_shadow(
        &self,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
    ) -> Result<ShadowBegun, StoreError> {
        let state = Arc::clone(self.state()?);
        let _alone = Arc::clone(&state.shadow.uses).write_owned().await;
        if self.has_shadow_sample().await? {
            return Ok(if self.is_shadow_cut().await? {
                ShadowBegun::Cut
            } else {
                ShadowBegun::Before
            });
        }
        // What an end could not remove.
        self.pool
            .run(move |on_pool| {
                state.shadow.wait_released(on_pool)?;
                remove_files(on_pool, &state.data_directory)?;
                let directory = state.data_directory.join(tree::SHADOW);
                tree::ensure_directory(on_pool, &directory, state.user)?;
                let path = directory.join(BEGINNING);
                tree::open_private_file(on_pool, &path, state.user, FileAccess::CreateOrOpen)?;
                tree::sync_directory(on_pool, &directory)
            })
            .await?;
        self.add_shadow_dek(actor, origin, at_unix_ms).await?;
        self.open_shadow().await?;
        Ok(ShadowBegun::Now)
    }

    /// Whether a mode began, and was cut before [`Store::shadow_began`]:
    /// [`Store::begin_shadow`] answers [`ShadowBegun::Cut`] then.
    pub async fn is_shadow_cut(&self) -> Result<bool, StoreError> {
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| is_cut(on_pool, &state.data_directory))
            .await
    }

    /// Notes that the sample has what a mode begins with, committed.
    pub async fn shadow_began(&self) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        let _in_use = Arc::clone(&state.shadow.uses).read_owned().await;
        self.pool
            .run(move |on_pool| {
                let directory = state.data_directory.join(tree::SHADOW);
                let path = directory.join(BEGINNING);
                match fs::remove_file(&path) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => {
                        Err(StoreError::io("delete", &path)(error))
                    }
                    _ => tree::sync_directory(on_pool, &directory),
                }
            })
            .await
    }

    /// Runs `write` in one transaction of the sample, on the journal tables of
    /// `F` there, and returns once it is committed and synced: all of it, or
    /// none on an error. Unlike [`Store::journal`], nothing waits for a group
    /// commit, and the caller learns what became of its rows.
    pub async fn write_shadow<F: OpFamily, T: Send + 'static>(
        &self,
        write: impl FnOnce(&JournalTx<'_>) -> Result<T, F::Error> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (in_use, open) = self.use_shadow().await?;
        let tables: OwnedTables = Arc::new(
            F::JOURNAL
                .iter()
                .filter(|table| table.database == DatabaseKind::Shadow)
                .map(|table| table.name)
                .collect(),
        );
        #[cfg(any(test, feature = "test-families"))]
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                #[cfg(any(test, feature = "test-families"))]
                state.seams.pause_here(crate::PausePoint::ShadowWrite);
                let written = write_rows::<F, T>(on_pool, &open.database, tables, write);
                drop(open);
                drop(in_use);
                written
            })
            .await
    }

    /// A number for a message of the sample, drawn evenly from 0 up: the lowest
    /// numbers of a set are an even draw of it.
    pub fn shadow_draw() -> Result<i64, StoreError> {
        random_number().map_err(StoreError::Key)
    }

    /// Writes `plaintext` as a blob of the sample: sealed under the Shadow DEK,
    /// synced and renamed to `shadow/blobs/<blob id>`, for a row to name. One
    /// that no row of a column of [`BlobKind::Shadow`] names is collected, as
    /// any blob is.
    pub async fn write_shadow_blob(
        &self,
        plaintext: impl io::Read + Send + 'static,
    ) -> Result<WrittenBlob<BlobId>, StoreError> {
        let (in_use, open) = self.use_shadow().await?;
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let written = write_blob_file(on_pool, &state, &open.keyring, plaintext);
                drop(open);
                drop(in_use);
                written
            })
            .await
    }

    /// Opens the blob `id` of the sample into `output`, as
    /// [`Store::open_account_blob`] does one of an account.
    pub async fn open_shadow_blob<W: io::Write + Send + 'static>(
        &self,
        id: BlobId,
        output: W,
    ) -> Result<(u64, W), StoreError> {
        let (in_use, open) = self.use_shadow().await?;
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let _in_use = in_use;
                let root = state.data_directory.join(tree::SHADOW_BLOBS);
                let path = root.join(id.to_string());
                let file = tree::open_private_file(on_pool, &path, state.user, FileAccess::Read)?;
                let mut output = output;
                let length =
                    open_blob(&open.keyring, &id, file, &mut output).map_err(blob_error(&path))?;
                Ok((length, output))
            })
            .await
    }

    /// Deletes the blob `id` of the sample at once, unless a row names it;
    /// returns whether it is gone. It is for the blob whose last row was just
    /// removed; one that a crash leaves is collected.
    pub async fn delete_shadow_blob(&self, id: BlobId) -> Result<bool, StoreError> {
        let (in_use, open) = self.use_shadow().await?;
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let _in_use = in_use;
                let root = state.data_directory.join(tree::SHADOW_BLOBS);
                let (kind, name) = (BlobKind::Shadow, id.to_string());
                blobs::delete_released_blob(on_pool, &open.database, &state, kind, &root, name)
            })
            .await
    }

    /// Has nobody write to the sample any more, for the mode to end, once the
    /// writes under way are over. [`Store::read`] reads it as before, so the
    /// batch of [`Store::end_shadow`] says of it what will stay true.
    ///
    /// [`StoreError::NoShadowSample`] when there is none.
    pub async fn stop_shadow(&self) -> Result<EndingShadow, StoreError> {
        let alone = Arc::clone(&self.state()?.shadow.uses).write_owned().await;
        if !self.has_shadow_sample().await? {
            return Err(StoreError::NoShadowSample);
        }
        Ok(EndingShadow { alone })
    }

    /// Ends the Shadow mode that [`Store::stop_shadow`] of this store stopped.
    /// `batch` is of `global.db` and keeps what is worth keeping of the sample.
    /// The destruction of the key is added to it, so the mode ends with its
    /// commit; the files are removed then. An error means that the mode goes
    /// on, but for one that leaves the commit unknown.
    pub async fn end_shadow(
        &self,
        ending: EndingShadow,
        mut batch: Batch,
    ) -> Result<ShadowEnded, StoreError> {
        let state = Arc::clone(self.state()?);
        batch.push::<KeyringFamily>(KeyringOp::DestroyShadowDek(DestroyShadowDek {}));
        let committed = self.submit(DatabaseName::Global, batch).await?;
        let held = Arc::clone(&state.shadow.opening).lock_owned().await;
        self.pool
            .run(move |on_pool| {
                let ended = lock(&state.shadow.open).take();
                if let Some(ended) = &ended {
                    *lock(&state.shadow.ended) = Arc::downgrade(&ended.database);
                    ended.database.read_permits.close();
                }
                #[cfg(any(test, feature = "test-families"))]
                state
                    .seams
                    .pause_here(crate::seams::PausePoint::ShadowKeyDestroyed);
                let removed = remove_files(on_pool, &state.data_directory);
                let root = state.data_directory.join(tree::SHADOW_BLOBS);
                lock(&state.synced_blob_roots).remove(&root);
                drop(ended);
                drop(held);
                drop(ending);
                Ok(ShadowEnded {
                    committed,
                    files_left: removed.err(),
                })
            })
            .await
    }
}

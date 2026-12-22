//! Key rotation (AD-9 Hierarchy): new and retired account DEK
//! generations, new Shadow DEK generations and KEK re-wraps of the
//! keyring, as keyring ops in `global.db`; new and retired server DEK
//! generations and KEK re-wraps of the server keys, as atomic replacements
//! of `server.keys`, never as keyring ops. A new generation is made
//! durable before a database seals anything under it, and every
//! generation stays live until no page, no blob and no keyed-hash row
//! names it.

use std::sync::{Arc, PoisonError};

use rusqlite::Connection;
use tabellarius_crypto::{KeyGeneration, KeyKind};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::id::AccountId;
use tabellarius_vfs::VfsError;

use crate::accounts::OpenAccount;
use crate::database::{Database, DatabaseName, lock};
use crate::error::{NotRetirable, StoreError};
use crate::keyring::{
    self, AddAccountDek, AddShadowDek, CreateAccountKeys, FIRST_DEK_GENERATION, KeyringFamily,
    KeyringOp, RetireAccountDek, RewrapKeys,
};
use crate::ops::DatabaseKind;
use crate::pool::OnPool;
use crate::registry::quoted;
use crate::server_keys::{self, ServerKeys};
use crate::{Batch, OpenState, Store, blobs, read_server_keys_bytes, tree};

impl Store {
    /// The op recording a new account's keys: its DEK generation 1 and its
    /// blob-id key, created at random now and wrapped under the current KEK
    /// generation. The caller puts it in the `global.db` batch creating the
    /// account; the account database opens once it commits.
    pub fn new_account_keys(&self, account: AccountId) -> Result<KeyringOp, StoreError> {
        let master_keys = &self.state()?.master_keys;
        let owner = Some(account);
        let dek = keyring::create_key(
            master_keys,
            owner,
            KeyKind::AccountDek,
            FIRST_DEK_GENERATION,
        )?;
        let blob_id_key = keyring::create_key(master_keys, owner, KeyKind::BlobIdKey, 0)?;
        Ok(KeyringOp::CreateAccountKeys(CreateAccountKeys {
            account,
            dek: dek.to_bytes().to_vec(),
            blob_id_key: blob_id_key.to_bytes().to_vec(),
        }))
    }

    /// Rotates the DEK of `account`: a new generation is recorded in the
    /// keyring (committed first), then an open account database seals new
    /// pages under it. The old generations stay live while pages name
    /// them. Returns the new generation. Rotations of one account run one
    /// at a time, holding its lock from the read of its newest generation
    /// to the database learning the new one.
    ///
    /// A rotation that failed after its keyring op committed (the open
    /// database refused the new generation) is completed by the next call,
    /// which adds that generation to the database instead of recording
    /// another.
    pub async fn rotate_account_dek(
        &self,
        account: AccountId,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
    ) -> Result<KeyGeneration, StoreError> {
        let batch = Batch::new(actor, origin, at_unix_ms);
        let rotation = self.rotate_account_dek_past(account, None, batch).await?;
        Ok(rotation.generation)
    }

    /// [`Store::rotate_account_dek`], recording a new generation with
    /// `batch` only when the newest page key of the open account database
    /// made `threshold` seals or more, checked under the account's lock, so
    /// a crossing that a rotation answered meanwhile adds nothing; without
    /// a threshold, always. A rotation stopped part way is completed
    /// either way.
    pub(crate) async fn rotate_account_dek_past(
        &self,
        account: AccountId,
        threshold: Option<u64>,
        batch: Batch,
    ) -> Result<Rotation, StoreError> {
        let state = Arc::clone(self.state()?);
        let held = state.account_lock(account).lock_owned().await;
        let owner = Some(account);
        let (generation, wrapped) = self
            .pool
            .run(move |_on_pool| {
                let newest = {
                    let global = lock(&state.global.writer);
                    keyring::newest_generation(
                        &global,
                        state.global.path(),
                        owner,
                        KeyKind::AccountDek,
                    )?
                }
                .ok_or(StoreError::UnknownAccount { account })?;
                let database = lock(&state.accounts)
                    .get(&account)
                    .map(|open| Arc::clone(&open.database));
                if database
                    .as_ref()
                    .is_some_and(|database| !database.has_generation(newest))
                {
                    return Ok((newest, None));
                }
                let below = threshold.is_some_and(|threshold| {
                    database
                        .as_ref()
                        .and_then(|database| database.newest_seals())
                        .is_none_or(|(_, seals)| seals < threshold)
                });
                if below {
                    return Ok((newest, None));
                }
                let wrapped = keyring::create_key(
                    &state.master_keys,
                    owner,
                    KeyKind::AccountDek,
                    newest.get() + 1,
                )?;
                Ok::<_, StoreError>((wrapped.key_generation(), Some(wrapped)))
            })
            .await?;
        let added = wrapped.is_some();
        if let Some(wrapped) = wrapped {
            let mut batch = batch;
            batch.push::<KeyringFamily>(KeyringOp::AddAccountDek(AddAccountDek {
                account,
                dek: wrapped.to_bytes().to_vec(),
            }));
            self.submit(DatabaseName::Global, batch).await?;
        }
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let _held = held;
                let Some(database) = lock(&state.accounts)
                    .get(&account)
                    .map(|open| Arc::clone(&open.database))
                else {
                    // Closed: its next open reads every generation.
                    return Ok(());
                };
                // Built first, so a failure here leaves the database and the
                // blobs on the old generation alike.
                let copies = keyring::recorded_copies(&lock(&state.global.writer), owner)
                    .map_err(StoreError::sql(state.global.path()))?;
                let (account_keyring, _) =
                    keyring::account_keys(copies, &state.master_keys, account)?;
                let dek = account_keyring.get(generation).map_err(StoreError::Key)?;
                database.add_generation(on_pool, dek)?;
                // Blobs are sealed under the newest generation from now on.
                if let Some(open) = lock(&state.accounts).get(&account) {
                    *lock(&open.keyring) = Arc::new(account_keyring);
                }
                Ok(())
            })
            .await?;
        Ok(Rotation { generation, added })
    }

    /// Retires DEK generation `generation` of `account` (AD-9, story
    /// 1.19), opening its database on first use. Refused, nothing changed
    /// ([`StoreError::AccountDekNotRetirable`]), while the generation is
    /// not live or is the newest, while a blob of the account is sealed
    /// under it, or while a page of its database or a frame of its WAL
    /// still is: the re-seal sweep and the blob re-seal walk of
    /// [`Store::maintain`] move them to the newest generation first. A
    /// blob write sealed under the generation and not yet published when
    /// the retirement starts fails with
    /// [`StoreError::AccountBlobKeyRetired`], to be made again. Otherwise
    /// the account database drops the generation and marks its
    /// `store_page_keys` row retired, then a keyring op records the
    /// retirement in `global.db`, and the account's keyring no longer
    /// holds it. A retirement stopped between the two is completed by the
    /// next call: until the keyring op commits, the next open gives the
    /// database the generation back.
    pub async fn retire_account_dek(
        &self,
        account: AccountId,
        generation: KeyGeneration,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
    ) -> Result<(), StoreError> {
        let database = self.account_database(account).await?;
        let batch = Batch::new(actor, origin, at_unix_ms);
        self.retire_account_generation(account, database, generation, None, batch)
            .await
    }

    /// [`Store::retire_account_dek`] on the open `database`, recording the
    /// retirement with `batch`. With `walked_since`, the epoch of the
    /// account's retiring marks at which a re-seal walk of its blobs
    /// started that went through every fan-out directory: when the
    /// generation was marked retiring by then and stayed marked, no blob
    /// sealed under it was published during the walk and the walk
    /// re-sealed every one it found, so the scan of every blob header is
    /// skipped. Otherwise every header is read.
    pub(crate) async fn retire_account_generation(
        &self,
        account: AccountId,
        database: Arc<Database>,
        generation: KeyGeneration,
        walked_since: Option<u64>,
        mut batch: Batch,
    ) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        let held = state.account_lock(account).lock_owned().await;
        let refused = move |reason| StoreError::AccountDekNotRetirable {
            account,
            generation,
            reason,
        };
        let permit = Arc::clone(&database.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        let job_state = Arc::clone(&state);
        let (marked, retired_keyring) = self
            .pool
            .run(move |on_pool| {
                let state = job_state;
                let keyring = lock(&state.accounts)
                    .get(&account)
                    .map(OpenAccount::keyring)
                    .ok_or(StoreError::AccountNotOpen { account })?;
                if !keyring.generations().any(|live| live == generation) {
                    return Err(refused(NotRetirable::NotLive));
                }
                if keyring.newest_generation() == Some(generation) {
                    return Err(refused(NotRetirable::Newest));
                }
                // The keyring without the generation is built first, so a
                // failure here changes nothing and the retirement, once
                // recorded, reaches memory without another read.
                let copies = keyring::recorded_copies(&lock(&state.global.writer), Some(account))
                    .map_err(StoreError::sql(state.global.path()))?;
                let (mut retired_keyring, _) =
                    keyring::account_keys(copies, &state.master_keys, account)?;
                retired_keyring
                    .retire(generation)
                    .map_err(StoreError::Key)?;
                let marked = mark_retiring(&state, account, generation, true);
                let retired = (|| {
                    let walked = walked_since
                        .is_some_and(|epoch| marked_by(&state, account, generation, epoch));
                    if !walked {
                        let root = blobs::account_blob_root(&state.data_directory, account);
                        if blobs::account_blob_generations(on_pool, &root)?.contains(&generation) {
                            return Err(refused(NotRetirable::AccountBlobSealed));
                        }
                    }
                    retire_swept(on_pool, &state, &database, generation, |_| Ok(()))
                        .map_err(|error| still_sealed(error, refused))
                })();
                drop(permit);
                if let Err(error) = retired {
                    if marked {
                        mark_retiring(&state, account, generation, false);
                    }
                    return Err(error);
                }
                Ok((marked, retired_keyring))
            })
            .await?;
        batch.push::<KeyringFamily>(KeyringOp::RetireAccountDek(RetireAccountDek {
            account,
            generation: generation.get(),
        }));
        let recorded = self.submit(DatabaseName::Global, batch).await;
        let job_state = Arc::clone(&state);
        self.pool
            .run(move |_on_pool| {
                let _held = held;
                let state = job_state;
                if recorded.is_ok()
                    && let Some(open) = lock(&state.accounts).get(&account)
                {
                    *lock(&open.keyring) = Arc::new(retired_keyring);
                }
                if marked || recorded.is_ok() {
                    mark_retiring(&state, account, generation, false);
                }
                recorded.map(drop)
            })
            .await
    }

    /// Records a new Shadow DEK generation (the first one when there is
    /// none) and returns it.
    pub async fn add_shadow_dek(
        &self,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
    ) -> Result<KeyGeneration, StoreError> {
        let state = Arc::clone(self.state()?);
        let wrapped = self
            .pool
            .run(move |_on_pool| {
                let newest = {
                    let global = lock(&state.global.writer);
                    keyring::newest_generation(
                        &global,
                        state.global.path(),
                        None,
                        KeyKind::ShadowDek,
                    )?
                };
                let next = newest.map_or(FIRST_DEK_GENERATION, |newest| newest.get() + 1);
                keyring::create_key(&state.master_keys, None, KeyKind::ShadowDek, next)
            })
            .await?;
        let generation = wrapped.key_generation();
        let mut batch = Batch::new(actor, origin, at_unix_ms);
        batch.push::<KeyringFamily>(KeyringOp::AddShadowDek(AddShadowDek {
            dek: wrapped.to_bytes().to_vec(),
        }));
        self.submit(DatabaseName::Global, batch).await?;
        Ok(generation)
    }

    /// Re-wraps every key under the current KEK generation, for a KEK
    /// rotation: `server.keys` is replaced atomically with one copy of each
    /// server key under it (no keyring op), and a keyring op adds a copy
    /// under it of every account and Shadow key that has none. Returns how
    /// many keyring copies were added.
    pub async fn rewrap_keys(
        &self,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
    ) -> Result<usize, StoreError> {
        let state = Arc::clone(self.state()?);
        let copies = self
            .pool
            .run(move |on_pool| {
                let _rotating = lock(&state.rotating);
                let replaced = replace_server_keys(on_pool, &state, None, None)?;
                *lock(&state.server_deks) = Arc::new(replaced.server_deks);
                let global = lock(&state.global.writer);
                keyring::copies_to_rewrap(&global, state.global.path(), &state.master_keys)
            })
            .await?;
        let added = copies.len();
        if added > 0 {
            let mut batch = Batch::new(actor, origin, at_unix_ms);
            batch.push::<KeyringFamily>(KeyringOp::RewrapKeys(RewrapKeys { copies }));
            self.submit(DatabaseName::Global, batch).await?;
        }
        Ok(added)
    }

    /// Rotates the server DEK: `server.keys` is replaced with a new
    /// generation added (no keyring op), then `global.db` and `queue.db`
    /// seal new pages under it and keyed hashes are computed under it. The
    /// old generations stay live until retired. Returns the new generation.
    ///
    /// A rotation that failed after `server.keys` was replaced (a database
    /// refused the new generation) is completed by the next call, which
    /// adds that generation where it is missing instead of creating
    /// another.
    pub async fn rotate_server_dek(&self) -> Result<KeyGeneration, StoreError> {
        Ok(self.rotate_server_dek_past(None).await?.generation)
    }

    /// [`Store::rotate_server_dek`], adding a generation only when the
    /// newest page key of `global.db` or `queue.db` made `threshold` seals
    /// or more, checked under the rotation lock, so a crossing that a
    /// rotation answered meanwhile adds nothing; without a threshold,
    /// always. A rotation stopped part way is completed either way.
    pub(crate) async fn rotate_server_dek_past(
        &self,
        threshold: Option<u64>,
    ) -> Result<Rotation, StoreError> {
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let _rotating = lock(&state.rotating);
                let newest = lock(&state.server_deks)
                    .newest_generation()
                    .ok_or_else(|| no_server_dek(&state))?;
                let databases = [&state.global, &state.queue];
                let finished = databases
                    .iter()
                    .all(|database| database.has_generation(newest));
                let below = threshold.is_some_and(|threshold| {
                    databases.iter().all(|database| {
                        database
                            .newest_seals()
                            .is_none_or(|(_, seals)| seals < threshold)
                    })
                });
                if finished && below {
                    return Ok(Rotation {
                        generation: newest,
                        added: false,
                    });
                }
                let target = if finished {
                    let next = KeyGeneration::new(newest.get() + 1).map_err(StoreError::Key)?;
                    let replaced = replace_server_keys(on_pool, &state, None, Some(next))?;
                    *lock(&state.server_deks) = Arc::new(replaced.server_deks);
                    next
                } else {
                    newest
                };
                let local = read_server_keys(on_pool, &state)?;
                let dek = local.server_deks.get(target).map_err(StoreError::Key)?;
                for database in databases {
                    database.add_generation(on_pool, dek)?;
                }
                Ok(Rotation {
                    generation: target,
                    added: finished,
                })
            })
            .await
    }

    /// Retires server DEK generation `generation`: refused while it is not
    /// live or is the newest, while a keyed-hash row that has not expired
    /// names it ([`StoreError::ServerDekNamed`]), checked again on each
    /// database with its write connection held, right before the
    /// retirement, or while a file of `queue/blobs/` is sealed under it (a
    /// queue blob write sealed under it and not yet published when the
    /// retirement starts fails with [`StoreError::QueueBlobKeyRetired`]).
    /// Expiry is judged by the store's wall-clock high-water mark, raised
    /// first as far as time can have passed (see [`Store::maintain`]), so
    /// a clock run ahead does not make a live row look expired.
    /// Otherwise every page of `global.db` and `queue.db` under it is
    /// sealed again under the newest, the databases drop it, and
    /// `server.keys` is replaced without it. A retirement that failed part
    /// way is completed by the next call: a database that retired it
    /// already is skipped.
    pub async fn retire_server_dek(&self, generation: KeyGeneration) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        // A mark that `global.db` refuses to raise stays where it is, which
        // only keeps more rows live.
        let _ = self
            .pool
            .run(move |on_pool| state.wall.raise(on_pool, &state.global))
            .await;
        self.retire_server_generation(generation, false).await
    }

    /// [`Store::retire_server_dek`] at the recorded mark; with `swept`,
    /// the caller ran the sweep passes of both databases to their end, so
    /// each only checkpoints and counts its pages, without holding its
    /// write connection for the count, instead of sweeping first.
    pub(crate) async fn retire_server_generation(
        &self,
        generation: KeyGeneration,
        swept: bool,
    ) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        let mut permits = Vec::new();
        if swept {
            for database in [&state.global, &state.queue] {
                permits.push(
                    Arc::clone(&database.read_permits)
                        .acquire_owned()
                        .await
                        .map_err(|_| StoreError::Closed)?,
                );
            }
        }
        self.pool
            .run(move |on_pool| {
                let _permits = permits;
                let _rotating = lock(&state.rotating);
                let refused = |reason| StoreError::ServerDekNotRetirable { generation, reason };
                let (newest, live) = {
                    let server_deks = lock(&state.server_deks);
                    let newest = server_deks
                        .newest_generation()
                        .ok_or_else(|| no_server_dek(&state))?;
                    (
                        newest,
                        server_deks.generations().any(|live| live == generation),
                    )
                };
                if !live {
                    return Err(refused(NotRetirable::NotLive));
                }
                if generation == newest {
                    return Err(refused(NotRetirable::Newest));
                }
                for (kind, database) in [
                    (DatabaseKind::Global, &state.global),
                    (DatabaseKind::Queue, &state.queue),
                ] {
                    refuse_if_named(&state, kind, &lock(&database.writer), generation)?;
                }
                let marked = mark_queue_retiring(&state, generation, true);
                let retired = (|| {
                    let queue_blobs = state.data_directory.join(tree::QUEUE_BLOBS);
                    if blobs::queue_blob_generations(on_pool, &queue_blobs)?.contains(&generation) {
                        return Err(refused(NotRetirable::QueueBlobSealed));
                    }
                    for (kind, database) in [
                        (DatabaseKind::Global, &state.global),
                        (DatabaseKind::Queue, &state.queue),
                    ] {
                        let named =
                            |writer: &Connection| refuse_if_named(&state, kind, writer, generation);
                        if swept {
                            retire_swept(on_pool, &state, database, generation, named)
                                .map_err(|error| still_sealed(error, refused))?;
                        } else {
                            database.retire_generation(on_pool, generation, named)?;
                        }
                    }
                    let replaced = replace_server_keys(on_pool, &state, Some(generation), None)?;
                    *lock(&state.server_deks) = Arc::new(replaced.server_deks);
                    Ok(())
                })();
                // Retired, the generation is no longer live, which refuses
                // a write sealed under it as the mark did.
                if marked {
                    mark_queue_retiring(&state, generation, false);
                }
                retired
            })
            .await
    }
}

/// What a rotation did: the newest generation after it, and whether it
/// added that generation, rather than completing a rotation stopped part
/// way or finding the threshold not reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rotation {
    pub(crate) generation: KeyGeneration,
    pub(crate) added: bool,
}

/// Retires `generation` of `database`, which a sweep pass went through
/// to its end: its write connection is held for the checkpoint, released
/// for the count of its pages, held again for `check_before_retiring`
/// and the retirement (see [`Database::begin_swept_retirement`]).
fn retire_swept(
    on_pool: &OnPool,
    state: &OpenState,
    database: &Database,
    generation: KeyGeneration,
    check_before_retiring: impl Fn(&Connection) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    if database.record_unrecorded_retirement(on_pool, generation, &check_before_retiring)? {
        return Ok(());
    }
    let Some(retirement) = database.begin_swept_retirement(generation)? else {
        return Ok(());
    };
    #[cfg(any(test, feature = "test-families"))]
    state
        .seams
        .pause_here(crate::seams::PausePoint::RetirementCounting);
    // Only the tests' pause point reads the state.
    #[cfg(not(any(test, feature = "test-families")))]
    let _ = state;
    database.finish_swept_retirement(on_pool, retirement, check_before_retiring)
}

/// `error`, a retirement refused by `vfs` because a page of the database
/// or its WAL is still sealed under the generation, as `refused` names
/// it; any other error as it is.
fn still_sealed(error: StoreError, refused: impl Fn(NotRetirable) -> StoreError) -> StoreError {
    match error {
        StoreError::Vfs {
            source: VfsError::GenerationStillUsed { .. },
            ..
        } => refused(NotRetirable::PageSealed),
        StoreError::Vfs {
            source: VfsError::RetiringCurrentGeneration(_),
            ..
        } => refused(NotRetirable::WalSealed),
        other => other,
    }
}

/// Marks server DEK generation `generation` retiring, so no queue blob
/// sealed under it is published any more, or unmarks it; returns whether
/// the mark changed. Holds the queue blob writes lock exclusively, so no
/// queue blob write is between its check and its publication meanwhile.
fn mark_queue_retiring(state: &OpenState, generation: KeyGeneration, retiring: bool) -> bool {
    let _no_queue_blob_write = state
        .queue_blob_writes
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let mut marked = lock(&state.queue_retiring);
    if retiring {
        marked.insert(generation)
    } else {
        marked.remove(&generation)
    }
}

/// Marks `generation` of `account` retiring, so no blob sealed under it is
/// published any more, or unmarks it; returns whether the mark changed.
/// Holds the account blob writes lock exclusively, so no blob write is
/// between its check and its publication meanwhile.
fn mark_retiring(
    state: &OpenState,
    account: AccountId,
    generation: KeyGeneration,
    retiring: bool,
) -> bool {
    let _no_account_blob_write = state
        .account_blob_writes
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    lock(&state.accounts).get(&account).is_some_and(|open| {
        let mut marked = lock(&open.retiring);
        if retiring {
            marked.mark(generation)
        } else {
            marked.unmark(generation)
        }
    })
}

/// Whether `generation` of `account` was marked retiring under `epoch` at
/// the latest and stayed marked since.
fn marked_by(state: &OpenState, account: AccountId, generation: KeyGeneration, epoch: u64) -> bool {
    lock(&state.accounts)
        .get(&account)
        .is_some_and(|open| lock(&open.retiring).marked_by(generation, epoch))
}

/// Marks every generation of `generations` of `account` retiring (see
/// [`mark_retiring`]); returns whether any mark is new.
pub(crate) fn mark_all_retiring(
    state: &OpenState,
    account: AccountId,
    generations: &[KeyGeneration],
) -> bool {
    generations.iter().fold(false, |changed, &generation| {
        mark_retiring(state, account, generation, true) | changed
    })
}

fn no_server_dek(state: &OpenState) -> StoreError {
    StoreError::ServerKeys {
        path: state.data_directory.join(tree::SERVER_KEYS),
        source: crate::error::ServerKeysError::NoServerDek,
    }
}

/// Replaces `server.keys` atomically with its keys re-wrapped under the
/// current KEK generation, less `without`, plus `add`; returns what it
/// wrote, decoded.
fn replace_server_keys(
    on_pool: &OnPool,
    state: &OpenState,
    without: Option<KeyGeneration>,
    add: Option<KeyGeneration>,
) -> Result<ServerKeys, StoreError> {
    let path = state.data_directory.join(tree::SERVER_KEYS);
    let refused = |source| StoreError::ServerKeys {
        path: path.clone(),
        source,
    };
    let bytes = read_server_keys_bytes(on_pool, &path, state.user)?;
    let (bytes, replaced) =
        server_keys::rewritten(&bytes, &state.master_keys, without, add).map_err(refused)?;
    server_keys::write_atomic(on_pool, &path, &bytes)?;
    Ok(replaced)
}

/// `server.keys` as it is on disk, decoded.
fn read_server_keys(on_pool: &OnPool, state: &OpenState) -> Result<ServerKeys, StoreError> {
    crate::read_server_keys(
        on_pool,
        &state.data_directory.join(tree::SERVER_KEYS),
        state.user,
        &state.master_keys,
    )
}

/// Fails when a keyed-hash row of a `kind` database that has not expired
/// by the store's recorded wall-clock high-water mark names `generation`,
/// read on `connection`. The mark never runs ahead of a clock that jumped
/// further than time can have passed, so such a jump does not make a live
/// row look expired.
fn refuse_if_named(
    state: &OpenState,
    kind: DatabaseKind,
    connection: &Connection,
    generation: KeyGeneration,
) -> Result<(), StoreError> {
    let now_unix_ms = state.wall.high_water();
    let path = match kind {
        DatabaseKind::Global => state.global.path(),
        _ => state.queue.path(),
    };
    for table in state
        .registry
        .keyed_hash_tables()
        .filter(|table| table.database == kind)
    {
        let Some(columns) = table.keyed_hash else {
            continue;
        };
        let live = columns.expires_at.map_or(String::new(), |expires_at| {
            let expires_at = quoted(expires_at);
            format!(" AND ({expires_at} IS NULL OR {expires_at} > ?2)")
        });
        let sql = format!(
            "SELECT count(*) FROM {} WHERE {} = ?1{live}",
            quoted(table.name),
            quoted(columns.generation)
        );
        let mut statement = connection.prepare(&sql).map_err(StoreError::sql(path))?;
        let params: &[&dyn rusqlite::ToSql] = if columns.expires_at.is_some() {
            &[&generation.get(), &now_unix_ms]
        } else {
            &[&generation.get()]
        };
        let rows: i64 = statement
            .query_row(params, |row| row.get(0))
            .map_err(StoreError::sql(path))?;
        if rows > 0 {
            return Err(StoreError::ServerDekNamed {
                generation,
                table: table.name,
                rows: rows.unsigned_abs(),
            });
        }
    }
    Ok(())
}

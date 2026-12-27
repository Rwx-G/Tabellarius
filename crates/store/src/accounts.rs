//! Account databases (AD-4): `accounts/<id>/account.db`, opened on first
//! use under the account's DEK generations from the keyring, with their
//! own writer and `oplog`, sized like the server databases from
//! `types::limits`, and closed once idle for [`ACCOUNT_IDLE_CLOSE`].
//!
//! Each account has its own lock, taken asynchronously before a job that
//! opens, rotates or closes its database reaches the blocking pool, so a
//! pool thread never waits on it and one account never blocks another.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_crypto::{KeyGeneration, Keyring, MacKey};
use tabellarius_types::id::AccountId;
use tabellarius_vfs::PageFailure;
use tokio::sync::{Mutex as AccountLock, OwnedMutexGuard};

use crate::database::{Database, DatabaseName, lock};
use crate::error::StoreError;
use crate::pool::OnPool;
use crate::{OpenState, Store, blobs, freshness, keyring, now, tree};

/// How long an account database stays open without a read or a
/// submission.
pub const ACCOUNT_IDLE_CLOSE: Duration = Duration::from_secs(5 * 60);

/// An open account database, the account's live DEK generations, which
/// seal and open its blobs, and its blob-id key.
pub(crate) struct OpenAccount {
    pub(crate) database: Arc<Database>,
    pub(crate) keyring: Mutex<Arc<Keyring>>,
    pub(crate) blob_id_key: Arc<MacKey>,
    /// The DEK generations whose retirement started: a blob sealed under
    /// one is no longer published. Changed only under the account blob
    /// writes lock, taken exclusively.
    pub(crate) retiring: Mutex<RetiringMarks>,
    /// Where the maintenance call's re-seal walk of its blobs stands.
    pub(crate) reseal: Arc<Mutex<blobs::ResealWalk>>,
}

/// The DEK generations of an account marked retiring, each with the
/// epoch of its mark: every new mark takes the next epoch, so a re-seal
/// walk that recorded the epoch it started at knows which generations
/// were marked, and stayed marked, for the whole walk.
#[derive(Debug, Default)]
pub(crate) struct RetiringMarks {
    /// The epoch of the latest mark.
    epoch: u64,
    marked: BTreeMap<KeyGeneration, u64>,
}

impl RetiringMarks {
    /// Whether `generation` is marked.
    pub(crate) fn contains(&self, generation: KeyGeneration) -> bool {
        self.marked.contains_key(&generation)
    }

    /// Marks `generation` under a new epoch; returns whether it was not
    /// marked yet.
    pub(crate) fn mark(&mut self, generation: KeyGeneration) -> bool {
        if self.contains(generation) {
            return false;
        }
        self.epoch += 1;
        self.marked.insert(generation, self.epoch);
        true
    }

    /// Unmarks `generation`; returns whether it was marked.
    pub(crate) fn unmark(&mut self, generation: KeyGeneration) -> bool {
        self.marked.remove(&generation).is_some()
    }

    /// The epoch of the latest mark.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether `generation` is marked under an epoch no later than
    /// `epoch`: it was marked then already and stayed marked since.
    pub(crate) fn marked_by(&self, generation: KeyGeneration, epoch: u64) -> bool {
        self.marked
            .get(&generation)
            .is_some_and(|&marked| marked <= epoch)
    }
}

impl OpenAccount {
    /// The account's live DEK generations, as they were when called.
    pub(crate) fn keyring(&self) -> Arc<Keyring> {
        Arc::clone(&lock(&self.keyring))
    }
}

/// What [`Store::close_idle_accounts`] did. Every account in either list
/// is no longer open.
#[derive(Debug, Default)]
pub struct ClosedAccounts {
    /// The accounts whose database closed cleanly.
    pub closed: Vec<AccountId>,
    /// The accounts whose database did not close cleanly, each with why.
    pub failed: Vec<(AccountId, StoreError)>,
}

impl OpenState {
    /// The lock of `account`, made on first use.
    pub(crate) fn account_lock(&self, account: AccountId) -> Arc<AccountLock<()>> {
        Arc::clone(lock(&self.account_locks).entry(account).or_default())
    }
}

/// How the freshness of an account database is checked at its open
/// (story 1.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FreshnessCheck {
    /// Refused below what `global.db` records about it, and when it holds
    /// a record above what `global.db` or `queue.db` hold now.
    Enforce,
    /// The same, except that a database whose op log is empty opens below
    /// the record (one without tables, or one a replay set up and stopped
    /// in before its first transaction): a replay rebuilds it, checks the
    /// head it reaches against the record before it clears its mark, and
    /// closes it again when it fails.
    AcceptEmpty,
    /// No check: an operator accepted the copy as it is
    /// ([`crate::Store::open_accepting`]), which gives it a new restore
    /// epoch.
    Accept,
}

/// Opens the database of `account`, unless it is open already, refusing a
/// stale copy as `check` says. The caller holds the account's lock.
pub(crate) fn open(
    on_pool: &OnPool,
    state: &OpenState,
    account: AccountId,
    check: FreshnessCheck,
    _held: &OwnedMutexGuard<()>,
) -> Result<Arc<Database>, StoreError> {
    if let Ok(database) = state.open_database(DatabaseName::Account(account)) {
        return Ok(database);
    }
    let owner = Some(account);
    let name = DatabaseName::Account(account);
    let (copies, recorded) = state.global.read(on_pool, |connection| {
        Ok((
            keyring::recorded_copies(connection, owner)?,
            freshness::record_about(connection, name)?,
        ))
    })?;
    let recorded = freshness::decode_record(state.global.path(), recorded)?;
    let (keyring, blob_id_key) = keyring::account_keys(copies, &state.master_keys, account)
        .map_err(|error| match error {
            StoreError::UnknownAccount { .. }
                if std::fs::metadata(state.data_directory.join(name.relative_path()))
                    .is_ok_and(|file| file.len() > 0) =>
            {
                StoreError::AccountUnknownToGlobal { database: name }
            }
            other => other,
        })?;
    let directory = state.data_directory.join(tree::ACCOUNTS);
    tree::ensure_directory(on_pool, &directory, state.user)?;
    tree::ensure_directory(on_pool, &directory.join(account.to_string()), state.user)?;
    let inspected = Database::inspect(
        on_pool,
        &state.data_directory,
        name,
        &keyring,
        &state.registry,
        state.user,
    )
    .map_err(|error| keyring_behind(name, error))?;
    if inspected.versions.is_none() {
        // Before the first commit in the database, which a power cut would
        // lose with a directory its parent does not hold durably. An earlier
        // process may have made the directories and died before this.
        tree::sync_directory(on_pool, &state.data_directory)?;
        tree::sync_directory(on_pool, &directory)?;
    }
    let checked = match check {
        FreshnessCheck::Enforce => true,
        FreshnessCheck::AcceptEmpty => inspected.freshness.progress.head > 0,
        FreshnessCheck::Accept => false,
    };
    if checked {
        freshness::refuse_stale_account(state, name, &inspected.freshness, recorded)?;
    }
    let database = Arc::new(Database::open(
        on_pool,
        inspected,
        &keyring,
        &state.registry,
        now(state.clock.as_ref()),
        &state.lock,
        &state.journal_failures,
    )?);
    database.freshness.note_recorded(recorded);
    lock(&state.accounts).insert(
        account,
        OpenAccount {
            database: Arc::clone(&database),
            keyring: Mutex::new(Arc::new(keyring)),
            blob_id_key: Arc::new(blob_id_key),
            retiring: Mutex::new(RetiringMarks::default()),
            reseal: Arc::new(Mutex::new(blobs::ResealWalk::default())),
        },
    );
    Ok(database)
}

/// `error`, from the inspection of the account database `name`, as
/// [`StoreError::KeyringBehind`] when a page names a generation the keyring
/// read from `global.db` lacks; any other error as it is.
fn keyring_behind(name: DatabaseName, error: StoreError) -> StoreError {
    match &error {
        StoreError::Vfs { source, .. } => match source.page_failure() {
            Some(PageFailure::UnknownGeneration { generation, .. }) => StoreError::KeyringBehind {
                database: name,
                generation,
            },
            _ => error,
        },
        _ => error,
    }
}

impl Store {
    /// The accounts whose database is open.
    pub fn open_accounts(&self) -> Result<Vec<AccountId>, StoreError> {
        Ok(lock(&self.state()?.accounts).keys().copied().collect())
    }

    /// The database of `account`, opened under its lock on first use. The
    /// keyring is read on a read connection of `global.db`, whose permit
    /// is taken here.
    pub(crate) async fn account_database(
        &self,
        account: AccountId,
    ) -> Result<Arc<Database>, StoreError> {
        self.account_database_counted(account, true).await
    }

    /// [`Store::account_database`], an open database counting as used only
    /// when `counts_as_use`; one it opens counts as used at its open.
    pub(crate) async fn account_database_counted(
        &self,
        account: AccountId,
        counts_as_use: bool,
    ) -> Result<Arc<Database>, StoreError> {
        self.account_database_checked(account, counts_as_use, FreshnessCheck::Enforce)
            .await
            .map(|(database, _)| database)
    }

    /// [`Store::account_database_counted`], its freshness checked at its
    /// open as `check` says, and whether this call opened it.
    pub(crate) async fn account_database_checked(
        &self,
        account: AccountId,
        counts_as_use: bool,
        check: FreshnessCheck,
    ) -> Result<(Arc<Database>, bool), StoreError> {
        let state = Arc::clone(self.state()?);
        let held = state.account_lock(account).lock_owned().await;
        if let Ok(database) =
            state.open_database_counted(DatabaseName::Account(account), counts_as_use)
        {
            return Ok((database, false));
        }
        let permit = Arc::clone(&state.global.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        self.pool
            .run(move |on_pool| {
                let opened = open(on_pool, &state, account, check, &held);
                drop(permit);
                opened.map(|database| (database, true))
            })
            .await
    }

    /// Takes `database`, the account's, out of the open accounts and closes
    /// its writer, so the next use opens it again with every check: a
    /// replay that opened it below its record and failed leaves nothing
    /// that serves it.
    pub(crate) async fn evict_account(&self, account: AccountId, database: &Arc<Database>) {
        let Ok(state) = self.state().map(Arc::clone) else {
            return;
        };
        let _held = state.account_lock(account).lock_owned().await;
        {
            let mut accounts = lock(&state.accounts);
            if accounts
                .get(&account)
                .is_some_and(|open| Arc::ptr_eq(&open.database, database))
            {
                accounts.remove(&account);
            }
        }
        database.queue.close(database.path());
    }

    /// The blob-id key of `account` (AD-9 Items), opening its database on
    /// first use.
    pub async fn blob_id_key(&self, account: AccountId) -> Result<Arc<MacKey>, StoreError> {
        self.account_database(account).await?;
        lock(&self.state()?.accounts)
            .get(&account)
            .map(|open| Arc::clone(&open.blob_id_key))
            .ok_or(StoreError::AccountNotOpen { account })
    }

    /// Waits until nothing holds the open database of `account` any more. The
    /// job that gave a caller its answer may still be on its way out, and
    /// [`Store::close_idle_accounts`] leaves the database open until it is.
    #[cfg(any(test, feature = "test-families"))]
    pub fn wait_released(&self, account: AccountId) {
        let state = self.state().expect("an open store");
        let released = (0..10_000).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            lock(&state.accounts).get(&account).is_none_or(|open| {
                Arc::strong_count(&open.database) == 1 && open.database.queue.idle()
            })
        });
        assert!(
            released,
            "something holds the database of account {account}"
        );
    }

    /// Closes every account database idle for [`ACCOUNT_IDLE_CLOSE`] or
    /// more, by the store's monotonic clock: nothing waiting in or running
    /// on its writer, no read, submission or rotation holding it.
    /// [`Store::maintain`] calls it. A database that fails to close
    /// cleanly is still closed, and reported with its account.
    pub async fn close_idle_accounts(&self) -> Result<ClosedAccounts, StoreError> {
        let at = now(self.state()?.clock.as_ref());
        self.close_unheld(move |_, database| database.idle_for(at) >= ACCOUNT_IDLE_CLOSE)
            .await
    }

    /// Closes the database of `account` now, unless something holds it or waits for its
    /// writer: whoever opened it for one look at many accounts gives its memory back so.
    /// The next use opens it again. One that is not open is left as it is.
    pub async fn close_account(&self, account: AccountId) -> Result<(), StoreError> {
        let closed = self.close_unheld(move |open, _| open == account).await?;
        let failed = closed.failed.into_iter().next();
        failed.map_or(Ok(()), |(_, error)| Err(error))
    }

    /// Closes every account database that `is_due` and that nothing holds.
    async fn close_unheld(
        &self,
        is_due: impl Fn(AccountId, &Database) -> bool + Send + 'static,
    ) -> Result<ClosedAccounts, StoreError> {
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                let idle: Vec<(AccountId, Arc<Database>, OwnedMutexGuard<()>)> = {
                    let mut accounts = lock(&state.accounts);
                    let candidates: Vec<AccountId> = accounts
                        .iter()
                        .filter(|(account, open)| {
                            Arc::strong_count(&open.database) == 1
                                && open.database.queue.idle()
                                && is_due(**account, &open.database)
                        })
                        .map(|(&account, _)| account)
                        .collect();
                    candidates
                        .into_iter()
                        .filter_map(|account| {
                            let held = state.account_lock(account).try_lock_owned().ok()?;
                            let open = accounts.remove(&account)?;
                            Some((account, open.database, held))
                        })
                        .collect()
                };
                let mut report = ClosedAccounts::default();
                for (account, database, held) in idle {
                    database.queue.close(database.path());
                    match database.close_cleanly(on_pool) {
                        Ok(()) => report.closed.push(account),
                        Err(error) => report.failed.push((account, error)),
                    }
                    drop(database);
                    drop(held);
                    // The lock goes with the database, unless a caller
                    // waits on it; callers clone it under the same lock.
                    let mut locks = lock(&state.account_locks);
                    if locks
                        .get(&account)
                        .is_some_and(|account_lock| Arc::strong_count(account_lock) == 1)
                    {
                        locks.remove(&account);
                    }
                }
                Ok(report)
            })
            .await
    }
}

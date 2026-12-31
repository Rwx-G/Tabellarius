//! The store's maintenance call (story 1.19): everything the store needs
//! done over time, in steps bounded by `types::limits`, run when the
//! server's tick calls [`Store::maintain`]. The store runs no timer of its
//! own.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tabellarius_crypto::KeyGeneration;
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::AlertSink;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    BLOB_RESEALS_PER_MAINTENANCE, INTENT_ROWS_PER_TRANSACTION, MAINTENANCE_INTENT_RUNS,
    MAINTENANCE_TRANSACTIONS_PER_DATABASE, PAGE_KEY_ROTATION_SEALS,
    RETENTION_ENTRIES_PER_TRANSACTION, RETIREMENT_RETRY_INTERVAL, SWEEP_PAGES_PER_STEP,
    SWEEP_STEPS_PER_MAINTENANCE, WALL_CLOCK_RECORD_INTERVAL,
};
use tabellarius_vfs::VfsError;

use crate::blobs::{self, CollectionSettings};
use crate::database::{Database, DatabaseName, lock, names_blobs};
use crate::error::StoreError;
use crate::intents::{IntentHome, IntentSweep};
#[cfg(not(any(test, feature = "test-families")))]
use crate::retention::AlertThresholds;
use crate::rotation::mark_all_retiring;
use crate::wall_clock::WallClockAnomaly;
use crate::{Batch, OpenState, Store, freshness};

/// A step of [`Store::maintain`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MaintenanceStep {
    /// Recording the store's wall time in `global.db` as its high-water
    /// mark, before any time-based deletion of the call. A reading the
    /// store refuses to record is not a failure of the step but a
    /// [`MaintenanceReport::wall_clock_anomaly`].
    WallClock,
    /// The journal group commits that are due.
    JournalCommit,
    /// Op log retention.
    OplogRetention,
    /// Pruning completed intents and applied intent records.
    IntentPruning,
    /// A blob collection pass.
    BlobCollection,
    /// A DEK rotation of a database whose newest page key reached the
    /// rotation threshold.
    Rotation,
    /// The re-seal sweep of a database's pages.
    Sweep,
    /// The re-seal walk of an account's blobs.
    BlobReseal,
    /// The retirement of a DEK generation the sweep and the walk moved
    /// everything off.
    Retirement,
    /// Running again the open intents of a home.
    IntentRetry,
    /// Closing the idle account databases.
    IdleAccountClose,
    /// Writing a record of a database's progress that is due (story 1.20):
    /// one a busy recorder left after a commit, or one it refused.
    FreshnessRecord,
}

/// A step that failed in one maintenance call; the other steps still ran.
#[derive(Debug)]
pub struct MaintenanceFailure {
    /// The step.
    pub step: MaintenanceStep,
    /// The database it failed on, for a step that runs per database.
    pub database: Option<DatabaseName>,
    /// Why.
    pub error: StoreError,
}

/// A retirement that waits for something the store does not control: a
/// keyed-hash row that has not expired, a queue blob not yet collected, a
/// checkpoint readers hold back, or a page or blob the sweep or the walk
/// has yet to reach. The next call tries again. It is no failure: the audit
/// log keeps each generation its entries name for as long as it keeps them.
#[derive(Debug)]
pub struct RetirementWaiting {
    /// The account whose DEK generation it is; `None` for the server DEK.
    pub account: Option<AccountId>,
    /// The generation.
    pub generation: KeyGeneration,
    /// What it waits for.
    pub reason: StoreError,
}

/// What one [`Store::maintain`] call did, step by step.
#[derive(Debug, Default)]
pub struct MaintenanceReport {
    /// Whether the call did nothing because another one was under way.
    pub skipped: bool,
    /// The wall-clock high-water mark `global.db` records after the call.
    pub wall_clock_high_water_unix_ms: Option<i64>,
    /// A clock reading further ahead of the mark than time can have
    /// passed, which the call did not record: every time-based deletion
    /// keeps using the recorded mark.
    pub wall_clock_anomaly: Option<WallClockAnomaly>,
    /// The op log entries retention deleted, every database together.
    pub oplog_truncated: u64,
    /// The intent rows and applied records pruned.
    pub intents_pruned: u64,
    /// The blob collection passes run.
    pub blob_collections: u64,
    /// The blob files and temporary files those passes deleted.
    pub blob_files_deleted: u64,
    /// The server DEK generations a rotation added.
    pub server_dek_rotations: Vec<KeyGeneration>,
    /// The account DEK generations a rotation added.
    pub account_dek_rotations: Vec<(AccountId, KeyGeneration)>,
    /// The database pages the sweep re-sealed under the newest generation.
    pub pages_resealed: u64,
    /// The account blobs the walk re-sealed under the newest generation.
    pub blobs_resealed: u64,
    /// The server DEK generations retired.
    pub retired_server_deks: Vec<KeyGeneration>,
    /// The account DEK generations retired.
    pub retired_account_deks: Vec<(AccountId, KeyGeneration)>,
    /// The retirements that wait.
    pub retirements_waiting: Vec<RetirementWaiting>,
    /// The open intents run again: those completed, and those left open
    /// with why (an intent past its run window is reported
    /// [`IntentFailure::Expired`](crate::IntentFailure::Expired) and not
    /// run).
    pub intents: IntentSweep,
    /// The account databases closed for being idle.
    pub accounts_closed: Vec<AccountId>,
    /// The records of a database's progress the recorder refused since the
    /// previous call, every open database together (story 1.20): each one
    /// widens the window a rollback goes unseen in until the next record.
    pub freshness_records_failed: u64,
    /// The steps that failed.
    pub failures: Vec<MaintenanceFailure>,
}

impl MaintenanceReport {
    /// Whether `step` failed on at least one database.
    pub fn failed(&self, step: MaintenanceStep) -> bool {
        self.failures.iter().any(|failure| failure.step == step)
    }

    fn fail(&mut self, step: MaintenanceStep, database: Option<DatabaseName>, error: StoreError) {
        self.failures.push(MaintenanceFailure {
            step,
            database,
            error,
        });
    }
}

/// The bounds and thresholds of a maintenance call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MaintenanceSettings {
    /// The seals of a newest page key that make its database rotate.
    pub(crate) rotation_seals: u64,
    /// The sweep steps per database.
    pub(crate) sweep_steps: usize,
    /// The pages of one sweep step.
    pub(crate) sweep_pages: u32,
    /// The account blobs the walk examines per account.
    pub(crate) blob_reseals: usize,
    /// The write transactions of retention, and of pruning, per database.
    pub(crate) transactions: usize,
    /// The op log entries of one retention transaction.
    pub(crate) retention_entries: usize,
    /// The rows of each intent table of one pruning transaction.
    pub(crate) intent_rows: usize,
    /// How long a retirement that did not succeed waits, by the monotonic
    /// clock, before the next try.
    pub(crate) retirement_retry: Duration,
    /// The open intents run again per home.
    pub(crate) intent_runs: usize,
    /// How the blob collection passes decide.
    pub(crate) collection: CollectionSettings,
}

impl MaintenanceSettings {
    /// The settings of `types::limits`, which [`Store::maintain`] uses.
    pub(crate) const DEFAULT: Self = Self {
        rotation_seals: PAGE_KEY_ROTATION_SEALS,
        sweep_steps: SWEEP_STEPS_PER_MAINTENANCE,
        sweep_pages: SWEEP_PAGES_PER_STEP,
        blob_reseals: BLOB_RESEALS_PER_MAINTENANCE,
        transactions: MAINTENANCE_TRANSACTIONS_PER_DATABASE,
        retention_entries: RETENTION_ENTRIES_PER_TRANSACTION,
        intent_rows: INTENT_ROWS_PER_TRANSACTION,
        retirement_retry: RETIREMENT_RETRY_INTERVAL,
        intent_runs: MAINTENANCE_INTENT_RUNS,
        collection: CollectionSettings::DEFAULT,
    };
}

/// Where the intent retries of the maintenance calls stand, per home: the
/// ordinal of the last intent run, so each call goes on past it and starts
/// over once none is left.
#[derive(Debug, Default)]
pub(crate) struct IntentCursors {
    global: i64,
    queue: i64,
}

impl IntentCursors {
    fn of(&mut self, home: IntentHome) -> &mut i64 {
        match home {
            IntentHome::Global => &mut self.global,
            IntentHome::Queue => &mut self.queue,
        }
    }
}

/// Whether a refused retirement waits for something that passes on its
/// own, rather than failed.
pub(crate) fn retirement_waits(error: &StoreError) -> bool {
    match error {
        StoreError::ServerDekNotRetirable { reason, .. }
        | StoreError::AccountDekNotRetirable { reason, .. } => reason.passes(),
        StoreError::ServerDekNamed { .. }
        | StoreError::CheckpointBusy { .. }
        | StoreError::Vfs {
            source: VfsError::CheckpointBusy,
            ..
        } => true,
        _ => false,
    }
}

/// Held while a maintenance call runs; a second call finds it taken.
struct Maintaining<'state>(&'state AtomicBool);

impl<'state> Maintaining<'state> {
    fn start(flag: &'state AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for Maintaining<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A retirement the maintenance call tries: the account, `None` for the
/// server DEK, and the generation.
type RetirementKey = (Option<AccountId>, KeyGeneration);

/// Whether the retirement `key` is due: never tried, or last tried
/// `interval` ago or more by the monotonic clock.
fn retirement_due(state: &OpenState, key: RetirementKey, interval: Duration) -> bool {
    let now = state.clock.monotonic();
    lock(&state.retirement_tries)
        .get(&key)
        .is_none_or(|&tried| now.saturating_sub(tried) >= interval)
}

/// Records how the try of the retirement `key` went.
fn retirement_tried(state: &OpenState, key: RetirementKey, retired: bool) {
    let mut tries = lock(&state.retirement_tries);
    if retired {
        tries.remove(&key);
    } else {
        tries.insert(key, state.clock.monotonic());
    }
}

/// A batch of the store itself, at its wall time.
fn system_batch(state: &OpenState) -> Batch {
    Batch::new(
        Actor::new(Principal::System),
        Origin::System,
        state.wall.now_unix_ms(),
    )
}

impl Store {
    /// Runs the store's maintenance once (story 1.19); the server's tick
    /// calls it, since the store runs no timer of its own. Each step does
    /// a bounded amount of work, set by `types::limits`, and leaves the
    /// rest to the next call; a step that fails is reported with its
    /// database in the [`MaintenanceReport`] and does not stop the others.
    /// Calls never overlap: one made while another is under way returns at
    /// once, its report only [`MaintenanceReport::skipped`]. In order:
    ///
    /// 1. The store's wall time is recorded in `global.db` as its
    ///    high-water mark, which only rises, when it is more than
    ///    [`WALL_CLOCK_RECORD_INTERVAL`] past the recorded one. Every
    ///    time-based deletion uses a time no later than the recorded mark,
    ///    so recording it late only delays deletions; and intents are dated
    ///    and measured by the later of the clock and the mark, so a clock
    ///    set back after running ahead never runs again a flow whose
    ///    applied records were pruned (see the crate documentation,
    ///    Cross-store flows). The mark follows the clock only as far as
    ///    time can have passed since the previous raise of this process,
    ///    by the monotonic clock, plus
    ///    [`WALL_CLOCK_STEP_TOLERANCE`](tabellarius_types::limits::WALL_CLOCK_STEP_TOLERANCE)
    ///    (at the first raise of a process,
    ///    [`WALL_CLOCK_FIRST_RAISE_MAX_JUMP`](tabellarius_types::limits::WALL_CLOCK_FIRST_RAISE_MAX_JUMP)
    ///    past the mark); a reading further ahead is not recorded and is
    ///    reported ([`MaintenanceReport::wall_clock_anomaly`]) until the
    ///    clock comes back, has kept its time for
    ///    [`WALL_CLOCK_JUMP_HELD`](tabellarius_types::limits::WALL_CLOCK_JUMP_HELD),
    ///    or the process restarts.
    /// 2. The journal group commits that are due
    ///    ([`Store::commit_due_journals`]).
    /// 3. On every open database: op log retention ([`Store::retain_oplog`],
    ///    with `alerts`), intent pruning ([`Store::prune_intents`]), each
    ///    in at most [`MAINTENANCE_TRANSACTIONS_PER_DATABASE`] transactions,
    ///    and on a database naming blobs one blob collection pass, unless
    ///    one ran less than
    ///    [`BLOB_COLLECTION_MIN_INTERVAL`](tabellarius_types::limits::BLOB_COLLECTION_MIN_INTERVAL)
    ///    ago by the monotonic clock.
    /// 4. Keys of `global.db` and `queue.db`: when the newest page key of
    ///    either reached [`PAGE_KEY_ROTATION_SEALS`], or a server DEK
    ///    rotation stopped part way, the server DEK rotates
    ///    ([`Store::rotate_server_dek`], the threshold checked again under
    ///    the rotation lock, so a crossing adds one generation at most);
    ///    then each runs [`SWEEP_STEPS_PER_MAINTENANCE`] steps of its
    ///    re-seal sweep, and once both passes reached the end of their
    ///    file, every older server DEK generation is retired
    ///    ([`Store::retire_server_dek`], without sweeping again: each
    ///    database checkpoints under its write connection, then counts its
    ///    pages on a read connection while writes go on).
    /// 5. Keys of every open account database: the account DEK rotates at
    ///    the same threshold ([`Store::rotate_account_dek`]), its sweep
    ///    runs the same way; once its pass is complete, the older
    ///    generations are marked retiring (a blob write sealed under one
    ///    then fails with [`StoreError::AccountBlobKeyRetired`]) and a walk
    ///    re-seals the account's blobs still under one, in place under the
    ///    same id, examining [`BLOB_RESEALS_PER_MAINTENANCE`] blobs per
    ///    call; once the walk is through, each older generation is retired
    ///    ([`Store::retire_account_dek`], the same way as the server's).
    ///    A retirement that did not succeed is tried again
    ///    [`RETIREMENT_RETRY_INTERVAL`] later at the earliest, by the
    ///    monotonic clock, since each try reads every page and blob header.
    /// 6. Up to [`MAINTENANCE_INTENT_RUNS`] open intents of each home run
    ///    again, oldest first from where the previous call stopped; one
    ///    past its run window is reported expired and not run.
    /// 7. The idle account databases close ([`Store::close_idle_accounts`]).
    ///
    /// None of these steps counts as a use of an account database, so
    /// maintenance never keeps one open. Only the intent retries open one:
    /// a follow-up opens its closed target account, since a flow must make
    /// progress, and that account then closes once idle like any other,
    /// the retries of the next calls not counting as uses. A closed
    /// account's rotation, sweep and retirement go on once it is open
    /// again. A retirement refused for something that passes on its own
    /// is reported as waiting ([`RetirementWaiting`]), not as a failure.
    /// Fails only when the store is closed.
    pub async fn maintain(&self, alerts: &dyn AlertSink) -> Result<MaintenanceReport, StoreError> {
        self.maintain_with(alerts, MaintenanceSettings::DEFAULT)
            .await
    }

    /// [`Store::maintain`] with a page key rotating once it made
    /// `rotation_seals` seals, and blob collection under `grace` and
    /// `min_interval` (which also spaces the passes, and the tries of a
    /// retirement), for the durability tests, which rotate, sweep, retire
    /// and collect between writes and kills.
    #[cfg(feature = "test-families")]
    pub async fn maintain_for_tests(
        &self,
        alerts: &dyn AlertSink,
        rotation_seals: u64,
        grace: std::time::Duration,
        min_interval: std::time::Duration,
    ) -> Result<MaintenanceReport, StoreError> {
        let settings = MaintenanceSettings {
            rotation_seals,
            collection: CollectionSettings {
                grace,
                min_interval,
                ..CollectionSettings::DEFAULT
            },
            retirement_retry: min_interval,
            ..MaintenanceSettings::DEFAULT
        };
        self.maintain_with(alerts, settings).await
    }

    /// [`Store::maintain`] under `settings`.
    pub(crate) async fn maintain_with(
        &self,
        alerts: &dyn AlertSink,
        settings: MaintenanceSettings,
    ) -> Result<MaintenanceReport, StoreError> {
        let state = Arc::clone(self.state()?);
        let Some(_maintaining) = Maintaining::start(&state.maintaining) else {
            return Ok(MaintenanceReport {
                skipped: true,
                ..MaintenanceReport::default()
            });
        };
        let mut report = MaintenanceReport::default();
        let job = Arc::clone(&state);
        match self
            .pool
            .run(move |on_pool| {
                job.wall
                    .raise_past(on_pool, &job.global, WALL_CLOCK_RECORD_INTERVAL)
            })
            .await
        {
            Ok(raised) => {
                report.wall_clock_high_water_unix_ms = Some(raised.mark);
                report.wall_clock_anomaly = raised.anomaly;
            }
            Err(error) => report.fail(
                MaintenanceStep::WallClock,
                Some(DatabaseName::Global),
                error,
            ),
        }
        match self.commit_due_journals().await {
            Ok(()) => {}
            Err(StoreError::JournalCommitsFailed { failed }) => {
                for (name, error) in failed {
                    report.fail(MaintenanceStep::JournalCommit, Some(name), error);
                }
            }
            Err(error) => report.fail(MaintenanceStep::JournalCommit, None, error),
        }
        let databases = state.mail_databases();
        for database in &databases {
            self.maintain_freshness(&state, database, &mut report).await;
        }
        for database in &databases {
            self.maintain_rows(&state, database, alerts, &settings, &mut report)
                .await;
        }
        self.maintain_sample(&state, alerts, &settings, &mut report)
            .await;
        self.maintain_server_keys(&state, &settings, &mut report)
            .await;
        for database in &databases {
            if let DatabaseName::Account(account) = database.name() {
                self.maintain_account_keys(&state, account, database, &settings, &mut report)
                    .await;
            }
        }
        drop(databases);
        self.retry_intents(&state, &settings, &mut report).await;
        match self.close_idle_accounts().await {
            Ok(closed) => {
                report.accounts_closed = closed.closed;
                for (account, error) in closed.failed {
                    report.fail(
                        MaintenanceStep::IdleAccountClose,
                        Some(DatabaseName::Account(account)),
                        error,
                    );
                }
            }
            Err(error) => report.fail(MaintenanceStep::IdleAccountClose, None, error),
        }
        Ok(report)
    }

    /// The steps of the sample of Shadow mode, when it is open. Nothing holds it
    /// during those of the others, which may take long: a mode that begins waits
    /// until nobody has the sample of the one before. The end of the mode waits for
    /// these.
    async fn maintain_sample(
        &self,
        state: &Arc<OpenState>,
        alerts: &dyn AlertSink,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) {
        if self.shadow_mark().is_none() {
            return;
        }
        // It may have ended since.
        let Ok((_in_use, open)) = self.use_shadow().await else {
            return;
        };
        self.maintain_freshness(state, &open.database, report).await;
        self.maintain_rows(state, &open.database, alerts, settings, report)
            .await;
    }

    /// Records how far `database` is, when that is due.
    async fn maintain_freshness(
        &self,
        state: &Arc<OpenState>,
        database: &Arc<Database>,
        report: &mut MaintenanceReport,
    ) {
        let job = Arc::clone(state);
        let subject = Arc::clone(database);
        let recorded = self
            .pool
            .run(move |on_pool| {
                freshness::record_progress(on_pool, &job, &subject, freshness::Recording::WhenDue)
            })
            .await;
        if let Err(error) = recorded {
            report.fail(
                MaintenanceStep::FreshnessRecord,
                Some(database.name()),
                error,
            );
        }
        report.freshness_records_failed += database.freshness.take_failed_records();
    }

    /// Retention, pruning and blob collection on `database`.
    async fn maintain_rows(
        &self,
        state: &OpenState,
        database: &Arc<Database>,
        alerts: &dyn AlertSink,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) {
        let name = database.name();
        #[cfg(any(test, feature = "test-families"))]
        let thresholds = *lock(&state.alert_thresholds);
        #[cfg(not(any(test, feature = "test-families")))]
        let thresholds = AlertThresholds::LIMITS;
        match self
            .retain_oplog_in(
                Arc::clone(database),
                alerts,
                thresholds,
                settings.retention_entries,
                settings.transactions,
            )
            .await
        {
            Ok(retained) => report.oplog_truncated += retained.truncated,
            Err(error) => report.fail(MaintenanceStep::OplogRetention, Some(name), error),
        }
        match self
            .prune_intents_in(
                Arc::clone(database),
                settings.transactions,
                settings.intent_rows,
            )
            .await
        {
            Ok(pruned) => report.intents_pruned += pruned,
            Err(error) => report.fail(MaintenanceStep::IntentPruning, Some(name), error),
        }
        if !names_blobs(name.kind()) {
            return;
        }
        let now = state.clock.monotonic();
        {
            let mut last = lock(&database.last_collection);
            if last.is_some_and(|last| now.saturating_sub(last) < settings.collection.min_interval)
            {
                return;
            }
            *last = Some(now);
        }
        report.blob_collections += 1;
        match self
            .collect_blobs_in(Arc::clone(database), settings.collection)
            .await
        {
            Ok(collected) => {
                report.blob_files_deleted += collected.deleted_blobs + collected.deleted_temporary;
            }
            Err(error) => report.fail(MaintenanceStep::BlobCollection, Some(name), error),
        }
    }

    /// Rotation, sweep and retirement of the server DEK.
    async fn maintain_server_keys(
        &self,
        state: &Arc<OpenState>,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) {
        let servers = [Arc::clone(&state.global), Arc::clone(&state.queue)];
        let newest = lock(&state.server_deks).newest_generation();
        let crossed = servers.iter().any(|database| {
            database
                .newest_seals()
                .is_some_and(|(_, seals)| seals >= settings.rotation_seals)
        });
        let unfinished = newest.is_some_and(|newest| {
            servers
                .iter()
                .any(|database| !database.has_generation(newest))
        });
        if crossed || unfinished {
            match self
                .rotate_server_dek_past(Some(settings.rotation_seals))
                .await
            {
                Ok(rotation) if rotation.added => {
                    report.server_dek_rotations.push(rotation.generation);
                }
                Ok(_) => {}
                Err(error) => {
                    report.fail(MaintenanceStep::Rotation, Some(DatabaseName::Global), error)
                }
            }
        }
        let mut swept = true;
        for database in &servers {
            swept &= self.sweep(Arc::clone(database), settings, report).await;
        }
        // A rotation still stopped part way leaves a database without the
        // newest generation, which no retirement can then leave alone.
        let rotated = lock(&state.server_deks)
            .newest_generation()
            .is_some_and(|newest| {
                servers
                    .iter()
                    .all(|database| database.has_generation(newest))
            });
        if !swept || !rotated {
            return;
        }
        let older: Vec<KeyGeneration> = {
            let server_deks = lock(&state.server_deks);
            let newest = server_deks.newest_generation();
            server_deks
                .generations()
                .filter(|&generation| Some(generation) != newest)
                .collect()
        };
        for generation in older {
            let key = (None, generation);
            if !retirement_due(state, key, settings.retirement_retry) {
                continue;
            }
            let retired = self.retire_server_generation(generation, true).await;
            retirement_tried(state, key, retired.is_ok());
            match retired {
                Ok(()) => report.retired_server_deks.push(generation),
                Err(reason) if retirement_waits(&reason) => {
                    report.retirements_waiting.push(RetirementWaiting {
                        account: None,
                        generation,
                        reason,
                    });
                }
                Err(error) => report.fail(
                    MaintenanceStep::Retirement,
                    Some(DatabaseName::Global),
                    error,
                ),
            }
        }
    }

    /// Runs the sweep steps of a call on `database`; returns whether its
    /// pass is complete.
    async fn sweep(
        &self,
        database: Arc<Database>,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) -> bool {
        let name = database.name();
        let (steps, pages) = (settings.sweep_steps, settings.sweep_pages);
        match self
            .pool
            .run(move |on_pool| database.sweep_pass(on_pool, steps, pages))
            .await
        {
            Ok(progress) => {
                report.pages_resealed += progress.rewritten;
                progress.complete
            }
            Err(error) => {
                report.fail(MaintenanceStep::Sweep, Some(name), error);
                false
            }
        }
    }

    /// Rotation, sweep, blob re-seal walk and retirement of the DEK of
    /// `account`, whose database is `database`.
    async fn maintain_account_keys(
        &self,
        state: &Arc<OpenState>,
        account: AccountId,
        database: &Arc<Database>,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) {
        let name = DatabaseName::Account(account);
        if database
            .newest_seals()
            .is_some_and(|(_, seals)| seals >= settings.rotation_seals)
        {
            match self
                .rotate_account_dek_past(
                    account,
                    Some(settings.rotation_seals),
                    system_batch(state),
                )
                .await
            {
                Ok(rotation) if rotation.added => {
                    report
                        .account_dek_rotations
                        .push((account, rotation.generation));
                }
                Ok(_) => {}
                Err(error) => report.fail(MaintenanceStep::Rotation, Some(name), error),
            }
        }
        if !self.sweep(Arc::clone(database), settings, report).await {
            return;
        }
        let Some(keyring) = lock(&state.accounts)
            .get(&account)
            .map(crate::accounts::OpenAccount::keyring)
        else {
            return;
        };
        let newest = keyring.newest_generation();
        let older: Vec<KeyGeneration> = keyring
            .generations()
            .filter(|&generation| Some(generation) != newest)
            .collect();
        if older.is_empty() {
            return;
        }
        let job = Arc::clone(state);
        let max_files = settings.blob_reseals;
        let retiring = older.clone();
        let walked = self
            .pool
            .run(move |on_pool| {
                let restart = mark_all_retiring(&job, account, &retiring);
                let Some((walk, epoch)) = lock(&job.accounts)
                    .get(&account)
                    .map(|open| (Arc::clone(&open.reseal), lock(&open.retiring).epoch()))
                else {
                    return Ok(blobs::Resealed::default());
                };
                let mut walk = lock(&walk);
                if restart {
                    walk.restart(epoch);
                }
                let root = blobs::account_blob_root(&job.data_directory, account);
                blobs::reseal_walk_step(
                    on_pool, &job, account, &root, &keyring, &mut walk, epoch, max_files,
                )
            })
            .await;
        let walked_since = match walked {
            Ok(walked) => {
                report.blobs_resealed += walked.resealed;
                if !walked.complete {
                    return;
                }
                walked.started_at
            }
            Err(error) => {
                report.fail(MaintenanceStep::BlobReseal, Some(name), error);
                return;
            }
        };
        for generation in older {
            let key = (Some(account), generation);
            if !retirement_due(state, key, settings.retirement_retry) {
                continue;
            }
            let retired = self
                .retire_account_generation(
                    account,
                    Arc::clone(database),
                    generation,
                    Some(walked_since),
                    system_batch(state),
                )
                .await;
            retirement_tried(state, key, retired.is_ok());
            match retired {
                Ok(()) => report.retired_account_deks.push((account, generation)),
                Err(reason) if retirement_waits(&reason) => {
                    report.retirements_waiting.push(RetirementWaiting {
                        account: Some(account),
                        generation,
                        reason,
                    });
                }
                Err(error) => report.fail(MaintenanceStep::Retirement, Some(name), error),
            }
        }
    }

    /// Runs again the next open intents of each home.
    async fn retry_intents(
        &self,
        state: &OpenState,
        settings: &MaintenanceSettings,
        report: &mut MaintenanceReport,
    ) {
        for home in IntentHome::ALL {
            let after = *lock(&state.intent_cursors).of(home);
            let mut ran = self
                .run_open_intents(home, after, settings.intent_runs, &mut report.intents)
                .await;
            if after > 0 && matches!(ran, Ok(None)) {
                // Past the last open intent: start over from the oldest.
                ran = self
                    .run_open_intents(home, 0, settings.intent_runs, &mut report.intents)
                    .await;
            }
            match ran {
                Ok(last) => *lock(&state.intent_cursors).of(home) = last.unwrap_or(0),
                Err(error) => {
                    report.fail(MaintenanceStep::IntentRetry, Some(home.database()), error);
                }
            }
        }
    }
}

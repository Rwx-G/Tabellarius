//! Pause points for the tests (story 1.19): a test arms a point, the store
//! stops there on the blocking pool when a job reaches it, and the test
//! runs whatever it wants to interleave before releasing it. A test can
//! also stop a writer, make the disk fail at a commit, lower the alert
//! thresholds or change rows behind the ops' back. The module exists only
//! with the `test-families` feature (and in the crate's own tests), so no
//! pause point is compiled into a production build.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_types::id::{AccountId, QueueBlobId};
#[cfg(feature = "test-families")]
use tabellarius_vfs::faults::WalSync;

use crate::database::lock;
use crate::retention::AlertThresholds;
use crate::{DatabaseName, Store, StoreError, writer};

/// Where a job of the store can be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PausePoint {
    /// A queue blob write whose blob is sealed and synced, before it
    /// checks that the server DEK generation it sealed under is still live
    /// and publishes the blob.
    QueueBlobSealed,
    /// An account blob write whose blob is sealed and synced, before it
    /// checks that the account DEK generation it sealed under is still
    /// live and publishes the blob.
    AccountBlobSealed,
    /// An account blob the maintenance call's walk re-sealed under the
    /// newest generation and synced, before it checks that the generation
    /// is still writable and publishes the blob.
    AccountBlobResealed,
    /// An account blob the walk re-sealed and found still stored, holding
    /// the publishing lock of its directory, before it renames over it.
    AccountBlobResealChecked,
    /// A collection pass that listed the blobs, before it waits for a read
    /// connection to learn which ones the rows name.
    BlobsListed,
    /// A DEK retirement of a database whose checkpoint is done, its write
    /// connection released, before it counts the pages of the file.
    RetirementCounting,
    /// A submission a writer took from its queue, before it begins the
    /// transaction.
    WriterCommit,
    /// The same, of the writer of an account database only.
    AccountWriterCommit,
    /// The end of Shadow mode, its key destroyed, before it removes a file.
    ShadowKeyDestroyed,
    /// A write to the Shadow database, before it begins the transaction.
    ShadowWrite,
}

/// A part of the disk that can be made not to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hanging {
    /// The blobs of an account: a write stops where it syncs its file.
    AccountBlobs(AccountId),
    /// One queue blob: a read stops before its first byte.
    QueueBlob(QueueBlobId),
    /// The files of the spool: a read stops at each chunk.
    Spool,
    /// The files of the spool that were read to their end: the next read stops
    /// before its first byte.
    SpoolReadAgain,
}

/// What hangs, with the jobs stopped there. Unlike an armed [`PausePoint`],
/// it stops every job that comes, as a disk that does not answer does.
#[derive(Debug, Default)]
pub(crate) struct Hangs {
    stopped: Mutex<BTreeMap<Hanging, usize>>,
    ended: Condvar,
}

impl Hangs {
    /// Stops the calling job while `part` hangs.
    pub(crate) fn hang_here(&self, part: Hanging) {
        let mut stopped = lock(&self.stopped);
        if let Some(jobs) = stopped.get_mut(&part) {
            *jobs += 1;
        }
        while stopped.contains_key(&part) {
            stopped = self
                .ended
                .wait(stopped)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Where an armed point stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pause {
    /// Armed: the next job reaching the point stops there.
    Armed,
    /// A job stopped there and waits for the release.
    Reached,
}

/// Armed pause points by key, and the condition the jobs stopped there and
/// the tests waiting for them wait on.
#[derive(Debug)]
pub(crate) struct Pauses<K> {
    points: Mutex<BTreeMap<K, Pause>>,
    changed: Condvar,
}

impl<K> Default for Pauses<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> Pauses<K> {
    const fn new() -> Self {
        Self {
            points: Mutex::new(BTreeMap::new()),
            changed: Condvar::new(),
        }
    }
}

impl<K: Ord + Clone> Pauses<K> {
    /// Stops the calling job at `key` until the test releases it, when the
    /// point is armed; returns at once otherwise. The point is disarmed on
    /// the way out, so only one job stops there per arming.
    pub(crate) fn pause_here(&self, key: K) {
        let mut points = lock(&self.points);
        if points.get(&key) != Some(&Pause::Armed) {
            return;
        }
        points.insert(key.clone(), Pause::Reached);
        self.changed.notify_all();
        while points.get(&key) == Some(&Pause::Reached) {
            points = self
                .changed
                .wait(points)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn arm(&self, key: K) {
        lock(&self.points).insert(key, Pause::Armed);
    }

    fn wait_paused(&self, key: &K, timeout: Duration) -> bool {
        let (points, waited) = self
            .changed
            .wait_timeout_while(lock(&self.points), timeout, |points| {
                points.get(key) != Some(&Pause::Reached)
            })
            .unwrap_or_else(PoisonError::into_inner);
        drop(points);
        !waited.timed_out()
    }

    fn release(&self, key: &K) {
        lock(&self.points).remove(key);
        self.changed.notify_all();
    }

    #[cfg(test)]
    fn armed(&self, key: &K) -> bool {
        lock(&self.points).contains_key(key)
    }
}

/// The pause points of an open store.
pub(crate) type Seams = Pauses<PausePoint>;

impl Store {
    /// Arms `point`: the next job of this store reaching it stops there
    /// until [`Store::release_pause`]. For the tests only.
    pub fn arm_pause(&self, point: PausePoint) -> Result<(), StoreError> {
        self.state()?.seams.arm(point);
        Ok(())
    }

    /// Waits, blocking the calling thread, until a job stopped at `point`
    /// or `timeout` passed; returns whether one stopped. The caller must
    /// not be the only thread driving the job's future: the job itself
    /// runs on the store's blocking pool, so a test may wait here inside
    /// the future it later drives to completion.
    pub fn wait_paused(&self, point: PausePoint, timeout: Duration) -> Result<bool, StoreError> {
        Ok(self.state()?.seams.wait_paused(&point, timeout))
    }

    /// Lets the job stopped at `point` go on, or disarms the point when no
    /// job reached it.
    pub fn release_pause(&self, point: PausePoint) -> Result<(), StoreError> {
        self.state()?.seams.release(&point);
        Ok(())
    }

    /// Makes `part` not answer until [`Store::answer`]. For the tests only.
    pub fn hang(&self, part: Hanging) -> Result<(), StoreError> {
        let hangs = &self.state()?.hangs;
        lock(&hangs.stopped).entry(part).or_default();
        Ok(())
    }

    /// How many jobs, each on a thread of the blocking pool, are stopped
    /// where `part` hangs.
    pub fn stopped(&self, part: Hanging) -> Result<usize, StoreError> {
        let stopped = lock(&self.state()?.hangs.stopped);
        Ok(stopped.get(&part).copied().unwrap_or_default())
    }

    /// Makes `part` answer again: the jobs stopped there go on.
    pub fn answer(&self, part: Hanging) -> Result<(), StoreError> {
        let hangs = &self.state()?.hangs;
        lock(&hangs.stopped).remove(&part);
        hangs.ended.notify_all();
        Ok(())
    }

    /// Makes the maintenance calls of this store raise their alerts past
    /// `entries` op log entries: the limits take too long to reach. For the
    /// tests only.
    pub fn alert_past(&self, entries: u64) -> Result<(), StoreError> {
        *lock(&self.state()?.alert_thresholds) = AlertThresholds {
            growth: entries,
            lag: entries,
        };
        Ok(())
    }

    /// Stops the writer of the open database `name` for good with `reason`,
    /// as a rollback that fails does. For the tests only.
    pub fn stop_writer(&self, name: DatabaseName, reason: &str) -> Result<(), StoreError> {
        let state = self.state()?;
        let database = state.open_database_counted(name, false)?;
        writer::writer_died(state, &database, reason.to_owned());
        Ok(())
    }

    /// Makes the next `sync` of the WAL of the open database `name` fail, as
    /// a disk that does. For the tests only.
    #[cfg(feature = "test-families")]
    pub fn fail_wal_sync(&self, name: DatabaseName, sync: WalSync) -> Result<(), StoreError> {
        let state = self.state()?;
        let database = state.open_database_counted(name, false)?;
        // SQLite follows the symbolic links of a path.
        let path = database.path();
        let path = path.canonicalize().map_err(|source| StoreError::Io {
            action: "resolve",
            path: path.to_owned(),
            source,
        })?;
        let mut wal = path.into_os_string();
        wal.push("-wal");
        tabellarius_vfs::faults::fail_sync(Path::new(&wal), sync);
        Ok(())
    }

    /// Runs the statements `sql` in the open database `name` under none of
    /// the rules an op obeys, as someone holding the data directory and its
    /// keys could. For the tests only.
    pub async fn tamper(
        &self,
        name: DatabaseName,
        sql: impl Into<String>,
    ) -> Result<(), StoreError> {
        let database = self.state()?.open_database_counted(name, false)?;
        let sql = sql.into();
        self.pool
            .run(move |on_pool| {
                database.write(on_pool, |transaction| {
                    transaction
                        .execute_batch(&sql)
                        .map_err(StoreError::sql(database.path()))
                })
            })
            .await
    }
}

/// The armed pauses of [`Store::open`] between its two inspections of the
/// data directory (story 1.20), by the path the open is given: there is no
/// store yet to arm them on.
static OPENING: Pauses<PathBuf> = Pauses::new();

/// Stops the open of `data_directory`, holding the lock and before it
/// inspects the directory again, until the test releases it, when a pause
/// is armed for it; returns at once otherwise. Disarmed on the way out.
pub(crate) fn pause_between_inspections(data_directory: &Path) {
    OPENING.pause_here(data_directory.to_path_buf());
}

/// A pause armed for the next open of a data directory: dropped, it
/// releases the open stopped there or disarms the pause, so a test that
/// fails before its release leaks no pause into another.
pub struct OpenPause {
    data_directory: PathBuf,
}

impl OpenPause {
    /// Arms a pause of the next [`Store::open`] of `data_directory`, once
    /// it holds the lock and before it inspects the directory again.
    pub fn arm(data_directory: &Path) -> Self {
        OPENING.arm(data_directory.to_path_buf());
        Self {
            data_directory: data_directory.to_path_buf(),
        }
    }

    /// Waits, blocking the calling thread, until the open stopped at the
    /// pause or `timeout` passed; returns whether it stopped.
    pub fn wait(&self, timeout: Duration) -> bool {
        OPENING.wait_paused(&self.data_directory, timeout)
    }

    /// Whether a pause is armed or reached for `data_directory`.
    #[cfg(test)]
    pub(crate) fn armed(data_directory: &Path) -> bool {
        OPENING.armed(&data_directory.to_path_buf())
    }
}

impl Drop for OpenPause {
    fn drop(&mut self) {
        OPENING.release(&self.data_directory);
    }
}

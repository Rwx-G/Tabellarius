//! Stale copies (story 1.20, AD-5, AD-9 Pages): `vfs` authenticates every
//! page but not its freshness, so an older copy of a database put back in
//! its place opens. Each database's progress, its op log head (the
//! `oplog`'s `AUTOINCREMENT` high-water mark) and its restore epoch, is
//! recorded in another database, and a database below what another one
//! records about it is refused at open ([`StoreError::StaleCopy`]).
//!
//! - `global.db` records `queue.db` and every account database, and
//!   `queue.db` records `global.db`: the recorder writes a record in a
//!   transaction of its own once the subject's head is
//!   [`FRESHNESS_RECORD_POSITIONS`] past its latest record, right after
//!   the subject's commit that moved it there and before that commit is
//!   acknowledged. No transaction spans the two databases: the record is
//!   written only once the subject's commit is durable, so a crash leaves
//!   it at or below the subject's head, never above.
//! - An account database also records `global.db` and `queue.db`, in the
//!   transaction of one of its own commits, once their heads moved that
//!   far past what it holds: the reverse check, which sees `global.db`
//!   and `queue.db` put back together.
//!
//! The sample of Shadow mode takes no part: no op moves its head, so nothing
//! records it.
//!
//! The head is the op log's: replay rebuilds it exactly (positions, gaps
//! and raises included), and every op-logged change moves it in its own
//! transaction. A commit that logs no op (journal rows, blob collection
//! marks, seal reservations, the wall-clock mark, these records) does not
//! move it, so a rollback undoing only such commits is not seen.
//!
//! A record also carries the restore epoch of its subject
//! (`store_restore_epoch`, 0 until a restore sets it). The restore story
//! (12.6) starts a new epoch, higher than any a database of the directory
//! records, and writes it into every database it restores: a record of an
//! older epoch is then ignored, and replaced at the subject's next record;
//! a database at an older epoch than a record about it is a copy from
//! before the restore and is refused.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use rusqlite::{Connection, OptionalExtension, Transaction};
use tabellarius_types::limits::FRESHNESS_RECORD_POSITIONS;

use crate::OpenState;
use crate::database::{Database, DatabaseName, lock};
use crate::error::StoreError;
use crate::pool::OnPool;
use crate::registry::OPLOG_TABLE;
use crate::writer::{high_water_of, to_sql_integer, writer_died};

/// The bookkeeping table of the records a database holds about the
/// progress of others.
pub(crate) const FRESHNESS_TABLE: &str = "store_freshness";
/// The bookkeeping table of a database's restore epoch.
pub(crate) const RESTORE_EPOCH_TABLE: &str = "store_restore_epoch";

pub(crate) const CREATE_FRESHNESS: &str = "
    CREATE TABLE IF NOT EXISTS store_freshness (
        subject TEXT PRIMARY KEY,
        epoch INTEGER NOT NULL CHECK (epoch >= 0),
        position INTEGER NOT NULL CHECK (position >= 0)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_restore_epoch (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0),
        epoch INTEGER NOT NULL CHECK (epoch >= 0)
    ) STRICT;
";

/// What one database records about another's progress. Records compare
/// by epoch, then position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Record {
    pub(crate) epoch: u64,
    pub(crate) position: u64,
}

/// A database's own progress: its restore epoch and its op log head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    pub(crate) epoch: u64,
    pub(crate) head: u64,
}

impl Progress {
    /// The record of this progress.
    fn record(self) -> Record {
        Record {
            epoch: self.epoch,
            position: self.head,
        }
    }

    /// Whether `record` shows this progress older than what was recorded:
    /// a record of an older epoch predates a restore and says nothing.
    fn is_behind(self, record: Record) -> bool {
        match record.epoch.cmp(&self.epoch) {
            Ordering::Less => false,
            Ordering::Equal => self.head < record.position,
            Ordering::Greater => true,
        }
    }

    /// Whether a new record of this progress is due over `recorded`, the
    /// latest record written. Never over a record of a later epoch: records
    /// never move back, so writing one would change nothing, at the cost of
    /// a recorder write on every commit.
    fn due_over(self, recorded: Option<Record>) -> bool {
        match recorded.map(|recorded| (recorded.epoch.cmp(&self.epoch), recorded)) {
            Some((Ordering::Equal, recorded)) => {
                self.head >= recorded.position.saturating_add(FRESHNESS_RECORD_POSITIONS)
            }
            Some((Ordering::Less, _)) => true,
            Some((Ordering::Greater, _)) => false,
            None => self.head >= FRESHNESS_RECORD_POSITIONS,
        }
    }
}

/// What the inspection of a database read: its progress and the records
/// it holds, by subject key.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub(crate) progress: Progress,
    pub(crate) records: BTreeMap<String, Record>,
}

impl Found {
    /// What a database without tables holds.
    pub(crate) fn empty() -> Self {
        Self {
            progress: Progress { epoch: 0, head: 0 },
            records: BTreeMap::new(),
        }
    }

    /// The record it holds about `subject`.
    pub(crate) fn about(&self, subject: DatabaseName) -> Option<Record> {
        self.records.get(&subject_key(subject)).copied()
    }
}

/// The key of `subject` in [`FRESHNESS_TABLE`]: its database scope, as
/// the consumer watermarks name a source.
fn subject_key(subject: DatabaseName) -> String {
    subject.scope()
}

fn table_exists(connection: &Connection, table: &str) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )
}

/// Reads the progress of `connection`'s database and the records it
/// holds about `global.db` and `queue.db`, the only ones an open checks
/// (`global.db`'s records of every account are read one at a time, at
/// each account's open); a table it lacks (a database set up before story
/// 1.20) reads as empty.
pub(crate) fn read(connection: &Connection, path: &Path) -> Result<Found, StoreError> {
    let (head, stored_epoch, rows) = read_rows(connection).map_err(StoreError::sql(path))?;
    let epoch = decode_epoch(path, stored_epoch)?;
    let mut records = BTreeMap::new();
    for (subject, epoch, position) in rows {
        if let Some(record) = decode_record(path, Some((epoch, position)))? {
            records.insert(subject, record);
        }
    }
    Ok(Found {
        progress: Progress { epoch, head },
        records,
    })
}

/// The op log head, the stored restore epoch and the freshness rows of
/// `connection`'s database, each empty when its table is missing.
#[expect(
    clippy::type_complexity,
    reason = "the raw rows, checked by the one caller"
)]
fn read_rows(
    connection: &Connection,
) -> rusqlite::Result<(u64, Option<i64>, Vec<(String, i64, i64)>)> {
    let head = if table_exists(connection, OPLOG_TABLE)? {
        high_water_of(connection)?
    } else {
        0
    };
    let epoch = if table_exists(connection, RESTORE_EPOCH_TABLE)? {
        connection
            .query_row(
                "SELECT epoch FROM store_restore_epoch WHERE singleton = 0",
                [],
                |row| row.get(0),
            )
            .optional()?
    } else {
        None
    };
    let rows = if table_exists(connection, FRESHNESS_TABLE)? {
        let [global, queue] = DatabaseName::SERVER.map(subject_key);
        connection
            .prepare(
                "SELECT subject, epoch, position FROM store_freshness
                 WHERE subject IN (?1, ?2)",
            )?
            .query_map([global, queue], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?
    } else {
        Vec::new()
    };
    Ok((head, epoch, rows))
}

/// A freshness row of `table` in the database at `path` holding `value`,
/// out of range for `what`: every such row is reported the same way.
fn invalid_row(path: &Path, table: &str, what: &str, value: i64) -> StoreError {
    StoreError::Bookkeeping {
        database: path.to_path_buf(),
        reason: format!("{table} holds {what} {value}, out of range"),
    }
}

/// The restore epoch stored in the database at `path`, 0 without a row.
fn decode_epoch(path: &Path, stored: Option<i64>) -> Result<u64, StoreError> {
    stored.map_or(Ok(0), |epoch| {
        u64::try_from(epoch)
            .map_err(|_| invalid_row(path, RESTORE_EPOCH_TABLE, "a restore epoch", epoch))
    })
}

/// A record stored in the database at `path` as `(epoch, position)`.
pub(crate) fn decode_record(
    path: &Path,
    stored: Option<(i64, i64)>,
) -> Result<Option<Record>, StoreError> {
    stored
        .map(|(epoch, position)| {
            Ok(Record {
                epoch: u64::try_from(epoch)
                    .map_err(|_| invalid_row(path, FRESHNESS_TABLE, "an epoch", epoch))?,
                position: u64::try_from(position)
                    .map_err(|_| invalid_row(path, FRESHNESS_TABLE, "a position", position))?,
            })
        })
        .transpose()
}

/// The restore epoch of the database at `path`, set up already, on
/// `connection`.
pub(crate) fn read_epoch(connection: &Connection, path: &Path) -> Result<u64, StoreError> {
    let stored: Option<i64> = connection
        .query_row(
            "SELECT epoch FROM store_restore_epoch WHERE singleton = 0",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::sql(path))?;
    decode_epoch(path, stored)
}

/// The record `connection`'s database holds about `subject`, as stored
/// ([`decode_record`] reads it).
pub(crate) fn record_about(
    connection: &Connection,
    subject: DatabaseName,
) -> rusqlite::Result<Option<(i64, i64)>> {
    connection
        .query_row(
            "SELECT epoch, position FROM store_freshness WHERE subject = ?1",
            [subject_key(subject)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
}

/// Writes `records` in `transaction`, each raising the row of its subject
/// and never lowering it.
pub(crate) fn write_records(
    transaction: &Transaction<'_>,
    records: &[(DatabaseName, Record)],
) -> rusqlite::Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let mut upsert = transaction.prepare(
        "INSERT INTO store_freshness (subject, epoch, position) VALUES (?1, ?2, ?3)
         ON CONFLICT (subject) DO UPDATE
         SET epoch = excluded.epoch, position = excluded.position
         WHERE (excluded.epoch, excluded.position)
             > (store_freshness.epoch, store_freshness.position)",
    )?;
    for (subject, record) in records {
        upsert.execute((
            subject_key(*subject),
            to_sql_integer(record.epoch)?,
            to_sql_integer(record.position)?,
        ))?;
    }
    Ok(())
}

/// Refuses `subject`, at `progress`, when `record`, which `recorded_in`
/// holds about it, shows it older.
pub(crate) fn refuse_if_stale(
    subject: DatabaseName,
    progress: Progress,
    record: Option<Record>,
    recorded_in: DatabaseName,
) -> Result<(), StoreError> {
    match record {
        Some(record) if progress.head == 0 && progress.is_behind(record) => {
            Err(StoreError::EmptyBelowRecord {
                database: subject,
                recorded: record.position,
                recorded_epoch: record.epoch,
                recorded_in,
            })
        }
        Some(record) if progress.is_behind(record) => Err(StoreError::StaleCopy {
            database: subject,
            head: progress.head,
            epoch: progress.epoch,
            recorded: record.position,
            recorded_epoch: record.epoch,
            recorded_in,
        }),
        _ => Ok(()),
    }
}

/// The database that records `subject`'s progress.
pub(crate) fn recorder(subject: DatabaseName) -> DatabaseName {
    match subject {
        DatabaseName::Global => DatabaseName::Queue,
        DatabaseName::Queue | DatabaseName::Account(_) | DatabaseName::Shadow => {
            DatabaseName::Global
        }
    }
}

/// The progress of an open database, and the records of it and by it as
/// last read or written.
#[derive(Debug)]
pub(crate) struct Freshness {
    /// The restore epoch, read at open and again when a replay ends (the
    /// restore story writes it in the replay's first transaction).
    epoch: AtomicU64,
    /// The op log head, set after each commit that moved it.
    head: AtomicU64,
    /// The latest record its recorder holds about it.
    recorded: Mutex<Option<Record>>,
    /// For an account database, the records it holds about the server
    /// databases.
    held: Mutex<BTreeMap<DatabaseName, Record>>,
    /// The records of its progress its recorder refused since
    /// [`Freshness::take_failed_records`] last ran.
    failed_records: AtomicU64,
}

impl Freshness {
    /// The state of `name` as its inspection `found` it; what its recorder
    /// holds about it is set once read ([`Freshness::note_recorded`]).
    pub(crate) fn new(name: DatabaseName, found: &Found) -> Self {
        let held = match name {
            DatabaseName::Account(_) => DatabaseName::SERVER
                .into_iter()
                .filter_map(|server| found.about(server).map(|record| (server, record)))
                .collect(),
            DatabaseName::Global | DatabaseName::Queue | DatabaseName::Shadow => BTreeMap::new(),
        };
        Self {
            epoch: AtomicU64::new(found.progress.epoch),
            head: AtomicU64::new(found.progress.head),
            recorded: Mutex::new(None),
            held: Mutex::new(held),
            failed_records: AtomicU64::new(0),
        }
    }

    /// Its progress now.
    pub(crate) fn progress(&self) -> Progress {
        Progress {
            epoch: self.epoch.load(AtomicOrdering::Acquire),
            head: self.head.load(AtomicOrdering::Acquire),
        }
    }

    /// Notes the restore epoch read from the database.
    pub(crate) fn set_epoch(&self, epoch: u64) {
        self.epoch.store(epoch, AtomicOrdering::Release);
    }

    /// Notes the head a durable commit left.
    pub(crate) fn advance(&self, head: u64) {
        self.head.fetch_max(head, AtomicOrdering::AcqRel);
    }

    /// Notes that its recorder holds `record` about it.
    pub(crate) fn note_recorded(&self, record: Option<Record>) {
        let mut recorded = lock(&self.recorded);
        if record > *recorded {
            *recorded = record;
        }
    }

    /// The latest record its recorder holds about it.
    pub(crate) fn recorded(&self) -> Option<Record> {
        *lock(&self.recorded)
    }

    /// The records of its progress its recorder refused since the last
    /// call, which [`crate::Store::maintain`] reports.
    pub(crate) fn take_failed_records(&self) -> u64 {
        self.failed_records.swap(0, AtomicOrdering::AcqRel)
    }
}

/// The open server database `name`, or the one that records any other.
fn server(state: &OpenState, name: DatabaseName) -> &Database {
    match name {
        DatabaseName::Global | DatabaseName::Account(_) | DatabaseName::Shadow => &state.global,
        DatabaseName::Queue => &state.queue,
    }
}

/// Refuses `global.db` or `queue.db` when what the other records about it
/// shows it older, before either opens; one in `accepted` is not checked.
pub(crate) fn refuse_stale_servers(
    global: &Found,
    queue: &Found,
    accepted: &[DatabaseName],
) -> Result<(), StoreError> {
    for (subject, found, recorded_in) in [
        (DatabaseName::Global, global, queue),
        (DatabaseName::Queue, queue, global),
    ] {
        if !accepted.contains(&subject) {
            refuse_if_stale(
                subject,
                found.progress,
                recorded_in.about(subject),
                recorder(subject),
            )?;
        }
    }
    Ok(())
}

/// What accepting a copy did ([`crate::Store::open_accepting`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptedCopy {
    /// The database accepted.
    pub database: DatabaseName,
    /// Its op log head, as accepted.
    pub head: u64,
    /// The restore epoch it had.
    pub previous_epoch: u64,
    /// The position and restore epoch its recorder held about it, if any:
    /// what is given up when the head is below it.
    pub recorded: Option<(u64, u64)>,
    /// The new restore epoch it carries, which its recorder now records.
    pub epoch: u64,
}

/// Gives `database`, open, a restore epoch above its own and above what
/// its recorder holds about it, then records its progress at that epoch:
/// a record from before no longer refuses it, and an older copy of it is
/// refused from now on.
pub(crate) fn accept(
    on_pool: &OnPool,
    state: &OpenState,
    database: &Database,
) -> Result<AcceptedCopy, StoreError> {
    let progress = database.freshness.progress();
    let recorded = database.freshness.recorded();
    let epoch = progress
        .epoch
        .max(recorded.map_or(0, |record| record.epoch))
        .checked_add(1)
        .ok_or_else(|| StoreError::Bookkeeping {
            database: database.path().to_path_buf(),
            reason: format!(
                "{RESTORE_EPOCH_TABLE} has no epoch left above {}",
                progress.epoch
            ),
        })?;
    database.write(on_pool, |transaction| {
        write_restore_epoch(transaction, epoch).map_err(StoreError::sql(database.path()))
    })?;
    database.freshness.set_epoch(epoch);
    record_progress(on_pool, state, database, Recording::Now)?;
    Ok(AcceptedCopy {
        database: database.name(),
        head: progress.head,
        previous_epoch: progress.epoch,
        recorded: recorded.map(|record| (record.position, record.epoch)),
        epoch,
    })
}

/// Refuses the account database `name`, as its inspection `found` it,
/// when `recorded`, what `global.db` holds about it, shows it older; and
/// refuses `global.db` or `queue.db` when a record it holds about them is
/// above what they hold now. A server database found stale that way is a
/// copy put back while the store runs on it: its writes stop, reported
/// through [`crate::Store::stopped_writer`] as a writer's death is, not
/// only to the caller of this one account's open.
pub(crate) fn refuse_stale_account(
    state: &OpenState,
    name: DatabaseName,
    found: &Found,
    recorded: Option<Record>,
) -> Result<(), StoreError> {
    refuse_if_stale(name, found.progress, recorded, recorder(name))?;
    for peer in DatabaseName::SERVER {
        let database = server(state, peer);
        let refused = refuse_if_stale(peer, database.freshness.progress(), found.about(peer), name);
        if let Err(error) = refused {
            writer_died(state, database, error.to_string());
            return Err(error);
        }
    }
    Ok(())
}

/// The records of the server databases' progress due in the next commit
/// of `database`: none unless it is an account database and a server
/// database's head moved [`FRESHNESS_RECORD_POSITIONS`] past what it
/// holds.
pub(crate) fn due_in_commit(state: &OpenState, database: &Database) -> Vec<(DatabaseName, Record)> {
    if !matches!(database.name(), DatabaseName::Account(_)) {
        return Vec::new();
    }
    let held = lock(&database.freshness.held);
    DatabaseName::SERVER
        .into_iter()
        .filter_map(|peer| {
            let progress = server(state, peer).freshness.progress();
            progress
                .due_over(held.get(&peer).copied())
                .then(|| (peer, progress.record()))
        })
        .collect()
}

/// Notes that `database` committed `records` about the server databases.
pub(crate) fn committed(database: &Database, records: &[(DatabaseName, Record)]) {
    let mut held = lock(&database.freshness.held);
    for &(peer, record) in records {
        let entry = held.entry(peer).or_insert(record);
        *entry = (*entry).max(record);
    }
}

/// When the record is written: due or not, and waiting for the recorder's
/// write connection or not.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recording {
    /// After a commit of the subject: only when due, and never waiting for
    /// the recorder's writer, so an acknowledgement does not wait on
    /// another database's writes. A busy recorder leaves the record to the
    /// subject's next commit or to [`crate::Store::maintain`].
    AfterCommit,
    /// From [`crate::Store::maintain`]: when due, waiting for the writer.
    WhenDue,
    /// After a replay: the head it reached, due or not.
    Now,
}

/// Writes the record of `subject`'s progress in its recorder, as `when`
/// says. Nothing is written once the recorder's writer is closed or dead.
/// A record the recorder refuses only widens the window a rollback goes
/// unseen in: it is counted ([`Freshness::take_failed_records`]) and
/// returned, and a refusal that stopped the recorder's writes is reported
/// at once, as a writer's death is.
pub(crate) fn record_progress(
    on_pool: &OnPool,
    state: &OpenState,
    subject: &Database,
    when: Recording,
) -> Result<(), StoreError> {
    let progress = subject.freshness.progress();
    let recorded = subject.freshness.recorded();
    let due = match when {
        Recording::AfterCommit | Recording::WhenDue => progress.due_over(recorded),
        Recording::Now => recorded < Some(progress.record()),
    };
    let recorder = server(state, recorder(subject.name()));
    if !due || !recorder.queue.accepts() {
        return Ok(());
    }
    let record = progress.record();
    let write = |transaction: &Transaction<'_>| {
        write_records(transaction, &[(subject.name(), record)])
            .map_err(StoreError::sql(recorder.path()))
    };
    let written = match when {
        Recording::AfterCommit => match recorder.try_write(on_pool, write) {
            Some(written) => written,
            None => return Ok(()),
        },
        Recording::WhenDue | Recording::Now => recorder.write(on_pool, write),
    };
    match written {
        Ok(()) => {
            subject.freshness.note_recorded(Some(record));
            Ok(())
        }
        Err(error) => {
            subject
                .freshness
                .failed_records
                .fetch_add(1, AtomicOrdering::Relaxed);
            if let Some(reason) = recorder.writes_stopped() {
                writer_died(state, recorder, reason);
            }
            Err(error)
        }
    }
}

/// Writes `epoch` as the restore epoch of `transaction`'s database, as the
/// restore story will and an accepted copy does; the caller notes it in
/// memory ([`Freshness::set_epoch`]) or the database's next open reads it.
pub(crate) fn write_restore_epoch(
    transaction: &Transaction<'_>,
    epoch: u64,
) -> rusqlite::Result<()> {
    transaction.execute(
        "INSERT INTO store_restore_epoch (singleton, epoch) VALUES (0, ?1)
         ON CONFLICT (singleton) DO UPDATE SET epoch = excluded.epoch",
        [to_sql_integer(epoch)?],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(epoch: u64, position: u64) -> Record {
        Record { epoch, position }
    }

    fn progress(epoch: u64, head: u64) -> Progress {
        Progress { epoch, head }
    }

    #[test]
    fn only_a_record_of_the_same_epoch_above_the_head_or_of_a_later_epoch_is_stale() {
        assert!(!progress(0, 20).is_behind(record(0, 20)));
        assert!(progress(0, 19).is_behind(record(0, 20)));
        assert!(
            !progress(1, 0).is_behind(record(0, 20)),
            "a record from before a restore"
        );
        assert!(
            progress(0, 90).is_behind(record(1, 5)),
            "a copy from before a restore"
        );
    }

    #[test]
    fn a_record_is_due_every_granularity_positions_and_at_a_new_epoch() {
        let step = FRESHNESS_RECORD_POSITIONS;
        assert!(!progress(0, step - 1).due_over(None));
        assert!(progress(0, step).due_over(None));
        assert!(!progress(0, 2 * step - 1).due_over(Some(record(0, step))));
        assert!(progress(0, 2 * step).due_over(Some(record(0, step))));
        assert!(progress(1, 0).due_over(Some(record(0, step))));
        assert!(
            !progress(0, 10 * step).due_over(Some(record(1, 0))),
            "a record of a later epoch is never lowered, so never due"
        );
    }

    #[test]
    fn a_freshness_row_out_of_range_names_its_table_and_database() {
        let path = Path::new("/data/global.db");
        for (refused, table) in [
            (decode_record(path, Some((-1, 0))), FRESHNESS_TABLE),
            (decode_record(path, Some((0, -1))), FRESHNESS_TABLE),
            (
                decode_epoch(path, Some(-1)).map(|_| None),
                RESTORE_EPOCH_TABLE,
            ),
        ] {
            match refused {
                Err(StoreError::Bookkeeping { database, reason }) => {
                    assert_eq!(database, path);
                    assert!(reason.starts_with(table), "{reason}");
                }
                other => panic!("expected a bookkeeping error, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_empty_database_below_its_record_is_named_as_such() {
        let refused = refuse_if_stale(
            DatabaseName::Global,
            progress(0, 0),
            Some(record(0, 20)),
            DatabaseName::Queue,
        );
        assert!(
            matches!(refused, Err(StoreError::EmptyBelowRecord { .. })),
            "{refused:?}"
        );
        assert!(matches!(
            refuse_if_stale(
                DatabaseName::Global,
                progress(0, 3),
                Some(record(0, 20)),
                DatabaseName::Queue,
            ),
            Err(StoreError::StaleCopy { .. })
        ));
    }
}

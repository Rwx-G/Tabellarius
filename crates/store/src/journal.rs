//! The journal class (AD-17): durable rows outside the op log, buffered by
//! each database and committed together in one transaction at most every
//! [`JOURNAL_COMMIT_INTERVAL`] (and when the database closes), never
//! replayed. Sessions, last-use times, security events and rejection logs
//! are journal tables of their owning crates.
//!
//! A caller hands [`JournalRows`] to [`Store::journal`]: they wait in the
//! database's buffer, and the call that finds the last group commit at
//! least [`JOURNAL_COMMIT_INTERVAL`] old, by the store clock's monotonic
//! reading, commits every waiting write on the database's write connection.
//! The store runs no timer: [`Store::commit_due_journals`] commits what
//! waits once it is due, for the server's maintenance tick, and closing a
//! database (at [`Store::close`] or an idle account close) commits what is
//! left. Each write runs through a [`JournalTx`] that reaches its one
//! journal table, inside a savepoint of its own. Nothing is appended to the
//! `oplog`.
//!
//! What fails, and who learns of it:
//!
//! - a write refused when it is handed over (its table is not a journal
//!   table of its family, the buffer is full, the database is closing) is
//!   returned to the caller ([`StoreError::JournalTableNotRegistered`],
//!   [`StoreError::JournalFull`], [`StoreError::Closed`]) and not counted;
//! - a write that fails, panics or is refused at its group commit is rolled
//!   back alone and counted; the others commit;
//! - a group commit that fails as a whole (writes stopped, a full disk)
//!   loses every write it held: they are all counted, and the error is
//!   also returned to the caller that triggered the commit (a
//!   [`Store::journal`] call, [`Store::commit_due_journals`] or a close).
//!
//! The counts and the last failure's description are kept per database by
//! the store, so they survive an account database's idle close
//! ([`Store::journal_failures`]). A crash loses the writes still waiting,
//! at most one interval of them, which the class allows.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_types::family::FamilyId;
use tabellarius_types::limits::JOURNAL_PENDING_ROWS_MAX;

use crate::database::{Database, DatabaseName, lock};
use crate::error::StoreError;
use crate::ops::{BoxError, OpFamily};
use crate::pool::OnPool;
use crate::tx::{ConfinedAccess, JournalTx, OwnedTables, Scope, Written};
use crate::writer::panic_message;
use crate::{OpenState, Store};

/// The shortest time between two group commits of one database's journal
/// rows (AD-17).
pub const JOURNAL_COMMIT_INTERVAL: Duration = Duration::from_secs(1);

/// Writes journal rows through the handle of their table.
type WriteRows = Box<dyn FnOnce(&JournalTx<'_>) -> Result<(), BoxError> + Send>;

/// Rows for one journal table of family `F`, written at the next group
/// commit of the database they are handed to.
pub struct JournalRows {
    family: FamilyId,
    family_type: TypeId,
    table: &'static str,
    write: WriteRows,
}

impl JournalRows {
    /// Rows `write` puts in `table`, a journal table of family `F`
    /// ([`OpFamily::JOURNAL`]). `write` runs at the group commit, through
    /// a [`JournalTx`] that reads and writes `table` only; everything it
    /// needs (times included) is captured now.
    pub fn new<F: OpFamily>(
        table: &'static str,
        write: impl FnOnce(&JournalTx<'_>) -> Result<(), F::Error> + Send + 'static,
    ) -> Self {
        Self {
            family: F::ID,
            family_type: TypeId::of::<F>(),
            table,
            write: Box::new(move |tx| write(tx).map_err(|error| -> BoxError { Box::new(error) })),
        }
    }
}

/// The journal failures of one database since the store opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalFailures {
    /// Journal writes lost: failed, panicked or refused at their group
    /// commit, or held by a group commit that failed.
    pub count: u64,
    /// What the last one was.
    pub last: Option<String>,
}

/// The journal failures of every database, kept by the store.
#[derive(Debug, Default)]
pub(crate) struct JournalFailureLog(Mutex<BTreeMap<DatabaseName, JournalFailures>>);

impl JournalFailureLog {
    fn record(&self, database: DatabaseName, count: u64, last: String) {
        let mut log = lock(&self.0);
        let failures = log.entry(database).or_default();
        failures.count += count;
        failures.last = Some(last);
    }

    fn of(&self, database: DatabaseName) -> JournalFailures {
        lock(&self.0).get(&database).cloned().unwrap_or_default()
    }
}

/// A write waiting for a group commit, its table resolved.
struct Pending {
    table: &'static str,
    write: WriteRows,
}

struct JournalState {
    pending: Vec<Pending>,
    /// The monotonic reading of the last group commit, or of the open.
    last_commit: Duration,
    /// Set once the closing commit took the buffer: later writes are
    /// refused, since nothing would commit them.
    closed: bool,
    #[cfg(test)]
    commits: u64,
}

/// The journal writes one database buffers between group commits.
pub(crate) struct Journal {
    state: Mutex<JournalState>,
    failures: Arc<JournalFailureLog>,
}

/// When [`Database::commit_journal`] commits.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CommitWhen {
    /// When the last group commit is at least [`JOURNAL_COMMIT_INTERVAL`]
    /// old at this monotonic reading.
    Due(Duration),
    /// Now, whatever the time: the database closes.
    Closing,
}

/// What [`Journal::push`] did with a write.
enum Pushed {
    /// Buffered; a group commit is due when `due` is.
    Buffered { due: bool },
    /// Not taken: the buffer is full. A group commit is due when `due` is.
    Full { pending: Pending, due: bool },
}

impl Journal {
    /// An empty buffer whose first group commit is due one interval after
    /// `opened_at`, recording its failures in `failures`.
    pub(crate) fn new(opened_at: Duration, failures: Arc<JournalFailureLog>) -> Self {
        Self {
            state: Mutex::new(JournalState {
                pending: Vec::new(),
                last_commit: opened_at,
                closed: false,
                #[cfg(test)]
                commits: 0,
            }),
            failures,
        }
    }

    /// Buffers `pending` unless the buffer is full; refused once the
    /// database closes.
    fn push(&self, pending: Pending, now: Duration) -> Result<Pushed, StoreError> {
        let mut state = lock(&self.state);
        if state.closed {
            return Err(StoreError::Closed);
        }
        let due = is_due(state.last_commit, now);
        if state.pending.len() >= JOURNAL_PENDING_ROWS_MAX {
            return Ok(Pushed::Full { pending, due });
        }
        state.pending.push(pending);
        Ok(Pushed::Buffered { due })
    }

    /// The waiting writes, when a group commit is due; the commit time is
    /// recorded at once, so a concurrent caller finds it not due.
    fn take(&self, when: CommitWhen) -> Vec<Pending> {
        let mut state = lock(&self.state);
        match when {
            CommitWhen::Due(now) if !is_due(state.last_commit, now) => Vec::new(),
            CommitWhen::Due(now) => {
                if !state.pending.is_empty() {
                    state.last_commit = now;
                }
                std::mem::take(&mut state.pending)
            }
            CommitWhen::Closing => {
                state.closed = true;
                std::mem::take(&mut state.pending)
            }
        }
    }

    /// Group commits made since the database opened.
    #[cfg(test)]
    pub(crate) fn commits(&self) -> u64 {
        lock(&self.state).commits
    }

    /// Writes waiting for a group commit.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        lock(&self.state).pending.len()
    }

    #[cfg(test)]
    fn committed(&self) {
        lock(&self.state).commits += 1;
    }
}

fn is_due(last_commit: Duration, now: Duration) -> bool {
    now.saturating_sub(last_commit) >= JOURNAL_COMMIT_INTERVAL
}

/// Why one journal write failed at its group commit, or `None` when it
/// committed.
fn row_failure(
    outcome: std::thread::Result<Result<(), BoxError>>,
    denial: Option<crate::tx::Denial>,
) -> Option<String> {
    match (outcome, denial) {
        (_, Some(denial)) => Some(format!("a journal write was refused: {denial}")),
        (Ok(Ok(())), None) => None,
        (Ok(Err(error)), None) => Some(format!("a journal write failed: {error}")),
        (Err(panic), None) => Some(format!(
            "a journal write panicked: {}",
            panic_message(panic.as_ref())
        )),
    }
}

impl Database {
    /// Commits the waiting journal writes in one transaction when `when`
    /// says so, each in a savepoint of its own; returns how many
    /// committed. A write that fails is rolled back alone and counted; a
    /// transaction that fails loses every write it held, all counted, and
    /// its error is returned.
    pub(crate) fn commit_journal(
        &self,
        on_pool: &OnPool,
        when: CommitWhen,
    ) -> Result<usize, StoreError> {
        let rows = self.journal.take(when);
        if rows.is_empty() {
            return Ok(0);
        }
        let taken = rows.len() as u64;
        let guard = self.guard();
        let mut last_failure = None;
        let written = self.write(on_pool, |transaction| {
            let mut written = 0usize;
            for Pending { table, write } in rows {
                transaction
                    .execute_batch("SAVEPOINT journal_row")
                    .map_err(StoreError::sql(self.path()))?;
                guard.clear_denial();
                let outcome = {
                    let only: OwnedTables = Arc::new(BTreeSet::from([table]));
                    let _scope = guard.enter(Scope::Journal(ConfinedAccess {
                        writes: Written::rows(only),
                        reads: OwnedTables::default(),
                    }));
                    let tx = JournalTx::new(transaction, guard);
                    catch_unwind(AssertUnwindSafe(move || write(&tx)))
                };
                let end = match row_failure(outcome, guard.denial()) {
                    None => {
                        written += 1;
                        "RELEASE journal_row"
                    }
                    Some(failure) => {
                        last_failure = Some(failure);
                        "ROLLBACK TO journal_row; RELEASE journal_row"
                    }
                };
                transaction
                    .execute_batch(end)
                    .map_err(StoreError::sql(self.path()))?;
            }
            Ok(written)
        });
        let failures = &self.journal.failures;
        match written {
            Ok(written) => {
                #[cfg(test)]
                self.journal.committed();
                if let Some(last) = last_failure {
                    failures.record(self.name(), taken - written as u64, last);
                }
                Ok(written)
            }
            Err(error) => {
                failures.record(
                    self.name(),
                    taken,
                    format!("a group commit of {taken} journal writes failed: {error}"),
                );
                Err(error)
            }
        }
    }
}

impl Store {
    /// Hands journal rows to the database `name` (opening an account
    /// database on first use): they wait for the next group commit, which
    /// this call makes when the last one is [`JOURNAL_COMMIT_INTERVAL`] old
    /// or more. Refused, returned and not counted: rows for a table their
    /// family does not register as a journal table of this kind of
    /// database ([`StoreError::JournalTableNotRegistered`], checked before
    /// any database opens), rows past the buffer's capacity when no commit
    /// is due to make room ([`StoreError::JournalFull`]), and rows for a
    /// database that is closing ([`StoreError::Closed`]). A write that
    /// fails at the group commit is counted, not returned
    /// ([`Store::journal_failures`]); a group commit that fails as a whole
    /// is counted and its error returned.
    pub async fn journal(&self, name: DatabaseName, rows: JournalRows) -> Result<(), StoreError> {
        let JournalRows {
            family,
            family_type,
            table,
            write,
        } = rows;
        let table = self
            .state()?
            .registry
            .family(family.code())
            .filter(|entry| entry.type_id == family_type)
            .and_then(|entry| entry.journal_table(name.kind(), table))
            .ok_or_else(|| StoreError::JournalTableNotRegistered {
                family,
                table: table.to_owned(),
                database: name,
            })?;
        let database = self.database(name).await?;
        let state = self.state()?;
        let now = state.clock.monotonic();
        let pending = Pending {
            table: table.name,
            write,
        };
        let pushed = database.journal.push(pending, now);
        database.touch(now);
        match pushed? {
            Pushed::Buffered { due: false } => Ok(()),
            Pushed::Buffered { due: true } => self.commit_due(&database, now).await,
            Pushed::Full { due: false, .. } => Err(journal_full(database.path())),
            Pushed::Full { pending, due: true } => {
                self.commit_due(&database, now).await?;
                match database.journal.push(pending, now)? {
                    Pushed::Buffered { .. } => Ok(()),
                    Pushed::Full { .. } => Err(journal_full(database.path())),
                }
            }
        }
    }

    /// Commits the waiting journal writes of `database` if the last group
    /// commit is [`JOURNAL_COMMIT_INTERVAL`] old at `now`.
    async fn commit_due(&self, database: &Arc<Database>, now: Duration) -> Result<(), StoreError> {
        let database = Arc::clone(database);
        self.pool
            .run(move |on_pool| {
                database
                    .commit_journal(on_pool, CommitWhen::Due(now))
                    .map(drop)
            })
            .await
    }

    /// Commits the waiting journal writes of every open database whose
    /// last group commit is [`JOURNAL_COMMIT_INTERVAL`] old or more, by the
    /// store clock's monotonic reading; [`Store::maintain`] calls it.
    /// Every database is tried; the ones whose group commit failed are
    /// returned together, each with its error
    /// ([`StoreError::JournalCommitsFailed`]).
    pub async fn commit_due_journals(&self) -> Result<(), StoreError> {
        let state: Arc<OpenState> = Arc::clone(self.state()?);
        let now = state.clock.monotonic();
        // The end of Shadow mode waits for them, or they leave the sample alone.
        let in_use = Arc::clone(&state.shadow.uses).try_read_owned().ok();
        let databases = match in_use {
            Some(_) => state.databases(),
            None => state.mail_databases(),
        };
        drop(state);
        self.pool
            .run(move |on_pool| {
                let _in_use = in_use;
                let databases = databases;
                let failed: Vec<(DatabaseName, StoreError)> = databases
                    .iter()
                    .filter_map(|database| {
                        database
                            .commit_journal(on_pool, CommitWhen::Due(now))
                            .err()
                            .map(|error| (database.name(), error))
                    })
                    .collect();
                if failed.is_empty() {
                    Ok(())
                } else {
                    Err(StoreError::JournalCommitsFailed { failed })
                }
            })
            .await
    }

    /// The journal failures of `name` since the store opened, whether or
    /// not its database is open now.
    pub fn journal_failures(&self, name: DatabaseName) -> Result<JournalFailures, StoreError> {
        Ok(self.state()?.journal_failures.of(name))
    }
}

fn journal_full(database: &Path) -> StoreError {
    StoreError::JournalFull {
        database: database.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nothing() -> Pending {
        Pending {
            table: "journal",
            write: Box::new(|_| Ok(())),
        }
    }

    #[test]
    fn a_write_handed_over_while_the_database_closes_is_refused() {
        let journal = Journal::new(Duration::ZERO, Arc::default());
        assert!(matches!(
            journal.push(nothing(), Duration::ZERO),
            Ok(Pushed::Buffered { due: false })
        ));
        assert_eq!(journal.take(CommitWhen::Closing).len(), 1);
        assert!(matches!(
            journal.push(nothing(), JOURNAL_COMMIT_INTERVAL),
            Err(StoreError::Closed)
        ));
        assert_eq!(journal.waiting(), 0);
    }
}

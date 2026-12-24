//! Builds of derived tables in steps ([`Rebuild::InSteps`](crate::Rebuild)):
//! where a build is, and the step that writes some of its rows and says how
//! far it got, in one transaction. A build thus goes on after a restart from
//! the last step that committed. A family also tends a table outside of any
//! build ([`Store::tend_derived`]).

use std::any::TypeId;
use std::sync::Arc;

use rusqlite::{OptionalExtension, Transaction};
use tabellarius_types::family::FamilyId;

use crate::Store;
use crate::database::{Database, DatabaseName, record_builder};
use crate::error::StoreError;
use crate::ops::{BoxError, OpFamily};
use crate::pool::OnPool;
use crate::registry::{DerivedEntry, Registry};
use crate::tx::DerivedTx;
use crate::writer::{Step, run_derived};

/// Where the build of a derived table is ([`Store::derived_build`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivedBuild {
    /// The registered builder built the table: it holds every row.
    Done,
    /// The table waits for its builder, or for the rest of its steps.
    Waiting {
        /// The position the last step reached; `None` before the first.
        position: Option<i64>,
    },
}

/// How far a step of a build gets ([`Store::step_derived_build`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reached {
    /// The position the next step goes on from. What it counts is the
    /// builder's own: an id, usually.
    Position(i64),
    /// The end: the table then holds every row and is no longer stale.
    End,
}

/// The rows of a step, its family's error type erased.
type WriteRows = Box<dyn FnOnce(&DerivedTx<'_>) -> Result<(), BoxError> + Send>;

/// The registered derived table `table` of the family of a caller.
fn registered<'r>(
    database: &Database,
    registry: &'r Registry,
    (family, family_type): (FamilyId, TypeId),
    table: &str,
) -> Result<&'r DerivedEntry, StoreError> {
    registry
        .family(family.code())
        .filter(|entry| entry.type_id == family_type)
        .and_then(|entry| entry.derived_table(database.name().kind(), table))
        .ok_or_else(|| StoreError::DerivedTableNotRegistered {
            family,
            table: table.to_owned(),
            database: database.name(),
        })
}

fn progress(
    connection: &rusqlite::Connection,
    table: &DerivedEntry,
) -> rusqlite::Result<DerivedBuild> {
    let waiting = connection
        .query_row(
            "SELECT position FROM store_derived_builds WHERE derived_table = ?1",
            [table.name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match waiting {
        Some(position) => DerivedBuild::Waiting { position },
        None => DerivedBuild::Done,
    })
}

fn record_step(
    on_pool: &OnPool,
    transaction: &Transaction<'_>,
    table: &DerivedEntry,
    reached: Reached,
) -> rusqlite::Result<()> {
    match reached {
        Reached::Position(position) => transaction
            .execute(
                "UPDATE store_derived_builds SET position = ?2 WHERE derived_table = ?1",
                (table.name, position),
            )
            .map(drop),
        Reached::End => record_builder(on_pool, transaction, table),
    }
}

impl Store {
    /// Where the build of `table`, a derived table of family `F`, is in
    /// `name`.
    pub async fn derived_build<F: OpFamily>(
        &self,
        name: DatabaseName,
        table: &'static str,
    ) -> Result<DerivedBuild, StoreError> {
        let database = self.database_counted(name, false).await?;
        let registry = &self.state()?.registry;
        registered(&database, registry, (F::ID, TypeId::of::<F>()), table)?;
        let registry = Arc::clone(registry);
        self.read_uncounted(database, move |connection| {
            match registry.derived_table(name.kind(), table) {
                Some((_, table)) => progress(connection, table),
                None => Ok(DerivedBuild::Done),
            }
        })
        .await
    }

    /// Runs one step of the build of `table`, a derived table of family `F`
    /// that waits in `name`: `write` writes the rows of the step and, in the
    /// same transaction, the build moves from the position `from` to
    /// `reached`. When the build is not at `from`, nothing is written
    /// ([`StoreError::DerivedBuildMoved`]).
    ///
    /// The step is one transaction beside those of the writer, so what
    /// `write` does should be short: a caller reads and computes the rows
    /// before. Batches commit between two steps, and they carry the rows of
    /// the ops they hold also while the table waits. `write` must thus
    /// replace a row that is there, and must check in the op-logged tables,
    /// which it may read, that what the row is about still exists.
    ///
    /// A step does not count as a use of an account database, which may be
    /// closed between two of them.
    pub async fn step_derived_build<F: OpFamily>(
        &self,
        name: DatabaseName,
        table: &'static str,
        from: Option<i64>,
        reached: Reached,
        write: impl FnOnce(&DerivedTx<'_>) -> Result<(), F::Error> + Send + 'static,
    ) -> Result<(), StoreError> {
        let database = self.database_counted(name, false).await?;
        let registry = Arc::clone(&self.state()?.registry);
        let write: WriteRows =
            Box::new(move |tx| write(tx).map_err(|error| -> BoxError { Box::new(error) }));
        self.pool
            .run(move |on_pool| {
                let family = (F::ID, TypeId::of::<F>());
                let entry = registered(&database, &registry, family, table)?;
                database.write(on_pool, |transaction| {
                    let sql = StoreError::sql(database.path());
                    if progress(transaction, entry).map_err(sql)?
                        != (DerivedBuild::Waiting { position: from })
                    {
                        return Err(StoreError::DerivedBuildMoved {
                            table: entry.name,
                            database: name,
                        });
                    }
                    let reads = registry.op_logged(name.kind());
                    run_derived(&database, transaction, entry, reads, Step::Rebuild, write)
                        .map_err(|source| StoreError::DerivedFailed {
                            database: database.path().to_path_buf(),
                            family: F::ID,
                            table: entry.name.to_owned(),
                            source,
                        })?;
                    record_step(on_pool, transaction, entry, reached)
                        .map_err(StoreError::sql(database.path()))
                })?;
                if reached == Reached::End {
                    database.built(entry.name);
                }
                Ok(())
            })
            .await
    }

    /// Runs `write` on `table`, a derived table of family `F` in `name`, in a
    /// transaction of its own that follows no op: for what the table needs
    /// without a change of what it holds, as an index that gives back the
    /// room of what was deleted. It may read the op-logged tables, as a
    /// builder may, and should be short, for the writer waits. It does not
    /// count as a use of an account database.
    pub async fn tend_derived<F: OpFamily, T: Send + 'static>(
        &self,
        name: DatabaseName,
        table: &'static str,
        write: impl FnOnce(&DerivedTx<'_>) -> Result<T, F::Error> + Send + 'static,
    ) -> Result<T, StoreError> {
        let database = self.database_counted(name, false).await?;
        let registry = Arc::clone(&self.state()?.registry);
        self.pool
            .run(move |on_pool| {
                let family = (F::ID, TypeId::of::<F>());
                let entry = registered(&database, &registry, family, table)?;
                database.write(on_pool, |transaction| {
                    let reads = registry.op_logged(name.kind());
                    let mut written = None;
                    let write = |tx: &DerivedTx<'_>| {
                        written = Some(write(tx).map_err(|error| -> BoxError { Box::new(error) })?);
                        Ok(())
                    };
                    run_derived(&database, transaction, entry, reads, Step::Tend, write).map_err(
                        |source| StoreError::DerivedFailed {
                            database: database.path().to_path_buf(),
                            family: F::ID,
                            table: entry.name.to_owned(),
                            source,
                        },
                    )?;
                    // It is there once `write` succeeded.
                    written.ok_or(StoreError::Closed)
                })
            })
            .await
    }
}

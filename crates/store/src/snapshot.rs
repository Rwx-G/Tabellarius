//! Several statements that read one state of a database.

use std::path::Path;

use crate::error::StoreError;

/// One state of a database, whatever is committed while it is read
/// ([`Store::read_snapshot`](crate::Store::read_snapshot)).
pub struct Snapshot<'a> {
    transaction: rusqlite::Transaction<'a>,
    path: &'a Path,
}

impl<'a> Snapshot<'a> {
    pub(crate) fn begin(
        connection: &'a rusqlite::Connection,
        path: &'a Path,
    ) -> Result<Self, StoreError> {
        let transaction = connection.unchecked_transaction();
        Ok(Self {
            transaction: transaction.map_err(StoreError::sql(path))?,
            path,
        })
    }

    /// Prepares `sql`, to run it once or more.
    pub fn statement(&self, sql: &str) -> Result<SnapshotStatement<'_>, StoreError> {
        let statement = self.transaction.prepare(sql);
        Ok(SnapshotStatement {
            statement: statement.map_err(StoreError::sql(self.path))?,
            path: self.path,
        })
    }

    /// Runs `sql` and gives `take` the first column of each row, an integer.
    pub fn each_key<P: rusqlite::Params>(
        &self,
        sql: &str,
        params: P,
        mut take: impl FnMut(i64),
    ) -> Result<(), StoreError> {
        self.statement(sql)?.each_row(params, |row| {
            take(row.get(0)?);
            Ok(())
        })
    }
}

/// A prepared statement of a [`Snapshot`].
pub struct SnapshotStatement<'a> {
    statement: rusqlite::Statement<'a>,
    path: &'a Path,
}

impl SnapshotStatement<'_> {
    /// Runs the statement and gives `take` each row.
    pub fn each_row<P: rusqlite::Params>(
        &mut self,
        params: P,
        mut take: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<()>,
    ) -> Result<(), StoreError> {
        let run = || {
            let mut rows = self.statement.query(params)?;
            while let Some(row) = rows.next()? {
                take(row)?;
            }
            Ok(())
        };
        run().map_err(StoreError::sql(self.path))
    }
}

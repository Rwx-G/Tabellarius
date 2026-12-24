//! Op log retention (AD-5 Retention): a database's `oplog` is kept back to
//! the older of its latest verified backup snapshot position and the
//! lowest watermark every durable consumer of it holds (AD-11), and
//! truncated strictly below that floor by a bookkeeping deletion, never an
//! op, in transactions of a bounded number of entries. Without a verified
//! snapshot nothing is truncated, and neither is anything a registered
//! consumer has yet to read. The floor of a pass that deleted entries is
//! recorded, so a consumer registered later, or a watermark behind it, is
//! refused instead of starting part way.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::limits::{
    CONSUMER_LAG_ALERT_ENTRIES, OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT,
    RETENTION_ENTRIES_PER_TRANSACTION,
};

use crate::Store;
use crate::consumers::{read_watermark, sql_position, stored_position};
use crate::database::{Database, DatabaseName};
use crate::error::StoreError;
use crate::ops::Seq;

/// The entry counts past which a retention pass raises its alerts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AlertThresholds {
    /// Entries above the snapshot position (all, without one).
    pub(crate) growth: u64,
    /// Entries above a consumer's watermark (all, without one).
    pub(crate) lag: u64,
}

impl AlertThresholds {
    /// The thresholds of `types::limits`.
    pub(crate) const LIMITS: Self = Self {
        growth: OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT,
        lag: CONSUMER_LAG_ALERT_ENTRIES,
    };
}

/// What a retention pass did to a database's `oplog`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retained {
    /// The floor the pass kept the log back to: the older of the snapshot
    /// position and the lowest consumer watermark. `None` when nothing may
    /// be truncated: no verified snapshot, or a consumer that has not
    /// consumed anything yet.
    pub floor: Option<Seq>,
    /// The entries deleted, all strictly below the floor.
    pub truncated: u64,
}

/// A watermark of a consumer of the database the pass runs on.
struct HeldWatermark {
    consumer: &'static str,
    holder: DatabaseName,
    position: Option<Seq>,
}

/// The entries of `connection`'s `oplog` past `after` (all of them when
/// `None`).
fn entries_after(connection: &Connection, after: Option<Seq>) -> rusqlite::Result<u64> {
    let after = after.map(sql_position).transpose()?;
    let entries: i64 = connection.query_row(
        "SELECT count(*) FROM oplog WHERE ?1 IS NULL OR seq > ?1",
        [after],
        |row| row.get(0),
    )?;
    u64::try_from(entries).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, entries))
}

/// The snapshot position `connection`'s database records.
fn read_snapshot(connection: &Connection) -> rusqlite::Result<Option<Seq>> {
    connection
        .query_row(
            "SELECT position FROM store_snapshot_position WHERE singleton = 0",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(stored_position)
        .transpose()
}

/// The position below which retention truncated `connection`'s `oplog`,
/// `None` while it never deleted an entry.
pub(crate) fn read_truncation_floor(connection: &Connection) -> rusqlite::Result<Option<Seq>> {
    connection
        .query_row(
            "SELECT floor FROM store_oplog_truncated WHERE singleton = 0",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(stored_position)
        .transpose()
}

/// Deletes at most `limit` of the oldest entries below `floor` and, when
/// it deleted any, records `floor` as the truncation floor (which only
/// moves up); returns how many it deleted.
fn truncate_chunk(connection: &Connection, floor: Seq, limit: usize) -> rusqlite::Result<u64> {
    let floor = sql_position(floor)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let deleted = connection.execute(
        "DELETE FROM oplog WHERE seq IN (SELECT seq FROM oplog WHERE seq < ?1 ORDER BY seq LIMIT ?2)",
        [floor, limit],
    )?;
    if deleted > 0 {
        connection.execute(
            "INSERT INTO store_oplog_truncated (singleton, floor) VALUES (0, ?1)
             ON CONFLICT (singleton) DO UPDATE SET floor = max(floor, excluded.floor)",
            [floor],
        )?;
    }
    Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
}

/// The older of `snapshot` and every watermark: `None` without a snapshot
/// or while a watermark is missing.
fn retention_floor(snapshot: Option<Seq>, watermarks: &[Option<Seq>]) -> Option<Seq> {
    watermarks
        .iter()
        .try_fold(snapshot?, |floor, watermark| Some(floor.min((*watermark)?)))
}

impl Store {
    /// The position of the latest verified backup snapshot of `name`, as
    /// its bookkeeping records it; `None` before the first.
    pub async fn snapshot_position(&self, name: DatabaseName) -> Result<Option<Seq>, StoreError> {
        self.read(name, read_snapshot).await
    }

    /// Records that a backup snapshot of `name` holding its `oplog` up to
    /// `position` was verified. The record only moves forward: an older
    /// position leaves it as it is. The backup story calls it.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the backup story records verified snapshots")
    )]
    pub(crate) async fn record_verified_snapshot(
        &self,
        name: DatabaseName,
        position: Seq,
    ) -> Result<(), StoreError> {
        let database = self.database(name).await?;
        self.pool
            .run(move |on_pool| {
                database.write(on_pool, |transaction| {
                    let position =
                        sql_position(position).map_err(StoreError::sql(database.path()))?;
                    transaction
                        .execute(
                            "INSERT INTO store_snapshot_position (singleton, position)
                             VALUES (0, ?1)
                             ON CONFLICT (singleton) DO UPDATE
                             SET position = max(position, excluded.position)",
                            [position],
                        )
                        .map_err(StoreError::sql(database.path()))?;
                    Ok(())
                })
            })
            .await
    }

    /// Runs a retention pass on the `oplog` of `name`: deletes the entries
    /// strictly below the older of its verified snapshot position and the
    /// lowest watermark of every registered consumer reading it (in every
    /// database each writes to), and raises through `alerts` a log grown
    /// past [`OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT`] entries above its
    /// snapshot and each consumer more than [`CONSUMER_LAG_ALERT_ENTRIES`]
    /// entries behind, and clears those alerts for what is not. Nothing is
    /// truncated without a verified snapshot, or while a consumer has no
    /// watermark yet. Watermarks and the snapshot only move forward, so
    /// reading them before the deletion can only keep more than needed. The
    /// deletion runs in transactions of
    /// [`RETENTION_ENTRIES_PER_TRANSACTION`] entries, each a step of the
    /// database's writer, and each records the floor as the position below
    /// which the `oplog` was truncated. An account database opens for the
    /// pass.
    pub async fn retain_oplog(
        &self,
        name: DatabaseName,
        alerts: &dyn AlertSink,
    ) -> Result<Retained, StoreError> {
        self.retain_oplog_with(
            name,
            alerts,
            AlertThresholds::LIMITS,
            RETENTION_ENTRIES_PER_TRANSACTION,
        )
        .await
    }

    /// [`Store::retain_oplog`] with the given alert thresholds, deleting at
    /// most `entries_per_transaction` entries per transaction.
    pub(crate) async fn retain_oplog_with(
        &self,
        name: DatabaseName,
        alerts: &dyn AlertSink,
        thresholds: AlertThresholds,
        entries_per_transaction: usize,
    ) -> Result<Retained, StoreError> {
        let database = self.database(name).await?;
        self.retain_oplog_in(
            database,
            alerts,
            thresholds,
            entries_per_transaction,
            usize::MAX,
        )
        .await
    }

    /// [`Store::retain_oplog_with`] on `database`, deleting in at most
    /// `transactions` transactions; the next pass deletes the rest. Its
    /// reads of the watermarks do not count as a use of an account
    /// database, so the maintenance call never keeps one open.
    pub(crate) async fn retain_oplog_in(
        &self,
        database: Arc<Database>,
        alerts: &dyn AlertSink,
        thresholds: AlertThresholds,
        entries_per_transaction: usize,
        transactions: usize,
    ) -> Result<Retained, StoreError> {
        let name = database.name();
        let registry = Arc::clone(&self.state()?.registry);
        let mut watermarks = Vec::new();
        for consumer in registry
            .consumers()
            .filter(|consumer| consumer.source == name.kind())
        {
            for holder in consumer.watermark_holders(name) {
                let id = consumer.id;
                let holding = if holder == name {
                    Arc::clone(&database)
                } else {
                    self.state()?.open_database_counted(holder, false)?
                };
                let position = self
                    .read_uncounted(holding, move |connection| {
                        read_watermark(connection, id, name)
                    })
                    .await?;
                watermarks.push(HeldWatermark {
                    consumer: id,
                    holder,
                    position,
                });
            }
        }
        let positions: Vec<Option<Seq>> = watermarks.iter().map(|held| held.position).collect();
        let limit = entries_per_transaction.max(1);
        let counted = Arc::clone(&database);
        let (retained, snapshot, positions) = self
            .pool
            .run(move |on_pool| {
                let sql = || StoreError::sql(database.path());
                let snapshot = database.write(on_pool, |transaction| {
                    read_snapshot(transaction).map_err(sql())
                })?;
                let floor = retention_floor(snapshot, &positions);
                let mut truncated: u64 = 0;
                if let Some(floor) = floor {
                    for _ in 0..transactions {
                        let deleted = database.write(on_pool, |transaction| {
                            truncate_chunk(transaction, floor, limit).map_err(sql())
                        })?;
                        truncated = truncated.saturating_add(deleted);
                        if deleted < u64::try_from(limit).unwrap_or(u64::MAX) {
                            break;
                        }
                    }
                }
                Ok::<_, StoreError>((Retained { floor, truncated }, snapshot, positions))
            })
            .await?;
        // It reads all the entries that are kept, which no write waits for.
        let (growth, lags) = self
            .read_uncounted(counted, move |connection| {
                let lags = positions
                    .iter()
                    .map(|position| entries_after(connection, *position))
                    .collect::<rusqlite::Result<Vec<u64>>>()?;
                Ok((entries_after(connection, snapshot)?, lags))
            })
            .await?;
        if growth > thresholds.growth {
            alerts.raise(Alert::OpLogGrowthWithoutSnapshot {
                database: name.to_string(),
                entries: growth,
                threshold: thresholds.growth,
            });
        } else {
            alerts.clear(&AlertKey::op_log_growth(&name.to_string()));
        }
        for (held, entries_behind) in watermarks.iter().zip(lags) {
            if entries_behind > thresholds.lag {
                alerts.raise(Alert::ConsumerLagging {
                    consumer: held.consumer.to_owned(),
                    source: name.to_string(),
                    target: held.holder.to_string(),
                    entries_behind,
                    threshold: thresholds.lag,
                });
            } else {
                alerts.clear(&AlertKey::consumer_lag(
                    held.consumer,
                    &name.to_string(),
                    &held.holder.to_string(),
                ));
            }
        }
        Ok(retained)
    }
}

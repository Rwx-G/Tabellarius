//! Durable consumers (AD-11): registered readers of a source database's
//! `oplog`, each keeping, in every database it writes to, a watermark: the
//! position of the last source entry whose effects that database holds.
//! The watermark lives in the target's bookkeeping and advances in the
//! transaction of the batch carrying the effects
//! ([`Batch::advance_watermark`]), and the writer refuses a batch whose
//! position is not past it, so the effects of one source entry land at most
//! once in each target. A consumer stopped between two targets resumes each
//! from its own watermark: only the missing half runs again.
//!
//! Positions are compared by order only: entries are read past a
//! watermark, so a watermark inside a gap of the `seq` (an import raise)
//! resumes at the next entry that exists.
//!
//! Once retention truncated a source's `oplog`, a consumer whose watermark
//! lies below the truncation, or that has none, is refused
//! ([`StoreError::HistoryTruncated`]) rather than started part way: the
//! effects of the entries it never read would be lost without a trace.

use rusqlite::{Connection, OptionalExtension, Row};
use tabellarius_types::actor::{Actor, Origin};

use crate::Store;
use crate::database::{Database, DatabaseName};
use crate::envelope::Envelope;
use crate::error::StoreError;
use crate::ops::{CodecError, DatabaseKind, OpFamily, Seq, decode_payload};
use crate::pool::OnPool;
use crate::registry::Registry;
use crate::retention::read_truncation_floor;
use crate::writer::{Batch, high_water_of};

/// The bookkeeping table of consumer watermarks, in every database.
pub(crate) const WATERMARKS_TABLE: &str = "store_consumer_watermarks";

/// A durable consumer, registered with the op registry
/// ([`RegistryBuilder::consumer`](crate::RegistryBuilder::consumer)): it
/// reads the `oplog` of databases of kind `source` and writes to databases
/// of the kinds `targets`, keeping a watermark in each.
///
/// A consumer reading an account database and writing to account
/// databases writes to that same account's database. One reading a server
/// database may not write to account databases: its watermarks would be
/// spread over every account database, which retention never scans.
///
/// A consumer whose source kind is among its targets appends, with its own
/// batches, entries to the log it reads: it must skip the entries it
/// produced, recognised by the origin or actor its batches carry, and only
/// advance its watermark past them, or it would feed on its own output.
///
/// ```
/// use tabellarius_store::{Consumer, DatabaseKind, Registry};
///
/// let registry = Registry::builder()
///     .consumer(Consumer {
///         id: "spam-learner",
///         source: DatabaseKind::Account,
///         targets: &[DatabaseKind::Account, DatabaseKind::Global],
///     })
///     .build()?;
/// # let _ = registry;
/// # Ok::<(), tabellarius_store::RegistryError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumer {
    /// Its id, lowercase words joined by hyphens, unique in the registry.
    pub id: &'static str,
    /// The kind of database whose `oplog` it reads.
    pub source: DatabaseKind,
    /// The kinds of database it writes to.
    pub targets: &'static [DatabaseKind],
}

impl Consumer {
    /// Whether it reads `source` and keeps a watermark for it in `target`.
    pub(crate) fn reads_into(&self, source: DatabaseName, target: DatabaseName) -> bool {
        source.kind() == self.source
            && self.targets.contains(&target.kind())
            && match (source, target) {
                (DatabaseName::Account(read), DatabaseName::Account(written)) => read == written,
                _ => true,
            }
    }

    /// The databases holding its watermarks for `source`, a database of
    /// its source kind.
    pub(crate) fn watermark_holders(&self, source: DatabaseName) -> Vec<DatabaseName> {
        self.targets
            .iter()
            .map(|target| match target {
                DatabaseKind::Global => DatabaseName::Global,
                DatabaseKind::Queue => DatabaseName::Queue,
                DatabaseKind::Account => source,
                DatabaseKind::Shadow => DatabaseName::Shadow,
            })
            .collect()
    }
}

/// An entry of a database's `oplog`, as a consumer reads it: its position
/// and the fields of its envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedOp {
    /// Its position in the `oplog`.
    pub seq: Seq,
    /// The family's code.
    pub family: u16,
    /// The variant's number in the family.
    pub variant: u16,
    /// The payload version.
    pub version: u16,
    /// The path the change came through.
    pub origin: Origin,
    /// Who made it.
    pub actor: Actor,
    /// When the caller made it, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// The prepared op, encoded by its family.
    pub payload: Vec<u8>,
}

impl LoggedOp {
    /// The op, when it is one of family `F`, decoded by `F`.
    pub fn decode<F: OpFamily>(&self) -> Option<Result<F::Op, CodecError>> {
        (self.family == F::ID.code()).then(|| F::decode(self.variant, self.version, &self.payload))
    }

    /// Its envelope, encoded as the golden fixtures and replay take it.
    pub fn to_envelope_bytes(&self) -> Result<Vec<u8>, CodecError> {
        self.envelope().encode()
    }

    pub(crate) fn envelope(&self) -> Envelope {
        Envelope {
            seq: self.seq.get(),
            family: self.family,
            variant: self.variant,
            version: self.version,
            origin: self.origin,
            actor: self.actor.clone(),
            at: self.at_unix_ms,
            payload: self.payload.clone(),
        }
    }
}

/// The columns [`logged_op`] reads, in its order.
pub(crate) const OPLOG_COLUMNS: &str =
    "seq, family, variant, version, origin, principal, reason, client, at, payload";

/// An `oplog` row selected with [`OPLOG_COLUMNS`].
pub(crate) fn logged_op(row: &Row<'_>) -> rusqlite::Result<LoggedOp> {
    let origin: u8 = row.get(4)?;
    let principal: Vec<u8> = row.get(5)?;
    let principal = decode_payload(&principal).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Blob, Box::new(error))
    })?;
    Ok(LoggedOp {
        seq: stored_position(row.get(0)?)?,
        family: row.get(1)?,
        variant: row.get(2)?,
        version: row.get(3)?,
        origin: Origin::from_code(origin).ok_or(rusqlite::Error::IntegralValueOutOfRange(
            4,
            i64::from(origin),
        ))?,
        actor: Actor {
            principal,
            reason: row.get(6)?,
            client: row.get(7)?,
        },
        at_unix_ms: row.get(8)?,
        payload: row.get(9)?,
    })
}

/// A position as SQLite stores it.
pub(crate) fn sql_position(position: Seq) -> rusqlite::Result<i64> {
    i64::try_from(position.get())
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

/// A position read from SQLite; a negative one is damage.
pub(crate) fn stored_position(stored: i64) -> rusqlite::Result<Seq> {
    u64::try_from(stored)
        .map(Seq)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, stored))
}

/// The key a watermark names its source database by.
fn source_key(source: DatabaseName) -> String {
    source.scope()
}

/// The watermark `connection`'s database holds for `consumer` reading
/// `source`.
pub(crate) fn read_watermark(
    connection: &Connection,
    consumer: &str,
    source: DatabaseName,
) -> rusqlite::Result<Option<Seq>> {
    connection
        .query_row(
            "SELECT position FROM store_consumer_watermarks WHERE consumer = ?1 AND source = ?2",
            (consumer, source_key(source)),
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(stored_position)
        .transpose()
}

/// Sets the watermark of `consumer` reading `source` to `position`.
pub(crate) fn write_watermark(
    connection: &Connection,
    consumer: &str,
    source: DatabaseName,
    position: Seq,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO store_consumer_watermarks (consumer, source, position) VALUES (?1, ?2, ?3)
         ON CONFLICT (consumer, source) DO UPDATE SET position = excluded.position",
        (consumer, source_key(source), sql_position(position)?),
    )?;
    Ok(())
}

/// A watermark a batch advances with its effects.
pub(crate) struct WatermarkAdvance {
    pub(crate) consumer: String,
    pub(crate) source: DatabaseName,
    pub(crate) position: Seq,
    /// The position below which the source's `oplog` was truncated, read
    /// when the batch was submitted. It only moves up, and never above a
    /// watermark held at the time, so reading it before the commit is
    /// enough.
    pub(crate) source_floor: Option<Seq>,
}

impl Batch {
    /// Advances, in the batch's transaction, the watermark that the
    /// database the batch is submitted to holds for `consumer` reading
    /// `source`, to `position`: the source entry whose effects the batch
    /// carries, or the last of several. The consumer must be registered for
    /// that pair ([`StoreError::NotAConsumerTarget`]), `position` may not
    /// be past the source's last position ([`StoreError::AdvancePastLog`]),
    /// the watermark may not lie below a truncation of the source's
    /// `oplog` ([`StoreError::HistoryTruncated`]), and the writer refuses
    /// the batch when the watermark is already at or past `position`
    /// ([`StoreError::AlreadyConsumed`]), so the effects of one source
    /// entry land once. A batch may advance a watermark without any op,
    /// past source entries that have no effect there.
    pub fn advance_watermark(
        &mut self,
        consumer: &str,
        source: DatabaseName,
        position: Seq,
    ) -> &mut Self {
        self.watermarks.push(WatermarkAdvance {
            consumer: consumer.to_owned(),
            source,
            position,
            source_floor: None,
        });
        self
    }

    /// Whether the batch advances a watermark.
    pub fn advances_watermark(&self) -> bool {
        !self.watermarks.is_empty()
    }
}

/// The consumer `id`, registered to read `source` into `target`.
fn registered_pair<'r>(
    registry: &'r Registry,
    id: &str,
    source: DatabaseName,
    target: DatabaseName,
) -> Result<&'r Consumer, StoreError> {
    let consumer = registry
        .consumer(id)
        .ok_or_else(|| StoreError::ConsumerNotRegistered {
            consumer: id.to_owned(),
        })?;
    if consumer.reads_into(source, target) {
        Ok(consumer)
    } else {
        Err(StoreError::NotAConsumerTarget {
            consumer: id.to_owned(),
            from: source,
            into: target,
        })
    }
}

/// Refuses an advance of an unregistered consumer, of a pair its
/// registration does not hold, and two advances of one pair.
pub(crate) fn check_advances(
    registry: &Registry,
    target: DatabaseName,
    advances: &[WatermarkAdvance],
) -> Result<(), StoreError> {
    for (index, advance) in advances.iter().enumerate() {
        registered_pair(registry, &advance.consumer, advance.source, target)?;
        if advances[..index]
            .iter()
            .any(|earlier| earlier.consumer == advance.consumer && earlier.source == advance.source)
        {
            return Err(StoreError::WatermarkAdvancedTwice {
                consumer: advance.consumer.clone(),
                from: advance.source,
            });
        }
    }
    Ok(())
}

/// The truncation `floor` of its source's `oplog`, when a consumer at
/// `watermark` lies behind it.
fn behind_truncation(watermark: Option<Seq>, floor: Option<Seq>) -> Option<Seq> {
    floor.filter(|floor| watermark.is_none_or(|watermark| watermark < *floor))
}

/// Advances the watermarks of `advances` inside the batch's transaction,
/// refusing one not past the watermark `database` holds and one whose
/// watermark lies behind a truncation of its source.
pub(crate) fn advance_watermarks(
    _on_pool: &OnPool,
    database: &Database,
    connection: &Connection,
    advances: &[WatermarkAdvance],
) -> Result<(), StoreError> {
    for advance in advances {
        let watermark = read_watermark(connection, &advance.consumer, advance.source)
            .map_err(StoreError::sql(database.path()))?;
        if let Some(floor) = behind_truncation(watermark, advance.source_floor) {
            return Err(StoreError::HistoryTruncated {
                consumer: advance.consumer.clone(),
                from: advance.source,
                into: database.name(),
                watermark,
                floor,
            });
        }
        if let Some(watermark) = watermark
            && watermark >= advance.position
        {
            return Err(StoreError::AlreadyConsumed {
                consumer: advance.consumer.clone(),
                from: advance.source,
                into: database.name(),
                position: advance.position,
                watermark,
            });
        }
        write_watermark(
            connection,
            &advance.consumer,
            advance.source,
            advance.position,
        )
        .map_err(StoreError::sql(database.path()))?;
    }
    Ok(())
}

impl Store {
    /// Checks the watermark advances of `batch`, bound for `target`,
    /// against their sources: each must be registered, may not pass the
    /// source's last position, and takes the source's truncation floor for
    /// the writer to check against the watermark. The source's position
    /// only grows, so a position within it stays within it.
    pub(crate) async fn bound_advances(
        &self,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), StoreError> {
        check_advances(&self.state()?.registry, target, &batch.watermarks)?;
        for advance in &mut batch.watermarks {
            let (last, floor) = self
                .read_aside(advance.source, |connection| {
                    Ok((
                        high_water_of(connection)?,
                        read_truncation_floor(connection)?,
                    ))
                })
                .await?;
            if advance.position.get() > last {
                return Err(StoreError::AdvancePastLog {
                    consumer: advance.consumer.clone(),
                    from: advance.source,
                    position: advance.position,
                    last: Seq(last),
                });
            }
            advance.source_floor = floor;
        }
        Ok(())
    }

    /// Whether the registry this store opened with has the durable consumer
    /// `id`.
    pub fn registers_consumer(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self.state()?.registry.consumer(id).is_some())
    }

    /// The watermark `target` holds for `consumer` reading `source`: the
    /// position of the last source entry whose effects `target` holds, or
    /// `None` before the first.
    pub async fn watermark(
        &self,
        consumer: &str,
        source: DatabaseName,
        target: DatabaseName,
    ) -> Result<Option<Seq>, StoreError> {
        registered_pair(&self.state()?.registry, consumer, source, target)?;
        let consumer = consumer.to_owned();
        self.read_aside(target, move |connection| {
            read_watermark(connection, &consumer, source)
        })
        .await
    }

    /// At most `limit` entries of the `oplog` of `source` past the
    /// watermark `target` holds for `consumer`, in `seq` order: what the
    /// consumer has yet to apply to `target`. Entries are found by order
    /// only, so a watermark inside a gap of the `seq` resumes at the next
    /// entry that exists. A `limit` of zero is refused
    /// ([`StoreError::ZeroEntriesAsked`]), and so is a watermark behind a
    /// truncation of the source's `oplog`, or none once it was truncated
    /// ([`StoreError::HistoryTruncated`]).
    pub async fn consumer_entries(
        &self,
        consumer: &str,
        source: DatabaseName,
        target: DatabaseName,
        limit: usize,
    ) -> Result<Vec<LoggedOp>, StoreError> {
        self.consumer_page(consumer, source, target, limit, usize::MAX)
            .await
    }

    /// The same, but it ends with the entry whose payload brings theirs to `bytes`
    /// or more: a page of a log whose ops are of any length takes that and one op
    /// at most.
    pub async fn consumer_page(
        &self,
        consumer: &str,
        source: DatabaseName,
        target: DatabaseName,
        limit: usize,
        bytes: usize,
    ) -> Result<Vec<LoggedOp>, StoreError> {
        if limit == 0 {
            return Err(StoreError::ZeroEntriesAsked {
                consumer: consumer.to_owned(),
            });
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.past_watermark(consumer, source, target, move |connection, after| {
            let mut select = connection.prepare(&format!(
                "SELECT {OPLOG_COLUMNS} FROM oplog
                 WHERE seq > ?1 ORDER BY seq LIMIT ?2"
            ))?;
            let mut entries = Vec::new();
            let mut taken = 0_usize;
            for entry in select.query_map((after, limit), logged_op)? {
                let entry = entry?;
                taken = taken.saturating_add(entry.payload.len());
                entries.push(entry);
                if taken >= bytes {
                    break;
                }
            }
            Ok(entries)
        })
        .await
    }

    /// What `find` says of the first op of family `F` of which it says something, among
    /// those past the watermark `target` holds for `consumer`. One op is held at a time,
    /// and those of other families are passed over. An op that cannot be decoded ends it
    /// ([`StoreError::Codec`]).
    pub async fn first_unread<F, T>(
        &self,
        consumer: &str,
        source: DatabaseName,
        target: DatabaseName,
        find: impl Fn(F::Op, &LoggedOp) -> Option<T> + Send + 'static,
    ) -> Result<Option<T>, StoreError>
    where
        F: OpFamily,
        T: Send + 'static,
    {
        let found = self.past_watermark(consumer, source, target, move |connection, after| {
            let mut select = connection.prepare(&format!(
                "SELECT {OPLOG_COLUMNS} FROM oplog NOT INDEXED
                 WHERE seq > ?1 AND family = ?2 ORDER BY seq"
            ))?;
            for entry in select.query_map((after, F::ID.code()), logged_op)? {
                let entry = entry?;
                match F::decode(entry.variant, entry.version, &entry.payload) {
                    Ok(op) => match find(op, &entry) {
                        None => {}
                        found => return Ok(Ok(found)),
                    },
                    Err(error) => return Ok(Err(error)),
                }
            }
            Ok(Ok(None))
        });
        Ok(found.await??)
    }

    /// What `read` finds in the database `source`, given the position of the watermark
    /// `target` holds for `consumer`, or -1 before the first, unless the log was
    /// truncated past that.
    async fn past_watermark<T: Send + 'static>(
        &self,
        consumer: &str,
        source: DatabaseName,
        target: DatabaseName,
        read: impl FnOnce(&Connection, i64) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, StoreError> {
        let watermark = self.watermark(consumer, source, target).await?;
        let found = self.read_aside(source, move |connection| {
            match behind_truncation(watermark, read_truncation_floor(connection)?) {
                Some(floor) => Ok(Err(floor)),
                None => {
                    let after = watermark.map_or(Ok(-1), sql_position)?;
                    read(connection, after).map(Ok)
                }
            }
        });
        found.await?.map_err(|floor| StoreError::HistoryTruncated {
            consumer: consumer.to_owned(),
            from: source,
            into: target,
            watermark,
            floor,
        })
    }
}

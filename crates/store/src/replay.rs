//! Replay (AD-5 Replay, NFR-15): a database's recorded `oplog`, as encoded
//! envelopes, applied in order onto an empty database of the same kind
//! through each family's `apply`, with the recorded position, time, actor
//! and origin, so the new database holds the same op-logged rows and the
//! same `oplog`, gaps of the `seq` included. Nothing runs a family's
//! `prepare` (the recorded payloads are already prepared) or reads a
//! clock. Derived tables are then rebuilt with their builders, and every
//! watermark the database holds for its own `oplog` is set to the position
//! reached, so consumers do not repeat effects the replayed ops contain.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use rusqlite::{Connection, Transaction};
use tabellarius_types::family::FamilyId;
use tabellarius_types::limits::REPLAY_ENTRIES_PER_TRANSACTION;

use crate::Store;
use crate::accounts::FreshnessCheck;
use crate::consumers::{OPLOG_COLUMNS, logged_op, write_watermark};
use crate::database::{Database, DatabaseName};
use crate::envelope::Envelope;
use crate::error::StoreError;
use crate::freshness;
use crate::intents::records_intents;
use crate::ops::{DatabaseKind, OpFamily, Seq, encode_payload};
use crate::pool::OnPool;
use crate::registry::{FamilyEntry, Registry};
use crate::sequence::SequenceFamily;
use crate::tx::{Scope, Tx};
use crate::writer::{Step, last_seq, raise_high_water, settle, to_sql_integer};

/// A recorded entry checked for replay, with its family.
struct Recorded<'r> {
    envelope: Envelope,
    family: &'r FamilyEntry,
}

/// Decodes and checks the recorded entry at `index`, which must be past
/// `floor`: it decodes, names an op this registry knows for this kind of
/// database ([`StoreError::UnknownOp`] otherwise), carries an actor within
/// the cap, and lies past the entry before it and past any raise before
/// it. Returns it with the position the next entry must be past.
fn check_recorded<'r>(
    database: &Database,
    registry: &'r Registry,
    index: usize,
    bytes: &[u8],
    floor: u64,
) -> Result<(Recorded<'r>, u64), StoreError> {
    let name = database.name();
    let malformed = |reason: String| StoreError::ReplayMalformed {
        database: name,
        index,
        reason,
    };
    let envelope = Envelope::decode(bytes).map_err(|error| malformed(error.to_string()))?;
    if envelope.seq == 0 || to_sql_integer(envelope.seq).is_err() {
        return Err(malformed(format!(
            "position {} is outside the oplog's range",
            envelope.seq
        )));
    }
    if !envelope.actor.fits() {
        return Err(malformed(
            "its actor's reason or client is longer than the cap".to_owned(),
        ));
    }
    let (family, variant, version) = (envelope.family, envelope.variant, envelope.version);
    let unknown = || StoreError::UnknownOp {
        database: database.path().to_path_buf(),
        family,
        variant,
        version,
    };
    if !registry.knows(name.kind(), family, variant, version) {
        if registry.reads(family, variant, version) {
            return Err(malformed(format!(
                "its op belongs to another kind of database than {name}"
            )));
        }
        return Err(unknown());
    }
    if envelope.seq <= floor {
        return Err(StoreError::ReplayOutOfOrder {
            database: name,
            previous: Seq(floor),
            seq: Seq(envelope.seq),
        });
    }
    let raised = if family == FamilyId::SEQUENCE.code() {
        SequenceFamily::decode(variant, version, &envelope.payload)
            .map_err(|error| malformed(error.to_string()))?
            .above()
    } else {
        0
    };
    let next_floor = envelope.seq.max(raised);
    let family = registry.family(family).ok_or_else(unknown)?;
    Ok((Recorded { envelope, family }, next_floor))
}

/// Applies `recorded` through its family's `apply`, in the scope a writer
/// gives it; returns the value it raises the `seq` above, for a sequence
/// raise.
fn apply_recorded(
    database: &Database,
    registry: &Registry,
    transaction: &Transaction<'_>,
    recorded: &Recorded<'_>,
) -> Result<Option<u64>, StoreError> {
    let kind = database.name().kind();
    let envelope = &recorded.envelope;
    let guard = database.guard();
    guard.clear_denial();
    let applied = {
        let _scope = guard.enter(Scope::Apply {
            writes: recorded.family.owned(kind),
            unreadable: registry.journal_tables(kind),
        });
        let tx = Tx::new(transaction, guard);
        catch_unwind(AssertUnwindSafe(|| {
            (recorded.family.replay)(envelope.variant, envelope.version, &envelope.payload, &tx)
        }))
    };
    settle(Step::Apply, applied, guard.denial()).map_err(|source| StoreError::ReplayFailed {
        database: database.name(),
        seq: Seq(envelope.seq),
        family: recorded.family.id,
        source,
    })
}

/// Appends `envelope` to the `oplog` as recorded; `principal` is its
/// principal, encoded.
fn log_recorded(
    transaction: &Transaction<'_>,
    envelope: &Envelope,
    principal: &[u8],
) -> rusqlite::Result<()> {
    transaction.execute(
        "INSERT INTO oplog (seq, family, variant, version, origin, principal, reason, client, at, payload)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            to_sql_integer(envelope.seq)?,
            envelope.family,
            envelope.variant,
            envelope.version,
            envelope.origin.code(),
            principal,
            envelope.actor.reason,
            envelope.actor.client,
            envelope.at,
            envelope.payload,
        ],
    )?;
    Ok(())
}

/// Whether the bookkeeping a replay sets, or that only a running database
/// gathers, is empty: no watermark, snapshot position, truncation floor or
/// applied intent, and no intent in a database of a kind recording them.
fn bookkeeping_is_empty(connection: &Connection, kind: DatabaseKind) -> rusqlite::Result<bool> {
    let empty: bool = connection.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM store_consumer_watermarks)
            AND NOT EXISTS (SELECT 1 FROM store_snapshot_position)
            AND NOT EXISTS (SELECT 1 FROM store_oplog_truncated)
            AND NOT EXISTS (SELECT 1 FROM store_applied_intents)",
        [],
        |row| row.get(0),
    )?;
    if !empty || !records_intents(kind) {
        return Ok(empty);
    }
    connection.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM store_intents)",
        [],
        |row| row.get(0),
    )
}

/// Replays `recorded` onto `database`, in transactions of
/// `entries_per_transaction` entries; returns the position reached.
///
/// A first pass checks every entry, one at a time, keeping none; a second
/// decodes and applies one transaction's entries at a time, so the log is
/// held decoded a chunk at a time, never whole.
///
/// The first transaction refuses a database whose `oplog` or bookkeeping
/// is not empty and marks the replay in progress; each later one first
/// checks that the `oplog`'s high-water mark is where the previous one
/// left it, so a database something else wrote to meanwhile is refused.
fn replay_on(
    on_pool: &OnPool,
    database: &Database,
    registry: &Registry,
    recorded: &[Vec<u8>],
    entries_per_transaction: usize,
) -> Result<Option<Seq>, StoreError> {
    let mut floor = 0;
    for (index, bytes) in recorded.iter().enumerate() {
        floor = check_recorded(database, registry, index, bytes, floor)?.1;
    }
    let name = database.name();
    let per_transaction = entries_per_transaction.max(1);
    let chunks: Vec<(usize, &[Vec<u8>])> = if recorded.is_empty() {
        vec![(0, &[])]
    } else {
        recorded
            .chunks(per_transaction)
            .enumerate()
            .map(|(chunk, entries)| (chunk * per_transaction, entries))
            .collect()
    };
    let last_chunk = chunks.len() - 1;
    let mut high_water = 0;
    let mut floor = 0;
    let mut reached = None;
    for (chunk_index, (first, chunk)) in chunks.into_iter().enumerate() {
        let expected = high_water;
        high_water = database.write(on_pool, |transaction| {
            let sql = || StoreError::sql(database.path());
            if last_seq(on_pool, transaction).map_err(sql())? != expected {
                return Err(StoreError::ReplayTargetNotEmpty { database: name });
            }
            if chunk_index == 0 {
                if !bookkeeping_is_empty(transaction, name.kind()).map_err(sql())? {
                    return Err(StoreError::ReplayTargetNotEmpty { database: name });
                }
                transaction
                    .execute(
                        "INSERT INTO store_replay_in_progress (singleton) VALUES (0)",
                        [],
                    )
                    .map_err(sql())?;
            }
            let mut high_water = expected;
            for (offset, bytes) in chunk.iter().enumerate() {
                let (recorded, next_floor) =
                    check_recorded(database, registry, first + offset, bytes, floor)?;
                floor = next_floor;
                let raised = apply_recorded(database, registry, transaction, &recorded)?;
                let principal = encode_payload(&recorded.envelope.actor.principal)?;
                log_recorded(transaction, &recorded.envelope, &principal).map_err(sql())?;
                high_water = high_water
                    .max(recorded.envelope.seq)
                    .max(raised.unwrap_or(0));
                reached = Some(Seq(recorded.envelope.seq));
            }
            raise_high_water(on_pool, transaction, high_water).map_err(sql())?;
            if chunk_index == last_chunk
                && let Some(reached) = reached
            {
                for consumer in registry
                    .consumers()
                    .filter(|consumer| consumer.reads_into(name, name))
                {
                    write_watermark(transaction, consumer.id, name, reached).map_err(sql())?;
                }
            }
            Ok(high_water)
        })?;
        database.freshness.advance(high_water);
    }
    Ok(reached)
}

impl Store {
    /// The `oplog` of `name`, each entry encoded as an envelope, oldest
    /// first: what [`Store::replay`] takes. An account database opens for
    /// it.
    pub async fn recorded_oplog(&self, name: DatabaseName) -> Result<Vec<Vec<u8>>, StoreError> {
        let logged = self
            .read(name, |connection| {
                connection
                    .prepare(&format!("SELECT {OPLOG_COLUMNS} FROM oplog ORDER BY seq"))?
                    .query_map([], logged_op)?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        logged
            .iter()
            .map(|op| op.to_envelope_bytes().map_err(StoreError::from))
            .collect()
    }

    /// Replays `recorded`, a database's `oplog` as [`Store::recorded_oplog`]
    /// gives it, onto `name`, an empty database of the same kind; returns
    /// the position reached, `None` for an empty log.
    ///
    /// Every entry is checked before anything is written: an op this
    /// build's registry does not know for this kind of database refuses
    /// the replay ([`StoreError::UnknownOp`]), and so do an entry that does
    /// not decode and an entry that is not past the one before it, or past
    /// the value a raise before it moved the `seq` above
    /// ([`StoreError::ReplayOutOfOrder`]). Each op is then applied through
    /// its family's `apply` and logged with its recorded position, time,
    /// actor and origin, in transactions of
    /// [`REPLAY_ENTRIES_PER_TRANSACTION`] entries; a sequence raise moves
    /// the `seq` as it did, so the next entry lands where it would have.
    /// The last transaction sets every watermark `name` holds for its own
    /// `oplog` to the position reached; every derived table of `name` is
    /// then rebuilt with its builder. `server.keys` and journal tables are
    /// not touched.
    ///
    /// A database whose `oplog` is not empty, that holds a watermark, a
    /// snapshot position, a truncation floor, an intent or an applied
    /// intent, or that another write reaches while the replay runs, is
    /// refused
    /// ([`StoreError::ReplayTargetNotEmpty`]). So is a database an open
    /// intent of `global.db` or `queue.db` may still apply a follow-up in,
    /// and a home holding open intents ([`StoreError::ReplayIntentOpen`]):
    /// the replay would restore the follow-up's ops without the record
    /// that keeps it from being applied again. The first transaction marks
    /// the replay in progress and the mark is cleared once the derived
    /// tables are rebuilt: a replay that fails part way leaves the mark
    /// with the transactions it committed, and the database is refused at
    /// its next open ([`StoreError::ReplayUnfinished`]); it is discarded
    /// and the replay starts again on an empty one.
    ///
    /// An account database whose op log is empty opens for the replay even
    /// when `global.db` records its progress (story 1.20); a replay whose
    /// log stops below that record, at the restore epoch the database holds
    /// once the replay's transactions are in, leaves the mark and is
    /// refused ([`StoreError::StaleCopy`]): the log is older than the
    /// database it rebuilds. An account database this replay opened is
    /// closed again whenever the replay fails, so nothing serves it until
    /// an open with every check.
    pub async fn replay(
        &self,
        name: DatabaseName,
        recorded: Vec<Vec<u8>>,
    ) -> Result<Option<Seq>, StoreError> {
        self.replay_with(name, recorded, REPLAY_ENTRIES_PER_TRANSACTION)
            .await
    }

    /// [`Store::replay`] in transactions of `entries_per_transaction`
    /// entries.
    pub(crate) async fn replay_with(
        &self,
        name: DatabaseName,
        recorded: Vec<Vec<u8>>,
        entries_per_transaction: usize,
    ) -> Result<Option<Seq>, StoreError> {
        self.refuse_replay_under_open_intents(name).await?;
        let (database, opened_here) = match name {
            DatabaseName::Account(account) => {
                self.account_database_checked(account, true, FreshnessCheck::AcceptEmpty)
                    .await?
            }
            DatabaseName::Global | DatabaseName::Queue => (self.database(name).await?, false),
            DatabaseName::Shadow => return Err(StoreError::NotOpLogged { database: name }),
        };
        let replayed = self
            .replay_onto(
                name,
                Arc::clone(&database),
                recorded,
                entries_per_transaction,
            )
            .await;
        if replayed.is_err()
            && opened_here
            && let DatabaseName::Account(account) = name
        {
            self.evict_account(account, &database).await;
        }
        replayed
    }

    /// The replay of [`Store::replay_with`] onto `database`, open.
    async fn replay_onto(
        &self,
        name: DatabaseName,
        database: Arc<Database>,
        recorded: Vec<Vec<u8>>,
        entries_per_transaction: usize,
    ) -> Result<Option<Seq>, StoreError> {
        let registry = Arc::clone(&self.state()?.registry);
        let replayed = Arc::clone(&registry);
        let replaying = Arc::clone(&database);
        let reached = self
            .pool
            .run(move |on_pool| {
                replay_on(
                    on_pool,
                    &replaying,
                    &replayed,
                    &recorded,
                    entries_per_transaction,
                )
            })
            .await?;
        for family in registry.families() {
            for derived in family
                .derived
                .iter()
                .filter(|derived| derived.database == name.kind())
            {
                self.rebuild_derived(name, derived.name).await?;
            }
        }
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| {
                database.write(on_pool, |transaction| {
                    // The restore story writes a new epoch in the replay's
                    // first transaction: the check is at the epoch now.
                    database
                        .freshness
                        .set_epoch(freshness::read_epoch(transaction, database.path())?);
                    freshness::refuse_if_stale(
                        name,
                        database.freshness.progress(),
                        database.freshness.recorded(),
                        freshness::recorder(name),
                    )?;
                    transaction
                        .execute("DELETE FROM store_replay_in_progress", [])
                        .map_err(StoreError::sql(database.path()))?;
                    Ok(())
                })?;
                if let DatabaseName::Account(account) = name {
                    let head = database.freshness.progress().head;
                    state.events.publish(account, head);
                }
                // Counted, and reported by the next maintenance call.
                let _ = freshness::record_progress(
                    on_pool,
                    &state,
                    &database,
                    freshness::Recording::Now,
                );
                Ok::<_, StoreError>(())
            })
            .await?;
        Ok(reached)
    }
}

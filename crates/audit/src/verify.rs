//! The walk that checks the chain.

use std::fmt;

use tabellarius_crypto::MacKey;
use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::limits::AUDIT_VERIFY_PAGE_ENTRIES;

use crate::chain::{FIRST, FORMAT, Fields, GENESIS};
use crate::end::{READ_END, StoredEnd, generation};

/// What [`verify`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    /// Every entry is there, as it was recorded.
    Intact {
        /// How many there are.
        entries: u64,
    },
    /// The log was altered.
    Broken(Failure),
}

/// The first thing wrong with the log, in the order of the entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// An entry stands before the first position, where none is ever
    /// recorded.
    BeforeFirst {
        /// Its position, 0 or less.
        position: i64,
    },
    /// The entry is not the one that was recorded after the entry before
    /// it.
    Altered {
        /// Its position.
        entry: u64,
    },
    /// Entries are gone.
    Missing {
        /// The position of the first.
        first: u64,
        /// The position of the last.
        last: u64,
    },
    /// The entry names a server key generation that is not live, so it
    /// cannot be checked. A generation an entry names is never retired:
    /// the entry was altered, or `server.keys` is not the one it was
    /// recorded under.
    UnknownKey {
        /// Its position.
        entry: u64,
    },
    /// Every entry found verifies, but the row recording the last one is
    /// missing, was altered or names another: entries may be missing after
    /// the last found.
    End {
        /// The position of the last entry found, 0 when there is none.
        last_found: u64,
    },
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::BeforeFirst { position } => write!(
                formatter,
                "an entry was added at position {position}, before the first"
            ),
            Failure::Altered { entry } => write!(formatter, "entry {entry} was altered"),
            Failure::Missing { first, last } if first == last => {
                write!(formatter, "entry {first} is missing")
            }
            Failure::Missing { first, last } => {
                write!(formatter, "entries {first} to {last} are missing")
            }
            Failure::UnknownKey { entry } => write!(
                formatter,
                "entry {entry} cannot be checked: the server key generation it names is not live"
            ),
            Failure::End { last_found: 0 } => formatter.write_str(
                "the record of the last entry does not verify and there is no entry: all of them may be missing",
            ),
            Failure::End { last_found } => write!(
                formatter,
                "the record of the last entry does not match entry {last_found}, the last one found: entries after it may be missing"
            ),
        }
    }
}

/// An entry as stored.
struct StoredEntry {
    position: i64,
    format: i64,
    generation: i64,
    at_unix_ms: i64,
    actor_kind: Vec<u8>,
    actor: Option<Vec<u8>>,
    reason: Option<Vec<u8>>,
    client: Option<Vec<u8>>,
    action: Vec<u8>,
    target_kind: Vec<u8>,
    target: Vec<u8>,
    old_value: Option<Vec<u8>>,
    new_value: Option<Vec<u8>>,
    weakens_security: i64,
    mac: Vec<u8>,
}

impl StoredEntry {
    fn fields(&self) -> Fields<'_> {
        Fields {
            position: self.position,
            generation: self.generation,
            at_unix_ms: self.at_unix_ms,
            actor_kind: &self.actor_kind,
            actor: self.actor.as_deref(),
            reason: self.reason.as_deref(),
            client: self.client.as_deref(),
            action: &self.action,
            target_kind: &self.target_kind,
            target: &self.target,
            old_value: self.old_value.as_deref(),
            new_value: self.new_value.as_deref(),
            weakens_security: self.weakens_security,
        }
    }
}

/// Whether the log ends in a way an entry can be appended to, the cheap part
/// of [`verify`]: an audited action is refused when it does not.
pub async fn end_verifies(store: &Store) -> Result<bool, StoreError> {
    let end = read_end(store).await?;
    let mut keys = Keys {
        store,
        latest: None,
    };
    let key = match &end.recorded {
        Some(recorded) => keys.of(recorded.generation)?,
        None => None,
    };
    Ok(end.next_place(key).is_some())
}

/// Checks the whole log and returns the first thing wrong with it.
///
/// The entries are read in pages of [`AUDIT_VERIFY_PAGE_ENTRIES`] through
/// the read pool, so nothing waits for the walk; those appended after it
/// started are left to the next one. An error means the log could not be
/// read, not that it was altered.
pub async fn verify(store: &Store) -> Result<Verification, StoreError> {
    let end = read_end(store).await?;
    if let Some(position) = end.first.filter(|first| *first < FIRST) {
        return Ok(Verification::Broken(Failure::BeforeFirst { position }));
    }
    let mut keys = Keys {
        store,
        latest: None,
    };
    let unrecorded = end.recorded.is_none();
    let recorded = match end.recorded {
        Some(recorded) if recorded.verifies(keys.of(recorded.generation)?) => Some(recorded),
        _ => None,
    };
    let recorded_last = recorded.as_ref().map_or(0, |recorded| recorded.position);
    let through = end.last.unwrap_or(0).max(recorded_last);

    let mut previous = GENESIS.to_vec();
    let mut expected = FIRST;
    while expected <= through {
        let page = read_page(store, expected, through).await?;
        if page.is_empty() {
            return Ok(missing(expected, through));
        }
        for entry in page {
            if entry.position != expected {
                return Ok(missing(expected, entry.position - 1));
            }
            let Some(key) = keys.of(entry.generation)? else {
                return Ok(Verification::Broken(Failure::UnknownKey {
                    entry: number(expected),
                }));
            };
            let encoded = entry.fields().encode(&previous);
            if entry.format != FORMAT || key.verify(&encoded, &entry.mac).is_err() {
                return Ok(Verification::Broken(Failure::Altered {
                    entry: number(expected),
                }));
            }
            previous = entry.mac;
            expected += 1;
        }
    }

    let ends_as_recorded = match &recorded {
        Some(recorded) => recorded.position == through && recorded.entry_mac == previous,
        // An empty log records no end.
        None => unrecorded && end.last.is_none(),
    };
    Ok(if ends_as_recorded {
        Verification::Intact {
            entries: number(through),
        }
    } else {
        Verification::Broken(Failure::End {
            last_found: number(through),
        })
    })
}

fn missing(first: i64, last: i64) -> Verification {
    Verification::Broken(Failure::Missing {
        first: number(first),
        last: number(last),
    })
}

/// A position the walk goes through, as shown.
fn number(position: i64) -> u64 {
    position.unsigned_abs()
}

/// The audit keys of a walk: it goes through each generation once, in
/// order.
struct Keys<'a> {
    store: &'a Store,
    latest: Option<(i64, MacKey)>,
}

impl Keys<'_> {
    /// The key of the generation a row holds as `stored`, none when it is
    /// not live.
    fn of(&mut self, stored: i64) -> Result<Option<&MacKey>, StoreError> {
        if self
            .latest
            .as_ref()
            .is_none_or(|(latest, _)| *latest != stored)
        {
            let Some(named) = generation(stored) else {
                return Ok(None);
            };
            match self.store.audit_verification_key(named) {
                Ok(key) => self.latest = Some((stored, key)),
                Err(StoreError::Key(_)) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Ok(self.latest.as_ref().map(|(_, key)| key))
    }
}

async fn read_end(store: &Store) -> Result<StoredEnd, StoreError> {
    store
        .read(DatabaseName::Global, |connection| {
            connection.query_row(READ_END, [], |row| {
                Ok(StoredEnd::from_columns((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                )))
            })
        })
        .await
}

/// The entries from `from` to `through`, a page at most. Texts are read as
/// bytes: one that is no longer UTF-8 is an altered entry, not a failure to
/// read.
async fn read_page(store: &Store, from: i64, through: i64) -> Result<Vec<StoredEntry>, StoreError> {
    store
        .read(DatabaseName::Global, move |connection| {
            connection
                .prepare(
                    "SELECT position, format, key_generation, at_unix_ms,
                         CAST(actor_kind AS BLOB), CAST(actor AS BLOB),
                         CAST(reason AS BLOB), CAST(client AS BLOB),
                         CAST(action AS BLOB), CAST(target_kind AS BLOB),
                         CAST(target AS BLOB), CAST(old_value AS BLOB),
                         CAST(new_value AS BLOB), weakens_security, mac
                     FROM audit_entries WHERE position BETWEEN ?1 AND ?2
                     ORDER BY position LIMIT ?3",
                )?
                .query_map((from, through, AUDIT_VERIFY_PAGE_ENTRIES), |row| {
                    Ok(StoredEntry {
                        position: row.get(0)?,
                        format: row.get(1)?,
                        generation: row.get(2)?,
                        at_unix_ms: row.get(3)?,
                        actor_kind: row.get(4)?,
                        actor: row.get(5)?,
                        reason: row.get(6)?,
                        client: row.get(7)?,
                        action: row.get(8)?,
                        target_kind: row.get(9)?,
                        target: row.get(10)?,
                        old_value: row.get(11)?,
                        new_value: row.get(12)?,
                        weakens_security: row.get(13)?,
                        mac: row.get(14)?,
                    })
                })?
                .collect()
        })
        .await
}

//! What the tables hold when the server starts, each row checked.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::sending::SendingLimits;

use crate::ops::id_of;
use crate::{Attributes, SendingIdentity, Snapshot};

/// The Sending identities cannot be loaded, so the server must not start.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// This build refuses a row: an identity would sign in from more places, or
    /// send as less, than was asked for if the server went without it.
    #[error("the stored {what} of the Sending identity {identity} is refused: {problem}")]
    Row {
        /// What the row holds.
        what: &'static str,
        /// The number of the identity it is about.
        identity: i64,
        /// What is wrong with it.
        problem: String,
    },
}

/// What the rows of a table that names an identity hold.
type Texts = Vec<(i64, String)>;

struct Row {
    id: i64,
    name: String,
    kind: String,
    is_suspended: bool,
    limits: SendingLimits,
    created_at_unix_ms: i64,
}

fn read<T: TryFrom<String, Error = String>>(
    what: &'static str,
    identity: i64,
    text: String,
) -> Result<T, LoadError> {
    T::try_from(text).map_err(|problem| LoadError::Row {
        what,
        identity,
        problem,
    })
}

/// The values of `texts`, by the identity they are of.
fn sets<T: TryFrom<String, Error = String> + Ord>(
    what: &'static str,
    texts: Texts,
) -> Result<BTreeMap<i64, BTreeSet<T>>, LoadError> {
    let mut sets: BTreeMap<i64, BTreeSet<T>> = BTreeMap::new();
    for (identity, text) in texts {
        let value = read(what, identity, text)?;
        sets.entry(identity).or_default().insert(value);
    }
    Ok(sets)
}

pub(crate) async fn snapshot(store: &Store) -> Result<Snapshot, LoadError> {
    let (rows, senders, sources) = store
        .read(DatabaseName::Global, |connection| {
            let texts = |sql| -> Result<Texts, _> {
                connection
                    .prepare(sql)?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            };
            let rows: Result<Vec<Row>, _> = connection
                .prepare(
                    "SELECT id, name, type, suspended, per_minute, per_hour, per_day,
                            per_message, queue_expiry_seconds, created_at
                     FROM sending_identities",
                )?
                .query_map([], |row| {
                    Ok(Row {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        kind: row.get(2)?,
                        is_suspended: row.get(3)?,
                        limits: SendingLimits {
                            per_minute: row.get(4)?,
                            per_hour: row.get(5)?,
                            per_day: row.get(6)?,
                            per_message: row.get(7)?,
                            queue_expiry_seconds: row.get(8)?,
                        },
                        created_at_unix_ms: row.get(9)?,
                    })
                })?
                .collect();
            Ok((
                rows?,
                texts(
                    "SELECT identity, local_part || '@' || domain FROM sending_identity_senders",
                )?,
                texts("SELECT identity, network FROM sending_identity_sources")?,
            ))
        })
        .await?;
    let mut senders = sets("sender", senders)?;
    let mut sources = sets("source", sources)?;
    let mut identities = BTreeMap::new();
    for row in rows {
        let refused = |what, problem| LoadError::Row {
            what,
            identity: row.id,
            problem,
        };
        let id: SendingIdentityId =
            id_of(row.id).ok_or_else(|| refused("id", "it is none".to_owned()))?;
        let attributes = Attributes {
            senders: senders.remove(&row.id).unwrap_or_default(),
            sources: sources.remove(&row.id).unwrap_or_default(),
            limits: row.limits,
        };
        attributes
            .check()
            .map_err(|refusal| refused("row", refusal.to_string()))?;
        let identity = SendingIdentity {
            name: read("name", row.id, row.name)?,
            kind: read("type", row.id, row.kind)?,
            is_suspended: row.is_suspended,
            attributes,
            created_at_unix_ms: row.created_at_unix_ms,
        };
        identities.insert(id, Arc::new(identity));
    }
    Ok(Snapshot { identities })
}

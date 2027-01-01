//! The alerts `global.db` holds: what a listing shows, and what is pruned.

use tabellarius_store::{Batch, DatabaseName, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::{AlertKey, AlertKind};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{ALERT_RETENTION, ALERTS_LISTED_MAX};

use crate::{AlertFamily, AlertOp, PruneAlerts};

/// An alert as `global.db` holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAlert {
    /// The stored name of its kind, which an older build may have known and
    /// this one not.
    pub kind: String,
    /// What it is about, among those of its kind.
    pub subject: String,
    /// What the Administrator reads.
    pub text: String,
    /// When it was raised, UTC Unix milliseconds.
    pub raised_at_unix_ms: i64,
    /// When its condition ended; `None` while it is open.
    pub cleared_at_unix_ms: Option<i64>,
}

/// What [`list`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The open alerts, the latest raised first, then the cleared ones, the
    /// latest cleared first: at most [`ALERTS_LISTED_MAX`] in all.
    pub alerts: Vec<StoredAlert>,
    /// The cleared alerts left out.
    pub omitted: u64,
}

/// The alerts `store` holds.
pub async fn list(store: &Store) -> Result<Listing, StoreError> {
    store
        .read(DatabaseName::Global, |connection| {
            // One statement: an alert stored between two would count as left out.
            let mut stored = 0_u64;
            let alerts = connection
                .prepare(
                    "SELECT kind, subject, text, raised_at, cleared_at, count(*) OVER ()
                     FROM alerts
                     ORDER BY cleared_at IS NOT NULL, cleared_at DESC, raised_at DESC, id DESC
                     LIMIT ?1",
                )?
                .query_map([ALERTS_LISTED_MAX as i64], |row| {
                    stored = row.get::<_, i64>(5)?.unsigned_abs();
                    Ok(StoredAlert {
                        kind: row.get(0)?,
                        subject: row.get(1)?,
                        text: row.get(2)?,
                        raised_at_unix_ms: row.get(3)?,
                        cleared_at_unix_ms: row.get(4)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Listing {
                omitted: stored.saturating_sub(alerts.len() as u64),
                alerts,
            })
        })
        .await
}

/// What the open alerts of a store are about.
pub(crate) struct Open {
    /// Each with its text.
    pub(crate) known: Vec<(AlertKey, String)>,
    /// The kinds and subjects no check of this build ever looks at again.
    pub(crate) forgotten: Vec<(String, String)>,
}

/// What the open alerts of `store` are about.
pub(crate) async fn open(store: &Store) -> Result<Open, StoreError> {
    let stored = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare("SELECT kind, subject, text FROM alerts WHERE cleared_at IS NULL")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<Result<Vec<(String, String, String)>, _>>()
        })
        .await?;
    let mut open = Open {
        known: Vec::new(),
        forgotten: Vec::new(),
    };
    for (kind, subject, text) in stored {
        match known(store, &kind, &subject)? {
            Some(key) => open.known.push((key, text)),
            None => open.forgotten.push((kind, subject)),
        }
    }
    Ok(open)
}

/// The key of the alert of `kind` about `subject`, `None` when this build
/// has nothing that checks its condition.
fn known(store: &Store, kind: &str, subject: &str) -> Result<Option<AlertKey>, StoreError> {
    let Some(kind) = AlertKind::from_name(kind) else {
        return Ok(None);
    };
    let key = AlertKey::new(kind, subject);
    let checked = match kind {
        AlertKind::ConsumerLag => match key.consumer() {
            Some(consumer) => store.registers_consumer(consumer)?,
            None => false,
        },
        AlertKind::IntentOpen => key.intent().is_some(),
        AlertKind::OpLogGrowth
        | AlertKind::IntentsOpen
        | AlertKind::InboundRecords
        | AlertKind::InboundRecordsUnread
        | AlertKind::InboundRecordsFull
        | AlertKind::DnsValidation
        | AlertKind::BlocklistCode
        | AlertKind::ReputationTest
        | AlertKind::CertificateExpiry
        | AlertKind::DnsRecord
        | AlertKind::ShadowCopies
        | AlertKind::ShadowEnd
        | AlertKind::SpamLayer
        | AlertKind::SpamLayerPanics
        | AlertKind::SpamLearning
        | AlertKind::DomainsUnsigned
        | AlertKind::SendingPolicy => true,
        AlertKind::DomainUnsigned => key.unsigned_domain().is_some(),
        AlertKind::SpamRestart => key.restarted_at().is_some(),
    };
    Ok(checked.then_some(key))
}

/// Deletes the alerts of `store` that cleared more than [`ALERT_RETENTION`]
/// before `now_unix_ms`; nothing is committed when there is none.
pub async fn prune(store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
    let retention = milliseconds(ALERT_RETENTION);
    let cutoff = now_unix_ms.saturating_sub(retention);
    let due = store
        .read(DatabaseName::Global, move |connection| {
            connection.query_row(
                "SELECT EXISTS (SELECT 1 FROM alerts WHERE cleared_at < ?1)",
                [cutoff],
                |row| row.get(0),
            )
        })
        .await?;
    if due {
        let prune = AlertOp::PruneAlerts(PruneAlerts {
            cleared_before_unix_ms: cutoff,
        });
        store
            .submit(DatabaseName::Global, batch([prune], now_unix_ms))
            .await?;
    }
    Ok(())
}

/// A batch of `ops`, made by the server itself.
pub(crate) fn batch(ops: impl IntoIterator<Item = AlertOp>, at_unix_ms: i64) -> Batch {
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms);
    for op in ops {
        batch.push::<AlertFamily>(op);
    }
    batch
}

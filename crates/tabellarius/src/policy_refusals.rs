//! Tells the Administrator of the Sending identities whose mail the policy of a
//! receiver refused lately.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tabellarius_alert::Alerts;
use tabellarius_identity::Identities;
use tabellarius_queue::{PolicyFailures, policy_failures};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertKind, AlertSink as _};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    POLICY_FAILURE_ALERT_SPAN, POLICY_FAILURE_CHECK_INTERVAL, POLICY_FAILURE_TOLD_INTERVAL,
};
use tokio::time::sleep;

use crate::logging::describe;

/// What the open alert of an identity said last.
struct Told {
    /// When an hour of it began, UTC Unix milliseconds.
    since_unix_ms: i64,
    /// The code it gave then.
    last_code: String,
    /// Whether it gave another one since. That happens once: codes may alternate.
    is_another_told: bool,
}

/// That of each open alert.
type AllTold = BTreeMap<SendingIdentityId, Told>;

/// Checks every [`POLICY_FAILURE_CHECK_INTERVAL`], for ever, the first time at
/// once.
pub(crate) async fn watch(
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    identities: Arc<Identities>,
    alerts: Arc<Alerts>,
) {
    let mut all_told = AllTold::new();
    loop {
        let now = clock.now_unix_ms();
        if let Err(error) = check(&store, now, &identities, &alerts, &mut all_told).await {
            tracing::error!(
                "the failures of outgoing mail cannot be read: {}",
                describe(&error)
            );
        }
        sleep(POLICY_FAILURE_CHECK_INTERVAL).await;
    }
}

/// Raises the alert of each identity with such failures in the last
/// [`POLICY_FAILURE_ALERT_SPAN`], and clears the others: those of an identity
/// that was deleted too, since nobody can do anything about it any more.
///
/// An open one is worded again every [`POLICY_FAILURE_TOLD_INTERVAL`], and once in
/// between for another code: the number and the domains change all the time, and
/// each wording is a commit.
async fn check(
    store: &Store,
    now_unix_ms: i64,
    identities: &Identities,
    alerts: &Alerts,
    all_told: &mut AllTold,
) -> Result<(), StoreError> {
    let since = now_unix_ms.saturating_sub(milliseconds(POLICY_FAILURE_ALERT_SPAN));
    let failures = policy_failures(store, since, now_unix_ms).await?;
    let snapshot = identities.snapshot();
    let open: Vec<AlertKey> = alerts.open(AlertKind::SendingPolicy);
    let mut found = BTreeMap::new();
    for (id, failed) in failures {
        let Some(identity) = snapshot.get(id) else {
            continue;
        };
        let PolicyFailures {
            recipients,
            last_code,
            domains,
        } = failed;
        let key = AlertKey::sending_policy(id);
        let told = all_told.remove(&id).filter(|told| {
            let lasts = POLICY_FAILURE_TOLD_INTERVAL.as_millis();
            u128::from(told.since_unix_ms.abs_diff(now_unix_ms)) < lasts
                // One there was no room for is raised again.
                && open.contains(&key)
        });
        let telling = match told {
            Some(told) if told.is_another_told || told.last_code == last_code => {
                found.insert(id, told);
                continue;
            }
            Some(told) => Told {
                is_another_told: true,
                ..told
            },
            None => Told {
                since_unix_ms: now_unix_ms,
                last_code: last_code.clone(),
                is_another_told: false,
            },
        };
        alerts.raise(Alert::SendingRefusedForPolicy {
            identity: id,
            name: identity.name.to_string(),
            recipients,
            last_code,
            domains,
        });
        found.insert(id, telling);
    }
    let of_found: BTreeSet<_> = found
        .keys()
        .copied()
        .map(AlertKey::sending_policy)
        .collect();
    for key in open.iter().filter(|key| !of_found.contains(key)) {
        alerts.clear(key);
    }
    *all_told = found;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;

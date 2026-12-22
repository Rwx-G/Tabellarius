//! The systemd watchdog (AD-30): the service manager is told the server is
//! alive only after a round trip through the writer of every open database,
//! so a stuck writer gets the process restarted.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_store::{DatabaseName, Store, StoreError};
use tokio::time::sleep;

/// Pings through `ping` for as long as the store is open, after each round
/// in which every writer answered within half of `period`, the
/// `WatchdogSec=` of the unit. The next round starts a quarter of it later,
/// or a sixteenth when a writer was late: one that answers again before the
/// period ends still gets its ping in time.
pub(crate) async fn run(store: Arc<Store>, period: Duration, ping: impl Fn()) {
    let mut reported = Vec::new();
    while let Ok(stuck) = stuck_writers(&store, period / 2).await {
        if stuck.is_empty() {
            ping();
        }
        for database in stuck.iter().filter(|name| !reported.contains(*name)) {
            tracing::error!(%database, "the writer does not answer; watchdog pings stop");
        }
        if stuck.is_empty() && !reported.is_empty() {
            tracing::warn!("every writer answers again; watchdog pings resume");
        }
        let pause = if stuck.is_empty() {
            period / 4
        } else {
            period / 16
        };
        reported = stuck;
        sleep(pause).await;
    }
}

/// The databases whose writer did not answer a probe within `limit`; fails
/// once the store is closed.
async fn stuck_writers(store: &Store, limit: Duration) -> Result<Vec<DatabaseName>, StoreError> {
    let mut stuck = Vec::new();
    let mut time_is_up = pin!(sleep(limit));
    for probe in store.probe_writers()? {
        let database = probe.database;
        tokio::select! {
            biased;
            answer = probe.answered() => if answer.is_err() {
                stuck.push(database);
            },
            () = &mut time_is_up => stuck.push(database),
        }
    }
    Ok(stuck)
}

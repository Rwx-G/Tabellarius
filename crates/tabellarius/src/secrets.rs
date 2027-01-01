//! Keeps the secrets of the server sealed under its newest key, and lets go of
//! those that were replaced.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_config::Settings;
use tabellarius_identity::DkimKeys;
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::host::HostSet;
use tokio::sync::watch;
use tokio::time::sleep;

use crate::logging::describe;

/// Seals again, now and every `interval`, the secrets that an earlier server
/// DEK seals, so that this one can retire, and forgets the secrets replaced
/// long enough ago.
pub(crate) async fn keep_sealed(
    settings: Arc<Settings>,
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    loop {
        settings.forget_replaced_secrets(clock.monotonic());
        match settings.reseal_secrets(&store, clock.now_unix_ms()).await {
            Ok(removed) => {
                for key in removed {
                    tracing::error!(
                        key,
                        "a stored secret that no key of the server opens was removed: set it again"
                    );
                }
            }
            Err(error) => {
                tracing::error!("the secrets cannot be sealed again: {}", describe(&error));
            }
        }
        sleep(interval).await;
    }
}

/// Deletes the DKIM keys of the domains that are hosted no longer, now and after
/// each change of `hosts`, and seals the others again, every `interval` at the
/// latest, so that an earlier server DEK can retire.
pub(crate) async fn keep_dkim_keys(
    keys: Arc<DkimKeys>,
    store: Arc<Store>,
    mut hosts: watch::Receiver<Arc<HostSet>>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    loop {
        hosts.borrow_and_update();
        if let Err(error) = keys.forget_removed(&store, clock.now_unix_ms()).await {
            tracing::error!(
                "the DKIM keys of a removed domain are still there: {}",
                describe(&error)
            );
        }
        if let Err(error) = keys.seal_again(&store, clock.now_unix_ms()).await {
            tracing::error!("the DKIM keys cannot be sealed again: {}", describe(&error));
        }
        tokio::select! {
            Ok(()) = hosts.changed() => {}
            () = sleep(interval) => {}
        }
    }
}

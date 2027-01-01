//! Keeps the secrets of the server sealed under its newest key, and lets go of
//! those that were replaced.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_alert::Alerts;
use tabellarius_config::Settings;
use tabellarius_identity::{BounceKeys, DkimKeys, UnsubscribeKeys};
use tabellarius_smtp::outbound::Signer;
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::alert::AlertKind;
use tabellarius_types::host::HostSet;
use tokio::sync::watch;
use tokio::time::sleep;

use crate::logging::describe;

#[cfg(test)]
mod tests;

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

/// Lets go, every `interval`, of the keys of the bounce tokens no bounce is taken
/// for any more, and has another sign once there is a new server DEK, so that an
/// earlier one can retire.
pub(crate) async fn keep_bounce_keys(
    keys: Arc<BounceKeys>,
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    loop {
        if let Err(error) = keys.keep(&store, clock.now_unix_ms()).await {
            tracing::error!(
                "the keys of the bounce tokens are not up to date: {}",
                describe(&error)
            );
        }
        sleep(interval).await;
    }
}

/// Has, every `interval`, a new key sign the links to unsubscribe when it is time,
/// lets go of those no link is taken for any more, and seals the others again, so
/// that an earlier server DEK can retire.
pub(crate) async fn keep_unsubscribe_keys(
    keys: Arc<UnsubscribeKeys>,
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    loop {
        if let Err(error) = keys.keep(&store, clock.now_unix_ms()).await {
            tracing::error!(
                "the keys of the links to unsubscribe are not up to date: {}",
                describe(&error)
            );
        }
        sleep(interval).await;
    }
}

/// Deletes the DKIM keys of the domains that are hosted no longer, now and after
/// each change of `hosts`, and seals the others again, every `interval` at the
/// latest, so that an earlier server DEK can retire. Has `signer` look again then,
/// and after each change of a key, at the domains that lack a signature, of which
/// `alerts` has those that were told.
pub(crate) async fn keep_dkim_keys(
    keys: Arc<DkimKeys>,
    signer: Arc<Signer>,
    alerts: Arc<Alerts>,
    store: Arc<Store>,
    mut hosts: watch::Receiver<Arc<HostSet>>,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    let mut changes = keys.changes();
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
        changes.borrow_and_update();
        let mut open = alerts.open(AlertKind::DomainUnsigned);
        open.append(&mut alerts.open(AlertKind::DomainsUnsigned));
        signer.look_again(&store, &open, clock.now_unix_ms()).await;
        tokio::select! {
            Ok(()) = hosts.changed() => {}
            Ok(()) = changes.changed() => {}
            () = sleep(interval) => {}
        }
    }
}

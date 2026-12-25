//! Keeps the secrets of the server sealed under its newest key, and lets go of
//! those that were replaced.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_config::Settings;
use tabellarius_store::Store;
use tabellarius_types::Clock;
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

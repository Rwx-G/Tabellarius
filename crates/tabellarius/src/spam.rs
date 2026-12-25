//! The spam filter of the server: the layers it has, the thresholds it reads
//! from the settings, what is counted of it, and the row of each refusal.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{Delivery, Judgements, Refused};
use tabellarius_sandbox::Sandbox;
use tabellarius_spam::{
    Decision, Filter, InvalidLayers, KnownCorrespondents, LayerFailure, Layers, Pictures,
    Rejection, SenderAuthentication, SenderChecks, ServerRound, log_rejection,
};
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::limits::REJECTION_LOG_TIME_MAX;
use tabellarius_types::peer::source_network;
use tokio::time::timeout;

use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SpamSettings;

/// The layers of this server: who sent a message, found out with `senders`, and
/// what its pictures are, which `sandbox` looks at. The pictures give no points:
/// what is known of them is for the layers to come. The mail of those an
/// account knows is protected by its books in `store`.
pub(crate) fn server_layers(
    senders: SenderChecks,
    sandbox: Arc<Sandbox>,
    settings: &SpamSettings,
    store: &Arc<Store>,
) -> Layers {
    let authentication = SenderAuthentication::new(senders, settings.trusted_forwarders());
    let first = ServerRound::new()
        .with(authentication)
        .with(Pictures::new(sandbox));
    Layers::none()
        .then_server(first)
        .protected_by(KnownCorrespondents::new(store))
}

/// The deliveries judged by `layers`, at the thresholds of `settings`.
pub(crate) fn delivery(
    clock: Arc<dyn Clock>,
    layers: Layers,
    settings: &SpamSettings,
    metrics: &Arc<Metrics>,
) -> Result<Delivery, InvalidLayers> {
    let filter = Filter::new(layers, settings.thresholds())?;
    let judgements = Counted(Arc::clone(metrics));
    Ok(Delivery::with_filter(clock, filter, Arc::new(judgements)))
}

/// Counts what the filter decides.
struct Counted(Arc<Metrics>);

impl Judgements for Counted {
    fn filed(&self, decision: Decision) {
        self.0.count_verdict(Some(decision));
    }

    fn layer_failed(&self, failure: LayerFailure) {
        self.0.count_layer_failure(failure);
    }
}

/// Where the refusals of the filter are written and counted.
pub(crate) struct RejectionLog {
    pub(crate) pseudonyms: Arc<Pseudonyms>,
    pub(crate) metrics: Arc<Metrics>,
}

impl RejectionLog {
    /// Counts the refusal of the message `id` and has its row written. The
    /// message is refused whatever comes of the row.
    pub(crate) async fn note(&self, store: &Store, id: &str, refused: &Refused) {
        self.metrics.count_verdict(None);
        let envelope = &refused.envelope;
        // Of the day of the row, which may be over: the hour before midnight has
        // one share for a network, whenever its refusals are decided.
        let at = envelope.received_at_unix_ms;
        let pseudonym = |address: String| self.pseudonyms.at(Kind::Peer, &address, at);
        let client = envelope.client.address;
        let rejection = Rejection {
            at_unix_ms: at,
            reason: refused.reason,
            client: client.map(|client| pseudonym(client.to_canonical().to_string())),
            network: client.map(|client| pseudonym(source_network(client).to_string())),
            sender: envelope.sender.as_deref(),
            recipients: envelope.recipients.iter().map(String::as_str).collect(),
            findings: &refused.findings,
        };
        let logged = log_rejection(store, rejection);
        match timeout(REJECTION_LOG_TIME_MAX, logged).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let error = describe(&error);
                tracing::error!(id, "a refusal is not in the rejection log: {error}");
            }
            Err(_) => {
                let waited: Duration = REJECTION_LOG_TIME_MAX;
                tracing::error!(id, ?waited, "a refusal is perhaps not in the rejection log");
            }
        }
    }
}

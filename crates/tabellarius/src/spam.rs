//! The spam filter of the server: the layers it has, the thresholds it reads
//! from the settings, what is counted of it, and the row of each refusal.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{Delivery, Judgements, Refused};
use tabellarius_sandbox::Sandbox;
use tabellarius_smtp::RefusedRecipients;
use tabellarius_spam::reputation::Reputation;
use tabellarius_spam::{
    Connection, Decision, Files, Filter, Greylist, Greylisting, HardSignal, InvalidLayers,
    KnownCorrespondents, LayerFailure, Layers, MessageContent, OrdinarySigns, Pictures,
    RefusalReason, Rejection, SenderAuthentication, SenderChecks, ServerFindings, ServerLayer,
    ServerReport, ServerRound, Texts, log_rejection,
};
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::limits::{GREYLIST_NOTE_TIME_MAX, REJECTION_LOG_TIME_MAX};
use tabellarius_types::peer::source_network;
use tokio::time::timeout;

use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SpamSettings;

/// The layers of this server: who sent a message, found out with `senders`; which
/// client brought it, on the lists of `services` or not; what its files are, some of
/// which `services` know; whether its text is on the list in `store`; and what its
/// pictures are, which `sandbox` looks at. The pictures give no points: what is known
/// of them is for the layers to come. Then, once the author is proved or not, what the
/// message says and where it leads, which `services` are asked about as well, while
/// the greylist in `store` has a suspicious client come again. What honest mail has as
/// well is bounded together. The mail of those an account knows is protected by its
/// books in `store`.
pub(crate) fn server_layers(
    senders: SenderChecks,
    services: Arc<Reputation>,
    sandbox: Arc<Sandbox>,
    settings: &SpamSettings,
    store: &Arc<Store>,
) -> Layers {
    let authentication = SenderAuthentication::new(senders, settings.trusted_forwarders());
    let first = ServerRound::new()
        .with(authentication)
        .with(Connection::new(Arc::clone(&services)))
        .with(Files::new(settings.files(), Arc::clone(&services)))
        .with(Texts::new(store))
        .with(Pictures::new(sandbox));
    let second = ServerRound::new()
        .with(OrdinarySigns)
        .with(MessageContent::new(services))
        .with(Greylist::new(store));
    Layers::none()
        .then_server(first)
        .then_server(second)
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

/// Counts what the greylist says of a message, and has what is to be remembered of
/// it written: `is_stored` when it was stored, and otherwise its sender is told to
/// come again. The answer stands whatever comes of that.
pub(crate) async fn note_patience(
    store: &Store,
    metrics: &Metrics,
    greylisting: &Greylisting,
    is_stored: bool,
) {
    let Some(patience) = greylisting.patience() else {
        return;
    };
    metrics.count_patience(patience);
    let noted = async {
        match is_stored {
            true => greylisting.note_stored(store).await,
            false => greylisting.note_deferred(store).await,
        }
    };
    match timeout(GREYLIST_NOTE_TIME_MAX, noted).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::error!("the greylist cannot be written: {}", describe(&error));
        }
        Err(_) => tracing::error!("the greylist was perhaps not written"),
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
        let rejection = Rejection {
            at_unix_ms: envelope.received_at_unix_ms,
            reason: refused.reason,
            client: None,
            network: None,
            sender: envelope.sender.as_deref(),
            recipients: envelope.recipients.iter().map(String::as_str).collect(),
            findings: &refused.findings,
        };
        self.write(store, Some(id), envelope.client.address, rejection)
            .await;
    }

    /// Has the row written of the recipients a client was refused for a list, as
    /// that of a message refused for it. There was no message, and none is
    /// counted.
    pub(crate) async fn note_recipients(&self, store: &Store, refused: &RefusedRecipients) {
        const LISTED: HardSignal = HardSignal::HighConfidenceListing;
        let found = ServerReport::new().refuse(LISTED, Some(refused.list));
        let rejection = Rejection {
            at_unix_ms: refused.at_unix_ms,
            reason: RefusalReason::Hard(LISTED),
            client: None,
            network: None,
            sender: refused.sender.as_deref(),
            recipients: refused.recipients.iter().map(String::as_str).collect(),
            findings: &ServerFindings::of_one_layer(Connection::NAME, found),
        };
        self.write(store, None, Some(refused.peer.address()), rejection)
            .await;
    }

    /// Has `rejection` written, with the pseudonyms of `client`. `id` is that of
    /// the message, if there is one.
    async fn write(
        &self,
        store: &Store,
        id: Option<&str>,
        client: Option<IpAddr>,
        rejection: Rejection<'_>,
    ) {
        // Of the day of the row, which may be over: the hour before midnight has
        // one share for a network, whenever its refusals are decided.
        let at = rejection.at_unix_ms;
        let pseudonym = |address: String| self.pseudonyms.at(Kind::Peer, &address, at);
        let rejection = Rejection {
            client: client.map(|client| pseudonym(client.to_canonical().to_string())),
            network: client.map(|client| pseudonym(source_network(client).to_string())),
            ..rejection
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

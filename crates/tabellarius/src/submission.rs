//! The mail of the Sending identities, on ports 465 and 587: what the sessions
//! of `smtp` that submit ask of this server, and the listeners they are served
//! on.
//!
//! A message is queued as one of port 25 is stored ([`crate::inbound`]): given
//! up when it did not come to its commit in time, waited for once it has.
//!
//! Every connection has a place among all of them, and until its client signs in
//! one among fewer, as those of [`crate::imap`] do.

use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tabellarius_auth::{
    Auth, Authenticated, Credential, Grant, Holder, Password, SignInError, TlsProof,
};
use tabellarius_config::Settings;
use tabellarius_delivery::{RecipientRefusal, Submissions, SubmitError, SubmittedMail, WhenEnded};
use tabellarius_directory::{Directory, Resolution};
use tabellarius_identity::{Identities, SendingIdentity};
use tabellarius_queue::{
    Envelope, NoPlaces, Outbound, Recipient, SendingCounts, Source, SuppressedBy,
    SuppressedRecipient, TlsRequirement,
};
use tabellarius_smtp::{
    AccessEnd, Submission, SubmissionAccess, SubmissionClient, SubmissionCredential,
    SubmissionEvent, SubmissionRefusal, SubmissionServer, SubmissionSite, SubmissionStart,
    Submitted, SubmittedReader, SuppressionUnread, TURNED_AWAY, serve_submission,
};
use tabellarius_store::Store;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    DRAIN_ANSWER_RESERVE, SUBMISSION_CONNECTIONS_MAX, SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX,
    SUBMISSION_STRANGERS_MAX, SUBMISSION_STRANGERS_PER_ADDRESS_MAX,
};
use tabellarius_types::peer::Peer;
use tabellarius_types::sending::SendingLimits;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::imap::SignInFaults;
use crate::inbound::{DeliveryGate, GatedText, in_time};
use crate::listeners::{Admission, Caps, Protocol, SubmissionPort, accept, connection_span};
use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::Pseudonyms;
use crate::settings::{OutboundSettings, SmtpInboundSettings};

const CAPS: Caps = Caps {
    all: SUBMISSION_CONNECTIONS_MAX,
    per_address: SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX,
    per_network: SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX,
};

/// Those of the clients that did not sign in.
const STRANGER_CAPS: Caps = Caps {
    all: SUBMISSION_STRANGERS_MAX,
    per_address: SUBMISSION_STRANGERS_PER_ADDRESS_MAX,
    per_network: SUBMISSION_STRANGERS_PER_ADDRESS_MAX,
};

/// What the sessions ask of this server.
pub(crate) struct StoredIdentities {
    pub(crate) store: Arc<Store>,
    pub(crate) auth: Arc<Auth>,
    pub(crate) identities: Arc<Identities>,
    pub(crate) directory: Arc<Directory>,
    pub(crate) submissions: Arc<Submissions>,
    pub(crate) counts: Arc<SendingCounts>,
    /// Where the Suppression lists are looked up.
    pub(crate) queue: Arc<Outbound>,
    /// What says how large a message may be, wherever it comes from.
    pub(crate) inbound: SmtpInboundSettings,
    pub(crate) outbound: OutboundSettings,
    pub(crate) settings: Arc<Settings>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) faults: SignInFaults,
    /// The same for the looks into the Suppression lists.
    pub(crate) lookup_faults: SignInFaults,
    /// Cancelled when the server does not wait any longer: a message whose
    /// commit has not begun is then given up, one to come included.
    pub(crate) giving_up: CancellationToken,
}

struct UntilGrantEnds(Grant);

impl AccessEnd for UntilGrantEnds {
    fn is_over(&self) -> bool {
        self.0.is_ended()
    }

    fn over(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.0.ended())
    }
}

impl SubmissionSite for StoredIdentities {
    fn mail_host(&self) -> DomainName {
        self.directory.snapshot().hosts().mail_host().clone()
    }

    fn max_message_size(&self) -> usize {
        self.inbound.largest_message()
    }

    fn sign_in<'a>(
        &'a self,
        mut credential: SubmissionCredential,
        peer: &'a Peer,
        proof: &'a TlsProof,
    ) -> Pin<Box<dyn Future<Output = Result<SubmissionAccess, SubmissionRefusal>> + Send + 'a>>
    {
        Box::pin(async move {
            // Moved, not copied: what is taken is wiped by whoever has it.
            let password = Password::new(std::mem::take(&mut *credential.secret));
            let presented = Credential {
                login: &credential.login,
                password,
            };
            let protocol = tabellarius_auth::Protocol::Submission;
            let asked = self
                .auth
                .authenticate(&self.store, presented, protocol, peer, proof);
            match asked.await {
                Ok(Authenticated {
                    holder: Holder::SendingIdentity(identity),
                    grant,
                }) => Ok(SubmissionAccess {
                    identity,
                    until: Box::new(UntilGrantEnds(grant)),
                }),
                // `auth` signs no account in to submission yet.
                Ok(Authenticated {
                    holder: Holder::Account { .. },
                    ..
                })
                | Err(SignInError::Refused) => Err(SubmissionRefusal::Refused),
                Err(SignInError::Limited { wait }) => Err(SubmissionRefusal::Limited { wait }),
                Err(SignInError::Unavailable(error)) => {
                    if self.faults.is_to_log() {
                        tracing::error!(
                            "a sign-in cannot be judged: {}; for a while, the metric of the events of submission alone counts the next ones",
                            describe(&error)
                        );
                    }
                    Err(SubmissionRefusal::Unavailable)
                }
            }
        })
    }

    fn identity(&self, identity: SendingIdentityId) -> Option<Arc<SendingIdentity>> {
        self.identities.snapshot().get(identity).cloned()
    }

    fn resolve(&self, local_part: &str, domain: &str) -> Resolution {
        self.directory.snapshot().resolve(local_part, domain)
    }

    fn is_sending(&self) -> bool {
        self.outbound.sending(&self.settings).is_on()
    }

    fn suppression<'a>(
        &'a self,
        identity: SendingIdentityId,
        recipient: &'a AddressKey,
        is_local: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SuppressedBy>, SuppressionUnread>> + Send + 'a>>
    {
        Box::pin(async move {
            let source = Source::Identity(identity);
            let found = self
                .queue
                .suppression(&self.store, source, recipient, is_local);
            found.await.map_err(|error| {
                if self.lookup_faults.is_to_log() {
                    tracing::error!(
                        "a Suppression list cannot be read: {}; for a while, the metric of the events of submission alone counts the next recipients refused for now",
                        describe(&error)
                    );
                }
                SuppressionUnread
            })
        })
    }

    fn note_suppressed(
        &self,
        identity: SendingIdentityId,
        at_unix_ms: i64,
        recipients: Vec<SuppressedRecipient>,
    ) {
        let source = Source::Identity(identity);
        self.submissions
            .note_suppressed(&self.store, source, at_unix_ms, recipients);
    }

    fn look(
        &self,
        identity: SendingIdentityId,
        limits: &SendingLimits,
        recipients: u32,
    ) -> Result<(), NoPlaces> {
        self.counts.look(identity, limits, recipients)
    }

    fn submit(
        &self,
        submission: Submission,
    ) -> Pin<Box<dyn Future<Output = Submitted> + Send + '_>> {
        Box::pin(async move {
            let (id, given_up_at) = (submission.id.clone(), submission.given_up_at);
            let gate = Arc::new(DeliveryGate::default());
            let mail = submitted(submission, &gate);
            let queued = self.submissions.submit(&self.store, mail);
            match in_time(&gate, &self.giving_up, given_up_at, queued).await {
                Some(Ok(_)) => Submitted::Stored,
                Some(Err(error)) => {
                    let outcome = outcome_of(&error);
                    if outcome == Submitted::NotStored {
                        tracing::error!(id, "{}: {}", became_of(&error), describe(&error));
                    }
                    outcome
                }
                None => {
                    tracing::warn!(
                        id,
                        "a submission waited too long to be stored and is given up"
                    );
                    Submitted::NotStored
                }
            }
        })
    }

    fn count(&self, event: SubmissionEvent) {
        self.metrics.count_submission(event);
    }
}

/// What the logs say of a submission that is not acknowledged for `error`. Its
/// client sends it again, so one that was stored all the same goes out twice:
/// whoever looks for the reason finds it here.
fn became_of(error: &SubmitError) -> &'static str {
    match error.may_be_stored() {
        true => {
            "nobody can tell whether a submission was stored, and its client was not told that it is"
        }
        false => "a submission was not stored",
    }
}

/// What the client is told of `error`.
fn outcome_of(error: &SubmitError) -> Submitted {
    match error {
        SubmitError::NoPlaces(none) => Submitted::NoPlaces(*none),
        // The session asked about each of them, and one was closed or deleted
        // since.
        SubmitError::Recipient { reason, .. } => match reason {
            RecipientRefusal::Unroutable | RecipientRefusal::Unknown | RecipientRefusal::Closed => {
                Submitted::RecipientGone
            }
            RecipientRefusal::NoPostmaster => Submitted::NotStored,
        },
        // The session takes nothing a header or the queue cannot hold: a fault
        // of the server, which is not for the client to mend.
        SubmitError::Trace(_) | SubmitError::Invalid(_) => Submitted::NotStored,
        // The disk, the store, a stop, or too much at once.
        SubmitError::TooManyOpenRecords
        | SubmitError::GivenUp
        | SubmitError::NotStored(_)
        | SubmitError::Unknown(_) => Submitted::NotStored,
    }
}

/// `submission` as the queue takes it, which reads its text through `gate`.
fn submitted(
    submission: Submission,
    gate: &Arc<DeliveryGate>,
) -> SubmittedMail<impl Fn() -> GatedText<SubmittedReader> + Send + 'static> {
    let Submission {
        id,
        identity,
        kind,
        limits,
        peer,
        hello,
        sender,
        smtputf8,
        recipients,
        suppressed,
        received,
        submitted_at_unix_ms,
        given_up_at: _,
        text,
    } = submission;
    let client = peer.original_client(&hello);
    let recipients = recipients.into_iter().map(|address| Recipient {
        address,
        notify: None,
        original: None,
    });
    let (gate, at_commit) = (Arc::clone(gate), Arc::clone(gate));
    SubmittedMail {
        source: Source::Identity(identity),
        kind,
        limits,
        suppressed,
        envelope: Envelope {
            peer: peer.address(),
            hello,
            client,
            received_id: id,
            received: received.into(),
            size: text.size() as u64,
            sender: Some(sender),
            smtputf8,
            returned: None,
            id: None,
            recipients: recipients.collect(),
        },
        tls: TlsRequirement::Opportunistic,
        lifetime: Duration::from_secs(limits.queue_expiry_seconds.into()),
        submitted_at_unix_ms,
        text: move || GatedText {
            text: text.reader(),
            gate: Arc::clone(&gate),
        },
        may_be_stored: Box::new(move || at_commit.store()),
        // Its places are given back where they are taken.
        when_ended: WhenEnded::default(),
    }
}

/// What serving the ports of submission needs.
pub(crate) struct SubmissionPorts {
    server: Arc<SubmissionServer>,
    /// That of the site of `server`.
    giving_up: CancellationToken,
    metrics: Arc<Metrics>,
    pseudonyms: Arc<Pseudonyms>,
    connections: Admission,
    strangers: Admission,
    /// How long the sessions left at a stop have, asked for when it comes.
    patience: Box<dyn Fn() -> Duration + Send + Sync>,
    /// When that is over. The first listener that stops sets it, for all.
    cut_at: OnceLock<Instant>,
}

impl SubmissionPorts {
    pub(crate) fn new(
        server: SubmissionServer,
        giving_up: CancellationToken,
        metrics: Arc<Metrics>,
        pseudonyms: Arc<Pseudonyms>,
        patience: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        Self {
            server: Arc::new(server),
            giving_up,
            metrics,
            pseudonyms,
            connections: Admission::new(CAPS),
            strangers: Admission::new(STRANGER_CAPS),
            patience: Box::new(patience),
            cut_at: OnceLock::new(),
        }
    }

    /// Serves the connections of `listener` until `stop`. The messages under way
    /// then have the patience of the drain, as those of port 25 do: shortly
    /// before its end the ones whose commit has not begun are given up, and at
    /// its end no client is waited for any more.
    pub(crate) async fn run(
        self: Arc<Self>,
        port: SubmissionPort,
        listener: TcpListener,
        stop: CancellationToken,
    ) {
        let cut = CancellationToken::new();
        let mut connections = accept(
            Protocol::Submission(port),
            listener,
            &stop,
            |stream, peer, connections| {
                self.admit(port, stream, peer, connections, &stop, &cut);
            },
        )
        .await;
        let patience = || sleep((self.patience)()).deadline();
        let cut_at = *self.cut_at.get_or_init(patience);
        let given_up_at = cut_at.checked_sub(DRAIN_ANSWER_RESERVE).unwrap_or(cut_at);
        for (at, too_late) in [(given_up_at, &self.giving_up), (cut_at, &cut)] {
            let ended = timeout_at(at, nothing_under_way(&mut connections));
            if ended.await.is_ok() {
                return;
            }
            too_late.cancel();
        }
        nothing_under_way(&mut connections).await;
    }

    /// Starts the session of `peer`, unless too many are open. It is told so
    /// where it reads plaintext, without waiting for it.
    fn admit(
        &self,
        port: SubmissionPort,
        stream: TcpStream,
        peer: SocketAddr,
        connections: &mut JoinSet<()>,
        stop: &CancellationToken,
        cut: &CancellationToken,
    ) {
        let places = self.connections.admit(peer.ip());
        let places = places.and_then(|place| Some((place, self.strangers.admit(peer.ip())?)));
        let Some((connection, stranger)) = places else {
            self.metrics.refused_submission_connections.inc();
            if port == SubmissionPort::StartTls {
                // One write into a buffer that is empty still. A client that
                // does not get it finds the connection closed, which says the
                // same.
                let _ = stream
                    .into_std()
                    .and_then(|mut stream| stream.write_all(TURNED_AWAY));
            }
            return;
        };
        let span = connection_span(&self.pseudonyms, Protocol::Submission(port), peer);
        let client = SubmissionClient {
            peer: Peer::direct(peer.ip()),
            start: match port {
                SubmissionPort::Tls => SubmissionStart::Tls,
                SubmissionPort::StartTls => SubmissionStart::StartTls,
            },
            stranger: Box::new(stranger),
        };
        let server = Arc::clone(&self.server);
        let session = serve_submission(stream, client, server, stop.child_token(), cut.clone());
        connections.spawn(
            async move {
                session.await;
                drop(connection);
            }
            .instrument(span),
        );
    }
}

/// Waits until `connections` have ended.
async fn nothing_under_way(connections: &mut JoinSet<()>) {
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests;

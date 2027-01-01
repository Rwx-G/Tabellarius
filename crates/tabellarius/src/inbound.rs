//! The mail that comes from other servers, on port 25: what the sessions of
//! `smtp` ask of this server, the delivery of what they receive, and the
//! listeners they are served on.
//!
//! # A message and its delivery
//!
//! Each message received whole is handed to the
//! [`Reception`](tabellarius_delivery::Reception) in a task of its own, which
//! the end of its session does not drop. It is stored once it is in its one
//! account, or, for several, once it is in a durable record, from which each
//! gets its copy: which of the two is not known here. The sender waits for
//! the answer no longer than
//! [`SMTP_SENDER_PATIENCE`](tabellarius_types::limits::SMTP_SENDER_PATIENCE).
//! The reception asks once whether it may still store the message, when it has
//! read it to its end and the spam filter has judged it. A delivery that has
//! not come so far within [`SMTP_DELIVERY_TIMEOUT`], or when the server stops
//! waiting, is given up: the answer is temporary, and nothing of the message
//! can be stored afterwards, since the reception is told no and the text can no
//! longer be read. After a yes the delivery goes to its commit however long
//! that takes, and the answer says what became of it.
//!
//! A message the spam filter refuses is refused in the session, and has a row
//! in the rejection log. Nothing is sent to anybody about it: its sender may be
//! forged.
//!
//! One case stays uncertain, as SMTP has it (RFC 5321, section 4.5.3.2.6): a
//! sender that leaves before the answer sends the message again, and a
//! message that was stored meanwhile is then there twice. It is never lost.

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::panic::resume_unwind;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tabellarius_delivery::{
    DeliveryError, Destination, ReceiveError, ReceivedMail, Reception, Refused,
};
use tabellarius_directory::{Directory, Resolution};
use tabellarius_smtp::{
    CopyOutcome, Deliver, Event, Guesses, Message, OpenSessions, Outcome, RefusedRecipients,
    Returned, Server, ShadowCopy, Site, TURNED_AWAY, TakeBounces, TakeUnsubscribes, serve,
};
use tabellarius_spam::shadow::Missed;
use tabellarius_spam::{ClientCheck, ClientChecks, LayerFailure, SenderCheck, SenderChecks};
use tabellarius_store::{SpoolReader, Store};
use tabellarius_tls::ServerTls;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    DRAIN_ANSWER_RESERVE, SMTP_CONNECTIONS_MAX, SMTP_CONNECTIONS_PER_ADDRESS_MAX,
    SMTP_CONNECTIONS_PER_NETWORK_MAX, SMTP_DELIVERY_TIMEOUT,
};
use tabellarius_types::peer::{OriginalClient, Peer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::listeners::{Admission, Caps, Protocol, accept, connection_span};
use crate::logging::describe;
use crate::metrics::{Inbound, Metrics};
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SmtpInboundSettings;
use crate::shadow::Shadow;
use crate::spam::{RejectionLog, note_patience};

const CAPS: Caps = Caps {
    all: SMTP_CONNECTIONS_MAX,
    per_address: SMTP_CONNECTIONS_PER_ADDRESS_MAX,
    per_network: SMTP_CONNECTIONS_PER_NETWORK_MAX,
};

/// What the sessions of port 25 need from this server.
pub(crate) struct InboundSite {
    pub(crate) directory: Arc<Directory>,
    pub(crate) settings: SmtpInboundSettings,
    pub(crate) pseudonyms: Arc<Pseudonyms>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) senders: SenderChecks,
    pub(crate) clients: ClientChecks,
    pub(crate) deliveries: Arc<Deliveries>,
}

impl Site for InboundSite {
    fn mail_host(&self) -> DomainName {
        self.directory.snapshot().hosts().mail_host().clone()
    }

    fn resolve(&self, local_part: &str, domain: Option<&str>) -> Resolution {
        tabellarius_smtp::resolve(&self.directory.snapshot(), local_part, domain)
    }

    fn hosts(&self, domain: &DomainName) -> bool {
        self.directory.snapshot().domains().contains_key(domain)
    }

    fn max_message_size(&self) -> usize {
        self.settings.largest_message()
    }

    fn check_sender(
        &self,
        client: &OriginalClient,
        sender: Option<&str>,
        mail_host: &DomainName,
    ) -> Option<SenderCheck> {
        Some(self.senders.begin(client, sender, mail_host))
    }

    fn can_judge(&self, peer: &Peer) -> bool {
        self.clients.can_judge(peer)
    }

    fn check_client(&self, peer: &Peer, earlier: Option<&ClientCheck>) -> Option<ClientCheck> {
        match earlier {
            Some(earlier) => self.clients.begin_again(peer, earlier),
            None => self.clients.begin(peer),
        }
    }

    fn takes_copies(&self, peer: &Peer) -> bool {
        let shadow = &self.deliveries.shadow;
        let is_taken = peer.is_trusted_relay() && shadow.source.is_source(peer.address());
        if !is_taken && peer.is_trusted_relay() {
            shadow.missed.refused_from(peer.address());
        } else if !is_taken {
            shadow.missed.count(Missed::RefusedToStranger);
        }
        is_taken
    }

    /// The row is written in a task of its own, which a stop waits for.
    fn note_refused(&self, refused: RefusedRecipients) {
        let under_way = UnderWay::begin(&self.deliveries.under_way);
        let noted = note_recipients(under_way, Arc::clone(&self.deliveries), refused);
        tokio::spawn(noted.in_current_span());
    }

    fn peer_pseudonym(&self, peer: IpAddr) -> String {
        let peer = peer.to_canonical().to_string();
        self.pseudonyms.of(Kind::Peer, &peer)
    }

    fn account_pseudonym(&self, account: AccountId) -> String {
        self.pseudonyms.of(Kind::Account, &account.to_string())
    }

    fn count(&self, event: Event) {
        if event == Event::CopyNotJudged {
            self.deliveries.shadow.missed.count(Missed::NotJudged);
        }
        self.metrics.count_smtp(event);
    }
}

/// What the deliveries of the server share.
pub(crate) struct Deliveries {
    store: Arc<Store>,
    reception: Arc<Reception>,
    rejections: RejectionLog,
    shadow: Arc<Shadow>,
    /// How many are under way, copies that are judged, and rows of recipients
    /// refused.
    under_way: Arc<watch::Sender<usize>>,
    /// Cancelled when the server does not wait any longer: a delivery that has
    /// not asked whether it may store its message is then given up, one to come
    /// included.
    giving_up: CancellationToken,
}

/// One delivery or one row under way, until this is dropped.
struct UnderWay(Arc<watch::Sender<usize>>);

impl UnderWay {
    fn begin(count: &Arc<watch::Sender<usize>>) -> Self {
        count.send_modify(|count| *count += 1);
        Self(Arc::clone(count))
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// What becomes of a message handed over. Its session says it, or, when that
/// was dropped before it heard, whichever of the two lets this go last: one
/// line and one count, whatever the order they end in.
struct Fate {
    id: String,
    /// The one it is for, unless there are several.
    account: Option<AccountId>,
    size: usize,
    site: Arc<InboundSite>,
    outcome: OnceLock<Outcome>,
    is_heard: AtomicBool,
}

impl Drop for Fate {
    fn drop(&mut self) {
        if *self.is_heard.get_mut() {
            return;
        }
        let id = &self.id;
        match self.outcome.get() {
            Some(Outcome::Stored) => {
                self.site.count(Event::MessageStored);
                let account = self
                    .account
                    .map(|account| self.site.account_pseudonym(account));
                let size = self.size;
                tracing::info!(id, account, size, "message stored after its session ended");
            }
            Some(
                Outcome::Refused
                | Outcome::Rejected(_)
                | Outcome::RejectedForFile(_)
                | Outcome::Deferred
                | Outcome::Temporary,
            ) => {
                tracing::info!(id, "message not stored, and its session had ended");
            }
            None => tracing::warn!(id, "a message was left in its delivery, and may be stored"),
        }
    }
}

/// Delivers `message`. The arguments are dropped from the last to the first,
/// after a panic too: whoever waits for `_under_way` finds that nothing here
/// holds the store, and can close it. A reading that was given up may still
/// go on, on a thread of the store: it holds the text, its memory and its
/// place among the deliveries, not the store, and fails at its next read.
async fn deliver(
    _under_way: UnderWay,
    deliveries: Arc<Deliveries>,
    fate: Arc<Fate>,
    message: Message,
) -> Outcome {
    let outcome = deliveries.store(message).await;
    *fate.outcome.get_or_init(|| outcome)
}

/// Judges `copy`. The arguments are dropped as those of [`deliver`] are.
async fn judge(_under_way: UnderWay, deliveries: Arc<Deliveries>, copy: ShadowCopy) -> CopyOutcome {
    deliveries.judge(copy).await
}

/// Has the row of `refused` written. The arguments are dropped as those of
/// [`deliver`] are.
async fn note_recipients(
    _under_way: UnderWay,
    deliveries: Arc<Deliveries>,
    refused: RefusedRecipients,
) {
    let log = &deliveries.rejections;
    log.note_recipients(&deliveries.store, &refused).await;
}

impl Deliveries {
    pub(crate) fn new(
        store: Arc<Store>,
        reception: Arc<Reception>,
        rejections: RejectionLog,
        shadow: Arc<Shadow>,
    ) -> Self {
        Self {
            store,
            reception,
            rejections,
            shadow,
            under_way: Arc::new(watch::Sender::new(0)),
            giving_up: CancellationToken::new(),
        }
    }

    /// Waits until none is under way.
    async fn ended(&self) {
        let mut under_way = self.under_way.subscribe();
        // The sender lives as long as this.
        let _ = under_way.wait_for(|count| *count == 0).await;
    }

    /// Has `message` received, or gives it up once it is too late.
    async fn store(&self, message: Message) -> Outcome {
        let id = message.id.clone();
        let greylisting = message.session.greylisting.clone();
        let note_patience = |is_stored| {
            let metrics = &self.rejections.metrics;
            note_patience(&self.store, metrics, &greylisting, is_stored)
        };
        let gate = Arc::new(DeliveryGate::default());
        let mail = received(message, &gate);
        let reception = self.reception.receive(&self.store, mail);
        match in_time(&gate, &self.giving_up, too_late(), reception).await {
            Some(Ok(_)) => {
                note_patience(true).await;
                Outcome::Stored
            }
            Some(Err(ReceiveError::NotDelivered(DeliveryError::Refused(refused)))) => {
                self.rejections.note(&self.store, &id, &refused).await;
                rejected(&refused)
            }
            // As it should be, and no row of the rejection log: a sender the
            // filter does not know yet comes back, and a flood of them would
            // take the place of the refusals.
            Some(Err(ReceiveError::NotDelivered(DeliveryError::Deferred(layers)))) => {
                if !layers.is_empty() {
                    // Nothing else tells of it: the metrics have no message, and nothing of
                    // it is kept.
                    let layers = layers
                        .iter()
                        .map(|LayerFailure { layer, cause }| format!("{layer} ({})", cause.name()));
                    let layers = layers.collect::<Vec<_>>().join(", ");
                    tracing::warn!(
                        id,
                        layers,
                        "a message is put off that a spam layer did not judge"
                    );
                }
                self.rejections.metrics.count_deferral();
                note_patience(false).await;
                Outcome::Deferred
            }
            Some(Err(error)) => {
                let outcome = outcome_of(&error);
                if outcome == Outcome::Temporary {
                    tracing::error!(id, "a message was not stored: {}", describe(&error));
                }
                outcome
            }
            None => {
                tracing::warn!(id, "a message waited too long to be stored and is given up");
                Outcome::Temporary
            }
        }
    }

    /// Has `copy` judged, or gives it up once it is too late: nothing is counted
    /// of it then.
    async fn judge(&self, copy: ShadowCopy) -> CopyOutcome {
        let id = copy.id.clone();
        let gate = Arc::new(DeliveryGate::default());
        let (message, of_the_text) = (copy.text.clone(), Arc::clone(&gate));
        let text = move || GatedText {
            text: message.reader(),
            gate: Arc::clone(&of_the_text),
        };
        let judging = self.shadow.judge(copy, text, || gate.store());
        match in_time(&gate, &self.giving_up, too_late(), judging).await {
            Some(outcome) => outcome,
            None => {
                tracing::warn!(id, "a copy waited too long to be judged and is given up");
                CopyOutcome::NotJudged
            }
        }
    }
}

/// When it is too late for a message whose end was read now.
fn too_late() -> Instant {
    sleep(SMTP_DELIVERY_TIMEOUT).deadline()
}

/// What `delivery` gives, or nothing when it did not pass `gate` before
/// `too_late`, nor before `giving_up` was cancelled. It is dropped then, and what goes on of it all the same finds the gate closed.
pub(crate) async fn in_time<T>(
    gate: &DeliveryGate,
    giving_up: &CancellationToken,
    too_late: Instant,
    delivery: impl Future<Output = T>,
) -> Option<T> {
    let mut delivery = pin!(delivery);
    let given_up = async {
        tokio::select! {
            () = sleep_until(too_late) => {}
            () = giving_up.cancelled() => {}
        }
    };
    tokio::select! {
        biased;
        delivered = &mut delivery => Some(delivered),
        () = given_up => {
            if gate.close() {
                None
            } else {
                Some(delivery.await)
            }
        }
    }
}

/// What the peer is told of a message the filter refused.
fn rejected(refused: &Refused) -> Outcome {
    let file = refused.findings.refused_file();
    file.map_or(Outcome::Rejected(refused.reason), Outcome::RejectedForFile)
}

/// What the peer is told of `error`.
fn outcome_of(error: &ReceiveError) -> Outcome {
    match error {
        ReceiveError::NotDelivered(error) => match error {
            // It was closed after the peer named it, or all of them were.
            DeliveryError::AccountClosed => Outcome::Refused,
            DeliveryError::Refused(refused) => rejected(refused),
            DeliveryError::Deferred(_) => Outcome::Deferred,
            // Too late, or the server stops: the sender tries again.
            DeliveryError::GivenUp => Outcome::Temporary,
            // Its account answers when the sender tries again.
            DeliveryError::AuthorUntold => Outcome::Temporary,
            // The disk, the store, or a spool file that changed.
            DeliveryError::Unreadable(_) | DeliveryError::NotStored(_) => Outcome::Temporary,
            // An account is closed long before it is gone, and a closed one
            // is refused when it is named: one that is missing here is a
            // fault of the server, as is a delivery to no account or to
            // several. None of it is for the sender to mend.
            DeliveryError::NoSuchAccount
            | DeliveryError::NoRecipient
            | DeliveryError::SeveralAccounts => Outcome::Temporary,
        },
        // It is taken once some of those that wait have all their copies.
        ReceiveError::TooManyOpenRecords => Outcome::Temporary,
        // The disk, the store, a spool file that changed, or a fault of the
        // server: the session takes nothing a header or a record cannot hold.
        ReceiveError::Trace(_) | ReceiveError::NotRecorded(_) | ReceiveError::CutShort => {
            Outcome::Temporary
        }
    }
}

/// `message` as the reception takes it, which reads its text through `gate`.
fn received(
    message: Message,
    gate: &Arc<DeliveryGate>,
) -> ReceivedMail<impl Fn() -> GatedText<SpoolReader> + Send + 'static> {
    let Message {
        id: received_id,
        received_at_unix_ms,
        received,
        envelope,
        session,
        text,
    } = message;
    let client = envelope.peer.original_client(&envelope.hello);
    let (mut recipients, mut destinations) = (Vec::new(), Vec::new());
    for recipient in envelope.recipients {
        destinations.push(Destination {
            accounts: recipient.accounts,
            tag: recipient.tag,
        });
        recipients.push(tabellarius_queue::Recipient {
            address: recipient.address,
            notify: recipient.notify.map(|wanted| tabellarius_queue::Notify {
                success: wanted.success,
                failure: wanted.failure,
                delay: wanted.delay,
            }),
            original: recipient
                .original
                .map(|original| tabellarius_queue::OriginalRecipient {
                    kind: original.kind,
                    address: original.address,
                }),
        });
    }
    let (gate, at_commit) = (Arc::clone(gate), Arc::clone(gate));
    ReceivedMail {
        envelope: tabellarius_queue::Envelope {
            peer: envelope.peer.address(),
            hello: envelope.hello,
            client,
            received_id,
            received: received.into(),
            size: text.size() as u64,
            sender: envelope.sender,
            smtputf8: envelope.smtputf8,
            returned: envelope.returned.map(|returned| match returned {
                Returned::Full => tabellarius_queue::Returned::Full,
                Returned::Headers => tabellarius_queue::Returned::Headers,
            }),
            id: envelope.id,
            recipients,
        },
        destinations,
        received_at_unix_ms,
        text: move || GatedText {
            text: text.reader(),
            gate: Arc::clone(&gate),
        },
        session: Some(session),
        refusals: envelope.refusals,
        may_be_stored: Box::new(move || at_commit.store()),
    }
}

/// Whether a delivery may go on. It passes once, when it asks to store its
/// message, or is closed before and then stores nothing, wherever it is.
#[derive(Default)]
pub(crate) struct DeliveryGate(Mutex<Passage>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Passage {
    #[default]
    Open,
    Storing,
    Closed,
}

impl DeliveryGate {
    /// Closes it, unless the message is being stored: says whether it did.
    fn close(&self) -> bool {
        self.go(Passage::Closed) != Passage::Storing
    }

    /// Goes past it, unless it is closed: says whether it did.
    pub(crate) fn store(&self) -> bool {
        self.go(Passage::Storing) != Passage::Closed
    }

    fn is_closed(&self) -> bool {
        self.go(Passage::Open) == Passage::Closed
    }

    /// Goes from open to `next`, and gives the state there was.
    fn go(&self, next: Passage) -> Passage {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let before = *state;
        if before == Passage::Open {
            *state = next;
        }
        before
    }
}

/// The text of a message, which cannot be read once its gate is closed: a
/// reader that waited for the disk stops there, and lets go of what it holds.
pub(crate) struct GatedText<R> {
    pub(crate) text: R,
    pub(crate) gate: Arc<DeliveryGate>,
}

impl<R: Read> Read for GatedText<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.text.read(buffer)?;
        if self.gate.is_closed() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(read)
    }
}

/// The deliveries, for the sessions.
struct Delivering {
    deliveries: Arc<Deliveries>,
    site: Arc<InboundSite>,
}

impl Deliver for Delivering {
    fn deliver(&self, message: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        let fate = Arc::new(Fate {
            id: message.id.clone(),
            account: message.envelope.only_account(),
            size: message.text.size(),
            site: Arc::clone(&self.site),
            outcome: OnceLock::new(),
            is_heard: AtomicBool::new(false),
        });
        let under_way = UnderWay::begin(&self.deliveries.under_way);
        let deliveries = Arc::clone(&self.deliveries);
        let delivery = deliver(under_way, deliveries, Arc::clone(&fate), message);
        let task = tokio::spawn(delivery.in_current_span());
        Box::pin(async move {
            let ended = task.await;
            fate.is_heard.store(true, Ordering::Relaxed);
            match ended {
                Ok(outcome) => outcome,
                Err(ended) => match ended.try_into_panic() {
                    // It was counted where it happened. It ends the session
                    // too, and that one alone.
                    Ok(panic) => resume_unwind(panic),
                    Err(_) => Outcome::Temporary,
                },
            }
        })
    }

    fn judge(&self, copy: ShadowCopy) -> Pin<Box<dyn Future<Output = CopyOutcome> + Send + '_>> {
        let under_way = UnderWay::begin(&self.deliveries.under_way);
        let judging = judge(under_way, Arc::clone(&self.deliveries), copy);
        let task = tokio::spawn(judging.in_current_span());
        Box::pin(async move {
            match task.await {
                Ok(outcome) => outcome,
                Err(ended) => match ended.try_into_panic() {
                    Ok(panic) => resume_unwind(panic),
                    Err(_) => CopyOutcome::NotJudged,
                },
            }
        })
    }
}

/// What serving port 25 needs.
pub(crate) struct Smtp {
    server: Arc<Server>,
    settings: SmtpInboundSettings,
    deliveries: Arc<Deliveries>,
    metrics: Arc<Metrics>,
    pseudonyms: Arc<Pseudonyms>,
    admission: Admission,
    /// How long the sessions left at a stop have, asked for when it comes.
    patience: Box<dyn Fn() -> Duration + Send + Sync>,
    /// When that is over. The first listener that stops sets it, for all.
    cut_at: OnceLock<Instant>,
}

impl Smtp {
    pub(crate) fn new(
        site: InboundSite,
        bounces: Arc<dyn TakeBounces>,
        unsubscribes: Arc<dyn TakeUnsubscribes>,
        tls: Arc<ServerTls>,
        clock: Arc<dyn tabellarius_types::Clock>,
        patience: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        let deliveries = Arc::clone(&site.deliveries);
        let (metrics, pseudonyms) = (Arc::clone(&site.metrics), Arc::clone(&site.pseudonyms));
        let settings = site.settings.clone();
        let site = Arc::new(site);
        let spool = deliveries.store.spool().clone();
        let guesses = Arc::new(Guesses::new(Arc::clone(&clock)));
        metrics.watch_inbound(Inbound {
            spool: spool.clone(),
            reception: Arc::clone(&deliveries.reception),
            guesses: Arc::clone(&guesses),
        });
        let server = Arc::new(Server {
            delivery: Arc::new(Delivering {
                deliveries: Arc::clone(&deliveries),
                site: Arc::clone(&site),
            }),
            site,
            bounces,
            unsubscribes,
            spool,
            guesses,
            open: OpenSessions::default(),
            clock,
            tls,
        });
        Self {
            server,
            settings,
            deliveries,
            metrics,
            pseudonyms,
            admission: Admission::new(CAPS),
            patience: Box::new(patience),
            cut_at: OnceLock::new(),
        }
    }

    /// The recipients the clients guess: one table for all the ports of SMTP.
    pub(crate) fn guesses(&self) -> Arc<Guesses> {
        Arc::clone(&self.server.guesses)
    }

    /// Serves the connections of `listener` until `stop`. The messages under
    /// way then have the patience of the drain to come to their commits, the
    /// same moment for every listener. Shortly before it, the ones no delivery
    /// has read are given up, and their sessions still say so; at that moment
    /// no peer is waited for any more. A delivery that comes to its commit is
    /// waited for all the same, and its session answers: whoever drains the
    /// server bounds that.
    pub(crate) async fn run(self: Arc<Self>, listener: TcpListener, stop: CancellationToken) {
        let cut = CancellationToken::new();
        let mut connections = accept(
            Protocol::Smtp,
            listener,
            &stop,
            |stream, peer, connections| self.admit(stream, peer, connections, &stop, &cut),
        )
        .await;
        let patience = || sleep((self.patience)()).deadline();
        let cut_at = *self.cut_at.get_or_init(patience);
        let given_up_at = cut_at.checked_sub(DRAIN_ANSWER_RESERVE).unwrap_or(cut_at);
        for (at, too_late) in [(given_up_at, &self.deliveries.giving_up), (cut_at, &cut)] {
            let ended = timeout_at(at, self.nothing_under_way(&mut connections));
            if ended.await.is_ok() {
                return;
            }
            too_late.cancel();
        }
        self.nothing_under_way(&mut connections).await;
    }

    /// Waits until `connections` and the deliveries, which can outlive their
    /// session, have ended.
    async fn nothing_under_way(&self, connections: &mut JoinSet<()>) {
        while connections.join_next().await.is_some() {}
        self.deliveries.ended().await;
    }

    /// Starts the session of `peer`, unless too many are open: it is then
    /// told so, without waiting for it.
    fn admit(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        connections: &mut JoinSet<()>,
        stop: &CancellationToken,
        cut: &CancellationToken,
    ) {
        let Some(admitted) = self.admission.admit(peer.ip()) else {
            self.metrics.refused_smtp_connections.inc();
            // One write into a buffer that is empty still. A peer that does
            // not get it finds the connection closed, which says the same.
            let _ = stream
                .into_std()
                .and_then(|mut stream| stream.write_all(TURNED_AWAY));
            return;
        };
        let span = connection_span(&self.pseudonyms, Protocol::Smtp, peer);
        let session = serve(
            stream,
            self.settings.trusted_relays().peer(peer.ip()),
            Arc::clone(&self.server),
            stop.child_token(),
            cut.clone(),
        );
        connections.spawn(
            async move {
                // The place is held as long as the session, not the peer.
                session.await;
                drop(admitted);
            }
            .instrument(span),
        );
    }
}

#[cfg(test)]
pub(crate) mod tests;

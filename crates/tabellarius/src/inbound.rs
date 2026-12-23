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
//! [`SMTP_SENDER_PATIENCE`](tabellarius_types::limits::SMTP_SENDER_PATIENCE),
//! so a delivery whose text was not read to its end within
//! [`SMTP_DELIVERY_TIMEOUT`] is given up: the answer is temporary, and
//! nothing of the message can be stored afterwards, since its text can no
//! longer be read, and no copy nor record is committed before all of it was.
//! Once the text was read, the delivery goes to its commit however long that
//! takes, and the answer says what became of it.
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

use tabellarius_delivery::{DeliveryError, Destination, ReceiveError, ReceivedMail, Reception};
use tabellarius_directory::{Directory, Resolution};
use tabellarius_smtp::{
    Deliver, Event, Guesses, Message, Outcome, Returned, Server, Site, TURNED_AWAY, serve,
};
use tabellarius_store::{SpoolReader, Store};
use tabellarius_tls::ServerTls;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    DRAIN_ANSWER_RESERVE, MESSAGE_SIZE_MAX_DEFAULT_BYTES, SMTP_CONNECTIONS_MAX,
    SMTP_CONNECTIONS_PER_ADDRESS_MAX, SMTP_CONNECTIONS_PER_NETWORK_MAX, SMTP_DELIVERY_TIMEOUT,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::listeners::{Admission, Caps, Protocol, accept, connection_span};
use crate::logging::describe;
use crate::metrics::{Inbound, Metrics};
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SmtpInboundSettings;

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
}

impl Site for InboundSite {
    fn mail_host(&self) -> DomainName {
        self.directory.snapshot().hosts().mail_host().clone()
    }

    fn resolve(&self, local_part: &str, domain: Option<&str>) -> Resolution {
        tabellarius_smtp::resolve(&self.directory.snapshot(), local_part, domain)
    }

    fn max_message_size(&self) -> usize {
        // The bounds of the setting are far from the ends of both types.
        usize::try_from(self.settings.max_message_size.get())
            .unwrap_or(MESSAGE_SIZE_MAX_DEFAULT_BYTES)
    }

    fn peer_pseudonym(&self, peer: IpAddr) -> String {
        let peer = peer.to_canonical().to_string();
        self.pseudonyms.of(Kind::Peer, &peer)
    }

    fn account_pseudonym(&self, account: AccountId) -> String {
        self.pseudonyms.of(Kind::Account, &account.to_string())
    }

    fn count(&self, event: Event) {
        self.metrics.count_smtp(event);
    }
}

/// What the deliveries of the server share.
pub(crate) struct Deliveries {
    store: Arc<Store>,
    reception: Arc<Reception>,
    /// How many are under way.
    under_way: Arc<watch::Sender<usize>>,
    /// Cancelled when the server does not wait any longer: a delivery whose
    /// text was not read to its end is then given up, one to come included.
    giving_up: CancellationToken,
}

/// One delivery under way, until this is dropped.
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
            Some(Outcome::Refused | Outcome::Temporary) => {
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

impl Deliveries {
    pub(crate) fn new(store: Arc<Store>, reception: Arc<Reception>) -> Self {
        Self {
            store,
            reception,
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
        let gate = Arc::new(TextGate::default());
        let mail = received(message, &gate);
        let reception = self.reception.receive(&self.store, mail);
        match self.in_time(&gate, reception).await {
            Some(Ok(_)) => Outcome::Stored,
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

    /// What `delivery` gives, or nothing when the text it reads through
    /// `gate` was not read to its end in time. It is dropped then, and what
    /// goes on of it all the same finds the gate closed.
    async fn in_time<T>(&self, gate: &TextGate, delivery: impl Future<Output = T>) -> Option<T> {
        let mut delivery = pin!(delivery);
        let too_late = async {
            tokio::select! {
                () = sleep(SMTP_DELIVERY_TIMEOUT) => {}
                () = self.giving_up.cancelled() => {}
            }
        };
        tokio::select! {
            biased;
            delivered = &mut delivery => Some(delivered),
            () = too_late => {
                if gate.close() {
                    None
                } else {
                    Some(delivery.await)
                }
            }
        }
    }
}

/// What the peer is told of `error`.
fn outcome_of(error: &ReceiveError) -> Outcome {
    match error {
        ReceiveError::NotDelivered(error) => match error {
            // It was closed after the peer named it, or all of them were.
            DeliveryError::AccountClosed => Outcome::Refused,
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
    gate: &Arc<TextGate>,
) -> ReceivedMail<impl Fn() -> GatedText<SpoolReader> + Send + 'static> {
    let Message {
        id: received_id,
        received_at_unix_ms,
        received,
        envelope,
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
    let gate = Arc::clone(gate);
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
    }
}

/// Whether the text of a message may be read, by all of its readers: it is
/// read again when it has to be written again. The reception commits nothing
/// of a text it did not read to its end, so a delivery whose gate is closed
/// in time stores nothing, wherever it is.
#[derive(Default)]
struct TextGate(Mutex<TextState>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TextState {
    #[default]
    Open,
    ReadToItsEnd,
    Closed,
}

impl TextGate {
    /// Has every later reading fail, unless the text was read to its end:
    /// says whether it does.
    fn close(&self) -> bool {
        self.pass(TextState::Closed) != TextState::ReadToItsEnd
    }

    /// Goes from open to `next`, and gives the state there was.
    fn pass(&self, next: TextState) -> TextState {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let before = *state;
        if before == TextState::Open {
            *state = next;
        }
        before
    }
}

/// The text of a message, for as long as its gate is open.
struct GatedText<R> {
    text: R,
    gate: Arc<TextGate>,
}

impl<R: Read> Read for GatedText<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.text.read(buffer)?;
        // The end is given last, so the gate cannot close behind it.
        let next = if read == 0 && !buffer.is_empty() {
            TextState::ReadToItsEnd
        } else {
            TextState::Open
        };
        match self.gate.pass(next) {
            TextState::Closed => Err(io::ErrorKind::TimedOut.into()),
            TextState::Open | TextState::ReadToItsEnd => Ok(read),
        }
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
        deliveries: Deliveries,
        tls: Arc<ServerTls>,
        clock: Arc<dyn tabellarius_types::Clock>,
        patience: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        let deliveries = Arc::new(deliveries);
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
            spool,
            guesses,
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

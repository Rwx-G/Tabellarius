//! What a message that comes in takes: the direct way into its one account,
//! or a record for several. The choice is made here and nowhere else.

use std::collections::HashSet;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_directory::Directory;
use tabellarius_queue::{Envelope, InboundId, InboundMessage, QueueError, Target, accept};
use tabellarius_store::{IntentStart, OwnedFlow, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::AlertSink;
use tabellarius_types::limits::INBOUND_ACCEPTED_AT_ONCE;
use tokio::sync::Semaphore;

use crate::content::{Announced, IncomingMessage};
use crate::fan_out::{FanOut, FanOuts, intent_id, trace_of};
use crate::pipeline::{Delivered, Delivery, DeliveryError, Recipient};
use crate::tasks::Tasks;
use crate::trace::TraceError;

/// Mail somebody sent to accounts of the server.
pub struct ReceivedMail<S> {
    /// What the peer said of it, its size, and the lines of the `Received`
    /// header to put above it.
    pub envelope: Envelope,
    /// The accounts its recipients lead to, in the order the recipients were
    /// named. One that is there several times gets one copy, with the tag it
    /// has the first time.
    pub recipients: Vec<Recipient>,
    /// When its end was read, UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
    /// Makes a reader of its bytes, from the first one each time it is
    /// called: bytes the server has already, in memory or on disk.
    pub text: S,
}

/// Where a message is that may be acknowledged. It is on stable storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receipt {
    /// In the one account it leads to.
    Delivered(Delivered),
    /// In a record, from which each account gets its copy.
    Recorded(InboundId),
}

/// Why a message is not to be acknowledged. Whoever logs it names nobody.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    /// The sender or the `Received` header cannot be written above it.
    #[error(transparent)]
    Trace(#[from] TraceError),
    /// It leads to one account, which did not get it.
    #[error(transparent)]
    NotDelivered(#[from] DeliveryError),
    /// It leads to several accounts and has no record, but for one case: the
    /// disk failed at the very end of the commit
    /// ([`StoreError::CommitUnknown`]), and only the next start tells whether
    /// the record is there. If it is, the accounts get their copies, and the
    /// sender that tries again sends others. A record known to be committed is
    /// never told as an error.
    #[error("the message was not recorded: {0}")]
    NotRecorded(#[source] Box<QueueError>),
    /// What was recording it is gone.
    #[error("the recording of the message was cut short")]
    CutShort,
}

impl ReceiveError {
    /// Whether the same message may be taken later. The sender keeps it then;
    /// otherwise it is refused for good.
    pub fn is_temporary(&self) -> bool {
        match self {
            ReceiveError::Trace(_) => false,
            ReceiveError::NotDelivered(error) => error.is_temporary(),
            ReceiveError::NotRecorded(error) => !matches!(**error, QueueError::Invalid(_)),
            ReceiveError::CutShort => true,
        }
    }
}

/// The mail that comes in: one for the server, like its [`Delivery`].
///
/// [`Reception::receive`] is all a session calls. The server has
/// [`Reception::run`] polled for as long as it lives, and calls
/// [`Reception::finish`] when it stops, before it closes the store.
pub struct Reception {
    delivery: Arc<Delivery>,
    directory: Arc<Directory>,
    fan_outs: Arc<FanOuts>,
    turns: Arc<Semaphore>,
    /// The messages being recorded.
    recordings: Tasks,
}

impl Reception {
    /// The reception that delivers through `delivery` to the accounts of
    /// `directory`.
    pub fn new(clock: Arc<dyn Clock>, delivery: Arc<Delivery>, directory: Arc<Directory>) -> Self {
        let fan_outs = FanOuts::new(clock, Arc::clone(&delivery), Arc::clone(&directory));
        Self {
            delivery,
            directory,
            fan_outs: Arc::new(fan_outs),
            turns: Arc::new(Semaphore::new(INBOUND_ACCEPTED_AT_ONCE)),
            recordings: Tasks::default(),
        }
    }

    /// Takes `mail` and says where it is: it may be acknowledged then, and
    /// never on an error.
    ///
    /// One account gets it before this returns. For several, this returns once
    /// the message is recorded, and waits for none of them: each gets its
    /// copy afterwards, or none if it is closed by then, and the sender is
    /// told nothing more.
    ///
    /// Dropping the future stops the delivery to one account, with what
    /// [`Delivery::deliver`] says of that. It does not stop the recording for
    /// several once it has its turn, one of [`INBOUND_ACCEPTED_AT_ONCE`]: the
    /// accounts get their copies as if the caller had stayed.
    /// A caller that has a time limit may thus tell the sender to try again,
    /// and the accounts then get the message twice.
    pub async fn receive<S, R>(
        &self,
        store: &Arc<Store>,
        mail: ReceivedMail<S>,
    ) -> Result<Receipt, ReceiveError>
    where
        S: Fn() -> R + Send + 'static,
        R: Read + Send + 'static,
    {
        let (return_path, received) = trace_of(&mail.envelope)?;
        let recipients = each_once(mail.recipients);
        if recipients.len() > 1 {
            let mail = ReceivedMail { recipients, ..mail };
            return self.record(store, mail).await.map(Receipt::Recorded);
        }
        let message = IncomingMessage::mail(
            &return_path,
            &[received],
            mail.received_at_unix_ms,
            usize::try_from(mail.envelope.size).unwrap_or(usize::MAX),
            (mail.text)(),
        );
        let delivered = self
            .delivery
            .deliver(store, &self.directory, message, &recipients);
        Ok(Receipt::Delivered(delivered.await?))
    }

    /// Records `mail` once it has its turn, in a task that its caller does not
    /// stop, and has the copies made.
    async fn record<S, R>(
        &self,
        store: &Arc<Store>,
        mail: ReceivedMail<S>,
    ) -> Result<InboundId, ReceiveError>
    where
        S: Fn() -> R + Send + 'static,
        R: Read + Send + 'static,
    {
        // A caller that leaves while it waits leaves nothing behind.
        let turn = Arc::clone(&self.turns).acquire_owned().await;
        let (store, fan_outs) = (Arc::clone(store), Arc::clone(&self.fan_outs));
        let recording = async move {
            let recorded = record(&store, &fan_outs, mail).await;
            drop(turn);
            recorded
        };
        let recorded = self.recordings.start(recording).await;
        recorded.unwrap_or(Err(ReceiveError::CutShort))
    }

    /// Makes the copies of the recorded messages for as long as it is polled:
    /// first of those an earlier run of the server left, then of each message
    /// as it comes, and of those left open again later: `interval` is how
    /// often they are looked for, and each waits longer after each try, up to
    /// [`FAN_OUT_RETRY_MAX`](tabellarius_types::limits::FAN_OUT_RETRY_MAX). It
    /// raises and clears the alerts about them.
    ///
    /// Dropped, it stops where it is, and the next one goes on from there. The
    /// copies under way go on until they end, or until [`Reception::finish`].
    /// One runs at a time.
    pub async fn run(&self, store: &Arc<Store>, alerts: &dyn AlertSink, interval: Duration) {
        self.fan_outs.run(store, alerts, interval).await;
    }

    /// The gauge of the recorded messages that wait for an account. It is
    /// read from memory: counted in `queue.db` at each pass of
    /// [`Reception::run`], and followed in between, each record once.
    pub fn open_records(&self) -> u64 {
        self.fan_outs.gauge().read()
    }

    /// The gauge of the records that wait for their turn, or have it.
    pub fn records_in_turn(&self) -> usize {
        self.fan_outs.flows().known()
    }

    /// The gauge of the copies being made, those included that took too long
    /// and that nobody waits for: at most
    /// [`FAN_OUT_COPIES_HELD_MAX`](tabellarius_types::limits::FAN_OUT_COPIES_HELD_MAX).
    /// One that stays above zero tells of a disk that hangs.
    pub fn copies_in_hand(&self) -> usize {
        self.fan_outs.copies_in_hand()
    }

    /// Waits for the messages being recorded whose caller went away, and stops
    /// the copies under way: the next start makes them, unless their commit
    /// was asked for. Once [`Reception::run`] is dropped and no caller is left
    /// to bring another message, nothing here holds the store afterwards.
    pub async fn finish(&self) {
        self.recordings.finish().await;
        self.fan_outs.stop_copies().await;
    }
}

/// `recipients` without those whose account came before.
fn each_once(mut recipients: Vec<Recipient>) -> Vec<Recipient> {
    let mut seen = HashSet::new();
    recipients.retain(|recipient| seen.insert(recipient.account));
    recipients
}

/// Makes the record of `mail` durable, with the intent of its flow in the
/// same commit, and has the flow tried at once.
async fn record<S, R>(
    store: &Store,
    fan_outs: &FanOuts,
    mail: ReceivedMail<S>,
) -> Result<InboundId, ReceiveError>
where
    S: Fn() -> R + Send + 'static,
    R: Read + Send + 'static,
{
    let (accounts, recipients) = (mail.recipients.len(), mail.envelope.recipients.len());
    let (size, text) = (mail.envelope.size, mail.text);
    let targets = mail.recipients.into_iter().map(|recipient| Target {
        account: recipient.account,
        tag: recipient.tag,
    });
    let message = InboundMessage {
        envelope: mail.envelope,
        targets: targets.collect(),
        accepted_at_unix_ms: mail.received_at_unix_ms,
        body: move || Announced::new(text(), size),
    };
    let actor = Actor::new(Principal::System);
    let accepted = accept(store, actor, message, |record, batch| async move {
        // The id of a record is one of an intent.
        let id = intent_id(record).map_err(|_| StoreError::Closed)?;
        let change = fan_outs.gauge().change().await;
        let started = store.start_owned::<FanOut>(id.clone(), &record, batch);
        match started.await? {
            IntentStart::Started(_) => Ok(change),
            // Nothing was committed, which must not pass for a success.
            IntentStart::Existing(record) => Err(StoreError::IntentStartedAlready {
                home: FanOut::HOME,
                kind: FanOut::KIND,
                id,
                record,
            }),
        }
    });
    let (record, change) = accepted
        .await
        .map_err(|error| ReceiveError::NotRecorded(Box::new(error)))?;
    fan_outs.begin(record, change);
    tracing::info!(%record, accounts, recipients, "inbound record accepted");
    Ok(record)
}

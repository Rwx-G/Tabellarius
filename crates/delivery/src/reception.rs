//! What a message that comes in takes: the direct way into its one account,
//! or a record for several. The choice is made here and nowhere else.

use std::io::{self, Read};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_directory::Directory;
use tabellarius_queue::{
    Envelope, Findings, InboundId, InboundMessage, Outbound, QueueError, SendingCounts, Target,
    accept,
};
use tabellarius_spam::{Refusals, ServerFindings, Session};
use tabellarius_store::{Batch, IntentStart, OwnedFlow, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::AlertSink;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{INBOUND_ACCEPTED_AT_ONCE, INBOUND_LARGE_ACCEPTED_AT_ONCE};
use tokio::sync::Semaphore;

use crate::content::{Announced, IncomingMessage, MayBeStored, stored_size, trace_of_mail};
use crate::fan_out::{FanOut, FanOuts, intent_id, judged_envelope, trace_of};
use crate::gauge::Change;
use crate::pipeline::{Delivered, Delivery, DeliveryError, Recipient, one_takes_mail};
use crate::submissions::Submissions;
use crate::tasks::Tasks;
use crate::trace::TraceError;
use crate::turns::is_large;

/// Mail somebody sent to accounts of the server.
pub struct ReceivedMail<S> {
    /// What the peer said of it, its size, and the lines of the `Received`
    /// header to put above it.
    pub envelope: Envelope,
    /// Where its recipients lead, in the order they were named. An account
    /// that is there several times gets one copy, with the tag it has the
    /// first time.
    pub destinations: Vec<Destination>,
    /// When its end was read, UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
    /// Makes a reader of its bytes, from the first one each time it is
    /// called: bytes the server has already, in memory or on disk.
    pub text: S,
    /// The session it came in, for the check of who sent it. None for mail no
    /// client brought, of which nothing is said.
    pub session: Option<Session>,
    /// Whether the spam filter may refuse it.
    pub refusals: Refusals,
    /// Whether it may still be stored, asked once, when the message is judged
    /// and read to its end and before anything of it is committed. A no gives
    /// the message up ([`DeliveryError::GivenUp`]): nothing of it is stored.
    /// After a yes it is stored, however long the commit takes, or the
    /// reception fails.
    pub may_be_stored: MayBeStored,
}

/// Where one recipient leads. A message is kept so until it has its turn: an
/// account takes no more than its id then, whatever the tag is.
#[derive(Clone)]
pub struct Destination {
    /// The accounts, each once.
    pub accounts: Vec<AccountId>,
    /// The tag of the plus-address, for each of them.
    pub tag: Option<String>,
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
    /// The one account it leads to did not get it. Or the spam filter refuses
    /// it ([`DeliveryError::Refused`]), however many it leads to. Or it leads
    /// to several, of which none takes mail any more, and it has no record:
    /// they are all closed ([`DeliveryError::AccountClosed`]), or one is
    /// missing at least ([`DeliveryError::NoSuchAccount`]).
    #[error(transparent)]
    NotDelivered(#[from] DeliveryError),
    /// It leads to several accounts, and
    /// [`INBOUND_OPEN_RECORDS_MAX`](tabellarius_types::limits::INBOUND_OPEN_RECORDS_MAX)
    /// messages wait for theirs already. Nothing was written.
    #[error("too many recorded messages wait for their accounts")]
    TooManyOpenRecords,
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

/// The mail that comes in: one for the server, like its [`Delivery`].
///
/// [`Reception::receive`] is all a session calls. The server has
/// [`Reception::run`] polled for as long as it lives, and calls
/// [`Reception::finish`] when it stops, before it closes the store.
pub struct Reception {
    delivery: Arc<Delivery>,
    directory: Arc<Directory>,
    fan_outs: Arc<FanOuts>,
    /// Taken before one of `turns`, by the large messages.
    large_turns: Arc<Semaphore>,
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
            large_turns: Arc::new(Semaphore::new(INBOUND_LARGE_ACCEPTED_AT_ONCE)),
            turns: Arc::new(Semaphore::new(INBOUND_ACCEPTED_AT_ONCE)),
            recordings: Tasks::default(),
        }
    }

    /// The submissions of the server, whose local recipients have their copies
    /// made here. What leaves waits in `outbound`, and `counts` has the places
    /// each message takes.
    pub fn submissions(&self, outbound: Arc<Outbound>, counts: Arc<SendingCounts>) -> Submissions {
        let (directory, fan_outs) = (Arc::clone(&self.directory), Arc::clone(&self.fan_outs));
        Submissions::new(directory, fan_outs, outbound, counts)
    }

    /// Takes `mail` and says where it is: it may be acknowledged then, and
    /// never on an error.
    ///
    /// One account gets it before this returns. For several, this returns once
    /// the message is recorded, and waits for none of them: each gets its
    /// copy afterwards, or none if it is closed by then, and the sender is
    /// told nothing more. So one of them at least takes mail when the message
    /// has its turn to be recorded, or it is not: whoever sent it would hear
    /// that it is stored, and nobody would have it.
    ///
    /// The spam filter judges the message before any of this, once for all its
    /// accounts, and may refuse it. Each copy is then filed by what was found
    /// and by what its account adds.
    ///
    /// A message that waits for its turn holds what `mail` does, and once it is
    /// judged what was found in it, which is
    /// [`SPAM_FINDINGS_RECORD_MAX_BYTES`](tabellarius_types::limits::SPAM_FINDINGS_RECORD_MAX_BYTES)
    /// at most. What a record is made of is there for
    /// [`INBOUND_ACCEPTED_AT_ONCE`] messages at once, within
    /// [`INBOUND_RECORDING_BYTES`](tabellarius_types::limits::INBOUND_RECORDING_BYTES)
    /// each.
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
        let (return_path, received) =
            trace_of(mail.envelope.sender.as_deref(), &mail.envelope.received)?;
        let trace = trace_of_mail(&return_path, &[received]);
        if lead_to_several(&mail.destinations) {
            return self.record(store, trace, mail).await.map(Receipt::Recorded);
        }
        let size = usize::try_from(mail.envelope.size).unwrap_or(usize::MAX);
        let message = IncomingMessage::received(
            trace,
            judged_envelope(mail.envelope, mail.received_at_unix_ms, mail.session),
            mail.refusals,
            mail.may_be_stored,
            size,
            (mail.text)(),
        );
        let recipients: Vec<_> = each_once(mail.destinations)
            .into_iter()
            .map(|Target { account, tag }| Recipient { account, tag })
            .collect();
        let delivered = self
            .delivery
            .deliver(store, &self.directory, message, &recipients);
        Ok(Receipt::Delivered(delivered.await?))
    }

    /// Judges `mail`, which is stored below `trace`, then records it once it has
    /// its turn, in a task that its caller does not stop, and has the copies
    /// made.
    async fn record<S, R>(
        &self,
        store: &Arc<Store>,
        trace: String,
        mail: ReceivedMail<S>,
    ) -> Result<InboundId, ReceiveError>
    where
        S: Fn() -> R + Send + 'static,
        R: Read + Send + 'static,
    {
        let ReceivedMail {
            envelope,
            destinations,
            received_at_unix_ms,
            text,
            session,
            refusals,
            may_be_stored,
        } = mail;
        // Before the message is read, and again once it is its turn.
        let is_taken = || {
            one_takes_mail(&self.directory, accounts_of(&destinations))?;
            if !self.fan_outs.has_room() {
                return Err(ReceiveError::TooManyOpenRecords);
            }
            Ok(())
        };
        is_taken()?;
        let size = usize::try_from(envelope.size).unwrap_or(usize::MAX);
        let judging = self.delivery.judge(store, stored_size(&trace, size), || {
            let mut accounts = Vec::with_capacity(accounts_of(&destinations).count());
            accounts.extend(accounts_of(&destinations));
            accounts.sort_unstable();
            accounts.dedup();
            let message = IncomingMessage::received(
                trace,
                judged_envelope(envelope.clone(), received_at_unix_ms, session),
                refusals,
                Box::new(|| true),
                size,
                text(),
            );
            (message, accounts)
        });
        let findings = kept(&*judging.await?);
        // A caller that leaves while it waits leaves nothing behind.
        let large_turn = if is_large(size) {
            Some(Arc::clone(&self.large_turns).acquire_owned().await)
        } else {
            None
        };
        let turn = Arc::clone(&self.turns).acquire_owned().await;
        // After the wait, which may be long: what is so now counts.
        is_taken()?;
        let mail = JudgedMail {
            envelope,
            destinations,
            received_at_unix_ms,
            text,
            may_be_stored,
            findings,
        };
        let (store, fan_outs) = (Arc::clone(store), Arc::clone(&self.fan_outs));
        let recording = async move {
            let recorded = record(&store, &fan_outs, mail).await;
            drop((turn, large_turn));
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

    /// The gauge of the bytes of memory counted for the messages being
    /// delivered, copies included.
    pub fn memory_in_use(&self) -> u64 {
        self.delivery.memory_in_use()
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

/// `findings` as a record keeps them.
pub(crate) fn kept(findings: &ServerFindings) -> Findings {
    Findings(findings.to_bytes().unwrap_or_else(|error| {
        // The copies are judged without them.
        tracing::error!(%error, "the findings of a message cannot be kept");
        Vec::new()
    }))
}

/// The accounts of `destinations`, some of them several times perhaps.
fn accounts_of(destinations: &[Destination]) -> impl Iterator<Item = AccountId> {
    let accounts = destinations.iter().map(|destination| &destination.accounts);
    accounts.flatten().copied()
}

fn lead_to_several(destinations: &[Destination]) -> bool {
    let mut accounts = accounts_of(destinations);
    let first = accounts.next();
    accounts.any(|account| Some(account) != first)
}

/// The accounts of `destinations` once each, with the tag of the first
/// destination that leads to it.
fn each_once(destinations: Vec<Destination>) -> Vec<Target> {
    let mut targets = Vec::with_capacity(accounts_of(&destinations).count());
    for Destination { accounts, tag } in destinations {
        let tag: Option<Arc<str>> = tag.map(Arc::from);
        targets.extend(accounts.into_iter().map(|account| Target {
            account,
            tag: tag.clone(),
        }));
    }
    // Those of one account stay in their order.
    targets.sort_by_key(|target| target.account);
    targets.dedup_by_key(|target| target.account);
    targets.shrink_to_fit();
    targets
}

/// Mail that is about to be recorded.
struct JudgedMail<S> {
    envelope: Envelope,
    destinations: Vec<Destination>,
    received_at_unix_ms: i64,
    text: S,
    may_be_stored: MayBeStored,
    findings: Findings,
}

/// The answer to `may_be_stored`, for every reader of a text: it may be read
/// again when it has to be written again.
pub(crate) struct StorePermit(Mutex<Permit>);

enum Permit {
    NotAsked(MayBeStored),
    Answered(bool),
}

impl StorePermit {
    pub(crate) fn new(may_be_stored: MayBeStored) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Permit::NotAsked(may_be_stored))))
    }

    /// Asks, the first time.
    fn is_given(&self) -> bool {
        let mut permit = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let before = std::mem::replace(&mut *permit, Permit::Answered(false));
        let is_given = match before {
            Permit::NotAsked(may_be_stored) => may_be_stored(),
            Permit::Answered(is_given) => is_given,
        };
        *permit = Permit::Answered(is_given);
        is_given
    }

    /// Whether it was asked for, and refused.
    pub(crate) fn is_refused(&self) -> bool {
        let permit = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        matches!(*permit, Permit::Answered(false))
    }
}

/// A text that ends only if the message may be stored: no record is committed
/// before all of its text was read.
pub(crate) struct Permitted<R> {
    pub(crate) text: R,
    pub(crate) permit: Arc<StorePermit>,
}

impl<R: Read> Read for Permitted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.text.read(buffer)?;
        if read == 0 && !buffer.is_empty() && !self.permit.is_given() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(read)
    }
}

/// Commits `batch`, which adds `record`, with the intent of its flow. What is
/// returned is for [`FanOuts::begin`].
pub(crate) async fn start_fan_out<'fan_outs>(
    store: &Store,
    fan_outs: &'fan_outs FanOuts,
    record: InboundId,
    batch: Batch,
) -> Result<Change<'fan_outs>, StoreError> {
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
}

/// Makes the record of `mail` durable, with the intent of its flow in the
/// same commit, and has the flow tried at once.
async fn record<S, R>(
    store: &Store,
    fan_outs: &FanOuts,
    mail: JudgedMail<S>,
) -> Result<InboundId, ReceiveError>
where
    S: Fn() -> R + Send + 'static,
    R: Read + Send + 'static,
{
    let targets = each_once(mail.destinations);
    let (accounts, recipients) = (targets.len(), mail.envelope.recipients.len());
    let (size, text) = (mail.envelope.size, mail.text);
    let id = mail.envelope.received_id.clone();
    let permit = StorePermit::new(mail.may_be_stored);
    let for_readers = Arc::clone(&permit);
    let message = InboundMessage {
        envelope: mail.envelope,
        findings: mail.findings,
        targets,
        accepted_at_unix_ms: mail.received_at_unix_ms,
        body: move || Permitted {
            text: Announced::new(text(), size),
            permit: Arc::clone(&for_readers),
        },
    };
    let actor = Actor::new(Principal::System);
    let accepted = accept(store, actor, message, |record, batch| {
        start_fan_out(store, fan_outs, record, batch)
    });
    let (record, change) = accepted.await.map_err(|error| match permit.is_refused() {
        true => DeliveryError::GivenUp.into(),
        false => ReceiveError::NotRecorded(Box::new(error)),
    })?;
    fan_outs.begin(record, change);
    tracing::info!(id, %record, accounts, recipients, "inbound record accepted");
    Ok(record)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    #[test]
    fn an_account_is_a_target_once_with_the_first_tag_and_no_room_is_left() {
        let destination = |accounts: &[u64], tag: Option<&str>| Destination {
            accounts: accounts.iter().copied().map(account).collect(),
            tag: tag.map(str::to_owned),
        };
        let targets = each_once(vec![
            destination(&[3, 1], Some("shop")),
            destination(&[1, 2, 3], None),
            destination(&[2, 4, 1], Some("list")),
        ]);
        let found: Vec<_> = targets
            .iter()
            .map(|target| (target.account, target.tag.as_deref()))
            .collect();
        let expected = [
            (account(1), Some("shop")),
            (account(2), None),
            (account(3), Some("shop")),
            (account(4), Some("list")),
        ];
        assert_eq!(found, expected);
        assert_eq!(targets.capacity(), expected.len());
        let (Some(first), Some(third)) = (&targets[0].tag, &targets[2].tag) else {
            unreachable!("they have one")
        };
        assert!(Arc::ptr_eq(first, third), "one text for one recipient");
    }
}

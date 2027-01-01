//! What a message that is submitted to leave takes: one commit for all its
//! recipients, those of this server and the others.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tabellarius_directory::{AccountState, Directory, Resolution, Snapshot};
use tabellarius_queue::{
    Envelope, InvalidMessage, NoPlaces, Outbound, OutboundId, OutboundMessage, OutboundRecipient,
    Places, QueueError, QueueFamily, Recipient, Route, SendingCounts, Source, SuppressedRecipient,
    Target, TlsRequirement, record_suppressed, submit, suppressed_op,
};
use tabellarius_spam::ServerFindings;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{
    SUBMISSIONS_ACCEPTED_AT_ONCE, SUBMISSIONS_LARGE_ACCEPTED_AT_ONCE,
    SUPPRESSED_RECORDS_WAITING_MAX,
};
use tabellarius_types::sending::{SendingIdentityType, SendingLimits};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

use crate::content::{Announced, MayBeStored};
use crate::fan_out::{FanOuts, trace_of};
use crate::reception::{Permitted, StorePermit, kept, start_fan_out};
use crate::tasks::Tasks;
use crate::trace::TraceError;
use crate::turns::is_large;

/// Mail somebody who may send it has submitted.
pub struct SubmittedMail<S> {
    /// Who submits it.
    pub source: Source,
    /// What sort of mail they send.
    pub kind: SendingIdentityType,
    /// What they may send. The message takes a place for each recipient, those
    /// of this server too, when it is asked whether it may be stored. It has
    /// them back if nothing of it is stored, and keeps them if that is not
    /// known. Without them it is not taken ([`SubmitError::NoPlaces`]).
    pub limits: SendingLimits,
    /// The recipients they may not write to. The message does not go there, and
    /// they take no place: each has its Delivery record, with the message.
    pub suppressed: Vec<SuppressedRecipient>,
    /// What the client said of it, its size, and the lines of the `Received`
    /// header to put above it. The address of the client is kept for the
    /// copies of the local recipients alone.
    pub envelope: Envelope,
    /// Whether it may leave without TLS.
    pub tls: TlsRequirement,
    /// How long it is tried before it is given up, from `submitted_at_unix_ms`,
    /// or from the last time the store recorded
    /// ([`Store::recorded_time_unix_ms`]) if the clock is behind that.
    pub lifetime: Duration,
    /// When its end was read, UTC Unix milliseconds.
    pub submitted_at_unix_ms: i64,
    /// Makes a reader of its bytes, from the first one each time it is
    /// called: bytes the server has already, in memory or on disk.
    pub text: S,
    /// Whether it may still be stored, asked once, when it is read to its end
    /// and before anything is committed. A no gives it up
    /// ([`SubmitError::GivenUp`]). After a yes it is stored, however long the
    /// commit takes, or the submission fails.
    pub may_be_stored: MayBeStored,
    /// Is told what became of it, even when the caller of
    /// [`Submissions::submit`] went away.
    pub when_ended: WhenEnded,
}

type Outcome = Result<OutboundId, SubmitError>;
type Tell = Box<dyn FnOnce(&Outcome) + Send>;

/// Whom to tell how a submission ended, once, whatever happens to it: what was
/// counted for a message that is not stored can be given back. The default
/// tells nobody.
#[derive(Default)]
pub struct WhenEnded {
    tell: Option<Tell>,
    /// Whether the submission has its turn, so that it may be stored.
    has_turn: bool,
}

impl WhenEnded {
    /// Calls `tell` with what [`Submissions::submit`] returns, or would have. A
    /// submission nobody waited for any more when its turn came was given up
    /// ([`SubmitError::GivenUp`]), and it is not known what became of one that
    /// was cut short later ([`SubmitError::Unknown`]).
    pub fn new(tell: impl FnOnce(&Result<OutboundId, SubmitError>) + Send + 'static) -> Self {
        Self {
            tell: Some(Box::new(tell)),
            has_turn: false,
        }
    }

    fn tell(mut self, outcome: &Outcome) {
        if let Some(tell) = self.tell.take() {
            tell(outcome);
        }
    }
}

impl Drop for WhenEnded {
    fn drop(&mut self) {
        if let Some(tell) = self.tell.take() {
            tell(&Err(match self.has_turn {
                true => SubmitError::Unknown(None),
                false => SubmitError::GivenUp,
            }));
        }
    }
}

/// Why a recipient cannot be taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecipientRefusal {
    /// Its domain is not a name of the DNS, or it is no address.
    #[error("it is at no domain mail can be sent to")]
    Unroutable,
    /// Its domain is a Hosted domain, which has no such address.
    #[error("there is no such address")]
    Unknown,
    /// Every account it leads to is closed.
    #[error("its account is closed")]
    Closed,
    /// It is a reserved address of a Hosted domain without a postmaster
    /// account.
    #[error("its domain has no postmaster account")]
    NoPostmaster,
}

/// Why a submission is not to be acknowledged. Whoever logs it names nobody.
#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    /// The sender or the `Received` header cannot be written above it.
    #[error(transparent)]
    Trace(#[from] TraceError),
    /// A recipient cannot be taken, so nobody gets it.
    #[error("recipient {place} is refused: {reason}")]
    Recipient {
        /// Its place among those of the envelope, from 0.
        place: usize,
        /// Why.
        reason: RecipientRefusal,
    },
    /// It goes past a limit, or is for nobody.
    #[error(transparent)]
    Invalid(InvalidMessage),
    /// It has local recipients, and
    /// [`INBOUND_OPEN_RECORDS_MAX`](tabellarius_types::limits::INBOUND_OPEN_RECORDS_MAX)
    /// messages wait for their accounts already.
    #[error("too many recorded messages wait for their accounts")]
    TooManyOpenRecords,
    /// Who submits it may not write to that many recipients, or not now.
    #[error(transparent)]
    NoPlaces(NoPlaces),
    /// It was given up before it could be stored.
    #[error("the submission was given up before it was stored")]
    GivenUp,
    /// The disk or the store refused it.
    #[error("the submission was not stored: {0}")]
    NotStored(#[source] Box<QueueError>),
    /// Its commit failed at its very end, or what was waiting for it is gone:
    /// it may be queued, and leaves then. One that is submitted again is
    /// another message.
    #[error("it is not known whether the submission was stored")]
    Unknown(#[source] Option<Box<QueueError>>),
}

impl SubmitError {
    /// Whether the same submission may be taken later: what fails for a reason
    /// of the server is never for good.
    pub const fn is_temporary(&self) -> bool {
        match self {
            Self::Recipient { reason, .. } => match reason {
                RecipientRefusal::NoPostmaster => true,
                RecipientRefusal::Unroutable
                | RecipientRefusal::Unknown
                | RecipientRefusal::Closed => false,
            },
            Self::Trace(_) | Self::Invalid(_) | Self::NoPlaces(NoPlaces::Ever(_)) => false,
            Self::NoPlaces(NoPlaces::Now(_))
            | Self::TooManyOpenRecords
            | Self::GivenUp
            | Self::NotStored(_)
            | Self::Unknown(_) => true,
        }
    }

    /// Whether it may be stored all the same. If not, nothing of it is.
    pub const fn may_be_stored(&self) -> bool {
        match self {
            Self::Unknown(_) => true,
            Self::Trace(_)
            | Self::Recipient { .. }
            | Self::Invalid(_)
            | Self::NoPlaces(_)
            | Self::TooManyOpenRecords
            | Self::GivenUp
            | Self::NotStored(_) => false,
        }
    }
}

/// The mail that is submitted to leave: one for the server, made by
/// [`Reception::submissions`](crate::Reception::submissions). The server calls
/// [`Submissions::finish`] when it stops, before it finishes the reception.
pub struct Submissions {
    directory: Arc<Directory>,
    fan_outs: Arc<FanOuts>,
    outbound: Arc<Outbound>,
    counts: Arc<SendingCounts>,
    /// Taken before one of `turns`, by the large messages.
    large_turns: Arc<Semaphore>,
    turns: Arc<Semaphore>,
    /// The room for refused recipients that wait to be recorded.
    refusals: Arc<Semaphore>,
    recordings: Tasks,
}

/// What a submission holds while it is stored: its turn, and that of a large
/// message.
type Turn = (
    Result<OwnedSemaphorePermit, AcquireError>,
    Option<Result<OwnedSemaphorePermit, AcquireError>>,
);

impl Submissions {
    pub(crate) fn new(
        directory: Arc<Directory>,
        fan_outs: Arc<FanOuts>,
        outbound: Arc<Outbound>,
        counts: Arc<SendingCounts>,
    ) -> Self {
        Self {
            directory,
            fan_outs,
            outbound,
            counts,
            large_turns: Arc::new(Semaphore::new(SUBMISSIONS_LARGE_ACCEPTED_AT_ONCE)),
            turns: Arc::new(Semaphore::new(SUBMISSIONS_ACCEPTED_AT_ONCE)),
            refusals: Arc::new(Semaphore::new(SUPPRESSED_RECORDS_WAITING_MAX)),
            recordings: Tasks::default(),
        }
    }

    /// Queues `mail` for all its recipients or for none, and says which message
    /// it is. It is on stable storage then and may be acknowledged; on an error
    /// it may not.
    ///
    /// Two recipients with the same [`AddressKey`] are one, the first. Those of
    /// a Hosted domain never leave: the accounts they lead to get their copies
    /// afterwards. One that cannot be taken refuses the message.
    ///
    /// Dropping the future gives up a submission that waits for its turn, one
    /// of [`SUBMISSIONS_ACCEPTED_AT_ONCE`]. Once it has it, the submission goes
    /// on as if the caller had stayed. [`SubmittedMail::when_ended`] is told how
    /// it ended in each case.
    pub async fn submit<S, R>(
        &self,
        store: &Arc<Store>,
        mut mail: SubmittedMail<S>,
    ) -> Result<OutboundId, SubmitError>
    where
        S: Fn() -> R + Send + 'static,
        R: Read + Send + 'static,
    {
        let mut when_ended = std::mem::take(&mut mail.when_ended);
        let (turn, recipients) = match self.turn_of(&mail.envelope).await {
            Ok(taken) => taken,
            Err(error) => {
                let refused = Err(error);
                when_ended.tell(&refused);
                return refused;
            }
        };
        when_ended.has_turn = true;
        let store = Arc::clone(store);
        let (fan_outs, outbound) = (Arc::clone(&self.fan_outs), Arc::clone(&self.outbound));
        let counts = Arc::clone(&self.counts);
        let recording = async move {
            let taken = ask_for_places(&counts, &mut mail, recipients.len());
            let queued = queue(&store, &fan_outs, mail, recipients, &taken).await;
            drop(turn);
            if let Some(&Ok(places)) = taken.get() {
                settle(&store, &counts, places, &queued).await;
            }
            if queued.is_ok() {
                outbound.queued();
            }
            when_ended.tell(&queued);
            queued
        };
        let queued = self.recordings.start(recording).await;
        queued.unwrap_or(Err(SubmitError::Unknown(None)))
    }

    /// Records `recipients`, each address once, which `source` may not write to
    /// and which a transaction without a message named at `at_unix_ms`. Returns
    /// at once. They are not recorded, which the log says, while those of
    /// [`SUPPRESSED_RECORDS_WAITING_MAX`] transactions wait.
    pub fn note_suppressed(
        &self,
        store: &Arc<Store>,
        source: Source,
        at_unix_ms: i64,
        recipients: Vec<SuppressedRecipient>,
    ) {
        let count = recipients.len();
        let Ok(room) = Arc::clone(&self.refusals).try_acquire_owned() else {
            tracing::warn!(
                count,
                "suppressed recipients are not recorded, too many at once"
            );
            return;
        };
        let store = Arc::clone(store);
        // Nobody waits for it.
        drop(self.recordings.start(async move {
            let recorded = record_suppressed(&store, source, at_unix_ms, recipients);
            if let Err(error) = recorded.await {
                tracing::error!(count, "suppressed recipients are not recorded: {error}");
            }
            drop(room);
        }));
    }

    /// Waits for the turn of a message with `envelope`, and says where its
    /// recipients lead then.
    async fn turn_of(
        &self,
        envelope: &Envelope,
    ) -> Result<(Turn, Vec<OutboundRecipient>), SubmitError> {
        trace_of(envelope.sender.as_deref(), &envelope.received)?;
        let size = usize::try_from(envelope.size).unwrap_or(usize::MAX);
        let large_turn = if is_large(size) {
            Some(Arc::clone(&self.large_turns).acquire_owned().await)
        } else {
            None
        };
        let turn = Arc::clone(&self.turns).acquire_owned().await;
        // After the wait: what is so now counts.
        let recipients = resolved(&self.directory.snapshot(), &envelope.recipients)?;
        let has_local = recipients.iter().any(is_local);
        if has_local && !self.fan_outs.has_room() {
            return Err(SubmitError::TooManyOpenRecords);
        }
        Ok(((turn, large_turn), recipients))
    }

    /// Waits for the submissions that have their turn and whose caller went
    /// away. Once no caller is left to bring another one, nothing here holds
    /// the store afterwards.
    pub async fn finish(&self) {
        self.recordings.finish().await;
    }
}

const fn is_local(recipient: &OutboundRecipient) -> bool {
    matches!(recipient.route, Route::Local(_))
}

/// Where each of `recipients` leads in `snapshot`, those that are the same
/// address once.
fn resolved(
    snapshot: &Snapshot,
    recipients: &[Recipient],
) -> Result<Vec<OutboundRecipient>, SubmitError> {
    let mut known = BTreeSet::new();
    let mut resolved = Vec::with_capacity(recipients.len());
    for (place, recipient) in recipients.iter().enumerate() {
        let refused = |reason| SubmitError::Recipient { place, reason };
        let address = &recipient.address;
        let key = AddressKey::of(address).ok_or(refused(RecipientRefusal::Unroutable))?;
        let local_part = address.rsplit_once('@').map_or("", |(local, _)| local);
        // The domain as the key has it: every way to write that of a Hosted
        // domain is that one, a final dot included.
        let route = match snapshot.resolve(local_part, key.domain()) {
            Resolution::NotLocal => Route::External,
            Resolution::Unknown => return Err(refused(RecipientRefusal::Unknown)),
            Resolution::NoPostmaster => return Err(refused(RecipientRefusal::NoPostmaster)),
            Resolution::Found(found) => {
                let tag: Option<Arc<str>> = found.tag.map(Arc::from);
                let accounts = found.accounts.iter();
                let open = accounts.filter(|account| account.state != AccountState::Closed);
                let targets: Vec<_> = open
                    .map(|account| Target {
                        account: account.id,
                        tag: tag.clone(),
                    })
                    .collect();
                if targets.is_empty() {
                    return Err(refused(RecipientRefusal::Closed));
                }
                Route::Local(targets)
            }
        };
        if known.insert(key) {
            resolved.push(OutboundRecipient {
                recipient: recipient.clone(),
                route,
            });
        }
    }
    Ok(resolved)
}

/// What came of the question for places, once it was asked.
type Taken = Arc<OnceLock<Result<Places, NoPlaces>>>;

/// Has `mail` take places for its `recipients` once its caller said it may be
/// stored.
fn ask_for_places<S>(
    counts: &Arc<SendingCounts>,
    mail: &mut SubmittedMail<S>,
    recipients: usize,
) -> Taken {
    let Source::Identity(identity) = mail.source;
    let recipients = u32::try_from(recipients).unwrap_or(u32::MAX);
    let (limits, counts) = (mail.limits, Arc::clone(counts));
    let taken = Taken::default();
    let asked = Arc::clone(&taken);
    let may_be_stored = std::mem::replace(&mut mail.may_be_stored, Box::new(|| false));
    mail.may_be_stored = Box::new(move || {
        let take = || counts.take(identity, &limits, recipients);
        may_be_stored() && asked.get_or_init(take).is_ok()
    });
    taken
}

/// Gives `places` back if nothing of the message that took them is stored.
async fn settle(store: &Store, counts: &SendingCounts, places: Places, queued: &Outcome) {
    if matches!(queued, Err(error) if !error.may_be_stored()) {
        counts.give_back(places);
    } else if let Err(error) = counts.keep(store, places).await {
        tracing::error!("a submission counts until the next start alone: {error}");
    }
}

/// Makes `mail` durable, with the intent of the flow of its local recipients in
/// the same commit, and has that tried at once.
async fn queue<S, R>(
    store: &Store,
    fan_outs: &FanOuts,
    mail: SubmittedMail<S>,
    recipients: Vec<OutboundRecipient>,
    taken: &Taken,
) -> Result<OutboundId, SubmitError>
where
    S: Fn() -> R + Send + 'static,
    R: Read + Send + 'static,
{
    let local = recipients.iter().filter(|each| is_local(each)).count();
    let external = recipients.len() - local;
    let (size, text) = (mail.envelope.size, mail.text);
    let id = mail.envelope.received_id.clone();
    let (source, submitted_at_unix_ms) = (mail.source, mail.submitted_at_unix_ms);
    let Source::Identity(identity) = source;
    let suppressed = mail.suppressed;
    let permit = StorePermit::new(mail.may_be_stored);
    let recorded = store.recorded_time_unix_ms();
    let recorded = recorded.map_err(|error| SubmitError::NotStored(Box::new(error.into())))?;
    let tried_from = submitted_at_unix_ms.max(recorded);
    let asked = Arc::clone(&permit);
    let message = OutboundMessage {
        source,
        kind: mail.kind,
        envelope: mail.envelope,
        recipients,
        findings: kept(&ServerFindings::default()),
        tls: mail.tls,
        submitted_at_unix_ms,
        expires_at_unix_ms: tried_from.saturating_add(milliseconds(mail.lifetime)),
        body: move || Permitted {
            text: Announced::new(text(), size),
            permit: Arc::clone(&asked),
        },
    };
    let is_asked = AtomicBool::new(false);
    let actor = Actor::new(Principal::System);
    let queued = submit(store, actor, message, |message, mut batch| {
        is_asked.store(true, Ordering::Relaxed);
        if !suppressed.is_empty() {
            let op = suppressed_op(Some(message), source, submitted_at_unix_ms, suppressed);
            batch.push::<QueueFamily>(op);
        }
        async move {
            if local > 0 {
                let started = start_fan_out(store, fan_outs, message.inbound(), batch);
                return started.await.map(Some);
            }
            let submitted = store.submit(DatabaseName::Queue, batch).await;
            submitted.map(|_| None)
        }
    });
    let (message, change) = queued.await.map_err(|error| match error {
        _ if permit.is_refused() => match taken.get() {
            Some(&Err(none)) => SubmitError::NoPlaces(none),
            _ => SubmitError::GivenUp,
        },
        QueueError::Invalid(invalid) => SubmitError::Invalid(invalid),
        QueueError::Store(error)
            if is_asked.load(Ordering::Relaxed) && !error.nothing_persists() =>
        {
            SubmitError::Unknown(Some(Box::new(QueueError::Store(error))))
        }
        error => SubmitError::NotStored(Box::new(error)),
    })?;
    if let Some(change) = change {
        fan_outs.begin(message.inbound(), change);
    }
    tracing::info!(id, %identity, outbound = %message, local, external, "submission queued");
    Ok(message)
}

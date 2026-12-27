//! The pipeline (AD-28).

use std::fmt;
use std::io;
use std::sync::Arc;

use tabellarius_directory::{AccountState, Directory, Snapshot};
use tabellarius_mime as mime;
use tabellarius_queue::InboundId;
use tabellarius_queue::{DropReason, Outcome, QueueError, read_body};
use tabellarius_search::{IndexedText, ReadingTurns, SearchMemory, carry};
use tabellarius_spam::{
    Account, Decision, Envelope, Filter, LayerFailure, LayerHealth, Lender, Mail, RefusalReason,
    Refusals, ServerFindings, Standing, learning,
};
use tabellarius_store::{
    AppendedMessage, Batch, BlobRefusal, DatabaseName, DeliveredMessage, MailboxFamily, MailboxOp,
    MailboxRole, MessageMetadata, NewMessage, OpenFlow, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{self, Actor, Principal};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    AUTHENTICATED_HEADER_MAX_BYTES, AUTHENTICATION_HEADER_MAX_BYTES, DELIVERY_BLOB_WRITES_MAX,
    KEY_LOOKUPS_BYTES, MESSAGE_METADATA_MAX_BYTES, SPAM_FINDINGS_BYTES, SPAM_RECORD_MAX_BYTES,
};
use tabellarius_types::peer::OriginalClient;
use tokio::sync::Semaphore;

use crate::append::{AppendError, AppendTarget, AppendedBytes};
use crate::content::{
    AmendedBytes, AmendedReader, Amendment, Assembled, Assembly, Body, IncomingMessage,
    StoredBytes, stored_size,
};
use crate::fan_out::FanOut;
use crate::holds::{Hand, Hold, Thing};
use crate::metadata;
use crate::silences::Silences;
use crate::steps::{Origin, Step};
use crate::turns::{Memory, Place, Turns};

/// An account a message is for, as the directory resolved an address.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The account.
    pub account: AccountId,
    /// What stood after the `+` in the address, for the filters of the User
    /// ([`Step::Filters`](crate::Step::Filters)).
    pub tag: Option<Arc<str>>,
}

/// Without the tag, which is part of an address.
impl fmt::Debug for Recipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Recipient")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// A message that is in an account, on stable storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// The account.
    pub account: AccountId,
    /// Where it is there.
    pub place: DeliveredMessage,
}

/// Why a message was not delivered. Nothing of it is in any account, but
/// for one case of [`DeliveryError::NotStored`].
#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    /// No recipient was given.
    #[error("a delivery needs a recipient")]
    NoRecipient,
    /// The recipients are several accounts. A delivery cannot be whole in
    /// two databases: the caller makes one for each, and keeps the message
    /// until all are done.
    #[error("a delivery goes to one account, not to several")]
    SeveralAccounts,
    /// The account does not exist, or no longer.
    #[error("the account does not exist")]
    NoSuchAccount,
    /// The account was deleted. It takes no message, though it may come back.
    #[error("the account is closed")]
    AccountClosed,
    /// The bytes of the message could not be read, or are not as many as
    /// announced (`UnexpectedEof` for fewer, `InvalidData` for more). Only
    /// the kind is kept: the text of the error is that of the reader of the
    /// caller, who can log it there.
    #[error("the message could not be read: {0}")]
    Unreadable(io::ErrorKind),
    /// The spam filter refuses it, for every recipient. Nothing of it was
    /// written.
    #[error("the message was refused: {}", .0.reason.code())]
    Refused(Box<Refused>),
    /// The spam filter has its sender try again later. Nothing of it was
    /// written. It has the layers that had to judge it and did not: none when a layer
    /// asks for it.
    #[error("the sender is to try again later")]
    Deferred(Vec<LayerFailure>),
    /// The score sends it to Junk unless the account knows its author, who is
    /// proved, and the account could not say. Nothing of it was written.
    #[error("the account cannot say whether it knows the author")]
    AuthorUntold,
    /// Whoever handed it over gave it up before anything of it was written.
    #[error("the message was given up before it was stored")]
    GivenUp,
    /// The message could not be stored: the disk is full, the account has no
    /// Mailboxes yet, the server stops.
    ///
    /// [`StoreError::CommitUnknown`] is the one error after which the message
    /// may be in the account all the same: the disk failed at the very end
    /// of the commit, and only the next start tells. The database takes
    /// nothing more until then, so a caller that tries again later loses
    /// nothing, and may store a second copy.
    #[error("the message could not be stored: {0}")]
    NotStored(#[from] StoreError),
}

/// Why the spam filter refuses a message.
#[derive(Clone, Debug)]
pub struct Refused {
    /// The reason, which the sender is told.
    pub reason: RefusalReason,
    /// What the layers found, which it is not.
    pub findings: Arc<ServerFindings>,
    /// What came with the message.
    pub envelope: Arc<Envelope>,
}

/// Hears what the spam filter decides, to count it. It is called on a thread
/// of the runtime, for each message.
pub trait Judgements: Send + Sync {
    /// A copy was filed, and is on stable storage.
    fn filed(&self, decision: Decision);

    /// A layer was not evaluated for a message, or for the copy of an account.
    fn layer_failed(&self, failure: LayerFailure);
}

/// Hears nothing.
impl Judgements for () {
    fn filed(&self, _: Decision) {}

    fn layer_failed(&self, _: LayerFailure) {}
}

impl DeliveryError {
    /// Whether the same delivery may succeed later. The others are final.
    pub fn is_temporary(&self) -> bool {
        match self {
            DeliveryError::Unreadable(_)
            | DeliveryError::Deferred(_)
            | DeliveryError::AuthorUntold
            | DeliveryError::GivenUp
            | DeliveryError::NotStored(_) => true,
            DeliveryError::NoRecipient
            | DeliveryError::SeveralAccounts
            | DeliveryError::NoSuchAccount
            | DeliveryError::AccountClosed
            | DeliveryError::Refused(_) => false,
        }
    }
}

/// From whom a message came, and when.
#[derive(Clone)]
pub(crate) struct Received {
    pub(crate) client: OriginalClient,
    pub(crate) at_unix_ms: i64,
}

/// A message once it was parsed: what the spam filter judges.
pub(crate) struct ParsedMessage {
    mail: Arc<Mail>,
    bytes: StoredBytes,
    message: Arc<mime::Message>,
    received_from: usize,
    has_fields: bool,
    /// Counted for what the layers may find in it, and for what came with it.
    _judged: Option<Memory>,
}

impl ParsedMessage {
    /// The message of `bytes`, which says `message` of itself, with
    /// `of_the_text` bytes of text kept beside it. All was counted in
    /// `memory`, which keeps what is needed from now on.
    fn of(
        assembled: Assembled,
        message: mime::Message,
        of_the_text: usize,
        mut memory: Memory,
        envelope: Arc<Envelope>,
    ) -> Self {
        let Assembled {
            bytes,
            received_from,
            has_fields,
        } = assembled;
        let answered = message.references.iter().chain(&message.in_reply_to);
        let beside = kept_beside_the_bytes(answered, &envelope.client);
        let kept = bytes.len() + of_the_text + message.memory() + beside;
        let header = message.parts.first().map_or(0, |part| part.header.end);
        let header = header.min(AUTHENTICATED_HEADER_MAX_BYTES);
        let of_the_layers = SPAM_FINDINGS_BYTES + KEY_LOOKUPS_BYTES;
        let judged = memory.split_to(kept, of_the_layers + envelope.memory() + header);
        let (bytes, message) = (StoredBytes::new(bytes, memory), Arc::new(message));
        let mail =
            Mail::new(bytes.clone(), Arc::clone(&message), envelope).with_trace(received_from);
        Self {
            mail: Arc::new(mail),
            bytes,
            message,
            received_from,
            has_fields,
            _judged: judged,
        }
    }

    /// What the spam filter is given of it.
    pub(crate) fn mail(&self) -> &Arc<Mail> {
        &self.mail
    }

    /// What the server put above the message, and what the whole says of itself,
    /// once it was judged and is not to be stored in an account.
    pub(crate) fn told(self) -> (Vec<u8>, MessageMetadata) {
        drop(self.mail);
        let above = self.bytes.as_ref()[..self.received_from].to_vec();
        let message = Arc::unwrap_or_clone(self.message);
        (above, metadata::metadata(message))
    }

    /// The same, made into what is stored of it once its header is amended.
    fn ready(self, text: Arc<IndexedText>, amendment: Amendment<'_>) -> ReadMessage {
        let envelope = self.mail.envelope();
        let received = Received {
            client: envelope.client.clone(),
            at_unix_ms: envelope.received_at_unix_ms,
        };
        // A layer whose work does not end has the message still.
        drop(self.mail);
        let mut message = Arc::unwrap_or_clone(self.message);
        let (bytes, added, removed) =
            AmendedBytes::new(self.bytes, self.received_from, self.has_fields, amendment);
        message.follow_header(added, removed);
        let answers = metadata::take_answers(&mut message);
        ReadMessage {
            received,
            bytes,
            metadata: metadata::metadata(message),
            answers,
            text,
        }
    }
}

/// A message once it was read.
struct ReadMessage {
    received: Received,
    bytes: AmendedBytes,
    metadata: MessageMetadata,
    answers: Vec<String>,
    text: Arc<IndexedText>,
}

/// Parses the bytes of `assembled`, for which `memory` was counted, with the
/// text the message is found by.
fn parsed(
    assembled: Assembled,
    memory: Memory,
    envelope: Arc<Envelope>,
) -> (ParsedMessage, Arc<IndexedText>) {
    let message = mime::read(&assembled.bytes);
    let text = IndexedText::of(&message, &assembled.bytes);
    let message = ParsedMessage::of(assembled, message, text.memory(), memory, envelope);
    (message, Arc::new(text))
}

/// Where the copy of an account goes, and why.
struct Filing {
    /// None for a message that was not judged, which goes to the Inbox.
    decision: Option<Decision>,
    verdict: Option<Vec<u8>>,
}

impl Filing {
    fn role(&self) -> MailboxRole {
        match self.decision {
            None | Some(Decision::Inbox) => MailboxRole::Inbox,
            Some(Decision::Junk) => MailboxRole::Junk,
        }
    }
}

/// What puts a message in an account.
#[derive(Clone, Copy)]
enum Commit<'a> {
    /// A delivery, to where `filing` says. The step of `flow` goes in the same
    /// commit, so the message and the record that it is there are both in the
    /// account or neither is.
    Delivery {
        origin: Origin,
        filing: &'a Filing,
        flow: Option<&'a OpenFlow<FanOut>>,
    },
    /// A session of the User.
    Append(&'a AppendTarget),
}

/// The copy of one account of a recorded message.
pub(crate) struct RecordedCopy {
    /// The flow of the record, whose id it carries.
    pub(crate) flow: Arc<OpenFlow<FanOut>>,
    /// The trace headers of the message.
    pub(crate) trace: Arc<str>,
    /// The size of its body.
    pub(crate) size: usize,
    pub(crate) envelope: Arc<Envelope>,
    /// What the server layers found in the message before it was recorded;
    /// none when nobody can tell any more.
    pub(crate) findings: Option<Arc<ServerFindings>>,
    pub(crate) recipient: Recipient,
}

impl RecordedCopy {
    /// How many bytes are stored.
    pub(crate) fn stored_size(&self) -> usize {
        stored_size(&self.trace, self.size)
    }
}

/// Why the copy of an account was not made.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CopyError {
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    /// The body could not be read.
    #[error(transparent)]
    Body(#[from] QueueError),
    /// Another copy hangs in the account.
    #[error("another copy hangs in the account")]
    AccountHangs,
}

/// The bytes of a body on their way from its blob, with the turn of the
/// delivery: the reading goes on when its caller is dropped.
pub(crate) struct Reading {
    assembly: Assembly,
    memory: Memory,
    place: Place,
}

impl io::Write for Reading {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.assembly.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The pipeline of the server: one, so that its bounds hold for all the mail
/// there is.
pub struct Delivery {
    clock: Arc<dyn Clock>,
    pub(crate) turns: Turns,
    /// Held by the one message that is read again.
    pub(crate) reading_again: Arc<Semaphore>,
    filter: Filter,
    judgements: Arc<dyn Judgements>,
    silences: Silences,
}

impl Delivery {
    /// A pipeline that dates what it does by `clock`, without a layer of the
    /// spam filter: nothing it judges is refused or goes to Junk.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_filter(clock, Filter::without_layers(), Arc::new(()))
    }

    /// The same, which judges what it delivers by `filter` and tells
    /// `judgements`.
    pub fn with_filter(
        clock: Arc<dyn Clock>,
        filter: Filter,
        judgements: Arc<dyn Judgements>,
    ) -> Self {
        let turns = Turns::new();
        Self {
            clock,
            filter: filter.borrowing_from(turns.lender()),
            judgements,
            silences: Silences::default(),
            turns,
            reading_again: Arc::new(Semaphore::new(1)),
        }
    }

    /// The memory counted for the messages being delivered, in bytes: at
    /// most [`DELIVERY_MEMORY_BYTES`](tabellarius_types::limits::DELIVERY_MEMORY_BYTES).
    pub fn memory_in_use(&self) -> u64 {
        self.turns.memory_in_use()
    }

    /// How many messages have a place among those that are read, sealed and
    /// synced: at most
    /// [`DELIVERIES_READ_AT_ONCE`](tabellarius_types::limits::DELIVERIES_READ_AT_ONCE).
    pub fn places_in_use(&self) -> usize {
        self.turns.places_in_use()
    }

    /// Puts `message` in the Inbox or in Junk of the one account `recipients`
    /// name, as the spam filter decides, and answers once it is on stable
    /// storage there. An account named twice gets one copy. An account that is
    /// closed once the message is about to be stored still gets it, as one that
    /// came a moment before.
    ///
    /// The filter may refuse the message ([`DeliveryError::Refused`]) or defer it
    /// ([`DeliveryError::Deferred`]), and nothing is written then. Nor is
    /// anything, for a while, when the score sends the message to Junk and the
    /// account cannot say whether it knows its proved author
    /// ([`DeliveryError::AuthorUntold`]). While it waits for an answer, the
    /// delivery has its memory and no place among those that are read.
    ///
    /// On an error, nothing of the message is in an account, but for the one
    /// [`DeliveryError::NotStored`] tells of. After that one, or when the
    /// caller drops the future, the message is in the account or it is not,
    /// and the caller does not know: it may deliver it twice, never lose it.
    pub async fn deliver(
        &self,
        store: &Store,
        directory: &Directory,
        message: IncomingMessage,
        recipients: &[Recipient],
    ) -> Result<Delivered, DeliveryError> {
        let size = message.stored_size();
        let is_judged = !Step::SpamVerdict.is_skipped_by(message.origin);
        let turn = if is_judged {
            self.turns.next_judged(size).await
        } else {
            self.turns.next(size).await
        };
        let (memory, place) = turn.ok_or(StoreError::Closed)?;
        // After the wait, which may be long: the state of the account is the
        // one it has now.
        let account = one_account(directory, recipients)?;
        let IncomingMessage {
            origin,
            envelope,
            refusals,
            may_be_stored,
            body,
        } = message;
        let (message, text) = store
            .run_blocking(move || {
                let parsed = parsed(body.read()?, memory, Arc::new(envelope));
                drop(place);
                Ok(parsed)
            })
            .await?
            .map_err(unreadable)?;
        let (filing, findings) = if is_judged {
            let findings = self.judged(store, &message, &[account], refusals).await?;
            let tag = recipients.first().and_then(|first| first.tag.clone());
            let account = Account { id: account, tag };
            let filing = self.filed(store, &message, &findings, &account, None);
            (filing.await?, Some(findings))
        } else {
            let filing = Filing {
                decision: None,
                verdict: None,
            };
            (filing, None)
        };
        let place = self.turns.place(size).await.ok_or(StoreError::Closed)?;
        // Judging takes time too.
        one_account(directory, recipients)?;
        let ready = move || {
            let found = findings.as_ref().and_then(|found| found.authentication());
            message.ready(
                text,
                found.map_or(Amendment::None, Amendment::Authenticated),
            )
        };
        let message = store.run_blocking(ready).await?;
        if !may_be_stored() {
            return Err(DeliveryError::GivenUp);
        }
        let commit = Commit::Delivery {
            origin,
            filing: &filing,
            flow: None,
        };
        let stored = self.store(store, account, message, Some(place), commit);
        match stored.await? {
            Some(place) => Ok(Delivered { account, place }),
            // Only the step of a flow can be there already.
            None => Err(StoreError::Closed.into()),
        }
    }

    /// What the server layers of the spam filter find in a message of `size`
    /// bytes that is about to be recorded, or that they refuse or defer it. `message`
    /// gives it with the accounts it leads to, once it has its turn. Nothing of
    /// it is kept in memory after.
    pub(crate) async fn judge(
        &self,
        store: &Store,
        size: usize,
        message: impl FnOnce() -> (IncomingMessage, Vec<AccountId>),
    ) -> Result<Arc<ServerFindings>, DeliveryError> {
        let read = self.read_to_judge(store, size, || {
            let (message, accounts) = message();
            (message.body, message.envelope, (accounts, message.refusals))
        });
        let (message, (accounts, refusals)) = read.await?;
        self.judged(store, &message, &accounts, refusals).await
    }

    /// How it goes with each layer of the spam filter.
    pub fn health_of_layers(&self) -> impl Iterator<Item = LayerHealth> {
        self.filter.health()
    }

    /// The spam filter.
    pub(crate) fn filter(&self) -> &Filter {
        &self.filter
    }

    /// The message of `size` bytes that `message` gives once it has its turn, read
    /// to be judged and not to be stored, with what comes with it.
    pub(crate) async fn read_to_judge<T>(
        &self,
        store: &Store,
        size: usize,
        message: impl FnOnce() -> (Body, Envelope, T),
    ) -> Result<(ParsedMessage, T), DeliveryError> {
        let turn = self.turns.next_judged(size).await;
        let (memory, place) = turn.ok_or(StoreError::Closed)?;
        let (body, envelope, beside) = message();
        let message = store
            .run_blocking(move || {
                let assembled = body.read()?;
                let read = mime::read(&assembled.bytes);
                let message = ParsedMessage::of(assembled, read, 0, memory, Arc::new(envelope));
                drop(place);
                Ok(message)
            })
            .await?
            .map_err(unreadable)?;
        Ok((message, beside))
    }

    /// Asks the server layers about `message`.
    async fn judged(
        &self,
        store: &Store,
        message: &ParsedMessage,
        accounts: &[AccountId],
        refusals: Refusals,
    ) -> Result<Arc<ServerFindings>, DeliveryError> {
        let pool = store.blocking();
        let judging = self
            .filter
            .judge_message(&pool, &message.mail, accounts, refusals);
        let verdict = judging.await;
        for failure in verdict.failures {
            self.judgements.layer_failed(failure);
        }
        match verdict.refusal {
            None if verdict.is_deferred => Err(DeliveryError::Deferred(verdict.unjudged_by)),
            None => Ok(verdict.findings),
            Some(reason) => Err(DeliveryError::Refused(Box::new(Refused {
                reason,
                findings: verdict.findings,
                envelope: message.mail.shared_envelope(),
            }))),
        }
    }

    /// Asks the account layers about `message`, and has the decision. Without
    /// an answer that would change it, there is none for a while
    /// ([`DeliveryError::AuthorUntold`]). `record` is that of the message, if
    /// it has one.
    async fn filed(
        &self,
        store: &Store,
        message: &ParsedMessage,
        findings: &Arc<ServerFindings>,
        account: &Account,
        record: Option<InboundId>,
    ) -> Result<Filing, DeliveryError> {
        let pool = store.blocking();
        let judging = self
            .filter
            .judge_account(&pool, &message.mail, findings, account);
        let verdict = judging.await;
        for failure in verdict.failures {
            self.judgements.layer_failed(failure);
        }
        let waiting = (account.id, record);
        if verdict.is_unsure {
            let now = self.clock.monotonic();
            if self.silences.is_waited_for(waiting, now) {
                return Err(DeliveryError::AuthorUntold);
            }
        } else if let Some(Standing::NotKnown | Standing::Known(_)) = verdict.record.standing {
            // Its books were read.
            self.silences.are_over(waiting);
        }
        let bytes = verdict.record.to_bytes();
        if let Err(error) = &bytes {
            // The message matters more than what explains it.
            tracing::error!(%error, "a verdict cannot be kept");
        }
        Ok(Filing {
            decision: Some(verdict.decision),
            verdict: bytes.ok(),
        })
    }

    /// Puts `message` in the Mailbox `target` names, with its flags, and
    /// answers once it is on stable storage there. The bytes are stored as
    /// they are, with no trace header and through none of the steps a
    /// delivery takes: the User knows the message and says where it goes.
    ///
    /// One of more than `size_max` bytes is refused before it waits for its
    /// turn. An error, or a caller that goes away, leaves what it leaves for
    /// [`Delivery::deliver`].
    pub async fn append(
        &self,
        store: &Store,
        directory: &Directory,
        target: AppendTarget,
        message: AppendedBytes,
        size_max: usize,
    ) -> Result<DeliveredMessage, AppendError> {
        if message.size > size_max {
            return Err(AppendError::TooLarge);
        }
        let turn = self.turns.next(message.size).await;
        let (memory, place) = turn.ok_or(StoreError::Closed)?;
        state_of(&directory.snapshot(), target.account)?;
        let envelope = Arc::new(Envelope {
            received_at_unix_ms: message.received_at_unix_ms,
            ..Envelope::default()
        });
        let (message, place) = store
            .run_blocking(move || {
                let mut assembly = Assembly::new("", message.size)?;
                let mut bytes = message.bytes;
                io::copy(&mut bytes, &mut assembly)?;
                let (message, text) = parsed(assembly.finish()?, memory, envelope);
                Ok((message.ready(text, Amendment::None), place))
            })
            .await?
            .map_err(unreadable)?;
        let commit = Commit::Append(&target);
        let stored = self.store(store, target.account, message, Some(place), commit);
        stored.await?.ok_or(StoreError::Closed.into())
    }

    /// What became of the copy of `account` for the record of `flow`, when
    /// that is settled without its body: a copy was made, whatever became of
    /// the account since, or the account takes no mail any more. `None` when
    /// a copy is to be made.
    pub(crate) async fn settled(
        &self,
        store: &Store,
        directory: &Directory,
        flow: &OpenFlow<FanOut>,
        account: AccountId,
    ) -> Result<Option<Outcome>, StoreError> {
        let target = DatabaseName::Account(account);
        let state = state_of(&directory.snapshot(), account);
        match store.owned_applied(flow, target).await {
            Ok(true) => return Ok(Some(Outcome::Delivered)),
            Ok(false) => {}
            // It is gone with its store, so nothing of it can be asked.
            Err(StoreError::UnknownAccount { .. })
                if matches!(state, Err(DeliveryError::NoSuchAccount)) =>
            {
                return Ok(Some(Outcome::Dropped(DropReason::NoSuchAccount)));
            }
            Err(error) => return Err(error),
        }
        let reason = match state {
            Ok(()) => return Ok(None),
            Err(DeliveryError::NoSuchAccount) => DropReason::NoSuchAccount,
            Err(_) => DropReason::AccountClosed,
        };
        // A commit whose answer never came may be there all the same: the
        // database then says nothing more, and this fails.
        let outcome = if store.owned_applied_at_last(flow, target).await? {
            Outcome::Delivered
        } else {
            Outcome::Dropped(reason)
        };
        Ok(Some(outcome))
    }

    /// What the body of a recorded message is read into, once `copy` has its
    /// turn among all the deliveries.
    pub(crate) async fn turn_of(&self, copy: &RecordedCopy) -> Result<Reading, DeliveryError> {
        let turn = self.turns.next_judged(copy.stored_size()).await;
        let (memory, place) = turn.ok_or(StoreError::Closed)?;
        Ok(Reading {
            assembly: Assembly::new(&copy.trace, copy.size).map_err(unreadable)?,
            memory,
            place,
        })
    }

    /// Makes the copy of one account of a message that is recorded, in the
    /// commit that says the flow of the record was applied there. A copy made
    /// before is not made again.
    ///
    /// `body` is let go of once the body is read, and only then does `hand`
    /// take the account. The copy has no place while it is judged, and one from
    /// then to the end.
    pub(crate) async fn deliver_copy(
        &self,
        store: &Store,
        copy: RecordedCopy,
        reading: Reading,
        body: Hold,
        hand: &Hand,
    ) -> Result<(), CopyError> {
        let (_, reading) = read_body(store, copy.flow.payload, reading).await?;
        drop(body);
        let (size, envelope) = (copy.stored_size(), copy.envelope);
        let Reading {
            assembly,
            memory,
            place,
        } = reading;
        let (message, text) = store
            .run_blocking(move || {
                let parsed = parsed(assembly.finish()?, memory, envelope);
                drop(place);
                Ok(parsed)
            })
            .await
            .map_err(DeliveryError::from)?
            .map_err(unreadable)?;
        let Recipient { account, tag } = copy.recipient;
        let judged = Account { id: account, tag };
        let findings = copy.findings.clone().unwrap_or_else(|| {
            let (findings, failures) = self.filter.lost_findings();
            for failure in failures {
                self.judgements.layer_failed(failure);
            }
            Arc::new(findings)
        });
        let record = Some(copy.flow.payload);
        let filing = self.filed(store, &message, &findings, &judged, record);
        let filing = filing.await?;
        let place = self.turns.place(size).await;
        let _place = place.ok_or(DeliveryError::from(StoreError::Closed))?;
        let ready = move || {
            let amendment = match &copy.findings {
                None => Amendment::Lost,
                Some(found) => found
                    .authentication()
                    .map_or(Amendment::None, Amendment::Authenticated),
            };
            message.ready(text, amendment)
        };
        let message = store.run_blocking(ready).await;
        let message = message.map_err(DeliveryError::from)?;
        let in_hand = hand.take(Thing::Account(account)).await;
        let _in_hand = in_hand.ok_or(CopyError::AccountHangs)?;
        let commit = Commit::Delivery {
            origin: Origin::Mail,
            filing: &filing,
            flow: Some(&copy.flow),
        };
        self.store(store, account, message, None, commit).await?;
        Ok(())
    }

    /// Writes the blob of `message` then commits the op naming it, and both
    /// again when the blob was lost in between: it was stored already and
    /// was collected, or the key it was sealed under retired. Gives where the
    /// message is, or `None` when the flow was applied to the account before.
    /// `place` is given back once the blob is written.
    async fn store(
        &self,
        store: &Store,
        account: AccountId,
        message: ReadMessage,
        place: Option<Place>,
        commit: Commit<'_>,
    ) -> Result<Option<DeliveredMessage>, DeliveryError> {
        // The first writing is under the place of the reading. A later one,
        // rare as it is, goes without: waiting for a place while holding
        // memory could wait for a delivery that waits for that memory.
        let mut place = place.map(Arc::new);
        let mut writes = 0;
        loop {
            writes += 1;
            let blob = Sealed {
                bytes: message.bytes.reader(),
                _place: place.clone(),
            };
            let written = store.write_account_blob(account, blob).await;
            place = None;
            let lost = match written {
                Ok(blob) => {
                    let new = NewMessage {
                        blob,
                        received_at_unix_ms: message.received.at_unix_ms,
                        client: message.received.client.clone(),
                        metadata: message.metadata.clone(),
                        answers: message.answers.clone(),
                    };
                    let text = Arc::clone(&message.text);
                    match self.commit(store, account, new, text, commit).await {
                        Ok(place) => return Ok(place),
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };
            let again = matches!(
                lost,
                StoreError::AccountBlobKeyRetired { .. }
                    | StoreError::BlobRefused {
                        refusal: BlobRefusal::Missing { .. },
                        ..
                    }
            );
            if !again || writes == DELIVERY_BLOB_WRITES_MAX {
                return Err(lost.into());
            }
        }
    }

    /// The one place a message is committed to an account.
    async fn commit(
        &self,
        store: &Store,
        account: AccountId,
        message: NewMessage,
        text: Arc<IndexedText>,
        commit: Commit<'_>,
    ) -> Result<Option<DeliveredMessage>, StoreError> {
        let (actor, origin, op, flow) = match commit {
            Commit::Delivery {
                origin,
                filing,
                flow,
            } => {
                let verdict = filing.verdict.clone();
                let op = MailboxOp::deliver_message(message, filing.role(), verdict);
                (Actor::new(Principal::System), origin.recorded(), op, flow)
            }
            Commit::Append(target) => {
                let op = MailboxOp::append_message(AppendedMessage {
                    mailbox: target.mailbox,
                    message,
                    keywords: target.keywords.clone(),
                    deleted: target.deleted,
                });
                (target.actor.clone(), actor::Origin::User, op, None)
            }
        };
        let now = self.clock.now_unix_ms();
        let mut batch = Batch::new(actor, origin, now);
        batch.push::<MailboxFamily>(op);
        carry(&mut batch, now, vec![text]);
        let target = DatabaseName::Account(account);
        let committed = match flow {
            None => store.submit(target, batch).await?,
            Some(flow) => match store.follow_up_owned(flow, target, batch).await? {
                Some(committed) => committed,
                None => return Ok(None),
            },
        };
        if let Commit::Delivery { filing, .. } = commit
            && let Some(decision) = filing.decision
        {
            self.judgements.filed(decision);
        }
        match committed.op::<MailboxFamily>(0) {
            Some(MailboxOp::DeliverMessage(op)) => op.place(),
            Some(MailboxOp::AppendMessage(op)) => op.place(),
            _ => None,
        }
        .map(Some)
        .ok_or(StoreError::Closed)
    }
}

/// The turn of a message that is read to be indexed.
pub struct ReadingTurn {
    _memory: Memory,
    _place: Place,
}

/// The memory of a search.
pub struct TakenMemory(#[expect(dead_code, reason = "held, then dropped")] Memory);

/// The messages an index is built from are read under the bounds of those that
/// are delivered, and what a search takes is of their memory.
impl ReadingTurns for Delivery {
    type Turn = ReadingTurn;

    async fn turn(&self, size: usize) -> Option<ReadingTurn> {
        let (memory, place) = self.turns.next(size).await?;
        Some(ReadingTurn {
            _memory: memory,
            _place: place,
        })
    }
}

/// Those the spam filter learns from, too.
impl learning::Reading for Delivery {
    type Turn = ReadingTurn;

    fn turn(&self, size: usize) -> impl Future<Output = Option<ReadingTurn>> + Send {
        ReadingTurns::turn(self, size)
    }

    fn lender(&self) -> Arc<dyn Lender> {
        self.turns.lender()
    }
}

impl SearchMemory for Delivery {
    type Taken = TakenMemory;

    async fn take(&self, bytes: u64) -> Option<TakenMemory> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.turns.memory(bytes).await.map(TakenMemory)
    }
}

/// Memory of the deliveries that something else holds, given back when it is
/// dropped.
pub struct LentMemory(Memory);

impl LentMemory {
    /// Gives back what is counted beyond `bytes`.
    pub fn shrink_to(&mut self, bytes: u64) {
        self.0
            .shrink_to(usize::try_from(bytes).unwrap_or(usize::MAX));
    }
}

/// What the server does with the mail beside delivering it takes its memory of
/// that of the deliveries, which the ceiling of NFR-2 has room for once.
impl Delivery {
    /// Waits for `bytes` of the memory of the small messages, which may be held
    /// for long: they are of a part that is kept for it, or of the one that waits
    /// for the answers of the spam filter. `None` never comes.
    pub async fn lend_for_long(&self, bytes: u64) -> Option<LentMemory> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.turns.memory_for_long(bytes).await.map(LentMemory)
    }

    /// `bytes` of the memory of the large messages to make the page of a message,
    /// unless somebody waits for it or has it. Whoever takes it holds up the next
    /// message, so gives it back within seconds, whatever others do.
    pub fn lend_for_a_page_now(&self, bytes: u64) -> Option<LentMemory> {
        let bytes = usize::try_from(bytes).ok()?;
        self.turns.page_memory_now(bytes).map(LentMemory)
    }

    /// Waits for the same among the large messages: one page at a time goes
    /// before the message that is next, and that message before the next page.
    /// `None` never comes.
    pub async fn lend_for_a_page(&self, bytes: u64) -> Option<LentMemory> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.turns.page_memory(bytes).await.map(LentMemory)
    }
}

fn unreadable(error: io::Error) -> DeliveryError {
    DeliveryError::Unreadable(error.kind())
}

/// The memory of what is kept of a message beside the bytes that were read:
/// the header that is put in them, and what its op is made of, which is the
/// row, with the name of its `client`, the identifiers it `answers` and the
/// verdict. These are there twice, for the op has a copy: another one may have
/// to follow it.
fn kept_beside_the_bytes<'a>(
    answers: impl Iterator<Item = &'a String>,
    client: &OriginalClient,
) -> usize {
    let of_answers = answers.map(|id| size_of::<String>() + id.len());
    let of_client = client.helo.as_ref().map_or(0, String::len);
    let of_answers = of_answers.sum::<usize>();
    AUTHENTICATION_HEADER_MAX_BYTES
        + 2 * (MESSAGE_METADATA_MAX_BYTES + SPAM_RECORD_MAX_BYTES + of_client + of_answers)
}

/// The account of every recipient, as one snapshot of the directory has it
/// now.
fn one_account(
    directory: &Directory,
    recipients: &[Recipient],
) -> Result<AccountId, DeliveryError> {
    let (first, others) = recipients.split_first().ok_or(DeliveryError::NoRecipient)?;
    if others.iter().any(|other| other.account != first.account) {
        return Err(DeliveryError::SeveralAccounts);
    }
    state_of(&directory.snapshot(), first.account).map(|()| first.account)
}

/// Whether one of `accounts` takes mail now, as one snapshot of the directory
/// has them. If none does, the error is the final one of a closed account only
/// when all of them are closed.
pub(crate) fn one_takes_mail(
    directory: &Directory,
    accounts: impl Iterator<Item = AccountId>,
) -> Result<(), DeliveryError> {
    let snapshot = directory.snapshot();
    let mut refusal = DeliveryError::AccountClosed;
    for account in accounts {
        match state_of(&snapshot, account) {
            Ok(()) => return Ok(()),
            Err(DeliveryError::AccountClosed) => {}
            Err(error) => refusal = error,
        }
    }
    Err(refusal)
}

/// Whether `account` takes mail in `snapshot`.
fn state_of(snapshot: &Snapshot, account: AccountId) -> Result<(), DeliveryError> {
    let account = snapshot
        .account(account)
        .ok_or(DeliveryError::NoSuchAccount)?;
    match account.state() {
        AccountState::Closed => Err(DeliveryError::AccountClosed),
        // Suspending an account keeps its owner out, not the mail.
        AccountState::Active | AccountState::Suspended => Ok(()),
    }
}

/// The bytes of a blob being written, with the place of its delivery, which
/// is kept until they are sealed even when the caller is gone.
struct Sealed {
    bytes: AmendedReader,
    _place: Option<Arc<Place>>,
}

impl io::Read for Sealed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.bytes.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{DELIVERY_SMALL_KEPT_MAX_BYTES, SMTP_RECIPIENTS_MAX};

    use super::*;
    use crate::flows::tests::at_once;
    use crate::turns::is_large;
    use crate::turns::tests::largest_small;

    /// A message holds what is counted for it, and not a part of it more.
    #[test]
    fn all_that_is_kept_of_a_message_is_counted() {
        let parts: String = (0..60)
            .map(|number| {
                format!("--b\r\nContent-Type: text/plain; name={number}.txt\r\n\r\ntext\r\n")
            })
            .collect();
        let long = "X-Long: text\r\n".repeat(400);
        let header =
            format!("{long}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n");
        let bytes = format!("{header}{parts}--b--\r\n").into_bytes();
        let envelope = Arc::new(Envelope {
            recipients: vec!["user01@example.org".to_owned(); 500],
            ..Envelope::default()
        });
        let message = mime::read(&bytes);
        let of_the_text = 10_000;
        let parts = [
            bytes.len(),
            of_the_text,
            message.memory(),
            2 * MESSAGE_METADATA_MAX_BYTES,
            2 * SPAM_RECORD_MAX_BYTES,
            SPAM_FINDINGS_BYTES,
            KEY_LOOKUPS_BYTES,
            envelope.memory(),
            // The copy of its header with the results, which are stored too.
            message.parts[0].header.end,
            AUTHENTICATION_HEADER_MAX_BYTES,
        ];
        let slack = 1024;
        assert!(parts.iter().all(|part| *part > slack), "{parts:?}");
        let turns = Turns::new();
        let turn = at_once(turns.next_judged(bytes.len())).flatten();
        let (memory, _place) = turn.expect("a turn");
        let assembled = Assembled {
            bytes,
            received_from: 0,
            has_fields: true,
        };
        let message = ParsedMessage::of(assembled, message, of_the_text, memory, envelope);
        let counted = usize::try_from(turns.memory_in_use()).expect("small");
        let all: usize = parts.iter().sum();
        assert!((all..=all + slack).contains(&counted), "{counted}: {all}");
        drop(message);
        assert_eq!(turns.memory_in_use(), 0);
    }

    /// The limit on the memory of the pages stands on it.
    #[test]
    fn a_small_message_keeps_little_while_it_is_judged() {
        let size = largest_small();
        let list = |name: &str, one: &str| {
            let of_all = size / 5 / (one.len() + 4);
            format!("{name}: {}\r\n", vec![one; of_all].join(",\r\n "))
        };
        let lists = |one: &str| {
            let names = ["From", "Reply-To", "To", "Cc"];
            names.map(|name| list(name, one)).concat()
        };
        let parts = |one: &str| {
            let head = "Content-Type: multipart/mixed; boundary=b\r\n\r\n";
            let part = format!("--b\r\n{one}\r\n");
            format!("{head}{}", part.repeat((size - head.len()) / part.len()))
        };
        let text = |charset: &str, letter: &[u8]| {
            let head = format!("Content-Type: text/plain; charset={charset}\r\n\r\n");
            [
                head.as_bytes(),
                &letter.repeat((size - head.len()) / letter.len()),
            ]
            .concat()
        };
        let messages = [
            ("letters", text("utf-8", b"a")),
            ("letters that grow", text("windows-1252", b"\x80")),
            // One character that is searched as a whole sentence.
            ("a ligature", text("utf-8", "\u{fdfa}".as_bytes())),
            ("addresses", lists("a@b.example").into_bytes()),
            ("short addresses", lists("a@b").into_bytes()),
            ("nothing in lists", lists("a").into_bytes()),
            (
                "names",
                lists("=?utf-8?q?=EF=B7=BA?= <a@b.example>").into_bytes(),
            ),
            ("groups", lists("a:;").into_bytes()),
            ("references", list("References", "<a@b>").into_bytes()),
            ("parts", parts("\r\na").into_bytes()),
            ("files", {
                let name = "\u{fdfa}".repeat(60);
                parts(&format!("Content-Type: a/b; name=\"{name}\"\r\n\r\na")).into_bytes()
            }),
            (
                "a header",
                format!("Subject: {}\r\n\r\n", "a\r\n ".repeat(size / 5)).into_bytes(),
            ),
        ];
        let recipient = format!("{}@{}.example", "a".repeat(64), "b".repeat(180));
        let mut most = 0;
        for (name, bytes) in messages {
            assert!(bytes.len() > size / 6 && !is_large(bytes.len()), "{name}");
            let envelope = Envelope {
                recipients: vec![recipient.clone(); SMTP_RECIPIENTS_MAX],
                ..Envelope::default()
            };
            let turns = Turns::new();
            let turn = at_once(turns.next_judged(bytes.len())).flatten();
            let (memory, _place) = turn.expect("a turn");
            let assembled = Assembled {
                bytes,
                received_from: 0,
                has_fields: true,
            };
            let _held = parsed(assembled, memory, Arc::new(envelope));
            let kept = turns.memory_in_use();
            most = most.max(kept);
            assert!(kept <= DELIVERY_SMALL_KEPT_MAX_BYTES, "{name}: {kept}");
        }
        assert!(
            most > DELIVERY_SMALL_KEPT_MAX_BYTES / 4,
            "{most}: a loose limit"
        );
    }

    /// The name is what a stranger chose.
    #[test]
    fn the_name_of_the_client_is_counted_in_both_copies_of_the_op() {
        let named = |name: &str| {
            let client = OriginalClient {
                address: None,
                helo: Some(name.to_owned()),
            };
            kept_beside_the_bytes([].iter(), &client)
        };
        assert_eq!(named("client.example.net") - named(""), 2 * 18);
        let nobody = kept_beside_the_bytes([].iter(), &OriginalClient::default());
        assert_eq!(named(""), nobody);
    }
}

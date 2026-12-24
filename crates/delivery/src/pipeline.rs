//! The pipeline (AD-28).

use std::fmt;
use std::io;
use std::sync::Arc;

use tabellarius_directory::{AccountState, Directory, Snapshot};
use tabellarius_queue::{DropReason, Outcome, QueueError, read_body};
use tabellarius_search::{IndexedText, ReadingTurns, SearchMemory, carry};
use tabellarius_store::{
    AppendedMessage, Batch, BlobRefusal, DatabaseName, DeliveredMessage, MailboxFamily, MailboxOp,
    MessageMetadata, NewMessage, OpenFlow, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{self, Actor, Principal};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{DELIVERY_BLOB_WRITES_MAX, MESSAGE_METADATA_MAX_BYTES};
use tabellarius_types::peer::OriginalClient;
use tokio::sync::Semaphore;

use crate::append::{AppendError, AppendTarget, AppendedBytes};
use crate::content::{Assembly, IncomingMessage, StoredBytes, stored_size};
use crate::fan_out::FanOut;
use crate::holds::{Hand, Hold, Thing};
use crate::metadata;
use crate::steps::Origin;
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

impl DeliveryError {
    /// Whether the same delivery may succeed later. The others are final.
    pub fn is_temporary(&self) -> bool {
        match self {
            DeliveryError::Unreadable(_) | DeliveryError::NotStored(_) => true,
            DeliveryError::NoRecipient
            | DeliveryError::SeveralAccounts
            | DeliveryError::NoSuchAccount
            | DeliveryError::AccountClosed => false,
        }
    }
}

/// From whom a message came, and when.
#[derive(Clone)]
pub(crate) struct Received {
    pub(crate) client: OriginalClient,
    pub(crate) at_unix_ms: i64,
}

/// A message once it was read.
struct ReadMessage {
    received: Received,
    bytes: StoredBytes,
    metadata: MessageMetadata,
    answers: Vec<String>,
    text: Arc<IndexedText>,
}

impl ReadMessage {
    /// Reads what the bytes to store say, for which `memory` was counted.
    fn of(bytes: Vec<u8>, mut memory: Memory, received: Received) -> Self {
        let mut message = tabellarius_mime::read(&bytes);
        let text = IndexedText::of(&message, &bytes);
        let answers = metadata::take_answers(&mut message);
        let metadata = metadata::metadata(message);
        let beside = kept_beside_the_bytes(&answers, &received.client);
        memory.shrink_to(bytes.len() + beside + text.memory());
        Self {
            received,
            bytes: StoredBytes::new(bytes, memory),
            metadata,
            answers,
            text: Arc::new(text),
        }
    }
}

/// What puts a message in an account.
#[derive(Clone, Copy)]
enum Commit<'a> {
    /// A delivery, to the Inbox. The step of `flow` goes in the same commit,
    /// so the message and the record that it is there are both in the account
    /// or neither is.
    Delivery {
        origin: Origin,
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
    pub(crate) received: Received,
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
}

impl Delivery {
    /// A pipeline that dates what it does by `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            turns: Turns::new(),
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

    /// Puts `message` in the Inbox of the one account `recipients` name,
    /// and answers once it is on stable storage there. An account named
    /// twice gets one copy. An account that is closed once the delivery has
    /// its turn still gets the message, as one that came a moment before.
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
        let (memory, place) = self.turns.next(size).await.ok_or(StoreError::Closed)?;
        // After the wait, which may be long: the state of the account is the
        // one it has now.
        let account = one_account(directory, recipients)?;
        let origin = message.origin;
        let received = Received {
            client: message.client.clone(),
            at_unix_ms: message.received_at_unix_ms,
        };
        let (message, place) = store
            .run_blocking(move || {
                let bytes = message.read()?;
                Ok((ReadMessage::of(bytes, memory, received), place))
            })
            .await?
            .map_err(unreadable)?;
        let commit = Commit::Delivery { origin, flow: None };
        let stored = self.store(store, account, message, Some(place), commit);
        match stored.await? {
            Some(place) => Ok(Delivered { account, place }),
            // Only the step of a flow can be there already.
            None => Err(StoreError::Closed.into()),
        }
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
        let received = Received {
            client: OriginalClient::default(),
            at_unix_ms: message.received_at_unix_ms,
        };
        let (message, place) = store
            .run_blocking(move || {
                let mut assembly = Assembly::new("", message.size)?;
                let mut bytes = message.bytes;
                io::copy(&mut bytes, &mut assembly)?;
                let bytes = assembly.finish()?;
                Ok((ReadMessage::of(bytes, memory, received), place))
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
        let turn = self.turns.next(copy.stored_size()).await;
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
    /// take the account. The turn in `reading` is kept to the end.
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
        let received = copy.received;
        let (message, _place) = store
            .run_blocking(move || {
                let bytes = reading.assembly.finish()?;
                let message = ReadMessage::of(bytes, reading.memory, received);
                Ok((message, reading.place))
            })
            .await
            .map_err(DeliveryError::from)?
            .map_err(unreadable)?;
        let account = copy.recipient.account;
        let in_hand = hand.take(Thing::Account(account)).await;
        let _in_hand = in_hand.ok_or(CopyError::AccountHangs)?;
        let commit = Commit::Delivery {
            origin: Origin::Mail,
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
                bytes: io::Cursor::new(message.bytes.clone()),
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
            Commit::Delivery { origin, flow } => {
                let op = MailboxOp::deliver_message(message);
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

impl SearchMemory for Delivery {
    type Taken = TakenMemory;

    async fn take(&self, bytes: u64) -> Option<TakenMemory> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.turns.memory(bytes).await.map(TakenMemory)
    }
}

fn unreadable(error: io::Error) -> DeliveryError {
    DeliveryError::Unreadable(error.kind())
}

/// The memory of what the op of a message is made of, beside the bytes of
/// its blob: the row, with the name of its `client`, and the identifiers it
/// `answers`. Each is there twice, for the op has a copy: another one may have
/// to follow it.
fn kept_beside_the_bytes(answers: &[String], client: &OriginalClient) -> usize {
    let of_answers = answers.iter().map(|id| size_of::<String>() + id.len());
    let of_client = client.helo.as_ref().map_or(0, String::len);
    2 * (MESSAGE_METADATA_MAX_BYTES + of_client + of_answers.sum::<usize>())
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
    bytes: io::Cursor<StoredBytes>,
    _place: Option<Arc<Place>>,
}

impl io::Read for Sealed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.bytes.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name is what a stranger chose.
    #[test]
    fn the_name_of_the_client_is_counted_in_both_copies_of_the_op() {
        let named = |name: &str| {
            let client = OriginalClient {
                address: None,
                helo: Some(name.to_owned()),
            };
            kept_beside_the_bytes(&[], &client)
        };
        assert_eq!(named("client.example.net") - named(""), 2 * 18);
        let nobody = kept_beside_the_bytes(&[], &OriginalClient::default());
        assert_eq!(named(""), nobody);
    }
}

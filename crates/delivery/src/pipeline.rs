//! The pipeline (AD-28).

use std::fmt;
use std::io;
use std::sync::Arc;

use tabellarius_directory::{AccountState, Directory};
use tabellarius_store::{
    Batch, BlobRefusal, DatabaseName, DeliveredMessage, MailboxFamily, MailboxOp, MessageMetadata,
    NewMessage, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{DELIVERY_BLOB_WRITES_MAX, MESSAGE_METADATA_MAX_BYTES};

use crate::content::{IncomingMessage, StoredBytes};
use crate::metadata;
use crate::steps::Origin;
use crate::turns::{Place, Turns};

/// An account a message is for, as the directory resolved an address.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The account.
    pub account: AccountId,
    /// What stood after the `+` in the address, for the filters of the User
    /// ([`Step::Filters`](crate::Step::Filters)).
    pub tag: Option<String>,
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

/// A message once it was read.
struct ReadMessage {
    bytes: StoredBytes,
    metadata: MessageMetadata,
    answers: Vec<String>,
}

/// The pipeline of the server: one, so that its bounds hold for all the mail
/// there is.
pub struct Delivery {
    clock: Arc<dyn Clock>,
    turns: Turns,
}

impl Delivery {
    /// A pipeline that dates what it does by `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            turns: Turns::new(),
        }
    }

    /// The memory counted for the messages being delivered, in bytes: at
    /// most [`DELIVERY_MEMORY_BYTES`](tabellarius_types::limits::DELIVERY_MEMORY_BYTES).
    pub fn memory_in_use(&self) -> u64 {
        self.turns.memory_in_use()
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
        let (origin, received_at_unix_ms) = (message.origin, message.received_at_unix_ms);
        let (message, place) = store
            .run_blocking(move || {
                let read = message.read().map(|bytes| {
                    let mut memory = memory;
                    let mut message = tabellarius_mime::read(&bytes);
                    let answers = metadata::take_answers(&mut message);
                    let metadata = metadata::metadata(message);
                    memory.shrink_to(bytes.len() + kept_beside_the_bytes(&answers));
                    ReadMessage {
                        bytes: StoredBytes::new(bytes, memory),
                        metadata,
                        answers,
                    }
                });
                read.map(|message| (message, place))
            })
            .await?
            .map_err(|error| DeliveryError::Unreadable(error.kind()))?;
        self.store(store, account, message, received_at_unix_ms, origin, place)
            .await
    }

    /// Writes the blob of `message` then commits the op naming it, and both
    /// again when the blob was lost in between: it was stored already and
    /// was collected, or the key it was sealed under retired.
    async fn store(
        &self,
        store: &Store,
        account: AccountId,
        message: ReadMessage,
        received_at_unix_ms: i64,
        origin: Origin,
        place: Place,
    ) -> Result<Delivered, DeliveryError> {
        // The first writing is under the place of the reading. A later one,
        // rare as it is, goes without: waiting for a place while holding
        // memory could wait for a delivery that waits for that memory.
        let mut place = Some(Arc::new(place));
        let mut writes = 0;
        loop {
            writes += 1;
            let blob = Sealed {
                bytes: io::Cursor::new(message.bytes.clone()),
                _place: place.clone(),
            };
            let written = store.write_account_blob(account, blob).await;
            drop(place.take());
            let lost = match written {
                Ok(blob) => {
                    let new = NewMessage {
                        blob,
                        received_at_unix_ms,
                        metadata: message.metadata.clone(),
                        answers: message.answers.clone(),
                    };
                    match self.commit(store, account, new, origin).await {
                        Ok(place) => return Ok(Delivered { account, place }),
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

    async fn commit(
        &self,
        store: &Store,
        account: AccountId,
        message: NewMessage,
        origin: Origin,
    ) -> Result<DeliveredMessage, StoreError> {
        let actor = Actor::new(Principal::System);
        let mut batch = Batch::new(actor, origin.recorded(), self.clock.now_unix_ms());
        batch.push::<MailboxFamily>(MailboxOp::deliver_message(message));
        let committed = store.submit(DatabaseName::Account(account), batch).await?;
        match committed.op::<MailboxFamily>(0) {
            Some(MailboxOp::DeliverMessage(delivery)) => delivery.place(),
            _ => None,
        }
        .ok_or(StoreError::Closed)
    }
}

/// The memory of what the op of a message is made of, beside the bytes of
/// its blob: the row, and the identifiers it `answers`. Each is there twice,
/// for the op has a copy: another one may have to follow it.
fn kept_beside_the_bytes(answers: &[String]) -> usize {
    let of_answers = answers.iter().map(|id| size_of::<String>() + id.len());
    2 * (MESSAGE_METADATA_MAX_BYTES + of_answers.sum::<usize>())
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
    let snapshot = directory.snapshot();
    let account = snapshot
        .account(first.account)
        .ok_or(DeliveryError::NoSuchAccount)?;
    match account.state() {
        AccountState::Closed => Err(DeliveryError::AccountClosed),
        // Suspending an account keeps its owner out, not the mail.
        AccountState::Active | AccountState::Suspended => Ok(first.account),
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

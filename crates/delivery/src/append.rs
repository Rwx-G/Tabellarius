//! A message a session puts in a Mailbox of its own account, as `APPEND`
//! does: what is asked for, and why it is refused.

use std::collections::BTreeSet;
use std::io::Read;

use tabellarius_store::{Keyword, MailboxError, StoreError};
use tabellarius_types::actor::Actor;
use tabellarius_types::id::{AccountId, MailboxId};

use crate::pipeline::DeliveryError;

/// Where an appended message goes, with which flags, and who puts it there.
#[derive(Clone, Debug)]
pub struct AppendTarget {
    /// Who asks for it.
    pub actor: Actor,
    /// The account.
    pub account: AccountId,
    /// The Mailbox.
    pub mailbox: MailboxId,
    /// The flags of the message, but for the next one.
    pub keywords: BTreeSet<Keyword>,
    /// Whether it is marked `\Deleted` there.
    pub deleted: bool,
}

/// The message to append. As for
/// [`IncomingMessage`](crate::IncomingMessage), its reader gives bytes the
/// caller has already.
pub struct AppendedBytes {
    /// When the client says the message was received (UTC Unix
    /// milliseconds).
    pub received_at_unix_ms: i64,
    /// How many bytes it has.
    pub size: usize,
    /// The bytes, stored as they are.
    pub bytes: Box<dyn Read + Send>,
}

/// Why a message was not appended. Nothing of it is in the account, but for
/// the case [`DeliveryError::NotStored`] tells of.
#[derive(Debug, thiserror::Error)]
pub enum AppendError {
    /// It is larger than the caller allows.
    #[error("the message is too large")]
    TooLarge,
    /// The Mailbox does not exist, or no longer.
    #[error("the Mailbox does not exist")]
    NoSuchMailbox,
    /// It would have more keywords than a message may.
    #[error("the message has more keywords than it may")]
    TooManyKeywords,
    /// What stops a delivery too.
    #[error(transparent)]
    Delivery(DeliveryError),
}

impl From<DeliveryError> for AppendError {
    fn from(error: DeliveryError) -> Self {
        let refusal = match &error {
            DeliveryError::NotStored(error) => error.mailbox_refusal(),
            _ => None,
        };
        match refusal {
            Some(MailboxError::NoSuchMailbox { .. }) => AppendError::NoSuchMailbox,
            Some(MailboxError::TooManyKeywords) => AppendError::TooManyKeywords,
            _ => AppendError::Delivery(error),
        }
    }
}

impl From<StoreError> for AppendError {
    fn from(error: StoreError) -> Self {
        DeliveryError::from(error).into()
    }
}

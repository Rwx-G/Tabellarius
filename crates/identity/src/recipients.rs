//! The recipients of the List mail of each Sending identity, by the id their
//! links name them by.

use std::fmt;

use tabellarius_store::{Batch, DatabaseName, Rounds, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{
    SENDING_RECIPIENT_DATED_EVERY, SENDING_RECIPIENT_RETENTION, SENDING_RECIPIENTS_PER_PRUNE,
};
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::unsubscribe::IdHolder;

use crate::ops::{id_of, number};
use crate::recipient_ops::{BY_ID, FIRST_DUE, KNOWN, recipient_id, recipient_number};
use crate::{Identities, IdentityFamily, IdentityOp, PruneKnownRecipients};

const QUEUE: DatabaseName = DatabaseName::Queue;

/// A recipient of the List mail of an identity. `Debug` does not show the
/// address.
#[derive(Clone, PartialEq, Eq)]
pub struct KnownRecipient {
    /// The identity.
    pub identity: SendingIdentityId,
    /// What the recipient is found by.
    pub address: AddressKey,
    /// The recipient, as the submitter gave it.
    pub recipient: String,
}

impl KnownRecipient {
    /// What the tokens of their id are signed for.
    pub fn holder(&self) -> IdHolder<'_> {
        IdHolder {
            identity: self.identity,
            address: &self.address,
        }
    }
}

impl fmt::Debug for KnownRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KnownRecipient")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// Whose unsubscribe a copy of a message asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListRecipients {
    /// Nobody's: the identity does not send List mail, or is gone.
    NotListMail,
    /// Each recipient asked for, in that order; none for one that is not known,
    /// which the commit of its message should have noted.
    Of(Vec<Option<SendingRecipientId>>),
}

/// Whom `id` is of, if they are known still.
pub async fn known_recipient(
    store: &Store,
    id: SendingRecipientId,
) -> Result<Option<KnownRecipient>, StoreError> {
    let found: Option<(i64, String, String)> = store
        .read(QUEUE, move |connection| {
            let mut select = connection.prepare(BY_ID)?;
            let mut rows = select.query([recipient_number(id)])?;
            rows.next()?
                .map(|row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .transpose()
        })
        .await?;
    Ok(found.and_then(|(identity, address, recipient)| {
        Some(KnownRecipient {
            identity: id_of(identity)?,
            address: AddressKey::of(&address)?,
            recipient,
        })
    }))
}

impl Identities {
    /// The ids of `recipients` for a message `identity` submitted.
    pub async fn list_recipients(
        &self,
        store: &Store,
        identity: SendingIdentityId,
        recipients: Vec<AddressKey>,
    ) -> Result<ListRecipients, StoreError> {
        let sends_lists = || {
            let snapshot = self.snapshot();
            let identity = snapshot.get(identity);
            identity.is_some_and(|identity| identity.kind == SendingIdentityType::List)
        };
        if !sends_lists() {
            return Ok(ListRecipients::NotListMail);
        }
        let ids = store
            .read(QUEUE, move |connection| {
                let mut select = connection.prepare(KNOWN)?;
                let mut ids = Vec::with_capacity(recipients.len());
                for recipient in &recipients {
                    let mut rows = select.query((number(identity), recipient.as_str()))?;
                    let id: Option<i64> = rows.next()?.map(|row| row.get(0)).transpose()?;
                    ids.push(id.and_then(recipient_id));
                }
                Ok(ids)
            })
            .await?;
        // They go after their identity does: one that is gone by now may have
        // been there above.
        Ok(match sends_lists() {
            true => ListRecipients::Of(ids),
            false => ListRecipients::NotListMail,
        })
    }
}

/// Deletes the recipients nobody wrote List mail to for
/// [`SENDING_RECIPIENT_RETENTION`] before `now_unix_ms`, in commits of
/// [`SENDING_RECIPIENTS_PER_PRUNE`] at most. Those dated by a clock that was ahead
/// are dated by [`Store::wall_time_unix_ms`] in the same commits: they would be kept
/// for as much longer. Nothing is written when there is none of either.
pub async fn prune_known_recipients(store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
    // The date of a recipient may be that much older than the last message.
    let kept = SENDING_RECIPIENT_RETENTION + SENDING_RECIPIENT_DATED_EVERY;
    let prune = PruneKnownRecipients {
        submitted_before_unix_ms: now_unix_ms.saturating_sub(milliseconds(kept)),
        wall_time_unix_ms: store.wall_time_unix_ms()?,
        most: SENDING_RECIPIENTS_PER_PRUNE,
    };
    let first_due = || {
        store.read(QUEUE, move |connection| {
            let mut select = connection.prepare(FIRST_DUE)?;
            let due = (prune.submitted_before_unix_ms, prune.wall_time_unix_ms);
            let rows = select.query_map(due, |row| row.get(0))?;
            rows.collect::<Result<Vec<i64>, _>>()
        })
    };
    let mut rounds = Rounds::default();
    loop {
        let due = first_due().await?;
        if due.is_empty() {
            return Ok(());
        }
        rounds.begin(due)?;
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
        batch.push::<IdentityFamily>(IdentityOp::PruneKnownRecipients(prune));
        store.submit(QUEUE, batch).await?;
    }
}

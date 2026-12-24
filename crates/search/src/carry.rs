//! The rows a batch carries for the ops on messages it holds.

use std::sync::Arc;

use tabellarius_store::{Batch, Committed, DerivedTx, MailboxFamily, MailboxOp};
use tabellarius_types::id::MessageId;

use crate::family::{IndexError, SearchFamily, WORDS};
use crate::merge;
use crate::text::{IndexedText, row_id};

/// Has `batch`, made at `at_unix_ms`, carry the rows of the index for its ops
/// on messages: those of each message it adds, whose `texts` are in the order
/// of these ops, and the deletion of those of each message it destroys. A
/// batch for the Mailboxes of an account that lacks them is refused when it
/// can add or destroy a message, whether it does or not.
///
/// ```
/// use tabellarius_store::{Batch, MailboxFamily, MailboxOp};
/// # use tabellarius_types::actor::{Actor, Origin, Principal};
/// # use tabellarius_types::id::{AllocatedId, MailboxId};
/// # use std::num::NonZeroU64;
///
/// # let trash = MailboxId::from_allocated(NonZeroU64::MIN);
/// # let (actor, now) = (Actor::new(Principal::System), 1_796_515_200_000);
/// let mut batch = Batch::new(actor, Origin::User, now);
/// batch.push::<MailboxFamily>(MailboxOp::remove_messages(trash, vec![7]));
/// tabellarius_search::carry(&mut batch, now, Vec::new());
/// ```
pub fn carry(batch: &mut Batch, at_unix_ms: i64, texts: Vec<Arc<IndexedText>>) {
    batch.derive::<SearchFamily>(WORDS, move |committed, tx| {
        write(committed, tx, at_unix_ms, texts)
    });
}

/// What an op does to the messages there are.
#[derive(Default)]
struct Change {
    added: Option<MessageId>,
    destroyed: Vec<MessageId>,
}

impl Change {
    fn of(op: &MailboxOp) -> Self {
        match op {
            MailboxOp::DeliverMessage(op) => Self {
                added: op.place().map(|place| place.id),
                destroyed: Vec::new(),
            },
            MailboxOp::AppendMessage(op) => Self {
                added: op.place().map(|place| place.id),
                destroyed: Vec::new(),
            },
            MailboxOp::RemoveMessages(op) => Self {
                added: None,
                destroyed: op.destroyed().collect(),
            },
            MailboxOp::DeleteMailbox(op) => Self {
                added: None,
                destroyed: op.destroyed().collect(),
            },
            _ => Self::default(),
        }
    }
}

fn write(
    committed: &Committed,
    tx: &DerivedTx<'_>,
    at_unix_ms: i64,
    texts: Vec<Arc<IndexedText>>,
) -> Result<(), IndexError> {
    let mut texts = texts.into_iter();
    let ops = (0..committed.len()).filter_map(|index| committed.op::<MailboxFamily>(index));
    let mut destroyed = 0;
    for change in ops.map(Change::of) {
        if let Some(message) = change.added {
            let text = texts.next().ok_or(IndexError::TextsAndMessagesDiffer)?;
            text.write(tx, message)?;
        }
        destroyed += change.destroyed.len();
        delete(tx, &change.destroyed)?;
    }
    if texts.next().is_some() {
        return Err(IndexError::TextsAndMessagesDiffer);
    }
    merge::count_deletions(tx, destroyed, at_unix_ms)
}

fn delete(tx: &DerivedTx<'_>, messages: &[MessageId]) -> Result<(), IndexError> {
    if messages.is_empty() {
        return Ok(());
    }
    let mut words = tx.statement("DELETE FROM search_words WHERE rowid = ?1")?;
    let mut parts = tx.statement("DELETE FROM search_parts WHERE rowid = ?1")?;
    for &message in messages {
        words.execute([row_id(message)])?;
        parts.execute([row_id(message)])?;
    }
    Ok(())
}

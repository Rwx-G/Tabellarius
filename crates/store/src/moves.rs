//! What an op of the Mailboxes did to the places of messages, for whoever reads
//! it in a log: the op names each message, so nothing else has to be there still.

use tabellarius_types::id::MessageId;

use crate::mailbox::{MailboxFamily, MailboxOp};
use crate::whereabouts::{PlaceKind, Presence, Whereabouts};
use crate::writer::Committed;

/// What became of the places of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Move {
    /// It was put in a Mailbox: from another one, or from the client when there is no
    /// `from`.
    Put {
        /// Where it was copied or moved from.
        from: Option<PlaceKind>,
        /// Where it is since.
        to: PlaceKind,
    },
    /// It left a Mailbox, or got the mark `\Deleted` there, and was put in no other
    /// but Trash.
    Left(PlaceKind),
    /// It lost the mark `\Deleted` in a Mailbox.
    Back(PlaceKind),
}

/// A message and what became of its places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageMove {
    /// The message.
    pub message: MessageId,
    /// What became of its places.
    pub what: Move,
    /// Where it was then.
    pub whereabouts: Whereabouts,
}

/// Whether what an op does to a message in `places`, which is at `whereabouts` since,
/// is a move: one between Mailboxes that keep mail is none, as long as nothing of the
/// message is in Junk, unless it is newly to be seen where mail is kept. That may undo a
/// move to Junk, whatever became of the copy there. `was_kept` says how it was there
/// before.
pub(crate) fn is_a_move(
    places: &[PlaceKind],
    was_kept: Presence,
    whereabouts: Whereabouts,
) -> bool {
    whereabouts.junk != Presence::Absent
        || whereabouts.kept == Presence::Seen && was_kept != Presence::Seen
        || places.iter().any(|place| *place != PlaceKind::Kept)
}

impl MailboxOp {
    /// What the op did to the places of messages, once it is prepared. A delivery
    /// moves nothing. Those between Mailboxes that keep mail are left out, unless the
    /// message is in Junk as well, or was not to be seen where mail is kept until then; so
    /// are all those of an op whose payload is of version 1, which did not say where a
    /// message was.
    pub fn moves(&self) -> Vec<MessageMove> {
        match self {
            Self::AppendMessage(op) => op.moved().into_iter().collect(),
            Self::CopyMessages(op) | Self::MoveMessages(op) => op.moved().collect(),
            Self::RemoveMessages(op) => op.moved().collect(),
            Self::DeleteMailbox(op) => op.moved().collect(),
            Self::ChangeFlags(op) => op.moved().collect(),
            Self::CreateRoleMailboxes(_)
            | Self::DeliverMessage(_)
            | Self::CreateMailbox(_)
            | Self::RenameMailbox(_)
            | Self::SubscribeMailbox(_)
            | Self::PruneChanges(_) => Vec::new(),
        }
    }
}

/// Whether an op of the batch moved a message.
pub(crate) fn moves_a_message(committed: &Committed) -> bool {
    let ops = (0..committed.len()).filter_map(|index| committed.op::<MailboxFamily>(index));
    ops.into_iter().any(|op| !op.moves().is_empty())
}

//! `CopyMessages` and `MoveMessages`. Both give the messages a membership in
//! another Mailbox, never a second message; a move takes the first one away.
//!
//! A Mailbox holds a message once. Where the message is already, nothing is
//! added: its UID there is the answer, and the mark `\Deleted` goes, or the
//! copy would leave with the next EXPUNGE. A move into the same Mailbox is no
//! such case, since what is found there is what moves: the message gets a new
//! UID.

use serde::{Deserialize, Serialize};
use tabellarius_types::id::{AllocatedId, MailboxId, MessageId};

use crate::mail_change::{
    Additions, Change, Changes, Departures, FoundMailbox, distinct, id_at, number,
};
use crate::mailbox::MailboxError;
use crate::moves::{MessageMove, Move, is_a_move};
use crate::ops::{CodecError, decode_payload};
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};
use crate::whereabouts::{Kinds, PlaceKind, Presence, Whereabouts};

/// Whether the messages stay where they are too.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transfer {
    Copy,
    Move,
}

/// Puts messages of a Mailbox in another one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransferMessages(Stage<Asked, Prepared>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Asked {
    from: MailboxId,
    to: MailboxId,
    uids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    modseq: u64,
    changed_at_unix_ms: i64,
    from: MailboxId,
    to: MailboxId,
    items: Vec<Item>,
    /// What the two Mailboxes are.
    kinds: (PlaceKind, PlaceKind),
}

/// The first version of [`Prepared`], which did not say where the messages are since.
#[derive(Deserialize)]
struct PreparedV1 {
    modseq: u64,
    changed_at_unix_ms: i64,
    from: MailboxId,
    to: MailboxId,
    items: Vec<ItemV1>,
}

#[derive(Deserialize)]
struct ItemV1 {
    message: MessageId,
    from_uid: u32,
    uid: u32,
    arrival: Arrival,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Item {
    message: MessageId,
    from_uid: u32,
    uid: u32,
    arrival: Arrival,
    /// Where it is since, when that is a move.
    moved: Option<Whereabouts>,
}

/// How a message is in the Mailbox it goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Arrival {
    Added {
        deleted: bool,
    },
    /// It was there.
    Existing,
}

impl TransferMessages {
    pub(crate) fn asked(from: MailboxId, to: MailboxId, uids: Vec<u32>) -> Self {
        Self(Stage::Asked(Asked { from, to, uids }))
    }

    /// The UID each message had, then the one it has where it went, once the
    /// op is prepared: what `COPYUID` answers, in ascending order of the
    /// first. A UID that names no message is left out.
    pub fn uids(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        let items = self.0.prepared().map(|prepared| prepared.items.as_slice());
        let items = items.unwrap_or_default().iter();
        items.map(|item| (item.from_uid, item.uid))
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        let items = old.items.into_iter().map(|item| Item {
            message: item.message,
            from_uid: item.from_uid,
            uid: item.uid,
            arrival: item.arrival,
            moved: None,
        });
        Ok(Self(Stage::Prepared(Prepared {
            modseq: old.modseq,
            changed_at_unix_ms: old.changed_at_unix_ms,
            from: old.from,
            to: old.to,
            items: items.collect(),
            kinds: (PlaceKind::Kept, PlaceKind::Kept),
        })))
    }

    /// The moves of the messages.
    pub(crate) fn moved(&self) -> impl Iterator<Item = MessageMove> + '_ {
        let prepared = self.0.prepared().ok().into_iter();
        prepared.flat_map(|prepared| {
            let (from, to) = prepared.kinds;
            let what = Move::Put {
                from: Some(from),
                to,
            };
            prepared.items.iter().filter_map(move |item| {
                Some(MessageMove {
                    message: item.message,
                    what,
                    whereabouts: item.moved?,
                })
            })
        })
    }

    pub(crate) fn prepare(
        self,
        transfer: Transfer,
        prepare: &mut Prepare<'_>,
    ) -> Result<Self, MailboxError> {
        let Asked { from, to, uids } = self.0.asked()?;
        let uids = distinct(uids)?;
        let source_mailbox = FoundMailbox::find(prepare, from)?;
        let target = FoundMailbox::find(prepare, to)?;
        let mut places = Kinds::find(prepare)?;
        let kinds = (places.of(&source_mailbox), places.of(&target));
        // A move takes the message away from the first, and a copy that finds the
        // message in the second takes its mark away there.
        let changed = match transfer {
            Transfer::Copy => &[to][..],
            Transfer::Move => &[from, to],
        };
        let is_same = from == to;
        let mut source = prepare.statement(SOURCE)?;
        let mut existing = prepare.statement(UID_IN)?;
        let mut found = Vec::with_capacity(uids.len());
        for from_uid in uids {
            let message = source.query_optional((number(from), from_uid), |row| {
                Ok((id_at::<MessageId>(row, 0)?, row.get(1)?))
            })?;
            let Some((message, deleted)) = message else {
                continue;
            };
            let there: Option<u32> = if is_same && transfer == Transfer::Move {
                None
            } else {
                existing.query_optional((number(message), number(to)), |row| row.get(0))?
            };
            found.push((message, from_uid, there, deleted));
        }
        let added = found.iter().filter(|(_, _, there, _)| there.is_none());
        let mut next = target.next_uids(added.count())?;
        let items = found
            .into_iter()
            .map(|(message, from_uid, there, deleted)| {
                let mut whereabouts = places.whereabouts(message, changed)?;
                whereabouts.add(kinds.1, deleted && there.is_none());
                // One that is to be seen where it comes from was before.
                let was_kept = match deleted {
                    true => places.whereabouts(message, &[])?.kept,
                    false => Presence::Seen,
                };
                let is_a_move = is_a_move(&[kinds.0, kinds.1], was_kept, whereabouts);
                let moved = is_a_move.then_some(whereabouts);
                let (uid, arrival) = match there {
                    Some(uid) => (uid, Arrival::Existing),
                    None => {
                        let uid = next.next().ok_or(MailboxError::UidsExhausted)?;
                        (uid, Arrival::Added { deleted })
                    }
                };
                Ok(Item {
                    message,
                    from_uid,
                    uid,
                    arrival,
                    moved,
                })
            })
            .collect::<Result<_, MailboxError>>()?;
        Ok(Self(Stage::Prepared(Prepared {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            from,
            to,
            items,
            kinds,
        })))
    }

    pub(crate) fn apply(&self, transfer: Transfer, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = Changes::new(prepared.modseq, prepared.changed_at_unix_ms);
        // First: in one Mailbox, a message leaves before it comes back.
        if transfer == Transfer::Move {
            let mut departures = Departures::new(tx, prepared.from)?;
            for item in &prepared.items {
                departures.take(item.from_uid, &mut changes)?;
                changes.message(item.message, Change::Updated);
            }
        }
        let mut additions = Additions::new(tx, prepared.to)?;
        let mut unmark = tx.statement(
            "UPDATE memberships SET deleted = 0, modseq = ?3
             WHERE mailbox_id = ?1 AND uid = ?2 AND deleted = 1",
        )?;
        for item in &prepared.items {
            match item.arrival {
                Arrival::Added { deleted } => {
                    additions.add(item.message, item.uid, deleted, &mut changes)?;
                    changes.message(item.message, Change::Updated);
                }
                Arrival::Existing => {
                    let target = (number(prepared.to), item.uid, changes.modseq());
                    if unmark.execute(target)? > 0 {
                        changes.memberships_of(prepared.to);
                        changes.message(item.message, Change::Updated);
                    }
                }
            }
        }
        additions.finish(tx)?;
        changes.write(tx)
    }

    /// One for each of the two ops, whose payloads have the same form.
    pub(crate) fn golden_sample(transfer: Transfer) -> Self {
        let first = std::num::NonZeroU64::MIN;
        let added = Item {
            message: MessageId::from_allocated(first),
            from_uid: 1,
            uid: 4,
            arrival: Arrival::Added { deleted: true },
            moved: Some(Whereabouts {
                junk: Presence::Marked,
                kept: Presence::Seen,
            }),
        };
        let existing = Item {
            message: MessageId::from_allocated(first.saturating_add(1)),
            from_uid: 2,
            uid: 3,
            arrival: Arrival::Existing,
            moved: None,
        };
        Self(Stage::Prepared(Prepared {
            modseq: match transfer {
                Transfer::Copy => 8,
                Transfer::Move => 9,
            },
            changed_at_unix_ms: 1_796_515_204_000,
            from: MailboxId::from_allocated(first),
            to: MailboxId::from_allocated(first.saturating_add(3)),
            items: vec![added, existing],
            kinds: (PlaceKind::Kept, PlaceKind::Junk),
        }))
    }
}

/// The statements run for each message, whose plans a test reads.
pub(crate) const SOURCE: &str =
    "SELECT message_id, deleted FROM memberships WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const UID_IN: &str =
    "SELECT uid FROM memberships WHERE message_id = ?1 AND mailbox_id = ?2";

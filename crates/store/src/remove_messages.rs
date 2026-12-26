//! `RemoveMessages` and `DeleteMailbox`: what becomes of a message that
//! leaves a Mailbox (AD-7). One that is in another Mailbox too only leaves
//! this one. The last membership goes to Trash, or the message is destroyed:
//! from Trash, when an import mirrors its source, and when the message is a
//! draft whose next version was just saved.
//!
//! `prepare` settles the fate of each message and the op records it, so a
//! change of these rules changes no op of a log.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tabellarius_types::actor::Origin;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AllocatedId, MailboxId, MessageId, ThreadId};
use tabellarius_types::limits::{MAIL_OP_MESSAGES_MAX, SUPERSEDED_DRAFT_WINDOW};

use crate::keyword::Keyword;
use crate::mail_change::{
    Additions, Change, Changes, Departures, FoundMailbox, change_usage, distinct, id_at, number,
};
use crate::mailbox::{MailboxError, MailboxRole};
use crate::mailbox_name::{bounds_below, is_below};
use crate::message::MessageDetails;
use crate::moves::{MessageMove, Move, is_a_move};
use crate::ops::{CodecError, decode_payload};
use crate::prune_changes::FORGET_FLOORS;
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};
use crate::whereabouts::{Kinds, PlaceKind, Presence, Whereabouts};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    modseq: u64,
    changed_at_unix_ms: i64,
    mailbox: MailboxId,
    /// Where the messages with the fate [`Fate::Trashed`] go.
    trash: MailboxId,
    items: Vec<Item>,
    /// Whether the latest save of a draft has served: it replaces no other.
    spends_draft_save: bool,
    /// What the Mailbox was.
    kind: PlaceKind,
}

/// The first version of [`Prepared`], which did not say where the messages are since.
#[derive(Deserialize)]
struct PreparedV1 {
    modseq: u64,
    changed_at_unix_ms: i64,
    mailbox: MailboxId,
    trash: MailboxId,
    items: Vec<ItemV1>,
    spends_draft_save: bool,
}

#[derive(Deserialize)]
struct ItemV1 {
    uid: u32,
    message: MessageId,
    fate: Fate,
}

impl From<PreparedV1> for Prepared {
    fn from(old: PreparedV1) -> Self {
        let items = old.items.into_iter().map(|item| Item {
            uid: item.uid,
            message: item.message,
            fate: item.fate,
            moved: None,
        });
        Self {
            modseq: old.modseq,
            changed_at_unix_ms: old.changed_at_unix_ms,
            mailbox: old.mailbox,
            trash: old.trash,
            items: items.collect(),
            spends_draft_save: old.spends_draft_save,
            kind: PlaceKind::Kept,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Item {
    uid: u32,
    message: MessageId,
    fate: Fate,
    /// Where it is since, when that is a move.
    moved: Option<Whereabouts>,
}

/// What becomes of a message that leaves a Mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Fate {
    /// It stays in the others it is in.
    Unlinked,
    /// It goes to Trash, under this UID.
    Trashed { uid: u32 },
    /// It is gone.
    Destroyed,
}

/// The latest save of a draft, which is still in Drafts and replaced none.
struct DraftSave {
    uid: u32,
    message: MessageId,
    saved_at_unix_ms: i64,
}

/// A message with `$draft` that an op takes out of Drafts.
struct RemovedDraft {
    uid: u32,
    message: MessageId,
}

/// Whether what leaves `mailbox` for good is destroyed. A Mailbox below Trash
/// counts as Trash: some clients delete a folder by moving it there.
fn counts_as_trash(mailbox: &FoundMailbox, trash: &FoundMailbox) -> bool {
    mailbox.id == trash.id || is_below(&mailbox.name, &trash.name)
}

/// Whether `save` is recent enough at `removed_at_unix_ms`, and came after the
/// draft `uid`: UIDs only grow, and the save has one of its own.
fn may_replace(save: &DraftSave, uid: u32, removed_at_unix_ms: i64) -> bool {
    let window = milliseconds(SUPERSEDED_DRAFT_WINDOW);
    let elapsed = removed_at_unix_ms.saturating_sub(save.saved_at_unix_ms);
    uid < save.uid && (0..=window).contains(&elapsed)
}

/// What tells the versions of one draft from another draft.
struct WrittenDraft {
    message_id: Option<String>,
    base_subject: String,
    in_reply_to: Vec<String>,
}

impl WrittenDraft {
    fn find(prepare: &Prepare<'_>, message: MessageId) -> Result<Option<Self>, MailboxError> {
        let row = prepare.query_optional(WRITTEN, [number(message)], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, Vec<u8>>(2)?))
        })?;
        let Some((message_id, base_subject, details)) = row else {
            return Ok(None);
        };
        Ok(Some(Self {
            message_id,
            base_subject,
            in_reply_to: MessageDetails::from_stored(&details)?.in_reply_to,
        }))
    }

    /// Whether both are surely versions of one draft: they have one
    /// Message-ID, or answer the same messages, or none, under the same
    /// subject. A client may give each version a Message-ID of its own, so two
    /// of them tell nothing. A User may change the subject while writing: the
    /// version before then goes to Trash, which loses nothing.
    fn is_version_of(&self, other: &Self) -> bool {
        let message_id = self.message_id.as_deref().filter(|id| !id.is_empty());
        let has_its_id = message_id.is_some() && message_id == other.message_id.as_deref();
        has_its_id
            || self.in_reply_to == other.in_reply_to && self.base_subject == other.base_subject
    }
}

/// The draft among `drafts`, those that an op on `asked` messages takes out of
/// `drafts_mailbox`, that the latest save replaced: a client that saves a
/// draft again adds the new version, then removes the one before. Whatever
/// else a User removes goes to Trash (FR-54), and so does what leaves a doubt:
/// one of several drafts, or one of an op that may be a slice of a longer
/// removal.
fn superseded(
    prepare: &Prepare<'_>,
    drafts_mailbox: MailboxId,
    drafts: &[RemovedDraft],
    asked: usize,
) -> Result<Option<MessageId>, MailboxError> {
    let [draft] = drafts else {
        return Ok(None);
    };
    if asked >= MAIL_OP_MESSAGES_MAX {
        return Ok(None);
    }
    let save = prepare.query_optional(DRAFT_SAVE, [number(drafts_mailbox)], |row| {
        Ok(DraftSave {
            uid: row.get(0)?,
            message: id_at(row, 1)?,
            saved_at_unix_ms: row.get(2)?,
        })
    })?;
    let is_superseded = match save {
        Some(save) if may_replace(&save, draft.uid, prepare.at_unix_ms()) => {
            let removed = WrittenDraft::find(prepare, draft.message)?;
            let saved = WrittenDraft::find(prepare, save.message)?;
            removed
                .zip(saved)
                .is_some_and(|(removed, saved)| removed.is_version_of(&saved))
        }
        _ => false,
    };
    Ok(is_superseded.then_some(draft.message))
}

impl Prepared {
    /// What the removal of the messages under `uids` does, or of those of
    /// them that are marked `\Deleted`.
    fn find(
        prepare: &Prepare<'_>,
        mailbox: &FoundMailbox,
        uids: Vec<u32>,
        only_marked: bool,
    ) -> Result<Self, MailboxError> {
        let trash = FoundMailbox::of_role(prepare, MailboxRole::Trash)?;
        let destroys = prepare.origin() == Origin::Import || counts_as_trash(mailbox, &trash);
        let mut kinds = Kinds::find(prepare)?;
        let kind = kinds.of(mailbox);
        let mut leaving = prepare.statement(LEAVING)?;
        let asked = uids.len();
        let mut items = Vec::with_capacity(asked);
        let mut drafts = Vec::new();
        for uid in uids {
            let key = (number(mailbox.id), uid, Keyword::DRAFT.as_str());
            let found = leaving.query_optional(key, |row| {
                let message: MessageId = id_at(row, 0)?;
                let flags: [bool; 3] = [row.get(1)?, row.get(2)?, row.get(3)?];
                Ok((message, flags))
            })?;
            let Some((message, [is_marked, is_elsewhere, is_draft])) = found else {
                continue;
            };
            if only_marked && !is_marked {
                continue;
            }
            if is_draft {
                drafts.push(RemovedDraft { uid, message });
            }
            let whereabouts = match is_elsewhere {
                true => kinds.whereabouts(message, &[mailbox.id])?,
                false => Whereabouts::default(),
            };
            // What is taken away shows it nowhere anew.
            let moved = is_a_move(&[kind], whereabouts.kept, whereabouts).then_some(whereabouts);
            let fate = if is_elsewhere {
                Fate::Unlinked
            } else if destroys {
                Fate::Destroyed
            } else {
                Fate::Trashed { uid: 0 }
            };
            items.push(Item {
                uid,
                message,
                fate,
                moved,
            });
        }
        let spends_draft_save = !destroys && mailbox.is(MailboxRole::Drafts) && !drafts.is_empty();
        if spends_draft_save && let Some(message) = superseded(prepare, mailbox.id, &drafts, asked)?
        {
            for item in &mut items {
                if item.message == message && item.fate != Fate::Unlinked {
                    item.fate = Fate::Destroyed;
                }
            }
        }
        let is_trashed = |item: &&Item| matches!(item.fate, Fate::Trashed { .. });
        let mut next = trash.next_uids(items.iter().filter(is_trashed).count())?;
        for item in &mut items {
            if let Fate::Trashed { uid } = &mut item.fate {
                *uid = next.next().ok_or(MailboxError::UidsExhausted)?;
            }
        }
        Ok(Self {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            mailbox: mailbox.id,
            trash: trash.id,
            items,
            spends_draft_save,
            kind,
        })
    }

    fn moved(&self) -> impl Iterator<Item = MessageMove> + '_ {
        self.items.iter().filter_map(|item| {
            Some(MessageMove {
                message: item.message,
                what: Move::Left(self.kind),
                whereabouts: item.moved?,
            })
        })
    }

    fn apply(&self, tx: &Tx<'_>) -> Result<Changes, MailboxError> {
        let mut changes = Changes::new(self.modseq, self.changed_at_unix_ms);
        let mut departures = Departures::new(tx, self.mailbox)?;
        let mut trash = Additions::new(tx, self.trash)?;
        let mut destroyed = Vec::new();
        for item in &self.items {
            departures.take(item.uid, &mut changes)?;
            match item.fate {
                Fate::Unlinked => changes.message(item.message, Change::Updated),
                Fate::Trashed { uid } => {
                    trash.add(item.message, uid, false, &mut changes)?;
                    changes.message(item.message, Change::Updated);
                }
                Fate::Destroyed => destroyed.push(item.message),
            }
        }
        trash.finish(tx)?;
        destroy(tx, &destroyed, &mut changes)?;
        if self.spends_draft_save {
            tx.execute(FORGET_DRAFT_SAVE, [number(self.mailbox)])?;
        }
        Ok(changes)
    }

    fn golden_sample(modseq: u64) -> Self {
        let first = std::num::NonZeroU64::MIN;
        let fates = [Fate::Unlinked, Fate::Trashed { uid: 9 }, Fate::Destroyed];
        let items = fates.into_iter().zip(1u32..).map(|(fate, place)| Item {
            uid: place,
            message: MessageId::from_allocated(first.saturating_add(u64::from(place))),
            fate,
            moved: (fate == Fate::Unlinked).then_some(Whereabouts {
                junk: Presence::Absent,
                kept: Presence::Seen,
            }),
        });
        Self {
            modseq,
            changed_at_unix_ms: 1_796_515_205_000,
            mailbox: MailboxId::from_allocated(first.saturating_add(6)),
            trash: MailboxId::from_allocated(first.saturating_add(4)),
            items: items.collect(),
            spends_draft_save: true,
            kind: PlaceKind::Junk,
        }
    }
}

/// Removes messages that are in no Mailbox any more, with their keywords,
/// their verdicts and the threads they leave empty. Their blobs are collected once no other
/// message names them.
fn destroy(tx: &Tx<'_>, messages: &[MessageId], changes: &mut Changes) -> Result<(), MailboxError> {
    if messages.is_empty() {
        return Ok(());
    }
    let mut row = tx.statement("SELECT thread_id, size FROM messages WHERE id = ?1")?;
    let mut keywords = tx.statement("DELETE FROM keywords WHERE message_id = ?1")?;
    let mut verdict = tx.statement("DELETE FROM verdicts WHERE message_id = ?1")?;
    let mut message = tx.statement("DELETE FROM messages WHERE id = ?1")?;
    let mut threads = BTreeSet::new();
    let mut bytes = 0i64;
    for &id in messages {
        let found = row.query_optional([number(id)], |row| {
            Ok((id_at::<ThreadId>(row, 0)?, row.get::<_, i64>(1)?))
        })?;
        if let Some((thread, size)) = found {
            threads.insert(thread);
            bytes = bytes.saturating_add(size);
        }
        keywords.execute([number(id)])?;
        verdict.execute([number(id)])?;
        message.execute([number(id)])?;
        changes.message(id, Change::Destroyed);
    }
    let mut empty = tx.statement(DELETE_EMPTY_THREAD)?;
    for thread in threads {
        let change = if empty.execute([number(thread)])? > 0 {
            Change::Destroyed
        } else {
            Change::Updated
        };
        changes.thread(thread, change);
    }
    change_usage(tx, -bytes)
}

/// The messages `prepared` destroys.
fn destroyed(prepared: Option<&Prepared>) -> impl Iterator<Item = MessageId> + '_ {
    prepared
        .into_iter()
        .flat_map(|prepared| &prepared.items)
        .filter(|item| item.fate == Fate::Destroyed)
        .map(|item| item.message)
}

/// Takes messages out of a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RemoveMessages(Stage<AskedMessages, Prepared>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct AskedMessages {
    mailbox: MailboxId,
    uids: Vec<u32>,
    removal: Removal,
}

/// Why messages are taken out of a Mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Removal {
    /// Each of them is to go.
    Named,
    /// Those that are marked `\Deleted` are to go.
    Marked,
    /// The Mailbox is to be deleted next: none goes unless it can be.
    BeforeDeletion,
}

impl RemoveMessages {
    pub(crate) fn asked(mailbox: MailboxId, uids: Vec<u32>, removal: Removal) -> Self {
        Self(Stage::Asked(AskedMessages {
            mailbox,
            uids,
            removal,
        }))
    }

    /// The UIDs that left the Mailbox, in ascending order, once the op is
    /// prepared.
    pub fn removed(&self) -> impl Iterator<Item = u32> + '_ {
        let items = self.0.prepared().map(|prepared| prepared.items.as_slice());
        items.unwrap_or_default().iter().map(|item| item.uid)
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let AskedMessages {
            mailbox,
            uids,
            removal,
        } = self.0.asked()?;
        let uids = distinct(uids)?;
        let mailbox = FoundMailbox::find(prepare, mailbox)?;
        if removal == Removal::BeforeDeletion {
            check_can_be_deleted(prepare, &mailbox)?;
        }
        let only_marked = removal == Removal::Marked;
        let prepared = Prepared::find(prepare, &mailbox, uids, only_marked)?;
        Ok(Self(Stage::Prepared(prepared)))
    }

    /// The messages the op destroys, once it is prepared: those that left
    /// their last Mailbox for good.
    pub fn destroyed(&self) -> impl Iterator<Item = MessageId> + '_ {
        destroyed(self.0.prepared().ok())
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        Ok(Self(Stage::Prepared(old.into())))
    }

    /// The moves of the messages that left.
    pub(crate) fn moved(&self) -> impl Iterator<Item = MessageMove> + '_ {
        let prepared = self.0.prepared().ok().into_iter();
        prepared.flat_map(Prepared::moved)
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        self.0.prepared()?.apply(tx)?.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        Self(Stage::Prepared(Prepared::golden_sample(10)))
    }
}

/// What refuses the deletion of `mailbox`, however many messages it has.
fn check_can_be_deleted(prepare: &Prepare<'_>, mailbox: &FoundMailbox) -> Result<(), MailboxError> {
    if mailbox.has_a_role() {
        return Err(MailboxError::MailboxHasRole);
    }
    let child = prepare.query_optional(CHILD, bounds_below(&mailbox.name), |_| Ok(()))?;
    if child.is_some() {
        return Err(MailboxError::MailboxHasChildren);
    }
    Ok(())
}

/// Deletes a Mailbox, whose messages leave it as they would one by one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeleteMailbox(Stage<MailboxId, Prepared>);

impl DeleteMailbox {
    pub(crate) fn asked(mailbox: MailboxId) -> Self {
        Self(Stage::Asked(mailbox))
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let mailbox = FoundMailbox::find(prepare, self.0.asked()?)?;
        check_can_be_deleted(prepare, &mailbox)?;
        // One more than an op takes is enough to refuse.
        let most = i64::try_from(MAIL_OP_MESSAGES_MAX).unwrap_or(i64::MAX);
        let uids = prepare.query_rows(
            "SELECT uid FROM memberships WHERE mailbox_id = ?1 LIMIT ?2",
            (number(mailbox.id), most.saturating_add(1)),
            |row| row.get(0),
        )?;
        let prepared = Prepared::find(prepare, &mailbox, distinct(uids)?, false)?;
        Ok(Self(Stage::Prepared(prepared)))
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        Ok(Self(Stage::Prepared(old.into())))
    }

    /// The moves of the messages that left, as [`RemoveMessages::moved`].
    pub(crate) fn moved(&self) -> impl Iterator<Item = MessageMove> + '_ {
        let prepared = self.0.prepared().ok().into_iter();
        prepared.flat_map(Prepared::moved)
    }

    /// The messages the op destroys, as [`RemoveMessages::destroyed`].
    pub fn destroyed(&self) -> impl Iterator<Item = MessageId> + '_ {
        destroyed(self.0.prepared().ok())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = prepared.apply(tx)?;
        for sql in [
            "DELETE FROM vanished WHERE mailbox_id = ?1",
            FORGET_DRAFT_SAVE,
            "DELETE FROM unsubscribed WHERE mailbox_id = ?1",
            FORGET_FLOORS,
            "DELETE FROM mailboxes WHERE id = ?1",
        ] {
            tx.execute(sql, [number(prepared.mailbox)])?;
        }
        changes.mailbox(prepared.mailbox, Change::Destroyed);
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        Self(Stage::Prepared(Prepared::golden_sample(13)))
    }
}

/// The statements run for each message or thread, whose plans a test reads.
pub(crate) const LEAVING: &str = "SELECT message_id, deleted,
            EXISTS (SELECT 1 FROM memberships AS others
                    WHERE others.message_id = memberships.message_id
                      AND others.mailbox_id <> memberships.mailbox_id),
            EXISTS (SELECT 1 FROM keywords
                    WHERE keywords.message_id = memberships.message_id AND keyword = ?3)
     FROM memberships WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const DELETE_EMPTY_THREAD: &str = "DELETE FROM threads WHERE id = ?1
       AND NOT EXISTS (SELECT 1 FROM messages WHERE thread_id = ?1)";
const DRAFT_SAVE: &str = "SELECT uid, message_id, saved_at
     FROM draft_saves JOIN memberships USING (mailbox_id, uid) WHERE mailbox_id = ?1";
const FORGET_DRAFT_SAVE: &str = "DELETE FROM draft_saves WHERE mailbox_id = ?1";
const WRITTEN: &str = "SELECT header_message_id, base_subject, details FROM messages WHERE id = ?1";
pub(crate) const CHILD: &str = "SELECT 1 FROM mailboxes WHERE name > ?1 AND name < ?2 LIMIT 1";

#[cfg(test)]
mod tests {
    use super::*;

    /// Both ends of the window, and what is outside it.
    #[test]
    fn a_save_may_replace_an_earlier_draft_for_a_while() {
        let window = i64::try_from(SUPERSEDED_DRAFT_WINDOW.as_millis()).expect("small");
        let save = DraftSave {
            uid: 5,
            message: MessageId::from_allocated(std::num::NonZeroU64::MIN),
            saved_at_unix_ms: 1_000,
        };
        for (after, is_inside) in [(-1, false), (0, true), (window, true), (window + 1, false)] {
            let removed_at = 1_000 + after;
            assert_eq!(may_replace(&save, 4, removed_at), is_inside);
            assert!(!may_replace(&save, 5, removed_at));
            assert!(!may_replace(&save, 6, removed_at));
        }
    }
}

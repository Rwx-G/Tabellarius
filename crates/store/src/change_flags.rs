//! `ChangeFlags`, the op that sets and clears flags. Keywords are those of
//! the message, whatever Mailbox it was named through; `\Deleted` is the mark
//! of one membership.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tabellarius_types::id::{AllocatedId, MailboxId, MessageId};

use crate::keyword::{Keyword, fit_one_message};
use crate::mail_change::{Change, Changes, FoundMailbox, distinct, id_at, number};
use crate::mailbox::MailboxError;
use crate::moves::{MessageMove, Move, is_a_move};
use crate::ops::{CodecError, decode_payload};
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};
use crate::whereabouts::{Kinds, PlaceKind, Presence, Whereabouts};

/// What becomes of the flags a [`FlagChange`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagAction {
    /// The messages have them beside those they had.
    Add,
    /// The messages have them no more.
    Remove,
    /// The messages have them and no other.
    Replace,
}

/// A change of flags, the same for every message it is made to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagChange {
    /// What is done.
    pub action: FlagAction,
    /// With these keywords.
    pub keywords: BTreeSet<Keyword>,
    /// And with `\Deleted`, when it is named.
    pub deleted: bool,
}

impl FlagChange {
    /// The keywords of a message that had `before`.
    fn keywords_after(&self, before: &BTreeSet<Keyword>) -> BTreeSet<Keyword> {
        match self.action {
            FlagAction::Add => before | &self.keywords,
            FlagAction::Remove => before - &self.keywords,
            FlagAction::Replace => self.keywords.clone(),
        }
    }

    fn deleted_after(&self, before: bool) -> bool {
        match self.action {
            FlagAction::Add => before || self.deleted,
            FlagAction::Remove => before && !self.deleted,
            FlagAction::Replace => self.deleted,
        }
    }
}

/// Changes the flags of messages of a Mailbox. One that has the flags asked
/// for already is left as it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChangeFlags(Stage<Asked, Prepared>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Asked {
    mailbox: MailboxId,
    uids: Vec<u32>,
    change: FlagChange,
    /// The highest MODSEQ a message may have, when there is a condition.
    unchanged_since: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    modseq: u64,
    changed_at_unix_ms: i64,
    messages: Vec<KeywordChange>,
    mailbox: MailboxId,
    marks: Vec<Mark>,
    /// What the Mailbox is.
    kind: PlaceKind,
    /// The messages the condition kept as they are, for the caller alone: a
    /// replay has nothing to do with them.
    #[serde(skip)]
    modified: Vec<u32>,
    /// It is no part of the change either.
    #[serde(skip)]
    outcome: FlagOutcome,
}

/// The first version of [`Prepared`], which did not say where the marks leave a
/// message.
#[derive(Deserialize)]
struct PreparedV1 {
    modseq: u64,
    changed_at_unix_ms: i64,
    messages: Vec<KeywordChange>,
    mailbox: MailboxId,
    marks: Vec<MarkV1>,
}

#[derive(Deserialize)]
struct MarkV1 {
    uid: u32,
    deleted: bool,
}

/// What a [`ChangeFlags`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlagOutcome {
    /// The highest MODSEQ the Mailbox had before. Whoever told the changes of
    /// others up to there knows that a message with the MODSEQ of the op has
    /// no other change to tell.
    pub follows: u64,
    /// How many of the UIDs name no message.
    pub passed_over: usize,
}

/// The keywords one message gets and loses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeywordChange {
    id: MessageId,
    added: Vec<Keyword>,
    removed: Vec<Keyword>,
}

/// The mark `\Deleted` of one membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    uid: u32,
    deleted: bool,
    /// The message and where it is since, when that is a move: the UID names none once
    /// the message is gone.
    moved: Option<(MessageId, Whereabouts)>,
}

impl ChangeFlags {
    pub(crate) fn asked(mailbox: MailboxId, uids: Vec<u32>, change: FlagChange) -> Self {
        Self(Stage::Asked(Asked {
            mailbox,
            uids,
            change,
            unchanged_since: None,
        }))
    }

    pub(crate) fn unchanged_since(mut self, modseq: u64) -> Self {
        if let Stage::Asked(asked) = &mut self.0 {
            asked.unchanged_since = Some(modseq);
        }
        self
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        Ok(Self(Stage::Prepared(Prepared {
            modseq: old.modseq,
            changed_at_unix_ms: old.changed_at_unix_ms,
            messages: old.messages,
            mailbox: old.mailbox,
            marks: old
                .marks
                .into_iter()
                .map(|MarkV1 { uid, deleted }| Mark {
                    uid,
                    deleted,
                    moved: None,
                })
                .collect(),
            kind: PlaceKind::Kept,
            modified: Vec::new(),
            outcome: FlagOutcome::default(),
        })))
    }

    /// The moves the marks are.
    pub(crate) fn moved(&self) -> impl Iterator<Item = MessageMove> + '_ {
        let prepared = self.0.prepared().ok().into_iter();
        prepared.flat_map(|prepared| {
            prepared.marks.iter().filter_map(|mark| {
                let (message, whereabouts) = mark.moved?;
                let what = match mark.deleted {
                    true => Move::Left(prepared.kind),
                    false => Move::Back(prepared.kind),
                };
                Some(MessageMove {
                    message,
                    what,
                    whereabouts,
                })
            })
        })
    }

    /// The keywords the messages got, once for each message, when the op is
    /// prepared.
    pub fn added(&self) -> impl Iterator<Item = &Keyword> + '_ {
        let messages = self.0.prepared().map(|prepared| &*prepared.messages);
        let messages = messages.unwrap_or_default().iter();
        messages.flat_map(|message| &message.added)
    }

    /// The UIDs of the messages that changed after the MODSEQ of the
    /// condition and were left as they are, in ascending order, once the op is
    /// committed. An op read from a log does not tell.
    pub fn modified(&self) -> &[u32] {
        self.0
            .prepared()
            .map(|prepared| prepared.modified.as_slice())
            .unwrap_or_default()
    }

    /// What whoever asked for the op learns of it, once it is prepared.
    pub fn outcome(&self) -> Option<FlagOutcome> {
        self.0.prepared().ok().map(|prepared| prepared.outcome)
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let Asked {
            mailbox,
            uids,
            change,
            unchanged_since,
        } = self.0.asked()?;
        let uids = distinct(uids)?;
        let found = FoundMailbox::find(prepare, mailbox)?;
        let mut kinds = Kinds::find(prepare)?;
        let kind = kinds.of(&found);
        let mut outcome = FlagOutcome {
            follows: found.highest_modseq,
            passed_over: 0,
        };
        let mut membership = prepare.statement(MEMBERSHIP)?;
        let mut keywords = prepare.statement(KEYWORDS_OF)?;
        let (mut messages, mut marks, mut modified) = (Vec::new(), Vec::new(), Vec::new());
        for uid in uids {
            let found = membership.query_optional((number(mailbox), uid), |row| {
                let modseq = row.get::<_, i64>(2)?.cast_unsigned();
                Ok((id_at::<MessageId>(row, 0)?, row.get::<_, bool>(1)?, modseq))
            })?;
            let Some((id, was_deleted, modseq)) = found else {
                outcome.passed_over += 1;
                continue;
            };
            if unchanged_since.is_some_and(|unchanged_since| modseq > unchanged_since) {
                modified.push(uid);
                continue;
            }
            let deleted = change.deleted_after(was_deleted);
            if deleted != was_deleted {
                let elsewhere = kinds.whereabouts(id, &[mailbox])?;
                let (mut before, mut whereabouts) = (elsewhere, elsewhere);
                before.add(kind, was_deleted);
                whereabouts.add(kind, deleted);
                let is_a_move = is_a_move(&[kind], before.kept, whereabouts);
                let moved = is_a_move.then_some((id, whereabouts));
                marks.push(Mark {
                    uid,
                    deleted,
                    moved,
                });
            }
            let before = keywords.query_rows([number(id)], |row| row.get::<_, String>(0))?;
            let before = before.into_iter().map(Keyword::from_stored).collect();
            let after = change.keywords_after(&before);
            let added: Vec<_> = (&after - &before).into_iter().collect();
            let removed: Vec<_> = (&before - &after).into_iter().collect();
            if !added.is_empty() && !fit_one_message(&after) {
                return Err(MailboxError::TooManyKeywords);
            }
            if !(added.is_empty() && removed.is_empty()) {
                messages.push(KeywordChange { id, added, removed });
            }
        }
        Ok(Self(Stage::Prepared(Prepared {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            messages,
            mailbox,
            marks,
            kind,
            modified,
            outcome,
        })))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = Changes::new(prepared.modseq, prepared.changed_at_unix_ms);
        let mut add = tx.statement("INSERT INTO keywords (message_id, keyword) VALUES (?1, ?2)")?;
        let mut remove =
            tx.statement("DELETE FROM keywords WHERE message_id = ?1 AND keyword = ?2")?;
        let mut mailboxes = tx.statement(MAILBOXES_OF)?;
        let mut bump = tx.statement(BUMP_MEMBERSHIPS)?;
        for message in &prepared.messages {
            let id = number(message.id);
            for keyword in &message.added {
                add.execute((id, keyword.as_str()))?;
            }
            for keyword in &message.removed {
                remove.execute((id, keyword.as_str()))?;
            }
            for mailbox in mailboxes.query_rows([id], |row| id_at(row, 0))? {
                changes.memberships_of(mailbox);
            }
            bump.execute((id, changes.modseq()))?;
            changes.message(message.id, Change::Updated);
        }
        let mut membership = tx.statement(MEMBERSHIP)?;
        let mut mark = tx.statement(
            "UPDATE memberships SET deleted = ?3, modseq = ?4 WHERE mailbox_id = ?1 AND uid = ?2",
        )?;
        for &Mark { uid, deleted, .. } in &prepared.marks {
            let mailbox = number(prepared.mailbox);
            mark.execute((mailbox, uid, deleted, changes.modseq()))?;
            let message = membership.query_optional((mailbox, uid), |row| id_at(row, 0))?;
            if let Some(message) = message {
                changes.message(message, Change::Updated);
            }
            changes.memberships_of(prepared.mailbox);
        }
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        let first = std::num::NonZeroU64::MIN;
        Self(Stage::Prepared(Prepared {
            modseq: 7,
            changed_at_unix_ms: 1_796_515_203_000,
            messages: vec![KeywordChange {
                id: MessageId::from_allocated(first.saturating_add(1)),
                added: vec![Keyword::SEEN],
                removed: vec![Keyword::DRAFT],
            }],
            mailbox: MailboxId::from_allocated(first),
            marks: vec![
                Mark {
                    uid: 2,
                    deleted: true,
                    moved: Some((
                        MessageId::from_allocated(first.saturating_add(3)),
                        Whereabouts {
                            junk: Presence::Marked,
                            kept: Presence::Seen,
                        },
                    )),
                },
                Mark {
                    uid: 300,
                    deleted: false,
                    moved: None,
                },
            ],
            kind: PlaceKind::Junk,
            modified: Vec::new(),
            outcome: FlagOutcome::default(),
        }))
    }
}

/// The statements run for each message, whose plans a test reads.
pub(crate) const MEMBERSHIP: &str =
    "SELECT message_id, deleted, modseq FROM memberships WHERE mailbox_id = ?1 AND uid = ?2";
pub(crate) const KEYWORDS_OF: &str = "SELECT keyword FROM keywords WHERE message_id = ?1";
pub(crate) const MAILBOXES_OF: &str = "SELECT mailbox_id FROM memberships WHERE message_id = ?1";
pub(crate) const BUMP_MEMBERSHIPS: &str =
    "UPDATE memberships SET modseq = ?2 WHERE message_id = ?1";

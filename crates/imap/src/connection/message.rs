//! Changes the messages of the selected Mailbox: their flags, where they are,
//! and whether they are there.
//!
//! A change of many messages is made a slice at a time, each in a commit of
//! its own, but for a copy, which is done whole or not at all. What the ops
//! hold is counted among all the sessions
//! ([`Server::changes`](crate::Server)).

use tabellarius_store::{FlagAction, FlagChange, MailboxFamily, MailboxOp};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::{
    IMAP_APPEND_PATIENCE, IMAP_CHANGE_KEYWORD_BYTES, IMAP_CHANGE_MESSAGE_BYTES, IMAP_CHANGES_BYTES,
    IMAP_COMMAND_MAX_BYTES, IMAP_COPY_MESSAGES_MAX, MAIL_OP_MESSAGES_MAX, MESSAGE_KEYWORDS_MAX,
    MESSAGE_KEYWORDS_MAX_BYTES,
};

use super::mail::{
    Answer, Chosen, DONE, GONE, Halt, MailboxRefusal, Removals, SOME_ARE_GONE, UNAVAILABLE,
    WAS_DELETED, last_uid,
};
use super::*;
use crate::message_change::{Flags, StoreFlags, Transfer};
use crate::number_set::{NumberSet, Numbers};
use crate::response;

const READ_ONLY: Answer = Answer::Borrowed("NO [READ-ONLY] The Mailbox was opened with EXAMINE");
pub(super) const TRY_CREATE: Answer =
    Answer::Borrowed("NO [TRYCREATE] There is no such Mailbox; create it first");

/// The most a message takes in `COPYUID`: its two UIDs, each with a comma.
const COPIED_TEXT_BYTES: usize = 2 * "4294967295,".len();

/// What the op that makes `action` with `flags` takes for each message.
fn memory_of_a_change(action: FlagAction, flags: &Flags) -> u64 {
    let of = |count: usize, bytes: usize| {
        // Its text is in memory and in the payload.
        count as u64 * IMAP_CHANGE_KEYWORD_BYTES + 2 * bytes as u64
    };
    let named = of(flags.keywords.len(), flags.text_len());
    let replaced = match action {
        FlagAction::Add | FlagAction::Remove => 0,
        // It takes away whatever the message has.
        FlagAction::Replace => of(MESSAGE_KEYWORDS_MAX, MESSAGE_KEYWORDS_MAX_BYTES),
    };
    IMAP_CHANGE_MESSAGE_BYTES + named + replaced
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// The UIDs of the next messages of `places`, `count` at most.
    fn next_uids(&self, places: &mut impl Iterator<Item = usize>, count: usize) -> Vec<u32> {
        let Selected::Open(view) = &self.visit.session.selected else {
            return Vec::new();
        };
        let uids = places.take(count);
        uids.filter_map(|place| view.uids().get(place).copied())
            .collect()
    }

    pub(super) async fn store_flags(
        &mut self,
        account: AccountId,
        change: StoreFlags,
    ) -> Result<Answer, Halt> {
        let StoreFlags {
            set,
            by_uid,
            action,
            silent,
            flags,
        } = change;
        let Chosen {
            mailbox,
            read_only,
            places,
        } = match self.choose(account, set, by_uid).await? {
            Ok(chosen) => chosen,
            Err(answer) => return Ok(answer),
        };
        if read_only {
            return Ok(READ_ONLY);
        }
        if silent {
            // What others changed is told before the change it would be one
            // with.
            self.refresh_or_warn(Removals::Withheld).await?;
        }
        let of_a_message = memory_of_a_change(action, &flags);
        let slice = usize::try_from(IMAP_CHANGES_BYTES / of_a_message);
        let slice = slice.unwrap_or(1).clamp(1, MAIL_OP_MESSAGES_MAX);
        let change = FlagChange {
            action,
            keywords: flags.keywords,
            deleted: flags.deleted,
        };
        let (mut has_changed, mut has_gone) = (false, false);
        let mut places = places.peekable();
        while places.peek().is_some() {
            self.go_on_with_a_slice()?;
            let uids = self.next_uids(&mut places, slice);
            if uids.is_empty() {
                return Ok(Answer::Borrowed(WAS_DELETED));
            }
            let memory = of_a_message * uids.len() as u64;
            let memory = self.server.changes.take(memory).await;
            let op = MailboxOp::change_flags(mailbox, uids.clone(), change.clone());
            let committed = match self.commit(account, [op]).await? {
                Ok(committed) => committed,
                Err(refusal) => return Ok(refusal.answer()),
            };
            let done = match committed.op::<MailboxFamily>(0) {
                Some(MailboxOp::ChangeFlags(op)) => op.outcome(),
                _ => None,
            };
            let modseq = committed.seq(0);
            drop((committed, memory));
            let done = done.unwrap_or_default();
            has_changed |= done.passed_over < uids.len();
            has_gone |= done.passed_over > 0;
            if let Selected::Open(view) = &mut self.visit.session.selected {
                if !silent {
                    view.owed = uids;
                } else if done.follows <= view.changed.modseq() {
                    view.hushed = modseq.map(|modseq| modseq.get());
                }
            }
            self.tell_own_change(account, mailbox).await?;
        }
        // Whoever wants no answer is not told of those that are gone, unless
        // none is left (RFC 2180, section 4.2).
        Ok(if has_gone && !by_uid && !(silent && has_changed) {
            SOME_ARE_GONE
        } else {
            DONE
        })
    }

    /// Tells what changed after a slice of a `STORE`, then the flags of the
    /// messages that had them already.
    async fn tell_own_change(
        &mut self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<(), Halt> {
        let refreshed = self.refresh_or_warn(Removals::Withheld).await;
        let mut owed = match &mut self.visit.session.selected {
            Selected::Open(view) => {
                view.hushed = None;
                std::mem::take(&mut view.owed)
            }
            Selected::Nothing | Selected::Gone => Vec::new(),
        };
        refreshed?;
        while !owed.is_empty() {
            let read = self
                .server
                .store
                .message_rows(account, mailbox, owed.clone());
            let read = read.await?;
            owed.drain(..read.looked_at.clamp(1, owed.len()));
            if let Selected::Open(view) = &mut self.visit.session.selected
                && view.learn_keywords(read.rows.iter().map(|row| &row.flags))
            {
                // Somebody added one since the changes were read.
                response::flags(&mut self.output, view);
            }
            for row in &read.rows {
                let Selected::Open(view) = &self.visit.session.selected else {
                    return Ok(());
                };
                if let Some(number) = view.number_of(row.flags.uid) {
                    response::changed_flags(&mut self.output, number, &row.flags);
                }
                self.send_full().await?;
            }
        }
        Ok(())
    }

    pub(super) async fn transfer(
        &mut self,
        account: AccountId,
        transfer: Transfer,
    ) -> Result<Answer, Halt> {
        let Transfer {
            set,
            by_uid,
            moves,
            name,
        } = transfer;
        let Chosen {
            mailbox,
            read_only,
            places,
        } = match self.choose(account, set, by_uid).await? {
            Ok(chosen) => chosen,
            Err(answer) => return Ok(answer),
        };
        if moves && read_only {
            return Ok(READ_ONLY);
        }
        let count = places.len();
        let Some(target) = self.find(account, &name).await? else {
            return Ok(TRY_CREATE);
        };
        if !moves && count > IMAP_COPY_MESSAGES_MAX {
            return Ok(Answer::Borrowed(
                "NO [LIMIT] Too many messages to copy at once",
            ));
        }
        let slice = if moves { MAIL_OP_MESSAGES_MAX } else { count };
        if !self.reserve_answer(slice.min(count)).await? {
            return Ok(Answer::Borrowed(
                "NO [LIMIT] Too many long commands at once; try again later",
            ));
        }
        let (mut places, mut left) = (places, count);
        let mut has_some = false;
        while left > 0 {
            self.go_on_with_a_slice()?;
            let now = left.min(slice);
            left -= now;
            let memory = IMAP_CHANGE_MESSAGE_BYTES * now as u64;
            let memory = self.server.changes.take(memory).await;
            let uids = self.next_uids(&mut places, now);
            let ops = uids.chunks(MAIL_OP_MESSAGES_MAX).map(|uids| {
                if moves {
                    MailboxOp::move_messages(mailbox, target.id, uids.to_vec())
                } else {
                    MailboxOp::copy_messages(mailbox, target.id, uids.to_vec())
                }
            });
            let committed = match self.commit(account, ops).await? {
                Ok(committed) => committed,
                Err(refusal) => return self.not_transferred(account, &name, refusal).await,
            };
            let mut copied = Vec::with_capacity(now);
            for index in 0..committed.len() {
                if let Some(MailboxOp::CopyMessages(op) | MailboxOp::MoveMessages(op)) =
                    committed.op::<MailboxFamily>(index)
                {
                    copied.extend(op.uids());
                }
            }
            drop(committed);
            if copied.is_empty() {
                continue;
            }
            has_some = true;
            let code = response::copy_uid(target.uid_validity, &copied);
            drop((copied, memory));
            if !moves {
                // Its places are those of the answer now.
                self.long_answer = self.long_command.take();
                return Ok(format!("OK [{code}] Copied").into());
            }
            line(&mut self.output, &format!("* OK [{code}] Moved"));
            drop(code);
            self.send().await?;
        }
        // The codes tell which were there still, if some were.
        Ok(if has_some || by_uid || count == 0 {
            DONE
        } else {
            SOME_ARE_GONE
        })
    }

    /// Takes the room of the answer about `count` messages when it is more
    /// than a session has. Says whether there was some in time.
    async fn reserve_answer(&mut self, count: usize) -> Result<bool, Halt> {
        let bytes = count * COPIED_TEXT_BYTES;
        if bytes <= WRITE_BUFFER {
            return Ok(true);
        }
        let places = u32::try_from(bytes.div_ceil(IMAP_COMMAND_MAX_BYTES)).unwrap_or(u32::MAX);
        // That of the command, which is read: whoever holds one waits for no
        // other.
        self.long_command = None;
        let Some(places) = self.long_places(places) else {
            return Ok(false);
        };
        let places = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Err(Halt::Stopping),
            () = self.visit.access.over() => return Err(Halt::SignedOut),
            places = timeout(IMAP_APPEND_PATIENCE, places) => places,
        };
        self.long_command = places.ok().and_then(Result::ok);
        Ok(self.long_command.is_some())
    }

    /// Why nothing was copied or moved to the Mailbox `name`. The op does not
    /// say which of the two is gone.
    async fn not_transferred(
        &mut self,
        account: AccountId,
        name: &[u8],
        refusal: MailboxRefusal,
    ) -> Result<Answer, Halt> {
        if refusal.code != GONE {
            return Ok(refusal.answer());
        }
        Ok(match self.find(account, name).await? {
            Some(_) => Answer::Borrowed(WAS_DELETED),
            None => TRY_CREATE,
        })
    }

    /// `EXPUNGE`, or `UID EXPUNGE` of the messages `only`.
    pub(super) async fn expunge(
        &mut self,
        account: AccountId,
        only: Option<NumberSet>,
    ) -> Result<Answer, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            self.visit.session.selected = Selected::Nothing;
            return Ok(Answer::Borrowed(WAS_DELETED));
        };
        if view.read_only {
            return Ok(READ_ONLY);
        }
        let mailbox = view.mailbox;
        let only = match only {
            Some(set) => {
                let last = last_uid(&self.server.store, account, view, &set).await?;
                Some(set.numbers(last))
            }
            None => None,
        };
        let refused = self.remove_marked(account, mailbox, only).await?;
        Ok(refused.map_or(DONE, MailboxRefusal::answer))
    }

    /// What `CLOSE` removes, without a word: nothing after `EXAMINE`. The
    /// Mailbox is closed whatever comes of it, and `CLOSE` has no answer for a
    /// failure (RFC 9051, section 6.4.1): what stays is told before it.
    pub(super) async fn expunge_unseen(&mut self, account: AccountId) -> Result<(), Halt> {
        let mailbox = match &self.visit.session.selected {
            Selected::Open(view) if !view.read_only => view.mailbox,
            _ => return Ok(()),
        };
        let why = match self.remove_marked(account, mailbox, None).await {
            Ok(None) => return Ok(()),
            Ok(Some(refusal)) => refusal.answer(),
            Err(Halt::Unavailable(error)) => {
                self.report(&error);
                UNAVAILABLE
            }
            Err(halt) => return Err(halt),
        };
        line(&mut self.output, &format!("* {why}"));
        Ok(())
    }

    /// Removes the messages marked `\Deleted`, those of `only` when there is
    /// one, and says why it stopped if it was refused. Every op but the last
    /// has as many as it may: the store takes one with fewer for a whole
    /// removal, and a draft in it for one that a save replaced (AD-7).
    async fn remove_marked(
        &mut self,
        account: AccountId,
        mailbox: MailboxId,
        only: Option<Numbers>,
    ) -> Result<Option<MailboxRefusal>, Halt> {
        let (mut after, mut has_more, mut waiting) = (0, true, Vec::new());
        loop {
            self.go_on_with_a_slice()?;
            if has_more && waiting.len() < MAIL_OP_MESSAGES_MAX {
                let found = self.server.store.marked_uids(account, mailbox, after);
                let found = found.await?;
                has_more = found.has_more;
                after = found.rows.last().copied().unwrap_or(after);
                let is_named = |uid: &u32| only.as_ref().is_none_or(|only| only.has(*uid));
                waiting.extend(found.rows.into_iter().filter(is_named));
                continue;
            }
            if waiting.is_empty() {
                return Ok(None);
            }
            let later = waiting.split_off(waiting.len().min(MAIL_OP_MESSAGES_MAX));
            let slice = std::mem::replace(&mut waiting, later);
            if let Err(refusal) = self.commit_removal(account, mailbox, slice).await? {
                // That the Mailbox is gone is told next.
                return Ok(Some(refusal).filter(|refusal| refusal.code != GONE));
            }
        }
    }

    /// The one batch that removes messages a client expunges: what else goes
    /// with them goes in it.
    async fn commit_removal(
        &mut self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<u32>,
    ) -> Result<Result<(), MailboxRefusal>, Halt> {
        let memory = IMAP_CHANGE_MESSAGE_BYTES * uids.len() as u64;
        let _memory = self.server.changes.take(memory).await;
        let op = MailboxOp::expunge(mailbox, uids);
        Ok(self.commit(account, [op]).await?.map(|_| ()))
    }
}

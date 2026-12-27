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
    IMAP_ANSWER_RANGES_MAX, IMAP_APPEND_PATIENCE, IMAP_CHANGE_KEYWORD_BYTES,
    IMAP_CHANGE_MESSAGE_BYTES, IMAP_CHANGES_BYTES, IMAP_COMMAND_MAX_BYTES, IMAP_COPY_MESSAGES_MAX,
    IMAP_SET_RANGES_MAX, MAIL_OP_MESSAGES_MAX, MESSAGE_KEYWORDS_MAX, MESSAGE_KEYWORDS_MAX_BYTES,
};

use super::mail::{
    Answer, Chosen, DONE, GONE, Halt, MailboxRefusal, Removals, SOME_ARE_GONE, UNAVAILABLE,
    WAS_DELETED, last_uid,
};
use super::*;
use crate::message_change::{Flags, StoreFlags, Transfer};
use crate::number_set::{NumberSet, Numbers};
use crate::response::{self, Changed};
use crate::resync::Awareness;

const READ_ONLY: Answer = Answer::Borrowed("NO [READ-ONLY] The Mailbox was opened with EXAMINE");
pub(super) const TRY_CREATE: Answer =
    Answer::Borrowed("NO [TRYCREATE] There is no such Mailbox; create it first");

/// The most a message takes in `COPYUID`: its two UIDs, each with a comma.
const COPIED_TEXT_BYTES: usize = 2 * "4294967295,".len();

/// The most a range takes in a set of messages.
const RANGE_TEXT_BYTES: usize = "4294967295:4294967295,".len();

/// Numbers that go up, as ranges.
#[derive(Default)]
struct Ranges(Vec<(u32, u32)>);

impl Ranges {
    fn add(&mut self, number: u32) {
        match self.0.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(number) => *last = number,
            _ => self.0.push((number, number)),
        }
    }
}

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
            unchanged_since,
            flags,
        } = change;
        let names_saved = set.names_saved();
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
        if names_saved && unchanged_since.is_some() {
            // `MODIFIED` may have to name them all, and the command that is so
            // short holds no room for that.
            let ranges = places.ranges().count();
            if ranges > IMAP_SET_RANGES_MAX {
                return Ok(Answer::Borrowed(
                    "NO [LIMIT] The command asks for too much at once",
                ));
            }
            if !self.reserve(ranges * RANGE_TEXT_BYTES).await? {
                return Ok(Answer::Borrowed(
                    "NO [LIMIT] Too many long commands at once; try again later",
                ));
            }
        }
        if silent {
            // What others changed is told before the change it would be one
            // with.
            self.refresh_or_warn(Removals::Withheld).await?;
        }
        let of_a_message = memory_of_a_change(action, &flags);
        let slice = usize::try_from(IMAP_CHANGES_BYTES / of_a_message);
        let most = match unchanged_since {
            Some(_) => IMAP_ANSWER_RANGES_MAX,
            None => MAIL_OP_MESSAGES_MAX,
        };
        let slice = slice.unwrap_or(1).clamp(1, most);
        let change = FlagChange {
            action,
            keywords: flags.keywords,
            deleted: flags.deleted,
        };
        let (mut has_changed, mut has_gone) = (false, false);
        let mut modified = Ranges::default();
        let mut places = places;
        while !places.is_empty() && modified.0.len() < IMAP_ANSWER_RANGES_MAX {
            self.go_on_with_a_slice()?;
            let uids = self.next_uids(&mut places, slice);
            if uids.is_empty() {
                return Ok(Answer::Borrowed(WAS_DELETED));
            }
            let memory = of_a_message * uids.len() as u64;
            let memory = self.server.changes.take(memory).await;
            let (named, asked) = (uids.clone(), change.clone());
            let op = match unchanged_since {
                Some(modseq) => {
                    MailboxOp::change_flags_unchanged_since(mailbox, named, asked, modseq)
                }
                None => MailboxOp::change_flags(mailbox, named, asked),
            };
            let committed = match self.commit(account, [op]).await? {
                Ok(committed) => committed,
                Err(refusal) => return Ok(refusal.answer()),
            };
            let (done, kept) = match committed.op::<MailboxFamily>(0) {
                Some(MailboxOp::ChangeFlags(op)) => (op.outcome(), op.modified().to_vec()),
                _ => (None, Vec::new()),
            };
            let modseq = committed.seq(0);
            drop((committed, memory));
            let done = done.unwrap_or_default();
            has_changed |= done.passed_over < uids.len();
            has_gone |= done.passed_over > 0;
            if let Selected::Open(view) = &mut self.visit.session.selected {
                for uid in &kept {
                    if by_uid {
                        modified.add(*uid);
                    } else if let Some(number) = view.number_of(*uid) {
                        modified.add(number.get());
                    }
                }
                if silent && done.follows <= view.changed.modseq() {
                    view.hushed = modseq.map(|modseq| modseq.get());
                }
                if !silent || unchanged_since.is_some() {
                    // Whoever sets a condition waits for the MODSEQs (RFC 7162,
                    // section 3.1.3).
                    view.owed = uids;
                }
            }
            // One that left since the change is as one that left before it: an
            // `OK` would have the client wait for its flags.
            has_gone |= self
                .tell_own_change(account, mailbox, silent, &kept)
                .await?;
        }
        let answer = |rest: &mut dyn Iterator<Item = (u32, u32)>| -> Answer {
            let mut set = String::new();
            response::number_set(&mut set, modified.0.iter().copied().chain(rest));
            let why = "Some of the messages were not changed";
            if has_gone && !by_uid {
                format!("NO [MODIFIED {set}] {why}, or have been deleted").into()
            } else {
                format!("OK [MODIFIED {set}] {why}").into()
            }
        };
        if !places.is_empty() {
            // Too many to name each one: the client asks again for the rest,
            // which nobody looked at, as for those that did change.
            let Selected::Open(view) = &self.visit.session.selected else {
                return Ok(Answer::Borrowed(WAS_DELETED));
            };
            let mut rest = places.into_ranges().map(|(first, last)| {
                let named = |place| match view.uids().get(place) {
                    Some(uid) if by_uid => *uid,
                    // A Mailbox has fewer messages than there are UIDs.
                    _ => place as u32 + 1,
                };
                (named(first), named(last))
            });
            let answer = answer(&mut rest);
            // It takes the places of the command, which is as long, or those
            // taken for `$`.
            self.long_answer = self.long_command.take();
            return Ok(answer);
        }
        if !modified.0.is_empty() {
            return Ok(answer(&mut std::iter::empty()));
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
    /// messages that had them already. The client of a `silent` one is told
    /// the MODSEQs alone, but for the messages the condition `kept`. Says
    /// whether some of the messages left before their flags were read.
    async fn tell_own_change(
        &mut self,
        account: AccountId,
        mailbox: MailboxId,
        silent: bool,
        kept: &[u32],
    ) -> Result<bool, Halt> {
        let refreshed = self.refresh_or_warn(Removals::Withheld).await;
        let mut owed = match &mut self.visit.session.selected {
            Selected::Open(view) => {
                view.hushed = None;
                std::mem::take(&mut view.owed)
            }
            Selected::Nothing | Selected::Gone => Vec::new(),
        };
        refreshed?;
        let mut has_gone = false;
        while !owed.is_empty() {
            let read = self
                .server
                .store
                .message_rows(account, mailbox, owed.clone());
            let read = read.await?;
            has_gone |= read.rows.len() < read.looked_at;
            owed.drain(..read.looked_at.clamp(1, owed.len()));
            if let Selected::Open(view) = &mut self.visit.session.selected
                && view.learn_keywords(read.rows.iter().map(|row| &row.flags))
            {
                // Somebody added one since the changes were read.
                response::flags(&mut self.output, view);
            }
            let is_aware = self.visit.session.awareness > Awareness::None;
            for row in &read.rows {
                let Selected::Open(view) = &mut self.visit.session.selected else {
                    return Ok(has_gone);
                };
                let flags = &row.flags;
                let knows_flags = silent
                    && flags.modseq <= view.changed.modseq()
                    && kept.binary_search(&flags.uid).is_err();
                let told = match (is_aware, knows_flags) {
                    (false, _) => Changed::Flags,
                    (true, false) => Changed::FlagsAndModSeq,
                    (true, true) => Changed::ModSeq,
                };
                if let Some(number) = view.number_of(flags.uid) {
                    response::changed(&mut self.output, number, flags, told);
                    if is_aware {
                        view.gave_modseq(flags.modseq);
                    }
                }
                self.send_full().await?;
            }
        }
        Ok(has_gone)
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
        if !self.reserve(slice.min(count) * COPIED_TEXT_BYTES).await? {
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

    /// Takes the room of `bytes` when it is more than a session has, for an
    /// answer or for what a command names. Says whether there was some in time.
    pub(super) async fn reserve(&mut self, bytes: usize) -> Result<bool, Halt> {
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
                let last = last_uid(&self.server.store, account, view, set.has_star()).await?;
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
                let view = match &self.visit.session.selected {
                    Selected::Open(view) => Some(view),
                    Selected::Nothing | Selected::Gone => None,
                };
                let is_saved = |uid| view.is_some_and(|view| view.is_saved(uid));
                let is_named = |uid: &u32| {
                    let only = only.as_ref();
                    only.is_none_or(|only| only.has(*uid, is_saved))
                };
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

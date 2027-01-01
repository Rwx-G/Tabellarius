//! Carries out the commands on Mailboxes, and keeps the selected one up to
//! date between them.
//!
//! The store is read in slices and the client written to between two reads:
//! nobody waits for a connection to the database that a slow client holds.

use std::borrow::Cow;

use imap_types::status::StatusDataItemName;
use tabellarius_search::{carry, is_carrier};
use tabellarius_store::{
    Batch, ChangePosition, Committed, DatabaseName, Departed, Mailbox, MailboxError, MailboxFamily,
    MailboxKey, MailboxName, MailboxOp, Rounds, Selecting, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::{
    IMAP_ANSWER_RANGES_MAX, IMAP_CHANGE_MESSAGE_BYTES, IMAP_REMOVALS_HELD_MAX,
    MAIL_OP_MESSAGES_MAX, MAIL_PAGE_MESSAGES_MAX,
};

use super::*;
use crate::mail_command::{MailCommand, UsedFor};
use crate::name::{DELIMITER, NameForm, shown, special_use_of_name};
use crate::number_set::{NumberSet, Places};
use crate::response::{self, Changed};
use crate::resync::{Awareness, Parameters};
use crate::scanner::Scanner;
use crate::server::Fault;
use crate::session::Selected;
use crate::view::{View, ViewRoom};

/// How often the deletion of a Mailbox starts again because so much mail came
/// to it meanwhile.
const DELETION_ATTEMPTS: usize = 3;

/// What a command ends with, after its tag.
pub(super) type Answer = Cow<'static, str>;

pub(super) const DONE: Answer = Cow::Borrowed("OK Done");
/// After a command that names messages by their numbers (RFC 5530).
pub(super) const SOME_ARE_GONE: Answer =
    Cow::Borrowed("NO [EXPUNGEISSUED] Some of the messages have been deleted");
pub(super) const UNAVAILABLE: Answer = Cow::Borrowed("NO [UNAVAILABLE] Try again later");
const NONEXISTENT: Answer = Cow::Borrowed("NO [NONEXISTENT] There is no such Mailbox");
pub(super) const WAS_DELETED: &str = "NO [NONEXISTENT] The selected Mailbox was deleted";
const NO_ROOM: Answer = Cow::Borrowed(
    "NO [LIMIT] Too many messages in the Mailboxes that are open; close one, here or on another device",
);

/// Why a command stops before its answer.
pub(super) enum Halt {
    /// The store could not do its part. The session goes on.
    Unavailable(StoreError),
    /// The stream failed.
    Failed(io::Error),
    /// The peer does not read what it asked for.
    Late,
    /// What the peer signed in with was taken back.
    SignedOut,
    /// The server stops.
    Stopping,
    /// The client has a part of an answer whose rest cannot be read. Why was
    /// reported.
    Broken,
}

impl From<StoreError> for Halt {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// Carries out `command` and answers it. Says how the session ended if it
    /// did.
    pub(super) async fn work(
        &mut self,
        tag: &str,
        command: MailCommand,
        removals: Removals,
    ) -> io::Result<Option<Ended>> {
        let cut = self.visit.stop.cut.clone();
        // Boxed, so that a session that waits has no room for it.
        let worked = tokio::select! {
            biased;
            () = cut.cancelled() => return Ok(Some(self.say_goodbye())),
            worked = Box::pin(self.carry_out(tag, command, removals)) => worked,
        };
        Ok(match self.answer_to(worked)? {
            Ok(answer) => {
                self.visit.session.settle(&mut self.output);
                self.visit.session.finish(tag, &answer, &mut self.output);
                None
            }
            Err(ended) => Some(ended),
        })
    }

    /// What a command is answered after `worked`, or how the session ended.
    pub(super) fn answer_to(
        &mut self,
        worked: Result<Answer, Halt>,
    ) -> io::Result<Result<Answer, Ended>> {
        Ok(match worked {
            Ok(answer) => Ok(answer),
            Err(Halt::Unavailable(error)) => {
                self.report(&error);
                Ok(UNAVAILABLE)
            }
            Err(Halt::Failed(error)) => return Err(error),
            Err(Halt::Late) => Err(self.close_late()),
            Err(Halt::SignedOut) => Err(self.sign_out()),
            Err(Halt::Stopping) => Err(self.say_goodbye()),
            Err(Halt::Broken) => Err(Ended::ByServer),
        })
    }

    /// Tells the changes of the selected Mailbox before the last line of the
    /// answer that starts at `start` of what waits to be sent: what comes
    /// before it may say how they are told.
    pub(super) async fn keep_up(
        &mut self,
        start: usize,
        removals: Removals,
    ) -> io::Result<Option<Ended>> {
        let answer = self.output.get(start..).unwrap_or_default();
        let lines = answer.strip_suffix(b"\r\n").unwrap_or(answer);
        let last = lines.iter().rposition(|byte| *byte == b'\n');
        let at = start + last.map_or(0, |end| end + 1);
        let answer = self.output.split_off(at.min(self.output.len()));
        let cut = self.visit.stop.cut.clone();
        let refreshed = tokio::select! {
            biased;
            () = cut.cancelled() => Ok(()),
            refreshed = Box::pin(self.refresh_or_warn(removals)) => refreshed,
        };
        self.visit.session.settle(&mut self.output);
        self.output.extend(answer);
        match refreshed {
            // The session looks at the end of the sign-in and at the stop
            // next.
            Ok(()) | Err(Halt::SignedOut | Halt::Stopping) => Ok(None),
            Err(Halt::Unavailable(error)) => {
                self.report(&error);
                Ok(None)
            }
            Err(Halt::Failed(error)) => Err(error),
            Err(Halt::Late) => Ok(Some(self.close_late())),
            Err(Halt::Broken) => Ok(Some(Ended::ByServer)),
        }
    }

    pub(super) fn report<E: std::error::Error>(&self, error: &E)
    where
        for<'e> Fault: From<&'e E>,
    {
        self.server.site.count(Event::MailUnavailable);
        if self.server.faults.is_to_log(error.into()) {
            let causes = causes(error);
            tracing::error!(
                "the mail of an account cannot be read or changed: {causes}; for a while, the metric of the events of IMAP alone counts the next ones"
            );
        }
    }

    async fn carry_out(
        &mut self,
        tag: &str,
        command: MailCommand,
        removals: Removals,
    ) -> Result<Answer, Halt> {
        let Some(account) = self.visit.session.account() else {
            // The session lets nobody else through.
            return Ok(Cow::Borrowed("NO Sign in first"));
        };
        let is_expunge = matches!(command, MailCommand::Expunge { .. });
        let answer = match command {
            MailCommand::Check => return self.check().await,
            MailCommand::Fetch(fetch) => self.fetch(account, fetch).await?,
            MailCommand::Search(search) => {
                let answer = self.search(tag, account, search).await?;
                // The client is told the rest with nothing held.
                self.long_command = None;
                answer
            }
            MailCommand::Arrange(arrange) => self.arrange(account, arrange).await?,
            MailCommand::Store(change) => self.store_flags(account, change).await?,
            MailCommand::Transfer(transfer) => self.transfer(account, transfer).await?,
            MailCommand::Expunge { only } => self.expunge(account, only).await?,
            MailCommand::TooMuch => {
                Cow::Borrowed("NO [LIMIT] The command asks for too much at once")
            }
            MailCommand::Quota { root } => self.quota(account, &root).await?,
            MailCommand::QuotaRoot { name } => self.quota_root(account, &name).await?,
            MailCommand::SetQuota => Cow::Borrowed("NO [NOPERM] The administrator sets the quotas"),
            MailCommand::Close { expunges } => {
                if expunges {
                    self.expunge_unseen(account).await?;
                }
                self.visit.session.selected = Selected::Nothing;
                return Ok(DONE);
            }
            MailCommand::Select {
                name,
                read_only,
                parameters,
            } => {
                return self.select(account, &name, read_only, parameters).await;
            }
            MailCommand::Create { name, used_for } => {
                self.create(account, &name, &used_for).await?
            }
            MailCommand::Delete { name } => self.delete(account, &name).await?,
            MailCommand::Rename { from, to } => self.rename(account, &from, &to).await?,
            MailCommand::Subscribe { name, subscribed } => {
                self.subscribe(account, &name, subscribed).await?
            }
            MailCommand::Status { name, items } => self.status(account, &name, &items).await?,
            MailCommand::List(list) => self.list(account, list).await?,
            MailCommand::Lsub { reference, pattern } => {
                self.lsub(account, reference, pattern).await?
            }
        };
        self.catch_up(removals).await?;
        let session = &mut self.visit.session;
        if is_expunge
            && answer == DONE
            && session.awareness > Awareness::None
            && let Selected::Open(view) = &mut session.selected
        {
            // There, and not before (RFC 7162, sections 3.2.8 and 3.2.9).
            let told = view.told_modseq();
            view.believed = Some(told);
            return Ok(format!("OK [HIGHESTMODSEQ {told}] Done").into());
        }
        Ok(answer)
    }

    /// Tells what changed before the answer to a command that was done: its
    /// client is told that, whatever ends the session next.
    pub(super) async fn catch_up(&mut self, removals: Removals) -> Result<(), Halt> {
        match self.refresh_or_warn(removals).await {
            Err(Halt::Unavailable(error)) => {
                self.report(&error);
                Ok(())
            }
            Err(Halt::SignedOut) => Ok(()),
            refreshed => refreshed,
        }
    }

    /// Whether a command of several slices goes on with the next one. What was
    /// committed stays.
    pub(super) fn go_on_with_a_slice(&mut self) -> Result<(), Halt> {
        if self.visit.stop.goodbye.is_cancelled() {
            return Err(Halt::Stopping);
        }
        self.go_on()
    }

    /// The messages `set` names in the selected Mailbox, or the answer when it
    /// names none there can be.
    pub(super) async fn choose(
        &mut self,
        account: AccountId,
        set: NumberSet,
        by_uid: bool,
    ) -> Result<Result<Chosen, Answer>, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            self.visit.session.selected = Selected::Nothing;
            return Ok(Err(Cow::Borrowed(WAS_DELETED)));
        };
        let places = if by_uid {
            let last = last_uid(&self.server.store, account, view, set.has_star()).await?;
            set.places_by_uid(view.uids(), last, view.saved.marks())
        } else {
            match set.places_by_number(view.uids(), view.saved.marks()) {
                Some(places) => places,
                None => return Ok(Err(Cow::Borrowed("BAD There is no such message"))),
            }
        };
        Ok(Ok(Chosen {
            mailbox: view.mailbox,
            read_only: view.read_only,
            places,
        }))
    }

    /// Stops a command between two of its answers once the sign-in is over.
    /// What the store commits is never left for that: only the cut does it.
    pub(super) fn go_on(&mut self) -> Result<(), Halt> {
        if self.visit.access.is_over() {
            return Err(Halt::SignedOut);
        }
        Ok(())
    }

    /// Sends the answers so far once they fill a write. The peer has the time
    /// of a command for them, whatever the store took before.
    pub(super) async fn send_full(&mut self) -> Result<(), Halt> {
        self.go_on()?;
        if self.output.len() < WRITE_BUFFER {
            return Ok(());
        }
        self.send().await
    }

    /// Sends the answers so far, however few.
    pub(super) async fn send(&mut self) -> Result<(), Halt> {
        self.go_on()?;
        self.visit.deadline.set(sleep(IMAP_COMMAND_TIMEOUT));
        match self.flush().await {
            Ok(Flushed::InTime) => Ok(()),
            Ok(Flushed::Late) => Err(Halt::Late),
            Err(error) => Err(Halt::Failed(error)),
        }
    }

    pub(super) fn form(&self) -> NameForm {
        self.visit.session.form
    }

    /// The Mailbox a client names, which has to exist: a name no Mailbox can
    /// have is that of none.
    fn existing(&self, name: &[u8]) -> Option<MailboxName> {
        MailboxName::parse(&self.form().read(name)?).ok()
    }

    /// The name a client gives to a Mailbox, or why it cannot have it.
    fn given(&self, name: &[u8]) -> Result<MailboxName, Answer> {
        let Some(name) = self.form().read(name) else {
            return Err(Cow::Borrowed(match self.form() {
                NameForm::ModifiedUtf7 => "NO [CANNOT] The name is not in modified UTF-7",
                NameForm::Utf8 => "NO [CANNOT] The name is not in UTF-8",
            }));
        };
        MailboxName::parse(&name).map_err(|error| format!("NO [CANNOT] {error}").into())
    }

    pub(super) async fn find(
        &mut self,
        account: AccountId,
        name: &[u8],
    ) -> Result<Option<Mailbox>, Halt> {
        let Some(name) = self.existing(name) else {
            return Ok(None);
        };
        let key = MailboxKey::Name(name);
        Ok(self.server.store.mailbox(account, key).await?)
    }

    /// The User, and the client as it named itself.
    pub(super) fn actor(&self, account: AccountId) -> Actor {
        let actor = Actor::new(Principal::Account(account));
        match &self.visit.session.client.name {
            Some(client) => actor.with_client(client.as_str()),
            None => actor,
        }
    }

    /// Commits `ops` together, as the User. Gives why they were refused when
    /// that is something to tell the client.
    pub(super) async fn commit(
        &mut self,
        account: AccountId,
        ops: impl IntoIterator<Item = MailboxOp>,
    ) -> Result<Result<Committed, MailboxRefusal>, Halt> {
        let actor = self.actor(account);
        let store = &self.server.store;
        let now = store.wall_time_unix_ms()?;
        let mut batch = Batch::new(actor, Origin::User, now);
        let mut changes_index = false;
        for op in ops {
            changes_index |= is_carrier(&op);
            batch.push::<MailboxFamily>(op);
        }
        if changes_index {
            // The words of the messages that are destroyed go with them.
            carry(&mut batch, now, Vec::new());
        }
        let error = match store.submit(DatabaseName::Account(account), batch).await {
            Ok(committed) => return Ok(Ok(committed)),
            Err(error) => error,
        };
        match error.mailbox_refusal().and_then(refusal) {
            Some(refusal) => Ok(Err(refusal)),
            None => Err(error.into()),
        }
    }

    async fn commit_one(&mut self, account: AccountId, op: MailboxOp) -> Result<Answer, Halt> {
        Ok(match self.commit(account, [op]).await? {
            Ok(_) => DONE,
            Err(refusal) => refusal.answer(),
        })
    }

    /// `NOOP` and `CHECK` with a Mailbox selected.
    async fn check(&mut self) -> Result<Answer, Halt> {
        self.refresh(Removals::Told).await?;
        if !matches!(self.visit.session.selected, Selected::Gone) {
            return Ok(DONE);
        }
        self.visit.session.selected = Selected::Nothing;
        Ok(Cow::Borrowed(WAS_DELETED))
    }

    async fn select(
        &mut self,
        account: AccountId,
        name: &[u8],
        read_only: bool,
        parameters: Parameters,
    ) -> Result<Answer, Halt> {
        // Whatever comes of it, and its room is free for the next one.
        let session = &mut self.visit.session;
        let previous = std::mem::replace(&mut session.selected, Selected::Nothing);
        if !matches!(previous, Selected::Nothing) {
            // What comes next is not of it (RFC 7162, section 3.2.11).
            line(&mut self.output, "* OK [CLOSED] The one before is closed");
        }
        drop(previous);
        let supplied = self.supplied(name);
        let (Some(name), Some(shares)) = (self.existing(name), self.shares()) else {
            return Ok(NONEXISTENT);
        };
        let reserve = move |messages| ViewRoom::reserve(&shares, messages);
        let store = &self.server.store;
        let opened = match store.open_mailbox(account, name, reserve).await? {
            Selecting::Opened(opened) => opened,
            Selecting::NotFound => return Ok(NONEXISTENT),
            Selecting::NoRoom => {
                self.server.site.count(Event::TooManySelected);
                return Ok(NO_ROOM);
            }
        };
        let (uid_validity, uid_next) = (opened.mailbox.uid_validity, opened.mailbox.uid_next);
        let highest_modseq = opened.mailbox.highest_modseq;
        let first_unseen = opened.first_unseen;
        let mut view = View::new(opened, read_only);
        let is_rev2 = self.visit.session.is_rev2;
        if let Some(supplied) = supplied {
            // Read after the messages: it may have been renamed in between.
            let key = MailboxKey::Id(view.mailbox);
            let Some(row) = self.server.store.listed_mailbox(account, key).await? else {
                return Ok(NONEXISTENT);
            };
            self.tell_listed(&row, &supplied);
        }
        let output = &mut self.output;
        response::flags(output, &view);
        response::exists(output, view.count());
        if !is_rev2 {
            // RFC 9051 has neither any more (appendix E).
            response::none_recent(output);
            if let Some(place) = first_unseen {
                line(output, &format!("* OK [UNSEEN {}] Not read yet", place + 1));
            }
        }
        line(output, &format!("* OK [UIDVALIDITY {uid_validity}] Valid"));
        line(output, &format!("* OK [UIDNEXT {uid_next}] Expected"));
        if let Some(resync) = parameters.qresync
            && resync.uid_validity == uid_validity
        {
            self.resynchronize(account, &mut view, resync).await?;
        }
        // Last: whoever has it was told all of it.
        response::highest_modseq(&mut self.output, highest_modseq);
        view.believed = Some(highest_modseq);
        self.visit.session.selected = Selected::Open(Box::new(view));
        Ok(Cow::Borrowed(if read_only {
            "OK [READ-ONLY] Selected"
        } else {
            "OK [READ-WRITE] Selected"
        }))
    }

    /// What the UIDs a session holds are counted in.
    fn shares(&self) -> Option<[Arc<Semaphore>; 2]> {
        let place = self.visit.session.place.as_ref()?;
        Some([
            Arc::clone(&place.selected_messages),
            Arc::clone(&self.server.selected_messages),
        ])
    }

    async fn create(
        &mut self,
        account: AccountId,
        name: &[u8],
        used_for: &UsedFor,
    ) -> Result<Answer, Halt> {
        // One at the end says that others will be below (RFC 3501, section
        // 6.3.3), which any Mailbox may have.
        let name = name.strip_suffix(&[DELIMITER as u8]).unwrap_or(name);
        let supplied = self.denormalized(name);
        let name = match self.given(name) {
            Ok(name) => name,
            Err(answer) => return Ok(answer),
        };
        let is_served = match used_for {
            UsedFor::Anything => true,
            UsedFor::One(wanted) => special_use_of_name(&name)
                .is_some_and(|attribute| attribute.eq_ignore_ascii_case(wanted)),
            UsedFor::Several => false,
        };
        if !is_served {
            // Every account has the Mailboxes that have a role already.
            let answer = "NO [USEATTR] No new Mailbox can have this use";
            return Ok(Cow::Borrowed(answer));
        }
        let op = MailboxOp::create_mailbox(name.clone());
        let answer = self.commit_one(account, op).await?;
        if let Some(supplied) = supplied.filter(|_| answer == DONE) {
            let key = MailboxKey::Name(name);
            self.tell_renamed(account, key, &supplied).await;
        }
        Ok(answer)
    }

    /// The messages go before the Mailbox, an op of them at a time: others use
    /// the account in between, and the server is seen to be alive. So a
    /// deletion that is cut in the middle leaves the Mailbox with those it did
    /// not reach yet, and the client deletes it again. One that cannot be done
    /// is refused before the first message goes.
    async fn delete(&mut self, account: AccountId, name: &[u8]) -> Result<Answer, Halt> {
        let supplied = self.denormalized(name);
        let Some(found) = self.find(account, name).await? else {
            return Ok(NONEXISTENT);
        };
        if found.role.is_some() {
            // Said before its messages are gone through.
            let refused = MailboxError::MailboxHasRole;
            return Ok(refusal(&refused).map_or(NONEXISTENT, MailboxRefusal::answer));
        }
        let mut refused = NONEXISTENT;
        for _ in 0..DELETION_ATTEMPTS {
            self.go_on()?;
            let Some(shares) = self.shares() else {
                return Ok(NONEXISTENT);
            };
            let reserve = move |messages| ViewRoom::reserve(&shares, messages);
            let store = &self.server.store;
            let name = found.name.clone();
            let opened = match store.open_mailbox(account, name, reserve).await? {
                Selecting::Opened(opened) if opened.mailbox.id == found.id => opened,
                Selecting::Opened(_) | Selecting::NotFound => return Ok(NONEXISTENT),
                Selecting::NoRoom => {
                    self.server.site.count(Event::TooManySelected);
                    return Ok(NO_ROOM);
                }
            };
            // The deletion takes as many as one op may.
            let before = opened.uids.len().saturating_sub(MAIL_OP_MESSAGES_MAX);
            for uids in opened.uids[..before].chunks(MAIL_OP_MESSAGES_MAX) {
                self.go_on_with_a_slice()?;
                let memory = IMAP_CHANGE_MESSAGE_BYTES * uids.len() as u64;
                let _memory = self.server.changes.take(memory).await;
                let op = MailboxOp::remove_before_deletion(found.id, uids.to_vec());
                if let Err(refusal) = self.commit(account, [op]).await? {
                    return Ok(refusal.answer());
                }
            }
            let mut rounds = Rounds::default();
            loop {
                self.go_on_with_a_slice()?;
                let store = &self.server.store;
                let next = store.next_records_to_forget(account, found.id).await?;
                let Some(forget) = next else { break };
                rounds.begin(forget.clone())?;
                // The one that removes nothing refuses what the deletion will.
                let check = MailboxOp::remove_before_deletion(found.id, Vec::new());
                if let Err(refusal) = self.commit(account, [check, forget]).await? {
                    return Ok(refusal.answer());
                }
            }
            let memory = IMAP_CHANGE_MESSAGE_BYTES * MAIL_OP_MESSAGES_MAX as u64;
            let _memory = self.server.changes.take(memory).await;
            let op = MailboxOp::delete_mailbox(found.id);
            match self.commit(account, [op]).await? {
                Ok(_) => {
                    if let Some(supplied) = supplied {
                        self.tell_deleted(&found.name, &supplied);
                    }
                    return Ok(DONE);
                }
                Err(refusal) if refusal.is_for_new_mail => refused = refusal.answer(),
                Err(refusal) => return Ok(refusal.answer()),
            }
        }
        Ok(refused)
    }

    async fn rename(&mut self, account: AccountId, from: &[u8], to: &[u8]) -> Result<Answer, Halt> {
        let Some(found) = self.find(account, from).await? else {
            return Ok(NONEXISTENT);
        };
        let name = match self.given(to) {
            Ok(name) => name,
            Err(answer) => return Ok(answer),
        };
        let op = MailboxOp::rename_mailbox(found.id, name);
        let answer = self.commit_one(account, op).await?;
        let is_told = self.denormalized(from).is_some() || self.denormalized(to).is_some();
        if is_told
            && answer == DONE
            && let Some(supplied) = self.form().read(from)
        {
            let key = MailboxKey::Id(found.id);
            self.tell_renamed(account, key, &supplied).await;
        }
        Ok(answer)
    }

    async fn subscribe(
        &mut self,
        account: AccountId,
        name: &[u8],
        subscribed: bool,
    ) -> Result<Answer, Halt> {
        match self.find(account, name).await? {
            Some(found) if found.subscribed == subscribed => Ok(DONE),
            Some(found) => {
                let op = MailboxOp::subscribe_mailbox(found.id, subscribed);
                self.commit_one(account, op).await
            }
            None if subscribed => Ok(NONEXISTENT),
            // Clients ask for it after they deleted the Mailbox.
            None => Ok(DONE),
        }
    }

    async fn status(
        &mut self,
        account: AccountId,
        name: &[u8],
        items: &[StatusDataItemName],
    ) -> Result<Answer, Halt> {
        let Some(name) = self.existing(name) else {
            return Ok(NONEXISTENT);
        };
        let key = MailboxKey::Name(name);
        let asked = response::asked(items);
        let found = self.server.store.mailbox_status(account, key, asked);
        let Some((mut mailbox, counts)) = found.await? else {
            return Ok(NONEXISTENT);
        };
        self.go_on()?;
        self.hold_back(&mut mailbox);
        let (form, shown) = (self.form(), shown(&mailbox.name));
        response::status(&mut self.output, form, &shown, items, &mailbox, &counts);
        Ok(DONE)
    }

    /// Has `mailbox` tell no higher MODSEQ than what the client was told of it
    /// when it is selected.
    pub(super) fn hold_back(&self, mailbox: &mut Mailbox) {
        if let Selected::Open(view) = &self.visit.session.selected
            && view.mailbox == mailbox.id
        {
            mailbox.highest_modseq = mailbox.highest_modseq.min(view.told_modseq());
        }
    }

    /// `GETQUOTA`. An account with a limit has one root, whose name is empty.
    /// The others have none: a root tells one resource at least (RFC 9208,
    /// section 5.1), and there is nothing to tell of them.
    async fn quota(&mut self, account: AccountId, root: &[u8]) -> Result<Answer, Halt> {
        let limit = self.server.site.quota_bytes(account);
        let Some(limit) = limit.filter(|_| root.is_empty()) else {
            return Ok(Cow::Borrowed(
                "NO [NONEXISTENT] There is no such quota root",
            ));
        };
        let used = self.server.store.mail_usage(account).await?;
        response::quota(&mut self.output, used, limit);
        Ok(DONE)
    }

    /// `GETQUOTAROOT`: every Mailbox is under that one, if there is one.
    async fn quota_root(&mut self, account: AccountId, name: &[u8]) -> Result<Answer, Halt> {
        let Some(mailbox) = self.find(account, name).await? else {
            return Ok(NONEXISTENT);
        };
        let (form, shown) = (self.form(), shown(&mailbox.name));
        let has_root = self.server.site.quota_bytes(account).is_some();
        response::quota_root(&mut self.output, form, &shown, has_root);
        if has_root {
            return self.quota(account, b"").await;
        }
        Ok(DONE)
    }

    /// [`Self::refresh`], for a command that does not say itself that the
    /// Mailbox is gone.
    pub(super) async fn refresh_or_warn(&mut self, removals: Removals) -> Result<(), Halt> {
        let was_open = matches!(self.visit.session.selected, Selected::Open(_));
        self.refresh(removals).await?;
        if was_open && matches!(self.visit.session.selected, Selected::Gone) {
            line(&mut self.output, &format!("* {WAS_DELETED}"));
        }
        Ok(())
    }

    /// Tells what changed in the selected Mailbox since the last time.
    async fn refresh(&mut self, removals: Removals) -> Result<(), Halt> {
        let session = &mut self.visit.session;
        let (Selected::Open(view), Some(place)) = (&session.selected, &session.place) else {
            return Ok(());
        };
        let (account, id) = (place.account, view.mailbox);
        let found = self.server.store.mailbox(account, MailboxKey::Id(id));
        let Some(mailbox) = found.await? else {
            session.selected = Selected::Gone;
            return Ok(());
        };
        // Every change up to there is in what is read from now on.
        let latest = ChangePosition::after_modseq(mailbox.highest_modseq);
        // The removals first: a message that left after they were read is
        // told of the next time.
        match removals {
            Removals::Told => self.tell_removals(account, latest).await?,
            Removals::Withheld => self.look_for_removals(account, latest).await?,
        }
        self.tell_changes(account, latest).await
    }

    /// Notes up to where nothing left that the client was not told of, for one
    /// that keeps the MODSEQ of the Mailbox.
    async fn look_for_removals(
        &mut self,
        account: AccountId,
        latest: ChangePosition,
    ) -> Result<(), Halt> {
        let session = &mut self.visit.session;
        let Selected::Open(view) = &mut session.selected else {
            return Ok(());
        };
        if session.awareness == Awareness::None || view.vanished >= latest {
            return Ok(());
        }
        let store = &self.server.store;
        let departed = store.departed(account, view.mailbox, view.vanished).await?;
        let up_to = match departed {
            Departed::Recorded(page) => match page.first() {
                Some(first) => ChangePosition::after_modseq(first.modseq - 1),
                None => latest,
            },
            // Something may have left: the next command that tells of it finds
            // out.
            Departed::Unknown | Departed::Gone => return Ok(()),
        };
        view.vanished = view.vanished.max(up_to);
        Ok(())
    }

    async fn tell_removals(
        &mut self,
        account: AccountId,
        latest: ChangePosition,
    ) -> Result<(), Halt> {
        loop {
            self.go_on()?;
            let Selected::Open(view) = &mut self.visit.session.selected else {
                return Ok(());
            };
            // Those of several pages together, told in as few lines as may be.
            let (mut at, mut gone) = (view.vanished, Vec::new());
            for _ in 0..IMAP_REMOVALS_HELD_MAX / MAIL_PAGE_MESSAGES_MAX {
                if at >= latest {
                    break;
                }
                let store = &self.server.store;
                let page = match store.departed(account, view.mailbox, at).await? {
                    Departed::Recorded(page) => page,
                    Departed::Unknown => return self.tell_absent(account, latest).await,
                    Departed::Gone => return Ok(()),
                };
                if let Some(last) = page.last() {
                    at = last.into();
                }
                if page.len() < MAIL_PAGE_MESSAGES_MAX {
                    at = at.max(latest);
                }
                let known = page.iter().map(|left| left.uid);
                gone.extend(known.filter(|uid| view.has(*uid)));
            }
            view.vanished = at;
            gone.sort_unstable();
            self.tell_gone(gone).await?;
            if at >= latest {
                return Ok(());
            }
        }
    }

    /// Finds what left among the messages the client knows of when a record of
    /// it is gone: a session may be open for longer than the records are kept.
    async fn tell_absent(
        &mut self,
        account: AccountId,
        latest: ChangePosition,
    ) -> Result<(), Halt> {
        let mut looked_at = 0;
        loop {
            self.go_on()?;
            let Selected::Open(view) = &mut self.visit.session.selected else {
                return Ok(());
            };
            let known = view.next_uids(looked_at, MAIL_PAGE_MESSAGES_MAX);
            let (Some(&first), Some(&last)) = (known.first(), known.last()) else {
                view.vanished = view.vanished.max(latest);
                return Ok(());
            };
            let store = &self.server.store;
            let read = store.absent_uids(account, view.mailbox, first..=last);
            // One read tells of them all: it goes over a page of messages, and
            // those there between two the client knows of are known to it too.
            let Some(absent) = read.await? else {
                return Ok(());
            };
            let is_gone = |uid: &u32| absent.ranges.iter().any(|range| range.contains(uid));
            let gone = known.into_iter().filter(is_gone).collect();
            looked_at = last;
            self.tell_gone(gone).await?;
        }
    }

    /// Tells that the messages of `gone` left, which are in order and which
    /// the client knows of.
    async fn tell_gone(&mut self, gone: Vec<u32>) -> Result<(), Halt> {
        let awareness = self.visit.session.awareness;
        let Selected::Open(view) = &mut self.visit.session.selected else {
            return Ok(());
        };
        if awareness == Awareness::QResync {
            view.remove(&gone);
            let uids: Vec<_> = response::as_ranges(gone.into_iter()).collect();
            for line in uids.chunks(IMAP_ANSWER_RANGES_MAX) {
                response::vanished(&mut self.output, false, line);
                self.send_full().await?;
            }
        } else {
            let numbers = view.numbers_of(&gone);
            view.remove(&gone);
            drop(gone);
            for number in numbers {
                response::expunge(&mut self.output, number);
                self.send_full().await?;
            }
        }
        Ok(())
    }

    async fn tell_changes(
        &mut self,
        account: AccountId,
        latest: ChangePosition,
    ) -> Result<(), Halt> {
        let mut at = match &self.visit.session.selected {
            Selected::Open(view) if view.changed < latest => view.changed,
            _ => return Ok(()),
        };
        let is_aware = self.visit.session.awareness > Awareness::None;
        loop {
            self.go_on()?;
            let Selected::Open(view) = &mut self.visit.session.selected else {
                return Ok(());
            };
            let read = self.server.store.changed_flags(account, view.mailbox, at);
            let slice = match read.await {
                Ok(slice) => slice,
                Err(error) => {
                    view.forget_arrivals();
                    return Err(error.into());
                }
            };
            if let Some(last) = slice.rows.last() {
                at = last.into();
            }
            if view.learn_keywords(slice.rows.iter()) {
                response::flags(&mut self.output, view);
            }
            if !view.hold_arrivals(slice.rows.iter().map(|row| row.uid)) {
                // Asked for again after the next command, when others may
                // have left some room.
                view.forget_arrivals();
                self.server.site.count(Event::TooManySelected);
                return Ok(());
            }
            for row in &slice.rows {
                let Selected::Open(view) = &mut self.visit.session.selected else {
                    return Ok(());
                };
                let told = match (view.hushed == Some(row.modseq), is_aware) {
                    (true, false) => continue,
                    (true, true) => Changed::ModSeq,
                    (false, false) => Changed::Flags,
                    (false, true) => Changed::FlagsAndModSeq,
                };
                if let Ok(place) = view.owed.binary_search(&row.uid) {
                    view.owed.remove(place);
                }
                if let Some(number) = view.number_of(row.uid) {
                    response::changed(&mut self.output, number, row, told);
                    if is_aware {
                        view.gave_modseq(row.modseq);
                    }
                }
                self.send_full().await?;
            }
            if !slice.has_more {
                break;
            }
        }
        if let Selected::Open(view) = &mut self.visit.session.selected {
            view.changed = at.max(latest);
            if view.show_arrivals() {
                response::exists(&mut self.output, view.count());
            }
        }
        Ok(())
    }
}

/// The highest UID a set may name in `view`. With a `*` in the set it is what
/// that is: the highest one there is, which the client may not have been told
/// of. With the last one it knows instead, `5:*` would reach below 5, to
/// messages it does not name.
pub(super) async fn last_uid(
    store: &Store,
    account: AccountId,
    view: &View,
    has_star: bool,
) -> Result<u32, StoreError> {
    let known = view.uids().last().copied().unwrap_or(0);
    if !has_star {
        return Ok(known);
    }
    let highest = store.highest_uid(account, view.mailbox).await?;
    Ok(highest.unwrap_or(0).max(known))
}

/// Whether the client hears of the messages that left, which changes the
/// numbers of the others.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Removals {
    Told,
    /// They are told after another command.
    Withheld,
}

impl Removals {
    /// Those told before the end of `command`, be it whole or not. One that is
    /// refused counts too: the client may have sent the next one already.
    pub(super) fn after(command: &[u8]) -> Self {
        match Scanner::new(command).head() {
            Some(head) if head.counts_messages() => Self::Withheld,
            _ => Self::Told,
        }
    }
}

/// The messages a command is about.
pub(super) struct Chosen {
    pub(super) mailbox: MailboxId,
    /// Whether nothing may change there.
    pub(super) read_only: bool,
    pub(super) places: Places,
}

/// `error` and what caused it, on one line.
pub(super) fn causes(error: &dyn std::error::Error) -> String {
    let mut causes = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        causes.push_str(": ");
        causes.push_str(&error.to_string());
        cause = error.source();
    }
    causes
}

/// Why the ops of a command were refused, for its client.
pub(super) struct MailboxRefusal {
    pub(super) code: &'static str,
    why: String,
    /// Mail came between the reading and the ops: the same may succeed now.
    is_for_new_mail: bool,
}

impl MailboxRefusal {
    pub(super) fn answer(self) -> Answer {
        format!("NO [{}] {}", self.code, self.why).into()
    }
}

/// The code of a refusal for a Mailbox that is not there.
pub(super) const GONE: &str = "NONEXISTENT";

/// What a client is told of `error`, or nothing when it did not cause it.
pub(super) fn refusal(error: &MailboxError) -> Option<MailboxRefusal> {
    let code = match error {
        MailboxError::MailboxExists => "ALREADYEXISTS",
        MailboxError::NoSuchMailbox { .. } => {
            return Some(MailboxRefusal {
                code: GONE,
                why: "There is no such Mailbox".to_owned(),
                is_for_new_mail: false,
            });
        }
        MailboxError::MailboxHasChildren => "HASCHILDREN",
        MailboxError::MailboxHasRole
        | MailboxError::InboxRenamed
        | MailboxError::RenamedBelowItself
        | MailboxError::RoleBelowTrash
        | MailboxError::Name(_) => "CANNOT",
        MailboxError::TooManyMailboxes
        | MailboxError::TooManyKeywords
        | MailboxError::UidsExhausted => "LIMIT",
        MailboxError::TooManyMessages => "INUSE",
        _ => return None,
    };
    Some(MailboxRefusal {
        code,
        why: error.to_string(),
        is_for_new_mail: matches!(error, MailboxError::TooManyMessages),
    })
}

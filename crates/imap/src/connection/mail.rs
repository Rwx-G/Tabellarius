//! Carries out the commands on Mailboxes, and keeps the selected one up to
//! date between them.
//!
//! The store is read in slices and the client written to between two reads:
//! nobody waits for a connection to the database that a slow client holds.

use std::borrow::Cow;

use imap_types::status::StatusDataItemName;
use tabellarius_store::{
    Batch, ChangePosition, Committed, DatabaseName, Mailbox, MailboxError, MailboxFamily,
    MailboxKey, MailboxName, MailboxOp, Selecting, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{MAIL_OP_MESSAGES_MAX, MAIL_PAGE_MESSAGES_MAX};

use super::*;
use crate::mail_command::{MailCommand, UsedFor};
use crate::name::{DELIMITER, NameForm, shown, special_use_of_name};
use crate::response;
use crate::scanner::Scanner;
use crate::session::Selected;
use crate::view::{View, ViewRoom};

/// How often the deletion of a Mailbox starts again because so much mail came
/// to it meanwhile.
const DELETION_ATTEMPTS: usize = 3;

/// What a command ends with, after its tag.
pub(super) type Answer = Cow<'static, str>;

pub(super) const DONE: Answer = Cow::Borrowed("OK Done");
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
            worked = Box::pin(self.carry_out(command, removals)) => worked,
        };
        let answer = match worked {
            Ok(answer) => answer,
            Err(Halt::Unavailable(error)) => {
                self.report(&error);
                Cow::Borrowed("NO [UNAVAILABLE] Try again later")
            }
            Err(Halt::Failed(error)) => return Err(error),
            Err(Halt::Late) => return Ok(Some(self.close_late())),
            Err(Halt::SignedOut) => return Ok(Some(self.sign_out())),
            Err(Halt::Stopping) => return Ok(Some(self.say_goodbye())),
            Err(Halt::Broken) => return Ok(Some(Ended::ByServer)),
        };
        self.visit.session.finish(tag, &answer, &mut self.output);
        Ok(None)
    }

    /// Tells the changes of the selected Mailbox before the answer that starts
    /// at `start` of what waits to be sent.
    pub(super) async fn keep_up(
        &mut self,
        start: usize,
        removals: Removals,
    ) -> io::Result<Option<Ended>> {
        let answer = self.output.split_off(start.min(self.output.len()));
        let cut = self.visit.stop.cut.clone();
        let refreshed = tokio::select! {
            biased;
            () = cut.cancelled() => Ok(()),
            refreshed = Box::pin(self.refresh_or_warn(removals)) => refreshed,
        };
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

    pub(super) fn report(&self, error: &StoreError) {
        self.server.site.count(Event::MailUnavailable);
        let causes = causes(error);
        tracing::error!("the mail of an account cannot be read or changed: {causes}");
    }

    async fn carry_out(
        &mut self,
        command: MailCommand,
        removals: Removals,
    ) -> Result<Answer, Halt> {
        let Some(account) = self.visit.session.account() else {
            // The session lets nobody else through.
            return Ok(Cow::Borrowed("NO Sign in first"));
        };
        let answer = match command {
            MailCommand::Check => return self.check().await,
            MailCommand::Fetch(fetch) => self.fetch(account, fetch).await?,
            MailCommand::Quota { root } => self.quota(account, &root).await?,
            MailCommand::QuotaRoot { name } => self.quota_root(account, &name).await?,
            MailCommand::SetQuota => Cow::Borrowed("NO [NOPERM] The administrator sets the quotas"),
            MailCommand::Close => {
                self.visit.session.selected = Selected::Nothing;
                return Ok(DONE);
            }
            MailCommand::Select { name, read_only } => {
                return self.select(account, &name, read_only).await;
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
        match self.refresh_or_warn(removals).await {
            // The command itself was done, and its client is told so, whatever
            // ends the session next.
            Err(Halt::Unavailable(error)) => self.report(&error),
            Err(Halt::SignedOut) => {}
            refreshed => refreshed?,
        }
        Ok(answer)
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

    async fn find(&mut self, account: AccountId, name: &[u8]) -> Result<Option<Mailbox>, Halt> {
        let Some(name) = self.existing(name) else {
            return Ok(None);
        };
        let key = MailboxKey::Name(name);
        Ok(self.server.store.mailbox(account, key).await?)
    }

    /// Commits `ops` together, as the User. Gives why they were refused when
    /// that is something to tell the client.
    pub(super) async fn commit(
        &mut self,
        account: AccountId,
        ops: impl IntoIterator<Item = MailboxOp>,
    ) -> Result<Result<Committed, MailboxRefusal>, Halt> {
        let mut actor = Actor::new(Principal::Account(account));
        if let Some(client) = &self.visit.session.client.name {
            actor = actor.with_client(client.as_str());
        }
        let store = &self.server.store;
        let mut batch = Batch::new(actor, Origin::User, store.wall_time_unix_ms()?);
        for op in ops {
            batch.push::<MailboxFamily>(op);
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
    ) -> Result<Answer, Halt> {
        // Whatever comes of it, and its room is free for the next one.
        self.visit.session.selected = Selected::Nothing;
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
        let first_unseen = opened.first_unseen;
        let view = View::new(opened, read_only);
        let output = &mut self.output;
        response::flags(output, &view);
        response::exists(output, view.count());
        response::none_recent(output);
        if let Some(place) = first_unseen {
            line(output, &format!("* OK [UNSEEN {}] Not read yet", place + 1));
        }
        line(output, &format!("* OK [UIDVALIDITY {uid_validity}] Valid"));
        line(output, &format!("* OK [UIDNEXT {uid_next}] Expected"));
        self.visit.session.selected = Selected::Open(view);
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
        let op = MailboxOp::create_mailbox(name);
        self.commit_one(account, op).await
    }

    async fn delete(&mut self, account: AccountId, name: &[u8]) -> Result<Answer, Halt> {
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
            let slices = opened.uids[..before].chunks(MAIL_OP_MESSAGES_MAX);
            let ops = slices
                .map(|uids| MailboxOp::remove_messages(found.id, uids.to_vec()))
                .chain([MailboxOp::delete_mailbox(found.id)]);
            match self.commit(account, ops).await? {
                Ok(_) => return Ok(DONE),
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
        self.commit_one(account, op).await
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
        let Some((mailbox, counts)) = found.await? else {
            return Ok(NONEXISTENT);
        };
        self.go_on()?;
        let (form, shown) = (self.form(), shown(&mailbox.name));
        response::status(&mut self.output, form, &shown, items, &mailbox, &counts);
        Ok(DONE)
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
    async fn refresh_or_warn(&mut self, removals: Removals) -> Result<(), Halt> {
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
        if removals == Removals::Told {
            self.tell_removals(account, latest).await?;
        }
        self.tell_changes(account, latest).await
    }

    async fn tell_removals(
        &mut self,
        account: AccountId,
        latest: ChangePosition,
    ) -> Result<(), Halt> {
        loop {
            let Selected::Open(view) = &mut self.visit.session.selected else {
                return Ok(());
            };
            if view.vanished >= latest {
                return Ok(());
            }
            let page = self
                .server
                .store
                .vanished(account, view.mailbox, view.vanished);
            let page = page.await?;
            let is_last = page.len() < MAIL_PAGE_MESSAGES_MAX;
            if let Some(last) = page.last() {
                view.vanished = last.into();
            }
            if is_last {
                view.vanished = view.vanished.max(latest);
            }
            let numbers = view.remove(page.iter().map(|vanished| vanished.uid));
            drop(page);
            for number in numbers {
                response::expunge(&mut self.output, number);
                self.send_full().await?;
            }
        }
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
        loop {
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
                let Selected::Open(view) = &self.visit.session.selected else {
                    return Ok(());
                };
                if let Some(number) = view.number_of(row.uid) {
                    response::changed_flags(&mut self.output, number, row);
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

/// `error` and what caused it, on one line.
pub(super) fn causes(error: &StoreError) -> String {
    let mut causes = error.to_string();
    let mut cause = std::error::Error::source(error);
    while let Some(error) = cause {
        causes.push_str(": ");
        causes.push_str(&error.to_string());
        cause = error.source();
    }
    causes
}

/// Why the ops of a command were refused, for its client.
pub(super) struct MailboxRefusal {
    code: &'static str,
    why: String,
    /// Mail came between the reading and the ops: the same may succeed now.
    is_for_new_mail: bool,
}

impl MailboxRefusal {
    fn answer(self) -> Answer {
        format!("NO [{}] {}", self.code, self.why).into()
    }
}

/// What a client is told of `error`, or nothing when it did not cause it.
fn refusal(error: &MailboxError) -> Option<MailboxRefusal> {
    let code = match error {
        MailboxError::MailboxExists => "ALREADYEXISTS",
        MailboxError::NoSuchMailbox { .. } => {
            return Some(MailboxRefusal {
                code: "NONEXISTENT",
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
        MailboxError::TooManyMailboxes => "LIMIT",
        MailboxError::TooManyMessages => "INUSE",
        _ => return None,
    };
    Some(MailboxRefusal {
        code,
        why: error.to_string(),
        is_for_new_mail: matches!(error, MailboxError::TooManyMessages),
    })
}

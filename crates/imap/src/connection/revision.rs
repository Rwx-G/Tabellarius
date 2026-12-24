//! What `IMAP4rev2` has a client told of the Mailboxes it names, once it
//! enabled that (RFC 9051).

use tabellarius_store::{MailboxKey, MailboxName, MailboxRow};
use tabellarius_types::id::AccountId;

use super::list::attributes;
use super::*;
use crate::name::{shown, special_use};
use crate::response::{self, Extended, ListKind};

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// The name a client that is told of others gave as `written`.
    pub(super) fn supplied(&self, written: &[u8]) -> Option<String> {
        let is_rev2 = self.visit.session.is_rev2;
        is_rev2.then(|| self.form().read(written)).flatten()
    }

    /// The name a client gave as `written` when the Mailbox has it in another
    /// form, which the client is to be told.
    pub(super) fn denormalized(&self, written: &[u8]) -> Option<String> {
        let supplied = self.supplied(written)?;
        let name = MailboxName::parse(&supplied).ok()?;
        (shown(&name) != supplied).then_some(supplied)
    }

    /// `LIST` of the Mailbox of `row`, which the client called `supplied`: in
    /// another form, or before another session renamed it.
    pub(super) fn tell_listed(&mut self, row: &MailboxRow, supplied: &str) {
        let special_use = special_use(row.role, &row.name);
        let attributes = attributes(row.has_children, row.subscribed, special_use);
        let supplied = (shown(&row.name) != supplied).then_some(supplied);
        self.tell_name(&attributes, &row.name, supplied);
    }

    /// The same of the Mailbox `key` names if it has another name, after a
    /// command that was done: that stays so, whether the Mailbox can be read or
    /// not.
    pub(super) async fn tell_renamed(
        &mut self,
        account: AccountId,
        key: MailboxKey,
        supplied: &str,
    ) {
        match self.server.store.listed_mailbox(account, key).await {
            Ok(Some(row)) if shown(&row.name) != supplied => self.tell_listed(&row, supplied),
            Ok(_) => {}
            Err(error) => self.report(&error),
        }
    }

    /// The same of the Mailbox that was called `name`, and is no more.
    pub(super) fn tell_deleted(&mut self, name: &MailboxName, supplied: &str) {
        self.tell_name(&["NonExistent"], name, Some(supplied));
    }

    fn tell_name(
        &mut self,
        attributes: &[&'static str],
        name: &MailboxName,
        supplied: Option<&str>,
    ) {
        let (kind, form) = (ListKind::List, self.form());
        let extended = supplied.map_or(Extended::Nothing, Extended::OldName);
        let name = shown(name);
        response::listed(&mut self.output, kind, form, attributes, &name, extended);
    }
}

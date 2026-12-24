//! `LIST` and `LSUB`.

use std::borrow::Cow;

use imap_types::status::StatusDataItemName;
use tabellarius_store::{Below, Listed, MailboxKey, MailboxRow};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::{IMAP_LIST_BELOW_COST, IMAP_LIST_PATTERN_MAX_BYTES};

use super::mail::{Answer, DONE, Halt};
use super::*;
use crate::mail_command::List;
use crate::name::{NameForm, shown, special_use};
use crate::pattern::{Cost, Pattern};
use crate::response::{self, Extended, ListKind};

/// Why there is no list.
enum Unlisted {
    TooCostly,
    /// A pattern is not in the form names have in the session.
    Unreadable,
}

/// What says which Mailboxes are in a list. It goes to the store with each
/// slice, and comes back.
struct Selection {
    patterns: Vec<Pattern>,
    only_subscribed: bool,
    only_special_use: bool,
    with_parents: bool,
    cost: Cost,
    is_too_costly: bool,
}

/// A Mailbox of a list.
struct Entry {
    id: MailboxId,
    shown: String,
    special_use: Option<&'static str>,
    subscribed: bool,
    has_children: bool,
    /// Whether it is what was asked for, and not only above it.
    is_selected: bool,
    /// Whether some below it are what was asked for.
    is_above_selected: bool,
}

/// What a client is told of the Mailboxes of a list.
enum Telling {
    List {
        tells_subscribed: bool,
        /// The items of `STATUS` for each, if any.
        status: Vec<StatusDataItemName>,
    },
    Lsub,
}

impl Telling {
    fn write(&self, output: &mut Vec<u8>, form: NameForm, entry: &Entry) {
        let shown = &entry.shown;
        match self {
            Self::List {
                tells_subscribed, ..
            } => {
                let is_subscribed = *tells_subscribed && entry.subscribed;
                let attributes = attributes(entry.has_children, is_subscribed, entry.special_use);
                let extended = if entry.is_above_selected {
                    Extended::HiddenChildren
                } else {
                    Extended::Nothing
                };
                response::listed(output, ListKind::List, form, &attributes, shown, extended);
            }
            Self::Lsub => {
                let attributes: &[_] = if entry.is_selected {
                    &[]
                } else {
                    &["Noselect"]
                };
                let (kind, extended) = (ListKind::Lsub, Extended::Nothing);
                response::listed(output, kind, form, attributes, shown, extended);
            }
        }
    }
}

/// The attributes of a Mailbox in a `LIST`.
pub(super) fn attributes(
    has_children: bool,
    is_subscribed: bool,
    special_use: Option<&'static str>,
) -> Vec<&'static str> {
    let children = if has_children {
        "HasChildren"
    } else {
        "HasNoChildren"
    };
    let subscribed = is_subscribed.then_some("Subscribed");
    let attributes = [Some(children), subscribed, special_use];
    attributes.into_iter().flatten().collect()
}

impl Selection {
    /// Whether a pattern stands for `row`: for none once the budget is spent.
    fn matches(&mut self, row: &MailboxRow) -> bool {
        for pattern in &self.patterns {
            match pattern.matches(row.name.as_str(), &mut self.cost) {
                Some(true) => return true,
                Some(false) => {}
                None => {
                    self.is_too_costly = true;
                    return false;
                }
            }
        }
        false
    }

    /// Whether `row` has what is asked of it beside its name.
    fn accepts(&self, row: &MailboxRow) -> bool {
        (!self.only_subscribed || row.subscribed)
            && (!self.only_special_use || special_use(row.role, &row.name).is_some())
    }

    fn list(&mut self, row: &MailboxRow, below: &Below<'_>) -> Listed<Entry> {
        let mut listed = Listed::Skipped;
        if self.matches(row) {
            let is_selected = self.accepts(row);
            let is_above_selected = self.with_parents
                && row.has_children
                && below.any(|child| {
                    if self.cost.spend(IMAP_LIST_BELOW_COST).is_none() {
                        self.is_too_costly = true;
                        return true;
                    }
                    // One that is in the list itself says enough (RFC 5258,
                    // section 3.5), unless its parent is there anyway.
                    self.accepts(child)
                        && (is_selected || !self.matches(child) || self.is_too_costly)
                });
            if is_selected || is_above_selected {
                listed = Listed::Kept(Entry {
                    id: row.id,
                    shown: shown(&row.name),
                    special_use: special_use(row.role, &row.name),
                    subscribed: row.subscribed,
                    has_children: row.has_children,
                    is_selected,
                    is_above_selected,
                });
            }
        }
        if self.is_too_costly {
            return Listed::Stopped;
        }
        listed
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    pub(super) async fn list(&mut self, account: AccountId, list: List) -> Result<Answer, Halt> {
        let Some(patterns) = list.patterns else {
            return Ok(self.refuse_list(Unlisted::TooCostly));
        };
        if patterns.iter().all(Vec::is_empty) {
            // What separates the levels, and nothing of any Mailbox.
            let form = self.form();
            let attributes = ["Noselect"];
            let (kind, extended) = (ListKind::List, Extended::Nothing);
            response::listed(&mut self.output, kind, form, &attributes, "", extended);
            return Ok(DONE);
        }
        let patterns = match read_patterns(self.form(), &list.reference, &patterns) {
            Ok(patterns) => patterns,
            Err(why) => return Ok(self.refuse_list(why)),
        };
        let selection = Selection {
            patterns,
            only_subscribed: list.only_subscribed,
            only_special_use: list.only_special_use,
            with_parents: list.with_parents,
            cost: Cost::default(),
            is_too_costly: false,
        };
        let telling = Telling::List {
            tells_subscribed: list.tells_subscribed || list.only_subscribed,
            status: list.status,
        };
        self.tell_list(account, selection, telling).await
    }

    /// The subscribed Mailboxes, and those above one that the pattern does not
    /// reach (RFC 3501, section 6.3.9).
    pub(super) async fn lsub(
        &mut self,
        account: AccountId,
        reference: Vec<u8>,
        pattern: Vec<u8>,
    ) -> Result<Answer, Halt> {
        let patterns = match read_patterns(self.form(), &reference, &[pattern]) {
            Ok(patterns) => patterns,
            Err(why) => return Ok(self.refuse_list(why)),
        };
        let selection = Selection {
            patterns,
            only_subscribed: true,
            only_special_use: false,
            with_parents: true,
            cost: Cost::default(),
            is_too_costly: false,
        };
        self.tell_list(account, selection, Telling::Lsub).await
    }

    fn refuse_list(&self, why: Unlisted) -> Answer {
        Cow::Borrowed(match why {
            Unlisted::TooCostly => {
                self.server.site.count(Event::ListTooCostly);
                "NO [LIMIT] The patterns are too many or too long"
            }
            Unlisted::Unreadable => "NO [CANNOT] The pattern is not in the form names have here",
        })
    }

    /// Writes what `telling` has to say of each Mailbox of `selection`.
    async fn tell_list(
        &mut self,
        account: AccountId,
        mut selection: Selection,
        telling: Telling,
    ) -> Result<Answer, Halt> {
        let form = self.form();
        let mut after = None;
        loop {
            let store = &self.server.store;
            let slice = store.list_mailboxes(account, after, selection, Selection::list);
            let (back, slice) = slice.await?;
            selection = back;
            for entry in slice.rows {
                telling.write(&mut self.output, form, &entry);
                match &telling {
                    Telling::List { status, .. } if !status.is_empty() && entry.is_selected => {
                        self.tell_status(account, &entry, status).await?;
                    }
                    Telling::List { .. } | Telling::Lsub => {}
                }
                self.send_full().await?;
            }
            self.go_on()?;
            if selection.is_too_costly {
                return Ok(self.refuse_list(Unlisted::TooCostly));
            }
            after = slice.last;
            if after.is_none() {
                return Ok(DONE);
            }
        }
    }

    async fn tell_status(
        &mut self,
        account: AccountId,
        entry: &Entry,
        items: &[StatusDataItemName],
    ) -> Result<(), Halt> {
        let key = MailboxKey::Id(entry.id);
        let store = &self.server.store;
        let found = store.mailbox_status(account, key, response::asked(items));
        // It may be gone since it was listed.
        if let Some((mut mailbox, counts)) = found.await? {
            self.hold_back(&mut mailbox);
            let (form, shown) = (self.form(), &entry.shown);
            response::status(&mut self.output, form, shown, items, &mailbox, &counts);
        }
        Ok(())
    }
}

/// The patterns a client gives, each after `reference`.
fn read_patterns(
    form: NameForm,
    reference: &[u8],
    patterns: &[Vec<u8>],
) -> Result<Vec<Pattern>, Unlisted> {
    let is_too_long =
        |pattern: &Vec<u8>| reference.len() + pattern.len() > IMAP_LIST_PATTERN_MAX_BYTES;
    if patterns.iter().any(is_too_long) {
        return Err(Unlisted::TooCostly);
    }
    let reference = form.read(reference).ok_or(Unlisted::Unreadable)?;
    let read = |pattern: &Vec<u8>| {
        let pattern = form.read(pattern).ok_or(Unlisted::Unreadable)?;
        Ok(Pattern::new(&format!("{reference}{pattern}")))
    };
    patterns.iter().map(read).collect()
}

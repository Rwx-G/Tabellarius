//! Where a message is to be seen once an op is done: in Junk, where mail is kept, in
//! both or in neither.
//!
//! An op says it of the messages it moves when it is prepared, so that whoever reads
//! the log later knows it, whatever became of the messages and the Mailboxes since.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde::{Deserialize, Serialize};
use tabellarius_types::id::{MailboxId, MessageId};
use tabellarius_types::junk::is_junk_name;

use crate::mail_change::{FoundMailbox, number};
use crate::mailbox::{MailboxError, MailboxRole};
use crate::mailbox_name::is_below;
use crate::tx::{Prepare, Statement};

/// What a Mailbox is to who moves a message there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlaceKind {
    /// Junk.
    Junk,
    /// Trash, or one below it.
    Trash,
    /// Another one that is for spam by its name ([`is_junk_name`]): clients make one.
    JunkByName,
    /// Any other: what is there is kept.
    Kept,
}

impl PlaceKind {
    /// That of the Mailbox `name` with this `role`, in an account whose Trash is `trash`.
    pub(crate) fn of(trash: Option<&str>, name: &str, role: Option<&str>) -> Self {
        match role {
            Some(role) if role == MailboxRole::Junk.as_str() => Self::Junk,
            Some(role) if role == MailboxRole::Trash.as_str() => Self::Trash,
            Some(_) => Self::Kept,
            None if trash.is_some_and(|trash| is_below(name, trash)) => Self::Trash,
            None if is_junk_name(name) => Self::JunkByName,
            None => Self::Kept,
        }
    }
}

/// Whether a message is in Mailboxes of a kind.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum Presence {
    /// It is in none.
    #[default]
    Absent,
    /// It is there with the mark `\Deleted`, which clients do not show, or strike out.
    Marked,
    /// It is to be seen there.
    Seen,
}

/// Where a message is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Whereabouts {
    /// In Junk.
    pub junk: Presence,
    /// Where mail is kept, in any Mailbox of that kind.
    pub kept: Presence,
}

impl Whereabouts {
    pub(crate) fn add(&mut self, kind: PlaceKind, is_marked: bool) {
        let presence = match is_marked {
            true => Presence::Marked,
            false => Presence::Seen,
        };
        let place = match kind {
            PlaceKind::Junk => &mut self.junk,
            PlaceKind::Kept => &mut self.kept,
            PlaceKind::Trash | PlaceKind::JunkByName => return,
        };
        *place = presence.max(*place);
    }
}

/// The Mailboxes of an account as a `prepare` finds them.
pub(crate) struct Kinds<'p> {
    trash: String,
    known: HashMap<i64, PlaceKind>,
    places: Statement<'p>,
}

impl<'p> Kinds<'p> {
    pub(crate) fn find(prepare: &'p Prepare<'_>) -> Result<Self, MailboxError> {
        Ok(Self {
            trash: FoundMailbox::of_role(prepare, MailboxRole::Trash)?.name,
            known: HashMap::new(),
            places: prepare.statement(PLACES)?,
        })
    }

    pub(crate) fn of(&self, mailbox: &FoundMailbox) -> PlaceKind {
        PlaceKind::of(Some(&self.trash), &mailbox.name, mailbox.role())
    }

    /// Where `message` is in the Mailboxes but `without`.
    pub(crate) fn whereabouts(
        &mut self,
        message: MessageId,
        without: &[MailboxId],
    ) -> Result<Whereabouts, MailboxError> {
        let (trash, known) = (&self.trash, &mut self.known);
        let places = self.places.query_rows([number(message)], |row| {
            let mailbox: i64 = row.get(0)?;
            let kind = match known.entry(mailbox) {
                Entry::Occupied(known) => *known.get(),
                Entry::Vacant(new) => {
                    let (role, name): (Option<String>, String) = (row.get(1)?, row.get(2)?);
                    *new.insert(PlaceKind::of(Some(trash), &name, role.as_deref()))
                }
            };
            Ok((mailbox, kind, row.get(3)?))
        })?;
        let mut whereabouts = Whereabouts::default();
        for (mailbox, kind, is_marked) in places {
            if !without.iter().any(|without| number(*without) == mailbox) {
                whereabouts.add(kind, is_marked);
            }
        }
        Ok(whereabouts)
    }
}

/// The Mailboxes of a message, a statement whose plan a test reads.
pub(crate) const PLACES: &str = "SELECT mailbox_id, role, name, deleted
     FROM memberships CROSS JOIN mailboxes ON id = mailbox_id WHERE message_id = ?1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mailbox_is_kept_unless_it_is_for_what_is_not() {
        let of = |name, role: Option<MailboxRole>| {
            PlaceKind::of(Some("Trash"), name, role.map(MailboxRole::as_str))
        };
        for role in MailboxRole::ALL {
            let expected = match role {
                MailboxRole::Junk => PlaceKind::Junk,
                MailboxRole::Trash => PlaceKind::Trash,
                _ => PlaceKind::Kept,
            };
            // By its role, whatever its name.
            assert_eq!(of("Spam", Some(role)), expected);
        }
        for (name, expected) in [
            ("Projects", PlaceKind::Kept),
            ("Trashed ideas", PlaceKind::Kept),
            ("Trash/old", PlaceKind::Trash),
            ("Trash/Spam", PlaceKind::Trash),
            ("Spam", PlaceKind::JunkByName),
            ("Old/Junk E-mail", PlaceKind::JunkByName),
        ] {
            assert_eq!(of(name, None), expected, "{name}");
        }
    }

    #[test]
    fn a_message_is_seen_where_one_place_shows_it() {
        let mut whereabouts = Whereabouts::default();
        for (kind, is_marked, junk, kept) in [
            (PlaceKind::Trash, false, Presence::Absent, Presence::Absent),
            (
                PlaceKind::JunkByName,
                false,
                Presence::Absent,
                Presence::Absent,
            ),
            (PlaceKind::Kept, true, Presence::Absent, Presence::Marked),
            (PlaceKind::Kept, false, Presence::Absent, Presence::Seen),
            (PlaceKind::Kept, true, Presence::Absent, Presence::Seen),
            (PlaceKind::Junk, true, Presence::Marked, Presence::Seen),
        ] {
            whereabouts.add(kind, is_marked);
            assert_eq!(whereabouts, Whereabouts { junk, kept });
        }
    }
}

//! `CreateMailbox`, `RenameMailbox` and `SubscribeMailbox`.

use serde::{Deserialize, Serialize};
use tabellarius_types::id::{AllocatedId, MailboxId};
use tabellarius_types::limits::MAILBOXES_PER_ACCOUNT_MAX;

use crate::mail_change::{Change, Changes, FoundMailbox, id_at, number};
use crate::mailbox::{FIRST_UID, MAILBOXES, MailboxError, MailboxRole, next_uid_validity};
use crate::mailbox_name::{MailboxName, bounds_below, is_below};
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};

/// A Mailbox an op creates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Created {
    id: MailboxId,
    name: MailboxName,
    uid_validity: u32,
}

/// The Mailboxes to create so that those of `names` that are missing exist,
/// in order.
fn missing(
    prepare: &mut Prepare<'_>,
    names: impl Iterator<Item = MailboxName>,
) -> Result<Vec<Created>, MailboxError> {
    let mut last = prepare.query_optional("SELECT last FROM mailbox_uid_validity", [], |row| {
        row.get::<_, u32>(0)
    })?;
    // The time of the batch in seconds (AD-7), or the next value.
    let now = u32::try_from(prepare.at_unix_ms() / 1_000).unwrap_or(0);
    let mut created = Vec::new();
    for name in names {
        if exists(prepare, &name)? {
            continue;
        }
        let uid_validity =
            next_uid_validity(now, last).ok_or(MailboxError::UidValidityExhausted)?;
        last = Some(uid_validity);
        created.push(Created {
            id: prepare.allocate(MAILBOXES)?,
            name,
            uid_validity,
        });
    }
    let count = prepare
        .query_optional("SELECT count(*) FROM mailboxes", [], |row| {
            row.get::<_, u32>(0)
        })?
        .unwrap_or_default();
    let after = created.len().saturating_add(count as usize);
    if !created.is_empty() && after > MAILBOXES_PER_ACCOUNT_MAX {
        return Err(MailboxError::TooManyMailboxes);
    }
    Ok(created)
}

fn exists(prepare: &Prepare<'_>, name: &MailboxName) -> Result<bool, MailboxError> {
    let found = prepare.query_optional(
        "SELECT 1 FROM mailboxes WHERE name = ?1",
        [name.as_str()],
        |_| Ok(()),
    )?;
    Ok(found.is_some())
}

fn insert(tx: &Tx<'_>, created: &[Created], changes: &mut Changes) -> Result<(), MailboxError> {
    for mailbox in created {
        tx.execute(
            "INSERT INTO mailboxes (id, name, role, uid_validity, uid_next, highest_modseq)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5)",
            (
                number(mailbox.id),
                mailbox.name.as_str(),
                mailbox.uid_validity,
                FIRST_UID,
                changes.modseq(),
            ),
        )?;
        changes.mailbox(mailbox.id, Change::Created);
    }
    if let Some(last) = created.last() {
        tx.execute(
            "INSERT INTO mailbox_uid_validity (id, last) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET last = excluded.last",
            [last.uid_validity],
        )?;
    }
    Ok(())
}

/// Creates a Mailbox, and those above it that are missing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CreateMailbox(Stage<MailboxName, PreparedCreation>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PreparedCreation {
    modseq: u64,
    changed_at_unix_ms: i64,
    /// Each after the one it is below.
    created: Vec<Created>,
}

impl CreateMailbox {
    pub(crate) fn asked(name: MailboxName) -> Self {
        Self(Stage::Asked(name))
    }

    /// The Mailbox that was asked for, once the op is prepared.
    pub fn mailbox(&self) -> Option<MailboxId> {
        let created = &self.0.prepared().ok()?.created;
        created.last().map(|mailbox| mailbox.id)
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let name = self.0.asked()?;
        if exists(prepare, &name)? {
            return Err(MailboxError::MailboxExists);
        }
        let names = name.parents().chain([name.clone()]);
        let created = missing(prepare, names)?;
        Ok(Self(Stage::Prepared(PreparedCreation {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            created,
        })))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = Changes::new(prepared.modseq, prepared.changed_at_unix_ms);
        insert(tx, &prepared.created, &mut changes)?;
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        Self(Stage::Prepared(PreparedCreation {
            modseq: 11,
            changed_at_unix_ms: 1_796_515_206_000,
            created: vec![golden_mailbox(7, "Lists"), golden_mailbox(8, "Lists/Rust")],
        }))
    }
}

fn golden_mailbox(id: u32, name: &str) -> Created {
    let first = std::num::NonZeroU64::MIN;
    Created {
        id: MailboxId::from_allocated(first.saturating_add(u64::from(id) - 1)),
        name: MailboxName::from_stored(name.to_owned()),
        uid_validity: 1_796_515_200 + id,
    }
}

/// Gives a Mailbox another name, and those below it with it. Missing ones
/// above the new name are created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RenameMailbox(Stage<AskedName, PreparedNames>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct AskedName {
    mailbox: MailboxId,
    name: MailboxName,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PreparedNames {
    modseq: u64,
    changed_at_unix_ms: i64,
    renamed: Vec<Renamed>,
    created: Vec<Created>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Renamed {
    id: MailboxId,
    name: MailboxName,
}

impl RenameMailbox {
    pub(crate) fn asked(mailbox: MailboxId, name: MailboxName) -> Self {
        Self(Stage::Asked(AskedName { mailbox, name }))
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let AskedName { mailbox, name } = self.0.asked()?;
        let mailbox = FoundMailbox::find(prepare, mailbox)?;
        if mailbox.is(MailboxRole::Inbox) {
            return Err(MailboxError::InboxRenamed);
        }
        if is_below(name.as_str(), &mailbox.name) {
            return Err(MailboxError::RenamedBelowItself);
        }
        if exists(prepare, &name)? {
            return Err(MailboxError::MailboxExists);
        }
        let below = prepare.query_rows(BELOW, bounds_below(&mailbox.name), |row| {
            let name = row.get(1).map(MailboxName::from_stored)?;
            Ok((id_at(row, 0)?, name, row.get::<_, bool>(2)?))
        })?;
        let has_a_role = mailbox.has_a_role() || below.iter().any(|(_, _, has_a_role)| *has_a_role);
        let from = MailboxName::from_stored(mailbox.name);
        let mut renamed = Vec::with_capacity(1 + below.len());
        for (id, child, _) in below {
            let name = child.moved(&from, &name)?;
            renamed.push(Renamed { id, name });
        }
        // What is expunged below Trash is destroyed. That Trash itself comes
        // above one with a role is no case: what is above a Mailbox exists, so
        // its name is taken.
        let trash = FoundMailbox::of_role(prepare, MailboxRole::Trash)?;
        if has_a_role && is_below(name.as_str(), &trash.name) {
            return Err(MailboxError::RoleBelowTrash);
        }
        let created = missing(prepare, name.parents())?;
        renamed.insert(
            0,
            Renamed {
                id: mailbox.id,
                name,
            },
        );
        Ok(Self(Stage::Prepared(PreparedNames {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            renamed,
            created,
        })))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = Changes::new(prepared.modseq, prepared.changed_at_unix_ms);
        let mut rename = tx.statement("UPDATE mailboxes SET name = ?2 WHERE id = ?1")?;
        for mailbox in &prepared.renamed {
            rename.execute((number(mailbox.id), mailbox.name.as_str()))?;
            changes.mailbox(mailbox.id, Change::Updated);
        }
        insert(tx, &prepared.created, &mut changes)?;
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        let first = std::num::NonZeroU64::MIN;
        Self(Stage::Prepared(PreparedNames {
            modseq: 12,
            changed_at_unix_ms: 1_796_515_207_000,
            renamed: vec![Renamed {
                id: MailboxId::from_allocated(first.saturating_add(7)),
                name: MailboxName::from_stored("Old/Rust".to_owned()),
            }],
            created: vec![golden_mailbox(9, "Old")],
        }))
    }
}

/// Sets whether a User wants to see a Mailbox in the lists of a client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SubscribeMailbox(Stage<AskedSubscription, PreparedSubscription>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct AskedSubscription {
    mailbox: MailboxId,
    subscribed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PreparedSubscription {
    modseq: u64,
    changed_at_unix_ms: i64,
    mailbox: MailboxId,
    subscribed: bool,
}

impl SubscribeMailbox {
    pub(crate) fn asked(mailbox: MailboxId, subscribed: bool) -> Self {
        Self(Stage::Asked(AskedSubscription {
            mailbox,
            subscribed,
        }))
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let AskedSubscription {
            mailbox,
            subscribed,
        } = self.0.asked()?;
        FoundMailbox::find(prepare, mailbox)?;
        Ok(Self(Stage::Prepared(PreparedSubscription {
            modseq: prepare.seq().get(),
            changed_at_unix_ms: prepare.at_unix_ms(),
            mailbox,
            subscribed,
        })))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let sql = if prepared.subscribed {
            "DELETE FROM unsubscribed WHERE mailbox_id = ?1"
        } else {
            "INSERT INTO unsubscribed (mailbox_id) VALUES (?1) ON CONFLICT DO NOTHING"
        };
        let mut changes = Changes::new(prepared.modseq, prepared.changed_at_unix_ms);
        if tx.execute(sql, [number(prepared.mailbox)])? > 0 {
            changes.mailbox(prepared.mailbox, Change::Updated);
        }
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        Self(Stage::Prepared(PreparedSubscription {
            modseq: 14,
            changed_at_unix_ms: 1_796_515_208_000,
            mailbox: MailboxId::from_allocated(std::num::NonZeroU64::MIN),
            subscribed: false,
        }))
    }
}

/// The Mailboxes below a name, whose plan a test reads.
pub(crate) const BELOW: &str = "SELECT id, name, role IS NOT NULL FROM mailboxes
     WHERE name > ?1 AND name < ?2 ORDER BY name";

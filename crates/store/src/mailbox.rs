//! The mailbox family (AD-7), owned by the store: the Mailboxes of an
//! account and the messages in them, in its `account.db`. One op gives a new
//! account the Mailboxes that have a role; the others are each in the module
//! named after what they do.

use serde::{Deserialize, Serialize};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

use crate::Store;
use crate::append_message::{AppendMessage, AppendedMessage};
use crate::change_flags::{ChangeFlags, FlagChange};
use crate::database::DatabaseName;
use crate::deliver_message::{self, DeliverMessage, NewMessage};
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::mail_change;
use crate::mailbox_change::{CreateMailbox, RenameMailbox, SubscribeMailbox};
use crate::mailbox_name::{MailboxName, MailboxNameError};
use crate::ops::{
    BlobReference, CodecError, DatabaseKind, OpFamily, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
use crate::prune_changes::{self, PruneChanges};
use crate::remove_messages::{DeleteMailbox, Removal, RemoveMessages};
use crate::stage::Stage;
use crate::transfer_messages::{Transfer, TransferMessages};
use crate::tx::{Prepare, Tx, TxError};

pub(crate) const MAILBOXES: &str = "mailboxes";
/// The one row holding the last UIDVALIDITY given in the account.
const UID_VALIDITY: &str = "mailbox_uid_validity";

/// The UID the first message of a Mailbox gets (RFC 9051, section 2.3.1.1).
pub(crate) const FIRST_UID: u32 = 1;

/// What a Mailbox is for, which clients read to find it whatever its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailboxRole {
    /// Where mail arrives.
    Inbox,
    /// Where mail taken for spam arrives.
    Junk,
    /// The mail the account sent.
    Sent,
    /// The mail being written.
    Drafts,
    /// The mail about to be destroyed.
    Trash,
    /// The mail kept out of the way.
    Archive,
}

impl MailboxRole {
    /// Every role; an account has one Mailbox of each.
    pub const ALL: [MailboxRole; 6] = [
        MailboxRole::Inbox,
        MailboxRole::Junk,
        MailboxRole::Sent,
        MailboxRole::Drafts,
        MailboxRole::Trash,
        MailboxRole::Archive,
    ];

    /// The role as stored, in the form of the mailbox name attributes IANA
    /// registers, which JMAP gives as it is.
    pub const fn as_str(self) -> &'static str {
        match self {
            MailboxRole::Inbox => "inbox",
            MailboxRole::Junk => "junk",
            MailboxRole::Sent => "sent",
            MailboxRole::Drafts => "drafts",
            MailboxRole::Trash => "trash",
            MailboxRole::Archive => "archive",
        }
    }

    /// The name a new account's Mailbox of this role has.
    pub const fn mailbox_name(self) -> &'static str {
        match self {
            MailboxRole::Inbox => "Inbox",
            MailboxRole::Junk => "Junk",
            MailboxRole::Sent => "Sent",
            MailboxRole::Drafts => "Drafts",
            MailboxRole::Trash => "Trash",
            MailboxRole::Archive => "Archive",
        }
    }
}

/// A Mailbox as the op creating it stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NewMailbox {
    id: MailboxId,
    name: String,
    role: String,
    uid_validity: u32,
    highest_modseq: u64,
}

/// Creates a Mailbox of each [`MailboxRole`] in an account that has none.
/// Its `prepare` resolves them, so it has a payload only once prepared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CreateRoleMailboxes(
    /// The first UIDVALIDITY, then the Mailboxes: none when the account got
    /// them from the same request before.
    Stage<u32, Vec<NewMailbox>>,
);

/// The ops of [`MailboxFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxOp {
    /// Variant 1.
    CreateRoleMailboxes(CreateRoleMailboxes),
    /// Variant 2.
    DeliverMessage(DeliverMessage),
    /// Variant 3.
    AppendMessage(AppendMessage),
    /// Variant 4.
    ChangeFlags(ChangeFlags),
    /// Variant 5.
    CopyMessages(TransferMessages),
    /// Variant 6.
    MoveMessages(TransferMessages),
    /// Variant 7.
    RemoveMessages(RemoveMessages),
    /// Variant 8.
    CreateMailbox(CreateMailbox),
    /// Variant 9.
    RenameMailbox(RenameMailbox),
    /// Variant 10.
    DeleteMailbox(DeleteMailbox),
    /// Variant 11.
    SubscribeMailbox(SubscribeMailbox),
    /// Variant 12, which only [`Store::prune_changes`] and
    /// [`Store::next_records_to_forget`] make.
    PruneChanges(PruneChanges),
}

impl MailboxOp {
    /// The op that gives a new account its Mailboxes, the first one the
    /// UIDVALIDITY `first_uid_validity` and each other one more than the one
    /// before. Asked again of the same account with the same value, it
    /// changes nothing.
    pub fn create_role_mailboxes(first_uid_validity: u32) -> Self {
        MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Asked(first_uid_validity)))
    }

    /// The op that puts `message` in the Mailbox of the account that has
    /// `role`, with the bytes of the verdict that says why, which are
    /// [`SPAM_RECORD_MAX_BYTES`](tabellarius_types::limits::SPAM_RECORD_MAX_BYTES)
    /// at most. Only the crate `delivery` calls it (AD-28), so that no message
    /// skips a step of the pipeline: a policy test finds any other caller.
    pub fn deliver_message(
        message: NewMessage,
        role: MailboxRole,
        verdict: Option<Vec<u8>>,
    ) -> Self {
        MailboxOp::DeliverMessage(DeliverMessage::asked(message, role, verdict))
    }

    /// The op that puts `message` in a Mailbox of the account. Only the crate
    /// `delivery` calls it, as for [`MailboxOp::deliver_message`].
    pub fn append_message(message: AppendedMessage) -> Self {
        MailboxOp::AppendMessage(AppendMessage::asked(message))
    }

    /// The op that makes `change` to the messages `uids` of `mailbox`.
    ///
    /// Here and in every op that takes UIDs, one that names no message is
    /// passed over, one named twice counts once, and more than
    /// [`MAIL_OP_MESSAGES_MAX`](tabellarius_types::limits::MAIL_OP_MESSAGES_MAX)
    /// are refused ([`MailboxError::TooManyMessages`]): the caller pushes an
    /// op for each slice of them, in one batch when all or none must be done.
    pub fn change_flags(mailbox: MailboxId, uids: Vec<u32>, change: FlagChange) -> Self {
        MailboxOp::ChangeFlags(ChangeFlags::asked(mailbox, uids, change))
    }

    /// The same, but it passes over a message that changed after the MODSEQ
    /// `unchanged_since`, as the op finds it and not as its caller did:
    /// [`ChangeFlags::modified`] tells which.
    pub fn change_flags_unchanged_since(
        mailbox: MailboxId,
        uids: Vec<u32>,
        change: FlagChange,
        unchanged_since: u64,
    ) -> Self {
        let op = ChangeFlags::asked(mailbox, uids, change).unchanged_since(unchanged_since);
        MailboxOp::ChangeFlags(op)
    }

    /// The op that puts the messages `uids` of `from` in `to` too.
    pub fn copy_messages(from: MailboxId, to: MailboxId, uids: Vec<u32>) -> Self {
        MailboxOp::CopyMessages(TransferMessages::asked(from, to, uids))
    }

    /// The op that puts the messages `uids` of `from` in `to` instead.
    pub fn move_messages(from: MailboxId, to: MailboxId, uids: Vec<u32>) -> Self {
        MailboxOp::MoveMessages(TransferMessages::asked(from, to, uids))
    }

    /// The op that takes out of `mailbox` those of the messages `uids` that
    /// are marked `\Deleted` there.
    pub fn expunge(mailbox: MailboxId, uids: Vec<u32>) -> Self {
        MailboxOp::RemoveMessages(RemoveMessages::asked(mailbox, uids, Removal::Marked))
    }

    /// The op that takes the messages `uids` out of `mailbox`, marked or not.
    pub fn remove_messages(mailbox: MailboxId, uids: Vec<u32>) -> Self {
        MailboxOp::RemoveMessages(RemoveMessages::asked(mailbox, uids, Removal::Named))
    }

    /// The same, for a Mailbox that is to be deleted next: it is refused, and
    /// removes nothing, for what [`MailboxOp::delete_mailbox`] is refused for,
    /// but for the number of messages.
    pub fn remove_before_deletion(mailbox: MailboxId, uids: Vec<u32>) -> Self {
        let op = RemoveMessages::asked(mailbox, uids, Removal::BeforeDeletion);
        MailboxOp::RemoveMessages(op)
    }

    /// The op that creates the Mailbox `name`, and those above it.
    pub fn create_mailbox(name: MailboxName) -> Self {
        MailboxOp::CreateMailbox(CreateMailbox::asked(name))
    }

    /// The op that calls `mailbox` `name`, and those below it accordingly.
    pub fn rename_mailbox(mailbox: MailboxId, name: MailboxName) -> Self {
        MailboxOp::RenameMailbox(RenameMailbox::asked(mailbox, name))
    }

    /// The op that deletes `mailbox`. While it has more messages than one op
    /// takes, the caller first commits a
    /// [`MailboxOp::remove_before_deletion`] for each slice of them, and what
    /// [`Store::next_records_to_forget`] gives. One batch of them all would
    /// keep the writer of the account for as long as the Mailbox is large.
    pub fn delete_mailbox(mailbox: MailboxId) -> Self {
        MailboxOp::DeleteMailbox(DeleteMailbox::asked(mailbox))
    }

    /// The op that subscribes the User to `mailbox`, or no longer.
    pub fn subscribe_mailbox(mailbox: MailboxId, subscribed: bool) -> Self {
        MailboxOp::SubscribeMailbox(SubscribeMailbox::asked(mailbox, subscribed))
    }
}

/// Why an op of the Mailboxes failed.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The account has Mailboxes already, from another request.
    #[error("the account has its Mailboxes already")]
    MailboxesExist,
    /// The account gave its last UIDVALIDITY, which has 32 bits.
    #[error("the account has no UIDVALIDITY left to give")]
    UidValidityExhausted,
    /// The op reached `apply` without what its `prepare` resolves.
    #[error("the op was not prepared")]
    NotPrepared,
    /// An op read from a log was submitted as a new one.
    #[error("the Mailboxes were created already")]
    CreatedAlready,
    /// A delivery read from a log was submitted as a new one.
    #[error("the message was delivered already")]
    DeliveredAlready,
    /// The verdict of a delivery is longer than one may be.
    #[error("a verdict of {length} bytes is longer than one may be")]
    VerdictTooLong {
        /// Its bytes.
        length: usize,
    },
    /// The account has no Mailbox to deliver to: what creates them did not
    /// complete yet.
    #[error("the account has no Mailboxes yet")]
    NoMailboxes,
    /// The Mailbox gave its last UID, which has 32 bits.
    #[error("the Mailbox has no UID left to give")]
    UidsExhausted,
    /// An op read from a log was submitted as a new one.
    #[error("the change was made already")]
    ChangedAlready,
    /// The account has no such Mailbox, or no longer.
    #[error("the account has no Mailbox {mailbox}")]
    NoSuchMailbox {
        /// The one that was named.
        mailbox: MailboxId,
    },
    /// Another Mailbox has the name.
    #[error("a Mailbox has this name already")]
    MailboxExists,
    /// A Mailbox with a role is not deleted.
    #[error("a Mailbox with a role cannot be deleted")]
    MailboxHasRole,
    /// A Mailbox with others below it is not deleted.
    #[error("the Mailbox has others below it")]
    MailboxHasChildren,
    /// The Inbox keeps its name.
    #[error("the Inbox cannot be renamed")]
    InboxRenamed,
    /// A Mailbox cannot go below itself.
    #[error("a Mailbox cannot be moved below itself")]
    RenamedBelowItself,
    /// A Mailbox with a role would be below Trash, where what is expunged is
    /// destroyed.
    #[error("a Mailbox with a role cannot be below Trash")]
    RoleBelowTrash,
    /// A Mailbox below the one renamed would have a name it cannot have.
    #[error(transparent)]
    Name(#[from] MailboxNameError),
    /// The account has as many Mailboxes as it may.
    #[error("the account has as many Mailboxes as it may")]
    TooManyMailboxes,
    /// The op names more messages than one may.
    #[error("the op names more messages than one may")]
    TooManyMessages,
    /// A message would have more keywords than it may.
    #[error("the message would have more keywords than it may")]
    TooManyKeywords,
    /// What the row of a message holds could not be encoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// The UIDVALIDITY to give when `wanted` is asked for: that one, or the first
/// above `last`, the last one given in the account, when it is not above it.
pub(crate) fn next_uid_validity(wanted: u32, last: Option<u32>) -> Option<u32> {
    let above_last = last.unwrap_or(0).checked_add(1)?;
    Some(wanted.max(above_last))
}

fn prepare_role_mailboxes(
    first_uid_validity: u32,
    prepare: &mut Prepare<'_>,
) -> Result<Vec<NewMailbox>, MailboxError> {
    // Only this very request gave a Mailbox the value it asks for.
    let from_this_request = prepare.query_optional(
        "SELECT max(uid_validity = ?1) FROM mailboxes HAVING count(*) > 0",
        [first_uid_validity],
        |row| row.get(0),
    )?;
    match from_this_request {
        None => {}
        Some(true) => return Ok(Vec::new()),
        Some(false) => return Err(MailboxError::MailboxesExist),
    }
    let mut last = prepare.query_optional("SELECT last FROM mailbox_uid_validity", [], |row| {
        row.get::<_, u32>(0)
    })?;
    let mut mailboxes = Vec::with_capacity(MailboxRole::ALL.len());
    for role in MailboxRole::ALL {
        let uid_validity = next_uid_validity(first_uid_validity, last)
            .ok_or(MailboxError::UidValidityExhausted)?;
        last = Some(uid_validity);
        mailboxes.push(NewMailbox {
            id: prepare.allocate(MAILBOXES)?,
            name: role.mailbox_name().to_owned(),
            role: role.as_str().to_owned(),
            uid_validity,
            highest_modseq: prepare.seq().get(),
        });
    }
    Ok(mailboxes)
}

impl CreateRoleMailboxes {
    fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let mailboxes = self.0.prepared()?;
        let last = mailboxes.iter().map(|mailbox| mailbox.uid_validity).max();
        let Some(last) = last else {
            return Ok(());
        };
        for mailbox in mailboxes {
            tx.execute(
                "INSERT INTO mailboxes (id, name, role, uid_validity, uid_next, highest_modseq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    mailbox.id.allocated().get().cast_signed(),
                    &mailbox.name,
                    &mailbox.role,
                    mailbox.uid_validity,
                    FIRST_UID,
                    mailbox.highest_modseq.cast_signed(),
                ),
            )?;
        }
        tx.execute(
            "INSERT INTO mailbox_uid_validity (id, last) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET last = excluded.last",
            [last],
        )?;
        Ok(())
    }
}

impl Store {
    /// Whether the database of `account` holds its Mailboxes. One that is not
    /// there is not created.
    pub async fn has_mailboxes(&self, account: AccountId) -> Result<bool, StoreError> {
        if !self.is_account_stored(account).await? {
            return Ok(false);
        }
        self.read(DatabaseName::Account(account), |connection| {
            connection.query_row("SELECT EXISTS (SELECT 1 FROM mailboxes)", [], |row| {
                row.get(0)
            })
        })
        .await
    }

    /// Whether `account` has a database, which is not created for it.
    pub(crate) async fn is_account_stored(&self, account: AccountId) -> Result<bool, StoreError> {
        let name = DatabaseName::Account(account);
        let path = self.state()?.data_directory.join(name.relative_path());
        self.pool
            .run(move |_| Ok(std::fs::metadata(path).is_ok_and(|file| file.len() > 0)))
            .await
    }
}

const MAILBOX_TABLES: [Table; 2] = [
    Table {
        name: MAILBOXES,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mailboxes (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name TEXT NOT NULL UNIQUE,
                     role TEXT UNIQUE,
                     uid_validity INTEGER NOT NULL UNIQUE
                         CHECK (uid_validity BETWEEN 1 AND 4294967295),
                     uid_next INTEGER NOT NULL
                         CHECK (uid_next BETWEEN 1 AND 4294967295),
                     highest_modseq INTEGER NOT NULL CHECK (highest_modseq > 0)
                 ) STRICT;",
        keyed_hash: None,
    },
    // Apart from the Mailboxes, whose deletion must not give a value
    // back.
    Table {
        name: UID_VALIDITY,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mailbox_uid_validity (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     last INTEGER NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    },
];

const MAILBOX_LIFECYCLE: [TableLifecycle; 2] = [
    TableLifecycle {
        table: MAILBOXES,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::WhileAccountExists,
            deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
        },
        residue: Some(OpLogResidue {
            what: "the ops that created and renamed the Mailboxes of a destroyed account, and deleted Mailboxes, with their names",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    },
    TableLifecycle {
        table: UID_VALIDITY,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        residue: None,
    },
];

/// Both lists in one: a family names all it owns in one place.
const fn joined<T: Copy, const FIRST: usize, const SECOND: usize, const ALL: usize>(
    first: [T; FIRST],
    second: [T; SECOND],
) -> [T; ALL] {
    assert!(FIRST + SECOND == ALL);
    let mut all = [first[0]; ALL];
    let mut index = 0;
    while index < ALL {
        all[index] = if index < FIRST {
            first[index]
        } else {
            second[index - FIRST]
        };
        index += 1;
    }
    all
}

/// Every op but the last grows storage: even a removal adds the UIDs that
/// vanished.
const fn variant(number: u16, name: &'static str) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Account,
        storage: StorageEffect::Grows,
        derived: &[],
    }
}

/// An op that may move messages, whose version 2 says where they are since.
const fn moves(number: u16, name: &'static str) -> Variant {
    Variant {
        version: 2,
        ..variant(number, name)
    }
}

/// The store's mailbox family.
pub struct MailboxFamily;

impl OpFamily for MailboxFamily {
    const ID: FamilyId = FamilyId::MAILBOX;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "CreateRoleMailboxes"),
        // Version 2 has the verdict.
        Variant {
            version: 2,
            ..variant(2, "DeliverMessage")
        },
        moves(3, "AppendMessage"),
        moves(4, "ChangeFlags"),
        moves(5, "CopyMessages"),
        moves(6, "MoveMessages"),
        moves(7, "RemoveMessages"),
        variant(8, "CreateMailbox"),
        variant(9, "RenameMailbox"),
        moves(10, "DeleteMailbox"),
        variant(11, "SubscribeMailbox"),
        // The floor of a Mailbox takes less room than the records it stands
        // for, and a disk that is nearly full needs them gone.
        Variant {
            storage: StorageEffect::DoesNotGrow,
            ..variant(12, "PruneChanges")
        },
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = deliver_message::BLOB_REFERENCES;
    const TABLES: &'static [Table] = &joined::<_, 12, 2, 14>(
        joined::<_, 8, 4, 12>(
            joined::<_, 2, 6, 8>(MAILBOX_TABLES, deliver_message::TABLES),
            mail_change::TABLES,
        ),
        prune_changes::TABLES,
    );
    const LIFECYCLE: &'static [TableLifecycle] = &joined::<_, 12, 2, 14>(
        joined::<_, 8, 4, 12>(
            joined::<_, 2, 6, 8>(MAILBOX_LIFECYCLE, deliver_message::LIFECYCLE),
            mail_change::LIFECYCLE,
        ),
        prune_changes::LIFECYCLE,
    );

    type Op = MailboxOp;
    type Error = MailboxError;

    fn variant(op: &MailboxOp) -> u16 {
        match op {
            MailboxOp::CreateRoleMailboxes(_) => 1,
            MailboxOp::DeliverMessage(_) => 2,
            MailboxOp::AppendMessage(_) => 3,
            MailboxOp::ChangeFlags(_) => 4,
            MailboxOp::CopyMessages(_) => 5,
            MailboxOp::MoveMessages(_) => 6,
            MailboxOp::RemoveMessages(_) => 7,
            MailboxOp::CreateMailbox(_) => 8,
            MailboxOp::RenameMailbox(_) => 9,
            MailboxOp::DeleteMailbox(_) => 10,
            MailboxOp::SubscribeMailbox(_) => 11,
            MailboxOp::PruneChanges(_) => 12,
        }
    }

    fn encode(op: &MailboxOp) -> Result<Vec<u8>, CodecError> {
        match op {
            MailboxOp::CreateRoleMailboxes(payload) => encode_payload(payload),
            MailboxOp::DeliverMessage(payload) => encode_payload(payload),
            MailboxOp::AppendMessage(payload) => encode_payload(payload),
            MailboxOp::ChangeFlags(payload) => encode_payload(payload),
            MailboxOp::CopyMessages(payload) => encode_payload(payload),
            MailboxOp::MoveMessages(payload) => encode_payload(payload),
            MailboxOp::RemoveMessages(payload) => encode_payload(payload),
            MailboxOp::CreateMailbox(payload) => encode_payload(payload),
            MailboxOp::RenameMailbox(payload) => encode_payload(payload),
            MailboxOp::DeleteMailbox(payload) => encode_payload(payload),
            MailboxOp::SubscribeMailbox(payload) => encode_payload(payload),
            MailboxOp::PruneChanges(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<MailboxOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(MailboxOp::CreateRoleMailboxes),
            (2, 1) => DeliverMessage::decode_v1(payload).map(MailboxOp::DeliverMessage),
            (2, 2) => decode_payload(payload).map(MailboxOp::DeliverMessage),
            (3, 1) => AppendMessage::decode_v1(payload).map(MailboxOp::AppendMessage),
            (3, 2) => decode_payload(payload).map(MailboxOp::AppendMessage),
            (4, 1) => ChangeFlags::decode_v1(payload).map(MailboxOp::ChangeFlags),
            (4, 2) => decode_payload(payload).map(MailboxOp::ChangeFlags),
            (5, 1) => TransferMessages::decode_v1(payload).map(MailboxOp::CopyMessages),
            (5, 2) => decode_payload(payload).map(MailboxOp::CopyMessages),
            (6, 1) => TransferMessages::decode_v1(payload).map(MailboxOp::MoveMessages),
            (6, 2) => decode_payload(payload).map(MailboxOp::MoveMessages),
            (7, 1) => RemoveMessages::decode_v1(payload).map(MailboxOp::RemoveMessages),
            (7, 2) => decode_payload(payload).map(MailboxOp::RemoveMessages),
            (8, 1) => decode_payload(payload).map(MailboxOp::CreateMailbox),
            (9, 1) => decode_payload(payload).map(MailboxOp::RenameMailbox),
            (10, 1) => DeleteMailbox::decode_v1(payload).map(MailboxOp::DeleteMailbox),
            (10, 2) => decode_payload(payload).map(MailboxOp::DeleteMailbox),
            (11, 1) => decode_payload(payload).map(MailboxOp::SubscribeMailbox),
            (12, 1) => decode_payload(payload).map(MailboxOp::PruneChanges),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: MailboxOp, prepare: &mut Prepare<'_>) -> Result<MailboxOp, MailboxError> {
        Ok(match op {
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Asked(first))) => {
                let mailboxes = prepare_role_mailboxes(first, prepare)?;
                let prepared = CreateRoleMailboxes(Stage::Prepared(mailboxes));
                MailboxOp::CreateRoleMailboxes(prepared)
            }
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Prepared(_))) => {
                return Err(MailboxError::CreatedAlready);
            }
            MailboxOp::DeliverMessage(op) => MailboxOp::DeliverMessage(op.prepare(prepare)?),
            MailboxOp::AppendMessage(op) => MailboxOp::AppendMessage(op.prepare(prepare)?),
            MailboxOp::ChangeFlags(op) => MailboxOp::ChangeFlags(op.prepare(prepare)?),
            MailboxOp::CopyMessages(op) => {
                MailboxOp::CopyMessages(op.prepare(Transfer::Copy, prepare)?)
            }
            MailboxOp::MoveMessages(op) => {
                MailboxOp::MoveMessages(op.prepare(Transfer::Move, prepare)?)
            }
            MailboxOp::RemoveMessages(op) => MailboxOp::RemoveMessages(op.prepare(prepare)?),
            MailboxOp::CreateMailbox(op) => MailboxOp::CreateMailbox(op.prepare(prepare)?),
            MailboxOp::RenameMailbox(op) => MailboxOp::RenameMailbox(op.prepare(prepare)?),
            MailboxOp::DeleteMailbox(op) => MailboxOp::DeleteMailbox(op.prepare(prepare)?),
            MailboxOp::SubscribeMailbox(op) => MailboxOp::SubscribeMailbox(op.prepare(prepare)?),
            MailboxOp::PruneChanges(op) => MailboxOp::PruneChanges(op.prepare(prepare)?),
        })
    }

    fn apply(op: &MailboxOp, tx: &Tx<'_>) -> Result<(), MailboxError> {
        match op {
            MailboxOp::CreateRoleMailboxes(op) => op.apply(tx),
            MailboxOp::DeliverMessage(op) => op.apply(tx),
            MailboxOp::AppendMessage(op) => op.apply(tx),
            MailboxOp::ChangeFlags(op) => op.apply(tx),
            MailboxOp::CopyMessages(op) => op.apply(Transfer::Copy, tx),
            MailboxOp::MoveMessages(op) => op.apply(Transfer::Move, tx),
            MailboxOp::RemoveMessages(op) => op.apply(tx),
            MailboxOp::CreateMailbox(op) => op.apply(tx),
            MailboxOp::RenameMailbox(op) => op.apply(tx),
            MailboxOp::DeleteMailbox(op) => op.apply(tx),
            MailboxOp::SubscribeMailbox(op) => op.apply(tx),
            MailboxOp::PruneChanges(op) => op.apply(tx),
        }
    }

    fn golden_samples() -> Vec<MailboxOp> {
        let first = std::num::NonZeroU64::MIN;
        let mailboxes = [MailboxRole::Inbox, MailboxRole::Junk]
            .into_iter()
            .zip(0u32..)
            .map(|(role, place)| NewMailbox {
                id: MailboxId::from_allocated(first.saturating_add(u64::from(place))),
                name: role.mailbox_name().to_owned(),
                role: role.as_str().to_owned(),
                uid_validity: 1_796_515_200 + place, // 2026-12-06T00:00:00Z
                highest_modseq: 1,
            })
            .collect();
        vec![
            MailboxOp::CreateRoleMailboxes(CreateRoleMailboxes(Stage::Prepared(mailboxes))),
            MailboxOp::DeliverMessage(DeliverMessage::golden_sample()),
            MailboxOp::AppendMessage(AppendMessage::golden_sample()),
            MailboxOp::ChangeFlags(ChangeFlags::golden_sample()),
            MailboxOp::CopyMessages(TransferMessages::golden_sample(Transfer::Copy)),
            MailboxOp::MoveMessages(TransferMessages::golden_sample(Transfer::Move)),
            MailboxOp::RemoveMessages(RemoveMessages::golden_sample()),
            MailboxOp::CreateMailbox(CreateMailbox::golden_sample()),
            MailboxOp::RenameMailbox(RenameMailbox::golden_sample()),
            MailboxOp::DeleteMailbox(DeleteMailbox::golden_sample()),
            MailboxOp::SubscribeMailbox(SubscribeMailbox::golden_sample()),
            MailboxOp::PruneChanges(PruneChanges::golden_sample()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::path::PathBuf;
    use std::sync::Arc;

    use tabellarius_types::actor::{Actor, Origin, Principal};
    use tabellarius_types::{Clock, ManualClock};

    use super::*;
    use crate::test_families::{create_test_account, test_master_keys};
    use crate::{Batch, KeyringFamily, OpFailure, Registry, SequenceFamily};

    const AT: i64 = 1_796_515_200_000;

    /// Never zero, never a value again.
    #[test]
    fn a_uid_validity_is_the_one_asked_for_unless_a_later_one_was_given() {
        for (wanted, last, given) in [
            (0, None, Some(1)),
            (5, None, Some(5)),
            (5, Some(4), Some(5)),
            (5, Some(5), Some(6)),
            (5, Some(7), Some(8)),
            (5, Some(u32::MAX), None),
        ] {
            assert_eq!(next_uid_validity(wanted, last), given, "{wanted} {last:?}");
        }
    }

    struct Site {
        root: PathBuf,
        store: Option<Store>,
    }

    impl Drop for Site {
        fn drop(&mut self) {
            drop(self.store.take());
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The Mailboxes of the one account, a line each.
    type Listed = Vec<(String, String, u32, u32, i64)>;

    impl Site {
        async fn open(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("tabellarius-{label}-{}", std::process::id()));
            let data = root.join("data");
            std::fs::create_dir_all(&data).expect("created");
            let registry = Registry::builder()
                .family::<KeyringFamily>()
                .family::<SequenceFamily>()
                .family::<MailboxFamily>()
                .build()
                .expect("families");
            let keys = test_master_keys(&root.join("credentials")).expect("the test KEK");
            let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(AT));
            let store = Store::open(data, keys, Arc::new(registry), clock)
                .await
                .expect("opened");
            create_test_account(&store, account())
                .await
                .expect("created");
            Self {
                root,
                store: Some(store),
            }
        }

        fn store(&self) -> &Store {
            self.store.as_ref().expect("open")
        }

        async fn create(&self, first_uid_validity: u32) -> Result<(), StoreError> {
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
            batch.push::<MailboxFamily>(MailboxOp::create_role_mailboxes(first_uid_validity));
            self.store().submit(database(), batch).await.map(drop)
        }

        async fn listed(&self) -> Listed {
            self.store()
                .read(database(), |connection| {
                    connection
                        .prepare(
                            "SELECT name, role, uid_validity, uid_next, highest_modseq
                             FROM mailboxes ORDER BY id",
                        )?
                        .query_map([], |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                            ))
                        })?
                        .collect()
                })
                .await
                .expect("read")
        }
    }

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(test);
    }

    fn account() -> AccountId {
        AccountId::from_allocated(NonZeroU64::MIN)
    }

    fn database() -> DatabaseName {
        DatabaseName::Account(account())
    }

    #[test]
    fn an_account_gets_a_mailbox_of_each_role_once() {
        run(async {
            let site = Site::open("role-mailboxes").await;
            let has = async || site.store().has_mailboxes(account()).await.expect("read");
            assert!(!has().await);
            let open = site.store().open_accounts().expect("open");
            let nobody = AccountId::from_allocated(NonZeroU64::MAX);
            let there = site.store().has_mailboxes(nobody).await;
            assert!(!there.expect("answered"));
            assert_eq!(
                site.store().open_accounts().expect("open"),
                open,
                "asking creates no store"
            );
            site.create(7).await.expect("created");
            assert!(has().await);
            let listed = site.listed().await;
            let roles: Vec<(&str, &str)> = listed
                .iter()
                .map(|(name, role, ..)| (name.as_str(), role.as_str()))
                .collect();
            let expected = MailboxRole::ALL.map(|role| (role.mailbox_name(), role.as_str()));
            assert_eq!(roles, expected);
            let validities = listed.iter().map(|mailbox| mailbox.2);
            assert!(validities.eq((7..).take(listed.len())), "{listed:?}");
            assert!(listed.iter().all(|mailbox| mailbox.3 == FIRST_UID));
            let seq: i64 = site
                .store()
                .read(database(), |connection| {
                    connection.query_row("SELECT max(seq) FROM oplog", [], |row| row.get(0))
                })
                .await
                .expect("read");
            assert!(listed.iter().all(|mailbox| mailbox.4 == seq), "{listed:?}");

            site.create(7).await.expect("the same request");
            assert_eq!(site.listed().await, listed);
            let error = site.create(6).await.expect_err("refused");
            let StoreError::OpFailed {
                source: OpFailure::Prepare(source),
                ..
            } = error
            else {
                panic!("another failure: {error}");
            };
            assert!(matches!(
                source.downcast_ref(),
                Some(MailboxError::MailboxesExist)
            ));
            assert_eq!(site.listed().await, listed);
        });
    }

    /// Nothing deletes a Mailbox yet: the rows go by hand.
    #[test]
    fn a_uid_validity_is_not_given_again_once_its_mailbox_went() {
        run(async {
            let site = Site::open("uid-validity").await;
            site.create(7).await.expect("created");
            let first = site.listed().await;
            site.store()
                .tamper(database(), "DELETE FROM mailboxes")
                .await
                .expect("deleted");
            site.create(7).await.expect("created");
            let last = first.iter().map(|mailbox| mailbox.2).max();
            let second = site.listed().await;
            assert!(
                second.iter().all(|mailbox| Some(mailbox.2) > last),
                "{first:?} then {second:?}"
            );
        });
    }
}

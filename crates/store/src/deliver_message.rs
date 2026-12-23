//! `DeliverMessage`, the op that puts a message in an account (AD-7), and
//! the tables it writes. They belong to the mailbox family.
//!
//! Its `prepare` gives the message its place: the next UID of the Mailbox,
//! the MODSEQ, which is the position of the op, and the thread. Both only
//! ever grow, whatever the time the message was received. The op carries
//! what the row holds, never the message.
//!
//! **The thread** is that of a message of the account the new one answers:
//! the one named latest in `References`, then in `In-Reply-To`, that has the
//! same base subject. Without one the message starts a thread. A message
//! never changes thread, so one whose original arrives later stays alone,
//! and two threads one message names stay two. When several messages have
//! the identifier that is named, the one that arrived first counts: a
//! message sent later under the identifier of another draws no reply away
//! from it. Each name costs one step in an index, and there are at most
//! [`THREAD_CANDIDATES_MAX`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use tabellarius_crypto::BlobId;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId, ThreadId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{CHANGE_LOG_RETENTION, MIME_IDENTIFIERS_MAX};
use tabellarius_types::peer::OriginalClient;

use crate::Store;
use crate::blobs::WrittenBlob;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::mailbox::{MailboxError, MailboxRole};
use crate::message::{MessageDetails, MessageFields, MessageMetadata};
use crate::ops::{BlobKind, BlobReference, DatabaseKind, Table};
use crate::tx::{Prepare, Tx};

const MESSAGES: &str = "messages";
const THREADS: &str = "threads";
const MEMBERSHIPS: &str = "memberships";
const KEYWORDS: &str = "keywords";
const CHANGELOG: &str = "changelog";

/// The messages a new one may name as those it answers: as many as are read
/// of each of the two headers.
pub(crate) const THREAD_CANDIDATES_MAX: usize = 2 * MIME_IDENTIFIERS_MAX;

/// The thread of the first message there is with an identifier and a base
/// subject.
pub(crate) const THREAD_OF: &str = "SELECT thread_id FROM messages
     WHERE header_message_id = ?1 AND base_subject = ?2 ORDER BY id LIMIT 1";

/// A message to deliver, whose blob is stored. Its debug form has no text of
/// the message.
#[derive(Clone, PartialEq, Eq)]
pub struct NewMessage {
    /// The blob of its bytes, in the account it is delivered to.
    pub blob: WrittenBlob<BlobId>,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// The client it came from, as far as it is known, for the checks of the
    /// sender. Nothing is known for what no client sent. Whoever received the
    /// message bounded the name.
    pub client: OriginalClient,
    /// What its row says of it.
    pub metadata: MessageMetadata,
    /// The identifiers of the messages it answers, the likeliest first: only
    /// the choice of the thread reads them.
    pub answers: Vec<String>,
}

impl fmt::Debug for NewMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            blob,
            received_at_unix_ms,
            client,
            metadata,
            answers,
        } = self;
        formatter
            .debug_struct("NewMessage")
            .field("blob", blob)
            .field("received_at_unix_ms", received_at_unix_ms)
            .field("client", client)
            .field("metadata", metadata)
            .field("answers", &answers.len())
            .finish()
    }
}

/// Where a message was put.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredMessage {
    /// The message.
    pub id: MessageId,
    /// Its thread.
    pub thread: ThreadId,
    /// The Mailbox it is in.
    pub mailbox: MailboxId,
    /// Its UID there.
    pub uid: u32,
    /// Its MODSEQ there.
    pub modseq: u64,
}

/// Puts a message in the Inbox of an account. Its `prepare` finds its place,
/// so it has a payload only once prepared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliverMessage(Stage);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Asked(Box<NewMessage>),
    Prepared(Box<Prepared>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    place: DeliveredMessage,
    /// Whether the thread starts with the message.
    new_thread: bool,
    /// The text form of the blob's id.
    blob: String,
    size: u64,
    received_at_unix_ms: i64,
    /// When the change was made, which its entries in the change log keep.
    changed_at_unix_ms: i64,
    client: OriginalClient,
    metadata: MessageMetadata,
}

impl Serialize for DeliverMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Stage::Asked(_) => Err(ser::Error::custom(MailboxError::NotPrepared)),
            Stage::Prepared(prepared) => prepared.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for DeliverMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Box::deserialize(deserializer).map(|prepared| Self(Stage::Prepared(prepared)))
    }
}

/// The thread of the first of `answers` the account has a message of with
/// this base subject.
fn thread_answered(
    answers: &[String],
    base_subject: &str,
    prepare: &Prepare<'_>,
) -> Result<Option<ThreadId>, MailboxError> {
    for message_id in answers.iter().take(THREAD_CANDIDATES_MAX) {
        let thread =
            prepare.query_optional(THREAD_OF, [message_id.as_str(), base_subject], |row| {
                id_at(row, 0)
            })?;
        if thread.is_some() {
            return Ok(thread);
        }
    }
    Ok(None)
}

impl DeliverMessage {
    pub(crate) fn asked(message: NewMessage) -> Self {
        Self(Stage::Asked(Box::new(message)))
    }

    /// Where the message was put, once the op is prepared.
    pub fn place(&self) -> Option<DeliveredMessage> {
        match &self.0 {
            Stage::Asked(_) => None,
            Stage::Prepared(prepared) => Some(prepared.place),
        }
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let Stage::Asked(message) = self.0 else {
            return Err(MailboxError::DeliveredAlready);
        };
        prepare.reference_account_blob(&message.blob.id)?;
        let (mailbox, uid) = prepare
            .query_optional(
                "SELECT id, uid_next FROM mailboxes WHERE role = ?1",
                [MailboxRole::Inbox.as_str()],
                |row| Ok((id_at(row, 0)?, row.get::<_, u32>(1)?)),
            )?
            .ok_or(MailboxError::NoMailboxes)?;
        // The last value stays the next UID of a full Mailbox: giving it
        // would leave none to announce.
        if uid == u32::MAX {
            return Err(MailboxError::UidsExhausted);
        }
        let base_subject = &message.metadata.fields().base_subject;
        let answered = thread_answered(&message.answers, base_subject, prepare)?;
        let thread = match answered {
            Some(thread) => thread,
            None => prepare.allocate(THREADS)?,
        };
        Ok(Self(Stage::Prepared(Box::new(Prepared {
            place: DeliveredMessage {
                id: prepare.allocate(MESSAGES)?,
                thread,
                mailbox,
                uid,
                modseq: prepare.seq().get(),
            },
            new_thread: answered.is_none(),
            blob: message.blob.id.to_string(),
            size: message.blob.length,
            received_at_unix_ms: message.received_at_unix_ms,
            changed_at_unix_ms: prepare.at_unix_ms(),
            client: message.client,
            metadata: message.metadata,
        }))))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let Stage::Prepared(prepared) = &self.0 else {
            return Err(MailboxError::NotPrepared);
        };
        let place = &prepared.place;
        let (id, thread) = (number(place.id), number(place.thread));
        let mailbox = number(place.mailbox);
        let modseq = place.modseq.cast_signed();
        if prepared.new_thread {
            tx.execute("INSERT INTO threads (id) VALUES (?1)", [thread])?;
        }
        let fields = prepared.metadata.fields();
        tx.execute(
            "INSERT INTO messages (id, thread_id, blob_id, size, received_at,
                                   client_address, client_name,
                                   header_message_id, base_subject, details)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            (
                id,
                thread,
                &prepared.blob,
                prepared.size.cast_signed(),
                prepared.received_at_unix_ms,
                prepared.client.address.map(|address| address.to_string()),
                &prepared.client.helo,
                &fields.message_id,
                &fields.base_subject,
                fields.details.to_stored()?,
            ),
        )?;
        tx.execute(
            "INSERT INTO memberships (mailbox_id, uid, message_id, modseq, received_at, deleted)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            (mailbox, place.uid, id, modseq, prepared.received_at_unix_ms),
        )?;
        tx.execute(
            "UPDATE mailboxes SET uid_next = ?2 + 1, highest_modseq = ?3 WHERE id = ?1",
            (mailbox, place.uid, modseq),
        )?;
        let thread_change = if prepared.new_thread {
            Change::Created
        } else {
            Change::Updated
        };
        for (kind, object, change) in [
            (ObjectType::Email, id, Change::Created),
            (ObjectType::Thread, thread, thread_change),
            (ObjectType::Mailbox, mailbox, Change::Updated),
        ] {
            tx.execute(
                "INSERT INTO changelog (seq, type, object_id, change, changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (
                    modseq,
                    kind.as_str(),
                    object,
                    change.as_str(),
                    prepared.changed_at_unix_ms,
                ),
            )?;
        }
        Ok(())
    }

    pub(crate) fn golden_sample() -> Self {
        let first = std::num::NonZeroU64::MIN;
        let details = MessageDetails {
            subject: "Re: Lunch".to_owned(),
            preview: "At noon".to_owned(),
            ..MessageDetails::default()
        };
        Self(Stage::Prepared(Box::new(Prepared {
            place: DeliveredMessage {
                id: MessageId::from_allocated(first.saturating_add(1)),
                thread: ThreadId::from_allocated(first),
                mailbox: MailboxId::from_allocated(first),
                uid: 2,
                modseq: 3,
            },
            new_thread: false,
            blob: "a".repeat(tabellarius_types::id::ID256_TEXT_LEN),
            size: 75_000,
            received_at_unix_ms: 1_796_515_200_000, // 2026-12-06T00:00:00Z
            changed_at_unix_ms: 1_796_515_201_000,
            client: OriginalClient {
                address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                helo: Some("client.example.net".to_owned()),
            },
            metadata: MessageMetadata::fit(MessageFields {
                message_id: Some("2@example.org".to_owned()),
                base_subject: "lunch".to_owned(),
                details,
            }),
        })))
    }
}

/// The types of object the change log names, as JMAP calls them (RFC 8621).
#[derive(Clone, Copy)]
enum ObjectType {
    Email,
    Thread,
    Mailbox,
}

impl ObjectType {
    const fn as_str(self) -> &'static str {
        match self {
            ObjectType::Email => "Email",
            ObjectType::Thread => "Thread",
            ObjectType::Mailbox => "Mailbox",
        }
    }
}

/// What happened to an object, in the words of RFC 8620 (section 5.2).
#[derive(Clone, Copy)]
enum Change {
    Created,
    Updated,
}

impl Change {
    const fn as_str(self) -> &'static str {
        match self {
            Change::Created => "created",
            Change::Updated => "updated",
        }
    }
}

fn number(id: impl AllocatedId) -> i64 {
    id.allocated().get().cast_signed()
}

fn id_at<Id: AllocatedId>(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Id> {
    row.get::<_, i64>(index).and_then(|value| {
        std::num::NonZeroU64::new(value.cast_unsigned())
            .map(Id::from_allocated)
            .ok_or(rusqlite::Error::IntegralValueOutOfRange(index, value))
    })
}

fn unreadable(
    index: usize,
    kind: rusqlite::types::Type,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(index, kind, Box::new(error))
}

/// A message as the rows of its account hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    /// Its thread.
    pub thread: ThreadId,
    /// The blob of its bytes.
    pub blob: BlobId,
    /// How many there are.
    pub size: u64,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// The client it came from, as far as it is known.
    pub client: OriginalClient,
    /// What it says about itself.
    pub fields: MessageFields,
}

impl Store {
    /// The rows of message `id` of `account`, or `None` when the account has
    /// no such message.
    pub async fn message(
        &self,
        account: AccountId,
        id: MessageId,
    ) -> Result<Option<StoredMessage>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            use rusqlite::OptionalExtension;
            use rusqlite::types::Type;
            connection
                .query_row(
                    "SELECT thread_id, blob_id, size, received_at, header_message_id,
                            base_subject, details, client_address, client_name
                     FROM messages WHERE id = ?1",
                    [number(id)],
                    |row| {
                        let blob: String = row.get(1)?;
                        let details: Vec<u8> = row.get(6)?;
                        let address: Option<String> = row.get(7)?;
                        let address = address.map(|address| address.parse()).transpose();
                        Ok(StoredMessage {
                            thread: id_at(row, 0)?,
                            blob: blob
                                .parse()
                                .map_err(|error| unreadable(1, Type::Text, error))?,
                            size: row.get::<_, i64>(2)?.cast_unsigned(),
                            received_at_unix_ms: row.get(3)?,
                            client: OriginalClient {
                                address: address
                                    .map_err(|error| unreadable(7, Type::Text, error))?,
                                helo: row.get(8)?,
                            },
                            fields: MessageFields {
                                message_id: row.get(4)?,
                                base_subject: row.get(5)?,
                                details: MessageDetails::from_stored(&details)
                                    .map_err(|error| unreadable(6, Type::Blob, error))?,
                            },
                        })
                    },
                )
                .optional()
        })
        .await
    }
}

pub(crate) const BLOB_REFERENCES: &[BlobReference] = &[BlobReference {
    table: MESSAGES,
    column: "blob_id",
    kind: BlobKind::Account,
}];

pub(crate) const TABLES: [Table; 5] = [
    // Rows of their own, so that a thread keeps its id while messages come
    // and go, and no other gets it.
    Table {
        name: THREADS,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE threads (
                     id INTEGER PRIMARY KEY AUTOINCREMENT
                 ) STRICT;",
        keyed_hash: None,
    },
    Table {
        name: MESSAGES,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE messages (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     thread_id INTEGER NOT NULL REFERENCES threads (id),
                     blob_id TEXT NOT NULL,
                     size INTEGER NOT NULL CHECK (size >= 0),
                     received_at INTEGER NOT NULL,
                     client_address TEXT,
                     client_name TEXT,
                     header_message_id TEXT,
                     base_subject TEXT NOT NULL,
                     details BLOB NOT NULL
                 ) STRICT;
                 CREATE INDEX messages_by_thread ON messages (thread_id);
                 CREATE INDEX messages_by_blob ON messages (blob_id);
                 CREATE INDEX messages_by_message_id
                     ON messages (header_message_id, base_subject)
                     WHERE header_message_id IS NOT NULL;",
        keyed_hash: None,
    },
    // `\Deleted` belongs to the membership, every other flag to the message.
    // The time the message was received never changes: it is here too so that
    // a page of a Mailbox by date is read in the order of an index.
    Table {
        name: MEMBERSHIPS,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE memberships (
                     mailbox_id INTEGER NOT NULL REFERENCES mailboxes (id),
                     uid INTEGER NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
                     message_id INTEGER NOT NULL REFERENCES messages (id),
                     modseq INTEGER NOT NULL CHECK (modseq > 0),
                     received_at INTEGER NOT NULL,
                     deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
                     PRIMARY KEY (mailbox_id, uid),
                     UNIQUE (message_id, mailbox_id)
                 ) STRICT, WITHOUT ROWID;
                 CREATE INDEX memberships_by_modseq ON memberships (mailbox_id, modseq);
                 CREATE INDEX memberships_by_date
                     ON memberships (mailbox_id, received_at, message_id);",
        keyed_hash: None,
    },
    // In lower case, as JMAP writes them: IMAP takes two that differ in case
    // for one.
    Table {
        name: KEYWORDS,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE keywords (
                     message_id INTEGER NOT NULL REFERENCES messages (id),
                     keyword TEXT NOT NULL CHECK (keyword = lower(keyword)),
                     PRIMARY KEY (message_id, keyword)
                 ) STRICT, WITHOUT ROWID;",
        keyed_hash: None,
    },
    // One entry an object and change of the account (AD-6). It names no row
    // of another table: an object leaves its entries behind.
    Table {
        name: CHANGELOG,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE changelog (
                     seq INTEGER NOT NULL,
                     type TEXT NOT NULL,
                     object_id INTEGER NOT NULL,
                     change TEXT NOT NULL CHECK (change IN ('created', 'updated', 'destroyed')),
                     changed_at INTEGER NOT NULL,
                     PRIMARY KEY (seq, type, object_id)
                 ) STRICT, WITHOUT ROWID;",
        keyed_hash: None,
    },
];

/// What a user keeps until it is deleted, or goes with the account.
const fn mail(personal_data: PersonalData) -> Lifecycle {
    Lifecycle {
        personal_data,
        retention: Retention::UntilUserDeletes,
        deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    }
}

const fn op_logged(
    table: &'static str,
    lifecycle: Lifecycle,
    residue: Option<&'static str>,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle,
        residue: match residue {
            Some(what) => Some(OpLogResidue {
                what,
                bounded_by: &ResidueBound::REQUIRED,
            }),
            None => None,
        },
    }
}

pub(crate) const LIFECYCLE: [TableLifecycle; 5] = [
    op_logged(THREADS, Lifecycle::NO_PERSONAL_DATA, None),
    op_logged(
        MESSAGES,
        mail(PersonalData::Content),
        Some(
            "the op that delivered a deleted message, with what its row held: the client it came from, correspondents, subject, start of the text, names of the files; never the message",
        ),
    ),
    op_logged(
        MEMBERSHIPS,
        mail(PersonalData::Metadata),
        Some("the op that delivered a deleted message, with its Mailbox and UID"),
    ),
    op_logged(
        KEYWORDS,
        mail(PersonalData::Metadata),
        Some("the ops that set the keywords of a deleted message"),
    ),
    op_logged(
        CHANGELOG,
        Lifecycle {
            personal_data: PersonalData::Metadata,
            retention: Retention::Fixed(CHANGE_LOG_RETENTION),
            deletion: &[
                DeletionHook::RetentionPrune,
                DeletionHook::AccountDestruction,
            ],
        },
        Some("the ops whose changes the pruned entries listed, by the ids of the objects"),
    ),
];

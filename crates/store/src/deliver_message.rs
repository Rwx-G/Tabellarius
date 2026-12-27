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
//!
//! **The Mailbox** is the one of the role the caller names, and the verdict
//! that explains it is kept as bytes beside the message. The store reads
//! neither the message nor the verdict.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use tabellarius_crypto::BlobId;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId, MessageId, ThreadId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{
    CHANGE_LOG_RETENTION, MIME_IDENTIFIERS_MAX, SPAM_RECORD_MAX_BYTES,
};
use tabellarius_types::peer::OriginalClient;

use crate::Store;
use crate::blobs::WrittenBlob;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::mail_change::{Additions, Change, Changes, FoundMailbox, change_usage, id_at, number};
use crate::mailbox::{MailboxError, MailboxRole};
use crate::message::{AddressGroup, MessageDetails, MessageFields, MessageMetadata};
use crate::ops::{BlobKind, BlobReference, CodecError, DatabaseKind, Table, decode_payload};
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};

const MESSAGES: &str = "messages";
const THREADS: &str = "threads";
const MEMBERSHIPS: &str = "memberships";
const KEYWORDS: &str = "keywords";
const CHANGELOG: &str = "changelog";
const VERDICTS: &str = "verdicts";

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

/// Puts a message in the Mailbox of an account that has a role. Its `prepare`
/// finds its place, so it has a payload only once prepared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeliverMessage(Stage<Box<Asked>, Box<Prepared>>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Asked {
    message: NewMessage,
    role: MailboxRole,
    verdict: Option<Verdict>,
}

/// The bytes of a verdict, which may quote the message: its debug form has
/// their length.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Verdict(Vec<u8>);

impl fmt::Debug for Verdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Verdict({} bytes)", self.0.len())
    }
}

/// The payload of version 1, from before the verdicts. It never changes.
#[derive(Deserialize)]
struct PreparedV1 {
    place: DeliveredMessage,
    new_thread: bool,
    blob: String,
    size: u64,
    received_at_unix_ms: i64,
    changed_at_unix_ms: i64,
    client: OriginalClient,
    metadata: MessageMetadata,
}

impl From<PreparedV1> for Prepared {
    fn from(old: PreparedV1) -> Self {
        Self {
            place: old.place,
            new_thread: old.new_thread,
            blob: old.blob,
            size: old.size,
            received_at_unix_ms: old.received_at_unix_ms,
            changed_at_unix_ms: old.changed_at_unix_ms,
            client: old.client,
            metadata: old.metadata,
            verdict: None,
        }
    }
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
    verdict: Option<Verdict>,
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

/// The place a new message gets.
pub(crate) struct Placed {
    pub(crate) place: DeliveredMessage,
    /// Whether its thread starts with it.
    pub(crate) new_thread: bool,
}

impl Placed {
    /// The place `message` gets as the next one of `mailbox`.
    pub(crate) fn find(
        prepare: &mut Prepare<'_>,
        mailbox: &FoundMailbox,
        message: &NewMessage,
    ) -> Result<Self, MailboxError> {
        let uid = mailbox.next_uids(1)?.start;
        let base_subject = &message.metadata.fields().base_subject;
        let answered = thread_answered(&message.answers, base_subject, prepare)?;
        let thread = match answered {
            Some(thread) => thread,
            None => prepare.allocate(THREADS)?,
        };
        Ok(Self {
            place: DeliveredMessage {
                id: prepare.allocate(MESSAGES)?,
                thread,
                mailbox: mailbox.id,
                uid,
                modseq: prepare.seq().get(),
            },
            new_thread: answered.is_none(),
        })
    }
}

/// A new message as its op holds it.
pub(crate) struct MessageRow<'a> {
    pub(crate) placed: Placed,
    pub(crate) blob: &'a str,
    pub(crate) size: u64,
    pub(crate) received_at_unix_ms: i64,
    pub(crate) client: &'a OriginalClient,
    pub(crate) metadata: &'a MessageMetadata,
    /// Whether it is marked `\Deleted` in its Mailbox.
    pub(crate) deleted: bool,
}

impl MessageRow<'_> {
    /// Writes the message at its place and counts its bytes.
    pub(crate) fn insert(&self, tx: &Tx<'_>, changes: &mut Changes) -> Result<(), MailboxError> {
        let Placed { place, new_thread } = &self.placed;
        let thread = number(place.thread);
        if *new_thread {
            tx.execute("INSERT INTO threads (id) VALUES (?1)", [thread])?;
        }
        let fields = self.metadata.fields();
        tx.execute(
            "INSERT INTO messages (id, thread_id, blob_id, size, received_at,
                                   client_address, client_name,
                                   header_message_id, base_subject, details)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            (
                number(place.id),
                thread,
                self.blob,
                self.size.cast_signed(),
                self.received_at_unix_ms,
                self.client.address.map(|address| address.to_string()),
                &self.client.helo,
                &fields.message_id,
                &fields.base_subject,
                fields.details.to_stored()?,
            ),
        )?;
        change_usage(tx, self.size.cast_signed())?;
        let mut additions = Additions::new(tx, place.mailbox)?;
        additions.add(place.id, place.uid, self.deleted, changes)?;
        additions.finish(tx)?;
        changes.message(place.id, Change::Created);
        let thread_change = if *new_thread {
            Change::Created
        } else {
            Change::Updated
        };
        changes.thread(place.thread, thread_change);
        Ok(())
    }
}

impl DeliverMessage {
    pub(crate) fn asked(message: NewMessage, role: MailboxRole, verdict: Option<Vec<u8>>) -> Self {
        Self(Stage::Asked(Box::new(Asked {
            message,
            role,
            verdict: verdict.map(Verdict),
        })))
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        Ok(Self(Stage::Prepared(Box::new(old.into()))))
    }

    /// Where the message was put, once the op is prepared.
    pub fn place(&self) -> Option<DeliveredMessage> {
        self.0.prepared().ok().map(|prepared| prepared.place)
    }

    /// Its `From`, once the op is prepared.
    pub fn from(&self) -> &[AddressGroup] {
        let prepared = self.0.prepared().ok();
        prepared.map_or(&[], |prepared| &prepared.metadata.fields().details.from)
    }

    /// When the server received the message (UTC Unix milliseconds) and the bytes of
    /// its verdict, once the op is prepared; none when it was not judged.
    pub fn verdict(&self) -> Option<(i64, &[u8])> {
        let prepared = self.0.prepared().ok()?;
        let Verdict(verdict) = prepared.verdict.as_ref()?;
        Some((prepared.received_at_unix_ms, verdict))
    }

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let Asked {
            message,
            role,
            verdict,
        } = match self.0 {
            Stage::Asked(asked) => *asked,
            Stage::Prepared(_) => return Err(MailboxError::DeliveredAlready),
        };
        let length = verdict.as_ref().map_or(0, |verdict| verdict.0.len());
        if length > SPAM_RECORD_MAX_BYTES {
            return Err(MailboxError::VerdictTooLong { length });
        }
        prepare.reference_account_blob(&message.blob.id)?;
        let mailbox = FoundMailbox::of_role(prepare, role)?;
        let Placed { place, new_thread } = Placed::find(prepare, &mailbox, &message)?;
        Ok(Self(Stage::Prepared(Box::new(Prepared {
            place,
            new_thread,
            blob: message.blob.id.to_string(),
            size: message.blob.length,
            received_at_unix_ms: message.received_at_unix_ms,
            changed_at_unix_ms: prepare.at_unix_ms(),
            client: message.client,
            metadata: message.metadata,
            verdict,
        }))))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let mut changes = Changes::new(prepared.place.modseq, prepared.changed_at_unix_ms);
        let row = MessageRow {
            placed: Placed {
                place: prepared.place,
                new_thread: prepared.new_thread,
            },
            blob: &prepared.blob,
            size: prepared.size,
            received_at_unix_ms: prepared.received_at_unix_ms,
            client: &prepared.client,
            metadata: &prepared.metadata,
            deleted: false,
        };
        row.insert(tx, &mut changes)?;
        if let Some(Verdict(verdict)) = &prepared.verdict {
            tx.execute(
                "INSERT INTO verdicts (message_id, verdict) VALUES (?1, ?2)",
                (number(prepared.place.id), verdict),
            )?;
        }
        changes.write(tx)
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
            verdict: Some(Verdict(vec![1, 2, 3])),
        })))
    }
}

pub(crate) fn unreadable(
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

pub(crate) const TABLES: [Table; 6] = [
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
    // Why a message was filed where it was, in a format of the crate `spam`
    // (AD-4). A message that was not judged has none.
    Table {
        name: VERDICTS,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE verdicts (
                     message_id INTEGER PRIMARY KEY REFERENCES messages (id),
                     verdict BLOB NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    },
];

/// What a user keeps until it is deleted, or goes with the account.
pub(crate) const fn mail(personal_data: PersonalData) -> Lifecycle {
    Lifecycle {
        personal_data,
        retention: Retention::UntilUserDeletes,
        deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    }
}

pub(crate) const fn op_logged(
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

pub(crate) const LIFECYCLE: [TableLifecycle; 6] = [
    op_logged(THREADS, Lifecycle::NO_PERSONAL_DATA, None),
    op_logged(
        MESSAGES,
        mail(PersonalData::Content),
        Some(
            "the op that added a deleted message, with what its row held: the client it came from, correspondents, subject, start of the text, names of the files; never the message",
        ),
    ),
    op_logged(
        MEMBERSHIPS,
        mail(PersonalData::Metadata),
        Some("the ops that added a deleted message and moved it, with its Mailboxes and UIDs"),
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
    op_logged(
        VERDICTS,
        mail(PersonalData::Content),
        Some("the op that added a deleted message, with the verdict and what it quotes of it"),
    ),
];

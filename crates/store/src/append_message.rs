//! `AppendMessage`, the op that puts a message a client hands over in a
//! Mailbox it names. It gets its place as a delivered one does.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AllocatedId, MailboxId, MessageId, ThreadId};
use tabellarius_types::peer::OriginalClient;

use crate::deliver_message::{DeliveredMessage, MessageRow, NewMessage, Placed};
use crate::keyword::{Keyword, fit_one_message};
use crate::mail_change::{Changes, FoundMailbox, note_draft_save, number};
use crate::mailbox::{MailboxError, MailboxRole};
use crate::message::AddressGroup;
use crate::message::{MessageFields, MessageMetadata};
use crate::moves::{MessageMove, Move};
use crate::ops::{CodecError, decode_payload};
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};
use crate::whereabouts::{Kinds, PlaceKind, Whereabouts};

/// A message to append, whose blob is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendedMessage {
    /// The Mailbox it goes to.
    pub mailbox: MailboxId,
    /// The message. Its `client` is not kept: the User handed it over.
    pub message: NewMessage,
    /// Its flags, but for the next one.
    pub keywords: BTreeSet<Keyword>,
    /// Whether it is marked `\Deleted` in that Mailbox.
    pub deleted: bool,
}

/// Puts a message in a Mailbox of an account, with its flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppendMessage(Stage<Box<AppendedMessage>, Box<Prepared>>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    place: DeliveredMessage,
    new_thread: bool,
    /// The text form of the blob's id.
    blob: String,
    size: u64,
    received_at_unix_ms: i64,
    changed_at_unix_ms: i64,
    metadata: MessageMetadata,
    keywords: BTreeSet<Keyword>,
    deleted: bool,
    /// Whether a client saves a draft in the Drafts Mailbox with it.
    saves_draft: bool,
    /// What the Mailbox is: none in a payload of version 1.
    kind: Option<PlaceKind>,
}

/// The first version of [`Prepared`], which did not say what the Mailbox is.
#[derive(Deserialize)]
struct PreparedV1 {
    place: DeliveredMessage,
    new_thread: bool,
    blob: String,
    size: u64,
    received_at_unix_ms: i64,
    changed_at_unix_ms: i64,
    metadata: MessageMetadata,
    keywords: BTreeSet<Keyword>,
    deleted: bool,
    saves_draft: bool,
}

impl AppendMessage {
    pub(crate) fn asked(message: AppendedMessage) -> Self {
        Self(Stage::Asked(Box::new(message)))
    }

    /// The op of a payload of version 1.
    pub(crate) fn decode_v1(payload: &[u8]) -> Result<Self, CodecError> {
        let old: PreparedV1 = decode_payload(payload)?;
        Ok(Self(Stage::Prepared(Box::new(Prepared {
            place: old.place,
            new_thread: old.new_thread,
            blob: old.blob,
            size: old.size,
            received_at_unix_ms: old.received_at_unix_ms,
            changed_at_unix_ms: old.changed_at_unix_ms,
            metadata: old.metadata,
            keywords: old.keywords,
            deleted: old.deleted,
            saves_draft: old.saves_draft,
            kind: None,
        }))))
    }

    /// The move of the message, unless it was put where mail is kept.
    pub(crate) fn moved(&self) -> Option<MessageMove> {
        let prepared = self.0.prepared().ok()?;
        let to = prepared.kind.filter(|kind| *kind != PlaceKind::Kept)?;
        let mut whereabouts = Whereabouts::default();
        whereabouts.add(to, prepared.deleted);
        Some(MessageMove {
            message: prepared.place.id,
            what: Move::Put { from: None, to },
            whereabouts,
        })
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

    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let AppendedMessage {
            mailbox,
            message,
            keywords,
            deleted,
        } = *self.0.asked()?;
        if !fit_one_message(&keywords) {
            return Err(MailboxError::TooManyKeywords);
        }
        prepare.reference_account_blob(&message.blob.id)?;
        let mailbox = FoundMailbox::find(prepare, mailbox)?;
        let Placed { place, new_thread } = Placed::find(prepare, &mailbox, &message)?;
        // An import brings the drafts of another server: nobody writes them.
        let saves_draft = mailbox.is(MailboxRole::Drafts)
            && keywords.contains(&Keyword::DRAFT)
            && prepare.origin() != Origin::Import;
        let kind = Some(Kinds::find(prepare)?.of(&mailbox));
        Ok(Self(Stage::Prepared(Box::new(Prepared {
            place,
            new_thread,
            blob: message.blob.id.to_string(),
            size: message.blob.length,
            received_at_unix_ms: message.received_at_unix_ms,
            changed_at_unix_ms: prepare.at_unix_ms(),
            metadata: message.metadata,
            keywords,
            deleted,
            saves_draft,
            kind,
        }))))
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let prepared = self.0.prepared()?;
        let place = &prepared.place;
        let mut changes = Changes::new(place.modseq, prepared.changed_at_unix_ms);
        let row = MessageRow {
            placed: Placed {
                place: *place,
                new_thread: prepared.new_thread,
            },
            blob: &prepared.blob,
            size: prepared.size,
            received_at_unix_ms: prepared.received_at_unix_ms,
            client: &OriginalClient::default(),
            metadata: &prepared.metadata,
            deleted: prepared.deleted,
        };
        row.insert(tx, &mut changes)?;
        let mut insert =
            tx.statement("INSERT INTO keywords (message_id, keyword) VALUES (?1, ?2)")?;
        for keyword in &prepared.keywords {
            insert.execute((number(place.id), keyword.as_str()))?;
        }
        if prepared.saves_draft {
            note_draft_save(tx, place.mailbox, place.uid, &changes)?;
        }
        changes.write(tx)
    }

    pub(crate) fn golden_sample() -> Self {
        let first = std::num::NonZeroU64::MIN;
        Self(Stage::Prepared(Box::new(Prepared {
            place: DeliveredMessage {
                id: MessageId::from_allocated(first.saturating_add(2)),
                thread: ThreadId::from_allocated(first.saturating_add(1)),
                mailbox: MailboxId::from_allocated(first.saturating_add(3)),
                uid: 5,
                modseq: 6,
            },
            new_thread: true,
            blob: "b".repeat(tabellarius_types::id::ID256_TEXT_LEN),
            size: 1_200,
            received_at_unix_ms: 1_796_515_200_000, // 2026-12-06T00:00:00Z
            changed_at_unix_ms: 1_796_515_202_000,
            metadata: MessageMetadata::fit(MessageFields {
                base_subject: "draft".to_owned(),
                ..MessageFields::default()
            }),
            keywords: BTreeSet::from([Keyword::DRAFT, Keyword::SEEN]),
            deleted: false,
            saves_draft: true,
            kind: Some(PlaceKind::Kept),
        })))
    }
}

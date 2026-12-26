//! The tables of the index.

use std::convert::Infallible;

use tabellarius_store::{
    CodecError, DatabaseKind, DerivedForm, DerivedTable, MailboxFamily, MailboxOp, OpFamily,
    OpKind, Rebuild, Table, TableLifecycle, Tx, TxError, Variant,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, PersonalData, Retention,
};
use tabellarius_types::limits::SEARCH_INDEX_GATHERED_BYTES;

use crate::authors::{AUTHORS, AUTHORS_SCHEMA};

/// The words of each column, the body included.
pub(crate) const WORDS: &str = "search_words";
/// Each run of three characters of each column but the body.
pub(crate) const PARTS: &str = "search_parts";
/// What the upkeep goes by: one row, or none before there is anything to say.
pub(crate) const UPKEEP: &str = "search_upkeep";
/// What a merge that is under way has left to do.
pub(crate) const MERGED_SEGMENTS: &str = "search_merged_segments";
/// The messages the index goes without for now, whose bytes cannot be read.
pub(crate) const UNREAD: &str = "search_unread";

/// Why index rows were not written.
#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A batch adds a message and brings no text for it, or a text for no
    /// message.
    #[error("the texts of a batch are not those of the messages it adds")]
    TextsAndMessagesDiffer,
    /// The row of a message cannot be read.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The list of the segments FTS5 keeps does not read as the version this
    /// build is written for has it.
    #[error("the list of the segments of an index cannot be read")]
    UnreadableSegments,
}

/// The variants of the ops of the Mailboxes that add or destroy a message:
/// `DeliverMessage`, `AppendMessage`, `RemoveMessages` and `DeleteMailbox`.
const CARRIERS: [OpKind; 4] = {
    const fn kind(variant: u16) -> OpKind {
        OpKind {
            family: FamilyId::MAILBOX,
            variant,
        }
    }
    [kind(2), kind(3), kind(7), kind(10)]
};

/// Whether a batch with `op` has to [`carry`](crate::carry) the rows of the
/// index. The store refuses one that carries them without such an op.
pub fn is_carrier(op: &MailboxOp) -> bool {
    let variant = MailboxFamily::variant(op);
    CARRIERS.iter().any(|kind| kind.variant == variant)
}

/// `usermerge` is what makes a merge go on that has two segments to read
/// ([`merge`](crate::merge)), which is also what takes the words of destroyed
/// messages out: with `deletemerge`, FTS5 would do it too, within the batch
/// that destroys them. Such a batch would read as much of the index as there
/// is of them, up to all of it. `hashsize` bounds what the index gathers in
/// memory before it writes. `pgsz` is the size of a leaf: SQLite keeps 32
/// bytes of each page for its seal, and a leaf of the size FTS5 takes on its
/// own would no longer fit a page. It would be cut in two pages, each with a
/// wait of its own for the disk.
///
/// No table has a row here: a rebuild empties them all, and does not run this
/// again.
const SCHEMA: &str = "
    CREATE VIRTUAL TABLE search_words USING fts5(
        subject, sender, recipients, cc, bcc, attachments, body,
        content = '', contentless_delete = 1,
        tokenize = 'unicode61 remove_diacritics 2'
    );
    CREATE VIRTUAL TABLE search_parts USING fts5(
        subject, sender, recipients, cc, bcc, attachments,
        content = '', contentless_delete = 1,
        tokenize = 'trigram remove_diacritics 1'
    );
    INSERT INTO search_words (search_words, rank) VALUES 
        ('usermerge', 2), ('deletemerge', 0), ('hashsize', 262144),
        ('pgsz', 4018);
    INSERT INTO search_parts (search_parts, rank) VALUES 
        ('usermerge', 2), ('deletemerge', 0), ('hashsize', 262144),
        ('pgsz', 4018);
    CREATE TABLE search_upkeep (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        messages INTEGER NOT NULL CHECK (messages >= 0),
        last_message INTEGER NOT NULL,
        waiting INTEGER NOT NULL CHECK (waiting >= 0),
        waiting_since INTEGER NOT NULL,
        is_merging INTEGER NOT NULL CHECK (is_merging IN (0, 1))
    ) STRICT;
    CREATE TABLE search_merged_segments (
        index_name TEXT NOT NULL,
        segment INTEGER NOT NULL,
        origin INTEGER NOT NULL,
        PRIMARY KEY (index_name, segment, origin)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE search_unread (
        message_id INTEGER PRIMARY KEY,
        first_failed_at INTEGER NOT NULL,
        failures INTEGER NOT NULL CHECK (failures > 0),
        is_given_up INTEGER NOT NULL CHECK (is_given_up IN (0, 1))
    ) STRICT;";

const _: () = assert!(
    SEARCH_INDEX_GATHERED_BYTES == 262_144,
    "the schema has another size: change it with the version of the builder"
);

const fn registered(table: &'static str, personal_data: PersonalData) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Account,
        class: LifecycleClass::Derived,
        lifecycle: Lifecycle {
            personal_data,
            retention: Retention::UntilEvent(LifecycleEvent::SearchIndexMerged),
            deletion: &[DeletionHook::OwningOp],
        },
        residue: None,
    }
}

const DERIVED_WORDS: DerivedTable<IndexError> = DerivedTable {
    name: WORDS,
    companions: &[PARTS, UPKEEP, MERGED_SEGMENTS, UNREAD],
    database: DatabaseKind::Account,
    form: DerivedForm::FullText,
    schema: SCHEMA,
    builder: "message-text",
    builder_version: 2,
    rebuild: Rebuild::InSteps,
    carried_by: &CARRIERS,
};

/// The full-text index of an account. It has no op: a batch that adds or
/// destroys a message carries the rows ([`carry`](crate::carry)).
pub struct SearchFamily;

impl OpFamily for SearchFamily {
    const ID: FamilyId = FamilyId::SEARCH;
    const VARIANTS: &'static [Variant] = &[];
    const TABLES: &'static [Table] = &[];
    const DERIVED: &'static [DerivedTable<IndexError>] = &[
        DERIVED_WORDS,
        DerivedTable {
            name: AUTHORS,
            companions: &[],
            database: DatabaseKind::Account,
            form: DerivedForm::Rows,
            schema: AUTHORS_SCHEMA,
            builder: "message-authors",
            // The rows have the registered domains.
            builder_version: tabellarius_types::registered::VERSION,
            rebuild: Rebuild::InSteps,
            carried_by: &CARRIERS,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        registered(WORDS, PersonalData::Content),
        registered(PARTS, PersonalData::Content),
        registered(UPKEEP, PersonalData::None),
        registered(MERGED_SEGMENTS, PersonalData::None),
        registered(UNREAD, PersonalData::None),
        TableLifecycle {
            table: AUTHORS,
            database: DatabaseKind::Account,
            class: LifecycleClass::Derived,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            },
            residue: None,
        },
    ];

    type Op = Infallible;
    type Error = IndexError;

    fn variant(op: &Infallible) -> u16 {
        match *op {}
    }

    fn encode(op: &Infallible) -> Result<Vec<u8>, CodecError> {
        match *op {}
    }

    fn decode(variant: u16, version: u16, _payload: &[u8]) -> Result<Infallible, CodecError> {
        Err(CodecError::UnknownVariant { variant, version })
    }

    fn apply(op: &Infallible, _tx: &Tx<'_>) -> Result<(), IndexError> {
        match *op {}
    }

    fn golden_samples() -> Vec<Infallible> {
        Vec::new()
    }
}

//! The `spam` family: the rejection log and the greylist in `global.db`. It has
//! no op.

use std::convert::Infallible;

use tabellarius_store::{
    CodecError, DatabaseKind, JournalTable, OpFamily, Table, TableLifecycle, Tx, TxError, Variant,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::{GREYLIST_CLIENT_RETENTION, REJECTION_LOG_RETENTION};

/// The table of the rejection log.
pub(crate) const REJECTIONS: &str = "spam_rejections";
/// The table of the greylist.
pub(crate) const GREYLIST: &str = "spam_greylist";

/// Why a row of the rejection log or of the greylist was not written.
#[derive(Debug, thiserror::Error)]
pub enum RejectionLogError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// Its details could not be encoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// The family of the spam filter.
pub struct SpamFamily;

impl OpFamily for SpamFamily {
    const ID: FamilyId = FamilyId::SPAM;
    const VARIANTS: &'static [Variant] = &[];
    const TABLES: &'static [Table] = &[];
    const JOURNAL: &'static [JournalTable] = &[
        JournalTable {
            name: REJECTIONS,
            database: DatabaseKind::Global,
            // A row with `details` is one refusal, and `network` a pseudonym of
            // where its client is, none when nobody knows. One without them
            // counts the others of its hour, from the start of which it is dated,
            // for one reason. The first byte of `details` says how to read them.
            schema: "CREATE TABLE spam_rejections (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     at INTEGER NOT NULL,
                     reason TEXT NOT NULL,
                     count INTEGER NOT NULL,
                     network TEXT,
                     details BLOB
                 ) STRICT;
                 CREATE INDEX spam_rejections_at ON spam_rejections (at);",
        },
        JournalTable {
            name: GREYLIST,
            database: DatabaseKind::Global,
            // `name` and `network` are keyed hashes: whom the row is about is not in
            // it. One with a `network` is an attempt that had to wait, dated from
            // the first time. One without is a client that came back, dated from
            // its last message.
            schema: "CREATE TABLE spam_greylist (
                     name BLOB PRIMARY KEY,
                     at INTEGER NOT NULL,
                     network BLOB
                 ) STRICT, WITHOUT ROWID;
                 CREATE INDEX spam_greylist_attempts ON spam_greylist (at)
                     WHERE network IS NOT NULL;
                 CREATE INDEX spam_greylist_networks ON spam_greylist (network, at)
                     WHERE network IS NOT NULL;
                 CREATE INDEX spam_greylist_clients ON spam_greylist (at)
                     WHERE network IS NULL;",
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: REJECTIONS,
            database: DatabaseKind::Global,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                // Who wrote to whom, and what the layers quote of a message.
                personal_data: PersonalData::Mixed,
                retention: Retention::Fixed(REJECTION_LOG_RETENTION),
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: None,
        },
        TableLifecycle {
            table: GREYLIST,
            database: DatabaseKind::Global,
            class: LifecycleClass::Journal,
            lifecycle: Lifecycle {
                // That somebody wrote to somebody, for who has the key and both
                // addresses.
                personal_data: PersonalData::Activity,
                retention: Retention::Fixed(GREYLIST_CLIENT_RETENTION),
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: None,
        },
    ];

    type Op = Infallible;
    type Error = RejectionLogError;

    fn variant(op: &Infallible) -> u16 {
        match *op {}
    }

    fn encode(op: &Infallible) -> Result<Vec<u8>, CodecError> {
        match *op {}
    }

    fn decode(variant: u16, version: u16, _payload: &[u8]) -> Result<Infallible, CodecError> {
        Err(CodecError::UnknownVariant { variant, version })
    }

    fn apply(op: &Infallible, _tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        match *op {}
    }

    fn golden_samples() -> Vec<Infallible> {
        Vec::new()
    }
}

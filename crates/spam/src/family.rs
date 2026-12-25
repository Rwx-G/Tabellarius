//! The `spam` family, in `global.db`: the rejection log and the greylist, which no
//! op writes, and the list of texts, which ops alone do.

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, JournalTable, OpFamily, StorageEffect, Table, TableLifecycle, Tx,
    TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{
    GREYLIST_CLIENT_RETENTION, REJECTION_LOG_RETENTION, SPAM_TEXT_HASH_BYTES, SPAM_TEXT_RETENTION,
    SPAM_TEXTS_MAX,
};

use crate::texts::TextHash;

/// The table of the rejection log.
pub(crate) const REJECTIONS: &str = "spam_rejections";
/// The table of the greylist.
pub(crate) const GREYLIST: &str = "spam_greylist";

/// The table of the list of texts.
const TEXTS: &str = "spam_texts";

/// Why a row of the family was not written.
#[derive(Debug, thiserror::Error)]
pub enum RejectionLogError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// Its details could not be encoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
}

/// Puts a text on the list, or dates it anew when it is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddSpamText {
    hash: TextHash,
    at_unix_ms: i64,
    /// The texts the list keeps, the latest. The op has it: a build with
    /// another limit replays it as it was.
    most: u32,
}

impl AddSpamText {
    /// The op that adds the text of `hash` at `at_unix_ms`, UTC Unix
    /// milliseconds. The oldest goes when there are [`SPAM_TEXTS_MAX`] others.
    pub fn new(hash: TextHash, at_unix_ms: i64) -> Self {
        Self {
            hash,
            at_unix_ms,
            most: SPAM_TEXTS_MAX,
        }
    }
}

/// Takes a text off the list, if it is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveSpamText {
    /// Its hash.
    pub hash: TextHash,
}

/// Takes off the list the texts that were last added before a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSpamTexts {
    /// The time, UTC Unix milliseconds, which the caller computed.
    pub added_before_unix_ms: i64,
}

/// The ops of [`SpamFamily`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpamOp {
    /// Variant 1.
    AddSpamText(AddSpamText),
    /// Variant 2.
    RemoveSpamText(RemoveSpamText),
    /// Variant 3.
    PruneSpamTexts(PruneSpamTexts),
}

/// The family of the spam filter.
pub struct SpamFamily;

const fn variant(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Global,
        storage,
        derived: &[],
    }
}

impl OpFamily for SpamFamily {
    const ID: FamilyId = FamilyId::SPAM;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "AddSpamText", StorageEffect::Grows),
        variant(2, "RemoveSpamText", StorageEffect::DoesNotGrow),
        variant(3, "PruneSpamTexts", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[Table {
        name: TEXTS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE spam_texts (
                     hash BLOB PRIMARY KEY NOT NULL,
                     added_at INTEGER NOT NULL
                 ) STRICT, WITHOUT ROWID;",
        keyed_hash: None,
    }];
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
        TableLifecycle {
            table: TEXTS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                // Whoever has a text can tell that somebody here got it.
                personal_data: PersonalData::Metadata,
                retention: Retention::Fixed(SPAM_TEXT_RETENTION),
                deletion: &[DeletionHook::RetentionPrune, DeletionHook::OwningOp],
            },
            residue: Some(OpLogResidue {
                what: "the ops that added a text to the list and took it off, with its fuzzy hash",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
    ];

    type Op = SpamOp;
    type Error = RejectionLogError;

    fn variant(op: &SpamOp) -> u16 {
        match op {
            SpamOp::AddSpamText(_) => 1,
            SpamOp::RemoveSpamText(_) => 2,
            SpamOp::PruneSpamTexts(_) => 3,
        }
    }

    fn encode(op: &SpamOp) -> Result<Vec<u8>, CodecError> {
        match op {
            SpamOp::AddSpamText(payload) => encode_payload(payload),
            SpamOp::RemoveSpamText(payload) => encode_payload(payload),
            SpamOp::PruneSpamTexts(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<SpamOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(SpamOp::AddSpamText),
            (2, 1) => decode_payload(payload).map(SpamOp::RemoveSpamText),
            (3, 1) => decode_payload(payload).map(SpamOp::PruneSpamTexts),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &SpamOp, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        match op {
            SpamOp::AddSpamText(AddSpamText {
                hash,
                at_unix_ms,
                most,
            }) => {
                tx.execute(
                    "INSERT INTO spam_texts (hash, added_at) VALUES (?1, ?2)
                     ON CONFLICT (hash) DO UPDATE SET added_at = excluded.added_at",
                    (hash.as_bytes(), at_unix_ms),
                )?;
                tx.execute(
                    "DELETE FROM spam_texts WHERE hash != ?1 AND hash NOT IN (
                         SELECT hash FROM spam_texts WHERE hash != ?1
                         ORDER BY added_at DESC, hash LIMIT max(?2 - 1, 0))",
                    (hash.as_bytes(), most),
                )?
            }
            SpamOp::RemoveSpamText(RemoveSpamText { hash }) => {
                tx.execute("DELETE FROM spam_texts WHERE hash = ?1", [hash.as_bytes()])?
            }
            SpamOp::PruneSpamTexts(PruneSpamTexts {
                added_before_unix_ms,
            }) => tx.execute(
                "DELETE FROM spam_texts WHERE added_at < ?1",
                [added_before_unix_ms],
            )?,
        };
        Ok(())
    }

    fn golden_samples() -> Vec<SpamOp> {
        let hash = || TextHash::try_from(vec![0x5e; SPAM_TEXT_HASH_BYTES]).ok();
        let of_text = |hash| {
            [
                SpamOp::AddSpamText(AddSpamText {
                    hash,
                    at_unix_ms: 1_796_515_200_000,
                    most: 4096,
                }),
                SpamOp::RemoveSpamText(RemoveSpamText { hash }),
            ]
        };
        let texts = hash().into_iter().flat_map(of_text);
        let prune = SpamOp::PruneSpamTexts(PruneSpamTexts {
            added_before_unix_ms: 1_796_515_200_000,
        });
        texts.chain([prune]).collect()
    }
}

//! The `spam` family. In `global.db`: the rejection log and the greylist, which no
//! op writes, the list of texts, the reports of Shadow mode and what the accounts say of
//! senders, which ops alone do, and what the accounts learned together. In each
//! `account.db`: the examples of the account, with the counts of their tokens, how
//! far the learner went, and on which messages the filter was wrong. In a database of
//! its own: the sample of Shadow mode.

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    BlobKind, BlobReference, CodecError, DatabaseKind, DerivedForm, DerivedTable, JournalTable,
    OpFamily, Prepare, Rebuild, StorageEffect, Table, TableLifecycle, Tx, TxError, Variant,
    decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::{
    GREYLIST_CLIENT_RETENTION, REJECTION_LOG_RETENTION, SPAM_METRIC_RETENTION,
    SPAM_SERVER_REFRESH_INTERVAL, SPAM_TEXT_HASH_BYTES, SPAM_TEXT_RETENTION, SPAM_TEXTS_MAX,
    SPAM_VOTES_RETENTION,
};

use crate::learning::state::{self, LEARNING, RecordPass, StartOver};
use crate::learning::voted::{self, ListVotedTexts};
use crate::learning::votes::{
    self, ForgetVotes, PruneVotes, RecordVotes, SILENT, SilenceVotes, VOTES,
};
use crate::metric::{self, CountWeeks, JUDGED, METRIC, MISTAKES, PruneMetric, SetMistakes, WEEKS};
use crate::shadow::{self, KeepReport};
use crate::statistics::examples::{
    self, EXAMPLES, ForgetExamples, RecordExample, RelabelExamples, TOKENS,
};
use crate::statistics::server::{self, SERVER_LABELS, SERVER_TOKENS};
use crate::texts::{ListedBy, REFUSED, TextHash};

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
    /// The examples of the account are no longer those the op was made for.
    #[error("the examples changed since they were read")]
    Outdated,
    /// An op reached `apply` without the position `prepare` gives it.
    #[error("the op has no position")]
    NotPrepared,
    /// A token of an example that is taken away has no count.
    #[error("a token of an example was not counted")]
    NotCounted,
}

/// The numbers of the variants. They never change once released.
mod number {
    pub(super) const ADD_SPAM_TEXT: u16 = 1;
    pub(super) const REMOVE_SPAM_TEXT: u16 = 2;
    pub(super) const PRUNE_SPAM_TEXTS: u16 = 3;
    pub(super) const RECORD_EXAMPLE: u16 = 4;
    pub(super) const RELABEL_EXAMPLES: u16 = 5;
    pub(super) const FORGET_EXAMPLES: u16 = 6;
    pub(super) const KEEP_SHADOW_REPORT: u16 = 7;
    pub(super) const RECORD_VOTES: u16 = 8;
    pub(super) const FORGET_VOTES: u16 = 9;
    pub(super) const PRUNE_VOTES: u16 = 10;
    pub(super) const RECORD_PASS: u16 = 11;
    pub(super) const START_OVER: u16 = 12;
    pub(super) const LIST_VOTED_TEXTS: u16 = 13;
    pub(super) const SET_MISTAKES: u16 = 14;
    pub(super) const COUNT_WEEKS: u16 = 15;
    pub(super) const PRUNE_METRIC: u16 = 16;
    pub(super) const SILENCE_VOTES: u16 = 17;
}

const fn of_examples(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Account,
        storage,
        derived: &[TOKENS],
    }
}

/// Of the votes of the accounts, of how far the learner went in one, or of the
/// mistakes of the filter there: nothing is derived of these.
const fn of_the_learner(
    number: u16,
    name: &'static str,
    database: DatabaseKind,
    storage: StorageEffect,
) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database,
        storage,
        derived: &[],
    }
}

/// Puts a text on the list for the Operator, or dates it anew when it is there. One the
/// Users have there becomes one of the Operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddSpamText {
    hash: TextHash,
    at_unix_ms: i64,
    /// The texts of the Operator the list keeps, the latest. The op has it: a build with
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

/// Takes a text off the list, if it is there. One of the Users is kept as one that is
/// not to be listed, or their next move would put it back.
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpamOp {
    /// Puts a text on the list.
    AddSpamText(AddSpamText),
    /// Takes one off.
    RemoveSpamText(RemoveSpamText),
    /// Takes off the old ones.
    PruneSpamTexts(PruneSpamTexts),
    /// An account learns from a message.
    RecordExample(RecordExample),
    /// The label of messages it learned from is the other one.
    RelabelExamples(RelabelExamples),
    /// It forgets messages it learned from.
    ForgetExamples(ForgetExamples),
    /// Shadow mode ended.
    KeepShadowReport(KeepReport),
    /// An account says what it thinks of senders.
    RecordVotes(RecordVotes),
    /// All that an account said of senders goes.
    ForgetVotes(ForgetVotes),
    /// So does what was said long ago.
    PruneVotes(PruneVotes),
    /// The learner went through a day of an account.
    RecordPass(RecordPass),
    /// An account learns nothing of what was before.
    StartOver(StartOver),
    /// The texts the accounts have on the list by their votes change.
    ListVotedTexts(ListVotedTexts),
    /// What the User found the filter to have done wrong with some messages.
    SetMistakes(SetMistakes),
    /// What the filter judged of a page of the log of an account.
    CountWeeks(CountWeeks),
    /// The figures of long ago go.
    PruneMetric(PruneMetric),
    /// The votes of an account count for nobody else, or do again.
    SilenceVotes(SilenceVotes),
}

/// A table of the sample of Shadow mode.
const fn of_the_sample(table: &'static str, personal_data: PersonalData) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Shadow,
        class: LifecycleClass::Journal,
        lifecycle: Lifecycle {
            personal_data,
            retention: Retention::UntilEvent(LifecycleEvent::ShadowModeEnds),
            deletion: &[DeletionHook::RetentionPrune],
        },
        residue: None,
    }
}

/// The family of the spam filter.
pub struct SpamFamily;

const fn in_global(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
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
        in_global(number::ADD_SPAM_TEXT, "AddSpamText", StorageEffect::Grows),
        in_global(
            number::REMOVE_SPAM_TEXT,
            "RemoveSpamText",
            StorageEffect::DoesNotGrow,
        ),
        in_global(
            number::PRUNE_SPAM_TEXTS,
            "PruneSpamTexts",
            StorageEffect::DoesNotGrow,
        ),
        of_examples(
            number::RECORD_EXAMPLE,
            "RecordExample",
            StorageEffect::Grows,
        ),
        // A position takes the more bytes the higher it is.
        of_examples(
            number::RELABEL_EXAMPLES,
            "RelabelExamples",
            StorageEffect::Grows,
        ),
        of_examples(
            number::FORGET_EXAMPLES,
            "ForgetExamples",
            StorageEffect::DoesNotGrow,
        ),
        in_global(
            number::KEEP_SHADOW_REPORT,
            "KeepShadowReport",
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::RECORD_VOTES,
            "RecordVotes",
            DatabaseKind::Global,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::FORGET_VOTES,
            "ForgetVotes",
            DatabaseKind::Global,
            StorageEffect::DoesNotGrow,
        ),
        of_the_learner(
            number::PRUNE_VOTES,
            "PruneVotes",
            DatabaseKind::Global,
            StorageEffect::DoesNotGrow,
        ),
        of_the_learner(
            number::RECORD_PASS,
            "RecordPass",
            DatabaseKind::Account,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::START_OVER,
            "StartOver",
            DatabaseKind::Account,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::LIST_VOTED_TEXTS,
            "ListVotedTexts",
            DatabaseKind::Global,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::SILENCE_VOTES,
            "SilenceVotes",
            DatabaseKind::Global,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::SET_MISTAKES,
            "SetMistakes",
            DatabaseKind::Account,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::COUNT_WEEKS,
            "CountWeeks",
            DatabaseKind::Account,
            StorageEffect::Grows,
        ),
        of_the_learner(
            number::PRUNE_METRIC,
            "PruneMetric",
            DatabaseKind::Account,
            StorageEffect::DoesNotGrow,
        ),
    ];
    // An example outlives its message, whose id nothing else ever has.
    // `recorded_seq` is the position of the op that recorded it or gave it its
    // label. `tokens` has five bytes for each, sorted, and `pictures` the hashes,
    // one after the other.
    //
    // A vote on the domain of a sender is beside the one on the address, of the same
    // message, and so is the one on its text: the fuzzy hash, then a keyed hash of the
    // domain it says it is from. `by_move` is zero for mail that was only kept, and
    // `said_seq` the position in the log of the account of the last word on the message.
    // `spam_votes_key` has all that a copy asks of a sender, and the learner of the
    // texts.
    const TABLES: &'static [Table] = &[
        Table {
            name: EXAMPLES,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE spam_examples (
                     message_id INTEGER PRIMARY KEY,
                     label TEXT NOT NULL CHECK (label IN ('spam', 'wanted')),
                     source TEXT NOT NULL CHECK (source <> 'obvious' OR label = 'spam'),
                     strength INTEGER NOT NULL,
                     learned_at INTEGER NOT NULL,
                     recorded_seq INTEGER NOT NULL,
                     tokens BLOB NOT NULL,
                     pictures BLOB
                 ) STRICT;
                 CREATE INDEX spam_examples_label
                     ON spam_examples (label, strength, learned_at, message_id);
                 CREATE INDEX spam_examples_pictures ON spam_examples (label, pictures)
                     WHERE pictures IS NOT NULL;",
            keyed_hash: None,
        },
        Table {
            name: TEXTS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE spam_texts (
                     hash BLOB PRIMARY KEY NOT NULL,
                     added_at INTEGER NOT NULL,
                     listed_by TEXT NOT NULL
                         CHECK (listed_by IN ('operator', 'users', 'nobody'))
                 ) STRICT, WITHOUT ROWID;",
            keyed_hash: None,
        },
        Table {
            name: shadow::REPORTS,
            database: DatabaseKind::Global,
            // The first byte of `report` says how to read it.
            schema: "CREATE TABLE spam_shadow_reports (
                         ended_at INTEGER PRIMARY KEY,
                         report BLOB NOT NULL
                     ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: LEARNING,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE spam_learning (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     day INTEGER,
                     since_seq INTEGER NOT NULL,
                     since INTEGER NOT NULL
                 ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: VOTES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE spam_votes (
                     account_id INTEGER NOT NULL,
                     message_id INTEGER NOT NULL,
                     kind TEXT NOT NULL CHECK (kind IN ('address', 'domain', 'text')),
                     key BLOB NOT NULL,
                     label TEXT NOT NULL CHECK (label IN ('spam', 'wanted')),
                     voted_at INTEGER NOT NULL,
                     by_move INTEGER NOT NULL CHECK (by_move OR label = 'wanted'),
                     said_seq INTEGER NOT NULL,
                     PRIMARY KEY (account_id, message_id, kind)
                 ) STRICT, WITHOUT ROWID;
                 CREATE INDEX spam_votes_key
                     ON spam_votes (kind, key, account_id, voted_at, message_id, label,
                                    by_move, said_seq);
                 CREATE INDEX spam_votes_account
                     ON spam_votes (account_id, by_move, said_seq, message_id);
                 CREATE INDEX spam_votes_at ON spam_votes (voted_at);",
            keyed_hash: None,
        },
        Table {
            name: SILENT,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE spam_silent_voters (
                     account_id INTEGER PRIMARY KEY
                 ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: MISTAKES,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE spam_mistakes (
                     message_id INTEGER PRIMARY KEY,
                     mistake TEXT NOT NULL CHECK (mistake IN
                         ('missed-spam', 'false-positive', 'known-false-positive')),
                     received_at INTEGER NOT NULL,
                     said_at INTEGER NOT NULL
                 ) STRICT;
                 CREATE INDEX spam_mistakes_received_at ON spam_mistakes (received_at);",
            keyed_hash: None,
        },
        // It does not name the row of the message: the op that destroys one is of the
        // store, and this row waits for the learner.
        Table {
            name: JUDGED,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE spam_judged (
                     message_id INTEGER PRIMARY KEY,
                     if_wrong TEXT NOT NULL CHECK (if_wrong IN
                         ('missed-spam', 'false-positive', 'known-false-positive')),
                     received_at INTEGER NOT NULL
                 ) STRICT;
                 CREATE INDEX spam_judged_received_at ON spam_judged (received_at);",
            keyed_hash: None,
        },
        Table {
            name: WEEKS,
            database: DatabaseKind::Account,
            // `week` is when it began.
            schema: "CREATE TABLE spam_weeks (
                     week INTEGER PRIMARY KEY,
                     inbox INTEGER NOT NULL,
                     junk INTEGER NOT NULL
                 ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: METRIC,
            database: DatabaseKind::Account,
            schema: "CREATE TABLE spam_metric (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     since INTEGER NOT NULL,
                     last_word_at INTEGER
                 ) STRICT;",
            keyed_hash: None,
        },
    ];
    // In how many examples of spam and of wanted mail each token is, and in how many
    // of that spam nobody but the filter judged; it has no row for none. `global.db`
    // has in what share of the examples of the accounts each token is, and the labels
    // enough of them have learned.
    const DERIVED: &'static [DerivedTable<RejectionLogError>] = &[
        DerivedTable {
            name: TOKENS,
            companions: &[],
            database: DatabaseKind::Account,
            form: DerivedForm::Rows,
            schema: "CREATE TABLE spam_tokens (
                         token INTEGER PRIMARY KEY,
                         spam INTEGER NOT NULL CHECK (spam >= 0),
                         wanted INTEGER NOT NULL CHECK (wanted >= 0),
                         obvious INTEGER NOT NULL CHECK (obvious BETWEEN 0 AND spam)
                     ) STRICT;",
            builder: "spam-tokens",
            builder_version: 1,
            rebuild: Rebuild::AtOnce(examples::rebuild),
            carried_by: &[],
        },
        DerivedTable {
            name: SERVER_TOKENS,
            companions: &[SERVER_LABELS],
            database: DatabaseKind::Global,
            form: DerivedForm::Rows,
            schema: "CREATE TABLE spam_server_tokens (
                         token INTEGER PRIMARY KEY,
                         spam REAL NOT NULL,
                         wanted REAL NOT NULL
                     ) STRICT;
                     CREATE TABLE spam_server_labels (label TEXT PRIMARY KEY) STRICT;",
            builder: "spam-server-tokens",
            builder_version: 1,
            rebuild: Rebuild::AtOnce(server::rebuild),
            carried_by: &[],
        },
    ];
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
        JournalTable {
            name: shadow::MESSAGES,
            database: DatabaseKind::Shadow,
            // `is_caught` is of a message that Junk or a refusal kept from somebody,
            // and `is_inboxed` of one that would have come to the Inbox of somebody:
            // one can be both. `is_known` is of one that is caught where its author is
            // a Known correspondent. `size` is that of the blob and the details.
            // `is_opened` is whether somebody was shown the message, and
            // `label_from` whether its label was given with that or from a list.
            // `is_told` is whether the decision of the filter was shown, and
            // `is_revised` whether the label changed after that. `id` is drawn too.
            schema: "CREATE TABLE spam_shadow_messages (
                     id INTEGER PRIMARY KEY,
                     at INTEGER NOT NULL,
                     draw INTEGER NOT NULL,
                     is_caught INTEGER NOT NULL,
                     is_inboxed INTEGER NOT NULL,
                     is_known INTEGER NOT NULL,
                     size INTEGER NOT NULL,
                     label TEXT,
                     label_from TEXT,
                     is_opened INTEGER NOT NULL DEFAULT 0,
                     is_told INTEGER NOT NULL DEFAULT 0,
                     is_revised INTEGER NOT NULL DEFAULT 0,
                     blob TEXT NOT NULL,
                     details BLOB NOT NULL
                 ) STRICT;
                 CREATE INDEX spam_shadow_messages_draw
                     ON spam_shadow_messages (is_caught, draw);
                 CREATE INDEX spam_shadow_messages_unlabeled
                     ON spam_shadow_messages (is_caught, draw) WHERE label IS NULL;
                 CREATE INDEX spam_shadow_messages_blob ON spam_shadow_messages (blob);",
        },
        JournalTable {
            name: shadow::COUNTS,
            database: DatabaseKind::Shadow,
            // `week` is when it began.
            schema: "CREATE TABLE spam_shadow_counts (
                     week INTEGER NOT NULL,
                     what TEXT NOT NULL,
                     name TEXT NOT NULL,
                     count INTEGER NOT NULL,
                     PRIMARY KEY (week, what, name)
                 ) STRICT, WITHOUT ROWID;",
        },
        JournalTable {
            name: shadow::STATE,
            database: DatabaseKind::Shadow,
            // What each kind of message takes, and the lowest number of those that
            // left: none comes in from there on. `alerted_ms` is for how long the
            // alert of the end was raised.
            schema: "CREATE TABLE spam_shadow_state (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     first_at INTEGER NOT NULL,
                     last_at INTEGER NOT NULL,
                     alerted_ms INTEGER,
                     rest_messages INTEGER NOT NULL,
                     rest_bytes INTEGER NOT NULL,
                     rest_limit INTEGER NOT NULL,
                     caught_messages INTEGER NOT NULL,
                     caught_bytes INTEGER NOT NULL,
                     caught_limit INTEGER NOT NULL
                 ) STRICT;",
        },
    ];
    const BLOB_REFERENCES: &'static [BlobReference] = &[BlobReference {
        table: shadow::MESSAGES,
        column: "blob",
        kind: BlobKind::Shadow,
    }];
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
                what: "the ops that added texts to the list and took them off, with their fuzzy hashes",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: EXAMPLES,
            database: DatabaseKind::Account,
            class: LifecycleClass::OpLogged,
            lifecycle: OF_EXAMPLES,
            residue: Some(OpLogResidue {
                what: "the ops that recorded what an account learned from its mail, with the keyed hashes of the words",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: TOKENS,
            database: DatabaseKind::Account,
            class: LifecycleClass::Derived,
            lifecycle: OF_EXAMPLES,
            residue: None,
        },
        TableLifecycle {
            table: LEARNING,
            database: DatabaseKind::Account,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        TableLifecycle {
            table: VOTES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                // Which account judged which sender, by keyed hashes, and which
                // text, by its fuzzy hash.
                personal_data: PersonalData::Identity,
                retention: Retention::Fixed(SPAM_VOTES_RETENTION),
                deletion: &[
                    DeletionHook::OwningOp,
                    DeletionHook::RetentionPrune,
                    DeletionHook::AccountDestruction,
                ],
            },
            residue: Some(OpLogResidue {
                what: "the ops that recorded which senders and texts an account judged, with the keyed hashes of the senders and the fuzzy ones of the texts",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        // The accounts that are closed and have votes.
        TableLifecycle {
            table: SILENT,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            },
            residue: Some(OpLogResidue {
                what: "the ops that said which accounts were closed while they had votes",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        of_the_metric(
            MISTAKES,
            Retention::Fixed(SPAM_METRIC_RETENTION),
            &[
                DeletionHook::OwningOp,
                DeletionHook::RetentionPrune,
                DeletionHook::AccountDestruction,
            ],
            "the ops that recorded on which messages the User found the filter to be wrong",
        ),
        of_the_metric(
            JUDGED,
            Retention::Fixed(SPAM_METRIC_RETENTION),
            &[
                DeletionHook::OwningOp,
                DeletionHook::RetentionPrune,
                DeletionHook::AccountDestruction,
            ],
            "the ops that noted when each message came and how the filter judged it",
        ),
        of_the_metric(
            WEEKS,
            Retention::Fixed(SPAM_METRIC_RETENTION),
            &[
                DeletionHook::RetentionPrune,
                DeletionHook::AccountDestruction,
            ],
            "the ops that counted how much mail an account received each week",
        ),
        of_the_metric(
            METRIC,
            Retention::WhileAccountExists,
            &[DeletionHook::AccountDestruction],
            "the ops that recorded when a User moved a message into or out of Junk",
        ),
        of_the_server(SERVER_TOKENS, PersonalData::Content),
        of_the_server(SERVER_LABELS, PersonalData::None),
        TableLifecycle {
            table: shadow::REPORTS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        // Whole messages, with who wrote to whom.
        of_the_sample(shadow::MESSAGES, PersonalData::Mixed),
        of_the_sample(shadow::COUNTS, PersonalData::None),
        of_the_sample(shadow::STATE, PersonalData::None),
    ];

    type Op = SpamOp;
    type Error = RejectionLogError;

    fn variant(op: &SpamOp) -> u16 {
        match op {
            SpamOp::AddSpamText(_) => number::ADD_SPAM_TEXT,
            SpamOp::RemoveSpamText(_) => number::REMOVE_SPAM_TEXT,
            SpamOp::PruneSpamTexts(_) => number::PRUNE_SPAM_TEXTS,
            SpamOp::RecordExample(_) => number::RECORD_EXAMPLE,
            SpamOp::RelabelExamples(_) => number::RELABEL_EXAMPLES,
            SpamOp::ForgetExamples(_) => number::FORGET_EXAMPLES,
            SpamOp::KeepShadowReport(_) => number::KEEP_SHADOW_REPORT,
            SpamOp::RecordVotes(_) => number::RECORD_VOTES,
            SpamOp::ForgetVotes(_) => number::FORGET_VOTES,
            SpamOp::PruneVotes(_) => number::PRUNE_VOTES,
            SpamOp::RecordPass(_) => number::RECORD_PASS,
            SpamOp::StartOver(_) => number::START_OVER,
            SpamOp::ListVotedTexts(_) => number::LIST_VOTED_TEXTS,
            SpamOp::SetMistakes(_) => number::SET_MISTAKES,
            SpamOp::CountWeeks(_) => number::COUNT_WEEKS,
            SpamOp::PruneMetric(_) => number::PRUNE_METRIC,
            SpamOp::SilenceVotes(_) => number::SILENCE_VOTES,
        }
    }

    fn encode(op: &SpamOp) -> Result<Vec<u8>, CodecError> {
        match op {
            SpamOp::AddSpamText(payload) => encode_payload(payload),
            SpamOp::RemoveSpamText(payload) => encode_payload(payload),
            SpamOp::PruneSpamTexts(payload) => encode_payload(payload),
            SpamOp::RecordExample(payload) => encode_payload(payload),
            SpamOp::RelabelExamples(payload) => encode_payload(payload),
            SpamOp::ForgetExamples(payload) => encode_payload(payload),
            SpamOp::KeepShadowReport(payload) => encode_payload(payload),
            SpamOp::RecordVotes(payload) => encode_payload(payload),
            SpamOp::ForgetVotes(payload) => encode_payload(payload),
            SpamOp::PruneVotes(payload) => encode_payload(payload),
            SpamOp::RecordPass(payload) => encode_payload(payload),
            SpamOp::StartOver(payload) => encode_payload(payload),
            SpamOp::ListVotedTexts(payload) => encode_payload(payload),
            SpamOp::SetMistakes(payload) => encode_payload(payload),
            SpamOp::CountWeeks(payload) => encode_payload(payload),
            SpamOp::PruneMetric(payload) => encode_payload(payload),
            SpamOp::SilenceVotes(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<SpamOp, CodecError> {
        match (variant, version) {
            (number::ADD_SPAM_TEXT, 1) => decode_payload(payload).map(SpamOp::AddSpamText),
            (number::REMOVE_SPAM_TEXT, 1) => decode_payload(payload).map(SpamOp::RemoveSpamText),
            (number::PRUNE_SPAM_TEXTS, 1) => decode_payload(payload).map(SpamOp::PruneSpamTexts),
            (number::RECORD_EXAMPLE, 1) => decode_payload(payload).map(SpamOp::RecordExample),
            (number::RELABEL_EXAMPLES, 1) => decode_payload(payload).map(SpamOp::RelabelExamples),
            (number::FORGET_EXAMPLES, 1) => decode_payload(payload).map(SpamOp::ForgetExamples),
            (number::KEEP_SHADOW_REPORT, 1) => {
                decode_payload(payload).map(SpamOp::KeepShadowReport)
            }
            (number::RECORD_VOTES, 1) => decode_payload(payload).map(SpamOp::RecordVotes),
            (number::FORGET_VOTES, 1) => decode_payload(payload).map(SpamOp::ForgetVotes),
            (number::PRUNE_VOTES, 1) => decode_payload(payload).map(SpamOp::PruneVotes),
            (number::RECORD_PASS, 1) => decode_payload(payload).map(SpamOp::RecordPass),
            (number::START_OVER, 1) => decode_payload(payload).map(SpamOp::StartOver),
            (number::LIST_VOTED_TEXTS, 1) => decode_payload(payload).map(SpamOp::ListVotedTexts),
            (number::SET_MISTAKES, 1) => decode_payload(payload).map(SpamOp::SetMistakes),
            (number::COUNT_WEEKS, 1) => decode_payload(payload).map(SpamOp::CountWeeks),
            (number::PRUNE_METRIC, 1) => decode_payload(payload).map(SpamOp::PruneMetric),
            (number::SILENCE_VOTES, 1) => decode_payload(payload).map(SpamOp::SilenceVotes),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: SpamOp, prepare: &mut Prepare<'_>) -> Result<SpamOp, RejectionLogError> {
        match op {
            SpamOp::StartOver(op) => Ok(SpamOp::StartOver(op.prepare(prepare))),
            op => examples::prepare(op, prepare),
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
                    "INSERT INTO spam_texts (hash, added_at, listed_by) VALUES (?1, ?2, ?3)
                     ON CONFLICT (hash) DO UPDATE
                         SET added_at = excluded.added_at, listed_by = excluded.listed_by",
                    (hash.as_bytes(), at_unix_ms, ListedBy::Operator.as_str()),
                )?;
                tx.execute(
                    "DELETE FROM spam_texts WHERE listed_by = ?3 AND hash != ?1 AND hash NOT IN (
                         SELECT hash FROM spam_texts WHERE listed_by = ?3 AND hash != ?1
                         ORDER BY added_at DESC, hash LIMIT max(?2 - 1, 0))",
                    (hash.as_bytes(), most, ListedBy::Operator.as_str()),
                )?
            }
            SpamOp::RemoveSpamText(RemoveSpamText { hash }) => {
                tx.execute(
                    "DELETE FROM spam_texts WHERE hash = ?1 AND listed_by = ?2",
                    (hash.as_bytes(), ListedBy::Operator.as_str()),
                )?;
                let refused = tx.execute(
                    "UPDATE spam_texts SET listed_by = ?2 WHERE hash = ?1",
                    (hash.as_bytes(), REFUSED),
                )?;
                if refused > 0 {
                    voted::remove_near(*hash, tx)?;
                }
                refused
            }
            SpamOp::PruneSpamTexts(PruneSpamTexts {
                added_before_unix_ms,
            }) => tx.execute(
                "DELETE FROM spam_texts WHERE added_at < ?1",
                [added_before_unix_ms],
            )?,
            SpamOp::KeepShadowReport(payload) => return shadow::keep_report(payload, tx),
            SpamOp::RecordExample(op) => return op.apply(tx),
            SpamOp::RelabelExamples(op) => return op.apply(tx),
            SpamOp::ForgetExamples(op) => return op.apply(tx),
            SpamOp::RecordVotes(op) => return Ok(op.apply(tx)?),
            SpamOp::ForgetVotes(op) => return Ok(op.apply(tx)?),
            SpamOp::PruneVotes(op) => return Ok(op.apply(tx)?),
            SpamOp::RecordPass(op) => return Ok(op.apply(tx)?),
            SpamOp::StartOver(op) => return op.apply(tx),
            SpamOp::ListVotedTexts(op) => return Ok(op.apply(tx)?),
            SpamOp::SetMistakes(op) => return Ok(op.apply(tx)?),
            SpamOp::CountWeeks(op) => return Ok(op.apply(tx)?),
            SpamOp::PruneMetric(op) => return Ok(op.apply(tx)?),
            SpamOp::SilenceVotes(op) => return Ok(op.apply(tx)?),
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
        let of_examples = examples::golden_samples();
        let report = SpamOp::KeepShadowReport(KeepReport::golden_sample());
        let of_votes = votes::golden_samples();
        let of_the_learner = state::golden_samples();
        let samples = texts.chain([prune]).chain(of_examples).chain([report]);
        let samples = samples.chain(of_votes).chain(of_the_learner);
        let samples = samples.chain(voted::golden_sample());
        samples.chain(metric::golden_samples()).collect()
    }
}

/// Made again once a day from the accounts there are then.
const fn of_the_server(table: &'static str, personal_data: PersonalData) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::Derived,
        lifecycle: Lifecycle {
            personal_data,
            retention: Retention::Fixed(SPAM_SERVER_REFRESH_INTERVAL),
            deletion: &[DeletionHook::BuilderRebuild],
        },
        residue: None,
    }
}

/// What a User did with their mail, by message or by week.
const fn of_the_metric(
    table: &'static str,
    retention: Retention,
    deletion: &'static [DeletionHook],
    what: &'static str,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Account,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Activity,
            retention,
            deletion,
        },
        residue: Some(OpLogResidue {
            what,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

/// What a message said, as keyed hashes. An example goes when the User takes its
/// label back or when newer ones take its place, and with its account.
const OF_EXAMPLES: Lifecycle = Lifecycle {
    personal_data: PersonalData::Content,
    retention: Retention::WhileAccountExists,
    deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
};

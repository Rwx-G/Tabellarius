//! The examples of an account and the count of their tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_sandbox::ImageHash;
use tabellarius_store::{
    Batch, DatabaseName, DerivedBuild, DerivedTx, OpFailure, Prepare, Reached, Snapshot, Store,
    StoreError, Tx,
};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    SPAM_EXAMPLES_OLD_AFTER, SPAM_EXAMPLES_PER_BATCH, SPAM_EXAMPLES_PER_LABEL_MAX,
    SPAM_EXAMPLES_RECENT,
};

use crate::family::{RejectionLogError, SpamFamily, SpamOp};

use super::combine::{Counts, Learned};
use super::tokens::{TOKEN_BYTES, Tokens};

/// The op-logged table of the examples.
pub(crate) const EXAMPLES: &str = "spam_examples";
/// The derived table of the counts of their tokens.
pub(crate) const TOKENS: &str = "spam_tokens";

/// What an example is one of. That of the sample of Shadow mode is another type
/// ([`crate::shadow::Label`]), with a format of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Label {
    /// Spam.
    Spam,
    /// Mail the User wants.
    Wanted,
}

impl Label {
    /// Both.
    pub const ALL: [Self; 2] = [Self::Spam, Self::Wanted];

    /// Its name in the table and in the metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Wanted => "wanted",
        }
    }

    pub(crate) fn stored(text: &str) -> Self {
        match text {
            "spam" => Self::Spam,
            // The schema has no third one.
            _ => Self::Wanted,
        }
    }
}

/// What told the label of an example. That of a stronger one is never changed by a
/// weaker one. When there is no room for all, the weaker also leaves first, but age
/// counts as well: see [`train`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Source {
    /// The User moved the message to Junk or out of it.
    User,
    /// The User kept the message.
    Kept,
    /// It was in or out of Junk where it was imported from.
    Import,
    /// Spam the filter was sure of, and nobody took out of Junk. It is no example
    /// of wanted mail, and what it teaches stays with its account.
    Obvious,
    /// The User read the message and left it where it was, which is a way to keep it.
    Read,
}

impl Source {
    /// Its name in the table and in the metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Kept => "kept",
            Self::Import => "import",
            Self::Obvious => "obvious",
            Self::Read => "read",
        }
    }

    /// Each of them.
    pub const ALL: [Self; 5] = [
        Self::User,
        Self::Kept,
        Self::Import,
        Self::Obvious,
        Self::Read,
    ];

    fn stored(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.as_str() == text)
    }

    /// How much its word is worth, beside that of the others: what the User did
    /// about this message comes before what they did not do.
    const fn strength(self) -> i64 {
        match self {
            Self::Obvious => 1,
            Self::Kept | Self::Read => 2,
            Self::Import => 3,
            Self::User => 4,
        }
    }
}

/// A message an account learns from.
///
/// `Debug` shows no token.
#[derive(Clone, PartialEq, Eq)]
pub struct Example {
    message: MessageId,
    label: Label,
    source: Source,
    learned_at: i64,
    tokens: Vec<u8>,
    pictures: Vec<u8>,
}

impl Example {
    /// The `message` with these `tokens`, whose `label` the account was told by
    /// `source` at `learned_at` (UTC Unix milliseconds), which says how old the
    /// example is.
    pub fn new(
        message: MessageId,
        label: Label,
        source: Source,
        learned_at: i64,
        tokens: &Tokens,
    ) -> Self {
        let numbers = tokens.numbers().map(u64::to_be_bytes);
        let pictures = tokens.pictures().iter().map(|hash| hash.to_kept());
        Self {
            message,
            label,
            source,
            learned_at,
            tokens: numbers.flat_map(|bytes| *low_bytes(&bytes)).collect(),
            pictures: pictures.flatten().collect(),
        }
    }
}

impl fmt::Debug for Example {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Example")
            .field("message", &self.message)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// The bytes of a token: the others are zero.
fn low_bytes(number: &[u8; 8]) -> &[u8; TOKEN_BYTES] {
    let [_, _, _, bytes @ ..] = number;
    bytes
}

/// The tokens an example is stored with.
fn unpacked(tokens: &[u8]) -> impl Iterator<Item = i64> {
    let (tokens, _) = tokens.as_chunks::<TOKEN_BYTES>();
    tokens
        .iter()
        .map(|&[a, b, c, d, e]| i64::from_be_bytes([0, 0, 0, a, b, c, d, e]))
}

impl RecordExample {
    /// The message, when the User kept it, and when that was (UTC Unix milliseconds).
    pub(crate) fn kept(&self) -> Option<(MessageId, i64)> {
        let is_kept = matches!(self.source, Source::Kept | Source::Read);
        is_kept.then_some((self.message, self.learned_at))
    }
}

/// Adds an example. The message must have none, and the account room for it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordExample {
    message: MessageId,
    label: Label,
    source: Source,
    learned_at: i64,
    /// Five bytes each, sorted.
    tokens: Vec<u8>,
    /// The hashes of the pictures, one after the other.
    pictures: Vec<u8>,
    /// The position of the op, which `prepare` gives.
    seq: Option<u64>,
}

/// An example as whoever builds an op read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    message: MessageId,
    /// The position of the op that recorded it, or gave it its label.
    seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Relabeled {
    example: Known,
    label: Label,
    source: Source,
    learned_at: i64,
}

/// Gives examples the other label, or the same one by a stronger source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelabelExamples {
    examples: Vec<Relabeled>,
    /// The position of the op, which `prepare` gives.
    seq: Option<u64>,
}

/// Forgets examples.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgetExamples {
    examples: Vec<Known>,
}

/// Shows no token.
impl fmt::Debug for RecordExample {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordExample")
            .field("message", &self.message)
            .field("label", &self.label)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Allocated from SQLite's high-water mark, an `i64`.
fn stored(id: MessageId) -> i64 {
    id.allocated().get().cast_signed()
}

const COUNT: &str = "SELECT count(*) FROM spam_examples WHERE label = ?1";

fn count(label: Label, prepare: &Prepare<'_>) -> Result<usize, RejectionLogError> {
    let count: Option<i64> = prepare.query_optional(COUNT, [label.as_str()], |row| row.get(0))?;
    Ok(usize::try_from(count.unwrap_or(0)).unwrap_or(0))
}

/// The label of an example, and how strong its source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Word {
    label: Label,
    strength: i64,
}

impl Word {
    fn new(label: Label, source: Source) -> Self {
        let strength = source.strength();
        Self { label, strength }
    }

    /// Whether nobody said so, and the other accounts are not to learn it.
    fn is_obvious(self) -> bool {
        self.strength == Source::Obvious.strength()
    }

    /// Whether it takes the place of `known`. Of two as strong the later has the
    /// last word, and the same again says nothing.
    fn replaces(self, known: Word) -> bool {
        self.strength > known.strength
            || (self.strength == known.strength && self.label != known.label)
    }
}

/// What is known of an example, when it is still as it was read.
fn found(known: Known, prepare: &Prepare<'_>) -> Result<Word, RejectionLogError> {
    let word: Option<(String, i64)> = prepare.query_optional(
        "SELECT label, strength FROM spam_examples WHERE message_id = ?1 AND recorded_seq = ?2",
        (stored(known.message), known.seq.cast_signed()),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (label, strength) = word.ok_or(RejectionLogError::Outdated)?;
    let label = Label::stored(&label);
    Ok(Word { label, strength })
}

/// Refuses an op on examples that was made for another state than there is, and gives
/// the others their position.
pub(crate) fn prepare(op: SpamOp, prepare: &Prepare<'_>) -> Result<SpamOp, RejectionLogError> {
    let seq = Some(prepare.seq().get());
    let refused = Err(RejectionLogError::Outdated);
    match op {
        SpamOp::RecordExample(record) => {
            let known: Option<i64> = prepare.query_optional(
                "SELECT 1 FROM spam_examples WHERE message_id = ?1",
                [stored(record.message)],
                |row| row.get(0),
            )?;
            if known.is_some() || count(record.label, prepare)? >= SPAM_EXAMPLES_PER_LABEL_MAX {
                return refused;
            }
            Ok(SpamOp::RecordExample(RecordExample { seq, ..record }))
        }
        SpamOp::RelabelExamples(relabel) => {
            // The labels of those that get another one.
            let mut given = Vec::new();
            for relabeled in &relabel.examples {
                let known = found(relabeled.example, prepare)?;
                if !Word::new(relabeled.label, relabeled.source).replaces(known) {
                    return refused;
                }
                if relabeled.label != known.label {
                    given.push(relabeled.label);
                }
            }
            for label in Label::ALL {
                let joining = given.iter().filter(|&&it| it == label).count();
                let after = count(label, prepare)? + joining;
                if after > SPAM_EXAMPLES_PER_LABEL_MAX + (given.len() - joining) {
                    return refused;
                }
            }
            Ok(SpamOp::RelabelExamples(RelabelExamples { seq, ..relabel }))
        }
        SpamOp::ForgetExamples(forget) => {
            for &known in &forget.examples {
                found(known, prepare)?;
            }
            Ok(SpamOp::ForgetExamples(forget))
        }
        others => Ok(others),
    }
}

impl RecordExample {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        let seq = self.seq.ok_or(RejectionLogError::NotPrepared)?;
        let pictures = Some(&self.pictures).filter(|hashes| !hashes.is_empty());
        tx.execute(
            "INSERT INTO spam_examples
                 (message_id, label, source, strength, learned_at, recorded_seq, tokens,
                  pictures)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            (
                stored(self.message),
                self.label.as_str(),
                self.source.as_str(),
                self.source.strength(),
                self.learned_at,
                seq.cast_signed(),
                &self.tokens,
                pictures,
            ),
        )?;
        Ok(())
    }
}

impl RelabelExamples {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        let seq = self.seq.ok_or(RejectionLogError::NotPrepared)?;
        for relabeled in &self.examples {
            tx.execute(
                "UPDATE spam_examples
                 SET label = ?2, source = ?3, strength = ?4, learned_at = ?5,
                     recorded_seq = ?6
                 WHERE message_id = ?1",
                (
                    stored(relabeled.example.message),
                    relabeled.label.as_str(),
                    relabeled.source.as_str(),
                    relabeled.source.strength(),
                    relabeled.learned_at,
                    seq.cast_signed(),
                ),
            )?;
        }
        Ok(())
    }
}

impl ForgetExamples {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        for known in &self.examples {
            tx.execute(
                "DELETE FROM spam_examples WHERE message_id = ?1",
                [stored(known.message)],
            )?;
        }
        Ok(())
    }
}

pub(crate) fn golden_samples() -> Vec<SpamOp> {
    let message = |number: u64| {
        let number = std::num::NonZeroU64::MIN.saturating_add(number);
        MessageId::from_allocated(number)
    };
    let learned_at = 1_796_515_200_000;
    vec![
        SpamOp::RecordExample(RecordExample {
            message: message(4),
            label: Label::Spam,
            source: Source::User,
            learned_at,
            tokens: vec![0, 1, 2, 3, 4, 250, 251, 252, 253, 254],
            pictures: vec![1; ImageHash::KEPT_BYTES],
            seq: Some(7),
        }),
        SpamOp::RelabelExamples(RelabelExamples {
            examples: vec![Relabeled {
                example: Known {
                    message: message(4),
                    seq: 7,
                },
                label: Label::Wanted,
                source: Source::Kept,
                learned_at,
            }],
            seq: Some(9),
        }),
        SpamOp::ForgetExamples(ForgetExamples {
            examples: vec![
                Known {
                    message: message(4),
                    seq: 9,
                },
                Known {
                    message: message(300),
                    seq: 8,
                },
            ],
        }),
    ]
}

/// Counts the tokens of every example again. It takes eight bytes for each token
/// of each example meanwhile: 16 MB for the most there can be.
pub(crate) fn rebuild(tx: &DerivedTx<'_>) -> Result<(), RejectionLogError> {
    tx.execute("DELETE FROM spam_tokens", ())?;
    let examples: Vec<i64> =
        tx.query_rows("SELECT message_id FROM spam_examples", (), |row| row.get(0))?;
    // The token, then a bit for its label and one for what is obvious.
    let mut seen: Vec<i64> = Vec::new();
    {
        let mut read = tx
            .statement("SELECT label, strength, tokens FROM spam_examples WHERE message_id = ?1")?;
        for message in examples {
            let example = read.query_optional([message], |row| {
                let label = Label::stored(&row.get::<_, String>(0)?);
                let strength = row.get(1)?;
                Ok((Word { label, strength }, row.get::<_, Vec<u8>>(2)?))
            })?;
            if let Some((word, tokens)) = example {
                let is_wanted = i64::from(word.label == Label::Wanted);
                let bits = is_wanted << 1 | i64::from(word.is_obvious());
                seen.extend(unpacked(&tokens).map(|token| token << 2 | bits));
            }
        }
    }
    seen.sort_unstable();
    let mut insert = tx.statement(
        "INSERT INTO spam_tokens (token, spam, wanted, obvious) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for same in seen.chunk_by(|one, other| one >> 2 == other >> 2) {
        let wanted: i64 = same.iter().map(|it| it >> 1 & 1).sum();
        let spam: i64 = same.iter().map(|it| 1 - (it >> 1 & 1)).sum();
        let obvious: i64 = same.iter().map(|it| it & 1).sum();
        insert.execute((same[0] >> 2, spam, wanted, obvious))?;
    }
    Ok(())
}

/// How the counts of one token change.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Change {
    spam: i64,
    wanted: i64,
    /// Of the spam, that of [`Source::Obvious`].
    obvious: i64,
}

/// How the counts of the tokens change with a batch.
#[derive(Default)]
struct Changes(BTreeMap<i64, Change>);

impl Changes {
    fn add(&mut self, tokens: &[u8], word: Word, count: i64) {
        for token in unpacked(tokens) {
            let change = self.0.entry(token).or_default();
            match word.label {
                Label::Spam => change.spam += count,
                Label::Wanted => change.wanted += count,
            }
            if word.is_obvious() {
                change.obvious += count;
            }
        }
    }

    fn write(&self, tx: &DerivedTx<'_>) -> Result<(), RejectionLogError> {
        let mut add = tx.statement(
            "INSERT INTO spam_tokens (token, spam, wanted, obvious) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (token) DO UPDATE
                 SET spam = spam + excluded.spam, wanted = wanted + excluded.wanted,
                     obvious = obvious + excluded.obvious",
        )?;
        // What is taken away was counted, so there is a row.
        let mut take = tx.statement(
            "UPDATE spam_tokens
             SET spam = spam + ?2, wanted = wanted + ?3, obvious = obvious + ?4 WHERE token = ?1",
        )?;
        let mut clear =
            tx.statement("DELETE FROM spam_tokens WHERE token = ?1 AND spam = 0 AND wanted = 0")?;
        for (&token, &change) in &self.0 {
            if change == Change::default() {
                continue;
            }
            let row = (token, change.spam, change.wanted, change.obvious);
            // More obvious ones than spam: some of what was there left.
            if change.wanted >= 0 && change.obvious >= 0 && change.spam >= change.obvious {
                add.execute(row)?;
                continue;
            }
            if take.execute(row)? != 1 {
                return Err(RejectionLogError::NotCounted);
            }
            clear.execute([token])?;
        }
        Ok(())
    }
}

/// Why an account does not learn.
#[derive(Debug, thiserror::Error)]
pub enum TrainingError {
    /// More than [`SPAM_EXAMPLES_PER_BATCH`] messages at once.
    #[error("{0} examples are too many for one batch")]
    TooMany(usize),
    /// The account could not be read.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What a batch has to have for an account to learn, or to forget.
///
/// It is made for the state it was read in: when the examples changed before the
/// batch commits, nothing of the batch is written, [`is_outdated`] says so, and
/// the caller asks again.
#[must_use]
#[derive(Default)]
pub struct Training {
    ops: Vec<SpamOp>,
    changes: Changes,
}

impl fmt::Debug for Training {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Training")
            .field("ops", &self.ops)
            .finish_non_exhaustive()
    }
}

impl Training {
    /// Whether there is nothing to write.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The messages that become examples or change their label, by what they are
    /// examples of and what said so.
    pub fn learned(&self) -> impl Iterator<Item = (Label, Source)> + '_ {
        self.ops.iter().flat_map(|op| {
            let (recorded, relabeled) = match op {
                SpamOp::RecordExample(record) => (Some((record.label, record.source)), &[][..]),
                SpamOp::RelabelExamples(relabel) => (None, &*relabel.examples),
                _ => (None, &[][..]),
            };
            let relabeled = relabeled.iter().map(|it| (it.label, it.source));
            recorded.into_iter().chain(relabeled)
        })
    }

    /// Adds it to `batch`, for the database of the account it was asked for. A
    /// batch has one at most.
    pub fn add_to(self, batch: &mut Batch) {
        if self.is_empty() {
            return;
        }
        for op in self.ops {
            batch.push::<SpamFamily>(op);
        }
        let changes = self.changes;
        batch.derive::<SpamFamily>(TOKENS, move |_, tx| changes.write(tx));
    }
}

/// Whether a batch was refused since what a [`Training`] of it was made for is no
/// longer so.
pub fn is_outdated(error: &StoreError) -> bool {
    let StoreError::OpFailed {
        source: OpFailure::Prepare(source),
        ..
    } = error
    else {
        return false;
    };
    matches!(source.downcast_ref(), Some(RejectionLogError::Outdated))
}

/// An example of the table.
struct Kept {
    known: Known,
    word: Word,
    tokens: Vec<u8>,
}

struct Reader<'s>(tabellarius_store::SnapshotStatement<'s>);

impl<'s> Reader<'s> {
    fn new(snapshot: &'s Snapshot<'_>) -> Result<Self, StoreError> {
        let read = "SELECT label, recorded_seq, tokens, strength FROM spam_examples
                    WHERE message_id = ?1";
        snapshot.statement(read).map(Self)
    }

    fn read(&mut self, message: MessageId) -> Result<Option<Kept>, StoreError> {
        let mut kept = None;
        self.0.each_row([stored(message)], |row| {
            kept = Some(Kept {
                known: Known {
                    message,
                    seq: row.get::<_, i64>(1)?.cast_unsigned(),
                },
                word: Word {
                    label: Label::stored(&row.get::<_, String>(0)?),
                    strength: row.get(3)?,
                },
                tokens: row.get(2)?,
            });
            Ok(())
        })?;
        Ok(kept)
    }
}

/// An example that may have to leave.
struct Place {
    strength: i64,
    learned_at: i64,
    message: MessageId,
}

/// The turn in which an example of this strength leaves, the first first. An old one
/// goes before any later one of a source that says what the User wants or did. What
/// only the filter said takes no place of what the User said, however old that is.
fn turn(strength: i64, is_old: bool) -> i64 {
    const USER: i64 = Source::User.strength();
    const OBVIOUS: i64 = Source::Obvious.strength();
    match (is_old, strength) {
        (true, USER) => USER + 1,
        (true, weaker) => weaker,
        // After all that is old but the word of the User.
        (false, OBVIOUS) => USER,
        (false, stronger) => USER + stronger,
    }
}

/// Which of the examples of a label leave when `excess` are too many at `now`. The
/// latest [`SPAM_EXAMPLES_RECENT`] stay whatever told their label, but for what only
/// the filter said.
fn leaving(mut there: Vec<Place>, excess: usize, now: i64) -> Vec<MessageId> {
    let old_after = milliseconds(SPAM_EXAMPLES_OLD_AFTER);
    let old_before = now.saturating_sub(old_after);
    there.sort_unstable_by_key(|it| std::cmp::Reverse((it.learned_at, it.message)));
    let mut recent = 0;
    there.retain(|it| {
        let stays = it.strength != Source::Obvious.strength() && recent < SPAM_EXAMPLES_RECENT;
        recent += usize::from(stays);
        !stays
    });
    there.sort_by_key(|it| {
        let turn = turn(it.strength, it.learned_at < old_before);
        (turn, it.learned_at, it.message)
    });
    there.iter().take(excess).map(|it| it.message).collect()
}

/// What `examples` change at `now`, given what there is.
fn plan(
    snapshot: &Snapshot<'_>,
    mut examples: BTreeMap<MessageId, Example>,
    leaving_first: &BTreeSet<MessageId>,
    now: i64,
) -> Result<Training, StoreError> {
    let mut reader = Reader::new(snapshot)?;
    let mut changes = Changes::default();
    let mut forget = Vec::new();
    let mut taken = BTreeMap::new();
    for &message in leaving_first {
        examples.remove(&message);
        if let Some(kept) = reader.read(message)? {
            changes.add(&kept.tokens, kept.word, -1);
            forget.push(kept.known);
            taken.insert(message, kept.word.label);
        }
    }
    // With what the message is now, when it is an example.
    let mut coming = BTreeMap::new();
    for (message, example) in examples {
        let kept = reader.read(message)?;
        let word = Word::new(example.label, example.source);
        if kept.as_ref().is_none_or(|kept| word.replaces(kept.word)) {
            coming.insert(message, (example, kept));
        }
    }
    let mut forgotten = Vec::new();
    for label in Label::ALL {
        let of_label = coming
            .values()
            .filter(|(example, _)| example.label == label);
        let mut after: Vec<_> = of_label
            .map(|(example, _)| Place {
                strength: example.source.strength(),
                learned_at: example.learned_at,
                message: example.message,
            })
            .collect();
        // Those of this label that are replaced, some of them by the same label.
        let replaced = coming.values().filter_map(|(_, kept)| kept.as_ref());
        let replaced = replaced.filter(|kept| kept.word.label == label).count();
        let mut there = 0;
        snapshot
            .statement(COUNT)?
            .each_row([label.as_str()], |row| {
                there = usize::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
                Ok(())
            })?;
        let replaced = replaced + taken.values().filter(|&&of| of == label).count();
        let excess = (there + after.len()).saturating_sub(replaced + SPAM_EXAMPLES_PER_LABEL_MAX);
        if excess == 0 {
            continue;
        }
        snapshot
            .statement(PLACES)?
            .each_row([label.as_str()], |row| {
                let message = u64::try_from(row.get::<_, i64>(2)?).ok();
                if let Some(message) = message.and_then(std::num::NonZeroU64::new) {
                    let message = MessageId::from_allocated(message);
                    if !coming.contains_key(&message) && !taken.contains_key(&message) {
                        after.push(Place {
                            strength: row.get(0)?,
                            learned_at: row.get(1)?,
                            message,
                        });
                    }
                }
                Ok(())
            })?;
        forgotten.extend(leaving(after, excess, now));
    }

    for message in forgotten {
        let kept = match coming.remove(&message) {
            Some((_, kept)) => kept,
            None => reader.read(message)?,
        };
        // One that is new and would be the first to leave is none.
        if let Some(kept) = kept {
            changes.add(&kept.tokens, kept.word, -1);
            forget.push(kept.known);
        }
    }
    let (mut relabeled, mut recorded) = (Vec::new(), Vec::new());
    for (example, kept) in coming.into_values() {
        let word = Word::new(example.label, example.source);
        if let Some(kept) = kept {
            changes.add(&kept.tokens, kept.word, -1);
            changes.add(&kept.tokens, word, 1);
            relabeled.push(Relabeled {
                example: kept.known,
                label: example.label,
                source: example.source,
                learned_at: example.learned_at,
            });
        } else {
            changes.add(&example.tokens, word, 1);
            recorded.push(SpamOp::RecordExample(RecordExample {
                message: example.message,
                label: example.label,
                source: example.source,
                learned_at: example.learned_at,
                tokens: example.tokens,
                pictures: example.pictures,
                seq: None,
            }));
        }
    }
    let mut ops = Vec::new();
    if !forget.is_empty() {
        ops.push(SpamOp::ForgetExamples(ForgetExamples { examples: forget }));
    }
    if !relabeled.is_empty() {
        ops.push(SpamOp::RelabelExamples(RelabelExamples {
            examples: relabeled,
            seq: None,
        }));
    }
    ops.append(&mut recorded);
    Ok(Training { ops, changes })
}

/// An example without what it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) label: Label,
    /// None for one a later build knows.
    pub(crate) source: Option<Source>,
    pub(crate) learned_at: i64,
}

/// The examples of `account`, which are few. Asking is no use of the account.
pub(crate) async fn heads(
    store: &Store,
    account: AccountId,
) -> Result<BTreeMap<MessageId, Head>, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), |connection| {
        let mut heads = connection
            .prepare("SELECT message_id, label, source, learned_at FROM spam_examples")?;
        let heads = heads.query_map((), |row| {
            let message = u64::try_from(row.get::<_, i64>(0)?).ok();
            let message = message.and_then(std::num::NonZeroU64::new);
            let head = Head {
                label: Label::stored(&row.get::<_, String>(1)?),
                source: Source::stored(&row.get::<_, String>(2)?),
                learned_at: row.get(3)?,
            };
            Ok(message.map(|message| (MessageId::from_allocated(message), head)))
        })?;
        heads.filter_map(Result::transpose).collect()
    });
    read.await
}

pub(crate) const JUNKED: &str = "SELECT tokens, learned_at FROM spam_examples
     WHERE label = 'spam' AND strength = ?1 AND learned_at >= ?2";

/// When the User of `account` last junked a message of each of `authors`, which are
/// tokens of addresses: those they junked since `since`.
pub(crate) async fn last_junked(
    store: &Store,
    account: AccountId,
    authors: BTreeSet<u64>,
    since: i64,
) -> Result<BTreeMap<u64, i64>, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut select = connection.prepare(JUNKED)?;
        let mut rows = select.query((Source::User.strength(), since))?;
        let mut last = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let at: i64 = row.get(1)?;
            for token in unpacked(row.get_ref(0)?.as_blob()?).map(i64::cast_unsigned) {
                if authors.contains(&token) {
                    let last = last.entry(token).or_insert(at);
                    *last = at.max(*last);
                }
            }
        }
        Ok(last)
    });
    read.await
}

/// In how many examples each of `tokens` is; zero while the counts wait for their
/// builder ([`build_counts`]).
pub(crate) async fn counts_of(
    store: &Store,
    account: AccountId,
    tokens: Vec<u64>,
) -> Result<Vec<Counts>, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut select = connection.prepare(COUNTS)?;
        let mut counts = Vec::with_capacity(tokens.len());
        for token in tokens {
            let mut rows = select.query([token.cast_signed()])?;
            counts.push(match rows.next()? {
                Some(row) => Counts {
                    spam: row.get(0)?,
                    wanted: row.get(1)?,
                },
                None => Counts::default(),
            });
        }
        Ok(counts)
    });
    read.await
}

pub(crate) const PLACES: &str = "SELECT strength, learned_at, message_id FROM spam_examples
     WHERE label = ?1";

/// Whether the counts wait for their builder, as those of an account that was
/// there before this table.
async fn is_waiting(store: &Store, account: AccountId) -> Result<bool, StoreError> {
    let build = store.derived_build::<SpamFamily>(DatabaseName::Account(account), TOKENS);
    Ok(build.await? != DerivedBuild::Done)
}

/// Builds the counts when they wait for it. Nothing learned in the meantime could
/// be taken away from them.
pub async fn build_counts(store: &Store, account: AccountId) -> Result<(), StoreError> {
    if !is_waiting(store, account).await? {
        return Ok(());
    }
    let name = DatabaseName::Account(account);
    let step = store.step_derived_build::<SpamFamily>(name, TOKENS, None, Reached::End, rebuild);
    match step.await {
        // Somebody else did it.
        Err(StoreError::DerivedBuildMoved { .. }) => Ok(()),
        built => built,
    }
}

fn check(count: usize) -> Result<(), TrainingError> {
    match count > SPAM_EXAMPLES_PER_BATCH {
        true => Err(TrainingError::TooMany(count)),
        false => Ok(()),
    }
}

/// What `account` has to write to learn from `examples` at `now` (UTC Unix
/// milliseconds), of which there are [`SPAM_EXAMPLES_PER_BATCH`] at most.
///
/// A message is one example, whose label is the last it was given by the strongest
/// [`Source`] that spoke of it; the same again changes nothing.
///
/// Of each label [`SPAM_EXAMPLES_PER_LABEL_MAX`] are kept. The latest
/// [`SPAM_EXAMPLES_RECENT`] of them stay whatever told their label. Of the others
/// those older than [`SPAM_EXAMPLES_OLD_AFTER`] leave first, then the weakest, then the
/// oldest: what an account wants changes, and one that imported years of mail or
/// moved much of it learns the new as well. [`Source::Obvious`] has no such share and
/// never takes the place of a word of the User.
pub async fn train(
    store: &Store,
    account: AccountId,
    examples: Vec<Example>,
    now: i64,
) -> Result<Training, TrainingError> {
    revise(store, account, examples, BTreeSet::new(), now).await
}

/// The same, and what it takes to forget the examples of `forgotten` first: a batch has
/// one [`Training`] at most. Of these there may be more, whose tokens nobody has to
/// make.
pub(crate) async fn revise(
    store: &Store,
    account: AccountId,
    examples: Vec<Example>,
    forgotten: BTreeSet<MessageId>,
    now: i64,
) -> Result<Training, TrainingError> {
    check(examples.len())?;
    build_counts(store, account).await?;
    let mut last: BTreeMap<MessageId, Example> = BTreeMap::new();
    for mut example in examples {
        // One of the future would be the latest for ever.
        example.learned_at = example.learned_at.min(now);
        let strength = example.source.strength();
        let known = last.get(&example.message);
        if known.is_none_or(|known| known.source.strength() <= strength) {
            last.insert(example.message, example);
        }
    }
    let name = DatabaseName::Account(account);
    let planned = store.read_snapshot(name, move |snapshot| plan(snapshot, last, &forgotten, now));
    Ok(planned.await?)
}

/// What `account` has to write to forget what it learned from `messages`, of which
/// there are [`SPAM_EXAMPLES_PER_BATCH`] at most. One that is no example changes
/// nothing.
pub async fn untrain(
    store: &Store,
    account: AccountId,
    messages: Vec<MessageId>,
) -> Result<Training, TrainingError> {
    check(messages.len())?;
    let forgotten = messages.into_iter().collect();
    revise(store, account, Vec::new(), forgotten, 0).await
}

pub(crate) const TOTALS: &str = "SELECT label, count(*) FROM spam_examples GROUP BY label";
pub(crate) const COUNTS: &str = "SELECT spam, wanted FROM spam_tokens WHERE token = ?1";
pub(crate) const PICTURES: &str =
    "SELECT label, pictures FROM spam_examples WHERE pictures IS NOT NULL";

/// How many examples `account` has; none while its counts wait for their builder.
/// Asking is no use of the account.
pub(super) async fn totals(
    store: &Store,
    account: AccountId,
) -> Result<Option<Counts>, StoreError> {
    if is_waiting(store, account).await? {
        return Ok(None);
    }
    let count = store.read_aside(DatabaseName::Account(account), |connection| {
        let mut counts = Counts::default();
        let mut totals = connection.prepare(TOTALS)?;
        let mut totals = totals.query(())?;
        while let Some(row) = totals.next()? {
            match Label::stored(&row.get::<_, String>(0)?) {
                Label::Spam => counts.spam = row.get(1)?,
                Label::Wanted => counts.wanted = row.get(1)?,
            }
        }
        Ok(counts)
    });
    count.await.map(Some)
}

pub(crate) const OBVIOUS: &str =
    "SELECT count(*) FROM spam_examples WHERE label = 'spam' AND strength = ?1";

/// How many of the examples of `account` the others may learn from, as
/// [`totals`] says how many there are.
pub(super) async fn totals_for_others(
    store: &Store,
    account: AccountId,
) -> Result<Option<Counts>, StoreError> {
    let Some(all) = totals(store, account).await? else {
        return Ok(None);
    };
    let obvious = store.read_aside(DatabaseName::Account(account), |connection| {
        connection.query_row(OBVIOUS, [Source::Obvious.strength()], |row| {
            row.get::<_, u32>(0)
        })
    });
    let spam = all.spam.saturating_sub(obvious.await?);
    Ok(Some(Counts { spam, ..all }))
}

/// What `account` learned that is about the message `tokens` are of; none while
/// its counts wait for their builder ([`build_counts`]).
pub async fn learned(
    store: &Store,
    account: AccountId,
    tokens: &Tokens,
) -> Result<Option<Learned>, StoreError> {
    if is_waiting(store, account).await? {
        return Ok(None);
    }
    let numbers: Vec<_> = tokens.numbers().map(u64::cast_signed).collect();
    let pictures = tokens.pictures().to_vec();
    let read = store.read_snapshot(DatabaseName::Account(account), move |snapshot| {
        let mut learned = Learned {
            tokens: vec![Counts::default(); numbers.len()],
            ..Learned::default()
        };
        snapshot.statement(TOTALS)?.each_row((), |row| {
            match Label::stored(&row.get::<_, String>(0)?) {
                Label::Spam => learned.examples.spam = row.get(1)?,
                Label::Wanted => learned.examples.wanted = row.get(1)?,
            }
            Ok(())
        })?;
        if learned.examples == Counts::default() {
            return Ok(learned);
        }
        let mut statement = snapshot.statement(COUNTS)?;
        for (token, counts) in numbers.iter().zip(&mut learned.tokens) {
            statement.each_row([token], |row| {
                *counts = Counts {
                    spam: row.get(0)?,
                    wanted: row.get(1)?,
                };
                Ok(())
            })?;
        }
        if !pictures.is_empty() {
            snapshot.statement(PICTURES)?.each_row((), |row| {
                let kept: Vec<u8> = row.get(1)?;
                let mut kept = kept
                    .chunks(ImageHash::KEPT_BYTES)
                    .filter_map(ImageHash::from_kept);
                if kept.any(|kept| pictures.iter().any(|hash| hash.is_copy_of(kept))) {
                    match Label::stored(&row.get::<_, String>(0)?) {
                        Label::Spam => learned.pictures.spam += 1,
                        Label::Wanted => learned.pictures.wanted += 1,
                    }
                }
                Ok(())
            })?;
        }
        Ok(learned)
    });
    read.await.map(Some)
}

#[cfg(test)]
#[path = "examples_tests.rs"]
pub(super) mod tests;

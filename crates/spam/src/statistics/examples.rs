//! The examples of an account and the count of their tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_sandbox::ImageHash;
use tabellarius_store::{
    Batch, DatabaseName, DerivedBuild, DerivedTx, OpFailure, Prepare, Reached, Snapshot, Store,
    StoreError, Tx,
};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{SPAM_EXAMPLES_PER_BATCH, SPAM_EXAMPLES_PER_LABEL_MAX};

use crate::family::{RejectionLogError, SpamFamily, SpamOp};

use super::combine::{Counts, Learned};
use super::tokens::{TOKEN_BYTES, Tokens};

/// The op-logged table of the examples.
pub(crate) const EXAMPLES: &str = "spam_examples";
/// The derived table of the counts of their tokens.
pub(crate) const TOKENS: &str = "spam_tokens";

/// What an example is one of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Label {
    /// Spam.
    Spam,
    /// Mail the User wants.
    Wanted,
}

impl Label {
    /// Both.
    pub const ALL: [Self; 2] = [Self::Spam, Self::Wanted];

    /// As the table has it.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Wanted => "wanted",
        }
    }

    fn stored(text: &str) -> Self {
        match text {
            "spam" => Self::Spam,
            // The schema has no third one.
            _ => Self::Wanted,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::Spam => Self::Wanted,
            Self::Wanted => Self::Spam,
        }
    }

    /// `count` of this label, of spam and of wanted mail.
    const fn counts(self, count: i64) -> (i64, i64) {
        match self {
            Self::Spam => (count, 0),
            Self::Wanted => (0, count),
        }
    }
}

/// What told the label of an example.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// The User moved the message to Junk or out of it.
    User,
    /// The User kept the message.
    Kept,
    /// It was in or out of Junk where it was imported from.
    Import,
}

impl Source {
    const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Kept => "kept",
            Self::Import => "import",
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
    /// `source` at `learned_at` (UTC Unix milliseconds): the examples learned
    /// last are kept the longest.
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

/// Gives examples the other label.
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

/// The label of an example, when it is still as it was read.
fn found(known: Known, prepare: &Prepare<'_>) -> Result<Label, RejectionLogError> {
    let label: Option<String> = prepare.query_optional(
        "SELECT label FROM spam_examples WHERE message_id = ?1 AND recorded_seq = ?2",
        (stored(known.message), known.seq.cast_signed()),
        |row| row.get(0),
    )?;
    let label = label.ok_or(RejectionLogError::Outdated)?;
    Ok(Label::stored(&label))
}

/// Refuses an op that was made for another state than there is, and gives the
/// others their position.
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
            for relabeled in &relabel.examples {
                if found(relabeled.example, prepare)? == relabeled.label {
                    return refused;
                }
            }
            for label in Label::ALL {
                let all = relabel.examples.len();
                let joining = relabel.examples.iter().filter(|it| it.label == label);
                let joining = joining.count();
                let after = count(label, prepare)? + joining;
                if after > SPAM_EXAMPLES_PER_LABEL_MAX + (all - joining) {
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
        of_texts @ (SpamOp::AddSpamText(_)
        | SpamOp::RemoveSpamText(_)
        | SpamOp::PruneSpamTexts(_)) => Ok(of_texts),
    }
}

pub(crate) fn apply(op: &SpamOp, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
    match op {
        SpamOp::RecordExample(record) => {
            let seq = record.seq.ok_or(RejectionLogError::NotPrepared)?;
            let pictures = Some(&record.pictures).filter(|hashes| !hashes.is_empty());
            tx.execute(
                "INSERT INTO spam_examples
                     (message_id, label, source, learned_at, recorded_seq, tokens, pictures)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    stored(record.message),
                    record.label.as_str(),
                    record.source.as_str(),
                    record.learned_at,
                    seq.cast_signed(),
                    &record.tokens,
                    pictures,
                ),
            )?;
        }
        SpamOp::RelabelExamples(relabel) => {
            let seq = relabel.seq.ok_or(RejectionLogError::NotPrepared)?;
            for relabeled in &relabel.examples {
                tx.execute(
                    "UPDATE spam_examples
                     SET label = ?2, source = ?3, learned_at = ?4, recorded_seq = ?5
                     WHERE message_id = ?1",
                    (
                        stored(relabeled.example.message),
                        relabeled.label.as_str(),
                        relabeled.source.as_str(),
                        relabeled.learned_at,
                        seq.cast_signed(),
                    ),
                )?;
            }
        }
        SpamOp::ForgetExamples(forget) => {
            for known in &forget.examples {
                tx.execute(
                    "DELETE FROM spam_examples WHERE message_id = ?1",
                    [stored(known.message)],
                )?;
            }
        }
        // The list of texts has no example.
        SpamOp::AddSpamText(_) | SpamOp::RemoveSpamText(_) | SpamOp::PruneSpamTexts(_) => {}
    }
    Ok(())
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
    // The token, then a bit for its label.
    let mut seen: Vec<i64> = Vec::new();
    {
        let mut read =
            tx.statement("SELECT label, tokens FROM spam_examples WHERE message_id = ?1")?;
        for message in examples {
            let example = read.query_optional([message], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            if let Some((label, tokens)) = example {
                let bit = i64::from(Label::stored(&label) == Label::Wanted);
                seen.extend(unpacked(&tokens).map(|token| token << 1 | bit));
            }
        }
    }
    seen.sort_unstable();
    let mut insert =
        tx.statement("INSERT INTO spam_tokens (token, spam, wanted) VALUES (?1, ?2, ?3)")?;
    for same in seen.chunk_by(|one, other| one >> 1 == other >> 1) {
        let wanted: i64 = same.iter().map(|it| it & 1).sum();
        let spam: i64 = same.iter().map(|it| 1 - (it & 1)).sum();
        insert.execute((same[0] >> 1, spam, wanted))?;
    }
    Ok(())
}

/// How the counts of the tokens change with a batch.
#[derive(Default)]
struct Changes(BTreeMap<i64, (i64, i64)>);

impl Changes {
    fn add(&mut self, tokens: &[u8], label: Label, count: i64) {
        let (spam, wanted) = label.counts(count);
        for token in unpacked(tokens) {
            let change = self.0.entry(token).or_default();
            *change = (change.0 + spam, change.1 + wanted);
        }
    }

    fn write(&self, tx: &DerivedTx<'_>) -> Result<(), RejectionLogError> {
        let mut add = tx.statement(
            "INSERT INTO spam_tokens (token, spam, wanted) VALUES (?1, ?2, ?3)
             ON CONFLICT (token) DO UPDATE
                 SET spam = spam + excluded.spam, wanted = wanted + excluded.wanted",
        )?;
        // What is taken away was counted, so there is a row.
        let mut take = tx.statement(
            "UPDATE spam_tokens SET spam = spam + ?2, wanted = wanted + ?3 WHERE token = ?1",
        )?;
        let mut clear =
            tx.statement("DELETE FROM spam_tokens WHERE token = ?1 AND spam = 0 AND wanted = 0")?;
        for (&token, &(spam, wanted)) in &self.0 {
            if (spam, wanted) == (0, 0) {
                continue;
            }
            if spam >= 0 && wanted >= 0 {
                add.execute((token, spam, wanted))?;
                continue;
            }
            if take.execute((token, spam, wanted))? != 1 {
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
    label: Label,
    tokens: Vec<u8>,
}

struct Reader<'s>(tabellarius_store::SnapshotStatement<'s>);

impl<'s> Reader<'s> {
    fn new(snapshot: &'s Snapshot<'_>) -> Result<Self, StoreError> {
        let read = "SELECT label, recorded_seq, tokens FROM spam_examples WHERE message_id = ?1";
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
                label: Label::stored(&row.get::<_, String>(0)?),
                tokens: row.get(2)?,
            });
            Ok(())
        })?;
        Ok(kept)
    }
}

/// What `examples` change, given what there is. Of all of a label, there and new,
/// the latest are kept.
fn plan(
    snapshot: &Snapshot<'_>,
    examples: BTreeMap<MessageId, Example>,
) -> Result<Training, StoreError> {
    let mut reader = Reader::new(snapshot)?;
    // With what the message is now, when it is an example.
    let mut coming = BTreeMap::new();
    for (message, example) in examples {
        let kept = reader.read(message)?;
        if kept.as_ref().is_none_or(|kept| kept.label != example.label) {
            coming.insert(message, (example, kept));
        }
    }
    let mut forgotten = Vec::new();
    for label in Label::ALL {
        let of_label = coming
            .values()
            .filter(|(example, _)| example.label == label);
        let mut oldest: Vec<_> = of_label
            .map(|(example, _)| (example.learned_at, example.message))
            .collect();
        let relabeled = coming
            .values()
            .filter(|(example, kept)| kept.is_some() && example.label == label.other());
        let leaving = relabeled.count();
        let mut there = 0;
        snapshot
            .statement(COUNT)?
            .each_row([label.as_str()], |row| {
                there = usize::try_from(row.get::<_, i64>(0)?).unwrap_or(0);
                Ok(())
            })?;
        let excess = (there + oldest.len()).saturating_sub(leaving + SPAM_EXAMPLES_PER_LABEL_MAX);
        if excess == 0 {
            continue;
        }
        let most = i64::try_from(excess + leaving).unwrap_or(i64::MAX);
        snapshot
            .statement(OLDEST)?
            .each_row((label.as_str(), most), |row| {
                let message = u64::try_from(row.get::<_, i64>(1)?).ok();
                if let Some(message) = message.and_then(std::num::NonZeroU64::new) {
                    let message = MessageId::from_allocated(message);
                    if !coming.contains_key(&message) {
                        oldest.push((row.get(0)?, message));
                    }
                }
                Ok(())
            })?;
        oldest.sort_unstable();
        forgotten.extend(oldest.into_iter().take(excess).map(|(_, message)| message));
    }

    let mut changes = Changes::default();
    let mut forget = Vec::new();
    for message in forgotten {
        let kept = match coming.remove(&message) {
            Some((_, kept)) => kept,
            None => reader.read(message)?,
        };
        // One that is new and older than all those kept is none.
        if let Some(kept) = kept {
            changes.add(&kept.tokens, kept.label, -1);
            forget.push(kept.known);
        }
    }
    let (mut relabeled, mut recorded) = (Vec::new(), Vec::new());
    for (example, kept) in coming.into_values() {
        if let Some(kept) = kept {
            changes.add(&kept.tokens, kept.label, -1);
            changes.add(&kept.tokens, example.label, 1);
            relabeled.push(Relabeled {
                example: kept.known,
                label: example.label,
                source: example.source,
                learned_at: example.learned_at,
            });
        } else {
            changes.add(&example.tokens, example.label, 1);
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

pub(crate) const OLDEST: &str = "SELECT learned_at, message_id FROM spam_examples
     WHERE label = ?1 ORDER BY learned_at, message_id LIMIT ?2";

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

/// What `account` has to write to learn from `examples`, of which there are
/// [`SPAM_EXAMPLES_PER_BATCH`] at most.
///
/// A message is one example, whose label is the last it was given; the same label
/// again changes nothing. The latest [`SPAM_EXAMPLES_PER_LABEL_MAX`] of each label
/// are kept.
pub async fn train(
    store: &Store,
    account: AccountId,
    examples: Vec<Example>,
) -> Result<Training, TrainingError> {
    check(examples.len())?;
    build_counts(store, account).await?;
    let examples = examples
        .into_iter()
        .map(|example| (example.message, example));
    let examples: BTreeMap<_, _> = examples.collect();
    let name = DatabaseName::Account(account);
    let planned = store.read_snapshot(name, move |snapshot| plan(snapshot, examples));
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
    build_counts(store, account).await?;
    let messages: BTreeSet<_> = messages.into_iter().collect();
    let planned = store.read_snapshot(DatabaseName::Account(account), move |snapshot| {
        let mut reader = Reader::new(snapshot)?;
        let mut changes = Changes::default();
        let mut examples = Vec::new();
        for message in messages {
            if let Some(kept) = reader.read(message)? {
                changes.add(&kept.tokens, kept.label, -1);
                examples.push(kept.known);
            }
        }
        if examples.is_empty() {
            return Ok(Training::default());
        }
        let ops = vec![SpamOp::ForgetExamples(ForgetExamples { examples })];
        Ok(Training { ops, changes })
    });
    Ok(planned.await?)
}

pub(crate) const TOTALS: &str = "SELECT label, count(*) FROM spam_examples GROUP BY label";
pub(crate) const COUNTS: &str = "SELECT spam, wanted FROM spam_tokens WHERE token = ?1";
pub(crate) const PICTURES: &str =
    "SELECT label, pictures FROM spam_examples WHERE pictures IS NOT NULL";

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
mod tests;

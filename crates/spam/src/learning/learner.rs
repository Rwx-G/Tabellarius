//! Learns what the Users say by moving their mail.
//!
//! What an account learned and what it says of senders are in two databases, so each
//! page of its log is read twice, once for each, with a watermark in each. The
//! watermark goes with the last batch of a page: after a stop the page is read again,
//! and what was written of it changes nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tabellarius_pim::{AddressKey, PimFamily, PimOp};
use tabellarius_store::{
    Batch, ChangeFlags, CodecError, DatabaseName, Keyword, LoggedOp, MailboxFamily, MailboxOp, Seq,
    Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_EXAMPLES_PER_BATCH, SPAM_LEARNER_DELAY, SPAM_LEARNER_MEMORY_TRIES,
    SPAM_LEARNER_MEMORY_WAIT, SPAM_LEARNER_PAGE_BYTES, SPAM_LEARNER_PAGE_ENTRIES,
    SPAM_LEARNER_PAGE_MESSAGES, SPAM_LEARNER_QUIET, SPAM_LEARNER_WAIT_MAX,
    SPAM_MOVED_EXAMPLES_PER_DAY, SPAM_TEXT_SOURCE_MAX_BYTES, SPAM_VOTES_PER_OP,
    SPAM_VOTES_RETENTION, spam_text_memory_bytes,
};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, sleep_until};

use crate::author::AuthorProof;
use crate::compute::{Lender, now as instant};
use crate::content::Content;
use crate::decision::Decision;
use crate::facts::Facts;
use crate::family::{SpamFamily, SpamOp};
use crate::metric;
use crate::record::VerdictRecord;
use crate::statistics::examples::{Head, heads, revise};
use crate::statistics::{
    Example, Label, Said, Source, Tokens, TrainingError, is_outdated, sign_with, signing,
};

use super::SPAM_LEARNER;
use super::state::{Progress, StartOver, progress};
use super::voted::Changed;
use super::votes::{
    ForgetVotes, PruneVotes, RecordVotes, SaidText, Sender, SilenceVotes, Vote, silent, voted,
    voters,
};
use super::word::{Left, Word, Words, word};

pub(super) const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// The time as the learner takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Now {
    /// It is so late at least (UTC Unix milliseconds): what is old by it is old. The least
    /// number there is before the store first wrote down the time.
    pub(crate) sure: i64,
    /// It is no later: nothing it writes is dated after it. It is no earlier than the
    /// store last wrote down either, whatever a clock that is behind says.
    pub(crate) latest: i64,
}

impl Now {
    /// The time of `store`, whatever a clock that was wrong left behind.
    pub(crate) fn of(store: &Store) -> Result<Self, StoreError> {
        let wall = store.wall_time_unix_ms()?;
        let latest = match store.recorded_time_unix_ms()? {
            // A new store, which is about to write down what time it is.
            i64::MIN => wall,
            recorded => wall.min(recorded.saturating_add(DAY_MS)),
        };
        Ok(Self {
            sure: store.prune_time_unix_ms()?,
            latest,
        })
    }
}

/// The days of a round: whatever a restart lost is found in the next one.
const ROUND: Duration = Duration::from_secs(24 * 60 * 60);

/// The messages whose state is read at once.
const READ_AT_ONCE: usize = 100;

/// How often a batch is made again when the examples changed meanwhile. Nobody else
/// changes them: another build may, for once.
const TRIES: usize = 3;

/// Who lends the memory a message takes while it is learned: the deliveries, which
/// come first.
pub trait Reading: Send + Sync + 'static {
    /// The memory of one message, given back when it is dropped.
    type Turn: Send + 'static;

    /// Waits until a message of `size` bytes may be read. `None` when the server
    /// stops.
    fn turn(&self, size: usize) -> impl Future<Output = Option<Self::Turn>> + Send;

    /// Where the memory for its words comes from.
    fn lender(&self) -> Arc<dyn Lender>;
}

impl<R: Reading> Reading for Arc<R> {
    type Turn = R::Turn;

    fn turn(&self, size: usize) -> impl Future<Output = Option<Self::Turn>> + Send {
        (**self).turn(size)
    }

    fn lender(&self) -> Arc<dyn Lender> {
        (**self).lender()
    }
}

/// Something the learner did, to be counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    /// A message became an example of this, or got this label, since this said so.
    Learned(Label, Source),
    /// A message was gone before it could be learned.
    GoneBefore,
    /// One day had more of one label than an account learns from.
    OverTheBound,
    /// A client set the keyword that says a message is spam, or the one that says it
    /// is not. Neither teaches anything.
    Keyword(Label),
}

/// Why the learner leaves an account for later.
#[derive(Debug, thiserror::Error)]
pub enum LearningError {
    /// The account could not be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// An op of its log could not be read.
    #[error("an op of the log cannot be read: {0}")]
    Codec(#[from] CodecError),
    /// The deliveries need the memory.
    #[error("there is no memory to read a message")]
    NoMemory,
    /// An account is to forget, which comes first.
    #[error("an account is to forget first")]
    GivesWay,
    /// The server stops.
    #[error("the server stops")]
    Stopped,
}

impl From<TrainingError> for LearningError {
    fn from(error: TrainingError) -> Self {
        match error {
            TrainingError::Store(error) => Self::Store(error),
            // The learner cuts what it learns in batches.
            TrainingError::TooMany(_) => Self::Stopped,
        }
    }
}

/// What an account forgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forget {
    /// All that it learned and said of senders. What came or was done until now is
    /// not learned again.
    Everything,
    /// The examples of spam nobody said is spam.
    Obvious,
}

/// What a message is to become.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Teach {
    Learn {
        label: Label,
        source: Source,
        at_unix_ms: i64,
    },
    Forget,
}

/// One batch for an account.
#[derive(Default)]
pub(super) struct Lesson {
    pub(super) teach: Vec<(MessageId, Teach)>,
    pub(super) ops: Vec<PimOp>,
    /// The day the pass went through with it.
    pub(super) pass: Option<SpamOp>,
    /// The position of the log all of whose effects are written with it.
    pub(super) read_to: Option<Seq>,
}

/// The learner of the server. There is one: it takes the accounts one after the
/// other, and gives way to the deliveries.
///
/// `Debug` shows nothing of the accounts.
pub struct Learner<R> {
    pub(super) store: Arc<Store>,
    reading: R,
    /// How many accounts must agree before a text is on the list.
    pub(super) voters_min: Box<dyn Fn() -> usize + Send + Sync>,
    /// What the list does not say yet.
    pub(super) texts_changed: Changed,
    counted: Box<dyn Fn(Counted, u64) + Send + Sync>,
    /// Held for each piece of work on an account, so that forgetting comes between
    /// two of them.
    turn: Mutex<()>,
    /// How many wait for that turn to forget: somebody waits for the answer.
    forgetting: AtomicUsize,
}

/// One that waits to forget, or does it.
struct Forgetting<'a>(&'a AtomicUsize);

impl<'a> Forgetting<'a> {
    fn begin(waiting: &'a AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::Relaxed);
        Self(waiting)
    }
}

impl Drop for Forgetting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<R> std::fmt::Debug for Learner<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Learner").finish_non_exhaustive()
    }
}

/// An account that waits for its turn.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    account: AccountId,
    /// Whether the mail nobody moved is to be looked at too.
    is_daily: bool,
}

/// The accounts where something was moved, and since when.
#[derive(Default)]
struct Moved(BTreeMap<AccountId, (Instant, Instant)>);

impl Moved {
    fn note(&mut self, account: AccountId, now: Instant) {
        self.0.entry(account).or_insert((now, now)).1 = now;
    }

    fn due((first, last): (Instant, Instant)) -> Instant {
        (last + SPAM_LEARNER_QUIET).min(first + SPAM_LEARNER_WAIT_MAX)
    }

    fn next_due(&self) -> Option<Instant> {
        self.0.values().copied().map(Self::due).min()
    }

    fn take_due(&mut self, now: Instant) -> Vec<AccountId> {
        let due = self.0.extract_if(.., |_, since| Self::due(*since) <= now);
        due.map(|(account, _)| account).collect()
    }
}

/// The proof of the author of a message and what the layers told of it: nothing for
/// one that was not judged.
pub(super) fn record_of(verdict: Option<&[u8]>) -> Option<VerdictRecord> {
    // One a later build wrote says as little as none.
    verdict.and_then(|bytes| VerdictRecord::from_bytes(bytes).ok())
}

/// The address and the domain `from` is of.
pub(super) fn parts_of(from: &str) -> Option<(AddressKey, DomainName)> {
    let (_, domain) = from.rsplit_once('@')?;
    let domain = DomainName::parse_envelope(domain).ok()?;
    Some((AddressKey::of(from)?, domain))
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

/// Whether there may be more of the log after `entries`.
fn is_full(entries: &[LoggedOp]) -> bool {
    let bytes: usize = entries.iter().map(|entry| entry.payload.len()).sum();
    entries.len() >= SPAM_LEARNER_PAGE_ENTRIES || bytes >= SPAM_LEARNER_PAGE_BYTES
}

/// A page of a log: what is left of what the User said in it.
struct Page {
    words: Words,
    last: Seq,
    is_full: bool,
    keywords: BTreeMap<Label, u64>,
}

impl<R: Reading> Learner<R> {
    /// The learner of the accounts of `store`, which reads their messages under the
    /// bounds of `reading` and tells `counted` what it did, and how often.
    /// `voters_min` says how many accounts must agree before a text is on the list of
    /// the server.
    pub fn new(
        store: Arc<Store>,
        reading: R,
        voters_min: impl Fn() -> usize + Send + Sync + 'static,
        counted: impl Fn(Counted, u64) + Send + Sync + 'static,
    ) -> Self {
        Self {
            store,
            reading,
            voters_min: Box::new(voters_min),
            texts_changed: Changed::default(),
            counted: Box::new(counted),
            turn: Mutex::default(),
            forgetting: AtomicUsize::new(0),
        }
    }

    /// Learns until the store is closed: from an account once nobody moved anything
    /// there for a moment, and from every one once a day. `accounts` gives those
    /// there are, and whether each is open: one that is not learns nothing more, and
    /// its votes wait.
    pub async fn run(&self, accounts: impl Fn() -> Vec<(AccountId, bool)>) {
        let mut moved = Moved::default();
        let mut waiting: VecDeque<Waiting> = VecDeque::new();
        let mut next_round = instant() + SPAM_LEARNER_DELAY;
        loop {
            let due = moved
                .next_due()
                .map_or(next_round, |due| due.min(next_round));
            tokio::select! {
                biased;
                told = self.store.moved_accounts() => {
                    let Ok(told) = told else { return };
                    let at = instant();
                    told.into_iter().for_each(|account| moved.note(account, at));
                }
                // Whoever waits has their turn at once.
                () = sleep_until(due), if waiting.is_empty() => {}
                () = std::future::ready(()), if !waiting.is_empty() => {}
            }
            let at = instant();
            if next_round <= at {
                next_round = at + ROUND;
                let accounts = accounts();
                if let Err(error) = self.tidy_votes(&accounts).await {
                    tracing::error!("old votes on senders are still there: {error}");
                }
                let daily = accounts.into_iter().map(|(account, is_open)| Waiting {
                    account,
                    is_daily: is_open,
                });
                waiting.extend(daily);
            }
            let due = moved.take_due(at).into_iter();
            // Before those of the round, which nobody waits for.
            due.for_each(|account| {
                waiting.push_front(Waiting {
                    account,
                    is_daily: false,
                });
            });
            let Some(next) = waiting.pop_front() else {
                continue;
            };
            let account = next.account;
            match self.step(account, next.is_daily).await {
                Ok(true) | Err(LearningError::GivesWay) => waiting.push_back(next),
                Ok(false) => {}
                Err(LearningError::Stopped | LearningError::Store(StoreError::Closed)) => return,
                // It was deleted since.
                Err(LearningError::Store(StoreError::UnknownAccount { .. })) => {}
                Err(error) => {
                    tracing::error!(%account, "an account does not learn for now: {error}");
                    // The next round looks at its days, and at what it says until then.
                    let later = at + SPAM_LEARNER_DELAY;
                    moved.0.insert(account, (later, later));
                }
            }
        }
    }

    /// Learns from a page of the log of `account`, or, once there is no more and when
    /// `is_daily`, from a day of its mail. Says whether there is more to do. After the
    /// last one the list of texts is what the votes say.
    pub async fn step(&self, account: AccountId, is_daily: bool) -> Result<bool, LearningError> {
        let _turn = self.turn.lock().await;
        let more = self.read_on(account, is_daily).await?;
        if !more {
            self.list_texts(false).await?;
        }
        Ok(more)
    }

    async fn read_on(&self, account: AccountId, is_daily: bool) -> Result<bool, LearningError> {
        // First: an account that cannot learn has its figures all the same.
        let uncounted = metric::count(&self.store, account, self.now()?).await?;
        let more = self.teach(account).await? || uncounted;
        if self.tell(account).await? || more {
            return Ok(true);
        }
        // Whether the account is open or not: the figures go when they are old.
        metric::prune(&self.store, account, self.now()?).await?;
        if !is_daily {
            return Ok(false);
        }
        let more = self.pass(account).await?;
        // What was kept is a vote as well.
        while self.tell(account).await? {}
        Ok(more)
    }

    /// Reads the next page of the log of `account` for the database `target`.
    async fn page(
        &self,
        account: AccountId,
        target: DatabaseName,
        progress: Progress,
        now: Now,
    ) -> Result<Option<Page>, LearningError> {
        let source = DatabaseName::Account(account);
        let entries = self.store.consumer_page(
            SPAM_LEARNER.id,
            source,
            target,
            SPAM_LEARNER_PAGE_ENTRIES,
            SPAM_LEARNER_PAGE_BYTES,
        );
        let entries = entries.await?;
        let Some(last) = entries.last().map(|entry| entry.seq) else {
            return Ok(None);
        };
        let mut page = Page {
            words: Words::default(),
            last,
            is_full: is_full(&entries),
            keywords: BTreeMap::new(),
        };
        let system = system();
        for entry in &entries {
            if entry.seq.get() <= progress.since_seq {
                continue;
            }
            if entry.origin == Origin::User {
                let Some(op) = entry.decode::<MailboxFamily>() else {
                    continue;
                };
                let op = op?;
                if let MailboxOp::ChangeFlags(flags) = &op {
                    for label in keywords_added(flags) {
                        *page.keywords.entry(label).or_default() += 1;
                    }
                }
                let said = (entry.seq, entry.at_unix_ms.min(now.latest), &entry.actor);
                for moved in op.moves() {
                    let Some(mut word) = word(&moved) else {
                        continue;
                    };
                    if word.depends_on_the_filter() {
                        let decision = self.decision_on(account, moved.message).await?;
                        word = word.given(decision);
                    }
                    page.words.add(moved.message, word, said);
                }
            } else if entry.origin == Origin::System && target == DatabaseName::Global {
                let Some(op) = entry.decode::<SpamFamily>() else {
                    continue;
                };
                if let SpamOp::RecordExample(record) = op?
                    && let Some((message, at_unix_ms)) = record.kept()
                {
                    let said = (entry.seq, at_unix_ms, &system);
                    page.words.add(message, Word::Kept, said);
                }
            }
            if page.words.len() >= SPAM_LEARNER_PAGE_MESSAGES {
                page.last = entry.seq;
                page.is_full = true;
                break;
            }
        }
        Ok(Some(page))
    }

    /// Where the filter had put `message`, if it judged it and it is still there.
    async fn decision_on(
        &self,
        account: AccountId,
        message: MessageId,
    ) -> Result<Option<Decision>, LearningError> {
        let copy = self.store.judged_copy(account, message).await?;
        let record = copy.and_then(|copy| record_of(copy.verdict.as_deref()));
        Ok(record.map(|record| record.decision))
    }

    /// Writes what the User said in the next page to their account. Says whether
    /// there is more to read.
    async fn teach(&self, account: AccountId) -> Result<bool, LearningError> {
        let progress = progress(&self.store, account).await?;
        let name = DatabaseName::Account(account);
        let Some(page) = self.page(account, name, progress, self.now()?).await? else {
            return Ok(false);
        };
        let heads = heads(&self.store, account).await?;
        let label = |message| heads.get(&message).map(|head| head.label);
        let left: Vec<_> = page.words.left(label).collect();
        // First: when the page is read again, what was learned of it says no more.
        let ops = self.correspondents(account, &left).await?;
        let mut lessons: Vec<(usize, Lesson)> = Vec::new();
        for (by, ops) in ops {
            for ops in ops.chunks(SPAM_EXAMPLES_PER_BATCH) {
                let ops = ops.to_vec();
                lessons.push((
                    by,
                    Lesson {
                        ops,
                        ..Lesson::default()
                    },
                ));
            }
        }
        let sorted = self.sort_out(account, &page.words, &left, &heads).await?;
        let of_all = [sorted.lessons, sorted.said_once];
        for (by, teach) in of_all.into_iter().flatten() {
            for teach in teach.chunks(SPAM_EXAMPLES_PER_BATCH) {
                let teach = teach.to_vec();
                lessons.push((
                    by,
                    Lesson {
                        teach,
                        ..Lesson::default()
                    },
                ));
            }
        }
        if lessons.is_empty() || !sorted.undone.is_empty() {
            let by = left.iter().rfind(|it| sorted.undone.contains(&it.message));
            let by = by.map_or(usize::MAX, |left| left.by);
            let undone = sorted.undone.into_iter();
            let teach = undone.map(|message| (message, Teach::Forget)).collect();
            lessons.push((
                by,
                Lesson {
                    teach,
                    ..Lesson::default()
                },
            ));
        }
        if let Some((_, last)) = lessons.last_mut() {
            last.read_to = Some(page.last);
        }
        for (by, lesson) in lessons {
            let actor = page.words.actor(by).cloned();
            self.write(account, actor.unwrap_or_else(system), lesson)
                .await?;
        }
        // Not before, or a page that is read again would count twice.
        for (what, count) in sorted.counts {
            (self.counted)(what, count);
        }
        for (label, count) in page.keywords {
            (self.counted)(Counted::Keyword(label), count);
        }
        Ok(page.is_full)
    }

    /// What each message is to become, given what is `left` of what the User said of it
    /// and the examples there are, which are `heads`.
    async fn sort_out(
        &self,
        account: AccountId,
        words: &Words,
        left: &[Left],
        heads: &BTreeMap<MessageId, Head>,
    ) -> Result<Sorted, LearningError> {
        let there = self.still_there(account, left).await?;
        let mut sorted = Sorted::default();
        let (mut gone, mut over) = (0, 0);
        // The examples the User gives of a day, and those they gave.
        type Given<'l> = (i64, MessageId, Option<&'l Left>);
        let mut of_a_day: BTreeMap<(Label, i64), Vec<Given<'_>>> = BTreeMap::new();
        for left in left {
            let message = left.message;
            let head = heads.get(&message);
            match left.label {
                Some(label) if there.contains(&message) => {
                    // The same word again changes nothing, its date included.
                    let known = head
                        .filter(|head| head.label == label && head.source == Some(Source::User));
                    let at = known.map_or(left.at_unix_ms, |head| head.learned_at);
                    let day = of_a_day.entry((label, at.div_euclid(DAY_MS)));
                    day.or_default().push((at, message, Some(left)));
                }
                label => {
                    gone += u64::from(label.is_some());
                    if head.is_some_and(|head| Some(head.label) != label) {
                        sorted.add(Some(left), message, Teach::Forget);
                    }
                }
            }
        }
        for (&message, head) in heads {
            let day = (head.label, head.learned_at.div_euclid(DAY_MS));
            if head.source == Some(Source::User)
                && !words.has(message)
                && let Some(day) = of_a_day.get_mut(&day)
            {
                day.push((head.learned_at, message, None));
            }
        }
        for ((label, _), mut given) in of_a_day {
            given.sort_unstable_by_key(|(at, message, _)| std::cmp::Reverse((*at, *message)));
            for (place, (at_unix_ms, message, left)) in given.into_iter().enumerate() {
                let head = heads.get(&message);
                let is_learned = head
                    .is_some_and(|head| head.label == label && head.source == Some(Source::User));
                let what = if place < SPAM_MOVED_EXAMPLES_PER_DAY {
                    let source = Source::User;
                    (!is_learned).then_some(Teach::Learn {
                        label,
                        source,
                        at_unix_ms,
                    })
                } else {
                    over += u64::from(left.is_some());
                    let leaves = head.is_some_and(|head| is_learned || head.label != label);
                    leaves.then_some(Teach::Forget)
                };
                if let Some(what) = what {
                    sorted.add(left, message, what);
                }
            }
        }
        let counts = [(Counted::GoneBefore, gone), (Counted::OverTheBound, over)];
        let counts = counts.into_iter().filter(|(_, count)| *count > 0);
        sorted.counts = counts.collect();
        Ok(sorted)
    }

    async fn still_there(
        &self,
        account: AccountId,
        left: &[Left],
    ) -> Result<BTreeSet<MessageId>, LearningError> {
        let mut there = BTreeSet::new();
        let messages: Vec<_> = left.iter().map(|left| left.message).collect();
        for messages in messages.chunks(READ_AT_ONCE * 10) {
            there.extend(self.store.still_there(account, messages.to_vec()).await?);
        }
        Ok(there)
    }

    /// Whom the User no longer knows, or knows again, by who said so. A forged message
    /// says nothing of the one it names, and an address no book has has no status.
    async fn correspondents(
        &self,
        account: AccountId,
        left: &[Left],
    ) -> Result<BTreeMap<usize, Vec<PimOp>>, LearningError> {
        let mut said: Vec<_> = left.iter().collect();
        said.sort_unstable_by_key(|left| (left.seq, left.message));
        // The last word on any message of an address counts.
        let mut last = BTreeMap::new();
        for said in said.chunks(READ_AT_ONCE) {
            self.go_on()?;
            let started = instant();
            for left in said {
                if let Some(author) = self.proved_author(account, left.message).await? {
                    last.insert(author.0, left);
                }
            }
            sleep(started.elapsed()).await;
        }
        let mut ops: BTreeMap<usize, Vec<PimOp>> = BTreeMap::new();
        for (address, left) in last {
            if tabellarius_pim::has(&self.store, account, address.clone()).await? {
                ops.entry(left.by).or_default().push(match left.label {
                    Some(Label::Spam) => PimOp::demote(address, left.seq),
                    _ => PimOp::restore(address, left.seq),
                });
            }
        }
        Ok(ops)
    }

    /// The author of `message`, when it is still there and authentication proved who
    /// that is.
    async fn proved_author(
        &self,
        account: AccountId,
        message: MessageId,
    ) -> Result<Option<(AddressKey, DomainName)>, LearningError> {
        let Some(copy) = self.store.judged_copy(account, message).await? else {
            return Ok(None);
        };
        let proof = record_of(copy.verdict.as_deref()).map(|record| record.author_proof);
        if !proof.is_some_and(AuthorProof::is_aligned) {
            return Ok(None);
        }
        Ok(copy.from.as_deref().and_then(parts_of))
    }

    /// Leaves what is read of an account when one is to forget: it is read again.
    pub(super) fn go_on(&self) -> Result<(), LearningError> {
        match self.forgetting.load(Ordering::Relaxed) {
            0 => Ok(()),
            _ => Err(LearningError::GivesWay),
        }
    }

    /// Writes `lesson` to `account`, then rests as long as that took.
    pub(super) async fn write(
        &self,
        account: AccountId,
        actor: Actor,
        lesson: Lesson,
    ) -> Result<(), LearningError> {
        self.go_on()?;
        let started = instant();
        let mut tries = 0;
        let learned = loop {
            match self.try_to_write(account, actor.clone(), &lesson).await {
                Err(LearningError::Store(error)) if is_outdated(&error) && tries < TRIES => {
                    tries += 1;
                }
                written => break written?,
            }
        };
        for ((label, source), count) in learned {
            (self.counted)(Counted::Learned(label, source), count);
        }
        sleep(started.elapsed()).await;
        Ok(())
    }

    async fn try_to_write(
        &self,
        account: AccountId,
        actor: Actor,
        lesson: &Lesson,
    ) -> Result<HashMap<(Label, Source), u64>, LearningError> {
        let name = DatabaseName::Account(account);
        let now = self.now()?.latest;
        let mut batch = Batch::new(actor, Origin::System, now);
        let mut learned = HashMap::new();
        let mut writes =
            lesson.read_to.is_some() || lesson.pass.is_some() || !lesson.ops.is_empty();
        if !lesson.teach.is_empty() {
            let heads = heads(&self.store, account).await?;
            let mut examples = Vec::new();
            let mut forgotten = BTreeSet::new();
            for &(message, teach) in &lesson.teach {
                let (label, source, at) = match teach {
                    Teach::Learn {
                        label,
                        source,
                        at_unix_ms,
                    } => (label, source, at_unix_ms),
                    Teach::Forget => {
                        forgotten.insert(message);
                        continue;
                    }
                };
                // One that gets another label keeps its tokens.
                let tokens = match heads.contains_key(&message) {
                    true => Some(Tokens::default()),
                    false => self.tokens(account, message).await?,
                };
                match tokens {
                    Some(tokens) => {
                        examples.push(Example::new(message, label, source, at, &tokens));
                    }
                    None => (self.counted)(Counted::GoneBefore, 1),
                }
            }
            let training = revise(&self.store, account, examples, forgotten, now).await?;
            for what in training.learned() {
                *learned.entry(what).or_default() += 1;
            }
            writes |= !training.is_empty();
            training.add_to(&mut batch);
        }
        // Such as when what was to be forgotten had left already.
        if !writes {
            return Ok(learned);
        }
        for op in &lesson.ops {
            batch.push::<PimFamily>(op.clone());
        }
        if let Some(pass) = &lesson.pass {
            batch.push::<SpamFamily>(pass.clone());
        }
        if let Some(position) = lesson.read_to {
            batch.advance_watermark(SPAM_LEARNER.id, name, position);
        }
        self.store.submit_aside(name, batch).await?;
        Ok(learned)
    }

    /// The tokens of `message`, or none when it is gone or its bytes are lost. They
    /// are made of the message as it is stored, with what the layers told of it then.
    async fn tokens(
        &self,
        account: AccountId,
        message: MessageId,
    ) -> Result<Option<Tokens>, LearningError> {
        for _ in 0..SPAM_LEARNER_MEMORY_TRIES {
            self.go_on()?;
            let Some(copy) = self.store.judged_copy(account, message).await? else {
                return Ok(None);
            };
            let size = usize::try_from(copy.size).unwrap_or(usize::MAX);
            let turn = self.reading.turn(size).await;
            let turn = turn.ok_or(LearningError::Stopped)?;
            let bytes = Vec::with_capacity(size);
            let opened = self.store.open_message_aside(account, message, bytes);
            let bytes = match opened.await {
                Ok(Some((_, bytes))) => bytes,
                Ok(None) => return Ok(None),
                Err(error) if error.is_blob_lost() => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let (facts, proof) = match record_of(copy.verdict.as_deref()) {
                Some(record) => (record.facts, record.author_proof),
                None => (Facts::new(), AuthorProof::Undetermined),
            };
            let (store, lender) = (Arc::downgrade(&self.store), self.reading.lender());
            let made = self.store.run_blocking(move || {
                // It goes on when nobody waits for it any more, with its turn.
                let _turn = turn;
                make_tokens(&bytes, &facts, proof, &*lender, &store)
            });
            if let Some(tokens) = made.await? {
                return Ok(Some(tokens));
            }
            // With nothing held meanwhile, or two could wait for each other.
            sleep(SPAM_LEARNER_MEMORY_WAIT).await;
        }
        Err(LearningError::NoMemory)
    }

    /// Whom a vote by `message` is on, and which text: nothing when it is gone, was not
    /// judged or names no author.
    async fn voted_on(
        &self,
        account: AccountId,
        message: MessageId,
    ) -> Result<(Option<Sender>, Option<SaidText>), LearningError> {
        let copy = self.store.judged_copy(account, message).await?;
        let of = copy.as_ref().and_then(|copy| {
            let record = record_of(copy.verdict.as_deref())?;
            Some((record, parts_of(copy.from.as_deref()?)?))
        });
        let Some((record, (address, domain))) = of else {
            return Ok((None, None));
        };
        let sign = sign_with(&self.store);
        let is_proved = record.author_proof.is_aligned();
        let sender = is_proved.then(|| Sender::of(&address, domain.as_str(), &sign));
        let text = record.facts.text_hash();
        let text = text.map(|hash| SaidText::of(hash, domain.as_str(), &sign));
        Ok((sender, text))
    }

    /// Writes what the User said in the next page of senders and texts to `global.db`.
    /// Says whether there is more to read.
    async fn tell(&self, account: AccountId) -> Result<bool, LearningError> {
        let progress = progress(&self.store, account).await?;
        let (global, now) = (DatabaseName::Global, self.now()?);
        let Some(page) = self.page(account, global, progress, now).await? else {
            return Ok(false);
        };
        let known = voted(&self.store, account).await?;
        let label = |message| known.get(&message).map(|known| known.label);
        let left: Vec<_> = page.words.left(label).collect();
        // Those a second reading would say otherwise go with the watermark.
        let (mut votes, mut taken_back) = ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
        for messages in left.chunks(READ_AT_ONCE) {
            self.go_on()?;
            let started = instant();
            for left in messages {
                let (message, once) = (left.message, usize::from(left.is_said_once));
                let of = match left.label {
                    Some(label) if left.at_unix_ms >= votes_since(now.sure) => {
                        let (sender, text) = self.voted_on(account, message).await?;
                        let says_something = sender.is_some() || text.is_some();
                        says_something.then_some((label, sender, text))
                    }
                    _ => None,
                };
                match of {
                    Some((label, sender, text)) => votes[once].push(Vote {
                        message,
                        label,
                        at_unix_ms: left.at_unix_ms,
                        sender,
                        text,
                        by_move: !left.is_kept,
                        seq: left.seq.get(),
                    }),
                    // What was said before is no longer so.
                    None if known.contains_key(&message) => taken_back[once].push(message),
                    None => {}
                }
            }
            sleep(started.elapsed()).await;
        }
        let taken = taken_back.iter().flatten();
        let taken = taken.filter_map(|message| known.get(message)?.text);
        let said = votes.iter().flatten().filter_map(|vote| vote.text);
        let said = said.map(|text| text.hash);
        self.texts_changed.add(taken.chain(said));
        let [mut ops, last] = std::array::from_fn(|once| {
            let taken_back = taken_back[once].chunks(SPAM_VOTES_PER_OP);
            let taken_back =
                taken_back.map(|them| RecordVotes::of(account, Vec::new(), them.to_vec()));
            let votes = votes[once].chunks(SPAM_VOTES_PER_OP);
            let votes = votes.map(|them| RecordVotes::of(account, them.to_vec(), Vec::new()));
            taken_back.chain(votes).collect::<Vec<_>>()
        });
        let last = match last.is_empty() {
            true => ops.pop().into_iter().collect(),
            false => last,
        };
        // No client is named there.
        let batch = |ops: Vec<RecordVotes>| {
            let mut batch = Batch::new(system(), Origin::System, now.latest);
            for op in ops {
                batch.push::<SpamFamily>(SpamOp::RecordVotes(op));
            }
            batch
        };
        for op in ops {
            self.store.submit_aside(global, batch(vec![op])).await?;
        }
        let mut last = batch(last);
        last.advance_watermark(SPAM_LEARNER.id, DatabaseName::Account(account), page.last);
        self.store.submit_aside(global, last).await?;
        Ok(page.is_full)
    }

    /// See [`Now::of`].
    pub(super) fn now(&self) -> Result<Now, LearningError> {
        Ok(Now::of(&self.store)?)
    }

    /// Has the votes go that are too old, and those of accounts that are gone, with the
    /// texts nobody else has on the list. Those of one that is closed count for nobody
    /// else until it is open again.
    async fn tidy_votes(&self, accounts: &[(AccountId, bool)]) -> Result<(), LearningError> {
        let _turn = self.turn.lock().await;
        let now = self.now()?;
        let before = votes_since(now.sure);
        let (voters, is_due) = voters(&self.store, before).await?;
        let silent = silent(&self.store).await?;
        let accounts: BTreeMap<_, _> = accounts.iter().copied().collect();
        let mut ops = Vec::new();
        for account in voters.union(&silent).copied() {
            let is_silent = silent.contains(&account);
            match accounts.get(&account) {
                None => ops.push(SpamOp::ForgetVotes(ForgetVotes::of(account))),
                Some(is_open) if *is_open == is_silent => {
                    ops.push(SpamOp::SilenceVotes(SilenceVotes::of(account, !is_open)));
                }
                Some(_) => {}
            }
        }
        if is_due {
            ops.push(SpamOp::PruneVotes(PruneVotes::before(before)));
        }
        for op in ops {
            let mut batch = Batch::new(system(), Origin::System, now.latest);
            batch.push::<SpamFamily>(op);
            self.store.submit_aside(DatabaseName::Global, batch).await?;
        }
        // Once a day in any case: a text leaves when what it had is old.
        self.texts_changed.add_all();
        self.list_texts(false).await
    }

    /// Has `account` forget `what`, on the word of `actor`, and says how many examples
    /// that were. The address books stay as they are.
    ///
    /// When it fails, some may be gone: asked again, it does the rest.
    pub async fn forget(
        &self,
        account: AccountId,
        what: Forget,
        actor: &Actor,
    ) -> Result<u64, LearningError> {
        let _first = Forgetting::begin(&self.forgetting);
        let _turn = self.turn.lock().await;
        let now = self.now()?.latest;
        let batch = || Batch::new(actor.clone(), Origin::Administrator, now);
        let name = DatabaseName::Account(account);
        if what == Forget::Everything {
            // First: nothing of before is learned again, wherever this stops.
            let mut batch = batch();
            batch.push::<SpamFamily>(SpamOp::StartOver(StartOver::at(now)));
            self.store.submit_aside(name, batch).await?;
        }
        let heads = heads(&self.store, account).await?;
        let leaving = heads
            .into_iter()
            .filter(|(_, head)| what == Forget::Everything || head.source == Some(Source::Obvious));
        let leaving: Vec<_> = leaving.map(|(message, _)| message).collect();
        let mut forgotten = 0;
        for messages in leaving.chunks(SPAM_EXAMPLES_PER_BATCH) {
            let messages: BTreeSet<_> = messages.iter().copied().collect();
            let count = messages.len() as u64;
            let training = revise(&self.store, account, Vec::new(), messages, now).await?;
            let mut batch = batch();
            training.add_to(&mut batch);
            self.store.submit_aside(name, batch).await?;
            forgotten += count;
        }
        if what == Forget::Everything {
            let mut batch = batch();
            batch.push::<SpamFamily>(SpamOp::ForgetVotes(ForgetVotes::of(account)));
            self.store.submit_aside(DatabaseName::Global, batch).await?;
            self.texts_changed.add_all();
            self.list_texts(true).await?;
        }
        Ok(forgotten)
    }
}

/// What each message is to become, by who said so.
type Lessons = BTreeMap<usize, Vec<(MessageId, Teach)>>;

/// What a page changes in an account.
///
/// A page is read again after a stop. What it would say otherwise then is written last:
/// what is undone in one batch with the watermark, whoever undid it, since these need no
/// tokens. Of what is learned that is so only when a message comes from Trash between
/// two marks, and there a stop may leave more than one batch: what it says then is
/// still true of where the message is.
#[derive(Default)]
struct Sorted {
    lessons: Lessons,
    said_once: Lessons,
    undone: BTreeSet<MessageId>,
    counts: Vec<(Counted, u64)>,
}

impl Sorted {
    fn add(&mut self, left: Option<&Left>, message: MessageId, teach: Teach) {
        let is_said_once = left.is_some_and(|left| left.is_said_once);
        let lessons = match teach {
            Teach::Forget if is_said_once => {
                self.undone.insert(message);
                return;
            }
            Teach::Learn { .. } if is_said_once => &mut self.said_once,
            _ => &mut self.lessons,
        };
        let by = left.map_or(usize::MAX, |left| left.by);
        lessons.entry(by).or_default().push((message, teach));
    }
}

/// The moment from which on votes count.
fn votes_since(now: i64) -> i64 {
    let retention = i64::try_from(SPAM_VOTES_RETENTION.as_millis()).unwrap_or(i64::MAX);
    now.saturating_sub(retention)
}

/// What the keywords `flags` sets say of its messages.
fn keywords_added(flags: &ChangeFlags) -> impl Iterator<Item = Label> + '_ {
    flags.added().filter_map(|keyword| match keyword {
        keyword if *keyword == Keyword::JUNK => Some(Label::Spam),
        keyword if *keyword == Keyword::NOT_JUNK => Some(Label::Wanted),
        _ => None,
    })
}

/// The tokens of the message of `bytes`, or none when there is not the memory now.
fn make_tokens(
    bytes: &[u8],
    facts: &Facts,
    proof: AuthorProof,
    lender: &dyn Lender,
    store: &Weak<Store>,
) -> Option<Tokens> {
    let message = tabellarius_mime::read(bytes);
    let parts = tabellarius_mime::text_parts(&message);
    let source = parts.iter().map(|text| message.parts[text.part].body.len());
    let source = source.sum::<usize>().min(SPAM_TEXT_SOURCE_MAX_BYTES);
    let _kept = lender.lend(SPAM_CONTENT_MAX_BYTES)?;
    let content = {
        let beside = spam_text_memory_bytes(source).saturating_sub(SPAM_CONTENT_MAX_BYTES);
        let _beside = lender.lend(beside)?;
        Content::of(&message, bytes)
    };
    let _words = lender.lend(Tokens::memory_to_make(&message, &content))?;
    let said = Said {
        message: &message,
        bytes,
        content: &content,
        facts,
        proof,
    };
    // Once the store is closed they are of no use, and nothing takes them.
    let mut go_on = || store.strong_count() > 0;
    Tokens::of(&said, &signing(store), &mut go_on)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    /// An account waits until nobody moves anything there, and not for ever.
    #[tokio::test]
    async fn an_account_has_its_turn_after_a_pause_or_a_while() {
        let start = instant();
        let account =
            |number| AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"));
        let mut moved = Moved::default();
        assert_eq!(moved.next_due(), None);
        moved.note(account(1), start);
        let later = start + SPAM_LEARNER_QUIET / 2;
        moved.note(account(1), later);
        assert_eq!(moved.next_due(), Some(later + SPAM_LEARNER_QUIET));
        moved.note(account(2), later);
        // Someone empties a folder one message after the other.
        let mut now = later;
        while now < start + SPAM_LEARNER_WAIT_MAX {
            assert!(!moved.take_due(now).contains(&account(1)));
            now += SPAM_LEARNER_QUIET / 2;
            moved.note(account(1), now);
        }
        assert_eq!(moved.take_due(start + SPAM_LEARNER_WAIT_MAX), [account(1)]);
        assert_eq!(moved.next_due(), None);
    }

    #[test]
    fn an_author_is_an_address_at_a_domain() {
        let (address, domain) = parts_of("Alice@EXAMPLE.org").expect("an author");
        assert_eq!(domain.as_str(), "example.org");
        assert_eq!(Some(address), AddressKey::of("alice@example.org"));
        for text in ["alice", "alice@", "alice@localhost", "alice@[192.0.2.1]"] {
            assert!(parts_of(text).is_none(), "{text}");
        }
    }
}

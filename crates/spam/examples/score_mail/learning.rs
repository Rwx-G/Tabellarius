//! What the filter does with the later mail of a mailbox once an account learned from
//! the first messages of it, with the layers, the statistics and the store of a server.
//!
//! What is written is counts, and names this program and the filter have.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use tabellarius_dns::{BlocklistAnswer, Question, TestResult};
use tabellarius_mime::header_texts;
use tabellarius_pim::PimFamily;
use tabellarius_sandbox::{Answer, Program, Sandbox, Unknown};
use tabellarius_spam::content::Content;
use tabellarius_spam::reputation::{Ask, Pending, Reputation, Settings, Wanted};
use tabellarius_spam::statistics::{
    Example, Judgement, Label, Said, Source, Supplement, Tokens, Weights, compare, learned,
    sign_with, train,
};
use tabellarius_spam::{
    Borrowed, Envelope, FilePolicy, Files, Filter, Layers, Lender, Mail, MessageContent,
    OrdinarySigns, Pictures, Refusals, SaidByAnother, Score, SenderAuthentication, ServerFindings,
    ServerRound, SpamFamily, Texts, Thresholds,
};
use tabellarius_store::test_families::{create_test_account, test_master_keys};
use tabellarius_store::{
    Batch, DatabaseName, KeyringFamily, Registry, SequenceFamily, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Switch};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::SPAM_EXAMPLES_PER_BATCH;
use tabellarius_types::{Clock, SystemClock};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::mailbox::{Failures, Place, fails, places, read};
use crate::percent;

/// What starts this program as a child that looks at pictures.
pub const CHILD: &str = "look-at-pictures";

/// How many examples of each label the accounts learn from.
const EXAMPLES: [usize; 6] = [0, 20, 50, 100, 200, 400];

/// The messages that are read at most, drawn from all of them.
const MESSAGES_MAX: usize = 50_000;

/// How long messages are judged. They are in a drawn order, so those judged until then
/// stand for the others.
pub const JUDGING_TIME_MAX: Duration = Duration::from_secs(60 * 60);

/// The least messages of a label that are left to judge, and the least part of them.
const JUDGED_MIN: usize = 50;
const JUDGED_PART: usize = 5;

/// Messages judged at once. Each may be as long as a server takes.
const AT_ONCE_MAX: usize = 4;

/// Two messages of a list with one subject within this time are one issue.
const ISSUE_SECONDS: i64 = 24 * 60 * 60;

/// The names of the labels, in the order everything here has them in.
const LABELS: [&str; 2] = ["spam", "wanted"];
const SPAM: usize = 0;
const WANTED: usize = 1;

/// The settings that are compared, of which the server has [`Weights::IN_USE`].
const SETTINGS: [(&str, Weights); Weights::CHOICES.len()] = Weights::CHOICES;

/// The place of the one the server has.
fn in_use() -> usize {
    let place = SETTINGS.iter().position(|(_, it)| *it == Weights::IN_USE);
    place.unwrap_or_default()
}

/// A draw that is the same in every run.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        ((self.0 >> 33) as usize) % bound
    }

    fn shuffle<T>(&mut self, all: &mut [T]) {
        for last in (1..all.len()).rev() {
            all.swap(last, self.below(last + 1));
        }
    }
}

/// How it is run.
#[derive(Clone, Copy)]
pub struct How {
    /// Words are taken together within so many.
    pub window: usize,
    /// No other message is judged after this time.
    pub judging_time: Duration,
    /// Is given each message before it is read. A test has it fail.
    pub before: fn(&[u8]),
}

/// A message that was read once.
struct Dated {
    label: usize,
    place: Place,
    /// Seconds since the Unix epoch.
    date: i64,
    id: Option<u64>,
    text: u64,
    issue: Option<u64>,
}

/// When the last server took the message of `bytes`; what the sender says of it only
/// where no server says anything.
fn date(bytes: &[u8]) -> Option<i64> {
    let received = header_texts(bytes, "Received").into_iter().next();
    let taken = received.as_deref().and_then(|text| {
        let (_, date) = text.rsplit_once(';')?;
        tabellarius_mime::read(format!("Date: {date}\r\n\r\n").as_bytes()).date
    });
    let date = taken.or_else(|| tabellarius_mime::read(bytes).date)?;
    Some(date.timestamp)
}

/// Reads the message of `bytes` for what tells it from the others. The key is of this
/// run alone.
fn look_at(label: usize, place: &Place, bytes: &[u8], key: &RandomState) -> Option<Dated> {
    let message = tabellarius_mime::read(bytes);
    let content = Content::of(&message, bytes);
    let mut text: String = content
        .text
        .chars()
        .filter(|letter| letter.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    if text.is_empty() {
        let body = bytes.windows(4).position(|end| end == b"\r\n\r\n");
        text = format!("{:?}", key.hash_one(&bytes[body.unwrap_or(0)..]));
    }
    // An answer on a list has the subject of what it answers.
    let is_answer = !message.in_reply_to.is_empty();
    let list = header_texts(bytes, "List-Id").into_iter().next();
    let issue = list
        .filter(|_| !is_answer)
        .map(|list| (list, &message.subject));
    Some(Dated {
        label,
        place: place.clone(),
        date: date(bytes)?,
        id: message.message_id.as_ref().map(|id| key.hash_one(id)),
        text: key.hash_one(text),
        issue: issue.map(|issue| key.hash_one(issue)),
    })
}

/// What reading a mailbox once gives.
#[derive(Default)]
struct Overview {
    messages: Vec<Dated>,
    failures: [Failures; 2],
    /// How often each server wrote the results at the top of a message.
    servers: HashMap<String, usize>,
}

/// Reads each of `places`, of a label, on as many threads as there are processors.
fn overview(places: &[(usize, Place)], key: &RandomState, how: How) -> Overview {
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Overview::default());
    let keep = |add: &mut dyn FnMut(&mut Overview)| {
        add(&mut found.lock().unwrap_or_else(PoisonError::into_inner));
    };
    thread::scope(|scope| {
        for _ in 0..at_once() {
            scope.spawn(|| {
                while let Some((label, place)) = places.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let read = read(place).and_then(|bytes| {
                        let read = panic::catch_unwind(|| {
                            (how.before)(&bytes);
                            let server = SaidByAnother::who_says(&bytes);
                            (look_at(*label, place, &bytes, key), server)
                        });
                        let (message, server) =
                            read.map_err(|_| "a message whose reading failed")?;
                        Ok((message.ok_or("a message without a date")?, server))
                    });
                    let mut read = Some(read);
                    keep(&mut |found| match read.take() {
                        Some(Ok((message, server))) => {
                            found.messages.push(message);
                            if let Some(server) = server {
                                *found.servers.entry(server).or_default() += 1;
                            }
                        }
                        Some(Err(why)) => fails(&mut found.failures[*label], why),
                        None => {}
                    });
                }
            });
        }
    });
    found.into_inner().unwrap_or_else(PoisonError::into_inner)
}

fn at_once() -> usize {
    thread::available_parallelism().map_or(1, |all| all.get().min(AT_ONCE_MAX))
}

/// The messages in the order of their dates, each text and each issue of a list once.
/// One that is in both folders is spam: the folder of the wanted mail may hold the
/// other.
fn once(mut messages: Vec<Dated>, failures: &mut [Failures; 2]) -> Vec<Dated> {
    let keys = |message: &Dated| message.id.into_iter().chain([message.text]);
    let of_spam = messages.iter().filter(|message| message.label == SPAM);
    let of_spam: HashSet<u64> = of_spam.flat_map(keys).collect();
    messages.sort_by_key(|message| (message.date, message.text));
    let mut seen = HashSet::new();
    let mut issues: HashMap<u64, i64> = HashMap::new();
    messages.retain(|message| {
        if message.label == WANTED && keys(message).any(|key| of_spam.contains(&key)) {
            fails(&mut failures[WANTED], "it is among the spam as well");
            return false;
        }
        let last = message
            .issue
            .and_then(|issue| issues.insert(issue, message.date));
        let is_issue = last.is_some_and(|last| message.date - last < ISSUE_SECONDS);
        let is_known = keys(message).any(|key| seen.contains(&key));
        seen.extend(keys(message));
        if is_issue || is_known {
            fails(&mut failures[message.label], "a copy of an earlier one");
        }
        !(is_issue || is_known)
    });
    messages
}

/// The server whose results are believed: the one at the top of most messages that
/// have any. A stranger may write such a header, but not for the mail of all others.
fn trusted(servers: &HashMap<String, usize>) -> Option<(String, usize)> {
    let all: usize = servers.values().sum();
    let most = servers.iter().max_by_key(|(name, count)| (**count, *name));
    let most = most.filter(|(_, count)| **count * 2 > all);
    most.map(|(name, count)| (name.clone(), *count))
}

/// No service is there to ask.
struct Nobody;

impl Ask for Nobody {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(async {})
    }

    fn test<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async { None })
    }

    fn test_clean<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async { None })
    }

    fn ask<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(async { None })
    }
}

fn no_service() -> Arc<Reputation> {
    Arc::new(Reputation::new(Settings {
        catalog: &[],
        asks: Arc::new(Nobody),
        wanted: Box::new(|_| Wanted {
            install_type: InstallType::Personal,
            switch: Switch::Off,
            key: None,
        }),
        changes: watch::channel(0).1,
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        is_hosted: Box::new(|_| false),
        counted: Box::new(|_, _| {}),
    }))
}

/// Lends all it is asked for: few messages are judged at once, and each layer has
/// limits of its own.
struct Lends;

impl Lender for Lends {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        Some(Borrowed::new(()))
    }
}

/// A store in memory with an account for each number of examples, and the filter.
struct Site {
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    pictures: Arc<PicturesSeen>,
    filter: Filter,
    window: usize,
}

/// How many pictures there were, and how many no process could be started for.
#[derive(Default)]
struct PicturesSeen {
    all: AtomicUsize,
    not_looked_at: AtomicUsize,
}

type Failed = Box<dyn std::error::Error + Send + Sync>;

/// What the server layers say of a message, and what it is known by.
struct Judged {
    findings: Arc<ServerFindings>,
    /// The name of what refuses it.
    refused_for: Option<&'static str>,
    /// Whether every layer was there.
    is_whole: bool,
    tokens: Tokens,
}

impl Site {
    async fn open(root: &Path, server: Option<String>, how: How) -> Result<Self, Failed> {
        std::fs::create_dir_all(root.join("data"))?;
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<SpamFamily>()
            .family::<PimFamily>()
            .build()?;
        let keys = test_master_keys(&root.join("credentials"))?;
        let clock = Arc::new(SystemClock);
        let store = Store::open(root.join("data"), keys, Arc::new(registry), clock).await?;
        let store = Arc::new(store);
        for place in 0..EXAMPLES.len() {
            create_test_account(&store, account(place)).await?;
        }
        let pictures = Arc::new(PicturesSeen::default());
        let seen = Arc::clone(&pictures);
        let tell = move |answer| {
            seen.all.fetch_add(1, Ordering::Relaxed);
            if answer == Answer::Unknown(Unknown::Unavailable) {
                seen.not_looked_at.fetch_add(1, Ordering::Relaxed);
            }
        };
        let program = Program::new("/proc/self/exe", [CHILD]);
        let sandbox = Arc::new(Sandbox::new(program, CancellationToken::new(), tell));
        let services = no_service();
        let first = ServerRound::new()
            .with(SaidByAnother::new(server))
            .with(Files::new(FilePolicy::default, Arc::clone(&services)))
            .with(Texts::new(&store))
            .with(Pictures::new(Arc::clone(&sandbox)));
        let second = ServerRound::new()
            .with(OrdinarySigns)
            .with(MessageContent::new(services));
        let layers = Layers::none().then_server(first).then_server(second);
        let filter = Filter::new(layers, Thresholds::default)?;
        Ok(Self {
            store,
            sandbox,
            pictures,
            filter: filter.borrowing_from(Arc::new(Lends)),
            window: how.window,
        })
    }

    async fn judge(&self, bytes: Vec<u8>) -> Judged {
        let message = Arc::new(tabellarius_mime::read(&bytes));
        let mail = Mail::new(bytes, message, Arc::new(Envelope::default()));
        let mail = Arc::new(mail);
        let pool = self.store.blocking();
        let judging = self.filter.judge_message(&pool, &mail, &[], Refusals::Made);
        let verdict = judging.await;
        let said = Said {
            message: mail.message(),
            bytes: mail.bytes(),
            content: &Content::of(mail.message(), mail.bytes()),
            facts: verdict.findings.facts(),
            proof: verdict.findings.author_proof(),
        };
        let sign = sign_with(&self.store);
        let tokens = Tokens::within(&said, self.window, &sign, &mut || true);
        Judged {
            tokens: tokens.unwrap_or_default(),
            refused_for: verdict.refusal.map(|refusal| refusal.code()),
            is_whole: verdict.failures.is_empty(),
            findings: verdict.findings,
        }
    }

    /// Has the account at `place` learn `examples`, as many at once as a batch may have.
    async fn teach(&self, place: usize, examples: &[Example], now: i64) -> Result<(), Failed> {
        for examples in examples.chunks(SPAM_EXAMPLES_PER_BATCH) {
            let training = train(&self.store, account(place), examples.to_vec(), now).await?;
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, now);
            training.add_to(&mut batch);
            let database = DatabaseName::Account(account(place));
            self.store.submit(database, batch).await?;
        }
        Ok(())
    }

    /// What each of [`SETTINGS`] says of the message of `tokens`, for the account at
    /// `place`.
    async fn judgements(
        &self,
        place: usize,
        tokens: &Tokens,
    ) -> Result<[Judgement; SETTINGS.len()], StoreError> {
        let known = learned(&self.store, account(place), tokens).await?;
        // No count waits for a builder: the accounts are new.
        let compared = compare(tokens, &known.unwrap_or_default(), &Supplement::default());
        Ok(SETTINGS.map(|(_, weights)| compared.weighed(&weights)))
    }
}

/// The account that has the examples at `place` of [`EXAMPLES`].
fn account(place: usize) -> AccountId {
    AccountId::from_allocated(number(place))
}

fn number(place: usize) -> NonZeroU64 {
    NonZeroU64::MIN.saturating_add(place as u64)
}

/// How many messages are in Junk, for each number of examples and each of [`SETTINGS`].
type InJunk = Vec<[usize; SETTINGS.len()]>;

/// What became of the messages of one label, for each number of examples.
struct Tally {
    judged: usize,
    not_whole: usize,
    refused: usize,
    junk: InJunk,
    /// The same if each came from a server with as many doubts as honest ones have.
    junk_if_doubtful: InJunk,
    /// Of those in Junk or refused with the settings of the server, how many have each
    /// sign.
    signs: BTreeMap<String, Vec<usize>>,
}

/// The points the server layers would have for a message with these `findings`, had it
/// all the ordinary signs that count, and were nobody proved to have sent it when nobody
/// is; then those of these signs and of the proof.
fn score_if_doubtful(findings: &ServerFindings) -> [Score; 3] {
    let has = SenderAuthentication::points(findings);
    let proof = match findings.author_proof().is_aligned() {
        true => has,
        false => has.max(SenderAuthentication::IN_DOUBT),
    };
    let ordinary = OrdinarySigns::most(proof);
    let [has, before, proof_after, after] =
        [has, OrdinarySigns::points(findings), proof, ordinary].map(Score::in_hundredths);
    let more = after - before + proof_after - has;
    [findings.score() + Score::hundredths(more), ordinary, proof]
}

impl Tally {
    fn new(sizes: usize) -> Self {
        Self {
            judged: 0,
            not_whole: 0,
            refused: 0,
            junk: vec![Default::default(); sizes],
            junk_if_doubtful: vec![Default::default(); sizes],
            signs: BTreeMap::new(),
        }
    }

    /// Adds a message with what each number of examples says of it with each of
    /// [`SETTINGS`].
    fn add(&mut self, judged: &Judged, of_sizes: &[[Judgement; SETTINGS.len()]]) {
        self.judged += 1;
        self.not_whole += usize::from(!judged.is_whole);
        self.refused += usize::from(judged.refused_for.is_some());
        let findings = &judged.findings;
        let signals = findings.signals();
        let is_for_junk = signals.iter().any(|signal| signal.is_decisive);
        let junk = Thresholds::default().junk;
        let as_it_is = [
            findings.score(),
            OrdinarySigns::points(findings),
            SenderAuthentication::points(findings),
        ];
        let [_, ordinary, proof] = as_it_is;
        for (place, judgements) in of_sizes.iter().enumerate() {
            let is_in_junk = |[before, ordinary, proof]: [Score; 3], judgement: &Judgement| {
                judged.refused_for.is_none()
                    && (is_for_junk || before + judgement.beside(ordinary, proof) >= junk)
            };
            for (at, judgement) in judgements.iter().enumerate() {
                let is_there = is_in_junk(as_it_is, judgement);
                self.junk[place][at] += usize::from(is_there);
                let is_there = is_in_junk(score_if_doubtful(findings), judgement);
                self.junk_if_doubtful[place][at] += usize::from(is_there);
            }
            let judgement = &judgements[in_use()];
            if judged.refused_for.is_none() && !is_in_junk(as_it_is, judgement) {
                continue;
            }
            let has_learned = judgement.beside(ordinary, proof) > Score::ZERO;
            let signs = signals
                .iter()
                .filter(|signal| signal.is_decisive || signal.score > Score::ZERO)
                .map(|signal| signal.name.as_str())
                .chain(judged.refused_for)
                .chain(has_learned.then_some("like-learned-spam"));
            // Several signs of a name are one.
            for sign in signs.collect::<HashSet<_>>() {
                let counts = self.signs.entry(sign.to_owned()).or_default();
                counts.resize(self.junk.len(), 0);
                counts[place] += 1;
            }
        }
    }
}

/// How many messages of each label are drawn of those `found`. What one label leaves of
/// its half of the room is for the other.
fn drawn_of(found: [usize; 2]) -> [usize; 2] {
    let left_by = |other: usize| MESSAGES_MAX - other.min(MESSAGES_MAX / 2);
    [
        found[SPAM].min(left_by(found[WANTED])),
        found[WANTED].min(left_by(found[SPAM])),
    ]
}

/// The number of examples that leave enough of `messages` to judge, of those in
/// [`EXAMPLES`].
fn sizes_for(messages: [usize; 2]) -> Vec<usize> {
    let least = messages[SPAM].min(messages[WANTED]);
    let left = JUDGED_MIN.max(least / JUDGED_PART);
    let sizes = EXAMPLES.into_iter();
    sizes
        .take_while(|&size| size == 0 || size + left <= least)
        .collect()
}

/// The part of `all` between which the true share is, 95 times of 100, when `count` of
/// `all` messages were seen (Wilson).
fn range(count: usize, all: usize) -> (f64, f64) {
    const SURE: f64 = 1.96;
    let (all, share) = (all.max(1) as f64, count as f64 / all.max(1) as f64);
    let square = SURE * SURE / all;
    let middle = share + square / 2.0;
    let half = SURE * (share * (1.0 - share) / all + square / (4.0 * all)).sqrt();
    let end = |value: f64| (value / (1.0 + square)).clamp(0.0, 1.0);
    (end(middle - half), end(middle + half))
}

/// `count` of `all` with its share and how sure that is.
fn told(count: usize, all: usize) -> String {
    let (least, most) = range(count, all);
    format!(
        "{count} = {} ({:.1} to {:.1})",
        percent(count, all),
        100.0 * least,
        100.0 * most
    )
}

/// What there is to tell of a run.
struct Outcome {
    /// The messages of each label that were found, and those used to learn and to judge.
    found: [usize; 2],
    drawn: [usize; 2],
    left: [usize; 2],
    failures: [Failures; 2],
    /// On how many messages the server that is believed wrote.
    said_by_server: Option<usize>,
    read: usize,
    sizes: Vec<usize>,
    /// The messages after those that were learned from.
    later: [usize; 2],
    tallies: [Tally; 2],
    pictures: Arc<PicturesSeen>,
    judging_time: Duration,
}

/// Measures the mail at `roots`, spam and wanted, and writes counts and shares. The
/// store goes to `scratch`.
pub fn learn(roots: [&Path; 2], scratch: &Path, how: How, out: &mut impl Write) -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(at_once())
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        eprintln!("no thread could be started");
        return ExitCode::FAILURE;
    };
    let scratch = scratch.join(format!("learning-{}", std::process::id()));
    let outcome = runtime.block_on(measure(roots, &scratch, how, out));
    let _ = std::fs::remove_dir_all(&scratch);
    match outcome {
        Ok(Some(outcome)) if write(&outcome, out).is_ok() => ExitCode::SUCCESS,
        Ok(None) => {
            eprintln!("one of the directories has no message that could be read");
            ExitCode::FAILURE
        }
        // An error may have a path in it.
        _ => {
            eprintln!("it could not be measured: the store or the output failed");
            ExitCode::FAILURE
        }
    }
}

/// Judges each of `messages`, a few at once, and gives `each` what was found, until
/// the clock of the system says `until`.
async fn judge_all(
    site: &Arc<Site>,
    messages: &[&Dated],
    how: How,
    until: Duration,
    mut each: impl AsyncFnMut(usize, Judged) -> Result<(), Failed>,
    failures: &mut [Failures; 2],
) -> Result<(), Failed> {
    let mut left = messages.iter().enumerate();
    let mut under_way = JoinSet::new();
    let mut labels = HashMap::new();
    loop {
        while under_way.len() < at_once()
            && SystemClock.monotonic() < until
            && let Some((at, message)) = left.next()
        {
            let (site, place) = (Arc::clone(site), message.place.clone());
            let task = under_way.spawn(async move {
                let bytes = tokio::task::spawn_blocking(move || {
                    let bytes = read(&place)?;
                    (how.before)(&bytes);
                    Ok::<_, &'static str>(bytes)
                });
                let bytes = bytes
                    .await
                    .map_err(|_| "a message whose reading failed")??;
                Ok::<_, &'static str>((at, site.judge(bytes).await))
            });
            labels.insert(task.id(), message.label);
        }
        let Some(done) = under_way.join_next_with_id().await else {
            return Ok(());
        };
        match done {
            Ok((_, Ok((at, judged)))) => each(at, judged).await?,
            Ok((task, Err(why))) => fails(&mut failures[labels[&task]], why),
            Err(error) => {
                let label = labels[&error.id()];
                fails(&mut failures[label], "a message whose judging failed");
            }
        }
    }
}

async fn measure(
    roots: [&Path; 2],
    scratch: &Path,
    how: How,
    out: &mut impl Write,
) -> Result<Option<Outcome>, Failed> {
    let key = RandomState::new();
    let mut draw = Draw(4_11);
    let mut early = [Failures::new(), Failures::new()];
    let mut all = [Vec::new(), Vec::new()];
    for ((root, failures), all) in roots.iter().zip(&mut early).zip(&mut all) {
        *all = places(root, failures);
        draw.shuffle(all);
    }
    let found = all.each_ref().map(Vec::len);
    let drawn = drawn_of(found);
    let all = all.into_iter().zip(drawn).enumerate();
    let all = all.flat_map(|(label, (places, drawn))| {
        let drawn = places.into_iter().take(drawn);
        drawn.map(move |place| (label, place))
    });
    let all: Vec<_> = all.collect();
    writeln!(
        out,
        "Reading {} messages twice. Nothing of them is written.\n",
        all.len()
    )?;
    out.flush()?;
    let mut overview = overview(&all, &key, how);
    for (failures, early) in overview.failures.iter_mut().zip(early) {
        failures.extend(early);
    }
    let server = trusted(&overview.servers);
    let read = overview.messages.len();
    let mut failures = overview.failures;
    let messages = once(overview.messages, &mut failures);
    let count = |label| messages.iter().filter(|it| it.label == label).count();
    let left = [count(SPAM), count(WANTED)];
    if left.contains(&0) {
        return Ok(None);
    }

    let sizes = sizes_for(left);
    let most = sizes.last().copied().unwrap_or(0);
    let (mut first, mut later) = (Vec::new(), Vec::new());
    let mut taken = [0; 2];
    for message in &messages {
        let taken = &mut taken[message.label];
        *taken += 1;
        match *taken <= most {
            true => first.push(message),
            false => later.push(message),
        }
    }
    let said_by_server = server.as_ref().map(|(_, count)| *count);
    let server = server.map(|(name, _)| name);
    let site = Arc::new(Site::open(scratch, server, how).await?);
    let now = messages.last().map_or(0, |last| last.date * 1_000);

    let mut examples: [Vec<(usize, Example)>; 2] = [Vec::new(), Vec::new()];
    let learn = async |at: usize, judged: Judged| {
        let message = first[at];
        let label = [Label::Spam, Label::Wanted][message.label];
        let id = MessageId::from_allocated(number(at));
        let example = Example::new(
            id,
            label,
            Source::User,
            message.date * 1_000,
            &judged.tokens,
        );
        examples[message.label].push((at, example));
        Ok(())
    };
    // The most there are take little time.
    let no_end = SystemClock.monotonic() + JUDGING_TIME_MAX;
    judge_all(&site, &first, how, no_end, learn, &mut failures).await?;
    for examples in &mut examples {
        examples.sort_by_key(|(at, _)| *at);
        let examples: Vec<_> = examples
            .iter()
            .map(|(_, example)| example.clone())
            .collect();
        for (place, size) in sizes.iter().enumerate() {
            let first = &examples[..examples.len().min(*size)];
            site.teach(place, first, now).await?;
        }
    }

    let tally = || Tally::new(sizes.len());
    let mut tallies = [tally(), tally()];
    let count = |label| later.iter().filter(|it| it.label == label).count();
    let of_later = [count(SPAM), count(WANTED)];
    draw.shuffle(&mut later);
    let weigh = async |at: usize, judged: Judged| {
        let mut of_sizes = Vec::with_capacity(sizes.len());
        for place in 0..sizes.len() {
            of_sizes.push(site.judgements(place, &judged.tokens).await?);
        }
        tallies[later[at].label].add(&judged, &of_sizes);
        Ok(())
    };
    let until = SystemClock.monotonic() + how.judging_time;
    judge_all(&site, &later, how, until, weigh, &mut failures).await?;
    site.sandbox.finish().await;
    Ok(Some(Outcome {
        found,
        drawn,
        left,
        failures,
        said_by_server,
        read,
        sizes,
        later: of_later,
        tallies,
        pictures: Arc::clone(&site.pictures),
        judging_time: how.judging_time,
    }))
}

fn write(outcome: &Outcome, out: &mut impl Write) -> io::Result<()> {
    write_mailbox(outcome, out)?;
    let [spam, wanted] = &outcome.tallies;
    writeln!(
        out,
        "\nWHAT THE FILTER DOES, with the settings of the server, with the {} messages of\n\
         spam and the {} wanted ones that came later. Learned: the first messages of each\n\
         kind. In brackets: where the true share is, as far as so few messages can say.\n",
        spam.judged, wanted.judged
    )?;
    writeln!(
        out,
        "{:<10}{:<30}{:<30}{:<30}{:<30}",
        "learned", "spam in Junk", "spam refused", "wanted in Junk", "wanted refused"
    )?;
    for (place, size) in outcome.sizes.iter().enumerate() {
        let of = |tally: &Tally| {
            let junk = told(tally.junk[place][in_use()], tally.judged);
            (junk, told(tally.refused, tally.judged))
        };
        let ((spam_junk, spam_refused), (wanted_junk, wanted_refused)) = (of(spam), of(wanted));
        writeln!(
            out,
            "{size:<10}{spam_junk:<30}{spam_refused:<30}{wanted_junk:<30}{wanted_refused:<30}"
        )?;
    }

    writeln!(
        out,
        "\nSIGNS of the wanted messages in Junk or refused: how many have each.\n"
    )?;
    let row = |out: &mut dyn Write, name: &str, cells: &mut dyn Iterator<Item = String>| {
        write!(out, "{name:<44}")?;
        for cell in cells {
            write!(out, "{cell:>13}")?;
        }
        writeln!(out)
    };
    let sizes = || outcome.sizes.iter().map(ToString::to_string);
    row(out, "learned", &mut sizes())?;
    let mut signs: Vec<_> = wanted.signs.iter().collect();
    signs.sort_by_key(|(_, counts)| std::cmp::Reverse(counts.iter().max().copied()));
    if signs.is_empty() {
        writeln!(out, "none")?;
    }
    for (name, counts) in signs {
        row(out, name, &mut counts.iter().map(ToString::to_string))?;
    }

    writeln!(
        out,
        "\nTHE CHOICE: when what an account learned may bring a message to Junk that has no more\n\
         against it than honest mail may have. A known pair is two words that stand together\n\
         in several messages of your spam and hardly ever in your wanted mail. The server\n\
         has the settings with a star. For each: messages in Junk."
    )?;
    let doubtful = "if every sender had all the doubts an honest server may raise";
    for (title, tally, in_junk) in [
        ("SPAM", spam, &spam.junk),
        ("WANTED MAIL", wanted, &wanted.junk),
        (&format!("SPAM, {doubtful}"), spam, &spam.junk_if_doubtful),
        (
            &format!("WANTED MAIL, {doubtful}"),
            wanted,
            &wanted.junk_if_doubtful,
        ),
    ] {
        writeln!(out, "\n{title} (of {})\n", tally.judged)?;
        row(out, "learned", &mut sizes())?;
        for (at, (name, _)) in SETTINGS.iter().enumerate() {
            let star = if at == in_use() { " *" } else { "" };
            let cell = |counts: &[usize; SETTINGS.len()]| {
                format!("{} {}", counts[at], percent(counts[at], tally.judged))
            };
            row(out, &format!("{name}{star}"), &mut in_junk.iter().map(cell))?;
        }
    }
    write_doubts(outcome, out)
}

/// What there was to measure.
fn write_mailbox(outcome: &Outcome, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{:<56}{:>8}{:>8}", "YOUR MAIL", LABELS[0], LABELS[1])?;
    let mut row = |name: &str, [spam, wanted]: [usize; 2]| {
        if spam + wanted == 0 {
            return Ok(());
        }
        writeln!(out, "{name:<56}{spam:>8}{wanted:>8}")
    };
    row("messages", outcome.found)?;
    if outcome.drawn != outcome.found {
        row("drawn of them", outcome.drawn)?;
    }
    let mut reasons: Vec<_> = outcome.failures.iter().flat_map(BTreeMap::keys).collect();
    reasons.sort_unstable();
    reasons.dedup();
    for why in reasons {
        let count = |failures: &Failures| failures.get(why).copied().unwrap_or_default();
        row(
            &format!("left out: {why}"),
            outcome.failures.each_ref().map(count),
        )?;
    }
    row("different messages with a date", outcome.left)?;
    let most = outcome.sizes.last().copied().unwrap_or_default();
    row("the first, to learn from", [most; 2])?;
    row("the later ones", outcome.later)?;
    let judged = outcome.tallies.each_ref().map(|tally| tally.judged);
    row("judged", judged)?;
    let not_whole = outcome.tallies.each_ref().map(|tally| tally.not_whole);
    row("judged without one of the layers", not_whole)?;
    if judged.iter().sum::<usize>() < outcome.later.iter().sum::<usize>() {
        writeln!(
            out,
            "Those not judged failed or did not fit in {} minutes; the order was drawn.",
            outcome.judging_time.as_secs() / 60
        )?;
    }
    if most < EXAMPLES[EXAMPLES.len() - 1] {
        writeln!(
            out,
            "There are too few messages to learn from more than {most} of each kind and judge\n\
             the others."
        )?;
    }
    match outcome.said_by_server {
        Some(count) => writeln!(
            out,
            "\nWho sent a message: as your old server wrote it in Authentication-Results, on\n\
             {count} of {} messages. For the others nobody is proved or in doubt.",
            outcome.read
        )?,
        None => writeln!(
            out,
            "\nWho sent a message: unknown. No server wrote Authentication-Results on most of\n\
             the messages, so no author is proved, none is in doubt, and nothing that was\n\
             learned takes points away from a known sender."
        )?,
    }
    let count = |count: &AtomicUsize| count.load(Ordering::Relaxed);
    writeln!(
        out,
        "\nPictures in the messages: {}. Not looked at, for this machine started no confined\n\
         process: {}.",
        count(&outcome.pictures.all),
        count(&outcome.pictures.not_looked_at)
    )?;
    Ok(())
}

/// What the numbers do not say.
fn write_doubts(outcome: &Outcome, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "\nHOW SURE THIS IS\n\
         - The ranges are for messages that have nothing to do with each other. Yours come\n\
         \x20 from the same senders again and again, so the true ranges are wider.\n\
         - A message in the wrong folder counts as a mistake of the filter.\n\
         - What your old server refused never came here: these folders have the spam that\n\
         \x20 got past it, which is the harder part.\n\
         - Not measured, for they need the network or a server: the lists of addresses and\n\
         \x20 domains, the host that brought a message, the greylist, people you wrote to, and\n\
         \x20 what other accounts learned. A server has them: both shares will differ.\n\
         - An account here learns nothing after the first messages. A real one goes on.\n\
         - An honest server that is badly set up raises doubts this cannot see, for it does\n\
         \x20 not know which server brought a message. The last two tables are the worst case.\n\
         - The settings are compared on the same messages: a small difference between two\n\
         \x20 of them is chance."
    )?;
    let judged = outcome.tallies.each_ref().map(|tally| tally.judged);
    for (name, judged) in LABELS.iter().zip(judged) {
        if judged < 300 {
            writeln!(
                out,
                "- Only {judged} {name} messages were judged: one more or less moves a share by {}.",
                percent(1, judged)
            )?;
        }
    }
    Ok(())
}

/// Where the store goes: a memory of the container that has nothing else to write to.
pub fn scratch() -> PathBuf {
    std::env::temp_dir()
}

#[cfg(test)]
mod tests {
    use tabellarius_spam::statistics::AccountStatistics;
    use tabellarius_spam::{Account, AccountRound, Decision};

    use super::*;

    const HOW: How = How {
        window: tabellarius_types::limits::SPAM_TOKEN_WINDOW,
        judging_time: JUDGING_TIME_MAX,
        before: |_| {},
    };

    fn dated(label: usize, date: i64, id: u64, text: u64, issue: Option<u64>) -> Dated {
        let mut none = Failures::new();
        // Any place does: it is not read.
        let program = std::env::current_exe().expect("this program");
        let place = places(&program, &mut none).swap_remove(0);
        Dated {
            label,
            place,
            date,
            id: Some(id),
            text,
            issue,
        }
    }

    #[test]
    fn each_message_is_there_once_and_the_oldest_first() {
        const DAY: i64 = ISSUE_SECONDS;
        let messages = vec![
            dated(WANTED, 9 * DAY, 1, 101, None),
            dated(WANTED, DAY, 2, 102, Some(900)),
            // The same issue to another address, then the next one.
            dated(WANTED, DAY + 60, 3, 103, Some(900)),
            dated(WANTED, 5 * DAY, 4, 104, Some(900)),
            // The same text, and the same message.
            dated(SPAM, 3 * DAY, 5, 105, None),
            dated(SPAM, 4 * DAY, 6, 105, None),
            dated(SPAM, 2 * DAY, 5, 106, None),
            // The folder of spam lies in the other one.
            dated(WANTED, 2 * DAY, 6, 107, None),
        ];
        let mut failures = [Failures::new(), Failures::new()];
        let once = once(messages, &mut failures);
        let kept: Vec<_> = once.iter().map(|it| (it.label, it.date / DAY)).collect();
        assert_eq!(kept, [(WANTED, 1), (SPAM, 2), (WANTED, 5), (WANTED, 9)]);
        assert_eq!(failures[SPAM]["a copy of an earlier one"], 2);
        assert_eq!(failures[WANTED]["a copy of an earlier one"], 1);
        assert_eq!(failures[WANTED]["it is among the spam as well"], 1);
    }

    #[test]
    fn a_message_is_dated_by_the_server_that_took_it() {
        let own = "Date: Mon, 07 Dec 2026 10:00:00 +0000\r\n\r\nHello";
        let taken = "Received: from a by b (c; d);\r\n Tue, 08 Dec 2026 10:00:00 +0000\r\n\
                     Received: from x; Wed, 09 Dec 2026 10:00:00 +0000\r\n";
        let sent = date(own.as_bytes()).expect("a date");
        assert_eq!(
            date(format!("{taken}{own}").as_bytes()),
            Some(sent + 86_400)
        );
        assert_eq!(date(b"Subject: a\r\n\r\nHello"), None);
    }

    #[test]
    fn a_server_is_believed_when_most_of_the_mail_has_its_word() {
        let servers = |counts: &[(&str, usize)]| {
            let counts = counts
                .iter()
                .map(|(name, count)| ((*name).to_owned(), *count));
            trusted(&counts.collect()).map(|(name, _)| name)
        };
        assert_eq!(servers(&[("a", 60), ("b", 40)]).as_deref(), Some("a"));
        assert_eq!(servers(&[("a", 50), ("b", 50)]), None);
        assert_eq!(servers(&[]), None);
    }

    #[test]
    fn a_draw_fills_the_room_there_is() {
        for (found, drawn) in [
            ([900, 49_100], [900, 49_100]),
            ([900, 60_000], [900, 49_100]),
            ([60_000, 900], [49_100, 900]),
            ([60_000, 30_000], [25_000, 25_000]),
        ] {
            assert_eq!(drawn_of(found), drawn);
        }
        let mut all: Vec<_> = (0..100).collect();
        Draw(1).shuffle(&mut all);
        assert_ne!(all, (0..100).collect::<Vec<_>>());
        all.sort_unstable();
        assert_eq!(all, (0..100).collect::<Vec<_>>());
    }

    /// Whoever waits is told that the time was over.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_time_of_the_judging_has_an_end() {
        let root = format!("tabellarius-learning-end-{}", std::process::id());
        let root = std::env::temp_dir().join(root);
        let roots = ["spam", "wanted"].map(|label| root.join(label));
        for (label, root) in roots.iter().enumerate() {
            std::fs::create_dir_all(root).expect("created");
            let mail = format!(
                "Date: Mon, 07 Dec 2026 10:00:00 +0000\nSubject: a\n\nThis is number {label}\n"
            );
            std::fs::write(root.join("mail"), mail).expect("written");
        }
        let how = How {
            judging_time: Duration::ZERO,
            ..HOW
        };
        let folders = roots.each_ref().map(|root| root.as_path());
        let outcome = measure(folders, &root.join("store"), how, &mut io::sink()).await;
        let outcome = outcome.expect("measured").expect("messages");
        assert_eq!(outcome.later, [1, 1]);
        assert_eq!(outcome.tallies.each_ref().map(|tally| tally.judged), [0, 0]);
        let mut written = Vec::new();
        write(&outcome, &mut written).expect("written");
        let written = String::from_utf8(written).expect("a text");
        assert!(written.contains("Those not judged"), "{written}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn enough_messages_are_left_to_judge() {
        assert_eq!(sizes_for([10, 5_000]), [0]);
        assert_eq!(sizes_for([69, 5_000]), [0]);
        assert_eq!(sizes_for([5_000, 70]), [0, 20]);
        assert_eq!(sizes_for([449, 449]), [0, 20, 50, 100, 200]);
        assert_eq!(sizes_for([500, 500]), EXAMPLES);
    }

    /// The values are those of the formula worked out apart.
    #[test]
    fn a_range_says_how_sure_a_share_is() {
        assert_eq!(told(0, 100), "0 = 0.0 % (0.0 to 3.7)");
        assert_eq!(told(10, 100), "10 = 10.0 % (5.5 to 17.4)");
        assert_eq!(told(50, 50), "50 = 100.0 % (92.9 to 100.0)");
        assert_eq!(told(0, 0), "0 = - (0.0 to 79.3)");
    }

    #[test]
    fn the_settings_of_the_server_are_compared_once() {
        let of_the_server = SETTINGS.iter().filter(|(_, it)| *it == Weights::IN_USE);
        assert_eq!(of_the_server.count(), 1);
        assert_eq!(SETTINGS[in_use()].1, Weights::IN_USE);
        let names: HashSet<_> = SETTINGS.iter().map(|(name, _)| name).collect();
        assert_eq!(names.len(), SETTINGS.len());
    }

    /// What is measured is what the layer of the server gives, and what the filter
    /// decides with it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_points_and_the_place_are_those_of_a_server() {
        let root = format!("tabellarius-learning-{}", std::process::id());
        let root = std::env::temp_dir().join(root);
        let server = Some("mx.example.org".to_owned());
        let site = Site::open(&root, server, HOW).await.expect("opened");
        let mail = |text: &str, number: usize| {
            format!(
                "Authentication-Results: mx.example.org; spf=softfail smtp.mailfrom=a@b.example\r\n\
                 From: a{number}@a{number}.example\r\nSubject: {text}\r\n\r\n\
                 And this is what you have to see for all of it: {text}, number {number}.\r\n"
            )
        };
        let texts = [
            "cheap watches today only while the last shops near the harbour have some",
            "lunch at the station on friday",
        ];
        let size = Weights::IN_USE.sure as usize;
        let place = EXAMPLES
            .iter()
            .position(|it| *it == size)
            .expect("an account");
        let mut examples = Vec::new();
        for (label, text) in [Label::Spam, Label::Wanted].into_iter().zip(texts) {
            for number in 0..size {
                let judged = site.judge(mail(text, number).into_bytes()).await;
                let id = MessageId::from_allocated(self::number(examples.len()));
                examples.push(Example::new(id, label, Source::User, 0, &judged.tokens));
            }
        }
        site.teach(place, &examples, 0).await.expect("taught");
        let layer = AccountStatistics::new(&site.store, || false);
        let layers = Layers::none().then_account(AccountRound::new().with(layer));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let filter = filter.borrowing_from(Arc::new(Lends));
        let mut found = Vec::new();
        for text in texts {
            let bytes = mail(text, 9_999).into_bytes();
            let judged = site.judge(bytes.clone()).await;
            let judgements = site.judgements(place, &judged.tokens).await.expect("read");
            let message = Arc::new(tabellarius_mime::read(&bytes));
            let mail = Arc::new(Mail::new(bytes, message, Arc::new(Envelope::default())));
            let account = Account {
                id: account(place),
                tag: None,
            };
            let pool = site.store.blocking();
            let verdict = filter.judge_account(&pool, &mail, &judged.findings, &account);
            let verdict = verdict.await;
            assert_eq!(verdict.failures, []);
            let all = verdict.record.score.in_hundredths();
            let of_layer = Score::hundredths(all - judged.findings.score().in_hundredths());
            let ordinary = OrdinarySigns::points(&judged.findings);
            let proof = SenderAuthentication::points(&judged.findings);
            assert_eq!(judgements[in_use()].beside(ordinary, proof), of_layer);
            let mut tally = Tally::new(1);
            tally.add(&judged, &[judgements]);
            let is_in_junk = verdict.decision == Decision::Junk;
            assert_eq!(tally.junk[0][in_use()], usize::from(is_in_junk));
            assert_eq!(tally.signs.contains_key("like-learned-spam"), is_in_junk);
            found.push((of_layer, is_in_junk));
        }
        assert!(found[0].0 > Score::points(4) && found[0].1, "{found:?}");
        assert_eq!(found[1], (Score::ZERO, false));
        let _ = std::fs::remove_dir_all(&root);
    }
}

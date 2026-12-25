//! An account that learns while its server is killed at any moment (NFR-11). The
//! loop is `#[ignore]`: it runs in the nightly tier (`sh scripts/check.sh kills`).
//!
//! The loop starts this test binary as a child process, [`child_process`]. One
//! task of it writes to the account what a User says of messages; another reads
//! that in the op log and learns, as a durable consumer does, each training in one
//! batch with its watermark. After each commit the child appends the watermark to a
//! side channel outside the data directory, fsynced. After each kill the parent
//! checks that the examples and the counts of their tokens are those of what was
//! said up to the watermark, no more and no less, and that no watermark told is
//! lost. Before every second child it has the counts wait for their builder, as an
//! older build leaves them.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::num::NonZeroU64;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use tabellarius_pim::PimFamily;
use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{
    Example, Label, Said, Source, Tokens, build_counts, sign_with, train, untrain,
};
use tabellarius_spam::{AuthorProof, Facts, SpamFamily};
use tabellarius_store::test_families::{Beta, BetaOp, Note, create_test_account, test_master_keys};
use tabellarius_store::{
    Batch, Consumer, DatabaseKind, DatabaseName, KeyringFamily, LoggedOp, PausePoint, Registry,
    SequenceFamily, Store,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::{Clock, SystemClock};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_SPAM_DURABILITY_CHILD";
/// Set for a child whose kill is placed.
const CHILD_HELD: &str = "TABELLARIUS_SPAM_DURABILITY_HELD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "spam child ready";
/// Printed by a child that stopped where its kill is placed.
const HELD: &str = "spam child held";
/// How long a child may take to start, or to stop where it is held.
const START_WAIT: Duration = Duration::from_secs(60);

/// One child in this many is killed while it starts or builds the counts.
const EARLY_EVERY: u64 = 4;
const EARLY_WITHIN_MS: u64 = 60;
const LEARNING_WITHIN_MS: u64 = 250;
/// The kills of one data directory, so that the checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// The kill that is placed: a training whose counts were built just before is with
/// the writer, and nothing of it is written.
const HELD_KILL: u64 = 1;

/// The messages the User speaks of: so few that they change their mind.
const MESSAGES: u64 = 40;
/// The most the learner reads at once.
const READ_AT_ONCE: usize = 7;

const LEARNER: Consumer = Consumer {
    id: "test-learner",
    source: DatabaseKind::Account,
    targets: &[DatabaseKind::Account],
};
/// It never learns, so it reads everything that was said.
const WITNESS: Consumer = Consumer {
    id: "test-witness",
    ..LEARNER
};

/// A splitmix64 generator: the test needs reproducible draws, not
/// cryptographic ones.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound
    }
}

/// The files of one data directory and its side channel, removed on drop.
struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Site {
    fn new(number: u64) -> Self {
        let name = format!("tabellarius-learning-{}-{number}", std::process::id());
        let site = Self(std::env::temp_dir().join(name));
        std::fs::create_dir_all(site.0.join("data")).expect("created");
        File::create(told(&site.0)).expect("side channel");
        site
    }
}

/// The side channel.
fn told(root: &Path) -> PathBuf {
    root.join("told")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::MIN)
}

const ACCOUNT: fn() -> DatabaseName = || DatabaseName::Account(account());

async fn open(root: &Path) -> Store {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<PimFamily>()
        .family::<Beta>()
        .family::<SpamFamily>()
        .consumer(LEARNER)
        .consumer(WITNESS)
        .build()
        .expect("registry");
    let keys = test_master_keys(&root.join("credentials")).expect("KEK");
    let clock = Arc::new(SystemClock);
    let store = Store::open(root.join("data"), keys, Arc::new(registry), clock).await;
    store.expect("opened")
}

/// What the User says of a message: its label, or that it is no example.
type Word = (u64, Option<Label>);

fn text_of((message, label): Word) -> String {
    let label = match label {
        Some(Label::Spam) => "spam",
        Some(Label::Wanted) => "wanted",
        None => "forget",
    };
    format!("{message} {label}")
}

/// The word an entry of the op log is, when it is one.
fn word_of(entry: &LoggedOp) -> Option<Word> {
    let BetaOp::KeepNote(note) = entry.decode::<Beta>()?.expect("of this build") else {
        return None;
    };
    let (message, label) = note.text.split_once(' ').expect("two words");
    let label = match label {
        "spam" => Some(Label::Spam),
        "wanted" => Some(Label::Wanted),
        "forget" => None,
        other => panic!("{other}"),
    };
    Some((message.parse().expect("a number"), label))
}

/// A message has the same words whenever it is learned, some of them of others too.
fn tokens_of(store: &Store, message: u64) -> Tokens {
    let bits: String = (0..6)
        .map(|bit| format!("bit{bit}is{} ", message >> bit & 1))
        .collect();
    let mail = format!("Subject: number{message}\r\n\r\n{bits}\r\n");
    let read = tabellarius_mime::read(mail.as_bytes());
    let said = Said {
        message: &read,
        bytes: mail.as_bytes(),
        content: &Content::of(&read, mail.as_bytes()),
        facts: &Facts::new(),
        proof: AuthorProof::Undetermined,
    };
    Tokens::of(&said, &sign_with(store), &mut || true).expect("nothing stopped it")
}

fn id_of(message: u64) -> MessageId {
    MessageId::from_allocated(NonZeroU64::new(message).expect("not zero"))
}

fn batch(origin: Origin) -> Batch {
    let now = SystemClock.now_unix_ms();
    Batch::new(Actor::new(Principal::System), origin, now)
}

/// Says so many things, one after the other.
async fn speak(store: &Store, count: u64) {
    let mut rng = Rng(SystemClock.now_unix_ms().cast_unsigned());
    for _ in 0..count {
        let label = match rng.below(5) {
            0 => None,
            1 | 2 => Some(Label::Wanted),
            _ => Some(Label::Spam),
        };
        let text = text_of((1 + rng.below(MESSAGES), label));
        let mut batch = batch(Origin::User);
        batch.push::<Beta>(BetaOp::KeepNote(Note { text }));
        store.submit(ACCOUNT(), batch).await.expect("said");
    }
}

/// Learns what is said, for good.
async fn learn(store: &Store, is_held: bool, mut tell: impl FnMut(u64)) {
    loop {
        let read = store.consumer_entries(LEARNER.id, ACCOUNT(), ACCOUNT(), READ_AT_ONCE);
        let mut entries = read.await.expect("read");
        // A batch learns or forgets: what comes after the first change of the two is
        // left for the next.
        let is_forgetting = |entry: &LoggedOp| word_of(entry).map(|(_, label)| label.is_none());
        let first = entries.iter().find_map(is_forgetting);
        let other = entries
            .iter()
            .position(|entry| is_forgetting(entry).is_some_and(|it| Some(it) != first));
        entries.truncate(other.unwrap_or(entries.len()));
        let Some(last) = entries.last() else {
            tokio::task::yield_now().await;
            continue;
        };
        let words: Vec<_> = entries
            .iter()
            .filter_map(|entry| word_of(entry).map(|(message, label)| (entry.seq, message, label)))
            .collect();
        let training = if first == Some(true) {
            let messages = words.iter().map(|&(_, message, _)| id_of(message));
            untrain(store, account(), messages.collect()).await
        } else {
            let examples = words.iter().filter_map(|&(seq, message, label)| {
                let at = seq.get().cast_signed();
                let tokens = tokens_of(store, message);
                label.map(|label| Example::new(id_of(message), label, Source::User, at, &tokens))
            });
            train(
                store,
                account(),
                examples.collect(),
                last.seq.get().cast_signed(),
            )
            .await
        };
        let training = training.expect("planned");
        let is_stopping = is_held && !training.is_empty();
        let mut batch = batch(Origin::System);
        training.add_to(&mut batch);
        batch.advance_watermark(LEARNER.id, ACCOUNT(), last.seq);
        if is_stopping {
            store
                .arm_pause(PausePoint::AccountWriterCommit)
                .expect("armed");
        }
        let submitted = store.submit(ACCOUNT(), batch);
        if is_stopping {
            let stopped = || store.wait_paused(PausePoint::AccountWriterCommit, Duration::ZERO);
            let stops = async {
                while !stopped().expect("open") {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                println!("{HELD}");
                std::future::pending::<()>().await;
            };
            tokio::select! {
                biased;
                learned = submitted => panic!("it did not stop: {:?}", learned.err()),
                () = stops => unreachable!("it waits for the kill"),
            }
        }
        submitted.await.expect("learned");
        tell(last.seq.get());
    }
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let is_held = std::env::var_os(CHILD_HELD).is_some();
    let told = OpenOptions::new().append(true).open(told(&root));
    let mut told = told.expect("side channel");
    runtime().block_on(async {
        let store = open(&root).await;
        println!("{READY}");
        let tell = |seq: u64| {
            told.write_all(format!("{seq}\n").as_bytes())
                .expect("written");
            told.sync_data().expect("synced");
        };
        if is_held {
            // One after the other, so that what stops is the training.
            speak(&store, MESSAGES).await;
            learn(&store, is_held, tell).await;
        } else {
            tokio::join!(speak(&store, u64::MAX), learn(&store, is_held, tell));
        }
    });
}

/// What a kill comes after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    /// The start of the process.
    Start,
    /// The moment its store is open.
    Ready,
    /// The moment its training stopped.
    Held,
}

/// Starts a child on the files under `root` and kills it so long after `from`.
fn run_and_kill(root: &Path, from: From, after: Duration) {
    let awaited = if from == From::Held { HELD } else { READY };
    let mut child = Command::new(std::env::current_exe().expect("this executable"))
        .args(["--exact", "child_process", "--nocapture"])
        .env(CHILD, root)
        .envs((from == From::Held).then_some((CHILD_HELD, "1")))
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let output = BufReader::new(child.stdout.take().expect("piped"));
    let (send, ready) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in output.lines().map_while(Result::ok) {
            // The harness prints the name of the test on the same line.
            if line.contains(awaited) {
                let _ = send.send(());
            }
        }
    });
    let started = from == From::Start || ready.recv_timeout(START_WAIT).is_ok();
    std::thread::sleep(after);
    child.kill().expect("killed");
    let status = child.wait().expect("waited");
    reader.join().expect("read to its end");
    assert!(started, "the child never said \"{awaited}\": {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
}

/// What the tables of the account say.
#[derive(Debug, PartialEq, Eq)]
struct Tables {
    /// Each example with its label.
    examples: BTreeMap<u64, Label>,
    /// Each token with how many examples of spam and of wanted mail have it.
    counts: BTreeMap<u64, (i64, i64)>,
}

async fn tables(store: &Store) -> Tables {
    let read = store.read(ACCOUNT(), |of| {
        let verdict: String =
            of.query_row("SELECT * FROM pragma_integrity_check", [], |row| row.get(0))?;
        assert_eq!(verdict, "ok");
        let mut examples = of.prepare("SELECT message_id, label = 'spam' FROM spam_examples")?;
        let examples = examples.query_map([], |row| {
            let label = if row.get(1)? {
                Label::Spam
            } else {
                Label::Wanted
            };
            Ok((row.get::<_, i64>(0)?.cast_unsigned(), label))
        })?;
        let mut counts = of.prepare("SELECT token, spam, wanted FROM spam_tokens")?;
        let counts = counts.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?.cast_unsigned(),
                (row.get(1)?, row.get(2)?),
            ))
        })?;
        Ok(Tables {
            examples: examples.collect::<Result<_, _>>()?,
            counts: counts.collect::<Result<_, _>>()?,
        })
    });
    read.await.expect("read")
}

/// What a kill left.
struct Left {
    /// Whether something was learned since the kill before.
    has_learned: bool,
    /// Whether something was said and not learned.
    is_behind: bool,
}

/// Checks the files under `root` after a kill; `known` is the watermark after the
/// one before. Has the counts wait for their builder when `is_older`.
async fn check(root: &Path, known: &mut u64, is_older: bool) -> Left {
    let store = open(root).await;
    let watermark = store.watermark(LEARNER.id, ACCOUNT(), ACCOUNT()).await;
    let watermark = watermark.expect("read").map_or(0, |seq| seq.get());
    let told = std::fs::read_to_string(told(root)).expect("side channel");
    let told = told.lines().map(|line| line.parse().expect("a position"));
    let told: BTreeSet<u64> = told.collect();
    assert!(told.last().is_none_or(|&told| told <= watermark), "lost");
    assert!(*known <= watermark, "it went back");

    let said = store.consumer_entries(WITNESS.id, ACCOUNT(), ACCOUNT(), usize::MAX);
    let said = said.await.expect("read");
    let words = said
        .iter()
        .filter_map(|entry| Some((entry.seq.get(), word_of(entry)?)));
    let (mut learned, mut is_behind) = (BTreeMap::new(), false);
    for (seq, (message, label)) in words {
        if seq > watermark {
            is_behind = true;
        } else if let Some(label) = label {
            learned.insert(message, label);
        } else {
            learned.remove(&message);
        }
    }
    let mut counts: BTreeMap<u64, (i64, i64)> = BTreeMap::new();
    for (&message, label) in &learned {
        for token in tokens_of(&store, message).numbers() {
            let count = counts.entry(token).or_default();
            match label {
                Label::Spam => count.0 += 1,
                Label::Wanted => count.1 += 1,
            }
        }
    }
    let expected = Tables {
        examples: learned,
        counts,
    };
    build_counts(&store, account()).await.expect("built");
    assert_eq!(tables(&store).await, expected, "watermark {watermark}");
    if is_older {
        let sql = "INSERT INTO store_derived_builds (derived_table, builder, builder_version)
                       VALUES ('spam_tokens', 'spam-tokens', 1);
                   DELETE FROM spam_tokens;
                   INSERT INTO spam_tokens VALUES (77, 7, 7, 0);";
        store.tamper(ACCOUNT(), sql).await.expect("run");
    }
    store.close().await.expect("closed");
    let has_learned = *known < watermark;
    *known = watermark;
    Left {
        has_learned,
        is_behind,
    }
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn what_an_account_learned_survives_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("learning: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let kills = kills.max(HELD_KILL + 1);
    let (mut kill, mut learning, mut behind) = (0, 0, 0);
    while kill < kills {
        let site = Site::new(kill);
        runtime.block_on(async {
            let store = open(&site.0).await;
            create_test_account(&store, account())
                .await
                .expect("created");
            store.close().await.expect("closed");
        });
        let mut known = 0;
        let until = kills.min(kill + KILLS_PER_SITE);
        while kill < until {
            let (from, within) = match rng.below(EARLY_EVERY) {
                _ if kill == HELD_KILL => (From::Held, LEARNING_WITHIN_MS),
                0 => (From::Start, EARLY_WITHIN_MS),
                _ => (From::Ready, LEARNING_WITHIN_MS),
            };
            let after = Duration::from_millis(rng.below(within));
            println!("kill {kill}: {after:?} after {from:?}");
            run_and_kill(&site.0, from, after);
            let is_older = kill % 2 == 0;
            let left = runtime.block_on(check(&site.0, &mut known, is_older));
            assert!(from != From::Held || left.is_behind, "nothing was held");
            learning += u64::from(left.has_learned);
            behind += u64::from(left.is_behind);
            kill += 1;
        }
    }
    println!("learning: {kill} kills, {learning} after a training, {behind} with more to learn");
    assert!(learning > 0 && behind > 0, "no kill landed in the learning");
}

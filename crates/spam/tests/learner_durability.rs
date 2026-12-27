//! The learner while its server is killed at any moment, between its commits to the
//! two stores included (NFR-11). The loop is `#[ignore]`: it runs in the nightly tier
//! (`sh scripts/check.sh kills`).
//!
//! The loop starts this test binary as a child process, [`child_process`]. One task of
//! it moves messages into Junk and out of it, as a User does; the learner of the
//! server learns meanwhile, an op at a time or many. After each kill the parent has
//! the learner go on to the end, and checks that the examples, the votes, the texts on
//! the list and the figures of the filter are those of where each message was put last.
//! It counts the kills between the two commits and asks for none: `learning.rs` has that
//! case for certain (`only_the_half_that_is_missing_is_done_again`).

#![forbid(unsafe_code)]

#[path = "support/learning.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use support::{AT, Judged, Rng, Site, account, id};
use tabellarius_spam::learning::SPAM_LEARNER;
use tabellarius_spam::metric::{Mistakes, WeekFigures, figures};
use tabellarius_spam::{TextHash, listed_texts};
use tabellarius_store::{DatabaseName, MailboxOp};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::SPAM_TEXT_HASH_BYTES;
use tabellarius_types::week::Week;
use tabellarius_types::{Clock, SystemClock};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_LEARNER_DURABILITY_CHILD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";
const READY: &str = "learner child ready";
/// How long a child may take to start.
const START_WAIT: Duration = Duration::from_secs(60);
const LEARNING_WITHIN_MS: u64 = 400;
/// So few that the User changes their mind.
const MESSAGES: u64 = 20;

const USER: fn() -> AccountId = || account(1);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Moves one message after the other, for good.
async fn speak(site: &Site) {
    let mut rng = Rng(SystemClock.now_unix_ms().cast_unsigned());
    let inbox = site.mailbox(USER(), "inbox").await;
    let junk = site.mailbox(USER(), "junk").await;
    loop {
        let (from, to) = rng.one_of(&[(inbox, junk), (junk, inbox)]);
        let members = site.store().memberships(USER(), from, 1..=u32::MAX).await;
        let uids: Vec<_> = members
            .expect("read")
            .iter()
            .map(|member| member.uid)
            .collect();
        if !uids.is_empty() {
            let op = MailboxOp::move_messages(from, to, vec![rng.one_of(&uids)]);
            site.act(USER(), op).await;
        }
        // Now and then the learner has read everything.
        if rng.below(10) == 0 {
            tokio::time::sleep(Duration::from_millis(rng.below(40))).await;
        }
    }
}

async fn learn(site: &Site) {
    let learner = site.learner();
    loop {
        if !learner.step(USER(), false).await.expect("learned") {
            learner.list_voted_texts().await.expect("listed");
            tokio::task::yield_now().await;
        }
    }
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    runtime().block_on(async {
        let site = Site::at(root).await;
        println!("{READY}");
        tokio::join!(speak(&site), learn(&site));
    });
}

/// Starts a child on the files under `root` and kills it so long after it is ready.
fn run_and_kill(root: &Path, after: Duration) {
    let mut child = Command::new(std::env::current_exe().expect("this executable"))
        .args(["--exact", "child_process", "--nocapture"])
        .env(CHILD, root)
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let output = BufReader::new(child.stdout.take().expect("piped"));
    let (send, ready) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in output.lines().map_while(Result::ok) {
            // The harness prints the name of the test on the same line.
            if line.contains(READY) {
                let _ = send.send(());
            }
        }
    });
    let started = ready.recv_timeout(START_WAIT).is_ok();
    std::thread::sleep(after);
    child.kill().expect("killed");
    let status = child.wait().expect("waited");
    reader.join().expect("read to its end");
    assert!(started, "the child never said \"{READY}\": {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
}

/// The last word on each message, by where it is: only a move gives a message of the
/// Inbox another UID than the one it came with.
async fn said(site: &Site) -> BTreeMap<u64, String> {
    let mut said = BTreeMap::new();
    for (name, label) in [("inbox", "wanted"), ("junk", "spam")] {
        let mailbox = site.mailbox(USER(), name).await;
        let members = site
            .store()
            .memberships(USER(), mailbox, 1..=u32::MAX)
            .await;
        for member in members.expect("read") {
            if name == "junk" || u64::from(member.uid) > MESSAGES {
                said.insert(id(member.message), label.to_owned());
            }
        }
    }
    said
}

/// Whether the learner was further in one store than in the other.
async fn is_between(site: &Site) -> bool {
    let of = async |target| {
        let from = DatabaseName::Account(USER());
        let watermark = site.store().watermark(SPAM_LEARNER.id, from, target).await;
        watermark.expect("read")
    };
    of(DatabaseName::Account(USER())).await != of(DatabaseName::Global).await
}

/// The text of a message, which three others have as well.
fn text_of(number: u64) -> TextHash {
    let bytes = [0x00, 0x55, 0xaa, 0xff, 0x1b];
    let byte = bytes[usize::try_from(number / 4).expect("small")];
    TextHash::try_from(vec![byte; SPAM_TEXT_HASH_BYTES]).expect("a hash")
}

/// The texts that came from two domains at least, all of them called spam.
fn to_be_listed(said: &BTreeMap<u64, String>, sent: &BTreeMap<u64, u64>) -> BTreeSet<TextHash> {
    let mut texts: BTreeMap<TextHash, Vec<(u64, &str)>> = BTreeMap::new();
    for (message, label) in said {
        let number = sent[message];
        let of = texts.entry(text_of(number)).or_default();
        of.push((number % 3, label));
    }
    let listed = texts.into_iter().filter(|(_, said)| {
        let domains: BTreeSet<_> = said.iter().map(|(domain, _)| domain).collect();
        domains.len() > 1 && said.iter().all(|(_, label)| *label == "spam")
    });
    listed.map(|(text, _)| text).collect()
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn what_was_moved_is_learned_whatever_kills_there_are() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("learner: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let (mut site, sent) = runtime.block_on(async {
        let site = Site::open("kills", 1).await;
        let mut sent = BTreeMap::new();
        for number in 0..MESSAGES {
            let from = format!("sender@example{}.net", number % 3);
            let words = format!("offer number{number} of the week");
            let judged = Judged::inbox().text(text_of(number));
            let message = site.deliver(USER(), &from, &words, Some(&judged)).await;
            sent.insert(id(message), number);
        }
        (site, sent)
    });
    let (mut between, mut listed) = (0, 0);
    for kill in 1..=kills {
        runtime.block_on(site.stop());
        let after = Duration::from_millis(rng.below(LEARNING_WITHIN_MS));
        run_and_kill(&site.root, after);
        runtime.block_on(async {
            site.start().await;
            between += u64::from(is_between(&site).await);
            site.learn().await;
            let said = said(&site).await;
            assert_eq!(site.labels(USER()).await, said, "kill {kill}");
            site.check_counts(USER()).await;
            let votes = site.votes().await.into_iter();
            let votes: BTreeSet<_> = votes
                .map(|(_, message, kind, label, _)| (message, kind, label))
                .collect();
            let texts = listed_texts(site.store()).await.expect("read").into_iter();
            let texts: BTreeSet<_> = texts.map(|text| text.hash).collect();
            assert_eq!(texts, to_be_listed(&said, &sent), "kill {kill}");
            listed += texts.len();
            let weeks = Week::of(0)..=Week::of(AT);
            let figures = figures(site.store(), USER(), weeks).await.expect("read");
            let missed = said.values().filter(|label| *label == "spam").count();
            let counted = WeekFigures {
                inbox: MESSAGES,
                junk: 0,
                mistakes: Mistakes {
                    missed_spam: missed as u64,
                    ..Mistakes::default()
                },
            };
            let expected = BTreeMap::from([(Week::of(AT), counted)]);
            assert_eq!(figures.weeks, expected, "kill {kill}");
            let expected = said.into_iter().flat_map(|(message, label)| {
                ["address", "domain", "text"].map(|kind| (message, kind.to_owned(), label.clone()))
            });
            assert_eq!(votes, expected.collect(), "kill {kill}");
        });
    }
    println!(
        "learner: {kills} kills, {between} of them between the two stores, {listed} texts were \
         on the list after them"
    );
}

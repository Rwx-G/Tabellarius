//! Mail for one account and for several, received by a server that is killed
//! at any moment (NFR-11). The loop is `#[ignore]`: it runs in the nightly
//! tier (`sh scripts/check.sh kills`).
//!
//! The loop starts this test binary as a child process, [`child_process`],
//! that receives several messages at once and fans them out. It appends the
//! number of each message to a side channel outside the data directory before
//! it asks for it to be received, and again once it may be acknowledged, both
//! fsynced: whatever it says there, it says before the commit that makes it
//! true, or after the one that made it so. The number is in the time the
//! message is said to be received at, which each copy keeps, and it alone
//! says to which accounts the message goes. The child is killed with SIGKILL.
//!
//! After some of the kills the parent goes on as the next start of a server
//! does, until no flow is open, and checks that every message acknowledged is
//! once in each of its accounts, that each other one is once in all of them or
//! in none, that no copy is anywhere else or cut short, that all the copies of a
//! message are in the Inbox or all in Junk, as the filter said before it was
//! recorded, and that no record or body is left. After the others it checks only that no account has a message
//! twice, and the next child starts on what the kill left: it goes on with the
//! flows while it receives, and is killed in its turn.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Write};
use std::num::NonZeroU64;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use tabellarius_delivery::{Destination, FanOut, Receipt, ReceivedMail, Reception};
use tabellarius_directory::Directory;
use tabellarius_search::{IndexError, SearchFamily};
use tabellarius_spam::Refusals;
use tabellarius_store::{DatabaseName, DerivedTx, Store, WhichMessage};
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::{Clock, SystemClock};

#[path = "../../types/tests/support/cut_line.rs"]
mod cut_line;
#[path = "support/filter.rs"]
mod filter;
mod support;

use cut_line::drop_cut_line;
use filter::{goes_to_junk, sorting};
use support::{Rng, add_account, envelope, start};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_FAN_OUT_DURABILITY_CHILD";
/// Set for a child whose kill is placed.
const CHILD_HELD: &str = "TABELLARIUS_FAN_OUT_DURABILITY_HELD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "fan-out child ready";
/// Printed by a child once a message is where its kill is placed.
const HELD: &str = "fan-out child held";
/// How long a child may take to start, and the flows to end.
const WAIT: Duration = Duration::from_secs(120);
/// The time between two passes of the fan-out.
const INTERVAL: Duration = Duration::from_millis(50);

/// A kill lands within this time of the first message.
const RECEIVING_WITHIN_MS: usize = 400;
/// The kills of one data directory. The next starts with none, so that the
/// checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// The kills in a row, at most, after which the flows are not run to their
/// end, so that the flows left do not grow with the loop either.
const KILLS_IN_A_ROW: u32 = 3;
/// The kill that is placed between two copies of a message: nothing can be
/// written to the last account of its child ([`hold_writes`]). The one after
/// it lands in a run that goes on with the flows left, so none is checked in
/// between. Nearly each of the others lands in both too, but how fast the
/// machine is moves that.
const HELD_KILL: u64 = 0;
const KILLS_AT_LEAST: u64 = HELD_KILL + 2;
const _: () = assert!(KILLS_PER_SITE >= KILLS_AT_LEAST);

/// When message 0 is said to be received; each other one is as many
/// milliseconds later as its number.
const FIRST_RECEIVED_AT: i64 = 1_796_515_200_000;

/// The messages a child receives at once.
const AT_ONCE: usize = 4;
const ACCOUNTS: usize = 5;
const LONGEST: usize = 100_000;

/// The files of one data directory and its side channel, removed on drop.
struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Site {
    fn new(number: u64) -> Self {
        let name = format!("tabellarius-fan-outs-{}-{number}", std::process::id());
        let site = Self(std::env::temp_dir().join(name));
        std::fs::create_dir_all(&site.0).expect("created");
        File::create(side_channel(&site.0)).expect("side channel");
        site
    }
}

fn side_channel(root: &Path) -> PathBuf {
    root.join("side-channel")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// The accounts message `number` goes to, by their index: one of them now and
/// then, or several.
fn accounts_of(number: u64) -> BTreeSet<usize> {
    let mut rng = Rng(number);
    let mut accounts: BTreeSet<usize> = (0..ACCOUNTS).filter(|_| rng.below(2) == 0).collect();
    accounts.insert(rng.below(ACCOUNTS));
    accounts
}

fn message_id(number: u64) -> String {
    format!("{number}@example.org")
}

/// The bytes of message `number`.
fn text_of(number: u64) -> Vec<u8> {
    let mut text = format!("Message-ID: <{}>\r\n\r\n", message_id(number)).into_bytes();
    let mut rng = Rng(!number);
    // Small ones mostly, so that a kill lands in every step.
    let length = rng.below(LONGEST) >> rng.below(12);
    text.extend(rng.text(length));
    text
}

fn mail(
    number: u64,
    accounts: &[AccountId],
) -> ReceivedMail<impl Fn() -> Cursor<Vec<u8>> + Send + 'static> {
    let text = text_of(number);
    let destinations = accounts_of(number).into_iter().map(|index| Destination {
        accounts: vec![accounts[index]],
        tag: None,
    });
    ReceivedMail {
        envelope: envelope(text.len()),
        destinations: destinations.collect(),
        received_at_unix_ms: FIRST_RECEIVED_AT + number.cast_signed(),
        text: move || Cursor::new(text.clone()),
        session: None,
        refusals: Refusals::Made,
        may_be_stored: Box::new(|| true),
    }
}

/// A server on the files under `root`.
struct Server {
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Arc<Reception>,
    accounts: Vec<AccountId>,
}

impl Server {
    async fn start(root: &Path) -> Self {
        let clock = Arc::new(SystemClock);
        let (store, directory) = start(root, clock.clone()).await;
        let known = directory.snapshot().accounts().len();
        for number in known..ACCOUNTS {
            let local_part = format!("user{number:02}");
            add_account(&store, &directory, clock.now_unix_ms(), &local_part).await;
        }
        let mut accounts: Vec<_> = directory.snapshot().accounts().keys().copied().collect();
        accounts.sort_unstable();
        let directory = Arc::new(directory);
        let delivery = Arc::new(sorting(clock.clone()));
        let reception = Reception::new(clock, delivery, Arc::clone(&directory));
        Self {
            store,
            directory,
            reception: Arc::new(reception),
            accounts,
        }
    }

    /// The messages of each account, by its index, under their numbers.
    async fn copies(&self) -> Vec<BTreeMap<u64, MessageId>> {
        let mut all = Vec::new();
        for &account in &self.accounts {
            let rows: Vec<(i64, i64)> = self
                .store
                .read(DatabaseName::Account(account), |connection| {
                    connection
                        .prepare("SELECT received_at, id FROM messages")?
                        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                        .collect()
                })
                .await
                .expect("read");
            let mut copies = BTreeMap::new();
            for (received_at, id) in rows {
                let number = (received_at - FIRST_RECEIVED_AT).cast_unsigned();
                let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
                let other = copies.insert(number, MessageId::from_allocated(id));
                assert!(other.is_none(), "message {number} is twice in an account");
            }
            all.push(copies);
        }
        all
    }

    async fn open_flows(&self) -> usize {
        let page = self.store.owned_flows::<FanOut>(None).await;
        page.expect("read").flows.len()
    }

    /// Runs the flows until none is open.
    async fn run_to_the_end(&self) {
        let alerts = RecordingAlerts::default();
        let done = async {
            while self.open_flows().await > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = self.reception.run(&self.store, &alerts, INTERVAL) => unreachable!("it never ends"),
            ended = tokio::time::timeout(WAIT, done) => ended.expect("every flow ends"),
        }
        assert_eq!(alerts.raised(), []);
    }

    async fn stop(self) {
        self.reception.finish().await;
        self.directory.finish().await;
        let store = Arc::into_inner(self.store).expect("nothing holds the store");
        store.close().await.expect("closed");
    }
}

/// Begins a transaction in `account` that never ends, and returns once every
/// other one waits for it.
async fn hold_writes(store: &Arc<Store>, account: AccountId) {
    let (begun, has_begun) = tokio::sync::oneshot::channel();
    let store = Arc::clone(store);
    tokio::spawn(async move {
        let name = DatabaseName::Account(account);
        let hold = move |_: &DerivedTx<'_>| -> Result<(), IndexError> {
            let _ = begun.send(());
            loop {
                std::thread::park();
            }
        };
        let held = store.tend_derived::<SearchFamily, _>(name, "search_words", hold);
        held.await.expect("it never ends");
    });
    has_begun.await.expect("begun");
}

/// Whether a message for the last account has a copy in another one. The last
/// account has none while its writes are held.
fn is_held(copies: &[BTreeMap<u64, MessageId>]) -> bool {
    let (last, others) = copies.split_last().expect("some accounts");
    let mut numbers = others.iter().flat_map(BTreeMap::keys);
    numbers.any(|number| accounts_of(*number).contains(&others.len()) && !last.contains_key(number))
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let next = asked(&root).keys().next_back().map_or(0, |last| last + 1);
    let next = Arc::new(AtomicU64::new(next));
    let side_channel = OpenOptions::new()
        .append(true)
        .open(side_channel(&root))
        .expect("side channel");
    let side_channel = Arc::new(Mutex::new(side_channel));
    let say = move |line: String| {
        let mut side_channel = side_channel.lock().expect("no writer panicked");
        side_channel
            .write_all(format!("{line}\n").as_bytes())
            .expect("written");
        side_channel.sync_data().expect("synced");
    };
    runtime().block_on(async {
        let server = Arc::new(Server::start(&root).await);
        if std::env::var_os(CHILD_HELD).is_some() {
            let last = *server.accounts.last().expect("some accounts");
            hold_writes(&server.store, last).await;
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                while !is_held(&server.copies().await) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                println!("{HELD}");
            });
        }
        println!("{READY}");
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..AT_ONCE {
            let (store, reception) = (Arc::clone(&server.store), Arc::clone(&server.reception));
            let (accounts, next) = (server.accounts.clone(), Arc::clone(&next));
            let say = say.clone();
            tasks.spawn(async move {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    let mail = mail(number, &accounts);
                    say(format!("asked {number}"));
                    let receipt = reception.receive(&store, mail).await.expect("received");
                    let is_recorded = matches!(receipt, Receipt::Recorded(_));
                    assert_eq!(is_recorded, accounts_of(number).len() > 1);
                    say(format!("answered {number}"));
                }
            });
        }
        let (store, reception) = (Arc::clone(&server.store), Arc::clone(&server.reception));
        tasks.spawn(async move {
            let alerts = RecordingAlerts::default();
            reception.run(&store, &alerts, INTERVAL).await;
        });
        // None of them ends but by a panic, or by the kill.
        let ended = tasks.join_next().await.expect("tasks");
        ended.expect("a reception or the fan-out failed");
    });
}

/// Starts a child on the files under `root` and kills it so long after it
/// began to receive, or after a message is where a kill is placed.
fn run_and_kill(root: &Path, is_placed: bool, after: Duration) {
    let awaited = if is_placed { HELD } else { READY };
    let mut child = Command::new(std::env::current_exe().expect("this executable"))
        .args(["--exact", "child_process", "--nocapture"])
        .env(CHILD, root)
        .envs(is_placed.then_some((CHILD_HELD, "1")))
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
    let started = ready.recv_timeout(WAIT).is_ok();
    std::thread::sleep(after);
    child.kill().expect("killed");
    let status = child.wait().expect("waited");
    reader.join().expect("read to its end");
    assert!(started, "the child never said \"{awaited}\": {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
    drop_cut_line(&side_channel(root));
}

/// Every message a child asked for, and whether it was answered.
fn asked(root: &Path) -> BTreeMap<u64, bool> {
    let text = std::fs::read_to_string(side_channel(root)).expect("side channel");
    let mut asked = BTreeMap::new();
    for line in text.lines() {
        let (said, number) = line.split_once(' ').expect("two words");
        let number = number.parse().expect("a number");
        match said {
            "asked" => assert_eq!(asked.insert(number, false), None),
            "answered" => assert_eq!(asked.insert(number, true), Some(false)),
            _ => panic!("{line}"),
        }
    }
    asked
}

/// What the loop saw, to tell that its kills landed where they should.
#[derive(Default)]
struct Seen {
    /// The kills of a child that went on with a flow of the one before: it
    /// left the flow open, or completed it.
    resumed: usize,
    /// The flows the kills left open.
    left_open: usize,
    /// The messages a kill left in some of their accounts and not in others.
    halfway: usize,
    /// The copies at the end.
    copies: usize,
    /// The messages that are nowhere.
    lost: usize,
}

impl Seen {
    /// Whether a kill landed between two copies of a message, and one in a run
    /// that went on with the flows of another.
    fn has_all(&self) -> bool {
        self.halfway > 0 && self.resumed > 0
    }
}

/// The accounts that have message `number`, by their index.
fn holders(copies: &[BTreeMap<u64, MessageId>], number: u64) -> BTreeSet<usize> {
    let holders = copies.iter().enumerate();
    let holders = holders.filter(|(_, copies)| copies.contains_key(&number));
    holders.map(|(index, _)| index).collect()
}

/// What the kill left, without running anything. No account has a message
/// twice, whatever is left to do.
async fn look(server: &Server, asked: &BTreeMap<u64, bool>) -> Seen {
    let copies = server.copies().await;
    let is_halfway = |number: &&u64| {
        let holders = holders(&copies, **number);
        !holders.is_empty() && holders != accounts_of(**number)
    };
    Seen {
        left_open: server.open_flows().await,
        halfway: asked.keys().filter(is_halfway).count(),
        ..Seen::default()
    }
}

/// [`look`], and leaves the rest to the next child.
async fn look_only(root: &Path) -> Seen {
    let server = Server::start(root).await;
    let seen = look(&server, &asked(root)).await;
    server.stop().await;
    seen
}

/// Goes on until no flow is open, and checks every message.
async fn check(root: &Path) -> Seen {
    let server = Server::start(root).await;
    let asked = asked(root);
    let mut seen = look(&server, &asked).await;
    server.run_to_the_end().await;
    let copies = server.copies().await;
    for (&number, &is_answered) in &asked {
        let holders = holders(&copies, number);
        if holders.is_empty() {
            assert!(!is_answered, "message {number} was answered and is lost");
            seen.lost += 1;
        } else {
            assert_eq!(holders, accounts_of(number), "message {number}");
        }
    }
    for (index, copies) in copies.iter().enumerate() {
        let account = server.accounts[index];
        for (number, &id) in copies {
            assert!(asked.contains_key(number), "nobody asked for {number}");
            let message = server.store.message(account, id).await;
            let blob = message.expect("read").expect("it is there").blob;
            let (_, body) = server
                .store
                .open_account_blob(account, blob, Vec::new())
                .await
                .expect("every copy has its blob");
            let trace = b"Return-Path: <>\r\nReceived: from mx.example.net\r\n";
            assert!(
                body == [&trace[..], &text_of(*number)].concat(),
                "the bytes of {number}"
            );
            let place = server
                .store
                .judged_messages(account, WhichMessage::Identifier(message_id(*number)));
            let [place] = &place.await.expect("read")[..] else {
                panic!("message {number} is there once");
            };
            let mailbox = if goes_to_junk(&text_of(*number)) {
                "Junk"
            } else {
                "Inbox"
            };
            let mailboxes: Vec<_> = place.places.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(mailboxes, [mailbox], "message {number}");
            assert!(place.verdict.is_some(), "message {number}");
            seen.copies += 1;
        }
    }
    let open = tabellarius_queue::count_open(&server.store).await;
    assert_eq!(open.expect("read"), 0);
    // A kill may leave a body no record names. It goes to the collection,
    // which deletes what it finds twice.
    for _ in 0..2 {
        server
            .store
            .collect_blobs_for_tests(DatabaseName::Queue, Duration::ZERO, Duration::ZERO)
            .await
            .expect("collected");
    }
    let bodies = std::fs::read_dir(root.join("data/queue/blobs"));
    assert_eq!(bodies.map_or(0, Iterator::count), 0);
    server.stop().await;
    seen
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn fanned_out_mail_survives_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("fan-out: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let mut total = Seen::default();
    let mut kill = 0;
    let kills = kills.max(KILLS_AT_LEAST);
    while kill < kills {
        let site = Site::new(kill);
        let mut last = Seen::default();
        // The kills since the flows were last run to their end, and the flows
        // the last of them left.
        let (mut in_a_row, mut left_open) = (0, 0);
        let in_site = KILLS_PER_SITE.min(kills - kill);
        for number in 1..=in_site {
            let after = Duration::from_millis(rng.below(RECEIVING_WITHIN_MS) as u64);
            let is_placed = kill == HELD_KILL;
            // The last one of a directory is always followed by the checks.
            let is_checked = !is_placed
                && (in_a_row == KILLS_IN_A_ROW || number == in_site || rng.below(2) == 0);
            println!("kill {kill}: after {after:?}, placed: {is_placed}, checked: {is_checked}");
            run_and_kill(&site.0, is_placed, after);
            total.resumed += usize::from(left_open > 0);
            if is_checked {
                last = runtime.block_on(check(&site.0));
                (in_a_row, left_open) = (0, 0);
            } else {
                last = runtime.block_on(look_only(&site.0));
                (in_a_row, left_open) = (in_a_row + 1, last.left_open);
            }
            total.left_open += last.left_open;
            total.halfway += last.halfway;
            kill += 1;
        }
        total.copies += last.copies;
        total.lost += last.lost;
    }
    println!(
        "fan-out: {kill} kills, {} in a run that went on with others' flows, {} flows left open, \
         {} messages halfway, {} copies, {} messages cut",
        total.resumed, total.left_open, total.halfway, total.copies, total.lost
    );
    assert!(
        total.has_all(),
        "no kill landed between two copies, or none in a run that went on"
    );
}

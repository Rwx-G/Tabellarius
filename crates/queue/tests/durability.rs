//! Inbound records of a server that is killed at any moment (NFR-11). The
//! loop is `#[ignore]`: it runs in the nightly tier, after the one of
//! `store` (`sh scripts/check.sh kills`), which has the mixed writes.
//!
//! The loop starts this test binary as a child process, [`child_process`],
//! that first ends the records the kill before left open, then runs
//! [`FLOWS`] flows at once: each accepts a message, sets the outcome of one
//! account after the other, in any order, and starts over. A task beside them prunes what
//! closed a moment ago. The child appends what it was told is done to a side
//! channel outside the data directory, fsynced. It is killed with SIGKILL;
//! the parent then opens the store and checks that every record answered is
//! there with its accounts and every outcome answered, that the closed ones
//! wait for none, that the open ones have their whole body and the envelope
//! that came with it, and that the collection leaves the bodies of those and
//! nothing else.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use tabellarius_queue::{
    DropReason, Envelope, Findings, InboundId, InboundMessage, InboundRecord, Outcome, QueueFamily,
    Recipient, RecordState, Target, accept, open_records, prune, read_body, record, set_outcomes,
};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{DatabaseName, KeyringFamily, Registry, SequenceFamily, Store};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::INBOUND_RECORD_RETENTION;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_QUEUE_DURABILITY_CHILD";
/// Set for a child whose kill is placed.
const CHILD_HELD: &str = "TABELLARIUS_QUEUE_DURABILITY_HELD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "queue child ready";
/// Printed by a child each time a message stopped where its kill is placed.
const HELD: &str = "queue child held";
/// How long a child may take to start.
const START_WAIT: Duration = Duration::from_secs(60);

/// The messages a child has under way at once.
const FLOWS: u64 = 4;
/// The most accounts a message leads to.
const TARGETS: u64 = 4;
/// The longest body.
const BODY_BYTES: u64 = 300_000;
/// How long the child leaves a closed record.
const KEPT: Duration = Duration::from_millis(200);
const PRUNE_PAUSE: Duration = Duration::from_millis(20);

/// One child in this many is killed while it starts, most often while it
/// ends what the kill before left open.
const EARLY_EVERY: u64 = 4;
/// The kills land within these times, of the start of the process and of
/// its first message.
const EARLY_WITHIN_MS: u64 = 60;
const RUNNING_WITHIN_MS: u64 = 400;
/// The kills of one data directory: the checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// The kill that is placed in the life of a record: its child stops every
/// message once some of its accounts have their outcome and others wait. The
/// other kills land anywhere, and how fast the machine is moves that.
const HELD_KILL: u64 = 0;

/// A splitmix64 generator: the test needs reproducible draws, not
/// cryptographic ones.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for last in (1..values.len()).rev() {
            let other = self.below(last as u64 + 1);
            values.swap(last, usize::try_from(other).expect("small"));
        }
    }
}

/// The body drawn from `seed`, which it begins with, so that one that is
/// read tells what it must be.
fn body(seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    let words = rng.below(BODY_BYTES / 8);
    let drawn = std::iter::once(seed).chain((0..words).map(|_| rng.next()));
    drawn.flat_map(u64::to_le_bytes).collect()
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

/// What becomes of every copy of `account`: a flow that starts over sets the
/// same.
fn outcome(account: AccountId) -> Outcome {
    match account.allocated().get() % 3 {
        0 => Outcome::Dropped(DropReason::AccountClosed),
        1 => Outcome::Delivered,
        _ => Outcome::Dropped(DropReason::NoSuchAccount),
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
        let name = format!("tabellarius-inbound-{}-{number}", std::process::id());
        let site = Self(std::env::temp_dir().join(name));
        std::fs::create_dir_all(data(&site.0)).expect("created");
        File::create(acknowledgements(&site.0)).expect("side channel");
        site
    }
}

fn data(root: &Path) -> PathBuf {
    root.join("data")
}

fn acknowledgements(root: &Path) -> PathBuf {
    root.join("acknowledgements")
}

/// The files of the bodies.
fn files(root: &Path) -> BTreeSet<String> {
    let entries = std::fs::read_dir(data(root).join("queue/blobs"));
    let names = entries
        .into_iter()
        .flatten()
        .map(|entry| entry.expect("listed").file_name());
    names
        .map(|name| name.into_string().expect("text"))
        .collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

async fn open(root: &Path) -> Store {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<QueueFamily>()
        .build()
        .expect("registry");
    Store::open(
        data(root),
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(SystemClock),
    )
    .await
    .expect("opened")
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

/// The side channel a child writes to.
struct SideChannel(Mutex<File>);

impl SideChannel {
    fn record(&self, line: &str) {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        file.write_all(format!("{line}\n").as_bytes())
            .expect("written");
        file.sync_data().expect("synced");
    }
}

/// Gives every target of a record its outcome, one commit each, in an order
/// drawn from `rng`: a flow cut short does not know which it set. The side
/// channel is told before the commit that closes the record, which is the one
/// of the last of those `waiting`, wherever it comes in that order. When
/// `is_held`, it never gets there: it stops after the first of several.
async fn end(
    store: &Store,
    side_channel: &SideChannel,
    is_held: bool,
    rng: &mut Rng,
    id: InboundId,
    mut targets: Vec<AccountId>,
    mut waiting: BTreeSet<AccountId>,
) {
    rng.shuffle(&mut targets);
    for account in targets {
        if waiting.remove(&account) && waiting.is_empty() {
            side_channel.record(&format!("closing {id}"));
        }
        let outcomes = [(account, outcome(account))];
        let now = SystemClock.now_unix_ms();
        set_outcomes(store, system(), now, id, outcomes)
            .await
            .expect("set");
        side_channel.record(&format!("set {id} {account}"));
        if is_held && !waiting.is_empty() {
            println!("{HELD}");
            std::future::pending::<()>().await;
        }
    }
}

/// The id the message with the body drawn from `seed` was received under.
fn received_id(seed: u64) -> String {
    format!("{seed:x}")
}

/// Accepts a message drawn from `rng` and returns it with its targets.
async fn accept_one(store: &Store, rng: &mut Rng) -> (InboundId, Vec<AccountId>) {
    let seed = rng.next();
    let targets: Vec<AccountId> = (1..=1 + rng.below(TARGETS)).map(account).collect();
    let message = InboundMessage {
        envelope: Envelope {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hello: "mx.example.net".to_owned(),
            client: OriginalClient::default(),
            received_id: received_id(seed),
            received: Vec::new(),
            size: body(seed).len() as u64,
            sender: None,
            smtputf8: false,
            returned: None,
            id: None,
            recipients: vec![Recipient {
                address: "team@example.org".to_owned(),
                notify: None,
                original: None,
            }],
        },
        findings: Findings(vec![7; 100]),
        targets: targets
            .iter()
            .map(|&account| Target { account, tag: None })
            .collect(),
        accepted_at_unix_ms: SystemClock.now_unix_ms(),
        body: || Cursor::new(body(seed)),
    };
    let (id, _) = accept(store, system(), message, |_, batch| {
        store.submit(DatabaseName::Queue, batch)
    })
    .await
    .expect("accepted");
    (id, targets)
}

/// The accounts of a record.
fn accounts(record: &InboundRecord) -> Vec<AccountId> {
    let targets = record.targets.iter();
    targets.map(|target| target.target.account).collect()
}

/// Every open record, with what it holds.
async fn all_open(store: &Store) -> BTreeMap<InboundId, InboundRecord> {
    let (mut open, mut after) = (BTreeMap::new(), None);
    loop {
        let page = open_records(store, after).await.expect("read");
        let Some(last) = page.last() else {
            return open;
        };
        after = Some(last.position);
        for listed in &page {
            let found = record(store, listed.record).await.expect("read");
            open.insert(listed.record, found.expect("it is listed"));
        }
    }
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let file = OpenOptions::new()
        .append(true)
        .open(acknowledgements(&root))
        .expect("side channel");
    let side_channel = Arc::new(SideChannel(Mutex::new(file)));
    let is_held = std::env::var_os(CHILD_HELD).is_some();
    let mut seeds = Rng(SystemClock.now_unix_ms().cast_unsigned() ^ u64::from(std::process::id()));
    runtime().block_on(async {
        let store = Arc::new(open(&root).await);
        for (id, found) in all_open(&store).await {
            let waiting = found
                .targets
                .iter()
                .filter(|target| target.outcome.is_none())
                .map(|target| target.target.account)
                .collect();
            let targets = accounts(&found);
            end(
                &store,
                &side_channel,
                false,
                &mut seeds,
                id,
                targets,
                waiting,
            )
            .await;
        }
        println!("{READY}");
        let mut flows = tokio::task::JoinSet::new();
        for _ in 0..FLOWS {
            let (store, side_channel) = (Arc::clone(&store), Arc::clone(&side_channel));
            let mut rng = Rng(seeds.next());
            flows.spawn(async move {
                loop {
                    let (id, targets) = accept_one(&store, &mut rng).await;
                    let accounts: Vec<String> = targets.iter().map(ToString::to_string).collect();
                    side_channel.record(&format!("accepted {id} {}", accounts.join(",")));
                    let waiting = targets.iter().copied().collect();
                    end(
                        &store,
                        &side_channel,
                        is_held,
                        &mut rng,
                        id,
                        targets,
                        waiting,
                    )
                    .await;
                }
            });
        }
        let pruning = async {
            loop {
                tokio::time::sleep(PRUNE_PAUSE).await;
                let ahead = INBOUND_RECORD_RETENTION - KEPT;
                let ahead = i64::try_from(ahead.as_millis()).expect("small");
                let now = SystemClock.now_unix_ms() + ahead;
                prune(&store, now).await.expect("pruned");
            }
        };
        tokio::select! {
            () = pruning => {}
            // None ends but by a panic, which ends the process.
            ended = flows.join_next() => panic!("a flow ended: {ended:?}"),
        }
    });
}

/// What a kill comes after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    /// The start of the process.
    Start,
    /// Its first message.
    Ready,
    /// The first message that stopped halfway.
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
    drop_cut_line(&acknowledgements(root));
}

/// Drops the end of the last line when the kill cut it: it tells nothing, and
/// the next child writes after it.
fn drop_cut_line(path: &Path) {
    let text = std::fs::read(path).expect("side channel");
    let whole = text.iter().rposition(|&byte| byte == b'\n');
    let file = OpenOptions::new().write(true).open(path).expect("opened");
    file.set_len(whole.map_or(0, |end| end as u64 + 1))
        .expect("cut");
}

#[test]
fn a_line_that_a_kill_cut_is_dropped() {
    let site = Site::new(u64::MAX);
    let path = acknowledgements(&site.0);
    for (text, left) in [
        ("", ""),
        ("closing", ""),
        ("closing a\n", "closing a\n"),
        ("closing a\nset a acc", "closing a\n"),
    ] {
        std::fs::write(&path, text).expect("written");
        drop_cut_line(&path);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), left);
    }
}

/// What the children were told of one record.
#[derive(Debug, Default)]
struct Answered {
    /// The accounts it leads to, once a child knew that it was accepted.
    targets: Option<Vec<AccountId>>,
    /// The accounts whose outcome is set.
    set: BTreeSet<AccountId>,
    /// Whether a child asked for the last outcome that was not set: the
    /// record may be closed, and pruned.
    closing: bool,
}

fn answered(root: &Path) -> BTreeMap<InboundId, Answered> {
    let text = std::fs::read_to_string(acknowledgements(root)).expect("side channel");
    let mut answered: BTreeMap<InboundId, Answered> = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let of = |id: &str| id.parse::<InboundId>().expect("an id");
        match fields[..] {
            ["accepted", id, accounts] => {
                let accounts = accounts.split(',').map(|id| id.parse().expect("an id"));
                answered.entry(of(id)).or_default().targets = Some(accounts.collect());
            }
            ["closing", id] => answered.entry(of(id)).or_default().closing = true,
            ["set", id, account] => {
                let account = account.parse().expect("an id");
                answered.entry(of(id)).or_default().set.insert(account);
            }
            _ => panic!("{line}"),
        }
    }
    answered
}

/// What a kill left.
#[derive(Debug, Default)]
struct Left {
    /// The open records.
    open: u64,
    /// Those of them with an outcome already.
    halfway: u64,
    /// The files no open record names.
    files: u64,
}

/// Checks the files under `root` after a kill.
async fn check(root: &Path) -> Left {
    let store = open(root).await;
    let verdict: String = store
        .read(DatabaseName::Queue, |connection| {
            connection.query_row("SELECT * FROM pragma_integrity_check", [], |row| row.get(0))
        })
        .await
        .expect("read");
    assert_eq!(verdict, "ok");

    let open = all_open(&store).await;
    let mut left = Left::default();
    for (&id, found) in &open {
        let RecordState::Open(envelope) = &found.state else {
            panic!("{id} is listed as open");
        };
        assert!(
            found.targets.iter().any(|target| target.outcome.is_none()),
            "{id} waits for nothing"
        );
        let (_, read) = read_body(&store, id, Vec::new()).await.expect("whole");
        let seed = u64::from_le_bytes(*read.first_chunk().expect("a seed"));
        assert!(read == body(seed), "{id}: other bytes");
        assert_eq!(envelope.received_id, received_id(seed), "{id}");
        left.open += 1;
        left.halfway += u64::from(found.targets.iter().any(|target| target.outcome.is_some()));
    }
    for (id, told) in answered(root) {
        let Some(found) = record(&store, id).await.expect("read") else {
            assert!(told.closing, "{id} was answered and is lost: {told:?}");
            continue;
        };
        let is_open = matches!(found.state, RecordState::Open(_));
        assert_eq!(open.contains_key(&id), is_open);
        if let Some(targets) = &told.targets {
            assert_eq!(accounts(&found), *targets, "{id}");
        }
        for target in &found.targets {
            let account = target.target.account;
            let expected = Some(outcome(account));
            assert!(
                target.outcome == expected
                    || target.outcome.is_none() && is_open && !told.set.contains(&account),
                "{id}: {target:?}"
            );
        }
    }

    let named: BTreeSet<String> = open.keys().map(ToString::to_string).collect();
    let present = files(root);
    assert!(present.is_superset(&named), "a body is missing");
    left.files = (present.len() - named.len()) as u64;
    for _ in 0..2 {
        store
            .collect_blobs_for_tests(DatabaseName::Queue, Duration::ZERO, Duration::ZERO)
            .await
            .expect("collected");
    }
    assert_eq!(files(root), named, "the collection leaves these alone");
    store.close().await.expect("closed");
    left
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn inbound_records_survive_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("inbound records: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let (mut total, mut records) = (Left::default(), 0);
    let mut kill = 0;
    let kills = kills.max(HELD_KILL + 1);
    while kill < kills {
        let site = Site::new(kill);
        let until = kills.min(kill + KILLS_PER_SITE);
        while kill < until {
            let (from, within) = match rng.below(EARLY_EVERY) {
                _ if kill == HELD_KILL => (From::Held, RUNNING_WITHIN_MS),
                0 => (From::Start, EARLY_WITHIN_MS),
                _ => (From::Ready, RUNNING_WITHIN_MS),
            };
            let after = Duration::from_millis(rng.below(within));
            println!("kill {kill}: {after:?} after {from:?}");
            run_and_kill(&site.0, from, after);
            let left = runtime.block_on(check(&site.0));
            total.open += left.open;
            total.halfway += left.halfway;
            total.files += left.files;
            kill += 1;
        }
        records += answered(&site.0).len();
    }
    println!("inbound records: {kill} kills, {records} records, left behind: {total:?}");
    assert!(
        total.open > 0 && total.halfway > 0,
        "no kill landed in the life of a record, or none between two outcomes"
    );
}

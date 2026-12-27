//! Accounts created by a server that is killed at any moment (NFR-11). The
//! loop is `#[ignore]`: it runs in the nightly tier, after the one of
//! `store` (`sh scripts/check.sh kills`), which has the mixed writes.
//!
//! The loop starts this test binary as a child process, [`child_process`],
//! that creates accounts one after the other. Before each it appends the
//! address to a side channel outside the data directory, and the id once it
//! is told that the account exists, both fsynced. The child is killed with
//! SIGKILL, most often while it creates, one time in [`EARLY_EVERY`] while
//! it starts; the parent then starts the directory and checks that every
//! account answered is there, that each account has one store with its
//! Mailboxes and one entry about its creation, and that the Mailboxes are
//! the same after every later kill.

#![forbid(unsafe_code)]

#[path = "../../types/tests/support/cut_line.rs"]
mod cut_line;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::future::poll_fn;
use std::io::{BufRead, BufReader, Write};
use std::num::NonZeroU64;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use cut_line::drop_cut_line;
use tabellarius_audit::{AuditFamily, Verification};
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    DatabaseName, IntentRegistry, KeyringFamily, MailboxFamily, MailboxRole, Registry,
    SequenceFamily, Store,
};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::{Clock, SystemClock};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_DIRECTORY_DURABILITY_CHILD";
/// Set for a child whose kill is placed.
const CHILD_HELD: &str = "TABELLARIUS_DIRECTORY_DURABILITY_HELD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "directory child ready";
/// Printed by a child that stopped where its kill is placed.
const HELD: &str = "directory child held";
/// How long a child may take to start.
const START_WAIT: Duration = Duration::from_secs(60);

/// One child in this many is killed while it starts, most often while it
/// completes what the kill before left open.
const EARLY_EVERY: u64 = 4;
/// The kills land within these times, of the start of the process and of
/// its first account.
const EARLY_WITHIN_MS: u64 = 60;
const CREATING_WITHIN_MS: u64 = 250;
/// The kills of one data directory. The next starts with none, so that the
/// first start is killed too and the checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// The kill that is placed between an account and its store ([`held_child`]).
/// The others land anywhere, about every second one there too, but how fast the
/// machine is moves that.
const HELD_KILL: u64 = 0;

const DOMAIN: &str = "example.org";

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
        let name = format!("tabellarius-accounts-{}-{number}", std::process::id());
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

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Starts what a server starts of them on the files under `root`.
async fn start(root: &Path) -> (Arc<Store>, Directory) {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(CreateAccountStore)
        .build()
        .expect("handlers");
    let store = Store::open_with_intents(
        data(root),
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(intents),
        Arc::new(SystemClock),
    )
    .await
    .expect("opened");
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let directory = Directory::load(server, Vec::new(), &store)
        .await
        .expect("loaded");
    (Arc::new(store), directory)
}

/// Polls `future` to its end while no task of the runtime has a turn: a read
/// of the store needs none.
fn alone<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Creates an account, and stops for good once it is there and its creation is
/// not over. The runtime has this one thread, so nothing goes on while it is
/// looked at, nor after it stopped.
async fn held_child(store: &Arc<Store>, created: impl Future) {
    let mut created = pin!(created);
    loop {
        let polled = poll_fn(|context| Poll::Ready(created.as_mut().poll(context)));
        assert!(polled.await.is_pending(), "it was created in one step");
        if alone(store.open_intents()).expect("read") > 0 {
            println!("{HELD}");
            loop {
                std::thread::park();
            }
        }
        tokio::task::yield_now().await;
    }
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let mut side_channel = OpenOptions::new()
        .append(true)
        .open(acknowledgements(&root))
        .expect("side channel");
    let mut record = move |line: String| {
        side_channel
            .write_all(format!("{line}\n").as_bytes())
            .expect("written");
        side_channel.sync_data().expect("synced");
    };
    let is_held = std::env::var_os(CHILD_HELD).is_some();
    let runtime = if is_held {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    } else {
        runtime()
    };
    runtime.block_on(async {
        let (store, directory) = start(&root).await;
        let actor = || Actor::new(Principal::System);
        let now = || SystemClock.now_unix_ms();
        let domain = DomainName::parse(DOMAIN).expect("a name");
        if directory.snapshot().domains().is_empty() {
            directory
                .create_domain(&store, actor(), now(), domain.clone(), None)
                .await
                .expect("added");
        }
        println!("{READY}");
        for number in directory.snapshot().accounts().len().. {
            // Two accounts of one number would be two processes.
            let local_part = format!("user{number}-{}", std::process::id());
            record(format!("asked {local_part}"));
            let address = Address::new(&local_part, domain.clone()).expect("an address");
            let created = directory.create_account(&store, actor(), now(), address, |_, _| Ok(()));
            if is_held {
                held_child(&store, created).await;
                unreachable!("it stopped");
            }
            let created = created.await.expect("created");
            assert!(created.store_ready, "nothing keeps it from its store");
            record(format!("created {local_part} {}", created.id));
        }
    });
}

/// What a kill comes after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    /// The start of the process.
    Start,
    /// Its first account.
    Ready,
    /// The moment it stopped between an account and its store.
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

/// Every address a child asked for, with the id it was answered.
fn asked(root: &Path) -> BTreeMap<String, Option<AccountId>> {
    let text = std::fs::read_to_string(acknowledgements(root)).expect("side channel");
    let mut asked = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields[..] {
            ["asked", local_part] => {
                assert_eq!(asked.insert(local_part.to_owned(), None), None);
            }
            ["created", local_part, id] => {
                let id = id.parse().expect("an id");
                assert_eq!(asked.insert(local_part.to_owned(), Some(id)), Some(None));
            }
            _ => panic!("{line}"),
        }
    }
    asked
}

/// Role, name, UIDVALIDITY and next UID of each Mailbox of `account`.
type Mailboxes = Vec<(String, String, u32, u32)>;

async fn mailboxes(store: &Store, account: AccountId) -> Mailboxes {
    let (verdict, mailboxes) = store
        .read(DatabaseName::Account(account), |connection| {
            let verdict: String =
                connection
                    .query_row("SELECT * FROM pragma_integrity_check", [], |row| row.get(0))?;
            let mailboxes = connection
                .prepare("SELECT role, name, uid_validity, uid_next FROM mailboxes ORDER BY id")?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<Result<Mailboxes, _>>()?;
            Ok((verdict, mailboxes))
        })
        .await
        .expect("read");
    assert_eq!(verdict, "ok");
    mailboxes
}

/// The account of each entry about a creation.
async fn created_entries(store: &Store) -> Vec<AccountId> {
    let numbers: Vec<i64> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT audit_pseudonyms.account FROM audit_entries
                     LEFT JOIN audit_pseudonyms ON pseudonym = target
                     WHERE action = 'account.create' ORDER BY account",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let numbers = numbers.into_iter().map(i64::cast_unsigned);
    let numbers = numbers.map(|number| NonZeroU64::new(number).expect("not zero"));
    numbers.map(AccountId::from_allocated).collect()
}

/// Checks the files under `root` after a kill, `known` being the Mailboxes
/// found after those before; returns the accounts that had no store yet.
async fn check(root: &Path, known: &mut BTreeMap<AccountId, Mailboxes>) -> u64 {
    let (store, directory) = start(root).await;
    let sweep = store.intent_sweep();
    assert!(sweep.failed.is_empty(), "{:?}", sweep.failed);
    let completed = sweep.completed;
    assert_eq!(store.open_intents().await.expect("read"), 0);

    let asked = asked(root);
    let snapshot = directory.snapshot();
    let (mut stored, mut validities) = (BTreeSet::new(), BTreeSet::new());
    for (&id, account) in snapshot.accounts() {
        let answered = asked
            .get(account.address.local_part())
            .expect("nobody asked for it");
        assert!(answered.is_none_or(|answered| answered == id));
        assert!(stored.insert(id));
        let found = mailboxes(&store, id).await;
        let roles = found.iter().map(|mailbox| mailbox.0.as_str());
        assert!(roles.eq(MailboxRole::ALL.map(MailboxRole::as_str)));
        for mailbox in &found {
            assert!(validities.insert(mailbox.2), "{} of two", mailbox.2);
        }
        let before = known.entry(id).or_insert_with(|| found.clone());
        assert_eq!(*before, found, "created again");
    }
    for (local_part, id) in &asked {
        if let Some(id) = id {
            assert!(stored.contains(id), "{local_part} was answered and is lost");
        }
    }
    assert!(known.keys().all(|id| stored.contains(id)));
    let stores = std::fs::read_dir(data(root).join("accounts")).map_or(0, Iterator::count);
    assert_eq!(stores, stored.len(), "one store for each account");
    let recorded = created_entries(&store).await;
    assert!(recorded.iter().eq(&stored), "one entry for each account");
    let verified = tabellarius_audit::verify(&store).await.expect("read");
    assert!(matches!(verified, Verification::Intact { .. }));

    directory.finish().await;
    let store = Arc::into_inner(store).expect("the directory let the store go");
    store.close().await.expect("closed");
    completed
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn accounts_survive_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("accounts: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let (mut accounts, mut left_open) = (0, 0);
    let mut kill = 0;
    let kills = kills.max(HELD_KILL + 1);
    while kill < kills {
        let site = Site::new(kill);
        let mut known = BTreeMap::new();
        let until = kills.min(kill + KILLS_PER_SITE);
        while kill < until {
            let (from, within) = match rng.below(EARLY_EVERY) {
                _ if kill == HELD_KILL => (From::Held, CREATING_WITHIN_MS),
                0 => (From::Start, EARLY_WITHIN_MS),
                _ => (From::Ready, CREATING_WITHIN_MS),
            };
            let after = Duration::from_millis(rng.below(within));
            println!("kill {kill}: {after:?} after {from:?}");
            run_and_kill(&site.0, from, after);
            left_open += runtime.block_on(check(&site.0, &mut known));
            kill += 1;
        }
        accounts += known.len();
    }
    println!("accounts: {kill} kills, {accounts} accounts, {left_open} completed at a start");
    assert!(
        accounts > 0 && left_open > 0,
        "no kill landed in a creation"
    );
}

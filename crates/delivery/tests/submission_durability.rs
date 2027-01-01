//! Mail that is submitted to leave, by a server that is killed or cut from its
//! power at any moment (NFR-11). The loops are `#[ignore]`: they run in the
//! nightly and release tiers (`sh scripts/check.sh kills` and `powerloss`).
//!
//! The loop starts this test binary as a child process, [`child_process`],
//! that submits several messages at once, some to other servers, some to its
//! accounts, some to both. It makes the local copies, plays the attempts to
//! deliver the others, and has old messages expire and closed ones pruned. It
//! writes to a side channel outside the data directory what it asks for before
//! it does, and what it was answered after, each line fsynced. The number of a
//! message alone says whom it is for and what it says. Time goes faster for the
//! schedule than for the machine: when nothing is due, the child goes to when
//! something is.
//!
//! After each kill the parent looks at what is there, without running anything,
//! and after some it goes on as the next start of a server does until every
//! local copy is made. See [`check`] for what must hold.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Cursor, ErrorKind, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_delivery::{
    Delivery, FanOut, Reception, Submissions, SubmitError, SubmittedMail, WhenEnded,
};
use tabellarius_directory::Directory;
use tabellarius_queue::{
    Answer, AttemptResult, DeliveryStatus, Envelope, Outbound, OutboundId, OwnCause, Recipient,
    SendingCounts, Source, TlsRequirement, delivery_record, prune_history, read_outbound_body,
};
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::address::Address;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::{Clock, ManualClock, SystemClock};

#[path = "../../types/tests/support/cut_line.rs"]
mod cut_line;
#[path = "support/kills.rs"]
mod kills;
#[path = "../../store/tests/lazyfs/mod.rs"]
mod lazyfs;
mod support;

use cut_line::drop_cut_line;
use kills::{WAIT, hold_writes};
use lazyfs::{DEFAULT_POWER_CUTS, LazyFs, POWER_CUTS};
use support::{Rng, add_account, domain, envelope, start, system};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_SUBMISSION_DURABILITY_CHILD";
/// The side channel of the child.
const CHILD_SAYS: &str = "TABELLARIUS_SUBMISSION_DURABILITY_SAYS";
/// Where the kill of the child is placed, if it is: [`Placed`].
const CHILD_PLACED: &str = "TABELLARIUS_SUBMISSION_DURABILITY_PLACED";
/// Set for a child whose disk fills up.
const CHILD_FULL: &str = "TABELLARIUS_SUBMISSION_DURABILITY_FULL";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";
/// A size-capped file system, which `scripts/check.sh` mounts.
const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";

const READY: &str = "submission child ready";
/// Printed by a child once a message is where its kill is placed.
const HELD: &str = "submission child held";
const INTERVAL: Duration = Duration::from_millis(50);
/// A kill lands within this time of the first message.
const SUBMITTING_WITHIN_MS: usize = 400;
/// The kills of one data directory. The next starts with none, so that the
/// checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// What is left of a disk that is said to be full.
const LEFT_ON_A_FULL_DISK: usize = 2 * 1024 * 1024;

const AT_ONCE: usize = 4;
const ACCOUNTS: usize = 3;
const LONGEST: usize = 100_000;
const LIFETIME: Duration = Duration::from_secs(2 * 60 * 60);
const RETENTION: Duration = Duration::from_secs(60 * 60);

/// The kills that are placed. Each of the others may land there too, but how
/// fast the machine is moves that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placed {
    /// A message is committed, and its submitter has no answer.
    BeforeTheAnswer,
    /// An account has its copy of a message, and another one has not.
    BetweenCopies,
}

const PLACED: [Placed; 2] = [Placed::BeforeTheAnswer, Placed::BetweenCopies];
const _: () = assert!(KILLS_PER_SITE >= PLACED.len() as u64);

/// The files of one data directory and its side channel, removed on drop.
struct Site {
    root: PathBuf,
    says: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_file(&self.says);
    }
}

impl Site {
    fn new(under: &Path, number: u64) -> Self {
        let name = format!("tabellarius-submissions-{}-{number}", std::process::id());
        let root = under.join(&name);
        std::fs::create_dir_all(&root).expect("created");
        let says = std::env::temp_dir().join(format!("{name}.says"));
        File::create(&says).expect("side channel");
        Self { root, says }
    }

    /// Starts a child on these files and kills it so long after it began to
    /// submit, or after a message is where the kill is placed.
    fn run_and_kill(&self, placed: Option<Placed>, is_full: bool, after: Duration) {
        let mut child = kills::child();
        child.env(CHILD, &self.root).env(CHILD_SAYS, &self.says);
        child.envs(placed.map(|placed| (CHILD_PLACED, format!("{placed:?}"))));
        child.envs(is_full.then_some((CHILD_FULL, "1")));
        let filler = self.root.join("filler");
        let awaited = if placed.is_some() { HELD } else { READY };
        kills::kill(child, awaited, || {
            if is_full {
                fill(&filler);
            }
            std::thread::sleep(after);
        });
        if is_full {
            std::fs::remove_file(&filler).expect("removed");
        }
        drop_cut_line(&self.says);
    }

    fn said(&self) -> Said {
        Said::read(&self.says)
    }
}

/// Fills the file system of `filler` but for a little.
fn fill(filler: &Path) {
    let mut file = File::create(filler).expect("created");
    let block = vec![0_u8; 64 * 1024];
    loop {
        match file.write(&block) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::StorageFull => break,
            Err(error) => panic!("{error}"),
        }
    }
    let written = file.metadata().expect("read").len();
    let left = written.saturating_sub(LEFT_ON_A_FULL_DISK as u64);
    file.set_len(left).expect("freed");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Whom message `number` is for.
struct For {
    recipients: Vec<String>,
    /// The accounts its local recipients lead to, by their index.
    accounts: BTreeSet<usize>,
}

/// The Alias of every account.
const TEAM: &str = "team@example.org";

fn local(index: usize) -> String {
    format!("user{index:02}@example.org")
}

fn whom(number: u64) -> For {
    let mut rng = Rng(number);
    let (leaves, stays) = [(true, false), (false, true), (true, true)][rng.below(3)];
    let mut to = For {
        recipients: Vec::new(),
        accounts: BTreeSet::new(),
    };
    if leaves {
        for place in 0..=rng.below(3) {
            let domain = ["example.net", "example.com"][rng.below(2)];
            to.recipients.push(format!("r{place}@{domain}"));
        }
    }
    if stays {
        if rng.below(2) == 0 {
            to.recipients.push(TEAM.to_owned());
            to.accounts.extend(0..ACCOUNTS);
        }
        let index = rng.below(ACCOUNTS);
        to.recipients.push(local(index));
        to.accounts.insert(index);
    }
    to
}

/// The bytes of message `number`.
fn text_of(number: u64) -> Vec<u8> {
    let mut text = format!("Message-ID: <{number}@example.org>\r\n\r\n").into_bytes();
    let mut rng = Rng(!number);
    // Small ones mostly, so that a kill lands in every step.
    let length = rng.below(LONGEST) >> rng.below(12);
    text.extend(rng.text(length));
    text
}

fn mail(number: u64, at: i64) -> SubmittedMail<impl Fn() -> Cursor<Vec<u8>> + Send + 'static> {
    let text = text_of(number);
    let recipients = whom(number).recipients.into_iter();
    let recipients = recipients.map(|address| Recipient {
        address,
        notify: None,
        original: None,
    });
    SubmittedMail {
        source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
        kind: SendingIdentityType::Transactional,
        limits: support::widest_limits(),
        suppressed: Vec::new(),
        envelope: Envelope {
            received_id: number.to_string(),
            recipients: recipients.collect(),
            ..envelope(text.len())
        },
        tls: TlsRequirement::Opportunistic,
        lifetime: LIFETIME,
        submitted_at_unix_ms: at,
        text: move || Cursor::new(text.clone()),
        may_be_stored: Box::new(|| true),
        when_ended: WhenEnded::default(),
    }
}

/// What the children said.
#[derive(Default)]
struct Said {
    /// When each message was submitted.
    asked: BTreeMap<u64, i64>,
    /// The messages that were answered, with their id.
    answered: BTreeMap<u64, OutboundId>,
    /// The recipients an attempt was about to end, by the number of their
    /// message and their address.
    ending: BTreeSet<(u64, String)>,
    /// The results that were committed: the recipient, the try, its code.
    results: Vec<(DeliveryId, u32, DeliveryStatus)>,
    /// Up to when the closed messages may be gone.
    pruned_to: i64,
}

impl Said {
    fn read(path: &Path) -> Self {
        let text = std::fs::read_to_string(path).expect("side channel");
        let mut said = Self::default();
        for line in text.lines() {
            match line.split(' ').collect::<Vec<_>>()[..] {
                ["asked", number, at] => {
                    let at = at.parse().expect("a time");
                    let other = said.asked.insert(number.parse().expect("a number"), at);
                    assert_eq!(other, None, "{line}");
                }
                ["answered", number, id] => {
                    let id = id.parse().expect("an id");
                    let other = said.answered.insert(number.parse().expect("a number"), id);
                    assert_eq!(other, None, "{line}");
                }
                ["ends", number, address] => {
                    let number = number.parse().expect("a number");
                    said.ending.insert((number, address.to_owned()));
                }
                ["result", delivery, number, code] => said.results.push((
                    DeliveryId::from_allocated(delivery.parse().expect("an id")),
                    number.parse().expect("a try"),
                    DeliveryStatus::try_from(code.parse::<u8>().expect("a code")).expect("known"),
                )),
                ["prunes", to] => said.pruned_to = said.pruned_to.max(to.parse().expect("a time")),
                _ => panic!("{line}"),
            }
        }
        said
    }
}

/// A server on the files under `root`.
struct Server {
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Arc<Reception>,
    submissions: Arc<Submissions>,
    outbound: Arc<Outbound>,
    /// The time of the schedule.
    schedule: Arc<ManualClock>,
    accounts: Vec<AccountId>,
}

impl Server {
    async fn start(root: &Path, said: &Said) -> Self {
        let clock = Arc::new(SystemClock);
        let now = clock.now_unix_ms();
        let (store, directory) = start(root, clock.clone()).await;
        let known = directory.snapshot().accounts().len();
        for index in known..ACCOUNTS {
            add_account(&store, &directory, now, &format!("user{index:02}")).await;
        }
        let mut accounts: Vec<_> = directory.snapshot().accounts().keys().copied().collect();
        accounts.sort_unstable();
        let address = |local: &str| Address::new(local, domain()).expect("an address");
        let targets = (0..ACCOUNTS).map(|index| address(&format!("user{index:02}")));
        let created =
            directory.create_alias(&store, system(), now, address("team"), targets.collect());
        // It is there after the first start.
        let _ = created.await;
        let directory = Arc::new(directory);
        let delivery = Arc::new(Delivery::new(clock.clone()));
        let reception = Reception::new(clock, delivery, Arc::clone(&directory));
        let last = said.asked.values().copied().max().unwrap_or_default();
        let schedule = Arc::new(ManualClock::new(last.max(now)));
        let outbound = Arc::new(Outbound::new(Arc::clone(&schedule) as _));
        let counts = SendingCounts::load(&store, Arc::new(SystemClock)).await;
        let counts = Arc::new(counts.expect("read"));
        Self {
            submissions: Arc::new(reception.submissions(Arc::clone(&outbound), counts)),
            store,
            directory,
            reception: Arc::new(reception),
            outbound,
            schedule,
            accounts,
        }
    }

    /// The times each account has a message of.
    async fn copies(&self) -> Vec<BTreeMap<i64, Vec<u8>>> {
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
            for (at, id) in rows {
                let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
                let id = AllocatedId::from_allocated(id);
                let message = self.store.message(account, id).await;
                let blob = message.expect("read").expect("it is there").blob;
                let body = self.store.open_account_blob(account, blob, Vec::new());
                let (_, body) = body.await.expect("every copy has its blob");
                let other = copies.insert(at, body);
                assert!(other.is_none(), "a message is twice in an account");
            }
            all.push(copies);
        }
        all
    }

    async fn open_flows(&self) -> usize {
        let page = self.store.owned_flows::<FanOut>(None).await;
        page.expect("read").flows.len()
    }

    /// Makes the local copies until none is left to make.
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
    }

    /// Plays the attempts that are due, for ever.
    async fn attempt(&self, say: &impl Fn(String), is_full: bool) {
        let none = BTreeSet::new();
        loop {
            let now = self.schedule.now_unix_ms();
            let claimed = self.outbound.claim(&self.store, now, &none).await;
            let Some(claim) = claimed.expect("read") else {
                let next = self
                    .outbound
                    .next_due(&self.store, now, &none)
                    .await
                    .expect("read");
                match next.map(|next| u64::try_from(next - self.schedule.now_unix_ms())) {
                    Some(Ok(ahead)) => self.schedule.elapse(Duration::from_millis(ahead)),
                    Some(Err(_)) => {}
                    None => tokio::time::sleep(Duration::from_millis(1)).await,
                }
                continue;
            };
            let mut parts = Vec::new();
            for recipient in &claim.recipients {
                let id = recipient.delivery.allocated().get();
                let mut rng = Rng(id.wrapping_mul(31) + u64::from(recipient.number));
                let answer = Answer::Own(OwnCause::NotReached);
                let (code, result) = match rng.below(8) {
                    // The claim ends without it.
                    0 => continue,
                    1..=3 => (DeliveryStatus::Deferred, AttemptResult::Deferred(answer)),
                    4 => (DeliveryStatus::BouncedSync, AttemptResult::Refused(answer)),
                    _ => (DeliveryStatus::Delivered, AttemptResult::Delivered(answer)),
                };
                let line = format!("result {id} {} {}", recipient.number, u8::from(code));
                if code != DeliveryStatus::Deferred {
                    let address = &recipient.recipient.address;
                    say(format!("ends {} {address}", claim.received_id));
                }
                parts.push((vec![(recipient.delivery, result)], vec![line]));
            }
            // Sometimes all in one commit, sometimes one after the other.
            if claim.submitted_at_unix_ms % 2 == 0 {
                let (results, lines): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
                parts = vec![(results.concat(), lines.concat())];
            }
            for (results, lines) in parts {
                let mut finished = Err(());
                while finished.is_err() {
                    let results = results.clone();
                    let given = self
                        .outbound
                        .finish(&self.store, &claim, now, results)
                        .await;
                    finished = given.map_err(|error| assert!(is_full, "{error}"));
                    if finished.is_err() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                lines.into_iter().for_each(say);
            }
        }
    }

    /// Has the messages expire and the closed ones go, for ever.
    async fn tend(&self, say: &impl Fn(String), is_full: bool) {
        loop {
            tokio::time::sleep(INTERVAL / 5).await;
            let now = self.schedule.now_unix_ms();
            let expired = self.outbound.expire(&self.store, now).await;
            assert!(is_full || expired.is_ok(), "{expired:?}");
            let kept = i64::try_from(RETENTION.as_millis()).expect("small");
            say(format!("prunes {}", now - kept));
            let pruned = prune_history(&self.store, now, RETENTION).await;
            assert!(is_full || pruned.is_ok(), "{pruned:?}");
        }
    }

    async fn stop(self) {
        self.submissions.finish().await;
        self.reception.finish().await;
        self.directory.finish().await;
        let store = Arc::into_inner(self.store).expect("nothing holds the store");
        store.close().await.expect("closed");
    }
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let says = PathBuf::from(std::env::var_os(CHILD_SAYS).expect("a side channel"));
    let is_full = std::env::var_os(CHILD_FULL).is_some();
    let placed = std::env::var_os(CHILD_PLACED);
    let is_placed = |place: Placed| placed.as_deref() == Some(OsStr::new(&format!("{place:?}")));
    let said = Said::read(&says);
    let next = said.asked.keys().next_back().map_or(0, |last| last + 1);
    let next = Arc::new(AtomicU64::new(next));
    let side_channel = OpenOptions::new().append(true).open(&says);
    let side_channel = Arc::new(Mutex::new(side_channel.expect("side channel")));
    let say = move |line: String| {
        let mut side_channel = side_channel.lock().expect("no writer panicked");
        side_channel
            .write_all(format!("{line}\n").as_bytes())
            .expect("written");
        side_channel.sync_data().expect("synced");
    };
    runtime().block_on(async {
        let server = Arc::new(Server::start(&root, &said).await);
        // Each message is of a time of its own, which its copies keep.
        let asked: Arc<Mutex<Vec<(u64, i64)>>> = Arc::default();
        if is_placed(Placed::BetweenCopies) {
            let last = *server.accounts.last().expect("some accounts");
            hold_writes(&server.store, last).await;
            let (server, asked) = (Arc::clone(&server), Arc::clone(&asked));
            tokio::spawn(async move {
                loop {
                    let copies = server.copies().await;
                    let asked = asked.lock().expect("no panic").clone();
                    let is_halfway = asked.iter().any(|(number, at)| {
                        copies[0].contains_key(at)
                            && whom(*number).accounts.contains(&(ACCOUNTS - 1))
                    });
                    if is_halfway {
                        break println!("{HELD}");
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
        }
        println!("{READY}");
        let mut tasks = tokio::task::JoinSet::new();
        let is_held = is_placed(Placed::BeforeTheAnswer);
        for _ in 0..AT_ONCE {
            let (server, next, asked) =
                (Arc::clone(&server), Arc::clone(&next), Arc::clone(&asked));
            let say = say.clone();
            tasks.spawn(async move {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    let at = {
                        let mut asked = asked.lock().expect("no panic");
                        server.schedule.elapse(Duration::from_millis(1));
                        let at = server.schedule.now_unix_ms();
                        asked.push((number, at));
                        at
                    };
                    say(format!("asked {number} {at}"));
                    match server
                        .submissions
                        .submit(&server.store, mail(number, at))
                        .await
                    {
                        Ok(_) if is_held => {
                            println!("{HELD}");
                            std::future::pending::<()>().await;
                        }
                        Ok(id) => say(format!("answered {number} {id}")),
                        Err(SubmitError::TooManyOpenRecords) => {}
                        Err(error) => {
                            assert!(is_full && error.is_temporary(), "{error}");
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            });
        }
        let run = Arc::clone(&server);
        tasks.spawn(async move {
            let alerts = RecordingAlerts::default();
            run.reception.run(&run.store, &alerts, INTERVAL).await;
        });
        let (attempts, say_result) = (Arc::clone(&server), say.clone());
        tasks.spawn(async move { attempts.attempt(&say_result, is_full).await });
        let tends = Arc::clone(&server);
        tasks.spawn(async move { tends.tend(&say, is_full).await });
        // None of them ends but by a panic, or by the kill.
        let ended = tasks.join_next().await.expect("tasks");
        ended.expect("a submission or an attempt failed");
    });
}

/// A message as `queue.db` has it.
#[derive(Default)]
struct Found {
    id: String,
    is_open: bool,
    /// Whether a recipient waits.
    waits: bool,
    recipients: Vec<String>,
}

/// The messages there are, by their number.
async fn found(store: &Store) -> BTreeMap<u64, Found> {
    type Row = (String, String, bool, bool, String);
    let rows: Vec<Row> = store
        .read(DatabaseName::Queue, |connection| {
            connection
                .prepare(
                    "SELECT received_id, outbound_messages.id, closed_at IS NULL,
                            EXISTS (SELECT 1 FROM outbound_recipients
                                    WHERE delivery = delivery_records.id)
                            OR EXISTS (SELECT 1 FROM outbound_accounts
                                       WHERE delivery = delivery_records.id),
                            recipient
                     FROM outbound_messages JOIN delivery_records ON message = position
                     ORDER BY delivery_records.id",
                )?
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect()
        })
        .await
        .expect("read");
    let mut found = BTreeMap::new();
    for (number, id, is_open, waits, recipient) in rows {
        let number = number.parse().expect("a number");
        let message: &mut Found = found.entry(number).or_default();
        assert!(
            message.id.is_empty() || message.id == id,
            "{number} is there twice"
        );
        (message.id, message.is_open) = (id, is_open);
        message.waits |= waits;
        message.recipients.push(recipient);
    }
    found
}

/// Every Delivery record there is.
async fn deliveries(store: &Store) -> Vec<DeliveryId> {
    let ids: Vec<i64> = store
        .read(DatabaseName::Queue, |connection| {
            connection
                .prepare("SELECT id FROM delivery_records")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let ids = ids
        .into_iter()
        .map(|id| NonZeroU64::new(id.cast_unsigned()));
    ids.map(|id| DeliveryId::from_allocated(id.expect("not zero")))
        .collect()
}

/// What the loop saw, to tell that its kills landed where they should.
#[derive(Debug, Default)]
struct Seen {
    /// The messages that are there and that nobody was told of.
    unanswered: usize,
    /// The messages a kill left in some of their accounts and not in others.
    halfway: usize,
    /// The messages that are nowhere.
    lost: usize,
    copies: usize,
    results: usize,
}

/// Checks what the kill left, and goes on with the local copies if
/// `goes_on`:
///
/// - Each message that was answered is there once, with all its recipients,
///   and each other one so or not at all. One that is gone was closed for long
///   enough: its accounts have it, and each other recipient had a last attempt
///   or was given up.
/// - It is open for as long as a recipient waits, and has its bytes then. No
///   other body is left once the collection ran.
/// - No account has a copy twice, nor one that is not for it. Once the flows
///   ended, each has all of its own.
/// - Every result that was committed is in the history, where nobody ended
///   twice and no try has two results.
async fn check(site: &Site, goes_on: bool) -> Seen {
    let said = site.said();
    let server = Server::start(&site.root, &said).await;
    let mut seen = Seen::default();
    let accounts_with = |copies: &[BTreeMap<i64, Vec<u8>>], at: i64| -> BTreeSet<usize> {
        let accounts = copies.iter().enumerate();
        let with = accounts.filter(|(_, copies)| copies.contains_key(&at));
        with.map(|(index, _)| index).collect()
    };
    let copies = server.copies().await;
    for (&number, &at) in &said.asked {
        let holders = accounts_with(&copies, at);
        seen.halfway += usize::from(!holders.is_empty() && holders != whom(number).accounts);
    }
    if goes_on {
        server.run_to_the_end().await;
        let open = tabellarius_queue::count_open(&server.store).await;
        assert_eq!(open.expect("read"), 0);
    }
    let copies = server.copies().await;
    let found = found(&server.store).await;
    assert!(found.keys().all(|number| said.asked.contains_key(number)));
    let mut bodies = BTreeSet::new();
    for (&number, &at) in &said.asked {
        let whom = whom(number);
        let holders = accounts_with(&copies, at);
        assert!(holders.is_subset(&whom.accounts), "message {number}");
        let answered = said.answered.get(&number);
        let is_there = match found.get(&number) {
            Some(message) => {
                assert_eq!(message.recipients, whom.recipients, "message {number}");
                assert_eq!(message.is_open, message.waits, "message {number}");
                assert!(answered.is_none_or(|id| id.to_string() == message.id));
                seen.unanswered += usize::from(answered.is_none());
                if message.is_open {
                    let id = message.id.parse().expect("an id");
                    let body = read_outbound_body(&server.store, id, Vec::new()).await;
                    assert!(
                        body.expect("read").1 == text_of(number),
                        "the bytes of {number}"
                    );
                    bodies.insert(message.id.clone());
                }
                true
            }
            None => {
                let lifetime = i64::try_from(LIFETIME.as_millis()).expect("small");
                let leaves = whom.recipients.iter();
                let mut leaves = leaves.filter(|address| !address.ends_with("@example.org"));
                let has_closed = at < said.pruned_to
                    && holders == whom.accounts
                    && (at + lifetime < said.pruned_to
                        || leaves.all(|address| said.ending.contains(&(number, address.clone()))));
                assert!(
                    has_closed || answered.is_none(),
                    "message {number} was answered and is lost"
                );
                has_closed
            }
        };
        seen.lost += usize::from(!is_there);
        assert!(
            is_there || holders.is_empty(),
            "message {number} is in part"
        );
        if is_there && goes_on {
            assert_eq!(holders, whom.accounts, "message {number}");
        }
        for index in holders {
            let trace = b"Return-Path: <>\r\nReceived: from mx.example.net\r\n";
            let whole = [&trace[..], &text_of(number)].concat();
            assert!(copies[index][&at] == whole, "the copy of {number}");
            seen.copies += 1;
        }
    }
    for delivery in deliveries(&server.store).await {
        let record = delivery_record(&server.store, delivery).await;
        let events = record.expect("read").expect("it is there").events;
        let ends = events.iter().filter(|event| {
            !matches!(
                event.kind,
                DeliveryStatus::Submitted | DeliveryStatus::Queued | DeliveryStatus::Deferred
            )
        });
        assert!(ends.count() <= 1, "{delivery:?} ended twice: {events:?}");
        // An expiry repeats the last answer.
        let tried = events
            .iter()
            .filter(|event| event.kind != DeliveryStatus::Expired);
        let tries: Vec<u32> = tried.filter_map(|event| event.detail.number).collect();
        let distinct: BTreeSet<_> = tries.iter().collect();
        assert_eq!(distinct.len(), tries.len(), "{delivery:?}: {events:?}");
    }
    for &(delivery, number, code) in &said.results {
        let record = delivery_record(&server.store, delivery).await;
        // One that is gone was pruned with its message, which was checked.
        let Some(record) = record.expect("read") else {
            continue;
        };
        let mut events = record.events.iter();
        let is_there = events.any(|event| {
            let is_same = event.kind == code
                || (code == DeliveryStatus::Deferred && event.kind == DeliveryStatus::Expired);
            is_same && event.detail.number == Some(number)
        });
        assert!(
            is_there,
            "the result of try {number} for {delivery:?} is lost"
        );
        seen.results += 1;
    }
    if goes_on {
        for _ in 0..2 {
            let collected = server.store.collect_blobs_for_tests(
                DatabaseName::Queue,
                Duration::ZERO,
                Duration::ZERO,
            );
            collected.await.expect("collected");
        }
        let files = std::fs::read_dir(site.root.join("data/queue/blobs"));
        let files = files.into_iter().flatten().map(|file| {
            let name = file.expect("listed").file_name();
            name.into_string().expect("text")
        });
        assert_eq!(
            files.collect::<BTreeSet<_>>(),
            bodies,
            "those of open messages"
        );
    }
    server.stop().await;
    seen
}

fn number_of(variable: &str, default: u64) -> u64 {
    std::env::var(variable).map_or(default, |text| text.parse().expect("a number"))
}

fn seeded() -> Rng {
    let seed = number_of(SEED, SystemClock.now_unix_ms().cast_unsigned());
    println!("submissions: seed {seed} (replay with {SEED}={seed})");
    Rng(seed)
}

/// The loop would see an open message that was answered and is lost, however
/// long ago messages were pruned.
#[test]
fn the_check_sees_the_loss_of_an_open_message() {
    let site = Site::new(&std::env::temp_dir(), u64::MAX);
    let runtime = runtime();
    let number = (0..).find(|&number| whom(number).accounts.is_empty());
    let number = number.expect("one that leaves");
    runtime.block_on(async {
        let server = Server::start(&site.root, &site.said()).await;
        let at = server.schedule.now_unix_ms();
        let queued = server.submissions.submit(&server.store, mail(number, at));
        let id = queued.await.expect("queued");
        let says = format!(
            "asked {number} {at}\nanswered {number} {id}\nprunes {}\n",
            at + 1
        );
        std::fs::write(&site.says, says).expect("written");
        server.stop().await;
        check(&site, true).await;

        let server = Server::start(&site.root, &site.said()).await;
        let dropped = "DELETE FROM outbound_messages; DELETE FROM outbound_recipients;
             DELETE FROM delivery_records; DELETE FROM delivery_events";
        let dropped = server.store.tamper(DatabaseName::Queue, dropped);
        dropped.await.expect("deleted");
        server.stop().await;
    });
    let checked = std::panic::AssertUnwindSafe(|| runtime.block_on(check(&site, true)));
    let lost = std::panic::catch_unwind(checked).expect_err("the loss is seen");
    let lost = lost.downcast_ref::<String>().expect("a message");
    assert!(lost.contains("is lost"), "{lost}");
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn submissions_survive_forced_kills() {
    let kills = number_of(KILLS, DEFAULT_KILLS).max(PLACED.len() as u64);
    let mut rng = seeded();
    let runtime = runtime();
    let small_fs = std::env::var_os(SMALL_FS).map(PathBuf::from);
    let (mut unanswered, mut halfway, mut results) = (0, 0, 0);
    let mut kill = 0;
    while kill < kills {
        // Every other one is on a disk that fills up, if there is one to fill.
        let small = small_fs
            .as_deref()
            .filter(|_| kill / KILLS_PER_SITE % 2 == 1);
        let site = Site::new(small.unwrap_or(&std::env::temp_dir()), kill);
        let in_site = KILLS_PER_SITE.min(kills - kill);
        for number in 1..=in_site {
            let placed = usize::try_from(kill)
                .ok()
                .and_then(|kill| PLACED.get(kill).copied());
            let is_full = small.is_some() && rng.below(2) == 0;
            let after = match placed {
                Some(_) => Duration::ZERO,
                None => Duration::from_millis(rng.below(SUBMITTING_WITHIN_MS) as u64),
            };
            // The last one of a directory always is.
            let goes_on = number == in_site || rng.below(2) == 0;
            println!("kill {kill}: {after:?}, {placed:?}, full: {is_full}, goes on: {goes_on}");
            site.run_and_kill(placed, is_full, after);
            let seen = runtime.block_on(check(&site, goes_on));
            println!("  {seen:?}");
            match placed {
                Some(Placed::BeforeTheAnswer) => assert!(seen.unanswered > 0),
                Some(Placed::BetweenCopies) => assert!(seen.halfway > 0),
                None => {}
            }
            unanswered += seen.unanswered;
            halfway += seen.halfway;
            results += seen.results;
            kill += 1;
        }
    }
    println!("submissions: {kill} kills, {unanswered} unanswered, {halfway} halfway");
    assert!(results > 0, "no attempt gave a result");
}

#[test]
#[ignore = "the release-tier power-loss test: sh scripts/check.sh powerloss"]
fn submissions_survive_power_cuts() {
    let cuts = number_of(POWER_CUTS, DEFAULT_POWER_CUTS);
    let mut rng = seeded();
    let runtime = runtime();
    let directory = std::env::temp_dir().join(format!(
        "tabellarius-submissions-power-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("created");
    let mut lazy = LazyFs::start(&directory, None);
    lazy.assert_that_cuts_lose_what_was_not_synced();
    let mut answered = 0;
    let site = Site::new(&lazy.mount, 0);
    for cut in 0..cuts {
        let after = Duration::from_millis(500 + rng.below(4 * SUBMITTING_WITHIN_MS) as u64);
        site.run_and_kill(None, false, after);
        lazy.cut_power();
        let seen = runtime.block_on(check(&site, true));
        println!("cut {cut}: after {after:?}: {seen:?}");
        answered = site.said().answered.len();
    }
    assert!(answered > 0, "nothing was ever answered");
    drop(site);
    drop(lazy);
    let _ = std::fs::remove_dir_all(&directory);
}

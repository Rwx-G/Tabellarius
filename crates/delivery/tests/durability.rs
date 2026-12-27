//! Deliveries by a server that is killed at any moment (NFR-11). The loop is
//! `#[ignore]`: it runs in the nightly tier (`sh scripts/check.sh kills`).
//!
//! The loop starts this test binary as a child process, [`child_process`],
//! that delivers several messages at once to one account and collects blobs
//! in between. Before each delivery it appends its number to a side channel
//! outside the data directory, and where the message is once it is told so,
//! both fsynced. The number is in the time the message is said to be
//! received at, which its row keeps, so the row of each delivery is known,
//! even of two with the same bytes. The child is killed with SIGKILL; the
//! parent then checks that every message answered is where it was said to
//! be, that no delivery left two, that every message there has its blob, its
//! bytes, its place in the Inbox or in Junk, the verdict that sent it there and
//! its entries in the change log, and that the database passes its integrity
//! checks.
//!
//! Beside them the child changes the mail of a second account, as sessions of
//! its User do: each message it appends goes through every op that puts a
//! message somewhere or takes it away, and one in two is destroyed at the end.
//! The parent checks what must hold of any account, that each message appended
//! is there unless it was being destroyed, and that none destroyed came back.
//! With each of them the child writes to two people and takes the status of a
//! Known correspondent back from one: the parent checks whom the account knows.
//!
//! Meanwhile the child looks after the full-text index of both accounts: it
//! merges that of the second one each time enough messages were destroyed, and
//! now and then the parent has both built again, as a new version does. After
//! each kill the index must have the messages there are, those excepted that
//! a build was still to come to.
//!
//! The kills land at random moments, but for two that are placed ([`Held`]):
//! what the machine is slow at decides where the others land, and what the
//! loop is there for is seen in each run.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::num::NonZeroU64;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tabellarius_delivery::{
    AppendError, AppendTarget, AppendedBytes, Delivery, DeliveryError, IncomingMessage, Recipient,
    ReturnPath,
};
use tabellarius_directory::Directory;
use tabellarius_pim::{AddressKey, PimFamily, PimOp};
use tabellarius_search::{IndexError, SearchFamily, tend};
use tabellarius_spam::{Decision, VerdictRecord};
use tabellarius_store::{
    Batch, BlobRefusal, CodecError, DatabaseName, DerivedBuild, DerivedTable, FlagAction,
    FlagChange, Keyword, MailboxOp, MailboxRole, OpFamily, Rebuild, Seq, Store, StoreError, Table,
    TableLifecycle, Tx, Variant,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};
use tokio::sync::oneshot;

#[path = "../../types/tests/support/cut_line.rs"]
mod cut_line;
#[path = "support/filter.rs"]
mod filter;
mod support;

use cut_line::drop_cut_line;
use filter::{goes_to_junk, sorting};
use support::{Rng, add_account, change, check_mail, mailbox_of, start, start_with_index};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_DELIVERY_DURABILITY_CHILD";
/// Set to the code of a [`Held`] for a child whose kill is placed.
const CHILD_HELD: &str = "TABELLARIUS_DELIVERY_DURABILITY_HELD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "delivery child ready";
/// How long a child may take to start.
const START_WAIT: Duration = Duration::from_secs(60);
/// Printed by a child once it is where its kill is placed.
const HELD: &str = "delivery child held";
/// How long it may take to get there.
const HELD_WAIT: Duration = Duration::from_secs(120);

/// A kill lands within this time of the first delivery, or of the moment the
/// child is held.
const DELIVERING_WITHIN_MS: usize = 400;
/// The kills of one data directory. The next starts with none, so that the
/// checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;

/// When delivery 0 is said to be received; each other one is as many
/// milliseconds later as its number.
const FIRST_RECEIVED_AT: i64 = 1_796_515_200_000;

/// The deliveries a child makes at once.
const AT_ONCE: usize = 4;
/// The sessions that change the mail of the second account at once.
const SESSIONS: usize = 2;
/// After one kill in this many, the index is to be built again.
const REBUILT_EVERY: u64 = 3;
/// The first kill after which it is.
const FIRST_REBUILT: u64 = 1;
/// One message in this many has the bytes of the one before.
const REPEATED_EVERY: u64 = 5;
const LONGEST: usize = 300_000;

/// The work on an index a placed kill lands in. The child stops that work
/// between two of its steps, and one delivery in the middle of its bytes, once
/// it told of a delivery and of a message destroyed. Everything else goes on
/// until the kill.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Merge,
    Build,
}

impl Held {
    const ALL: [Self; 2] = [Self::Merge, Self::Build];
    /// The kills the loop makes at least, so that each of them is placed.
    const KILLS: u64 = FIRST_REBUILT + 2;

    /// What `kill` is placed in: a merge comes in any directory, a build only
    /// after the index was dropped.
    fn of(kill: u64) -> Option<Self> {
        const REBUILDS: u64 = FIRST_REBUILT + 1;
        match kill {
            0 => Some(Self::Merge),
            REBUILDS => Some(Self::Build),
            _ => None,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Build => "build",
        }
    }

    fn is_under_way(self, work: IndexWork) -> bool {
        match self {
            Self::Merge => work.is_merging,
            Self::Build => work.is_building,
        }
    }
}

/// The start of a message whose rest never comes.
struct NeverWhole {
    start: Cursor<Vec<u8>>,
    /// Told once the start was read.
    is_read: Option<oneshot::Sender<()>>,
}

impl Read for NeverWhole {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.start.read(buffer)?;
        if read > 0 || buffer.is_empty() {
            return Ok(read);
        }
        if let Some(is_read) = self.is_read.take() {
            let _ = is_read.send(());
        }
        loop {
            std::thread::park();
        }
    }
}

/// The clock of the upkeep of `account`, which asks it for the time between two
/// steps, when none is asked for. Once `held` is under way it never answers.
struct HoldingClock<'a> {
    held: Held,
    store: &'a Store,
    account: AccountId,
    is_reached: &'a Mutex<Option<oneshot::Sender<()>>>,
}

impl Clock for HoldingClock<'_> {
    fn now_unix_ms(&self) -> i64 {
        SystemClock.now_unix_ms()
    }

    fn monotonic(&self) -> Duration {
        let work = wait_here(index_work(self.store, self.account));
        if self.held.is_under_way(work) {
            let mut is_reached = self.is_reached.lock().expect("no other holder");
            let _ = is_reached.take().expect("reached once").send(());
            loop {
                std::thread::park();
            }
        }
        SystemClock.monotonic()
    }
}

/// Polls `future`, a read of the store, to its end on this thread.
fn wait_here<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Looks after the index of `accounts` until `held` is under way in one of
/// them, and leaves it there. It has a thread of its own, which stops for good.
async fn tend_until(held: Held, store: Arc<Store>, turns: Arc<Delivery>, accounts: [AccountId; 2]) {
    let (reached, is_reached) = oneshot::channel();
    std::thread::spawn(move || {
        let reached = Mutex::new(Some(reached));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            for account in accounts.into_iter().cycle() {
                let clock = HoldingClock {
                    held,
                    store: &store,
                    account,
                    is_reached: &reached,
                };
                let tended = tend(&store, &clock, &*turns, account).await;
                tended.expect("built and merged");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
    });
    is_reached.await.expect("reached");
}

/// The index as another version of the builder writes it: opening an account
/// with it drops the rows there are, and so does the next one without it.
struct OtherVersion;

impl OpFamily for OtherVersion {
    const ID: FamilyId = SearchFamily::ID;
    const VARIANTS: &'static [Variant] = SearchFamily::VARIANTS;
    const TABLES: &'static [Table] = SearchFamily::TABLES;
    const DERIVED: &'static [DerivedTable<IndexError>] = &[DerivedTable {
        builder_version: SearchFamily::DERIVED[0].builder_version + 1,
        rebuild: Rebuild::InSteps,
        ..SearchFamily::DERIVED[0]
    }];
    const LIFECYCLE: &'static [TableLifecycle] = SearchFamily::LIFECYCLE;

    type Op = <SearchFamily as OpFamily>::Op;
    type Error = IndexError;

    fn variant(op: &Self::Op) -> u16 {
        SearchFamily::variant(op)
    }

    fn encode(op: &Self::Op) -> Result<Vec<u8>, CodecError> {
        SearchFamily::encode(op)
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<Self::Op, CodecError> {
        SearchFamily::decode(variant, version, payload)
    }

    fn apply(op: &Self::Op, tx: &Tx<'_>) -> Result<(), IndexError> {
        SearchFamily::apply(op, tx)
    }

    fn golden_samples() -> Vec<Self::Op> {
        SearchFamily::golden_samples()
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
        let name = format!("tabellarius-deliveries-{}-{number}", std::process::id());
        let site = Self(std::env::temp_dir().join(name));
        std::fs::create_dir_all(&site.0).expect("created");
        File::create(acknowledgements(&site.0)).expect("side channel");
        File::create(changes(&site.0)).expect("side channel");
        site
    }
}

fn acknowledgements(root: &Path) -> PathBuf {
    root.join("acknowledgements")
}

/// What the side channel says of a message that is gone for good.
const DESTROYED: &str = "destroyed";

/// What it says of the two people written to with a message, once the account
/// knows them, then before and after one of them loses that.
const KNOWN: &str = "known";
const DEMOTING: &str = "demoting";
const DEMOTED: &str = "demoted";

/// The side channel of the changes to the second account.
fn changes(root: &Path) -> PathBuf {
    root.join("changes")
}

/// Appends lines to a side channel, each on the disk before it returns.
fn recorder(side_channel: &Path) -> impl Fn(String) + Clone + Send + 'static {
    let file = OpenOptions::new().append(true).open(side_channel);
    let file = Arc::new(Mutex::new(file.expect("side channel")));
    move |line| {
        let mut file = file.lock().expect("no writer panicked");
        file.write_all(format!("{line}\n").as_bytes())
            .expect("written");
        file.sync_data().expect("synced");
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// The number whose bytes delivery `number` has.
fn content_of(number: u64) -> u64 {
    if number > 0 && number.is_multiple_of(REPEATED_EVERY) {
        number - 1
    } else {
        number
    }
}

fn message_id(content: u64) -> String {
    format!("{content}@example.org")
}

/// The bytes of delivery `number`, an answer to the one before.
fn received(number: u64) -> Vec<u8> {
    let content = content_of(number);
    let mut message = format!(
        "Message-ID: <{}>\r\nReferences: <{}>\r\nSubject: kills\r\n\r\n",
        message_id(content),
        message_id(content.saturating_sub(1)),
    )
    .into_bytes();
    let mut rng = Rng(content);
    // Small ones mostly, so that a kill lands in every step.
    let length = rng.below(LONGEST) >> rng.below(12);
    message.extend(rng.text(length));
    message
}

/// The Users of the site, created the first time: the one who gets mail, then
/// the one whose sessions change it.
async fn users(store: &Arc<Store>, directory: &tabellarius_directory::Directory) -> [AccountId; 2] {
    let known: Vec<AccountId> = directory.snapshot().accounts().keys().copied().collect();
    if let [first, second] = known[..] {
        return [first, second];
    }
    let now = SystemClock.now_unix_ms();
    let first = add_account(store, directory, now, "user01").await;
    let second = add_account(store, directory, now, "user02").await;
    [first, second]
}

/// Whether the blob of the delivery was collected each time it was written:
/// the child collects without a rest, as no server does.
fn lost_its_blob(error: &DeliveryError) -> bool {
    matches!(
        error,
        DeliveryError::NotStored(StoreError::BlobRefused {
            refusal: BlobRefusal::Missing { .. },
            ..
        })
    )
}

/// The two people the User writes to with the message `id`.
fn friends(id: MessageId) -> [String; 2] {
    ["first", "second"].map(|name| format!("{name}{id}@example.net"))
}

/// Writes to the friends of the message `id`, and has the first one lose the
/// status for a move to Junk that came after.
async fn change_books(store: &Store, account: AccountId, id: MessageId, record: &impl Fn(String)) {
    let submit = async |ops: Vec<PimOp>| -> Seq {
        let actor = Actor::new(Principal::Account(account));
        let mut batch = Batch::new(actor, Origin::User, SystemClock.now_unix_ms());
        let records = ops
            .iter()
            .any(|op| matches!(op, PimOp::RecordRecipients(_)));
        for op in ops {
            batch.push::<PimFamily>(op);
        }
        if records {
            tabellarius_pim::carry(&mut batch);
        }
        let committed = store.submit(DatabaseName::Account(account), batch).await;
        committed.expect("committed").seq(0).expect("an op")
    };
    let [first, second] = friends(id);
    let mut later = None;
    for friend in [&first, &second] {
        let friend = tabellarius_pim::Recipient::new(friend, None);
        later = Some(submit(PimOp::record(friend)).await);
    }
    record(format!("{KNOWN} {id}"));
    let first = AddressKey::of(&first).expect("an address");
    record(format!("{DEMOTING} {id}"));
    submit(vec![PimOp::demote(
        first,
        later.expect("two were written to"),
    )])
    .await;
    record(format!("{DEMOTED} {id}"));
}

/// Appends a message to the Inbox of `account` and takes it through every op
/// that puts a message somewhere or takes it away. One in two is destroyed.
async fn change_mail(
    store: &Store,
    directory: &tabellarius_directory::Directory,
    delivery: &Delivery,
    account: AccountId,
    rng: &mut Rng,
    record: &impl Fn(String),
) {
    let mailbox = async |role| mailbox_of(store, account, role).await;
    let inbox = mailbox(MailboxRole::Inbox).await;
    let [archive, junk, trash] = [
        mailbox(MailboxRole::Archive).await,
        mailbox(MailboxRole::Junk).await,
        mailbox(MailboxRole::Trash).await,
    ];
    let now = SystemClock.now_unix_ms();
    // Few enough lengths that some messages have one blob.
    let length = rng.below(20) * 500;
    let text = format!("Subject: changes\r\n\r\n{}", "x".repeat(length));
    let appended = loop {
        let target = AppendTarget {
            actor: Actor::new(Principal::Account(account)),
            account,
            mailbox: inbox,
            keywords: BTreeSet::from([Keyword::SEEN]),
            deleted: false,
        };
        let bytes = AppendedBytes {
            received_at_unix_ms: now,
            size: text.len(),
            bytes: Box::new(Cursor::new(text.clone())),
        };
        let appended = delivery.append(store, directory, target, bytes, text.len());
        match appended.await {
            Err(AppendError::Delivery(error)) if lost_its_blob(&error) => {}
            appended => break appended.expect("appended"),
        }
    };
    record(format!("appended {}", appended.id));
    change_books(store, account, appended.id, record).await;
    let change = async |op| change(store, account, now, op).await;
    let transfer = async |op| match change(op).await {
        MailboxOp::CopyMessages(op) | MailboxOp::MoveMessages(op) => {
            op.uids().next().expect("one message").1
        }
        op => panic!("{op:?}"),
    };
    let archived = transfer(MailboxOp::move_messages(inbox, archive, vec![appended.uid])).await;
    let copied = transfer(MailboxOp::copy_messages(archive, junk, vec![archived])).await;
    let mark = FlagChange {
        action: FlagAction::Replace,
        keywords: BTreeSet::new(),
        deleted: true,
    };
    change(MailboxOp::change_flags(archive, vec![archived], mark)).await;
    change(MailboxOp::expunge(archive, vec![archived])).await;
    change(MailboxOp::remove_messages(junk, vec![copied])).await;
    if rng.below(2) == 0 {
        return;
    }
    let trashed = store.memberships(account, trash, 1..=u32::MAX).await;
    let trashed = trashed.expect("read");
    let trashed = trashed.iter().find(|member| member.message == appended.id);
    let uid = trashed.expect("the last copy goes there").uid;
    record(format!("destroying {}", appended.id));
    change(MailboxOp::remove_messages(trash, vec![uid])).await;
    record(format!("{DESTROYED} {}", appended.id));
}

/// Delivery `number`, of `size` bytes.
fn incoming(number: u64, size: usize, bytes: impl Read + Send + 'static) -> IncomingMessage {
    IncomingMessage::mail(
        &ReturnPath::null(),
        &[],
        OriginalClient::default(),
        FIRST_RECEIVED_AT + number.cast_signed(),
        size,
        bytes,
    )
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let next = asked(&root).keys().next_back().map_or(0, |last| last + 1);
    let next = Arc::new(AtomicU64::new(next));
    let record = recorder(&acknowledgements(&root));
    let record_change = recorder(&changes(&root));
    let held = std::env::var(CHILD_HELD).ok();
    let held = held.map(|code| {
        let mut all = Held::ALL.into_iter();
        all.find(|held| held.code() == code).expect("a known one")
    });
    // Whether a delivery was told of, and a message destroyed.
    let (has_delivered, has_destroyed) = <(Arc<AtomicBool>, Arc<AtomicBool>)>::default();
    let record_change = {
        let has_destroyed = Arc::clone(&has_destroyed);
        move |line: String| {
            let is_destroyed = line.starts_with(DESTROYED);
            record_change(line);
            has_destroyed.fetch_or(is_destroyed, Ordering::SeqCst);
        }
    };
    runtime().block_on(async {
        let (store, directory) = start(&root, Arc::new(SystemClock)).await;
        let [account, changed] = users(&store, &directory).await;
        let directory = Arc::new(directory);
        let delivery = Arc::new(sorting(Arc::new(SystemClock)));
        println!("{READY}");
        let mut deliveries = tokio::task::JoinSet::new();
        for _ in 0..AT_ONCE {
            let (store, directory) = (Arc::clone(&store), Arc::clone(&directory));
            let (delivery, next) = (Arc::clone(&delivery), Arc::clone(&next));
            let (record, has_delivered) = (record.clone(), Arc::clone(&has_delivered));
            deliveries.spawn(async move {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    let received = received(number);
                    let message =
                        || incoming(number, received.len(), Cursor::new(received.clone()));
                    record(format!("asked {number}"));
                    let recipients = [Recipient { account, tag: None }];
                    let delivered = loop {
                        let outcome = delivery
                            .deliver(&store, &directory, message(), &recipients)
                            .await;
                        match outcome {
                            Err(error) if lost_its_blob(&error) => {}
                            outcome => break outcome.expect("delivered"),
                        }
                    };
                    let place = delivered.place;
                    record(format!("delivered {number} {} {}", place.id, place.uid));
                    has_delivered.store(true, Ordering::SeqCst);
                }
            });
        }
        for session in 0..SESSIONS {
            let (store, directory) = (Arc::clone(&store), Arc::clone(&directory));
            let (delivery, record) = (Arc::clone(&delivery), record_change.clone());
            let mut rng = Rng(SystemClock.now_unix_ms().cast_unsigned() + session as u64);
            deliveries.spawn(async move {
                loop {
                    change_mail(&store, &directory, &delivery, changed, &mut rng, &record).await;
                }
            });
        }
        let (indexed, turns) = (Arc::clone(&store), Arc::clone(&delivery));
        deliveries.spawn(async move {
            let Some(held) = held else {
                loop {
                    for account in [account, changed] {
                        tend(&indexed, &SystemClock, &*turns, account)
                            .await
                            .expect("built and merged");
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let (store, delivery) = (Arc::clone(&indexed), Arc::clone(&turns));
            tend_until(held, store, delivery, [account, changed]).await;
            for has_happened in [has_delivered, has_destroyed] {
                while !has_happened.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            let number = next.fetch_add(1, Ordering::Relaxed);
            record(format!("asked {number}"));
            let whole = received(number);
            let (is_read, halfway) = oneshot::channel();
            let bytes = NeverWhole {
                start: Cursor::new(whole[..whole.len() / 2].to_vec()),
                is_read: Some(is_read),
            };
            let recipients = [Recipient { account, tag: None }];
            let message = incoming(number, whole.len(), bytes);
            let delivered = turns.deliver(&indexed, &directory, message, &recipients);
            let is_held = async {
                halfway.await.expect("read");
                println!("{HELD}");
                std::future::pending::<()>().await;
            };
            tokio::select! {
                delivered = delivered => panic!("the rest came: {:?}", delivered.is_ok()),
                () = is_held => {}
            }
        });
        // Without a grace period, so that it takes blobs a delivery is about
        // to name.
        deliveries.spawn(async move {
            loop {
                for name in [account, changed].map(DatabaseName::Account) {
                    store
                        .collect_blobs_for_tests(name, Duration::ZERO, Duration::ZERO)
                        .await
                        .expect("collected");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        // None of them ends but by a panic, or by the kill.
        let ended = deliveries.join_next().await.expect("tasks");
        ended.expect("a delivery or a collection failed");
    });
}

/// Starts a child on the files under `root` and kills it so long after it
/// began to deliver, or after it is where `held` places the kill.
fn run_and_kill(root: &Path, held: Option<Held>, after: Duration) {
    let (awaited, wait) = match held {
        None => (READY, START_WAIT),
        Some(_) => (HELD, HELD_WAIT),
    };
    let mut child = Command::new(std::env::current_exe().expect("this executable"))
        .args(["--exact", "child_process", "--nocapture"])
        .env(CHILD, root)
        .envs(held.map(|held| (CHILD_HELD, held.code())))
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
    let started = ready.recv_timeout(wait).is_ok();
    std::thread::sleep(after);
    child.kill().expect("killed");
    let status = child.wait().expect("waited");
    reader.join().expect("read to its end");
    assert!(started, "the child never said \"{awaited}\": {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
    drop_cut_line(&acknowledgements(root));
    drop_cut_line(&changes(root));
}

/// Every delivery a child began, with the message and the UID it was
/// answered.
fn asked(root: &Path) -> BTreeMap<u64, Option<(MessageId, u32)>> {
    let text = std::fs::read_to_string(acknowledgements(root)).expect("side channel");
    let mut asked = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields[..] {
            ["asked", number] => {
                assert_eq!(asked.insert(number.parse().expect("a number"), None), None);
            }
            ["delivered", number, id, uid] => {
                let place = (id.parse().expect("an id"), uid.parse().expect("a UID"));
                let number = number.parse().expect("a number");
                assert_eq!(asked.insert(number, Some(place)), Some(None));
            }
            _ => panic!("{line}"),
        }
    }
    asked
}

/// A message that was delivered.
struct Row {
    /// Its number, for [`MessageId`].
    id: i64,
    thread: i64,
    mailbox: i64,
    /// The role of this Mailbox.
    role: String,
    /// The bytes of its verdict.
    verdict: Vec<u8>,
    uid: u32,
    modseq: i64,
    /// The delivery that put it there.
    delivery: u64,
    message_id: String,
    /// The text form of the blob's id.
    blob: String,
}

/// An entry of the change log: `seq`, type, object, change.
type Entry = (i64, String, i64, String);

/// Where a delivery puts a message.
const FILED_IN: [&str; 2] = ["inbox", "junk"];

/// The messages delivered, in their order, once the database passed its
/// checks.
async fn delivered(store: &Store, account: AccountId) -> Vec<Row> {
    let (rows, entries, messages, mailboxes) = store
        .read(DatabaseName::Account(account), |connection| {
            for (check, expected) in [("integrity_check", &["ok"][..]), ("foreign_key_check", &[])]
            {
                let found: Vec<String> = connection
                    .prepare(&format!("SELECT * FROM pragma_{check}"))?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(found, expected, "{check}");
            }
            let rows: Vec<Row> = connection
                .prepare(
                    "SELECT messages.id, thread_id, mailbox_id, uid, modseq, header_message_id,
                            blob_id, messages.received_at, memberships.received_at, role, verdict
                     FROM memberships JOIN messages ON messages.id = memberships.message_id
                     JOIN mailboxes ON mailboxes.id = mailbox_id
                     JOIN verdicts ON verdicts.message_id = messages.id ORDER BY modseq",
                )?
                .query_map([], |row| {
                    let received_at: i64 = row.get(7)?;
                    assert_eq!(received_at, row.get::<_, i64>(8)?);
                    Ok(Row {
                        id: row.get(0)?,
                        thread: row.get(1)?,
                        mailbox: row.get(2)?,
                        uid: row.get(3)?,
                        modseq: row.get(4)?,
                        delivery: (received_at - FIRST_RECEIVED_AT).cast_unsigned(),
                        message_id: row.get(5)?,
                        blob: row.get(6)?,
                        role: row.get(9)?,
                        verdict: row.get(10)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            let entries: Vec<Entry> = connection
                .prepare("SELECT seq, type, object_id, change FROM changelog ORDER BY seq, type")?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<Result<_, _>>()?;
            // Those with a Mailbox and a verdict, or without.
            let messages: i64 =
                connection.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?;
            let mut mailboxes = Vec::new();
            for role in FILED_IN {
                let ends = "SELECT uid_next - 1, highest_modseq FROM mailboxes WHERE role = ?1";
                let ends = connection.query_row(ends, [role], |row| {
                    Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?))
                })?;
                mailboxes.push((role, ends));
            }
            Ok((rows, entries, messages, mailboxes))
        })
        .await
        .expect("read");
    assert_eq!(messages, rows.len() as i64);
    for (role, (last_uid, highest_modseq)) in mailboxes {
        let filed: Vec<&Row> = rows.iter().filter(|row| row.role == role).collect();
        assert!(filed.iter().map(|row| row.uid).eq(1..=last_uid), "{role}");
        if let Some(last) = filed.last() {
            assert_eq!(highest_modseq, last.modseq);
        }
    }
    assert!(rows.is_sorted_by(|one, next| one.modseq < next.modseq));
    assert_eq!(entries, entries_of(&rows));
    rows
}

/// What the change log must hold of the deliveries of `rows`, and nothing
/// else.
fn entries_of(rows: &[Row]) -> Vec<Entry> {
    let mut threads = BTreeSet::new();
    let mut entries = Vec::new();
    for row in rows {
        let thread_change = if threads.insert(row.thread) {
            "created"
        } else {
            "updated"
        };
        for (kind, object, change) in [
            ("Email", row.id, "created"),
            ("Mailbox", row.mailbox, "updated"),
            ("Thread", row.thread, thread_change),
        ] {
            entries.push((row.modseq, kind.to_owned(), object, change.to_owned()));
        }
    }
    entries
}

/// What the loop saw, to tell that its kills landed where they should.
#[derive(Default)]
struct Seen {
    delivered: usize,
    /// Deliveries a kill left without an answer, whose message is there.
    committed: usize,
    /// And those whose message is not.
    lost: usize,
    /// Messages of the second account that were destroyed.
    destroyed: usize,
    /// People the second account does not know any more.
    demoted: usize,
    /// Builds and merges of an index that a kill cut.
    builds_cut: usize,
    merges_cut: usize,
}

/// The work on an index that is under way.
#[derive(Clone, Copy)]
struct IndexWork {
    is_building: bool,
    is_merging: bool,
}

async fn index_work(store: &Store, account: AccountId) -> IndexWork {
    let name = DatabaseName::Account(account);
    let build = store.derived_build::<SearchFamily>(name, "search_words");
    let is_merging = store.read(name, |connection| {
        let is_merging = "SELECT coalesce((SELECT is_merging FROM search_upkeep), 0)";
        connection.query_row(is_merging, [], |row| row.get(0))
    });
    let is_building = matches!(
        build.await.expect("read"),
        DerivedBuild::Waiting { position: Some(_) }
    );
    IndexWork {
        is_building,
        is_merging: is_merging.await.expect("read"),
    }
}

impl Seen {
    /// Whether a kill landed in a delivery, one in the build of an index and
    /// one in a merge, a message went through every op down to its destruction,
    /// and somebody lost the status of a Known correspondent.
    fn has_all(&self) -> bool {
        self.delivered > 0
            && self.lost > 0
            && self.destroyed > 0
            && self.demoted > 0
            && self.builds_cut > 0
            && self.merges_cut > 0
    }
}

/// Checks the mail and the books of the account that sessions changed, and
/// gives how many messages were destroyed and how many people demoted.
async fn check_changes(root: &Path, store: &Store, account: AccountId) -> [usize; 2] {
    check_mail(store, account).await;
    let text = std::fs::read_to_string(changes(root)).expect("side channel");
    // What was last said of each message.
    let mut last: BTreeMap<MessageId, &str> = BTreeMap::new();
    let mut books: BTreeMap<MessageId, &str> = BTreeMap::new();
    for line in text.lines() {
        let (what, id) = line.split_once(' ').expect("two words");
        let of = match what {
            KNOWN | DEMOTING | DEMOTED => &mut books,
            _ => &mut last,
        };
        of.insert(id.parse().expect("an id"), what);
    }
    for (&id, &what) in &last {
        let is_there = store.message(account, id).await.expect("read").is_some();
        match what {
            "appended" => assert!(is_there, "{id} was appended and is lost"),
            "destroying" => {}
            DESTROYED => assert!(!is_there, "{id} was destroyed and is back"),
            _ => panic!("{what}"),
        }
    }
    for (&id, &what) in &books {
        let is_known = async |friend: String| {
            let friend = AddressKey::of(&friend).expect("an address");
            let known = tabellarius_pim::is_known(store, account, friend).await;
            known.expect("read")
        };
        let [first, second] = friends(id).map(is_known);
        assert!(second.await, "whom {id} was written to is lost");
        match what {
            KNOWN => assert!(first.await, "whom {id} was written to is lost"),
            DEMOTING => {}
            _ => assert!(!first.await, "whom {id} was written to is known again"),
        }
    }
    let count = |of: &BTreeMap<_, &str>, last| of.values().filter(|&&what| what == last).count();
    [count(&last, DESTROYED), count(&books, DEMOTED)]
}

async fn close(store: Arc<Store>, directory: Directory) {
    directory.finish().await;
    let store = Arc::into_inner(store).expect("the directory let the store go");
    store.close().await.expect("closed");
}

/// Has the index of each account built again by the next start.
async fn drop_the_indexes(root: &Path) {
    let clock = Arc::new(SystemClock);
    let (store, directory) = start_with_index::<OtherVersion>(root, clock).await;
    for account in users(&store, &directory).await {
        store.has_mailboxes(account).await.expect("opened");
    }
    close(store, directory).await;
}

async fn check(root: &Path) -> Seen {
    let (store, directory) = start(root, Arc::new(SystemClock)).await;
    let [account, changed] = users(&store, &directory).await;
    let (mut builds_cut, mut merges_cut) = (0, 0);
    for account in [account, changed] {
        let work = index_work(&store, account).await;
        builds_cut += usize::from(work.is_building);
        merges_cut += usize::from(work.is_merging);
    }
    check_mail(&store, account).await;
    let [destroyed, demoted] = check_changes(root, &store, changed).await;
    let rows = delivered(&store, account).await;

    let asked = asked(root);
    // Each row is of a delivery of its own, so a message is not there twice
    // for one that was asked once.
    let mut by_delivery = BTreeMap::new();
    for row in &rows {
        let number = row.delivery;
        assert!(asked.contains_key(&number), "nobody asked for {number}");
        assert_eq!(row.message_id, message_id(content_of(number)));
        let is_junk = goes_to_junk(&received(number));
        assert_eq!(row.role, FILED_IN[usize::from(is_junk)], "{number}");
        let verdict = VerdictRecord::from_bytes(&row.verdict).expect("of this build");
        assert_eq!(verdict.decision == Decision::Junk, is_junk, "{number}");
        let other = by_delivery.insert(number, row);
        assert!(other.is_none(), "delivery {number} is there twice");
    }
    // And each one answered has the row it was told of, no other's.
    let mut answered = 0;
    for (number, place) in &asked {
        let Some((id, uid)) = place else { continue };
        let row = by_delivery
            .get(number)
            .unwrap_or_else(|| panic!("delivery {number} was answered and is lost"));
        let told = (id.allocated().get().cast_signed(), *uid);
        assert_eq!((row.id, row.uid), told, "delivery {number}");
        answered += 1;
    }
    let mut blobs: BTreeMap<&str, &str> = BTreeMap::new();
    for row in &rows {
        if let Some(first) = blobs.insert(&row.blob, &row.message_id) {
            assert_eq!(first, row.message_id, "two contents under one blob");
            continue;
        }
        let expected = received(row.delivery);
        let id = NonZeroU64::new(row.id.cast_unsigned()).expect("not zero");
        let message = store.message(account, MessageId::from_allocated(id)).await;
        let blob = message.expect("read").expect("it is there").blob;
        let (_, body) = store
            .open_account_blob(account, blob, Vec::new())
            .await
            .expect("every message has its blob");
        assert!(body.ends_with(&expected), "the bytes of {}", row.delivery);
    }
    let seen = Seen {
        delivered: rows.len(),
        committed: rows.len() - answered,
        lost: asked.len() - rows.len(),
        destroyed,
        demoted,
        builds_cut,
        merges_cut,
    };
    close(store, directory).await;
    seen
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn deliveries_survive_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let kills = kills.max(Held::KILLS);
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("deliveries: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let mut total = Seen::default();
    let mut kill = 0;
    while kill < kills {
        let site = Site::new(kill);
        let mut seen = Seen::default();
        let until = kills.min(kill + KILLS_PER_SITE);
        while kill < until {
            let after = Duration::from_millis(rng.below(DELIVERING_WITHIN_MS) as u64);
            let held = Held::of(kill);
            println!(
                "kill {kill}: {}, after {after:?}",
                held.map_or("anywhere", Held::code)
            );
            run_and_kill(&site.0, held, after);
            seen = runtime.block_on(check(&site.0));
            total.builds_cut += seen.builds_cut;
            total.merges_cut += seen.merges_cut;
            if kill % REBUILT_EVERY == FIRST_REBUILT {
                runtime.block_on(drop_the_indexes(&site.0));
            }
            kill += 1;
        }
        total.delivered += seen.delivered;
        total.committed += seen.committed;
        total.lost += seen.lost;
        total.destroyed += seen.destroyed;
        total.demoted += seen.demoted;
    }
    println!(
        "deliveries: {kill} kills, {} messages, {} of them never answered, {} deliveries cut, \
         {} messages of the other account destroyed and {} people demoted, {} builds and {} merges of an index cut",
        total.delivered,
        total.committed,
        total.lost,
        total.destroyed,
        total.demoted,
        total.builds_cut,
        total.merges_cut
    );
    assert!(
        total.has_all(),
        "nothing was delivered, destroyed or demoted, or no kill landed in a delivery, a build or a merge"
    );
}

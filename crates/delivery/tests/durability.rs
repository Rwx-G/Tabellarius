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
//!
//! Meanwhile the child looks after the full-text index of both accounts: it
//! merges that of the second one each time enough messages were destroyed, and
//! now and then the parent has both built again, as a new version does. After
//! each kill the index must have the messages there are, those excepted that
//! a build was still to come to.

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

use tabellarius_delivery::{
    AppendError, AppendTarget, AppendedBytes, Delivery, DeliveryError, IncomingMessage, Recipient,
    ReturnPath,
};
use tabellarius_directory::Directory;
use tabellarius_search::{IndexError, SearchFamily, tend};
use tabellarius_spam::{Decision, VerdictRecord};
use tabellarius_store::{
    BlobRefusal, CodecError, DatabaseName, DerivedBuild, DerivedTable, FlagAction, FlagChange,
    Keyword, MailboxOp, MailboxRole, OpFamily, Rebuild, Store, StoreError, Table, TableLifecycle,
    Tx, Variant,
};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};

#[path = "support/filter.rs"]
mod filter;
mod support;

use filter::{goes_to_junk, sorting};
use support::{Rng, add_account, change, check_mail, mailbox_of, start, start_with_index};

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_DELIVERY_DURABILITY_CHILD";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

const READY: &str = "delivery child ready";
/// How long a child may take to start.
const START_WAIT: Duration = Duration::from_secs(60);

/// A kill lands within this time of the first delivery.
const DELIVERING_WITHIN_MS: usize = 400;
/// The kills of one data directory. The next starts with none, so that the
/// checks do not grow with the loop.
const KILLS_PER_SITE: u64 = 10;
/// How many times the kills asked for the loop goes on when none of them was
/// of a sort it is there for ([`Seen::has_all`]): how fast the machine is
/// moves that, and it may have others to serve. A loop that never sees one
/// shows nothing.
const KILLS_AT_MOST_TIMES: u64 = 10;

/// When delivery 0 is said to be received; each other one is as many
/// milliseconds later as its number.
const FIRST_RECEIVED_AT: i64 = 1_796_515_200_000;

/// The deliveries a child makes at once.
const AT_ONCE: usize = 4;
/// The sessions that change the mail of the second account at once.
const SESSIONS: usize = 2;
/// After one kill in this many, the index is to be built again.
const REBUILT_EVERY: u64 = 3;
/// One message in this many has the bytes of the one before.
const REPEATED_EVERY: u64 = 5;
const LONGEST: usize = 300_000;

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
    record(format!("destroyed {}", appended.id));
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
            let record = record.clone();
            deliveries.spawn(async move {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    let received = received(number);
                    let message = || {
                        IncomingMessage::mail(
                            &ReturnPath::null(),
                            &[],
                            OriginalClient::default(),
                            FIRST_RECEIVED_AT + number.cast_signed(),
                            received.len(),
                            Cursor::new(received.clone()),
                        )
                    };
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
            loop {
                for account in [account, changed] {
                    tend(&indexed, &SystemClock, &*turns, account)
                        .await
                        .expect("built and merged");
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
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
/// began to deliver.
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
    assert!(started, "the child did not start: {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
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
    /// Builds and merges of an index that a kill cut.
    builds_cut: usize,
    merges_cut: usize,
}

/// Whether a build of the index of `account` and a merge are under way.
async fn index_work(store: &Store, account: AccountId) -> [bool; 2] {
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
    [is_building, is_merging.await.expect("read")]
}

impl Seen {
    /// Whether a kill landed in a delivery, one in the build of an index and
    /// one in a merge, and a message went through every op down to its
    /// destruction.
    fn has_all(&self) -> bool {
        self.delivered > 0
            && self.lost > 0
            && self.destroyed > 0
            && self.builds_cut > 0
            && self.merges_cut > 0
    }
}

/// Checks the mail of the account that sessions changed, and gives how many
/// messages were destroyed.
async fn check_changes(root: &Path, store: &Store, account: AccountId) -> usize {
    check_mail(store, account).await;
    let text = std::fs::read_to_string(changes(root)).expect("side channel");
    // What was last said of each message.
    let mut last: BTreeMap<MessageId, &str> = BTreeMap::new();
    for line in text.lines() {
        let (what, id) = line.split_once(' ').expect("two words");
        last.insert(id.parse().expect("an id"), what);
    }
    for (&id, &what) in &last {
        let is_there = store.message(account, id).await.expect("read").is_some();
        match what {
            "appended" => assert!(is_there, "{id} was appended and is lost"),
            "destroying" => {}
            "destroyed" => assert!(!is_there, "{id} was destroyed and is back"),
            _ => panic!("{what}"),
        }
    }
    last.values().filter(|&&what| what == "destroyed").count()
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
    let work = [account, changed].map(async |account| index_work(&store, account).await);
    let mut cut = [0, 0];
    for work in work {
        for (count, is_cut) in cut.iter_mut().zip(work.await) {
            *count += usize::from(is_cut);
        }
    }
    check_mail(&store, account).await;
    let destroyed = check_changes(root, &store, changed).await;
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
        builds_cut: cut[0],
        merges_cut: cut[1],
    };
    close(store, directory).await;
    seen
}

#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn deliveries_survive_forced_kills() {
    let kills = std::env::var(KILLS).map_or(DEFAULT_KILLS, |kills| kills.parse().expect("kills"));
    let seed = std::env::var(SEED).map_or_else(
        |_| SystemClock.now_unix_ms().cast_unsigned(),
        |seed| seed.parse().expect("the seed is a number"),
    );
    println!("deliveries: seed {seed} (replay with {SEED}={seed})");
    let mut rng = Rng(seed);
    let runtime = runtime();
    let mut total = Seen::default();
    let mut kill = 0;
    let goes_on = |kill, total: &Seen| {
        kill < kills || (!total.has_all() && kill < KILLS_AT_MOST_TIMES * kills)
    };
    while goes_on(kill, &total) {
        let site = Site::new(kill);
        let mut seen = Seen::default();
        // Past the kills asked for, a whole directory at a time.
        let until = if kill < kills {
            kills.min(kill + KILLS_PER_SITE)
        } else {
            kill + KILLS_PER_SITE
        };
        while kill < until {
            let after = Duration::from_millis(rng.below(DELIVERING_WITHIN_MS) as u64);
            println!("kill {kill}: after {after:?}");
            run_and_kill(&site.0, after);
            seen = runtime.block_on(check(&site.0));
            total.builds_cut += seen.builds_cut;
            total.merges_cut += seen.merges_cut;
            if kill % REBUILT_EVERY == 1 {
                runtime.block_on(drop_the_indexes(&site.0));
            }
            kill += 1;
        }
        total.delivered += seen.delivered;
        total.committed += seen.committed;
        total.lost += seen.lost;
        total.destroyed += seen.destroyed;
    }
    println!(
        "deliveries: {kill} kills, {} messages, {} of them never answered, {} deliveries cut, \
         {} messages of the other account destroyed, {} builds and {} merges of an index cut",
        total.delivered,
        total.committed,
        total.lost,
        total.destroyed,
        total.builds_cut,
        total.merges_cut
    );
    assert!(
        total.has_all(),
        "nothing was delivered or destroyed, or no kill landed in a delivery, a build or a merge"
    );
}

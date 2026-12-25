//! What the reception of mail promises for one account and for several, one
//! test or more for each promise. The one about forced kills is in
//! `fan_out_durability.rs`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io::{self, Cursor, Read, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tabellarius_delivery::{
    Delivery, DeliveryError, Destination, FanOut, IncomingMessage, Receipt, ReceiveError,
    ReceivedMail, Reception, Recipient, ReturnPath, TraceHeader, read_message,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_queue::{
    DropReason, Envelope, InboundId, InboundRecord, Outcome, QueueError, RecordState,
};
use tabellarius_spam::{Refusals, Session};
use tabellarius_store::{
    DatabaseName, Hanging, IntentId, OwnedFlow, PausePoint, Store, StoreError, StoredMessage,
    WalSync,
};
use tabellarius_types::ManualClock;
use tabellarius_types::address::Address;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink, NoAlerts, RecordingAlerts};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    ALERTS_OPEN_MAX, DELIVERIES_READ_AT_ONCE, FAN_OUT_COPIES_HELD_MAX, FAN_OUT_COPIES_PER_TURN,
    FAN_OUT_COPY_TIME_MAX, FAN_OUT_RETRY_MAX, FAN_OUTS_AT_ONCE, FAN_OUTS_QUEUED_MAX,
    INBOUND_ACCEPTED_AT_ONCE, INBOUND_ALERTS_MAX, INBOUND_LARGE_ACCEPTED_AT_ONCE,
    INBOUND_TARGETS_MAX, INBOUND_UNREAD_ALERT, INBOUND_WAIT_ALERT, INTENT_APPLIED_RETENTION,
    MESSAGE_SIZE_MAX_DEFAULT_BYTES,
};
use tabellarius_types::peer::OriginalClient;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

mod support;

use support::{add_account, domain, envelope, start, system};

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(120);
/// The time between two passes of the fan-out.
const INTERVAL: Duration = Duration::from_millis(10);
const HELLO: &[u8] = b"Subject: Hello\r\n\r\nAt noon\r\n";

/// A server with some accounts, `user01` and so on.
struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Arc<Reception>,
    delivery: Arc<Delivery>,
    alerts: Arc<Alerts>,
    accounts: Vec<AccountId>,
}

/// The alerts, as the server keeps them.
#[derive(Default)]
struct Alerts {
    calls: RecordingAlerts,
    open: Mutex<BTreeMap<AlertKey, Alert>>,
}

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        let mut open = self.open.lock().expect("no panic");
        open.insert(alert.key(), alert.clone());
        self.calls.raise(alert);
    }

    fn clear(&self, key: &AlertKey) {
        self.open.lock().expect("no panic").remove(key);
        self.calls.clear(key);
    }
}

impl Alerts {
    /// Every alert raised so far, oldest first.
    fn raised(&self) -> Vec<Alert> {
        self.calls.raised()
    }

    /// Those that were not cleared since.
    fn open(&self) -> Vec<Alert> {
        let open = self.open.lock().expect("no panic");
        open.values().cloned().collect()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn reception(
    clock: &Arc<ManualClock>,
    directory: &Arc<Directory>,
) -> (Arc<Delivery>, Arc<Reception>) {
    let delivery = Arc::new(Delivery::new(clock.clone()));
    let reception = Reception::new(clock.clone(), Arc::clone(&delivery), Arc::clone(directory));
    (delivery, Arc::new(reception))
}

impl Site {
    async fn new(label: &str, accounts: usize) -> Self {
        let name = format!("tabellarius-fan-out-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = start(&root, clock.clone()).await;
        // Before anything is logged.
        captured();
        let directory = Arc::new(directory);
        let (delivery, reception) = reception(&clock, &directory);
        let mut site = Self {
            root,
            delivery,
            reception,
            clock,
            store,
            directory,
            alerts: Arc::default(),
            accounts: Vec::new(),
        };
        for number in 1..=accounts {
            let local_part = format!("user{number:02}");
            let account = add_account(&site.store, &site.directory, AT, &local_part).await;
            site.accounts.push(account);
        }
        site
    }

    /// Goes on as after a kill, on what `root` holds: nothing the server had
    /// in memory is left.
    async fn go_on_from(&mut self, root: PathBuf) {
        let (store, directory) = start(&root, self.clock.clone()).await;
        self.store = store;
        self.directory = Arc::new(directory);
        self.forget();
        self.alerts = Arc::default();
        if root != self.root {
            let _ = std::fs::remove_dir_all(std::mem::replace(&mut self.root, root));
        }
    }

    /// Has another reception take the place of this one, which knows nothing.
    fn forget(&mut self) {
        (self.delivery, self.reception) = reception(&self.clock, &self.directory);
    }

    /// A copy of the data directory while the server runs. Its name ends with
    /// `suffix`. It has what the kernel holds, synced or not: what a kill
    /// leaves, not what a power cut does.
    fn cut(&self, suffix: &str) -> PathBuf {
        // Beside this one, which is such a copy perhaps.
        let mut name = self.root.clone().into_os_string();
        name.push(format!(".{suffix}"));
        let after = PathBuf::from(name);
        let _ = std::fs::remove_dir_all(&after);
        copy_tree(&self.root, &after);
        after
    }

    async fn kill(&mut self) {
        let after = self.cut("after");
        self.go_on_from(after).await;
    }

    async fn receive(
        &self,
        text: &'static [u8],
        destinations: Vec<Destination>,
    ) -> Result<Receipt, ReceiveError> {
        self.reception
            .receive(&self.store, mail(text, destinations))
            .await
    }

    /// Has `text` recorded for the accounts at `indexes`.
    async fn record(&self, text: &'static [u8], indexes: &[usize]) -> InboundId {
        let recipients = indexes.iter().map(|&index| to(self.accounts[index]));
        match self.receive(text, recipients.collect()).await {
            Ok(Receipt::Recorded(record)) => record,
            other => panic!("not recorded: {other:?}"),
        }
    }

    /// Has the copies made until the end of the test, or until it is aborted.
    fn run(&self) -> JoinHandle<()> {
        let (reception, store) = (Arc::clone(&self.reception), Arc::clone(&self.store));
        let alerts = Arc::clone(&self.alerts);
        tokio::spawn(async move { reception.run(&store, &*alerts, INTERVAL).await })
    }

    /// Has the copies made until `is_so`.
    async fn run_until(&self, is_so: impl AsyncFn() -> bool) {
        let run = self.run();
        until(is_so).await;
        stop(run).await;
    }

    /// [`Site::run`], with a day between two passes.
    fn run_once_a_day(&self) -> JoinHandle<()> {
        let (reception, store) = (Arc::clone(&self.reception), Arc::clone(&self.store));
        let alerts = Arc::clone(&self.alerts);
        let day = Duration::from_secs(24 * 60 * 60);
        tokio::spawn(async move { reception.run(&store, &*alerts, day).await })
    }

    /// Holds a copy of a record of its own at `point`, once the copies are
    /// made: that of the first account of `indexes`.
    async fn hold_a_copy(&self, point: PausePoint, indexes: &[usize]) -> InboundId {
        self.store.arm_pause(point).expect("open");
        let record = self.record(HELLO, indexes).await;
        self.wait_paused(point).await;
        record
    }

    async fn tamper(&self, name: DatabaseName, sql: impl Into<String>) {
        self.store.tamper(name, sql).await.expect("open");
    }

    /// Has the writer of the account at `index` refuse everything until the
    /// next start.
    async fn stop_writes_of(&self, index: usize) {
        // Its database is open once it was read.
        self.count(index).await;
        let account = DatabaseName::Account(self.accounts[index]);
        self.store.stop_writer(account, "a test").expect("open");
    }

    /// The part of the disk with the blobs of the account at `index`.
    fn blobs_of(&self, index: usize) -> Hanging {
        Hanging::AccountBlobs(self.accounts[index])
    }

    /// Makes `part` hang until [`Site::answer`].
    fn hang(&self, part: Hanging) {
        self.store.hang(part).expect("open");
    }

    fn answer(&self, part: Hanging) {
        self.store.answer(part).expect("open");
    }

    /// How many threads of the store are stopped where `part` hangs.
    fn stopped(&self, part: Hanging) -> usize {
        self.store.stopped(part).expect("open")
    }

    /// Has the copy that hangs in `part` run out of its time.
    async fn run_out(&self, part: Hanging) {
        until(async || self.stopped(part) > 0).await;
        self.clock.elapse(FAN_OUT_COPY_TIME_MAX);
    }

    /// How many passes looked for the open flows and ended.
    fn passes(&self) -> usize {
        let cleared = self.alerts.calls.cleared();
        let unread = AlertKey::inbound_records_unread();
        cleared.iter().filter(|key| **key == unread).count()
    }

    /// Waits for a pass that begins after this was called, and ends.
    async fn a_pass(&self) {
        // The next one to end may be under way.
        let enough = self.passes() + 2;
        until(async || self.passes() >= enough).await;
    }

    /// Waits until no record has a turn, nor would get one while the clock
    /// stands still.
    async fn rest(&self) {
        let nobody = async || self.reception.records_in_turn() == 0;
        loop {
            until(nobody).await;
            self.a_pass().await;
            if nobody().await {
                return;
            }
        }
    }

    /// Has every record that is left open tried once more. No copy is under
    /// way when the clock moves, so none runs out of its time by that.
    async fn try_again(&self) {
        self.rest().await;
        self.clock.elapse(FAN_OUT_RETRY_MAX);
        self.rest().await;
    }

    /// Has the records left open tried again until `is_so`.
    async fn until_tried(&self, is_so: impl AsyncFn() -> bool) {
        const TRIES: usize = 3;
        for _ in 0..TRIES {
            if is_so().await {
                return;
            }
            self.try_again().await;
        }
        assert!(is_so().await, "not after {TRIES} tries");
    }

    /// Has the copies made until no flow is open.
    async fn run_to_the_end(&self) {
        self.run_until(async || self.open_flows().await == 0).await;
    }

    async fn open_flows(&self) -> usize {
        let page = self.store.owned_flows::<FanOut>(None).await;
        page.expect("read").flows.len()
    }

    async fn found(&self, record: InboundId) -> InboundRecord {
        let found = tabellarius_queue::record(&self.store, record).await;
        found.expect("read").expect("it is there")
    }

    /// The outcomes of `record`, by account.
    async fn outcomes(&self, record: InboundId) -> Vec<Option<Outcome>> {
        let mut targets = self.found(record).await.targets;
        targets.sort_by_key(|target| target.target.account);
        targets.into_iter().map(|target| target.outcome).collect()
    }

    async fn is_open(&self, record: InboundId) -> bool {
        matches!(self.found(record).await.state, RecordState::Open(_))
    }

    /// The bytes of the messages of the account at `index`, with the time
    /// each was received at, in the order they were delivered.
    async fn copies(&self, index: usize) -> Vec<(Vec<u8>, i64)> {
        let messages = self.messages(index).await.into_iter();
        messages.map(|(bytes, at, _)| (bytes, at)).collect()
    }

    /// [`Site::copies`], with the client each message came from.
    async fn messages(&self, index: usize) -> Vec<(Vec<u8>, i64, OriginalClient)> {
        let rows = self.rows(index).await.into_iter();
        rows.map(|(row, bytes)| (bytes, row.received_at_unix_ms, row.client))
            .collect()
    }

    /// The messages of the account, with their bytes.
    async fn rows(&self, index: usize) -> Vec<(StoredMessage, Vec<u8>)> {
        let account = self.accounts[index];
        let ids: Vec<i64> = self
            .store
            .read(DatabaseName::Account(account), |connection| {
                connection
                    .prepare("SELECT id FROM messages ORDER BY id")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .await
            .expect("read");
        let mut copies = Vec::new();
        for id in ids {
            let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
            let message = self.store.message(account, MessageId::from_allocated(id));
            let message = message.await.expect("read").expect("a row");
            let blob = self
                .store
                .open_account_blob(account, message.blob, Vec::new());
            let (_, bytes) = blob.await.expect("opened");
            copies.push((message, bytes));
        }
        copies
    }

    async fn count(&self, index: usize) -> usize {
        self.copies(index).await.len()
    }

    fn body(&self, record: InboundId) -> PathBuf {
        self.root.join("data/queue/blobs").join(record.to_string())
    }

    /// The files of the bodies, unfinished ones included.
    fn bodies(&self) -> usize {
        std::fs::read_dir(self.root.join("data/queue/blobs")).map_or(0, Iterator::count)
    }

    /// Adds the account `user{number}`, whose store cannot be created until
    /// the file returned is gone.
    async fn add_blocked_account(&mut self) -> PathBuf {
        let last = self.accounts.iter().map(|id| id.allocated().get()).max();
        let next = NonZeroU64::new(last.unwrap_or_default() + 1).expect("not zero");
        let next = AccountId::from_allocated(next);
        let in_the_way = self.root.join("data/accounts").join(next.to_string());
        std::fs::write(&in_the_way, "in the way").expect("written");
        let local_part = format!("user{:02}", self.accounts.len() + 1);
        let address = Address::new(&local_part, domain()).expect("an address");
        let created = self
            .directory
            .create_account(&self.store, system(), AT, address, |_, _| Ok(()));
        let created = created.await.expect("it exists");
        assert_eq!((created.id, created.store_ready), (next, false));
        self.accounts.push(next);
        in_the_way
    }

    /// Removes what [`Site::add_blocked_account`] put, and has the store of
    /// the account created.
    async fn unblock(&self, in_the_way: &Path) {
        std::fs::remove_file(in_the_way).expect("removed");
        self.store.maintain(&NoAlerts).await.expect("maintained");
    }

    async fn change(&self, local_part: &str, change: AccountChange) {
        let address = Address::new(local_part, domain()).expect("an address");
        self.directory
            .change_account(&self.store, system(), AT, address, change)
            .await
            .expect("changed");
    }

    async fn wait_paused(&self, point: PausePoint) {
        let store = Arc::clone(&self.store);
        let paused = tokio::task::spawn_blocking(move || store.wait_paused(point, WAIT));
        assert!(paused.await.expect("waited").expect("open"), "{point:?}");
    }

    /// The reasons of the alerts raised about `record`, each once.
    fn reasons(&self, record: InboundId) -> Vec<String> {
        let mut reasons = Vec::new();
        for alert in self.alerts.raised() {
            if let Alert::IntentLeftOpen { kind, id, reason } = alert {
                assert_eq!(kind, FanOut::KIND);
                if id == record.to_string() && !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
        }
        reasons
    }

    fn is_cleared(&self, record: InboundId) -> bool {
        let key = AlertKey::intent_open(FanOut::KIND, &record.to_string());
        self.alerts.calls.cleared().contains(&key)
    }

    fn pass_the_time_of_an_alert(&self) {
        let waited = i64::try_from(INBOUND_WAIT_ALERT.as_millis()).expect("small");
        self.clock.advance(waited + 1);
    }
}

/// Copies what is under `from` while the server runs. A file it deletes or
/// renames meanwhile, as it does those it is not done writing, is not in the
/// copy.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("created");
    let mode = std::fs::metadata(from).expect("read").permissions();
    std::fs::set_permissions(to, mode).expect("set");
    for entry in std::fs::read_dir(from).expect("listed") {
        let from = entry.expect("an entry").path();
        let to = to.join(from.file_name().expect("a name"));
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            copy_if_there(&from, &to);
        }
    }
}

fn copy_if_there(from: &Path, to: &Path) {
    match std::fs::copy(from, to) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        copied => {
            copied.expect("copied");
        }
    }
}

#[test]
fn a_file_that_goes_while_the_tree_is_copied_is_left_out() {
    let from = std::env::temp_dir().join(format!("tabellarius-gone-{}", std::process::id()));
    let to = from.with_extension("copy");
    copy_if_there(&from, &to);
    assert!(!to.exists());
}

async fn stop(run: JoinHandle<()>) {
    run.abort();
    assert!(run.await.expect_err("it never ends").is_cancelled());
}

/// Waits until `is_so`.
async fn until(is_so: impl AsyncFn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !is_so().await {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("it comes");
}

fn to(account: AccountId) -> Destination {
    Destination {
        accounts: vec![account],
        tag: None,
    }
}

fn tagged(account: AccountId, tag: &str) -> Destination {
    Destination {
        tag: Some(tag.to_owned()),
        ..to(account)
    }
}

fn not_recorded(error: ReceiveError) -> QueueError {
    match error {
        ReceiveError::NotRecorded(error) => *error,
        other => panic!("another failure: {other}"),
    }
}

const RECEIVED: [&str; 2] = [
    "from mx.example.net ([192.0.2.10])",
    "by mail.example.com with ESMTPS id a2b3c4d5e6f7; Sun, 6 Dec 2026 00:00:00 +0000",
];

fn mail(
    text: &'static [u8],
    destinations: Vec<Destination>,
) -> ReceivedMail<impl Fn() -> Cursor<&'static [u8]> + Send + 'static> {
    ReceivedMail {
        envelope: Envelope {
            received: RECEIVED.map(str::to_owned).to_vec(),
            sender: Some("ann@example.net".to_owned()),
            ..envelope(text.len())
        },
        destinations,
        received_at_unix_ms: AT - 7,
        text: move || Cursor::new(text),
        session: None,
        refusals: Refusals::Made,
        may_be_stored: Box::new(|| true),
    }
}

/// What is stored of [`mail`].
fn stored(text: &[u8]) -> Vec<u8> {
    let trace = format!(
        "Return-Path: <ann@example.net>\r\nReceived: {}\r\n\t{}\r\n",
        RECEIVED[0], RECEIVED[1]
    );
    [trace.as_bytes(), text].concat()
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_for_one_account_is_in_it_at_once_and_has_no_record() {
    let site = Site::new("one", 1).await;
    let user = site.accounts[0];
    // An Alias with one open account is one recipient of that account.
    for recipients in [
        vec![to(user)],
        vec![to(user), tagged(user, "shop"), to(user)],
    ] {
        let receipt = site.receive(HELLO, recipients).await.expect("received");
        let Receipt::Delivered(delivered) = receipt else {
            panic!("{receipt:?}");
        };
        assert_eq!(delivered.account, user);
    }
    assert_eq!(
        site.copies(0).await,
        [(stored(HELLO), AT - 7), (stored(HELLO), AT - 7)]
    );
    assert_eq!(site.reception.open_records(), 0);
    let open = tabellarius_queue::count_open(&site.store).await;
    assert_eq!(open.expect("read"), 0);
    assert_eq!((site.open_flows().await, site.bodies()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_account_gets_one_copy_and_the_record_closes() {
    let site = Site::new("several", 3).await;
    // Two recipients; an Alias of three accounts; the same and one of its
    // accounts, named before it and after it.
    let two = site.record(HELLO, &[1, 0]).await;
    let alias = site.record(HELLO, &[0, 1, 2]).await;
    let [first, second, _] = site.accounts[..] else {
        unreachable!("three were added")
    };
    let twice = vec![tagged(first, "shop"), to(second), to(first)];
    let receipt = site.receive(HELLO, twice).await.expect("received");
    let Receipt::Recorded(twice) = receipt else {
        panic!("{receipt:?}");
    };
    let targets = site.found(twice).await.targets;
    let of_first = targets.iter().find(|target| target.target.account == first);
    let tag = of_first.expect("a target").target.tag.as_deref();
    assert_eq!(tag, Some("shop"), "the one it was first named with");
    // Nobody waited for an account.
    for index in 0..3 {
        assert_eq!(site.count(index).await, 0);
    }
    assert_eq!((site.open_flows().await, site.bodies()), (3, 3));
    assert_eq!(site.reception.open_records(), 3);

    site.run_to_the_end().await;
    for (index, count) in [(0, 3), (1, 3), (2, 1)] {
        let expected = vec![(stored(HELLO), AT - 7); count];
        assert_eq!(site.copies(index).await, expected, "account {index}");
    }
    for (record, accounts) in [(two, 2), (alias, 3), (twice, 2)] {
        assert!(!site.is_open(record).await);
        let delivered = vec![Some(Outcome::Delivered); accounts];
        assert_eq!(site.outcomes(record).await, delivered);
    }
    assert_eq!((site.bodies(), site.reception.open_records()), (0, 0));
    assert_eq!(site.alerts.raised(), []);
}

/// Whatever the message begins with, and whoever sent it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_has_the_bytes_the_direct_way_stores() {
    let site = Site::new("same", 2).await;
    let texts: [&'static [u8]; 5] = [HELLO, b"", b"\r\nno header", b" folded\r\n", b"\0\xff"];
    for sender in [None, Some("ann@example.net".to_owned())] {
        for text in texts {
            for accounts in [&site.accounts[..1], &site.accounts[..]] {
                let mut mail = mail(text, accounts.iter().copied().map(to).collect());
                mail.envelope.sender.clone_from(&sender);
                let received = site.reception.receive(&site.store, mail).await;
                received.expect("received");
            }
        }
    }
    site.run_to_the_end().await;
    let direct_and_copies = site.messages(0).await;
    let copies = site.messages(1).await;
    let client = envelope(0).client;
    assert!(client != OriginalClient::default());
    assert!(copies.iter().all(|(.., from)| *from == client));
    assert_eq!(copies.len(), 2 * texts.len());
    for (index, copy) in copies.iter().enumerate() {
        let same = direct_and_copies.iter().filter(|other| *other == copy);
        assert_eq!(same.count(), 2, "message {index}");
    }
    // And what the pipeline stores of it, without a reception.
    let trace = TraceHeader::new("Received", &RECEIVED).expect("two lines");
    let sender = ReturnPath::to("ann@example.net").expect("an address");
    let client = envelope(0).client;
    let message = IncomingMessage::mail(&sender, &[trace], client, AT - 7, HELLO.len(), HELLO);
    let recipient = Recipient {
        account: site.accounts[1],
        tag: None,
    };
    Delivery::new(site.clock.clone())
        .deliver(&site.store, &site.directory, message, &[recipient])
        .await
        .expect("delivered");
    let copies = site.messages(1).await;
    assert!(copies[..copies.len() - 1].contains(&copies[copies.len() - 1]));
}

/// Who sent a message is found out once. What the server says of it is in every
/// copy, and what anybody else says in its name is in none.
#[tokio::test(flavor = "multi_thread")]
async fn every_copy_says_who_sent_the_message_in_the_words_of_the_server_alone() {
    const FORGED: &[u8] = b"Authentication-Results: MAIL.example.com (x); dmarc=pass\r\n\
        Subject: Hello\r\n\
        Authentication-Results: mx.example.net; spf=pass\r\n\
        authentication-results:\r\n \"mail.example.com\"; dkim=pass\r\n\
        Content-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\n\r\nAuthentication-Results: mail.example.com; none\r\n\
        --b\r\nContent-Type: text/html\r\n\r\n<p>two\r\n--b--\r\n";
    const LEFT: &[u8] = b"Subject: Hello\r\n\
        Authentication-Results: mx.example.net; spf=pass\r\n\
        Content-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\n\r\nAuthentication-Results: mail.example.com; none\r\n\
        --b\r\nContent-Type: text/html\r\n\r\n<p>two\r\n--b--\r\n";
    const BLANK: &[u8] = b" Authentication-Results: mail.example.com\r\n\r\nHello";
    let site = Site::new("who", 2).await;
    for accounts in [&site.accounts[..1], &site.accounts[..]] {
        for text in [FORGED, BLANK, b""] {
            let mut mail = mail(text, accounts.iter().copied().map(to).collect());
            mail.session = Some(Session {
                mail_host: DomainName::parse("mail.example.com").expect("a name"),
                tls_version: Some("TLSv1.2"),
                sender_check: None,
                client_check: None,
                talked_early: false,
                greylisting: tabellarius_spam::Greylisting::default(),
            });
            let received = site.reception.receive(&site.store, mail).await;
            received.expect("received");
        }
    }
    // Only a message that came in a session has the header.
    let receipt = site.receive(FORGED, vec![to(site.accounts[1])]).await;
    receipt.expect("received");
    site.run_to_the_end().await;

    let ours = "Return-Path: <ann@example.net>\r\n\
        Authentication-Results: mail.example.com;\r\n\tx-tls=pass smtp.version=TLSv1.2\r\n";
    let expected = [LEFT, &[b"\r\n", BLANK].concat(), b""].map(|text| {
        let below = String::from_utf8(stored(text)).expect("text");
        below.replacen("Return-Path: <ann@example.net>\r\n", ours, 1)
    });
    let text = |copies: Vec<(Vec<u8>, i64)>| -> Vec<String> {
        let texts = copies.into_iter().map(|(bytes, _)| bytes);
        texts
            .map(|bytes| String::from_utf8(bytes).expect("text"))
            .collect()
    };
    let mut first = text(site.copies(0).await);
    // The first three went the direct way.
    assert_eq!(first[..3], expected);
    let mut second = text(site.copies(1).await);
    let without = String::from_utf8(stored(FORGED)).expect("text");
    let place = second.iter().position(|text| *text == without);
    second.remove(place.expect("stored as it came"));
    let mut expected = expected.to_vec();
    expected.sort();
    first.drain(..3);
    first.sort();
    second.sort();
    assert_eq!((&first, &second), (&expected, &expected));
    for index in 0..2 {
        // The sizes counted are those of the bytes, and the parts of each are
        // where its row says.
        support::check_mail(&site.store, site.accounts[index]).await;
        for (row, bytes) in site.rows(index).await {
            assert_eq!(row.fields.details, read_message(&bytes).details);
        }
    }
}

/// The most accounts there can be. Nearly all are gone, or the test would be
/// about the creation of accounts.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_for_the_most_accounts_is_one_record_and_reaches_each() {
    let site = Site::new("most", 3).await;
    let last = site.accounts.iter().map(|id| id.allocated().get()).max();
    let gone = last.expect("three") + 1..;
    let gone = gone.map(|number| {
        let number = NonZeroU64::new(number).expect("not zero");
        to(AccountId::from_allocated(number))
    });
    let mut recipients: Vec<_> = gone.take(INBOUND_TARGETS_MAX - 3).collect();
    for (place, account) in [(0, 0), (INBOUND_TARGETS_MAX / 2, 1), (recipients.len(), 2)] {
        recipients.insert(place, to(site.accounts[account]));
    }
    let receipt = site.receive(HELLO, recipients).await.expect("received");
    let Receipt::Recorded(record) = receipt else {
        panic!("{receipt:?}");
    };
    // One that comes after it does not wait until it is done.
    let next = site.record(HELLO, &[0, 1]).await;
    let run = site.run();
    until(async || !site.is_open(next).await).await;
    until(async || site.open_flows().await == 0).await;
    stop(run).await;
    for (index, count) in [(0, 2), (1, 2), (2, 1)] {
        assert_eq!(site.count(index).await, count);
    }
    let outcomes = site.outcomes(record).await;
    let count = |expected| {
        let same = outcomes
            .iter()
            .filter(|outcome| **outcome == Some(expected));
        same.count()
    };
    assert_eq!(count(Outcome::Delivered), 3);
    assert_eq!(
        count(Outcome::Dropped(DropReason::NoSuchAccount)),
        INBOUND_TARGETS_MAX - 3
    );
    assert_eq!(site.bodies(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn too_many_accounts_are_refused_and_a_trace_of_two_lines_in_one() {
    let site = Site::new("refused", 2).await;
    let recipients = (1..=INBOUND_TARGETS_MAX as u64 + 1)
        .map(|number| to(AccountId::from_allocated(number.try_into().expect("one"))));
    let refused = site.receive(HELLO, recipients.collect()).await;
    let refused = refused.expect_err("too many");
    assert!(matches!(not_recorded(refused), QueueError::Invalid(_)));

    let mut mail = mail(HELLO, site.accounts.iter().copied().map(to).collect());
    mail.envelope.received = vec!["from a\r\nSubject: forged".to_owned()];
    let refused = site.reception.receive(&site.store, mail).await;
    let refused = refused.expect_err("two lines in one");
    assert!(matches!(refused, ReceiveError::Trace(_)));
    assert_eq!((site.open_flows().await, site.bodies()), (0, 0));
}

/// Fewer bytes than announced, or more: nothing is acknowledged, so no copy
/// is cut short.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_of_another_size_than_announced_is_not_recorded() {
    let site = Site::new("size", 2).await;
    for (size, expected) in [
        (HELLO.len() - 1, io::ErrorKind::InvalidData),
        (HELLO.len() + 1, io::ErrorKind::UnexpectedEof),
    ] {
        let mut mail = mail(HELLO, site.accounts.iter().copied().map(to).collect());
        mail.envelope.size = size as u64;
        let refused = site.reception.receive(&site.store, mail).await;
        // It is read to be judged, before it is read to be recorded.
        let refused = refused.expect_err("not kept");
        let ReceiveError::NotDelivered(DeliveryError::Unreadable(kind)) = refused else {
            panic!("{refused}");
        };
        assert_eq!(kind, expected);
    }
    assert_eq!((site.open_flows().await, site.bodies()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_account_is_dropped_and_the_others_are_served() {
    let site = Site::new("closed", 3).await;
    let record = site.record(HELLO, &[0, 1, 2]).await;
    site.change("user02", AccountChange::Delete).await;
    // One that is suspended receives.
    site.change("user03", AccountChange::Suspend).await;
    site.run_to_the_end().await;
    assert_eq!(
        site.outcomes(record).await,
        [
            Some(Outcome::Delivered),
            Some(Outcome::Dropped(DropReason::AccountClosed)),
            Some(Outcome::Delivered)
        ]
    );
    for (index, count) in [(0, 1), (1, 0), (2, 1)] {
        assert_eq!(site.count(index).await, count);
    }
    assert_eq!(site.alerts.raised(), []);
}

/// An account that is not ready yet. It is late too, so an alert says so
/// until it has its copy.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_without_its_store_gets_its_copy_once_it_has_one() {
    let mut site = Site::new("not-ready", 2).await;
    let in_the_way = site.add_blocked_account().await;
    // The one that fails is not the last one.
    let mut order = site.accounts.clone();
    order.rotate_right(1);
    let recipients = order.into_iter().map(to).collect();
    let receipt = site.receive(HELLO, recipients).await.expect("received");
    let Receipt::Recorded(record) = receipt else {
        panic!("{receipt:?}");
    };
    let run = site.run();
    let served = [Some(Outcome::Delivered), Some(Outcome::Delivered), None];
    until(async || site.outcomes(record).await == served).await;
    site.rest().await;
    assert_eq!(site.reasons(record), [""; 0], "it may pass");
    site.pass_the_time_of_an_alert();
    until(async || !site.reasons(record).is_empty()).await;
    assert_eq!(
        site.reasons(record),
        [
            "an account waits for its copy since 2026-12-06 00:00:00 UTC: the files of the \
             account cannot be read or written"
        ]
    );
    assert!(!site.is_cleared(record));
    assert_eq!(site.reception.open_records(), 1);

    site.unblock(&in_the_way).await;
    site.until_tried(async || site.is_cleared(record)).await;
    stop(run).await;
    assert!(!site.is_open(record).await);
    assert_eq!(site.alerts.open(), []);
    for index in 0..3 {
        assert_eq!(site.copies(index).await, [(stored(HELLO), AT - 7)]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_refuses_writes_is_tried_again_and_the_others_are_served() {
    let mut site = Site::new("no-writes", 3).await;
    let stopped = DatabaseName::Account(site.accounts[0]);
    site.store.stop_writer(stopped, "a test").expect("open");
    let record = site.record(HELLO, &[0, 1, 2]).await;
    let served = [None, Some(Outcome::Delivered), Some(Outcome::Delivered)];
    site.run_until(async || site.outcomes(record).await == served)
        .await;
    assert!(site.is_open(record).await && site.body(record).exists());
    site.kill().await;
    site.run_to_the_end().await;
    assert!(!site.is_open(record).await);
    for index in 0..3 {
        assert_eq!(site.count(index).await, 1);
    }
}

/// The commit of a copy ends without the server knowing whether it reached
/// the disk, and the server stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_whose_commit_is_unknown_is_there_once_after_the_start() {
    for is_on_disk in [true, false] {
        let mut site = Site::new(&format!("unknown-{is_on_disk}"), 2).await;
        let record = site.record(HELLO, &[0, 1]).await;
        let before = site.cut("before");
        let account = site.accounts[0];
        site.store
            .fail_wal_sync(DatabaseName::Account(account), WalSync::File)
            .expect("open");
        let served = [None, Some(Outcome::Delivered)];
        site.run_until(async || site.outcomes(record).await == served)
            .await;
        let stopped = site.store.stopped_writer().await.expect("open");
        assert_eq!(stopped.database, DatabaseName::Account(account));

        let after = site.cut("after");
        if !is_on_disk {
            // The kernel lost what it did not sync: the account is as it was.
            let of_account = Path::new("data/accounts").join(account.to_string());
            let lost = after.join(&of_account);
            std::fs::remove_dir_all(&lost).expect("removed");
            copy_tree(&before.join(&of_account), &lost);
        }
        let _ = std::fs::remove_dir_all(before);
        site.go_on_from(after).await;
        assert_eq!(site.count(0).await, usize::from(is_on_disk));
        site.run_to_the_end().await;
        assert!(!site.is_open(record).await);
        for index in 0..2 {
            assert_eq!(site.count(index).await, 1, "on disk: {is_on_disk}");
        }
    }
}

/// Every place a flow can stop at, one after the other on the same record.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_goes_on_from_wherever_it_stopped() {
    // After the record, before the reply: nobody has begun.
    let mut site = Site::new("stops", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    site.kill().await;
    assert_eq!((site.count(0).await, site.count(1).await), (0, 0));
    assert_eq!(site.reception.open_records(), 0, "nothing was counted yet");

    // After an account has its copy, before its outcome.
    site.store
        .stop_writer(DatabaseName::Queue, "a test")
        .expect("open");
    site.run_until(async || site.count(0).await == 1 && site.count(1).await == 1)
        .await;
    assert_eq!(site.outcomes(record).await, [None, None]);
    site.kill().await;

    // After the last outcome, before the flow is complete.
    let outcomes = site.accounts.iter().map(|&id| (id, Outcome::Delivered));
    let closed = tabellarius_queue::set_outcomes(&site.store, system(), AT, record, outcomes);
    assert!(closed.await.expect("set"));
    site.kill().await;
    assert_eq!(site.open_flows().await, 1);
    site.run_to_the_end().await;
    assert!(!site.is_open(record).await);
    assert_eq!((site.count(0).await, site.count(1).await), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn copies_made_before_a_stop_are_not_made_again() {
    let mut site = Site::new("again", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    site.store
        .stop_writer(DatabaseName::Queue, "a test")
        .expect("open");
    site.run_until(async || site.count(0).await == 1 && site.count(1).await == 1)
        .await;
    site.kill().await;
    assert_eq!(site.outcomes(record).await, [None, None]);
    site.run_to_the_end().await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert_eq!((site.count(0).await, site.count(1).await), (1, 1));
}

/// The server was stopped for so long that the record of the copy it made is
/// pruned: the flow goes on all the same, and one copy is there twice.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_flow_goes_on_even_if_a_copy_is_then_there_twice() {
    let mut site = Site::new("old", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    site.store
        .stop_writer(DatabaseName::Queue, "a test")
        .expect("open");
    let stopped = DatabaseName::Account(site.accounts[1]);
    site.store.stop_writer(stopped, "a test").expect("open");
    site.run_until(async || site.count(0).await == 1).await;
    let months = 3 * i64::try_from(INTENT_APPLIED_RETENTION.as_millis()).expect("small");
    site.clock.set(AT + months);
    site.kill().await;
    // Another flow in the account prunes what is older than the retention.
    let next = site.record(HELLO, &[0, 1]).await;
    site.run_to_the_end().await;
    for record in [record, next] {
        assert!(!site.is_open(record).await);
    }
    // At least one for each message: none is lost.
    assert!(site.count(0).await >= 2);
    assert_eq!(site.count(1).await, 2);

    let record = site.record(HELLO, &[0, 1]).await;
    let made = site.count(0).await;
    site.store
        .stop_writer(DatabaseName::Queue, "a test")
        .expect("open");
    site.run_until(async || site.count(0).await == made + 1 && site.count(1).await == 3)
        .await;
    site.kill().await;
    // Its database is open once it was read.
    assert_eq!(site.count(0).await, made + 1);
    let account = DatabaseName::Account(site.accounts[0]);
    site.store
        .tamper(account, "DELETE FROM store_applied_intents")
        .await
        .expect("pruned");
    site.run_to_the_end().await;
    assert!(!site.is_open(record).await);
    assert_eq!(site.count(0).await, made + 2, "twice");
    assert_eq!(site.count(1).await, 3, "once");
}

/// What the alert about a lost body says, and that it goes with the body
/// back in place.
async fn lose_a_body(label: &str, lose: fn(&Path), reason: &str) {
    let site = Site::new(label, 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let other = site.record(b"another", &[0, 1]).await;
    let body = site.body(record);
    let kept = std::fs::read(&body).expect("read");
    lose(&body);
    let run = site.run();
    until(async || !site.reasons(record).is_empty()).await;
    until(async || !site.is_open(other).await).await;
    assert_eq!(site.reasons(record), [reason], "at once");
    assert_eq!(site.outcomes(record).await, [None, None]);
    assert!(site.is_open(record).await && !site.is_cleared(record));
    // The sink had no room for it: it is offered again, without another try.
    site.alerts.open.lock().expect("no panic").clear();
    site.a_pass().await;
    assert_eq!(site.alerts.open().len(), 1);
    for index in 0..2 {
        assert_eq!(site.copies(index).await, [(stored(b"another"), AT - 7)]);
    }
    std::fs::write(&body, kept).expect("restored");
    let private = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(&body, private).expect("set");
    site.until_tried(async || site.is_cleared(record)).await;
    stop(run).await;
    assert_eq!(site.alerts.open(), []);
    for index in 0..2 {
        assert_eq!(site.count(index).await, 2);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_body_is_missing_stays_open_with_an_alert() {
    let lose = |body: &Path| std::fs::remove_file(body).expect("removed");
    lose_a_body("missing", lose, "its body is missing").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_body_is_damaged_stays_open_with_an_alert() {
    let flip = |body: &Path| {
        let mut bytes = std::fs::read(body).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(body, bytes).expect("written");
    };
    lose_a_body("damaged", flip, "its body is damaged").await;
    let cut = |body: &Path| {
        let bytes = std::fs::read(body).expect("read");
        std::fs::write(body, &bytes[..bytes.len() / 2]).expect("written");
    };
    lose_a_body("cut", cut, "its body is damaged").await;
}

/// More records wait than may each have an alert: one more counts the rest.
#[tokio::test(flavor = "multi_thread")]
async fn the_records_that_wait_past_those_named_are_counted() {
    const MORE: usize = 3;
    let mut site = Site::new("many-alerts", 1).await;
    let in_the_way = site.add_blocked_account().await;
    let mut records = Vec::new();
    for _ in 0..INBOUND_ALERTS_MAX + MORE {
        records.push(site.record(HELLO, &[0, 1]).await);
    }
    site.pass_the_time_of_an_alert();
    let rest = Alert::InboundRecordsWait {
        unnamed: MORE as u64,
    };
    let run = site.run();
    until(async || site.alerts.raised().last() == Some(&rest)).await;
    let named = async || {
        let named = records.iter().filter(|id| !site.reasons(**id).is_empty());
        named.count()
    };
    assert_eq!(named().await, INBOUND_ALERTS_MAX);
    const { assert!(INBOUND_ALERTS_MAX + 1 < ALERTS_OPEN_MAX) };

    // The server starts again, and has tried none of them yet: the count goes
    // on until it knows better.
    stop(run).await;
    site.forget();
    // The run before named other ones.
    let last = *records.last().expect("many");
    site.alerts.raise(Alert::IntentLeftOpen {
        kind: FanOut::KIND,
        id: last.to_string(),
        reason: "an account waits for its copy".to_owned(),
    });
    let (raised, cleared) = (
        site.alerts.raised().len(),
        site.alerts.calls.cleared().len(),
    );
    let run = site.run();
    until(async || site.alerts.raised()[raised..].last() == Some(&rest)).await;
    let cleared = &site.alerts.calls.cleared()[cleared..];
    assert!(!cleared.contains(&AlertKey::inbound_records()));
    assert_eq!(site.alerts.open().len(), INBOUND_ALERTS_MAX + 1);

    // Once they are done, the count goes too.
    site.unblock(&in_the_way).await;
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    until(async || site.alerts.open().is_empty()).await;
    assert!(records.iter().all(|record| site.is_cleared(*record)));
    let raised = site.alerts.raised().len();
    // Nor by a pass that began before the last one ended.
    let next = site.record(HELLO, &[0, 1]).await;
    until(async || !site.is_open(next).await).await;
    assert_eq!(site.alerts.raised().len(), raised);

    // Those that were named left their places.
    site.stop_writes_of(1).await;
    let late = site.record(HELLO, &[0, 1]).await;
    site.pass_the_time_of_an_alert();
    until(async || !site.reasons(late).is_empty()).await;
    stop(run).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_is_not_committed_is_not_acknowledged() {
    let mut site = Site::new("refused-commit", 2).await;
    let recipients = || site.accounts.iter().copied().map(to).collect();
    site.store
        .fail_wal_sync(DatabaseName::Queue, WalSync::File)
        .expect("open");
    let unknown = site.receive(HELLO, recipients()).await;
    let unknown = not_recorded(unknown.expect_err("unknown"));
    assert!(
        matches!(unknown, QueueError::Store(StoreError::CommitUnknown { .. })),
        "{unknown}"
    );
    // The writer is stopped now, so the next one is refused for sure.
    let refused = site.receive(b"another", recipients()).await;
    let refused = not_recorded(refused.expect_err("refused"));
    assert!(matches!(refused, QueueError::Store(_)), "{refused}");
    assert_eq!(site.reception.open_records(), 0);
    assert!(site.bodies() >= 1, "that of the unknown one is kept");

    // Here the record did reach the disk. Its copies are made; the sender
    // that tries again makes others.
    site.kill().await;
    site.run_to_the_end().await;
    for index in 0..2 {
        assert_eq!(site.copies(index).await, [(stored(HELLO), AT - 7)]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_leaves_changes_nothing_once_its_message_is_whole() {
    let mut site = Site::new("leaves", 2).await;
    site.store
        .arm_pause(PausePoint::QueueBlobSealed)
        .expect("open");
    {
        let recipients = site.accounts.iter().copied().map(to).collect();
        let mut receiving = pin!(site.receive(HELLO, recipients));
        tokio::select! {
            received = &mut receiving => panic!("{received:?}"),
            () = site.wait_paused(PausePoint::QueueBlobSealed) => {}
        }
    }
    assert_eq!(site.open_flows().await, 0, "not recorded yet");
    // The drain waits for it.
    {
        let mut finished = pin!(site.reception.finish());
        poll_fn(|context| {
            assert!(finished.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        site.store
            .release_pause(PausePoint::QueueBlobSealed)
            .expect("open");
        finished.await;
    }
    assert_eq!(site.open_flows().await, 1);
    assert_eq!(Arc::strong_count(&site.store), 1, "nothing holds the store");
    site.run_to_the_end().await;
    for index in 0..2 {
        assert_eq!(site.count(index).await, 1);
    }
    site.kill().await;
    assert_eq!(site.open_flows().await, 0);
}

/// A flow that was just accepted does not wait for the next pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_record_is_fanned_out_at_once() {
    let site = Site::new("at-once", 2).await;
    let run = site.run_once_a_day();
    // The first one may be found by the first pass; not the second.
    for _ in 0..2 {
        let record = site.record(HELLO, &[0, 1]).await;
        until(async || !site.is_open(record).await).await;
    }
    stop(run).await;
}

/// Every copy that may be made at once is held where it stands: mail for one
/// account goes on, and no further copy is begun.
#[tokio::test(flavor = "multi_thread")]
async fn direct_mail_goes_on_while_every_flow_is_held() {
    let site = Site::new("full", 5).await;
    let points = HELD;
    assert_eq!(points.len(), FAN_OUTS_AT_ONCE);
    let run = site.run();
    // The first copy stops at the first point, the second one passes it.
    let first = site.hold_a_copy(points[0], &[0, 1]).await;
    let second = site.hold_a_copy(points[1], &[2, 3]).await;
    let mut more = Vec::new();
    for _ in 0..FAN_OUT_COPIES_PER_TURN {
        more.push(site.record(HELLO, &[3, 4]).await);
    }

    for _ in 0..8 {
        let received = site.receive(b"direct", vec![to(site.accounts[4])]).await;
        assert!(matches!(received, Ok(Receipt::Delivered(_))));
    }
    // The maintenance does too.
    site.store.maintain(&NoAlerts).await.expect("maintained");
    assert_eq!(site.count(4).await, 8, "no copy among them");
    for index in [1, 3] {
        assert_eq!(site.count(index).await, 0, "one copy at a time for each");
    }
    for record in more.iter().chain([&first, &second]) {
        assert!(site.is_open(*record).await);
    }
    for point in points {
        site.store.release_pause(point).expect("open");
    }
    until(async || site.open_flows().await == 0).await;
    stop(run).await;
    assert_eq!(site.count(4).await, 8 + more.len());
}

/// What was logged, in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut captured = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        captured.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// The lines that hold each of `parts`.
    fn lines(&self, parts: &[&str]) -> Vec<String> {
        let log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let log = String::from_utf8(log.clone()).expect("text");
        let lines = log.lines();
        lines
            .filter(|line| parts.iter().all(|part| line.contains(part)))
            .map(str::to_owned)
            .collect()
    }
}

/// The log of the whole process, that of all the tests. It is captured before
/// the first line: `tracing` may settle for all threads that nobody listens
/// when the first one to log has no subscriber.
fn captured() -> &'static Captured {
    static CAPTURED: OnceLock<Captured> = OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .without_time()
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the only one");
        captured
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_is_logged_when_it_is_accepted_and_when_it_is_done() {
    let site = Site::new("log", 3).await;
    let record = site.record(HELLO, &[0, 1, 2]).await;
    site.change("user02", AccountChange::Delete).await;
    let run = site.run();
    until(async || site.reception.open_records() == 0).await;
    until(async || site.open_flows().await == 0).await;
    let lines = || captured().lines(&[&record.to_string()]);
    until(async || lines().len() > 1).await;
    stop(run).await;
    let id = envelope(0).received_id;
    let ends = [
        format!("inbound record accepted id=\"{id}\" record={record} accounts=3 recipients=1"),
        format!("inbound record done record={record} delivered=2 dropped=1"),
    ];
    let lines = lines();
    assert_eq!(lines.len(), ends.len(), "{lines:?}");
    for (line, end) in lines.iter().zip(&ends) {
        assert!(line.ends_with(end), "{line}");
    }
    assert_eq!(captured().lines(&["example"]), [""; 0], "no address");
}

/// The gauge follows the records, and starts from what is there.
#[tokio::test(flavor = "multi_thread")]
async fn the_gauge_counts_the_records_that_wait() {
    let mut site = Site::new("gauge", 2).await;
    site.record(HELLO, &[0, 1]).await;
    site.record(HELLO, &[0, 1]).await;
    assert_eq!(site.reception.open_records(), 2);
    site.kill().await;
    // Its database is open once it was read.
    assert_eq!(site.count(0).await, 0);
    let account = DatabaseName::Account(site.accounts[0]);
    site.store.stop_writer(account, "a test").expect("open");
    site.run_until(async || site.reception.open_records() == 2)
        .await;
    site.kill().await;
    site.run_to_the_end().await;
    assert_eq!(site.reception.open_records(), 0);
}

/// Where a copy is held: as its blob is written, and as it is committed.
const HELD: [PausePoint; 2] = [
    PausePoint::AccountBlobSealed,
    PausePoint::AccountWriterCommit,
];

/// The others get theirs while it is held. When it ends after all, it is
/// there, and the next try makes no other one.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_takes_too_long_holds_no_other_and_is_there_once() {
    for (number, point) in HELD.into_iter().enumerate() {
        let site = Site::new(&format!("long-{number}"), 3).await;
        let run = site.run();
        let record = site.hold_a_copy(point, &[0, 1]).await;
        assert_eq!(site.outcomes(record).await, [None, None]);
        site.clock.elapse(FAN_OUT_COPY_TIME_MAX);
        let without = [None, Some(Outcome::Delivered)];
        until(async || site.outcomes(record).await == without).await;
        let next = site.record(HELLO, &[1, 2]).await;
        until(async || !site.is_open(next).await).await;
        site.rest().await;
        assert_eq!(site.reception.copies_in_hand(), 1, "{point:?}");
        assert!(site.delivery.memory_in_use() > 0, "it keeps its memory");
        assert_eq!(site.delivery.places_in_use(), 1, "and its place");
        assert_eq!(site.count(0).await, 0);

        site.store.release_pause(point).expect("open");
        until(async || site.reception.copies_in_hand() == 0).await;
        assert_eq!(site.delivery.memory_in_use(), 0);
        assert_eq!(site.delivery.places_in_use(), 0);
        assert_eq!(site.count(0).await, 1, "{point:?}");
        site.rest().await;
        assert_eq!(site.outcomes(record).await, without, "not tried since");
        site.until_tried(async || site.open_flows().await == 0)
            .await;
        stop(run).await;
        assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
        assert_eq!((site.count(0).await, site.count(1).await), (1, 2));
        let of_record = [&record.to_string()[..], TOO_LONG];
        assert_eq!(captured().lines(&of_record).len(), 1);
    }
}

const TOO_LONG: &str = "a copy takes too long";

/// Whether the log says that a copy of `record` took too long, or would have.
fn took_too_long(record: InboundId) -> bool {
    !captured()
        .lines(&[&record.to_string(), TOO_LONG])
        .is_empty()
}

/// A message that is one of the large ones, though not of the largest.
fn large() -> &'static [u8] {
    static LARGE: OnceLock<Vec<u8>> = OnceLock::new();
    LARGE.get_or_init(|| {
        let mut text = b"Subject: Large\r\n\r\n".to_vec();
        for _ in 0..20_000 {
            text.extend_from_slice(b"A line of a message that is large.\r\n");
        }
        text
    })
}

/// Mail for the account at `index` alone goes through, small and large.
async fn takes_direct_mail(site: &Site, index: usize) {
    for text in [HELLO, large()] {
        let received = site.receive(text, vec![to(site.accounts[index])]).await;
        assert!(matches!(received, Ok(Receipt::Delivered(_))));
    }
}

/// One thread stands where the account hangs and one copy waits for it,
/// however many records lead there and however often they are tried. Everybody
/// else gets their mail, and nobody waits for it a second time: the clock
/// stands still once the first copy ran out of its time.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_hangs_has_one_copy_at_a_time() {
    let site = Site::new("hung-account", 3).await;
    let hung = site.blobs_of(0);
    site.hang(hung);
    let run = site.run();
    let mut records = vec![
        site.record(b"first", &[0, 1]).await,
        site.record(b"second", &[0, 2]).await,
    ];
    site.run_out(hung).await;
    let without = [None, Some(Outcome::Delivered)];
    until(async || site.outcomes(records[0]).await == without).await;
    for (text, other) in [(HELLO, 1), (large(), 2), (large(), 1), (HELLO, 2)] {
        records.push(site.record(text, &[0, other]).await);
    }
    for &record in &records {
        until(async || site.outcomes(record).await == without).await;
        assert!(took_too_long(record));
    }
    // The copy of the other record may have been late with it.
    until(async || site.reception.copies_in_hand() == 1).await;
    for _ in 0..3 {
        site.try_again().await;
        assert_eq!(
            (site.stopped(hung), site.reception.copies_in_hand()),
            (1, 1)
        );
    }
    takes_direct_mail(&site, 1).await;
    let before = site.record(large(), &[1, 2]).await;
    until(async || !site.is_open(before).await).await;

    // It ends: the copy is there, and is found by the next try.
    site.answer(hung);
    until(async || site.reception.copies_in_hand() == 0).await;
    let first = site.copies(0).await;
    assert_eq!(first.len(), 1);
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    for &record in &records {
        assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    }
    let all = site.copies(0).await;
    assert_eq!((all.len(), &all[0]), (records.len(), &first[0]));
    for text in [&b"first"[..], b"second"] {
        let copies = all.iter().filter(|(bytes, _)| *bytes == stored(text));
        assert_eq!(copies.count(), 1);
    }
}

/// The accounts it leads to are not held up by it: their other mail goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_hangs_is_read_by_one_copy_and_holds_no_account() {
    let site = Site::new("hung-body", 2).await;
    let record = site.record(b"hangs", &[0, 1]).await;
    let hung = Hanging::QueueBlob(record.to_string().parse().expect("an id"));
    site.hang(hung);
    let run = site.run();
    site.run_out(hung).await;
    until(async || took_too_long(record)).await;
    for text in [HELLO, large()] {
        let other = site.record(text, &[0, 1]).await;
        until(async || !site.is_open(other).await).await;
    }
    for _ in 0..3 {
        site.try_again().await;
        assert_eq!(
            (site.stopped(hung), site.reception.copies_in_hand()),
            (1, 1)
        );
    }
    assert_eq!(site.outcomes(record).await, [None, None]);
    takes_direct_mail(&site, 0).await;

    site.answer(hung);
    until(async || site.reception.copies_in_hand() == 0).await;
    assert_eq!((site.count(0).await, site.count(1).await), (5, 2));
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert_eq!((site.count(0).await, site.count(1).await), (5, 3));
}

/// It keeps the one place of the large copies. Small ones go on, and so does
/// large mail for one account; another large record is left open at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_copy_that_hangs_leaves_a_place_to_large_direct_mail() {
    let site = Site::new("hung-large", 3).await;
    let hung = site.blobs_of(0);
    site.hang(hung);
    let run = site.run();
    let record = site.record(large(), &[0, 1]).await;
    site.run_out(hung).await;
    site.rest().await;
    assert_eq!(site.outcomes(record).await, [None, None]);
    let other = site.record(large(), &[1, 2]).await;
    let small = site.record(HELLO, &[1, 2]).await;
    until(async || !site.is_open(small).await).await;
    site.rest().await;
    assert!(took_too_long(other));
    assert_eq!(site.outcomes(other).await, [None, None]);
    assert_eq!(site.reception.copies_in_hand(), 1);
    takes_direct_mail(&site, 1).await;

    site.answer(hung);
    until(async || site.reception.copies_in_hand() == 0).await;
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    let counts = (
        site.count(0).await,
        site.count(1).await,
        site.count(2).await,
    );
    assert_eq!(counts, (1, 5, 2));
}

/// The disk does not answer: the fan-out stops, says so, and leaves a place to
/// direct mail.
#[tokio::test(flavor = "multi_thread")]
async fn as_many_copies_that_hang_as_there_may_be_stop_the_fan_out() {
    const HUNG: usize = FAN_OUT_COPIES_HELD_MAX;
    let site = Site::new("hung-disk", HUNG + 2).await;
    let run = site.run();
    let mut records = Vec::new();
    for index in 0..HUNG {
        let hung = site.blobs_of(index);
        site.hang(hung);
        records.push(site.record(HELLO, &[index, HUNG]).await);
        site.run_out(hung).await;
        site.rest().await;
    }
    let next = site.record(HELLO, &[HUNG, HUNG + 1]).await;
    until(async || took_too_long(next)).await;
    site.try_again().await;
    assert_eq!(site.outcomes(next).await, [None, None]);
    assert_eq!(site.reception.copies_in_hand(), HUNG);
    takes_direct_mail(&site, HUNG).await;
    site.pass_the_time_of_an_alert();
    site.a_pass().await;
    let reasons = site.reasons(next);
    assert!(reasons.iter().any(|reason| reason.ends_with(TOO_LONG)));

    for index in 0..HUNG {
        assert_eq!(site.stopped(site.blobs_of(index)), 1);
        site.answer(site.blobs_of(index));
    }
    until(async || site.reception.copies_in_hand() == 0).await;
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    records.push(next);
    for record in records {
        assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    }
    assert_eq!(site.count(HUNG).await, 2 + HUNG + 1);
}

/// Direct mail has every place, for longer than a copy may take: the copy
/// keeps its place among those that wait, and is made at the first try.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_waits_for_its_turn_is_not_late() {
    let site = Arc::new(Site::new("behind", 3).await);
    let gate = Arc::new(Gate::default());
    // It is judged before the others have every place.
    let record = site.record(HELLO, &[1, 2]).await;
    let mut direct = JoinSet::new();
    for _ in 0..DELIVERIES_READ_AT_ONCE {
        let (site, gate) = (Arc::clone(&site), Arc::clone(&gate));
        direct.spawn(async move {
            let mail = gated(&gate, vec![to(site.accounts[0])], HELLO.len());
            site.reception.receive(&site.store, mail).await
        });
    }
    until(async || gate.started() == DELIVERIES_READ_AT_ONCE).await;
    let memory = site.delivery.memory_in_use();
    let run = site.run();
    // It has its memory, and waits for its place.
    until(async || site.delivery.memory_in_use() > memory).await;
    site.clock.elapse(2 * FAN_OUT_COPY_TIME_MAX);
    // For a limit that counted the wait to be noticed, were there one.
    tokio::time::sleep(Duration::from_millis(300)).await;
    gate.open();
    while let Some(received) = direct.join_next().await {
        received.expect("no panic").expect("delivered");
    }
    until(async || site.open_flows().await == 0).await;
    stop(run).await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert!(!took_too_long(record));
}

/// The stop waits for no copy that hangs, and the next start makes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_leaves_a_copy_that_hangs_to_the_next_start() {
    let mut site = Site::new("hung-stop", 2).await;
    let hung = site.blobs_of(0);
    site.hang(hung);
    let run = site.run();
    let record = site.record(HELLO, &[0, 1]).await;
    site.run_out(hung).await;
    site.rest().await;
    assert_eq!(site.reception.copies_in_hand(), 1);
    stop(run).await;
    let finished = tokio::time::timeout(WAIT, site.reception.finish()).await;
    finished.expect("it waits for no disk");
    assert_eq!(site.reception.copies_in_hand(), 0);
    assert_eq!(Arc::strong_count(&site.store), 1, "nothing holds the store");
    assert_eq!(site.stopped(hung), 1);

    let after = site.cut("after");
    site.answer(hung);
    site.go_on_from(after).await;
    site.run_to_the_end().await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert_eq!((site.count(0).await, site.count(1).await), (1, 1));
}

/// The account is closed while a copy that took too long waits for its
/// commit: nothing says that the copy was dropped before that is known.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_copy_to_an_account_closed_since_is_not_recorded_as_dropped() {
    let site = Site::new("late-closed", 3).await;
    let run = site.run();
    let point = PausePoint::AccountWriterCommit;
    let record = site.hold_a_copy(point, &[1, 2]).await;
    site.change("user02", AccountChange::Delete).await;
    site.clock.elapse(FAN_OUT_COPY_TIME_MAX);
    site.try_again().await;
    let served = [None, Some(Outcome::Delivered)];
    assert_eq!(site.outcomes(record).await, served);
    site.store.release_pause(point).expect("open");
    until(async || site.reception.copies_in_hand() == 0).await;
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert_eq!(site.count(1).await, 1);
}

/// The disk failed at the very end of the commit of the copy, then the
/// account is closed: only the next start tells whether the copy is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_may_be_there_is_not_recorded_as_dropped() {
    let mut site = Site::new("unknown-closed", 3).await;
    assert_eq!(site.count(1).await, 0, "its database is open");
    let account = DatabaseName::Account(site.accounts[1]);
    site.store
        .fail_wal_sync(account, WalSync::File)
        .expect("open");
    let record = site.record(HELLO, &[1, 2]).await;
    let run = site.run();
    site.rest().await;
    site.change("user02", AccountChange::Delete).await;
    site.try_again().await;
    assert_eq!(
        site.outcomes(record).await,
        [None, Some(Outcome::Delivered)]
    );
    stop(run).await;
    site.kill().await;
    site.run_to_the_end().await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 2]);
    assert_eq!(site.count(1).await, 1);
}

/// Nothing is asked of the body, nor of the account, for a copy that is
/// there.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_copies_are_made_ends_without_its_body() {
    let mut site = Site::new("no-need", 3).await;
    let whole = site.record(HELLO, &[0, 1]).await;
    let partial = site.record(HELLO, &[0, 1, 2]).await;
    site.store
        .stop_writer(DatabaseName::Queue, "a test")
        .expect("open");
    site.stop_writes_of(2).await;
    site.run_until(async || site.count(0).await == 2 && site.count(1).await == 2)
        .await;
    site.kill().await;
    for record in [whole, partial] {
        assert_eq!(site.outcomes(record).await[..2], [None, None]);
        std::fs::remove_file(site.body(record)).expect("removed");
    }
    site.change("user02", AccountChange::Delete).await;

    let run = site.run();
    until(async || !site.is_open(whole).await).await;
    assert_eq!(site.outcomes(whole).await, [Some(Outcome::Delivered); 2]);
    // What can be settled of the other one is.
    until(async || !site.reasons(partial).is_empty()).await;
    assert_eq!(site.reasons(partial), ["its body is missing"]);
    let made = Some(Outcome::Delivered);
    assert_eq!(site.outcomes(partial).await, [made, made, None]);
    site.change("user03", AccountChange::Delete).await;
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    until(async || site.alerts.open().is_empty()).await;
    stop(run).await;
    let closed = Some(Outcome::Dropped(DropReason::AccountClosed));
    assert_eq!(site.outcomes(partial).await, [made, made, closed]);
    assert_eq!((site.count(0).await, site.count(1).await), (2, 2));
}

/// Each run is one that goes on with the flow, and serves one account without
/// its outcome being recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_served_over_several_starts_makes_one_copy_each() {
    let mut site = Site::new("starts", 3).await;
    let record = site.record(HELLO, &[0, 1, 2]).await;
    for (index, waiting) in [(0, &[1, 2][..]), (1, &[2])] {
        site.kill().await;
        site.store
            .stop_writer(DatabaseName::Queue, "a test")
            .expect("open");
        for &index in waiting {
            site.stop_writes_of(index).await;
        }
        site.run_until(async || site.count(index).await > 0).await;
        assert_eq!(site.outcomes(record).await, [None; 3]);
    }
    site.kill().await;
    site.run_to_the_end().await;
    assert_eq!(site.outcomes(record).await, [Some(Outcome::Delivered); 3]);
    for index in 0..3 {
        assert_eq!(site.count(index).await, 1, "account {index}");
    }
}

/// The same reception runs again, after it was dropped in the middle of a
/// copy whose end nobody waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_goes_on_from_one_that_was_dropped_in_a_copy() {
    for (number, point) in HELD.into_iter().enumerate() {
        let site = Site::new(&format!("runs-{number}"), 2).await;
        let run = site.run();
        let record = site.hold_a_copy(point, &[0, 1]).await;
        stop(run).await;
        let run = site.run();
        site.store.release_pause(point).expect("open");
        // The copy of the run that was dropped ends on its own; until then its
        // account is left out.
        until(async || site.reception.copies_in_hand() == 0).await;
        site.until_tried(async || site.open_flows().await == 0)
            .await;
        stop(run).await;
        assert!(!site.is_open(record).await);
        assert_eq!((site.count(0).await, site.count(1).await), (1, 1));
        assert_eq!(site.reception.open_records(), 0);
    }
}

/// Accounts that are gone, from `first` on: they have their outcome without a
/// copy, so a test may have many. A message for no other one is not recorded.
fn gone(first: u64, count: usize) -> impl Iterator<Item = Destination> {
    (first..).take(count).map(|number| {
        let number = NonZeroU64::new(number).expect("not zero");
        to(AccountId::from_allocated(number))
    })
}

const NO_SUCH_ACCOUNT: u64 = 1_000;

/// As many records with many accounts as there are workers, then a small one.
/// All are found by a server that starts, in this order.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_record_ends_before_the_large_ones_it_came_after() {
    const TURNS: usize = 20;
    let mut site = Site::new("turns", 2).await;
    let mut records = Vec::new();
    for _ in 0..FAN_OUTS_AT_ONCE {
        let many = gone(NO_SUCH_ACCOUNT, TURNS * FAN_OUT_COPIES_PER_TURN);
        let many = many.chain([to(site.accounts[0])]);
        match site.receive(HELLO, many.collect()).await {
            Ok(Receipt::Recorded(record)) => records.push(record),
            other => panic!("{other:?}"),
        }
    }
    let small = site.record(HELLO, &[0, 1]).await;
    site.kill().await;
    // The time of a record becomes its place among those that ended.
    let places = "CREATE TRIGGER places AFTER UPDATE OF closed_at ON inbound_records
                  BEGIN UPDATE inbound_records SET accepted_at =
                      (SELECT count(*) FROM inbound_records WHERE closed_at IS NOT NULL)
                  WHERE position = NEW.position; END";
    site.tamper(DatabaseName::Queue, places).await;
    site.run_to_the_end().await;
    assert_eq!(site.found(small).await.accepted_at_unix_ms, 1);
    for large in records {
        assert!(site.found(large).await.accepted_at_unix_ms > 1);
    }
}

/// A gate the readers of messages stop at.
#[derive(Default)]
struct Gate {
    /// The readers that started, and whether they may go on.
    state: Mutex<(usize, bool)>,
    opened: Condvar,
}

impl Gate {
    fn pass(&self) {
        let mut state = self.state.lock().expect("no panic");
        state.0 += 1;
        let waited = self
            .opened
            .wait_timeout_while(state, WAIT, |(_, is_open)| !*is_open);
        let (_state, timeout) = waited.expect("no panic");
        assert!(!timeout.timed_out(), "the gate opens");
    }

    fn started(&self) -> usize {
        self.state.lock().expect("no panic").0
    }

    fn open(&self) {
        self.state.lock().expect("no panic").1 = true;
        self.opened.notify_all();
    }
}

struct Gated {
    /// None once it has passed.
    gate: Option<Arc<Gate>>,
    text: Box<dyn Read + Send>,
}

impl Read for Gated {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(gate) = self.gate.take() {
            gate.pass();
        }
        self.text.read(buffer)
    }
}

/// [`mail`] with [`HELLO`] for `destinations`. The reader that is to store it
/// stops at `gate`. The one before, which is to judge a message that is
/// recorded, does not, and finds the `size` bytes that are told.
fn gated(
    gate: &Arc<Gate>,
    destinations: Vec<Destination>,
    size: usize,
) -> ReceivedMail<impl Fn() -> Gated + Send + 'static> {
    let accounts = destinations.iter().flat_map(|to| &to.accounts);
    let judged_before = usize::from(accounts.count() > 1);
    let ReceivedMail {
        mut envelope,
        destinations,
        received_at_unix_ms,
        text,
        session,
        refusals,
        may_be_stored,
    } = mail(HELLO, destinations);
    envelope.size = size as u64;
    let (gate, readings) = (Arc::clone(gate), AtomicUsize::new(0));
    ReceivedMail {
        envelope,
        destinations,
        received_at_unix_ms,
        text: move || match readings.fetch_add(1, Ordering::Relaxed) < judged_before {
            true => Gated {
                gate: None,
                text: Box::new(text().chain(io::repeat(b'\n')).take(size as u64)),
            },
            false => Gated {
                gate: Some(Arc::clone(&gate)),
                text: Box::new(text()),
            },
        },
        session,
        refusals,
        may_be_stored,
    }
}

/// One more than may be recorded at once, and one more whose caller leaves
/// before its turn: that one leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
async fn so_many_messages_are_recorded_at_once() {
    let site = Arc::new(Site::new("at-the-gate", 2).await);
    let gate = Arc::new(Gate::default());
    let receive = || {
        let (site, gate) = (Arc::clone(&site), Arc::clone(&gate));
        async move {
            let recipients = site.accounts.iter().copied().map(to).collect();
            let mail = gated(&gate, recipients, HELLO.len());
            site.reception.receive(&site.store, mail).await
        }
    };
    let mut receptions = JoinSet::new();
    for _ in 0..INBOUND_ACCEPTED_AT_ONCE {
        receptions.spawn(receive());
    }
    until(async || gate.started() == INBOUND_ACCEPTED_AT_ONCE).await;
    {
        let mut leaves = pin!(receive());
        poll_fn(|context| {
            assert!(leaves.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    receptions.spawn(receive());
    // Other mail goes on. Each takes the blocking pool several times, which a
    // reader that had its turn would have had before.
    for _ in 0..8 {
        let received = site.receive(b"direct", vec![to(site.accounts[0])]).await;
        assert!(matches!(received, Ok(Receipt::Delivered(_))));
    }
    assert_eq!(gate.started(), INBOUND_ACCEPTED_AT_ONCE);
    gate.open();
    while let Some(received) = receptions.join_next().await {
        let received = received.expect("no panic").expect("received");
        assert!(matches!(received, Receipt::Recorded(_)));
    }
    site.reception.finish().await;
    assert_eq!(gate.started(), INBOUND_ACCEPTED_AT_ONCE + 1);
    assert_eq!(site.open_flows().await, INBOUND_ACCEPTED_AT_ONCE + 1);
}

/// They wait for one another, and hold no turn meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn large_messages_being_recorded_do_not_keep_a_small_one_waiting() {
    let site = Arc::new(Site::new("large", 2).await);
    let gate = Arc::new(Gate::default());
    let recipients = || site.accounts.iter().copied().map(to).collect();
    let mut large = JoinSet::new();
    for _ in 0..2 * INBOUND_ACCEPTED_AT_ONCE {
        let mail = gated(&gate, recipients(), MESSAGE_SIZE_MAX_DEFAULT_BYTES);
        let site = Arc::clone(&site);
        large.spawn(async move { site.reception.receive(&site.store, mail).await });
    }
    until(async || gate.started() >= INBOUND_LARGE_ACCEPTED_AT_ONCE).await;
    for _ in 0..INBOUND_ACCEPTED_AT_ONCE {
        let small = timeout(WAIT, site.receive(HELLO, recipients())).await;
        let small = small.expect("it has a turn");
        assert!(matches!(small, Ok(Receipt::Recorded(_))), "{small:?}");
    }
    assert_eq!(gate.started(), INBOUND_LARGE_ACCEPTED_AT_ONCE);
    gate.open();
    while let Some(received) = large.join_next().await {
        // They have not as many bytes as they said.
        not_recorded(received.expect("no panic").expect_err("too short"));
    }
    assert_eq!(gate.started(), 2 * INBOUND_ACCEPTED_AT_ONCE);
}

/// Whoever sent it is told, as for one account: nobody would have it.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_recorded_only_if_an_account_takes_mail() {
    let site = Site::new("none-takes-mail", 3).await;
    let [open, first, second] = site.accounts[..] else {
        unreachable!("three were added")
    };
    for user in ["user02", "user03"] {
        site.change(user, AccountChange::Delete).await;
    }
    let missing = || gone(NO_SUCH_ACCOUNT, 1).next().expect("one");
    let alias = |accounts: &[AccountId]| Destination {
        accounts: accounts.to_vec(),
        tag: None,
    };
    // With the reason: the one of a closed account is final.
    let refused = [
        (vec![to(first), to(second)], DeliveryError::AccountClosed),
        (vec![alias(&[first, second])], DeliveryError::AccountClosed),
        (vec![to(first), missing()], DeliveryError::NoSuchAccount),
        (
            vec![missing(), alias(&[first, second])],
            DeliveryError::NoSuchAccount,
        ),
        (
            gone(NO_SUCH_ACCOUNT, 2).collect(),
            DeliveryError::NoSuchAccount,
        ),
    ];
    for (recipients, reason) in refused {
        match site.receive(HELLO, recipients).await {
            Err(ReceiveError::NotDelivered(error)) => {
                assert_eq!(error.to_string(), reason.to_string());
            }
            other => panic!("{reason}: {other:?}"),
        }
        assert_eq!((site.open_flows().await, site.bodies()), (0, 0));
    }

    let taken = [
        vec![to(first), to(open)],
        vec![alias(&[first, second, open])],
        vec![missing(), to(open)],
    ];
    for recipients in taken {
        let received = site.receive(HELLO, recipients).await;
        assert!(matches!(received, Ok(Receipt::Recorded(_))), "{received:?}");
    }
    site.run_to_the_end().await;
    assert_eq!(site.count(0).await, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_closed_while_a_message_waits_for_its_turn_do_not_get_it() {
    let site = Arc::new(Site::new("closed-waiting", 3).await);
    let gate = Arc::new(Gate::default());
    let mut others = JoinSet::new();
    for _ in 0..INBOUND_ACCEPTED_AT_ONCE {
        let recipients = site.accounts.iter().copied().map(to).collect();
        let mail = gated(&gate, recipients, HELLO.len());
        let site = Arc::clone(&site);
        others.spawn(async move { site.reception.receive(&site.store, mail).await });
    }
    until(async || gate.started() == INBOUND_ACCEPTED_AT_ONCE).await;
    let mut waits = pin!(site.receive(HELLO, site.accounts[1..].iter().copied().map(to).collect()));
    poll_fn(|context| {
        assert!(waits.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    for user in ["user02", "user03"] {
        site.change(user, AccountChange::Delete).await;
    }
    gate.open();
    let refused = waits.await.expect_err("they are closed");
    let ReceiveError::NotDelivered(DeliveryError::AccountClosed) = refused else {
        panic!("{refused:?}");
    };
    while let Some(received) = others.join_next().await {
        received.expect("no panic").expect("one of them takes mail");
    }
}

/// Each gives its turn back: they are one more than there are.
#[tokio::test(flavor = "multi_thread")]
async fn a_recording_that_panics_is_told_and_leaves_nothing() {
    let site = Site::new("panics", 2).await;
    let recipients = || site.accounts.iter().copied().map(to).collect();
    for _ in 0..=INBOUND_ACCEPTED_AT_ONCE {
        let ReceivedMail {
            envelope,
            destinations,
            received_at_unix_ms,
            refusals,
            may_be_stored,
            ..
        } = mail(HELLO, recipients());
        // It is read to be judged, then to be recorded.
        let readings = AtomicUsize::new(0);
        let mail = ReceivedMail {
            envelope,
            destinations,
            received_at_unix_ms,
            text: move || match readings.fetch_add(1, Ordering::Relaxed) {
                0 => Cursor::new(HELLO),
                _ => panic!("no text"),
            },
            session: None,
            refusals,
            may_be_stored,
        };
        let received = timeout(WAIT, site.reception.receive(&site.store, mail)).await;
        let error = received.expect("it has a turn").expect_err("no text");
        assert!(matches!(error, ReceiveError::CutShort), "{error:?}");
    }
    assert_eq!((site.open_flows().await, site.bodies()), (0, 0));
    assert_eq!(site.reception.open_records(), 0);
    let received = timeout(WAIT, site.receive(HELLO, recipients())).await;
    let received = received.expect("it has a turn");
    assert!(matches!(received, Ok(Receipt::Recorded(_))), "{received:?}");
    site.run_to_the_end().await;
    assert_eq!((site.count(0).await, site.count(1).await), (1, 1));
}

/// Nobody takes a turn while they come, and the next pass is a day away.
#[tokio::test(flavor = "multi_thread")]
async fn more_records_than_there_is_room_for_end_without_the_next_pass() {
    const MORE: usize = 5;
    let site = Site::new("no-room", 5).await;
    let run = site.run_once_a_day();
    for (point, indexes) in HELD.into_iter().zip([[0, 1], [2, 3]]) {
        site.hold_a_copy(point, &indexes).await;
    }
    let mut left = FAN_OUTS_QUEUED_MAX + MORE;
    while left > 0 {
        let at_once = left.min(INBOUND_ACCEPTED_AT_ONCE);
        let recipients = || gone(NO_SUCH_ACCOUNT, 1).chain([to(site.accounts[4])]);
        let mut receptions = JoinSet::new();
        for _ in 0..at_once {
            let (reception, store) = (Arc::clone(&site.reception), Arc::clone(&site.store));
            let mail = mail(HELLO, recipients().collect());
            receptions.spawn(async move { reception.receive(&store, mail).await });
        }
        while let Some(received) = receptions.join_next().await {
            received.expect("no panic").expect("received");
        }
        left -= at_once;
    }
    // Every account of these has its outcome without a copy.
    site.change("user05", AccountChange::Delete).await;
    for point in HELD {
        site.store.release_pause(point).expect("open");
    }
    until(async || site.reception.open_records() == 0).await;
    until(async || site.open_flows().await == 0).await;
    stop(run).await;
}

/// The row of an intent says nothing: the flows after it go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_that_cannot_be_read_hides_no_other_and_raises_an_alert() {
    let mut site = Site::new("unreadable", 2).await;
    let damaged = site.record(HELLO, &[0, 1]).await;
    let other = site.record(HELLO, &[0, 1]).await;
    let sql = format!("UPDATE store_intents SET payload = x'05' WHERE id = '{damaged}'");
    site.tamper(DatabaseName::Queue, sql).await;
    site.kill().await;
    site.run_until(async || !site.is_open(other).await && !site.reasons(damaged).is_empty())
        .await;
    assert_eq!(site.reasons(damaged), ["its record is damaged"]);
    assert!(site.is_open(damaged).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_envelope_is_damaged_says_so_at_once() {
    let site = Site::new("envelope", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let sql = "UPDATE inbound_records SET envelope = x'ff'";
    site.tamper(DatabaseName::Queue, sql).await;
    site.run_until(async || !site.reasons(record).is_empty())
        .await;
    assert_eq!(site.reasons(record), ["its record is damaged"]);
}

/// The lines that go above the copies are not what they were: none is made
/// without them.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_trace_is_damaged_makes_no_copy() {
    let site = Site::new("trace", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let sql = "UPDATE inbound_records SET envelope = unhex(replace(hex(envelope), \
               hex('ann@example.net'), '0A' || hex('nn@example.net')))";
    site.tamper(DatabaseName::Queue, sql).await;
    site.run_until(async || !site.reasons(record).is_empty())
        .await;
    assert_eq!(site.reasons(record), ["its record is damaged"]);
    assert_eq!((site.count(0).await, site.count(1).await), (0, 0));
    assert_eq!(site.outcomes(record).await, [None, None]);
}

/// The body is there and is not opened, which may pass: nothing says that it
/// is damaged, and the alert comes with the time.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_cannot_be_read_for_now_is_not_said_to_be_lost() {
    let site = Site::new("unread", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let (bodies, away) = (site.root.join("data/queue/blobs"), site.root.join("away"));
    std::fs::rename(&bodies, &away).expect("moved");
    std::fs::write(&bodies, "in the way").expect("written");
    let run = site.run();
    let cause = "its body cannot be read now";
    let line = [&record.to_string()[..], cause];
    until(async || !captured().lines(&line).is_empty()).await;
    site.rest().await;
    assert_eq!(site.reasons(record), [""; 0]);
    site.pass_the_time_of_an_alert();
    until(async || !site.reasons(record).is_empty()).await;
    assert!(site.reasons(record)[0].ends_with(cause));
    std::fs::remove_file(&bodies).expect("removed");
    std::fs::rename(&away, &bodies).expect("moved back");
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
    assert_eq!(captured().lines(&line).len(), 1);
}

/// Its first byte says how it is sealed. An older build started after a newer
/// one, or a key that is not back yet, is no loss.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_of_a_format_this_build_does_not_know_is_not_said_to_be_lost() {
    let site = Site::new("format", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let body = site.body(record);
    let kept = std::fs::read(&body).expect("read");
    let mut other = kept.clone();
    other[0] = 0x7f;
    std::fs::write(&body, other).expect("written");
    let run = site.run();
    site.rest().await;
    let line = [&record.to_string()[..], "its body cannot be read now"];
    assert_eq!(captured().lines(&line).len(), 1);
    assert_eq!(site.reasons(record), [""; 0]);
    std::fs::write(&body, kept).expect("restored");
    site.until_tried(async || site.open_flows().await == 0)
        .await;
    stop(run).await;
}

/// `queue.db` does not give the flows for a while: one line says so, then an
/// alert when it lasts, and the copies are made once it does.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_that_fails_says_so_once_and_the_next_one_goes_on() {
    const LINE: &str = "the inbound records cannot be read";
    let mut site = Site::new("pass", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    site.kill().await;
    let away = "ALTER TABLE store_intents RENAME TO away";
    site.tamper(DatabaseName::Queue, away).await;
    let run = site.run();
    until(async || !captured().lines(&[LINE]).is_empty()).await;
    assert_eq!(site.alerts.raised(), []);
    site.clock.elapse(INBOUND_UNREAD_ALERT * 2);
    until(async || !site.alerts.open().is_empty()).await;
    let unread = Alert::InboundRecordsUnread { since_unix_ms: AT };
    assert_eq!(site.alerts.open(), [unread]);
    let back = "ALTER TABLE away RENAME TO store_intents";
    site.tamper(DatabaseName::Queue, back).await;
    until(async || !site.is_open(record).await).await;
    until(async || site.alerts.open().is_empty()).await;
    stop(run).await;
    assert_eq!(captured().lines(&[LINE]).len(), 1);
}

/// One line for a record and a cause, however often it is tried. The same for
/// `queue.db`, which does not give the accounts here.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_says_once_why_a_record_is_left_open() {
    let site = Site::new("why", 2).await;
    let record = site.record(HELLO, &[0, 1]).await;
    site.stop_writes_of(1).await;
    let run = site.run();
    let writes = "the database of the account takes no write";
    let queue = "queue.db cannot be read or written";
    let is_said = |cause: &str| {
        let lines = captured().lines(&[&record.to_string(), cause]);
        assert!(lines.len() <= 1, "{lines:?}");
        lines.len() == 1
    };
    until(async || is_said(writes)).await;
    let away = "ALTER TABLE inbound_targets RENAME TO away";
    site.tamper(DatabaseName::Queue, away).await;
    site.until_tried(async || is_said(queue)).await;
    site.pass_the_time_of_an_alert();
    let ends_with = |cause: &str| {
        let reasons = site.reasons(record);
        reasons.last().is_some_and(|reason| reason.ends_with(cause))
    };
    until(async || ends_with(queue)).await;
    let back = "ALTER TABLE away RENAME TO inbound_targets";
    site.tamper(DatabaseName::Queue, back).await;
    site.until_tried(async || {
        let open = site.alerts.open();
        open.iter().any(|alert| alert.to_string().ends_with(writes))
    })
    .await;
    stop(run).await;
    assert!(is_said(writes) && is_said(queue));
    let of_record = captured().lines(&[&record.to_string()]);
    assert!(of_record.iter().all(|line| !line.contains("account=")));
}

/// However often it is looked for, while the clock stands still.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_left_open_is_not_tried_at_each_pass() {
    let site = Site::new("spaced", 2).await;
    site.stop_writes_of(1).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let run = site.run();
    site.rest().await;
    assert_eq!(
        site.outcomes(record).await,
        [Some(Outcome::Delivered), None]
    );
    // Where a try would stop: one that a pass gave a turn has it still.
    let point = PausePoint::AccountBlobSealed;
    site.store.arm_pause(point).expect("open");
    site.a_pass().await;
    assert_eq!(site.reception.records_in_turn(), 0);
    site.clock.elapse(FAN_OUT_RETRY_MAX);
    site.wait_paused(point).await;
    site.store.release_pause(point).expect("open");
    site.rest().await;
    stop(run).await;
    assert!(site.is_open(record).await);
}

/// Its first try is not over, which is no reason to say nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_is_late_during_its_first_try_has_an_alert() {
    let site = Site::new("first-try", 2).await;
    let run = site.run();
    let point = PausePoint::AccountBlobSealed;
    let record = site.hold_a_copy(point, &[0, 1]).await;
    site.pass_the_time_of_an_alert();
    until(async || !site.reasons(record).is_empty()).await;
    assert!(site.reasons(record)[0].ends_with("not all were tried yet"));
    site.store.release_pause(point).expect("open");
    until(async || site.open_flows().await == 0).await;
    until(async || site.alerts.open().is_empty()).await;
    stop(run).await;
}

/// The clock was a day ahead when the message came.
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_that_was_ahead_hides_no_record_that_waits() {
    const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
    let site = Site::new("ahead", 2).await;
    site.stop_writes_of(1).await;
    site.clock.set(AT + DAY_MS);
    let record = site.record(HELLO, &[0, 1]).await;
    let run = site.run();
    let served = [Some(Outcome::Delivered), None];
    until(async || site.outcomes(record).await == served).await;
    site.clock
        .elapse(INBOUND_WAIT_ALERT + Duration::from_secs(1));
    site.clock.set(AT);
    until(async || !site.reasons(record).is_empty()).await;
    stop(run).await;
}

/// It has an alert, and somebody else completed it: the alert ends all the
/// same.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_completed_meanwhile_leaves_no_alert() {
    let site = Site::new("meanwhile", 2).await;
    site.stop_writes_of(1).await;
    let record = site.record(HELLO, &[0, 1]).await;
    let (body, away) = (site.body(record), site.root.join("away"));
    std::fs::rename(&body, &away).expect("moved");
    let run = site.run();
    until(async || !site.alerts.open().is_empty()).await;
    std::fs::rename(&away, &body).expect("moved back");
    // The next try stops in the copy of the first account; the other one still
    // keeps the record open.
    let point = PausePoint::AccountBlobSealed;
    site.store.arm_pause(point).expect("open");
    site.clock.elapse(FAN_OUT_RETRY_MAX);
    site.wait_paused(point).await;
    let id = IntentId::new(record.to_string()).expect("an id");
    let flow = site.store.owned_flow::<FanOut>(&id).await;
    let flow = flow.expect("read").expect("open");
    site.store.complete_owned(&flow).await.expect("completed");
    site.store.release_pause(point).expect("open");
    until(async || site.alerts.open().is_empty()).await;
    stop(run).await;
    assert!(site.is_open(record).await, "it is not this one that did");
}

/// Passes count while records come and go, and none counts one twice.
#[tokio::test(flavor = "multi_thread")]
async fn the_gauge_is_exact_whenever_nothing_is_under_way() {
    let site = Site::new("exact", 2).await;
    let run = site.run();
    for _ in 0..20 {
        let mut receptions = JoinSet::new();
        for _ in 0..INBOUND_ACCEPTED_AT_ONCE {
            let (reception, store) = (Arc::clone(&site.reception), Arc::clone(&site.store));
            let gone = gone(NO_SUCH_ACCOUNT, 1);
            let mail = mail(HELLO, gone.chain([to(site.accounts[0])]).collect());
            receptions.spawn(async move { reception.receive(&store, mail).await });
        }
        while let Some(received) = receptions.join_next().await {
            received.expect("no panic").expect("received");
        }
        until(async || site.open_flows().await == 0).await;
        assert_eq!(site.reception.open_records(), 0);
    }
    stop(run).await;
}

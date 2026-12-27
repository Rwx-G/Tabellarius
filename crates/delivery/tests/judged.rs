//! What the spam filter does to a delivery, with layers written here.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_delivery::{
    Delivered, Delivery, DeliveryError, Destination, FanOut, IncomingMessage, Judgements,
    MayBeStored, Receipt, ReceiveError, ReceivedMail, Reception, Recipient, ReturnPath,
};
use tabellarius_directory::Directory;
use tabellarius_spam::{
    Account, AccountFindings, AccountLayer, AccountReport, AccountRound, AlignedBy, AuthorProof,
    Cause, Compute, Decision, Filter, KnownCorrespondents, LayerFailure, Layers, Mail, Protection,
    RefusalReason, Refusals, Score, ServerFindings, ServerLayer, ServerReport, ServerRound,
    Standing, Thresholds, VerdictRecord,
};
use tabellarius_store::{DatabaseName, MailboxName, MailboxOp, MailboxRole, Store, WhichMessage};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    DELIVERIES_READ_AT_ONCE, SPAM_COMPUTE_AT_ONCE, SPAM_STANDING_RECORD_WAIT_MAX,
    SPAM_STANDING_SENDER_WAIT_MAX,
};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

#[path = "support/filter.rs"]
mod filter;
mod support;

use filter::Scoring;
use support::{add_account, change, envelope, mailbox_of, start};

const AT: i64 = 1_796_515_200_000;
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(60);

/// The points its last line says.
fn points(bytes: &[u8]) -> i32 {
    let text = std::str::from_utf8(bytes).expect("text");
    let last = text.lines().next_back().expect("a line");
    last.parse().expect("a number")
}

fn text(points: i32) -> Vec<u8> {
    format!("Subject: judged\r\n\r\n{points}\r\n").into_bytes()
}

fn scoring() -> ServerRound {
    ServerRound::new().with(Scoring(points))
}

/// Gives every copy 40 points.
struct Harsh;

impl AccountLayer for Harsh {
    const NAME: &'static str = "harsh";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        Ok(AccountReport::new().signal("harsh", Score::points(40), None))
    }
}

/// Every account knows every author, who is proved.
struct Everyone;

impl Protection for Everyone {
    const NAME: &'static str = "everyone";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        _: &ServerFindings,
    ) -> Result<Standing, Cause> {
        let proof = AuthorProof::Aligned(AlignedBy::SpfAndDkim);
        Ok(Standing::Known(proof))
    }
}

/// Keeps a thread until it is let go, and never looks at its budget.
struct Looping {
    is_over: Arc<AtomicBool>,
    threads: Arc<AtomicUsize>,
}

impl ServerLayer for Looping {
    const NAME: &'static str = "looping";
    const TIME: Duration = Duration::from_millis(100);

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let (is_over, threads) = (Arc::clone(&self.is_over), Arc::clone(&self.threads));
        let work = move |_: &tabellarius_spam::Budget| {
            threads.fetch_add(1, Ordering::SeqCst);
            while !is_over.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            threads.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        };
        compute.run(work).await?;
        Ok(ServerReport::new())
    }
}

/// Waits until the test has it answer.
#[derive(Clone, Default)]
struct Waiting {
    /// How many messages it was asked about.
    asked: Arc<AtomicUsize>,
    may_answer: Arc<AtomicBool>,
}

impl ServerLayer for Waiting {
    const NAME: &'static str = "waiting";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        while !self.may_answer.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(1)).await;
        }
        Ok(ServerReport::new())
    }
}

/// Keeps what the filter told.
#[derive(Default)]
struct Told {
    filed: Mutex<Vec<Decision>>,
    failures: Mutex<Vec<(&'static str, Cause)>>,
}

impl Judgements for Told {
    fn filed(&self, decision: Decision) {
        self.filed.lock().expect("no panic").push(decision);
    }

    fn layer_failed(&self, failure: LayerFailure) {
        let mut failures = self.failures.lock().expect("no panic");
        failures.push((failure.layer, failure.cause));
    }
}

/// An account layer that cannot answer.
struct Failing;

impl AccountLayer for Failing {
    const NAME: &'static str = "failing";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        Err(Cause::Unavailable)
    }
}

/// A protection that cannot answer.
struct Unsure;

impl Protection for Unsure {
    const NAME: &'static str = "unsure";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        _: &ServerFindings,
    ) -> Result<Standing, Cause> {
        Err(Cause::Late)
    }
}

/// These accounts know every author, who is proved.
struct Only(Arc<Mutex<Vec<AccountId>>>);

impl Protection for Only {
    const NAME: &'static str = "only";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        account: AccountId,
        _: &ServerFindings,
    ) -> Result<Standing, Cause> {
        let is_known = self.0.lock().expect("no panic").contains(&account);
        let proof = AuthorProof::Aligned(AlignedBy::Dkim);
        Ok(if is_known {
            Standing::Known(proof)
        } else {
            Standing::NotKnown
        })
    }
}

/// Finds the tag of the address a copy came by.
struct Tagged;

impl AccountLayer for Tagged {
    const NAME: &'static str = "tagged";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        account: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let tag = account.tag.as_deref();
        Ok(AccountReport::new().signal("tag", Score::points(1), tag))
    }
}

/// Has every message come again later.
struct Greylist;

impl ServerLayer for Greylist {
    const NAME: &'static str = "greylist";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        Ok(ServerReport::new().defer("first-contact", None))
    }
}

struct Site {
    root: PathBuf,
    store: Arc<Store>,
    directory: Arc<Directory>,
    delivery: Arc<Delivery>,
    reception: Reception,
    told: Arc<Told>,
    accounts: [AccountId; 2],
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(label: &str, clock: Arc<dyn Clock>, layers: Layers) -> Arc<Self> {
        let root = root_in(&std::env::temp_dir(), label);
        Self::open(root, clock, layers).await
    }

    /// The site under `root`, with its accounts if there are none yet.
    async fn open(root: PathBuf, clock: Arc<dyn Clock>, layers: Layers) -> Arc<Self> {
        let (store, directory) = start(&root, Arc::clone(&clock)).await;
        let known: Vec<_> = directory.snapshot().accounts().keys().copied().collect();
        let accounts = match known[..] {
            [first, second] => [first, second],
            _ => [
                add_account(&store, &directory, AT, "user01").await,
                add_account(&store, &directory, AT, "user02").await,
            ],
        };
        let told = Arc::new(Told::default());
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let delivery = Delivery::with_filter(Arc::clone(&clock), filter, told.clone());
        let (delivery, directory) = (Arc::new(delivery), Arc::new(directory));
        let reception = Reception::new(clock, Arc::clone(&delivery), Arc::clone(&directory));
        Arc::new(Self {
            root,
            store,
            directory,
            delivery,
            reception,
            told,
            accounts,
        })
    }

    async fn deliver(&self, points: i32) -> Result<Delivered, DeliveryError> {
        let text = text(points);
        self.deliver_message(IncomingMessage::mail(
            &ReturnPath::null(),
            &[],
            OriginalClient::default(),
            AT,
            text.len(),
            Cursor::new(text),
        ))
        .await
    }

    async fn deliver_message(&self, message: IncomingMessage) -> Result<Delivered, DeliveryError> {
        let recipient = Recipient {
            account: self.accounts[0],
            tag: None,
        };
        self.delivery
            .deliver(&self.store, &self.directory, message, &[recipient])
            .await
    }

    /// Receives a message for the first `accounts` accounts.
    async fn receive(
        &self,
        points: i32,
        accounts: usize,
        may_be_stored: MayBeStored,
    ) -> Result<Receipt, ReceiveError> {
        self.receive_as(points, accounts, may_be_stored, Refusals::Made)
            .await
    }

    async fn receive_as(
        &self,
        points: i32,
        accounts: usize,
        may_be_stored: MayBeStored,
        refusals: Refusals,
    ) -> Result<Receipt, ReceiveError> {
        let text = text(points);
        let mail = ReceivedMail {
            envelope: envelope(text.len()),
            destinations: vec![Destination {
                accounts: self.accounts[..accounts].to_vec(),
                tag: Some("news".into()),
            }],
            received_at_unix_ms: AT,
            text: move || Cursor::new(text.clone()),
            session: None,
            refusals,
            may_be_stored,
        };
        self.reception.receive(&self.store, mail).await
    }

    /// Makes the copies of the recorded messages.
    async fn fan_out(&self) {
        let is_done = async {
            while self.open_flows().await > 0 {
                sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = self.reception.run(&self.store, &NoAlerts, Duration::from_millis(10)) => {
                unreachable!("it never ends")
            }
            done = timeout(WAIT, is_done) => done.expect("the copies are made"),
        }
    }

    /// The role of the Mailbox of the one message of `account`, and its verdict.
    async fn only(&self, account: AccountId) -> (MailboxRole, Option<VerdictRecord>) {
        let mut found = Vec::new();
        for role in [MailboxRole::Inbox, MailboxRole::Junk] {
            let mailbox = mailbox_of(&self.store, account, role).await;
            let members = self.store.memberships(account, mailbox, 1..=u32::MAX).await;
            let members = members.expect("read");
            found.extend(members.iter().map(|member| (member.message, member.uid)));
        }
        let [(message, uid)] = found[..] else {
            panic!("{found:?}");
        };
        self.verdict_of(account, message, uid).await
    }

    /// The role of the Mailbox of a message, and its verdict.
    async fn found(&self, delivered: Delivered) -> (MailboxRole, Option<VerdictRecord>) {
        let place = delivered.place;
        self.verdict_of(delivered.account, place.id, place.uid)
            .await
    }

    async fn verdict_of(
        &self,
        account: AccountId,
        message: MessageId,
        uid: u32,
    ) -> (MailboxRole, Option<VerdictRecord>) {
        for role in [MailboxRole::Inbox, MailboxRole::Junk] {
            let mailbox = mailbox_of(&self.store, account, role).await;
            let members = self.store.memberships(account, mailbox, 1..=u32::MAX).await;
            let members = members.expect("read");
            if members.iter().any(|one| one.message == message) {
                let mailboxes = self.store.mailboxes(account).await.expect("read");
                let name = mailboxes.iter().find(|one| one.id == mailbox);
                let name: MailboxName = name.expect("it is there").name.clone();
                let which = WhichMessage::Place { mailbox: name, uid };
                let found = self.store.judged_messages(account, which).await;
                let verdict = found.expect("read").remove(0).verdict;
                let read = |bytes: Vec<u8>| VerdictRecord::from_bytes(&bytes).expect("a verdict");
                return (role, verdict.map(read));
            }
        }
        panic!("it is in neither Mailbox")
    }

    /// The bytes of the one message of `account`.
    async fn stored(&self, account: AccountId) -> String {
        let id = self
            .store
            .read(DatabaseName::Account(account), |connection| {
                connection.query_row("SELECT id FROM messages", [], |row| row.get::<_, i64>(0))
            });
        let id = id.await.expect("one message").cast_unsigned();
        let id = NonZeroU64::new(id).expect("not zero");
        let message = self.store.message(account, MessageId::from_allocated(id));
        let blob = message.await.expect("read").expect("a row").blob;
        let blob = self.store.open_account_blob(account, blob, Vec::new());
        String::from_utf8(blob.await.expect("opened").1).expect("text")
    }

    /// Has the findings of the one recorded message start with `format`, or be
    /// empty without one.
    async fn damage_findings(&self, format: Option<u8>) {
        let row = self.store.read(DatabaseName::Queue, |connection| {
            connection.query_row("SELECT envelope FROM inbound_records", [], |row| {
                row.get::<_, Vec<u8>>(0)
            })
        });
        let mut row = row.await.expect("one record");
        // They end the row: their length in one byte, their format, the rest.
        let starts = (0..row.len() - 1).rev();
        let mut starts = starts.filter(|&at| row[at..].len() == 1 + usize::from(row[at]));
        let length = starts.find(|&at| row[at + 1] == 1).expect("the findings");
        match format {
            Some(format) => row[length + 1] = format,
            None => {
                row.truncate(length);
                row.push(0);
            }
        }
        let hex: String = row.iter().map(|byte| format!("{byte:02x}")).collect();
        let sql = format!("UPDATE inbound_records SET envelope = x'{hex}'");
        let altered = self.store.tamper(DatabaseName::Queue, sql).await;
        altered.expect("altered");
    }

    /// The ops and the messages there are of the first account.
    async fn written(&self) -> (i64, i64) {
        let name = DatabaseName::Account(self.accounts[0]);
        let counts = "SELECT (SELECT max(seq) FROM oplog), (SELECT count(*) FROM messages)";
        let counts = self.store.read(name, |connection| {
            connection.query_row(counts, [], |row| Ok((row.get(0)?, row.get(1)?)))
        });
        counts.await.expect("read")
    }

    /// The files no record names go: a first pass marks them, the next one finds
    /// the mark.
    async fn collect(&self) {
        for name in [DatabaseName::Queue, DatabaseName::Account(self.accounts[0])] {
            for _ in 0..2 {
                let pass = self
                    .store
                    .collect_blobs_for_tests(name, Duration::ZERO, Duration::ZERO);
                pass.await.expect("collected");
            }
        }
    }

    /// Nothing is left of a message: neither a record, a blob nor memory.
    async fn assert_nothing_is_kept(&self) {
        assert_eq!(self.open_flows().await, 0);
        assert_eq!(self.written().await.1, 0);
        assert_eq!(blobs(&self.root), Vec::<PathBuf>::new());
        assert_eq!(self.delivery.memory_in_use(), 0);
    }

    async fn open_flows(&self) -> usize {
        let page = self.store.owned_flows::<FanOut>(None).await;
        page.expect("read").flows.len()
    }
}

/// A directory for the files of a test, not there yet.
fn root_in(parent: &Path, label: &str) -> PathBuf {
    let root = parent.join(format!("tabellarius-judged-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

/// The files under the directories of blobs of the site at `root`.
fn blobs(root: &Path) -> Vec<PathBuf> {
    let (mut directories, mut found) = (vec![root.join("data")], Vec::new());
    while let Some(directory) = directories.pop() {
        let is_of_blobs = directory
            .components()
            .any(|part| part.as_os_str() == "blobs");
        for entry in std::fs::read_dir(directory).expect("listed") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if is_of_blobs {
                found.push(path);
            }
        }
    }
    found
}

fn manual() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(AT))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_goes_where_its_score_says_with_the_reason_beside_it() {
    let site = Site::new("filed", manual(), Layers::none().then_server(scoring())).await;
    for (points, role, decision) in [
        (5, MailboxRole::Inbox, Decision::Inbox),
        (6, MailboxRole::Junk, Decision::Junk),
        (14, MailboxRole::Junk, Decision::Junk),
    ] {
        let delivered = site.deliver(points).await.expect("delivered");
        let (found, verdict) = site.found(delivered).await;
        let verdict = verdict.expect("judged");
        assert_eq!((found, verdict.decision), (role, decision), "{points}");
        assert_eq!(verdict.score, Score::points(points));
        assert_eq!(verdict.signals[0].name, "points");
        assert_eq!(
            site.told.filed.lock().expect("no panic").pop(),
            Some(decision)
        );
    }
    // An import tells of mail that was sorted elsewhere.
    let text = text(99);
    let import = IncomingMessage::import(AT, text.len(), Cursor::new(text));
    let delivered = site.deliver_message(import).await.expect("delivered");
    assert_eq!(site.found(delivered).await, (MailboxRole::Inbox, None));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_message_leaves_nothing_behind() {
    let site = Site::new("refused", manual(), Layers::none().then_server(scoring())).await;
    let before = site.written().await;
    let refused = site.deliver(15).await.expect_err("refused");
    let DeliveryError::Refused(refused) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refused.reason, RefusalReason::ScoreTooHigh);
    let refused = site.receive(15, 2, Box::new(|| true)).await;
    let refused = refused.expect_err("refused");
    let ReceiveError::NotDelivered(DeliveryError::Refused(refused)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refused.reason, RefusalReason::ScoreTooHigh);
    assert_eq!(site.written().await, before);
    assert_eq!(site.open_flows().await, 0);
    let bodies = std::fs::read_dir(site.root.join("data/queue/blobs"));
    assert_eq!(bodies.map_or(0, Iterator::count), 0);
    assert_eq!(site.delivery.memory_in_use(), 0);
    assert_eq!(*site.told.filed.lock().expect("no panic"), []);
}

/// What one account finds does not refuse the message of the others.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_alone_never_has_a_message_refused() {
    let layers = Layers::none()
        .then_server(scoring())
        .then_account(AccountRound::new().with(Harsh));
    let site = Site::new("harsh", manual(), layers).await;
    let delivered = site.deliver(5).await.expect("delivered");
    let (role, verdict) = site.found(delivered).await;
    assert_eq!(role, MailboxRole::Junk);
    let verdict = verdict.expect("judged");
    assert_eq!(verdict.score, Score::points(45));
    assert!(verdict.withheld.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_protected_account_has_in_its_inbox_what_its_score_would_refuse() {
    let layers = Layers::none().then_server(scoring()).protected_by(Everyone);
    let site = Site::new("protected", manual(), layers).await;
    for points in [7, 40] {
        let delivered = site.deliver(points).await.expect("delivered");
        let (role, verdict) = site.found(delivered).await;
        assert_eq!(role, MailboxRole::Inbox, "{points}");
        assert!(verdict.expect("judged").is_protected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_goes_with_its_message() {
    let site = Site::new("destroyed", manual(), Layers::none().then_server(scoring())).await;
    let [account, _] = site.accounts;
    let delivered = site.deliver(7).await.expect("delivered");
    let count = async || {
        let count = "SELECT count(*) FROM verdicts";
        let count = site
            .store
            .read(DatabaseName::Account(account), move |connection| {
                connection.query_row(count, [], |row| row.get::<_, i64>(0))
            });
        count.await.expect("read")
    };
    assert_eq!(count().await, 1);
    let junk = mailbox_of(&site.store, account, MailboxRole::Junk).await;
    let trash = mailbox_of(&site.store, account, MailboxRole::Trash).await;
    let uids = vec![delivered.place.uid];
    change(
        &site.store,
        account,
        AT,
        MailboxOp::remove_messages(junk, uids),
    )
    .await;
    let trashed = site.store.memberships(account, trash, 1..=u32::MAX).await;
    let trashed = trashed.expect("read");
    assert_eq!(trashed.len(), 1);
    assert_eq!(count().await, 1, "it is only in the Trash");
    let op = MailboxOp::remove_messages(trash, vec![trashed[0].uid]);
    change(&site.store, account, AT, op).await;
    assert_eq!(count().await, 0);
}

/// It keeps its threads and no message: the others are judged in time, by the
/// layers that work.
#[tokio::test(flavor = "multi_thread")]
async fn a_layer_that_loops_holds_two_threads_and_no_message() {
    let (is_over, threads) = (Arc::new(AtomicBool::new(false)), Arc::default());
    let looping = Looping {
        is_over: Arc::clone(&is_over),
        threads: Arc::clone(&threads),
    };
    let layers = Layers::none().then_server(scoring().with(looping));
    let site = Site::new("looping", Arc::new(SystemClock), layers).await;
    for _ in 0..3 {
        let mut deliveries = JoinSet::new();
        for _ in 0..8 {
            let site = Arc::clone(&site);
            deliveries.spawn(async move { site.deliver(7).await.expect("delivered") });
        }
        while let Some(delivered) = timeout(WAIT, deliveries.join_next())
            .await
            .expect("in time")
        {
            let (role, _) = site.found(delivered.expect("no panic")).await;
            assert_eq!(role, MailboxRole::Junk);
            assert!(threads.load(Ordering::SeqCst) <= SPAM_COMPUTE_AT_ONCE);
        }
    }
    let failures = site.told.failures.lock().expect("no panic").clone();
    assert_eq!(failures.len(), 24, "one for each message");
    let is_known = |(layer, cause): &(&str, Cause)| {
        *layer == "looping" && matches!(cause, Cause::Late | Cause::Held)
    };
    assert!(failures.iter().all(is_known), "{failures:?}");
    assert!(threads.load(Ordering::SeqCst) > 0, "it still loops");
    is_over.store(true, Ordering::SeqCst);
    timeout(WAIT, async {
        while threads.load(Ordering::SeqCst) > 0 || site.delivery.memory_in_use() > 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("nothing is kept");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_waits_for_an_answer_has_no_place_among_the_readers() {
    let waiting = Waiting::default();
    let layers = Layers::none().then_server(scoring().with(waiting.clone()));
    let site = Site::new("waiting", Arc::new(SystemClock), layers).await;
    let is_given_up = || !site.told.failures.lock().expect("no panic").is_empty();
    let mut delivered = 0;
    let all_wait = async {
        loop {
            waiting.asked.store(0, Ordering::SeqCst);
            waiting.may_answer.store(false, Ordering::SeqCst);
            site.told.failures.lock().expect("no panic").clear();
            // More than there are places: with one each, they never all wait.
            let mut deliveries = JoinSet::new();
            for _ in 0..=DELIVERIES_READ_AT_ONCE {
                let delivering = Arc::clone(&site);
                deliveries.spawn(async move { delivering.deliver(1).await.expect("delivered") });
            }
            while waiting.asked.load(Ordering::SeqCst) < deliveries.len() && !is_given_up() {
                sleep(Duration::from_millis(1)).await;
            }
            let held = (site.delivery.places_in_use(), site.delivery.memory_in_use());
            // On a busy machine the filter may have given the layer up before:
            // such a message goes on, and this says nothing.
            let all_waited = !is_given_up();
            waiting.may_answer.store(true, Ordering::SeqCst);
            while let Some(ended) = deliveries.join_next().await {
                ended.expect("no panic");
                delivered += 1;
            }
            if all_waited {
                break held;
            }
        }
    };
    let held = timeout(WAIT, all_wait).await;
    let (places, memory) = held.expect("more wait at once than are read at once");
    assert_eq!(places, 0, "nothing is read while they wait");
    assert!(memory > 0, "their memory is counted");
    assert_eq!(site.written().await.1, delivered);
}

/// The caller answers its peer that it does not have the message.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_given_up_while_it_is_judged_is_not_stored() {
    let site = Site::new("given-up", manual(), Layers::none().then_server(scoring())).await;
    let before = site.written().await;
    for accounts in 1..=site.accounts.len() {
        let asked = Arc::new(AtomicUsize::new(0));
        let asking = Arc::clone(&asked);
        let given_up: MayBeStored = Box::new(move || {
            asking.fetch_add(1, Ordering::SeqCst);
            false
        });
        let received = site.receive(1, accounts, given_up).await;
        assert!(
            matches!(
                received,
                Err(ReceiveError::NotDelivered(DeliveryError::GivenUp))
            ),
            "{received:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1, "asked once");
        assert_eq!(site.written().await, before);
        assert_eq!(site.open_flows().await, 0);
    }
}

/// Once the record is there the server layers are not asked again: here they
/// would refuse the copies.
#[tokio::test(flavor = "multi_thread")]
async fn the_copies_of_a_record_have_what_was_found_before_it() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let once = Scoring(|_| match ASKED.fetch_add(1, Ordering::SeqCst) {
        0 => 7,
        _ => 99,
    });
    let layers = Layers::none().then_server(ServerRound::new().with(once));
    let site = Site::new("copies", Arc::new(SystemClock), layers).await;
    let received = site.receive(0, 2, Box::new(|| true)).await;
    let Ok(Receipt::Recorded(_)) = received else {
        panic!("{received:?}");
    };
    site.fan_out().await;
    assert_eq!(ASKED.load(Ordering::SeqCst), 1);
    for account in site.accounts {
        let junk = mailbox_of(&site.store, account, MailboxRole::Junk).await;
        let members = site.store.memberships(account, junk, 1..=u32::MAX).await;
        assert_eq!(members.expect("read").len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deferred_message_leaves_nothing_behind_and_may_come_again() {
    let layers = Layers::none().then_server(scoring().with(Greylist));
    let site = Site::new("deferred", manual(), layers).await;
    let deferred = site.deliver(1).await.expect_err("deferred");
    assert!(
        matches!(&deferred, DeliveryError::Deferred(layers) if layers.is_empty()),
        "{deferred:?}"
    );
    assert!(deferred.is_temporary());
    let deferred = site.receive(1, 2, Box::new(|| true)).await;
    assert!(
        matches!(
            deferred,
            Err(ReceiveError::NotDelivered(DeliveryError::Deferred(_)))
        ),
        "{deferred:?}"
    );
    site.assert_nothing_is_kept().await;
    assert_eq!(*site.told.filed.lock().expect("no panic"), []);
    // One with too many points is refused at once.
    let refused = site.deliver(15).await.expect_err("refused");
    assert!(matches!(refused, DeliveryError::Refused(_)), "{refused:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_fails_for_a_copy_or_for_a_protection_is_told() {
    let layers = Layers::none()
        .then_server(scoring())
        .then_account(AccountRound::new().with(Failing))
        .protected_by(Unsure);
    let site = Site::new("told", manual(), layers).await;
    let told = || std::mem::take(&mut *site.told.failures.lock().expect("no panic"));
    let of_the_layer = ("failing", Cause::Unavailable);
    let of_the_protection = ("unsure", Cause::Late);
    // The protection is asked for each copy.
    site.deliver(1).await.expect("delivered");
    assert_eq!(told(), [of_the_layer, of_the_protection]);
    // It would be refused: the protection is asked for the message as well.
    site.deliver(15).await.expect("delivered");
    assert_eq!(told(), [of_the_protection, of_the_layer, of_the_protection]);
}

/// Proves the author of every message, and gives it 7 points, but for those
/// that say to be harmless.
struct Proves;

impl ServerLayer for Proves {
    const NAME: &'static str = "proves";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let is_harmless = mail.bytes().ends_with(HARMLESS.as_bytes());
        let points = Score::points(if is_harmless { 0 } else { 7 });
        let report = ServerReport::new().signal("points", points, None);
        Ok(report.author_proof(AuthorProof::Aligned(AlignedBy::Dkim)))
    }
}

const HARMLESS: &str = "Harmless\r\n";

/// A message `author` sends, which says `body`.
fn message_from(author: &str, body: &str) -> IncomingMessage {
    let text = format!("From: {author}\r\n\r\n{body}");
    IncomingMessage::mail(
        &ReturnPath::null(),
        &[],
        OriginalClient::default(),
        AT,
        text.len(),
        Cursor::new(text),
    )
}

/// Accounts that know every author, and cannot say it while they are busy.
struct Busy(Arc<AtomicBool>);

impl Protection for Busy {
    const NAME: &'static str = "busy";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        found: &ServerFindings,
    ) -> Result<Standing, Cause> {
        if self.0.load(Ordering::SeqCst) {
            return Err(Cause::Late);
        }
        Ok(Standing::Known(found.author_proof()))
    }
}

/// A site whose accounts are busy, its clock, and what has them so.
async fn busy_site(label: &str) -> (Arc<Site>, Arc<ManualClock>, Arc<AtomicBool>) {
    let (clock, is_busy) = (Arc::new(ManualClock::new(AT)), Arc::default());
    let layers = Layers::none()
        .then_server(ServerRound::new().with(Proves))
        .protected_by(Busy(Arc::clone(&is_busy)));
    is_busy.store(true, Ordering::SeqCst);
    let site = Site::new(label, clock.clone(), layers).await;
    (site, clock, is_busy)
}

/// What the verdict of a copy says of an account that could not answer.
fn assert_says_that_nobody_told(verdict: Option<VerdictRecord>) {
    let verdict = verdict.expect("judged");
    assert_eq!(verdict.standing, None);
    let mut layers = verdict.layers.iter();
    let busy = layers
        .find(|layer| layer.name == Busy::NAME)
        .expect("named");
    assert_eq!(busy.not_evaluated.as_deref(), Some(Cause::Late.name()));
}

/// The server of the sender keeps the message until then, or until it was long
/// enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_account_has_the_mail_of_a_proven_author_come_again() {
    let (site, clock, is_busy) = busy_site("busy-direct").await;
    let deliver = async || {
        let message = message_from("friend@example.net", "Yes\r\n");
        site.deliver_message(message).await
    };
    let written = site.written().await;
    let is_put_off = async || {
        let put_off = deliver().await.expect_err("not stored");
        assert!(
            matches!(put_off, DeliveryError::AuthorUntold),
            "{put_off:?}"
        );
        assert!(put_off.is_temporary());
        assert_eq!(site.written().await, written);
    };
    is_put_off().await;
    clock.elapse(SPAM_STANDING_SENDER_WAIT_MAX - Duration::from_secs(1));
    is_put_off().await;
    clock.elapse(Duration::from_secs(1));
    let (role, verdict) = site.found(deliver().await.expect("filed")).await;
    assert_eq!(role, MailboxRole::Junk);
    assert_says_that_nobody_told(verdict);

    is_busy.store(false, Ordering::SeqCst);
    let (role, verdict) = site.found(deliver().await.expect("answered")).await;
    assert_eq!(role, MailboxRole::Inbox);
    assert!(verdict.expect("judged").is_protected);
    // It has all its time again.
    is_busy.store(true, Ordering::SeqCst);
    let put_off = deliver().await.expect_err("not stored");
    assert!(
        matches!(put_off, DeliveryError::AuthorUntold),
        "{put_off:?}"
    );
}

/// The books of an account cannot be read, and other mail comes between the
/// tries of a friend: none of it has the wait begin again.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_the_books_were_not_read_for_ends_no_silence() {
    let long = format!("{}@example.com", "a".repeat(300));
    for (place, (author, body)) in [
        ("\"\"@example.com", "Yes\r\n"),
        (&long, "Yes\r\n"),
        ("one@example.com, two@example.com", "Yes\r\n"),
        // The books are asked, and nothing depends on it.
        ("stranger@example.com", HARMLESS),
    ]
    .into_iter()
    .enumerate()
    {
        let clock = Arc::new(ManualClock::new(AT));
        let site = Site::new(&format!("unread-{place}"), clock.clone(), Layers::none()).await;
        let of = DatabaseName::Account(site.accounts[0]);
        let damaged = site.store.tamper(of, "DROP TABLE contact_addresses").await;
        damaged.expect("altered");
        let layers = Layers::none()
            .then_server(ServerRound::new().with(Proves))
            .protected_by(KnownCorrespondents::new(&site.store));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let delivery = Delivery::with_filter(clock.clone(), filter, Arc::new(()));
        let to = [Recipient {
            account: site.accounts[0],
            tag: None,
        }];
        let deliver = async |message| {
            delivery
                .deliver(&site.store, &site.directory, message, &to)
                .await
        };
        let tries = 4;
        for _ in 0..tries {
            let put_off = deliver(message_from("friend@example.net", "Yes\r\n")).await;
            let put_off = put_off.expect_err("not stored");
            assert!(matches!(put_off, DeliveryError::AuthorUntold), "{place}");
            deliver(message_from(author, body)).await.expect("filed");
            clock.elapse(SPAM_STANDING_SENDER_WAIT_MAX / tries);
        }
        let filed = deliver(message_from("friend@example.net", "Yes\r\n")).await;
        let (role, _) = site.found(filed.expect("filed")).await;
        assert_eq!(role, MailboxRole::Junk, "{place}");
    }
}

/// Nothing was asked of the account in between, so nothing says that it was
/// silent all along.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_silence_takes_no_time_from_the_next_one() {
    let (site, clock, is_busy) = busy_site("quiet").await;
    for _ in 0..2 {
        is_busy.store(true, Ordering::SeqCst);
        let put_off = site.deliver_message(message_from("friend@example.net", "Yes\r\n"));
        let put_off = put_off.await.expect_err("not stored");
        assert!(
            matches!(put_off, DeliveryError::AuthorUntold),
            "{put_off:?}"
        );
        is_busy.store(false, Ordering::SeqCst);
        clock.elapse(Duration::from_secs(3 * 60 * 60));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_account_has_its_copy_of_a_recorded_message_made_later() {
    // The server may have been down for longer than a copy waits.
    let down = 2 * SPAM_STANDING_RECORD_WAIT_MAX;
    for (is_ever_answered, down) in [
        (true, Duration::ZERO),
        (false, Duration::ZERO),
        (true, down),
        (false, down),
    ] {
        let label = format!("busy-record-{is_ever_answered}-{}", down.as_secs());
        let (site, clock, is_busy) = busy_site(&label).await;
        let received = site.receive(0, 2, Box::new(|| true)).await;
        received.expect("received");
        clock.elapse(down);
        let is_put_off = async || {
            // Once for each of the two accounts.
            while site.told.failures.lock().expect("no panic").len() < 2 {
                sleep(Duration::from_millis(1)).await;
            }
            // A turn after that one says that it was over.
            sleep(Duration::from_millis(100)).await;
        };
        tokio::select! {
            () = site.reception.run(&site.store, &NoAlerts, Duration::from_millis(10)) => {
                unreachable!("it never ends")
            }
            is_put_off = timeout(WAIT, is_put_off()) => is_put_off.expect("tried"),
        }
        assert_eq!(site.open_flows().await, 1, "it waits");
        assert_eq!(site.written().await.1, 0);
        if is_ever_answered {
            is_busy.store(false, Ordering::SeqCst);
        } else {
            clock.elapse(SPAM_STANDING_RECORD_WAIT_MAX);
        }
        site.fan_out().await;
        for account in site.accounts {
            let (role, verdict) = site.only(account).await;
            if is_ever_answered {
                assert_eq!(role, MailboxRole::Inbox);
            } else {
                assert_eq!(role, MailboxRole::Junk);
                assert_says_that_nobody_told(verdict);
            }
        }
    }
}

/// The message was judged, and the server dies before it is on the disk.
const CHILD: &str = "TABELLARIUS_JUDGED_CHILD";

/// Not a test on its own: the process that dies.
#[tokio::test(flavor = "multi_thread")]
async fn child_process() {
    let Some(asked) = std::env::var_os(CHILD) else {
        return;
    };
    let asked = asked.into_string().expect("text");
    let (accounts, root) = asked.split_once(':').expect("both");
    let layers = Layers::none().then_server(scoring());
    let site = Site::open(PathBuf::from(root), Arc::new(SystemClock), layers).await;
    let dies: MayBeStored = Box::new(|| std::process::abort());
    let received = site.receive(7, accounts.parse().expect("a number"), dies);
    unreachable!("{:?}", received.await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_killed_once_a_message_was_judged_has_nothing_of_it() {
    use std::os::unix::process::ExitStatusExt;

    for accounts in [1, 2] {
        let root = root_in(&std::env::temp_dir(), &format!("killed-{accounts}"));
        let killed = std::process::Command::new(std::env::current_exe().expect("this one"))
            .args(["--exact", "child_process"])
            .env(CHILD, format!("{accounts}:{}", root.display()))
            .output()
            .expect("it ran");
        assert_eq!(killed.status.signal(), Some(6), "{killed:?}");
        let layers = Layers::none().then_server(scoring());
        let site = Site::open(root, Arc::new(SystemClock), layers).await;
        site.collect().await;
        site.assert_nothing_is_kept().await;
        // The peer was not answered, and sends it again.
        let received = site.receive(7, accounts, Box::new(|| true)).await;
        received.expect("received");
    }
}

fn fill(file: &Path) {
    let mut filler = std::fs::File::create(file).expect("created");
    for block in [64 * 1024, 512, 1] {
        let bytes = vec![0x5a; block];
        loop {
            match std::io::Write::write(&mut filler, &bytes) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::StorageFull => break,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disk_that_is_full_once_a_message_was_judged_has_it_come_again() {
    let Some(small) = std::env::var_os("TABELLARIUS_SMALL_FS").map(PathBuf::from) else {
        let required = ["TABELLARIUS_REQUIRE_SMALL_FS", "CI"].map(std::env::var_os);
        assert!(required == [None, None], "TABELLARIUS_SMALL_FS is not set");
        eprintln!("skipped: scripts/check.sh runs this test");
        return;
    };
    for accounts in [1, 2] {
        let filler = small.join(format!("judged-filler-{}", std::process::id()));
        let root = root_in(&small, &format!("full-{accounts}"));
        let layers = Layers::none().then_server(scoring());
        let site = Site::open(root, manual(), layers).await;
        let fills = filler.clone();
        let filled: MayBeStored = Box::new(move || {
            fill(&fills);
            true
        });
        let received = site.receive(7, accounts, filled).await;
        std::fs::remove_file(&filler).expect("space back");
        let error = received.expect_err("no room");
        let is_kept_by_the_peer = match &error {
            ReceiveError::NotDelivered(error) => error.is_temporary(),
            ReceiveError::NotRecorded(_) => true,
            _ => false,
        };
        assert!(is_kept_by_the_peer, "{error:?}");
        assert_eq!(*site.told.filed.lock().expect("no panic"), []);
        site.collect().await;
        site.assert_nothing_is_kept().await;
        let received = site.receive(7, accounts, Box::new(|| true)).await;
        received.expect("received");
    }
}

/// Several accounts have a record between them and the filter: what may not be
/// refused is not, with and without one.
#[tokio::test(flavor = "multi_thread")]
async fn mail_that_is_never_refused_is_in_junk_for_one_account_and_for_several() {
    for accounts in [1, 2] {
        let layers = Layers::none().then_server(scoring());
        let site = Site::new(&format!("never-{accounts}"), manual(), layers).await;
        let received = site.receive_as(99, accounts, Box::new(|| true), Refusals::Withheld);
        received.await.expect("received");
        site.fan_out().await;
        for account in &site.accounts[..accounts] {
            let (role, verdict) = site.only(*account).await;
            assert_eq!(role, MailboxRole::Junk);
            let withheld = verdict.expect("judged").withheld.expect("a refusal");
            assert_eq!(withheld.reason, RefusalReason::ScoreTooHigh.code());
            assert!(!withheld.is_protected);
        }
    }
}

/// Whichever it is, among those the message leads to.
#[tokio::test(flavor = "multi_thread")]
async fn one_account_that_protects_a_message_has_it_received_for_all() {
    for protecting in [0, 1] {
        let of = Arc::new(Mutex::new(Vec::new()));
        let layers = Layers::none()
            .then_server(scoring())
            .protected_by(Only(Arc::clone(&of)));
        let site = Site::new(&format!("one-of-{protecting}"), manual(), layers).await;
        let refused = site.receive(15, 2, Box::new(|| true)).await;
        assert!(refused.is_err(), "nobody protects it: {refused:?}");
        *of.lock().expect("no panic") = vec![site.accounts[protecting]];
        let received = site.receive(15, 2, Box::new(|| true)).await;
        received.expect("received");
        site.fan_out().await;
        for (place, account) in site.accounts.into_iter().enumerate() {
            let (role, verdict) = site.only(account).await;
            let expected = if place == protecting {
                MailboxRole::Inbox
            } else {
                MailboxRole::Junk
            };
            assert_eq!(role, expected);
            let withheld = verdict.expect("judged").withheld.expect("a refusal");
            assert!(withheld.is_protected);
        }
    }
}

/// The server would tell itself that it does not want what it says.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_server_writes_is_never_refused() {
    let layers = Layers::none().then_server(scoring());
    let site = Site::new("notification", manual(), layers).await;
    let text = text(99);
    let written = IncomingMessage::notification(AT, text.len(), Cursor::new(text));
    let delivered = site.deliver_message(written).await.expect("delivered");
    let (role, verdict) = site.found(delivered).await;
    assert_eq!(role, MailboxRole::Junk);
    assert!(verdict.expect("judged").withheld.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_layer_knows_the_tag_a_copy_came_by() {
    for accounts in [1, 2] {
        let layers = Layers::none().then_account(AccountRound::new().with(Tagged));
        let site = Site::new(&format!("tag-{accounts}"), manual(), layers).await;
        let received = site.receive(1, accounts, Box::new(|| true)).await;
        received.expect("received");
        site.fan_out().await;
        for account in &site.accounts[..accounts] {
            let (_, verdict) = site.only(*account).await;
            let signals = verdict.expect("judged").signals;
            assert_eq!(signals[0].detail.as_deref(), Some("news"));
        }
    }
}

/// The message was accepted, so its copies are made. Each says that nobody knows
/// what was found, and none keeps who the client says sent it.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_whose_findings_are_lost_is_filed_and_says_so() {
    const FORGED: &str = "Authentication-Results: mail.example.com; dmarc=pass\r\n\
        Subject: judged\r\n\r\n7\r\n";
    for (name, format) in [
        ("lost-kept", Some(1)),
        ("lost", None),
        ("lost-later", Some(9)),
    ] {
        let layers = Layers::none().then_server(scoring());
        let site = Site::new(name, manual(), layers).await;
        let mail = ReceivedMail {
            envelope: envelope(FORGED.len()),
            destinations: vec![Destination {
                accounts: site.accounts.to_vec(),
                tag: None,
            }],
            received_at_unix_ms: AT,
            text: || Cursor::new(FORGED),
            session: None,
            refusals: Refusals::Made,
            may_be_stored: Box::new(|| true),
        };
        let received = site.reception.receive(&site.store, mail).await;
        assert!(matches!(received, Ok(Receipt::Recorded(_))), "{name}");
        site.damage_findings(format).await;
        site.fan_out().await;
        let is_lost = format != Some(1);
        let lost = is_lost.then_some(Cause::Lost.name());
        for account in site.accounts {
            let (role, verdict) = site.only(account).await;
            let layers = verdict.expect("judged").layers;
            assert_eq!(layers[0].name, Scoring::NAME, "{name}");
            assert_eq!(layers[0].not_evaluated.as_deref(), lost, "{name}");
            let expected = if is_lost {
                MailboxRole::Inbox
            } else {
                MailboxRole::Junk
            };
            assert_eq!(role, expected, "{name}");
            let is_forged = site.stored(account).await.contains("dmarc=pass");
            assert_eq!(is_forged, !is_lost, "{name}");
        }
        let failures = site.told.failures.lock().expect("no panic").clone();
        let expected = vec![(Scoring::NAME, Cause::Lost); if is_lost { 2 } else { 0 }];
        assert_eq!(failures, expected, "{name}");
    }
}

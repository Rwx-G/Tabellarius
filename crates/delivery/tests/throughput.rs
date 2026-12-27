//! The mail the pipeline takes (NFR-4), on as many cores as the container of
//! the tier gives. The test is `#[ignore]`, for it measures the machine:
//! `sh scripts/check.sh throughput` runs it, every night.
//!
//! It delivers once as fast as it can, for the figure, then at the rate the
//! server must sustain, whatever became of the messages before: when the
//! pipeline is slower than that, messages pile up, and the test fails.
//!
//! Its spam filter has the layers that say who sent a message, which client brought
//! it and what it says, the greylist, the one that compares it with what its account
//! learned, which is as much as an account keeps, and the one that reads what the
//! accounts said of its sender, as a server has, and one of the test, which reads every
//! byte of a message on a thread of the store.
//! No two messages come from one domain, so that every one has lookups to wait for,
//! at a nameserver near by. The client has no name, so the greylist is read for each.
//! While the mail comes at the required rate, a User moves thousands of messages to
//! Junk, and the server learns from them.
//!
//! A second test has the nameserver and the lists answer nobody: what waits for
//! them must not have the messages pile up either.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_delivery::{
    Delivered, Delivery, DeliveryError, Destination, Receipt, ReceiveError, ReceivedMail, Reception,
};
use tabellarius_directory::Directory;
use tabellarius_dns::{BlocklistAnswer, Question, TestResult};
use tabellarius_spam::learning::{Counted, Learner, Votes};
use tabellarius_spam::reputation::{Ask, Pending, Reputation, Settings, Wanted};
use tabellarius_spam::statistics::{AccountStatistics, Label};
use tabellarius_spam::{
    AccountLayer, AccountRound, Cause, ClientChecks, Compute, Connection, FilePolicy, Files,
    Greylist, Greylisting, Layers, Mail, MessageContent, OrdinarySigns, Patience, Refusals, Score,
    SenderAuthentication, SenderChecks, ServerFindings, ServerLayer, ServerReport, ServerRound,
    Session, TrustedForwarders, VerdictRecord,
};
use tabellarius_store::{
    Batch, DatabaseName, JOURNAL_COMMIT_INTERVAL, MailboxFamily, MailboxName, MailboxOp,
    MailboxRole, Store, WhichMessage,
};
use tabellarius_types::actor::Origin;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Standing, Switch};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    GLIBC_MALLOC_ARENAS, GREYLIST_WAIT, MAIL_OP_MESSAGES_MAX, SPAM_EXAMPLES_PER_LABEL_MAX,
    SPAM_MOVED_EXAMPLES_PER_DAY,
};
use tabellarius_types::peer::{OriginalClient, Peer};
use tabellarius_types::{Clock, SystemClock};

#[path = "support/filter.rs"]
mod filter;
#[path = "support/learned.rs"]
mod learned;
#[path = "support/mix.rs"]
mod mix;
mod support;
#[path = "../../dns/tests/support/texts.rs"]
mod texts;

use filter::judged_by;
use mix::{REQUIRED_PER_SECOND, SIZES};
use support::{Rng, add_account, envelope, start, system};
use texts::resolver_of;

const MEDIAN: usize = 75_000;
const OFFERED_FOR_SECONDS: usize = 60;
const FLAT_OUT_MESSAGES: usize = 600;
/// Those a client of the flat out run waits for at once, more than are read
/// at once.
const FLAT_OUT_AT_ONCE: usize = 16;
/// The number before that of the first message the accounts learned from.
const FIRST_LEARNED: usize = 1_000_000;
/// The messages a User moves at once, and the first of their numbers.
const MOVED: usize = 10_000;
const FIRST_MOVED: usize = 2_000_000;
/// Those of them that come at once.
const MOVED_AT_ONCE: usize = 64;
/// How long the server may take to learn from them, beside the deliveries.
const LEARNED_WITHIN: Duration = Duration::from_secs(5 * 60);
/// The accounts of the reference load.
const ACCOUNTS: usize = tabellarius_types::limits::REFERENCE_ACCOUNTS as usize;

/// How long an answer of the DNS takes on the way to a resolver and back.
const LOOKUP_TIME: Duration = Duration::from_millis(20);
/// That of one that never comes.
const NEVER: Duration = Duration::from_secs(24 * 3_600);
/// What a layer reads between two looks at its budget.
const STEP: usize = 4_096;

/// Reads the whole message.
struct EveryByte;

impl ServerLayer for EveryByte {
    const NAME: &'static str = "every-byte";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let mail = Arc::clone(mail);
        let is_text = compute.run(move |budget| {
            let mut above_ascii = 0;
            for bytes in mail.bytes().chunks(STEP) {
                budget.step()?;
                above_ascii += bytes.iter().filter(|byte| !byte.is_ascii()).count();
            }
            Ok(above_ascii == 0)
        });
        let points = Score::points(i32::from(is_text.await?));
        Ok(ServerReport::new().signal("text", points, None))
    }
}

/// The client that sends the mail: an address of the form of the Internet, which
/// alone are asked about, that no host has (6to4 of a range of the documentation).
const CLIENT: Ipv6Addr = Ipv6Addr::new(0x2002, 0xc000, 0x207, 0, 0, 0, 0, 1);
/// Where the nameserver answers, and the one that does not.
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(127, 0, 53, 42);
const SILENT_NAMESERVER: Ipv4Addr = Ipv4Addr::new(127, 0, 53, 43);

/// Lists that have nothing, and say so after a time.
struct Lists {
    answer_after: Duration,
    asked_about_domains: AtomicUsize,
}

impl Ask for Lists {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    fn test<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(std::future::ready(Some(TestResult::Passed)))
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        self.test(service, key, asked)
    }

    fn ask<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        if matches!(question, Question::Domain(_)) {
            self.asked_about_domains.fetch_add(1, Ordering::Relaxed);
        }
        Box::pin(async {
            tokio::time::sleep(self.answer_after).await;
            Some(BlocklistAnswer::NotListed)
        })
    }
}

/// The reputation services of a Personal install, which `lists` answers for, once
/// they are in use.
async fn services(lists: Arc<Lists>) -> Arc<Reputation> {
    let services = Arc::new(Reputation::new(Settings {
        catalog: Service::CATALOG,
        asks: lists,
        wanted: Box::new(|_| Wanted {
            install_type: InstallType::Personal,
            switch: Switch::Auto,
            key: None,
        }),
        changes: tokio::sync::watch::channel(0).1,
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        is_hosted: Box::new(|_| false),
        counted: Box::new(|_, _| {}),
    }));
    // It ends with the runtime.
    tokio::spawn(Arc::clone(&services).run());
    services.test(None).await.expect("known");
    services
}

/// What the DNS says of the domains of the senders. The key is one of Ed25519:
/// the signatures do not hold, and are checked all the same.
fn published(name: &str) -> Option<String> {
    let text = match name.split('.').next()? {
        "_spf" => format!("v=spf1 ip6:{CLIENT} -all"),
        "_dmarc" => "v=DMARC1; p=quarantine".to_owned(),
        "s" => "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".to_owned(),
        _ => format!("v=spf1 include:_spf.{name} -all"),
    };
    name.ends_with("example.net").then_some(text)
}

fn mail_host() -> DomainName {
    DomainName::parse("mail.example.org").expect("a name")
}

struct Site {
    root: PathBuf,
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Reception,
    delivery: Arc<Delivery>,
    senders: SenderChecks,
    clients: ClientChecks,
    lists: Arc<Lists>,
    accounts: Vec<AccountId>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    /// One whose `nameserver` and lists answer after `answer_after`.
    async fn new(nameserver: Ipv4Addr, answer_after: Duration) -> Self {
        let name = format!("tabellarius-throughput-{nameserver}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let (store, directory) = start(&root, Arc::new(SystemClock)).await;
        let mut accounts = Vec::new();
        for number in 1..=ACCOUNTS {
            let (now, name) = (SystemClock.now_unix_ms(), format!("user{number:02}"));
            accounts.push(add_account(&store, &directory, now, &name).await);
        }
        // Of messages that never come, but for one at the end.
        let examples = (1..=2 * SPAM_EXAMPLES_PER_LABEL_MAX).map(|number| {
            let label = Label::ALL[number % 2];
            let text = received(FIRST_LEARNED + number);
            learned::example(&store, number as u64, label, &text)
        });
        let examples: Vec<_> = examples.collect();
        for &account in &accounts {
            learned::learn(&store, account, &examples).await;
        }
        let clock = Arc::new(SystemClock);
        let dns = Arc::new(resolver_of(&root, nameserver, answer_after, published).await);
        let lists = Arc::new(Lists {
            answer_after,
            asked_about_domains: AtomicUsize::new(0),
        });
        let services = services(Arc::clone(&lists)).await;
        let senders = SenderChecks::new(dns.clone(), clock.clone());
        let authentication = SenderAuthentication::new(senders.clone(), TrustedForwarders::default);
        let round = ServerRound::new()
            .with(authentication)
            .with(Connection::new(Arc::clone(&services)))
            .with(Files::new(FilePolicy::default, Arc::clone(&services)))
            .with(EveryByte);
        let second = ServerRound::new()
            .with(OrdinarySigns)
            .with(MessageContent::new(Arc::clone(&services)))
            .with(Greylist::new(&store));
        let learned = AccountStatistics::new(&store, || true);
        let layers = Layers::none()
            .then_server(round)
            .then_server(second)
            .then_account(AccountRound::new().with(learned))
            .then_account(AccountRound::new().with(Votes::new(&store, || 1)));
        let delivery = Arc::new(judged_by(clock.clone(), layers));
        let directory = Arc::new(directory);
        Self {
            root,
            store,
            reception: Reception::new(clock, Arc::clone(&delivery), Arc::clone(&directory)),
            delivery,
            directory,
            senders,
            clients: ClientChecks::new(services, dns),
            lists,
            accounts,
        }
    }

    /// Has message `number` come and be stored.
    async fn deliver(&self, number: usize) -> Delivered {
        self.deliver_to(self.account_of(number), number, received(number))
            .await
    }

    async fn deliver_to(&self, account: AccountId, number: usize, received: Vec<u8>) -> Delivered {
        let now = SystemClock.now_unix_ms();
        let greylisting = Greylisting::default();
        match self
            .bring(account, number, received, now, &greylisting)
            .await
        {
            Ok(Receipt::Delivered(delivered)) => delivered,
            other => panic!("{other:?}"),
        }
    }

    /// The account message `number` of the mix is for.
    fn account_of(&self, number: usize) -> AccountId {
        self.accounts[number % self.accounts.len()]
    }

    /// Has message `number` come, stored or deferred. Says whether it was stored.
    async fn is_taken(&self, number: usize) -> bool {
        let now = SystemClock.now_unix_ms();
        let (account, received) = (self.account_of(number), received(number));
        let greylisting = Greylisting::default();
        match self
            .bring(account, number, received, now, &greylisting)
            .await
        {
            Ok(Receipt::Delivered(_)) => true,
            Err(ReceiveError::NotDelivered(DeliveryError::Deferred(_))) => false,
            other => panic!("{other:?}"),
        }
    }

    /// Has the client be one that came back: it does not wait from then on.
    async fn wait_once(&self) {
        let now = SystemClock.now_unix_ms();
        let waited = i64::try_from(GREYLIST_WAIT.as_millis()).expect("minutes");
        for (at, patience) in [
            (now - waited, Patience::HasToWait),
            (now, Patience::Waited),
            (now, Patience::Known),
        ] {
            let greylisting = Greylisting::default();
            let receipt = self
                .bring(self.accounts[0], 0, received(0), at, &greylisting)
                .await;
            assert_eq!(greylisting.patience(), Some(patience), "{receipt:?}");
            let noted = match receipt.is_ok() {
                true => greylisting.note_stored(&self.store).await,
                false => greylisting.note_deferred(&self.store).await,
            };
            noted.expect("noted");
            tokio::time::sleep(JOURNAL_COMMIT_INTERVAL).await;
            let written = self.store.commit_due_journals().await;
            written.expect("written");
        }
    }

    /// Has `received`, the text of message `number`, come for `account` at the time `at`.
    async fn bring(
        &self,
        account: AccountId,
        number: usize,
        received: Vec<u8>,
        at: i64,
        greylisting: &Greylisting,
    ) -> Result<Receipt, ReceiveError> {
        let sender = format!("ann@{}", domain(number));
        let client = OriginalClient {
            address: Some(IpAddr::V6(CLIENT)),
            helo: Some("mx.example.net".to_owned()),
        };
        let check = self.senders.begin(&client, Some(&sender), &mail_host());
        let client_check = self.clients.begin(&Peer::direct(CLIENT.into()));
        assert!(client_check.is_some());
        let mail = ReceivedMail {
            envelope: tabellarius_queue::Envelope {
                client,
                sender: Some(sender),
                ..envelope(received.len())
            },
            destinations: vec![Destination {
                accounts: vec![account],
                tag: None,
            }],
            received_at_unix_ms: at,
            text: move || Cursor::new(received.clone()),
            session: Some(Session {
                mail_host: mail_host(),
                tls_version: Some("TLSv1.3"),
                sender_check: Some(check),
                client_check,
                talked_early: false,
                greylisting: greylisting.clone(),
            }),
            refusals: Refusals::Made,
            may_be_stored: Box::new(|| true),
        };
        self.reception.receive(&self.store, mail).await
    }
}

/// Has the first account receive the messages that will be moved, each short and of a
/// sender of its own, and gives their UIDs.
async fn receive_the_moved(site: &Arc<Site>) -> Vec<u32> {
    let mut deliveries = tokio::task::JoinSet::new();
    let mut uids = Vec::new();
    for number in FIRST_MOVED..FIRST_MOVED + MOVED {
        if deliveries.len() == MOVED_AT_ONCE {
            let uid = deliveries.join_next().await.expect("a delivery");
            uids.push(uid.expect("delivered"));
        }
        let site = Arc::clone(site);
        deliveries.spawn(async move {
            let text = received_of(number, 0);
            let delivered = site.deliver_to(site.accounts[0], number, text).await;
            delivered.place.uid
        });
    }
    uids.extend(deliveries.join_all().await);
    uids
}

/// Moves `uids` of the first account to Junk, and learns until nothing is left to
/// learn. Gives how long that took.
async fn move_and_learn(site: &Site, uids: Vec<u32>) -> Duration {
    let account = site.accounts[0];
    let of = async |role| {
        let mailboxes = site.store.mailboxes(account).await.expect("read");
        let mut mailboxes = mailboxes.iter();
        let found = mailboxes.find(|mailbox| mailbox.role == Some(role));
        found.expect("it is there").id
    };
    let (inbox, junk) = (of(MailboxRole::Inbox).await, of(MailboxRole::Junk).await);
    let begun = SystemClock.monotonic();
    for uids in uids.chunks(MAIL_OP_MESSAGES_MAX) {
        let now = SystemClock.now_unix_ms();
        let mut batch = Batch::new(system(), Origin::User, now);
        batch.push::<MailboxFamily>(MailboxOp::move_messages(inbox, junk, uids.to_vec()));
        let moved = site.store.submit(DatabaseName::Account(account), batch);
        moved.await.expect("moved");
    }
    let (store, delivery) = (Arc::clone(&site.store), Arc::clone(&site.delivery));
    let learned = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&learned);
    let learner = Learner::new(
        store,
        delivery,
        || 1,
        move |what, count| {
            if matches!(what, Counted::Learned(..)) {
                counted.fetch_add(count, Ordering::Relaxed);
            }
        },
    );
    while learner.step(account, false).await.expect("learned") {}
    learner.list_voted_texts().await.expect("listed");
    let learned = learned.load(Ordering::Relaxed);
    assert_eq!(learned, SPAM_MOVED_EXAMPLES_PER_DAY as u64);
    SystemClock.monotonic() - begun
}

/// The domain message `number` comes from.
fn domain(number: usize) -> String {
    format!("d{number}.example.net")
}

/// The links of a message.
const LINKS: usize = 4;

/// Message `number` of the mix: a page with links to domains of its own, and a file
/// in base64 when it is long enough to have one.
fn received(number: usize) -> Vec<u8> {
    received_of(number, SIZES[number % SIZES.len()])
}

/// The same of `size` bytes, or as few as its text and its links take.
fn received_of(number: usize, size: usize) -> Vec<u8> {
    const TEXT: usize = 2_600;
    let mut rng = Rng(number as u64);
    let domain = domain(number);
    let mut message = format!(
        "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d={domain}; s=s;\r\n\
         \th=from:to:subject:message-id; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;\r\n\
         \tb=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\r\n\
         From: Ann <ann@{domain}>\r\nTo: user02@example.org\r\n\
         Subject: Message {number}\r\nMessage-ID: <{number}@mail.example.org>\r\n\
         References: <{}@mail.example.org>\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"part\"\r\n\r\n\
         --part\r\nContent-Type: text/html; charset=utf-8\r\n\r\n",
        number / 2
    )
    .into_bytes();
    message.extend(rng.text(TEXT));
    for link in 0..LINKS {
        // The services are asked about what was registered, so each has its own.
        let host = format!("l{link}-{number}.example");
        message.extend(format!("\r\n<p><a href=https://{host}/a?b=c>More of it</a>").into_bytes());
    }
    message.extend_from_slice(
        b"\r\n--part\r\nContent-Type: application/octet-stream\r\n\
          Content-Disposition: attachment; filename=\"report.bin\"\r\n\
          Content-Transfer-Encoding: base64\r\n\r\n",
    );
    message.extend(rng.text(size.saturating_sub(message.len())));
    message.extend_from_slice(b"\r\n--part--\r\n");
    message
}

/// Counts a message as done, however its delivery ends.
struct Done<'a>(&'a AtomicUsize);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn flat_out(site: &Arc<Site>) -> f64 {
    let next = Arc::new(AtomicUsize::new(0));
    let begun = SystemClock.monotonic();
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..FLAT_OUT_AT_ONCE {
        let (site, next) = (Arc::clone(site), Arc::clone(&next));
        clients.spawn(async move {
            loop {
                let number = next.fetch_add(1, Ordering::Relaxed);
                if number >= FLAT_OUT_MESSAGES {
                    break;
                }
                site.deliver(number).await;
            }
        });
    }
    while let Some(client) = clients.join_next().await {
        client.expect("a client");
    }
    let took = SystemClock.monotonic() - begun;
    FLAT_OUT_MESSAGES as f64 / took.as_secs_f64()
}

/// How many messages were on their way at each new one, when they come at
/// the required rate, and how many of all were stored.
async fn backlogs(site: &Arc<Site>) -> (Vec<usize>, usize) {
    let every = Duration::from_secs(1) / REQUIRED_PER_SECOND;
    let mut ticks = tokio::time::interval(every);
    // A tick that comes late does not move the next ones.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let under_way = Arc::new(AtomicUsize::new(0));
    let mut deliveries = tokio::task::JoinSet::new();
    let mut backlogs = Vec::new();
    for number in 0..OFFERED_FOR_SECONDS * REQUIRED_PER_SECOND as usize {
        ticks.tick().await;
        backlogs.push(under_way.fetch_add(1, Ordering::Relaxed));
        let (site, under_way) = (Arc::clone(site), Arc::clone(&under_way));
        deliveries.spawn(async move {
            let _done = Done(&under_way);
            site.is_taken(FLAT_OUT_MESSAGES + number).await
        });
    }
    let mut stored = 0;
    while let Some(delivery) = deliveries.join_next().await {
        stored += usize::from(delivery.expect("a delivery"));
    }
    (backlogs, stored)
}

/// Fails when more and more messages are on their way, in the `backlogs` of a run.
fn assert_steady(backlogs: &[usize]) {
    // The pipeline warms up in the first quarter.
    let quarter = backlogs.len() / 4;
    let early = fewest(&backlogs[quarter..2 * quarter]);
    let late = fewest(&backlogs[3 * quarter..]);
    println!(
        "at {REQUIRED_PER_SECOND} messages/s for {OFFERED_FOR_SECONDS} s: at least {early} on their \
         way in the second quarter, {late} in the last one; {} at most",
        backlogs.iter().max().expect("messages")
    );
    // Half a minute lies between the two quarters: a pipeline that lacks
    // one message in thirty leaves a second of mail more in the last one.
    assert!(
        late < early + REQUIRED_PER_SECOND as usize,
        "messages pile up"
    );
}

/// The fewest messages on their way during `quarter`. When the pipeline keeps
/// up, a slow sync leaves messages behind for a while and they are caught up
/// with; when it does not, even the fewest grow.
fn fewest(quarter: &[usize]) -> usize {
    *quarter.iter().min().expect("messages")
}

#[test]
fn the_mix_has_the_median_it_must_have() {
    assert!(SIZES.is_sorted());
    assert_eq!(SIZES[SIZES.len() / 2], MEDIAN);
    for (number, size) in SIZES.into_iter().enumerate() {
        let length = received(number).len();
        assert!((size..size + 900).contains(&length), "{length} for {size}");
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// What nobody answers is waited for within the budgets of the layers. A message
/// is stored or its sender told to come back, and either ends its wait.
#[test]
#[ignore = "measures the machine: sh scripts/check.sh throughput"]
fn a_silent_nameserver_does_not_have_the_mail_pile_up() {
    runtime().block_on(async {
        let site = Arc::new(Site::new(SILENT_NAMESERVER, NEVER).await);
        let (backlogs, stored) = backlogs(&site).await;
        println!("without a DNS: {stored} of {} stored", backlogs.len());
        assert_steady(&backlogs);
        site.directory.finish().await;
    });
}

#[test]
#[ignore = "measures the machine: sh scripts/check.sh throughput"]
fn the_pipeline_sustains_the_required_rate() {
    // The rate is that of a server under the unit of `dist/`.
    let arenas = std::env::var("MALLOC_ARENA_MAX");
    assert_eq!(arenas, Ok(GLIBC_MALLOC_ARENAS.to_string()));
    runtime().block_on(async {
        let site = Arc::new(Site::new(NAMESERVER, LOOKUP_TIME).await);
        site.wait_once().await;
        let rate = flat_out(&site).await;
        println!("flat out: {rate:.1} messages/s of a median of {MEDIAN} bytes");
        let uids = receive_the_moved(&site).await;
        let (sent, learning) = tokio::join!(backlogs(&site), move_and_learn(&site, uids));
        println!("{MOVED} messages moved to Junk meanwhile are learned in {learning:?}");
        assert!(learning < LEARNED_WITHIN, "it learns too slowly");
        let (backlogs, stored) = sent;
        assert_steady(&backlogs);
        assert_eq!(stored, backlogs.len(), "deferred");
        assert!(
            rate >= f64::from(REQUIRED_PER_SECOND),
            "too slow: {rate:.1}"
        );
        // Each service in use that has domains was asked about that of the author and of
        // each link. Flat out, a few messages come when there is no memory to read their
        // links, and are judged without.
        let is_asked = |service: &&Service| {
            let standing = service.standing(InstallType::Personal, Switch::Auto, false);
            standing == Standing::On && service.self_test(Asked::Domain).is_some()
        };
        let services = Service::CATALOG.iter().filter(is_asked).count();
        let messages = FLAT_OUT_MESSAGES + backlogs.len();
        let all = services * (1 + LINKS) * messages;
        let asked = site.lists.asked_about_domains.load(Ordering::Relaxed);
        println!("the lists were asked {asked} times about domains, {all} without a second name");
        assert!(asked >= all / 10 * 9, "{asked} of {all}");
        // The layer was not left out for its time. The message is one the account
        // learned from, and still has: nobody moved anything there.
        let number = FIRST_LEARNED + 1;
        let last = site
            .deliver_to(site.accounts[1], number, received(number))
            .await;
        let stored = site.store.message(last.account, last.place.id).await;
        let blob = stored.expect("read").expect("a message").blob;
        let bytes = site.store.open_account_blob(last.account, blob, Vec::new());
        let text = String::from_utf8(bytes.await.expect("opened").1).expect("text");
        for found in ["spf=pass ", "dkim=fail ", "dmarc=pass "] {
            assert!(text.contains(found), "{found}: {}", &text[..500]);
        }
        // Nor was the one that has the account look at what it learned.
        let mailbox = MailboxName::parse("INBOX").expect("a name");
        let uid = last.place.uid;
        let which = WhichMessage::Place { mailbox, uid };
        let found = site.store.judged_messages(last.account, which).await;
        let found = found.expect("read");
        let verdict = found[0].verdict.as_deref().expect("it was judged");
        let verdict = VerdictRecord::from_bytes(verdict).expect("of this build");
        let mut signals = verdict.signals.iter();
        let compared = signals.any(|signal| signal.layer == AccountStatistics::NAME);
        assert!(compared, "{verdict:?}");
        site.directory.finish().await;
    });
}

//! Port 25 on a store and a directory of its own, in this process, where a
//! test can hold a commit, a reading or the time. What the shipped binary
//! does is in the process tests.

use std::net::IpAddr;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;

use tabellarius_config::Settings;
use tabellarius_delivery::{FanOut, OutgoingMail, OutgoingOrigin};
use tabellarius_directory::AccountChange;
use tabellarius_pim::PimFamily;
use tabellarius_smtp::{BounceMail, BounceRefusal, BounceTaken, Bounced, Envelope};
use tabellarius_spam::reputation::{self, Reputation};
use tabellarius_spam::{KnownCorrespondents, Layers, Refusals};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{Batch, DatabaseName, PausePoint, Spooled, StoredMessage, WalSync};
use tabellarius_tls::{Certificates, ClientTls, PolicyText, TrustAnchors};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::alert::{Alert, NoAlerts, RecordingAlerts};
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::egress::reputation::{InstallType, Service, Switch};
use tabellarius_types::host::HostSet;
use tabellarius_types::id::{AllocatedId, DeliveryId, MessageId};
use tabellarius_types::limits::{
    DELIVERIES_READ_AT_ONCE, INBOUND_ACCEPTED_AT_ONCE, INBOUND_HELLO_MAX_BYTES,
    INBOUND_OPEN_RECORDS_MAX, SMTP_GUESS_WAIT, SMTP_GUESSES_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
    SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tabellarius_types::peer::{OriginalClient, TrustedRelays};
use tabellarius_types::unsubscribe::{UnsubscribeToken, Unsubscriber};
use tabellarius_types::{Clock, SystemClock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::logging::tests::Captured;
use crate::registry::Registries;
use crate::settings::Sections;
use crate::shadow::{Turns, Writing};

mod attached;
mod authenticated;
mod content;
mod greylisted;
mod judged;
mod learned;
mod listed;
mod moved;
mod relationship;
mod shadow;

#[path = "../../../smtp/tests/support/certificate.rs"]
pub(crate) mod certificate;

const MAIL_HOST: &str = "mail.example.com";
const TEXT: &str = "Subject: Hello\r\n\r\nThe text.\r\n";
/// What the tests give the sessions left at a stop: enough for any machine.
const PATIENCE: Duration = Duration::from_secs(60);
/// What a stop is waited for. A delivery that it does not give up ends by its
/// own limit, later than that.
const STOPPED_WITHIN: Duration = Duration::from_secs(SMTP_DELIVERY_TIMEOUT.as_secs() / 2);

/// How a message comes to be stored: in its one account, or in a record for
/// several. Whatever a peer is promised holds for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    OneAccount,
    SeveralAccounts,
}

/// No token is one of this server.
struct NoBounces;

impl TakeBounces for NoBounces {
    fn check(&self, _: &BounceToken) -> Result<DeliveryId, BounceRefusal> {
        Err(BounceRefusal::Unknown)
    }

    fn find(
        &self,
        _: DeliveryId,
    ) -> Pin<Box<dyn Future<Output = Result<Bounced, BounceRefusal>> + Send + '_>> {
        Box::pin(async { Err(BounceRefusal::Unknown) })
    }

    fn not_received(&self, _: &Bounced) {}

    fn take(&self, _: BounceMail) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async { BounceTaken::NotNow })
    }
}

/// The same for the addresses of List mail.
struct NoUnsubscribes;

impl TakeUnsubscribes for NoUnsubscribes {
    fn find(
        &self,
        _: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, BounceRefusal>> + Send + '_>> {
        Box::pin(async { Err(BounceRefusal::Unknown) })
    }

    fn not_received(&self, _: Unsubscriber) {}

    fn take(
        &self,
        _: Unsubscriber,
        _: i64,
    ) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async { BounceTaken::NotNow })
    }
}

const WAYS: [Way; 2] = [Way::OneAccount, Way::SeveralAccounts];

impl Way {
    /// The recipients a peer names.
    fn recipients(self) -> &'static [&'static str] {
        match self {
            Way::OneAccount => &["user01+Shop@example.org"],
            Way::SeveralAccounts => &["user01+Shop@example.org", "team@example.org"],
        }
    }

    /// Where the text was read whole, and nothing is committed.
    fn sealed(self) -> PausePoint {
        match self {
            Way::OneAccount => PausePoint::AccountBlobSealed,
            Way::SeveralAccounts => PausePoint::QueueBlobSealed,
        }
    }

    /// Where the commit begins that the peer is told of.
    fn commits(self) -> PausePoint {
        match self {
            Way::OneAccount => PausePoint::AccountWriterCommit,
            Way::SeveralAccounts => PausePoint::WriterCommit,
        }
    }

    /// The messages that are read at once.
    fn turns(self) -> usize {
        match self {
            Way::OneAccount => DELIVERIES_READ_AT_ONCE,
            Way::SeveralAccounts => INBOUND_ACCEPTED_AT_ONCE,
        }
    }

    /// Those that are read beside a message at its commit.
    fn turns_beside_a_commit(self) -> usize {
        match self {
            Way::OneAccount => DELIVERIES_READ_AT_ONCE,
            // A record keeps its turn until it is committed.
            Way::SeveralAccounts => INBOUND_ACCEPTED_AT_ONCE - 1,
        }
    }
}

/// What `future` gives, or a panic when it gives nothing within [`PATIENCE`].
/// That is the time of the machine: a test may have stopped that of the runtime.
async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
    let (waiting, is_over) = mpsc::channel::<()>();
    let (late, is_late) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        if is_over.recv_timeout(PATIENCE) == Err(mpsc::RecvTimeoutError::Timeout) {
            let _ = late.send(());
        }
    });
    let given = tokio::select! {
        given = future => given,
        Ok(()) = is_late => panic!("not in time: {what}"),
    };
    drop(waiting);
    given
}

/// Waits until `is_so`, as [`soon`] waits.
async fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    let waited = async {
        while !is_so() {
            sleep(Duration::from_millis(1)).await;
        }
    };
    soon(what, waited).await;
}

/// The clock of the deliveries, or that of the sessions, which fails when it is
/// told to, and is ahead by the time a test had it pass.
#[derive(Default)]
struct FragileClock {
    is_broken: AtomicBool,
    ahead: Mutex<Duration>,
    /// How far the wall clock alone is ahead.
    jumped: Mutex<Duration>,
}

impl FragileClock {
    fn elapse(&self, time: Duration) {
        *self.ahead.lock().expect("held") += time;
    }
}

impl Clock for FragileClock {
    fn now_unix_ms(&self) -> i64 {
        assert!(!self.is_broken.load(Ordering::Relaxed), "a broken clock");
        let ahead = *self.ahead.lock().expect("held") + *self.jumped.lock().expect("held");
        let ahead = ahead.as_millis();
        SystemClock.now_unix_ms() + i64::try_from(ahead).expect("days")
    }

    fn monotonic(&self) -> Duration {
        SystemClock.monotonic() + *self.ahead.lock().expect("held")
    }
}

/// A server that has the accounts `user01@example.org` and
/// `user02@example.org`, and the Alias `team@example.org` of both.
struct Stage {
    root: PathBuf,
    store: Arc<Store>,
    directory: Arc<Directory>,
    reception: Arc<Reception>,
    clock: Arc<FragileClock>,
    /// That of the sessions, which does not fail with the other.
    of_sessions: Arc<FragileClock>,
    /// That of the store.
    of_store: Arc<FragileClock>,
    metrics: Arc<Metrics>,
    certificates: Arc<Certificates>,
    account: AccountId,
    /// That of `user02@example.org`.
    other: AccountId,
    senders: SenderChecks,
    clients: ClientChecks,
    settings: Arc<Settings>,
    inbound: SmtpInboundSettings,
    shadow: Arc<Shadow>,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A resolver that knows no nameserver, whose every answer is an error.
fn no_dns() -> tabellarius_dns::Dns {
    tabellarius_dns::Dns::new(tabellarius_dns::Settings {
        resolv_conf: PathBuf::from("/nowhere/resolv.conf"),
        trust_anchor: tabellarius_dns::TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    })
}

/// The reputation services, asked through `dns` once they run.
fn services(dns: Arc<dyn reputation::Ask>, changes: watch::Receiver<u64>) -> Reputation {
    services_counted(dns, changes, &Metrics::new())
}

/// The same, whose lookups `metrics` counts.
fn services_counted(
    dns: Arc<dyn reputation::Ask>,
    changes: watch::Receiver<u64>,
    metrics: &Metrics,
) -> Reputation {
    Reputation::new(reputation::Settings {
        catalog: Service::CATALOG,
        asks: dns,
        wanted: Box::new(|_| reputation::Wanted {
            install_type: InstallType::Personal,
            switch: Switch::Auto,
            key: None,
        }),
        changes,
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        is_hosted: Box::new(|_| false),
        counted: Box::new(metrics.reputation_answers()),
    })
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

fn address(local_part: &str) -> Address {
    let domain = DomainName::parse("example.org").expect("a name");
    Address::new(local_part, domain).expect("an address")
}

fn user() -> Address {
    address("user01")
}

/// The protection of the server that is released, without its layers.
fn protecting(store: &Arc<Store>) -> Layers {
    Layers::none().protected_by(KnownCorrespondents::new(store))
}

impl Stage {
    /// Has the User of the first account send a message to `recipient`: what
    /// the account commits is what the filter goes by when the answer comes.
    async fn writes_to(&self, recipient: &str) {
        let sent = format!("To: Friend <{recipient}>\r\n\r\nHello\r\n");
        let sent = OutgoingMail {
            origin: OutgoingOrigin::UserSubmission,
            sender: Some("user01@example.org"),
            recipients: &[recipient.to_owned()],
            bytes: sent.as_bytes(),
            message: &tabellarius_mime::read(sent.as_bytes()),
        };
        let user = Actor::new(Principal::Account(self.account));
        let mut batch = Batch::new(user, tabellarius_types::actor::Origin::User, 0);
        for op in sent.correspondents() {
            batch.push::<PimFamily>(op);
        }
        tabellarius_pim::carry(&mut batch);
        let of_the_user = DatabaseName::Account(self.account);
        let committed = self.store.submit(of_the_user, batch).await;
        committed.expect("committed");
    }

    /// With a spam filter that has no layer, and the protection of the server
    /// that is released.
    async fn new() -> Self {
        Self::with_filter(protecting).await
    }

    /// The same server, whose spam filter has `layers`.
    async fn judged_by(layers: Layers) -> Self {
        Self::with_filter(|_| layers).await
    }

    async fn with_filter(layers: impl FnOnce(&Arc<Store>) -> Layers) -> Self {
        Self::with_directory(|store, _| layers(store)).await
    }

    /// The same, for layers that go by the directory too.
    async fn with_directory(layers: impl FnOnce(&Arc<Store>, &Arc<Directory>) -> Layers) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tabellarius-inbound-{}-{number}", std::process::id());
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let Registries {
            ops,
            intents,
            settings,
        } = match Registries::assemble() {
            Ok(registries) => registries,
            Err(error) => panic!("{error}"),
        };
        let of_store = Arc::new(FragileClock::default());
        let store = Store::open_with_intents(
            root.join("data"),
            test_master_keys(&root.join("credentials")).expect("the test KEK"),
            Arc::new(ops),
            Arc::new(intents),
            of_store.clone(),
        );
        let store = Arc::new(store.await.expect("opened"));
        let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
        let hosts = HostSet::new(mail_host).expect("short");
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        directory
            .create_domain(&store, system(), 0, user().domain().clone(), None)
            .await
            .expect("added");
        let users = [user(), address("user02")];
        let mut accounts = Vec::new();
        for user in users.clone() {
            let created = directory.create_account(&store, system(), 0, user, |_, _| Ok(()));
            accounts.push(created.await.expect("created").id);
        }
        directory
            .create_alias(&store, system(), 0, address("team"), users.into())
            .await
            .expect("created");
        let clock = Arc::new(FragileClock::default());
        let directory = Arc::new(directory);
        let metrics = Arc::new(Metrics::new());
        let Sections {
            registry,
            smtp_inbound: inbound,
            spam,
            ..
        } = settings;
        let settings = Settings::load(registry, &store).await.expect("loaded").0;
        let settings = Arc::new(settings);
        let delivery =
            crate::spam::delivery(clock.clone(), layers(&store, &directory), &spam, &metrics);
        let delivery = Arc::new(delivery.expect("a filter"));
        let shadow = Arc::new(Shadow {
            store: Arc::clone(&store),
            delivery: Arc::clone(&delivery),
            settings: Arc::clone(&settings),
            source: spam.shadow(&inbound),
            clock: clock.clone(),
            metrics: Arc::clone(&metrics),
            turns: Turns::default(),
            missed: Arc::default(),
            writing: Writing::default(),
        });
        let reception = Reception::new(clock.clone(), delivery, Arc::clone(&directory));
        Self {
            root,
            store,
            directory,
            reception: Arc::new(reception),
            clock,
            of_sessions: Arc::default(),
            of_store,
            metrics,
            certificates: Arc::default(),
            account: accounts[0],
            other: accounts[1],
            senders: SenderChecks::new(Arc::new(no_dns()), Arc::new(SystemClock)),
            clients: ClientChecks::new(
                Arc::new(services(
                    Arc::new(no_dns()),
                    watch::Sender::new(0).subscribe(),
                )),
                Arc::new(no_dns()),
            ),
            settings,
            inbound,
            shadow,
        }
    }

    fn deliveries(&self) -> Deliveries {
        let rejections = RejectionLog {
            pseudonyms: self.pseudonyms(),
            metrics: Arc::clone(&self.metrics),
        };
        let (store, reception) = (Arc::clone(&self.store), Arc::clone(&self.reception));
        Deliveries::new(store, reception, rejections, Arc::clone(&self.shadow))
    }

    fn pseudonyms(&self) -> Arc<Pseudonyms> {
        let pseudonyms = Pseudonyms::new(Arc::new(SystemClock));
        pseudonyms.use_store(&self.store);
        Arc::new(pseudonyms)
    }

    fn site(&self) -> InboundSite {
        InboundSite {
            directory: Arc::clone(&self.directory),
            settings: self.inbound.clone(),
            pseudonyms: Arc::new(Pseudonyms::new(Arc::new(SystemClock))),
            metrics: Arc::clone(&self.metrics),
            senders: self.senders.clone(),
            clients: self.clients.clone(),
            deliveries: Arc::new(self.deliveries()),
        }
    }

    fn delivering(&self) -> Delivering {
        let site = Arc::new(self.site());
        Delivering {
            deliveries: Arc::clone(&site.deliveries),
            site,
        }
    }

    fn smtp(&self, patience: Duration) -> Arc<Smtp> {
        let clock: Arc<dyn Clock> = self.of_sessions.clone();
        let tls = Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::clone(&clock),
            Arc::clone(&self.certificates),
        ));
        Arc::new(Smtp::new(
            self.site(),
            Arc::new(NoBounces),
            Arc::new(NoUnsubscribes),
            tls,
            clock,
            move || patience,
        ))
    }

    /// The accounts of [`Way::recipients`].
    fn accounts(&self, way: Way) -> Vec<AccountId> {
        match way {
            Way::OneAccount => vec![self.account],
            Way::SeveralAccounts => vec![self.account, self.other],
        }
    }

    /// The messages of `account` with their bytes.
    async fn messages(&self, account: AccountId) -> Vec<(StoredMessage, String)> {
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
        let mut messages = Vec::new();
        for id in ids {
            let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
            let message = self
                .store
                .message(account, MessageId::from_allocated(id))
                .await;
            let message = message.expect("read").expect("it is there");
            let opened = self
                .store
                .open_account_blob(account, message.blob, Vec::new());
            let (_, bytes) = opened.await.expect("opened");
            messages.push((message, String::from_utf8(bytes).expect("text")));
        }
        messages
    }

    /// The messages of `account`, as they are stored.
    async fn stored(&self, account: AccountId) -> Vec<String> {
        let messages = self.messages(account).await.into_iter();
        messages.map(|(_, bytes)| bytes).collect()
    }

    /// Has every account get its copy of the messages recorded.
    async fn fan_out(&self) {
        self.fan_out_until(|| true).await;
    }

    /// The same, and until `is_told`: the server says that a record is done some
    /// time after it is.
    async fn fan_out_until(&self, is_told: impl Fn() -> bool) {
        let is_done = async {
            let flows = async || self.store.owned_flows::<FanOut>(None).await.expect("read");
            while !(flows().await.is_empty() && is_told()) {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let interval = Duration::from_millis(10);
        tokio::select! {
            () = self.reception.run(&self.store, &NoAlerts, interval) => {
                unreachable!("it never ends")
            }
            () = soon("every copy is made", is_done) => {}
        }
    }

    /// Checks that `count` messages came by `way`, once they are in the
    /// accounts, each once in each of them.
    async fn assert_stored(&self, way: Way, count: usize) {
        self.fan_out().await;
        let (first, second) = (
            self.stored(self.account).await,
            self.stored(self.other).await,
        );
        assert_eq!(first.len(), count, "{way:?}");
        match way {
            Way::OneAccount => assert_eq!(second, Vec::<String>::new()),
            Way::SeveralAccounts => assert_eq!(second, first),
        }
    }

    async fn spooled(&self, text: &[u8]) -> Spooled {
        let mut writer = self.store.spool().receive();
        writer.append(text).await.expect("spooled");
        writer.finish().await.expect("spooled")
    }

    /// A message for one address that leads to `accounts`, received whole.
    async fn message(&self, accounts: Vec<AccountId>, text: &[u8]) -> Message {
        Message {
            id: "a2b3c4".to_owned(),
            received_at_unix_ms: 0,
            received: ["from a", "by b", "today"].map(str::to_owned),
            envelope: Envelope {
                peer: tabellarius_types::peer::Peer::direct(IpAddr::from([192, 0, 2, 7])),
                hello: "a".to_owned(),
                sender: None,
                smtputf8: false,
                returned: None,
                id: None,
                recipients: vec![tabellarius_smtp::Recipient {
                    address: user().to_string(),
                    tag: None,
                    accounts,
                    notify: None,
                    original: None,
                }],
                refusals: Refusals::Made,
            },
            session: tabellarius_spam::Session {
                mail_host: DomainName::parse("mail.example.org").expect("a name"),
                tls_version: None,
                sender_check: None,
                client_check: None,
                talked_early: false,
                greylisting: tabellarius_spam::Greylisting::default(),
            },
            text: self.spooled(text).await,
        }
    }

    /// Has `time` pass, for the sessions, the deliveries and the store.
    fn elapse(&self, time: Duration) {
        self.clock.elapse(time);
        self.of_sessions.elapse(time);
        self.of_store.elapse(time);
    }

    /// Waits until a job of the store is held at `point`.
    async fn paused_at(&self, point: PausePoint) {
        let is_paused = || self.store.wait_paused(point, Duration::ZERO).expect("open");
        until("a job is held", is_paused).await;
    }

    /// Takes every turn to be read there is.
    async fn hold_the_turns(&self, way: Way) -> HeldTurns {
        self.hold(way, way.turns()).await
    }

    /// Has `count` messages read that never come to their end.
    async fn hold(&self, way: Way, count: usize) -> HeldTurns {
        let (reached, mut reading) = tokio::sync::mpsc::unbounded_channel();
        let (mut releases, mut deliveries) = (Vec::new(), JoinSet::new());
        for _ in 0..count {
            let (release, held) = mpsc::channel();
            releases.push(release);
            let reader = HeldReader {
                reached: reached.clone(),
                held,
                text: None,
            };
            let message = self.message(self.accounts(way), b"a").await;
            let mail = read_by(received(message, &Arc::default()), reader);
            let (store, reception) = (Arc::clone(&self.store), Arc::clone(&self.reception));
            deliveries.spawn(async move {
                let delivered = reception.receive(&store, mail).await;
                assert!(delivered.is_err(), "the reading fails");
            });
        }
        for _ in 0..count {
            soon("a reader", reading.recv()).await.expect("a reader");
        }
        HeldTurns {
            releases,
            deliveries,
        }
    }

    /// Has the metrics show `line`, whole.
    fn assert_shown(&self, line: &str) {
        let metrics = self.metrics.exposed();
        assert!(
            metrics.lines().any(|shown| shown == line),
            "{line}: {metrics}"
        );
    }

    /// Waits until the metrics show `line`, whole.
    async fn shown(&self, line: &str) {
        until(line, || {
            self.metrics.exposed().lines().any(|shown| shown == line)
        })
        .await;
    }

    /// Closes the store, which everything else has to have let go.
    async fn close(self) {
        self.reception.finish().await;
        self.directory.finish().await;
        let store = Arc::clone(&self.store);
        drop(self);
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    }
}

/// `mail`, whose text is what `reader` gives once it is read to be stored. One
/// that is to be recorded is read before to be judged, as it came.
fn read_by<S, R, T>(
    mail: ReceivedMail<S>,
    reader: R,
) -> ReceivedMail<impl Fn() -> Box<dyn Read + Send> + Send + 'static>
where
    S: Fn() -> T + Send + 'static,
    R: Read + Send + 'static,
    T: Read + Send + 'static,
{
    let accounts = mail.destinations.iter().flat_map(|to| &to.accounts);
    let mut judged_before = accounts.count() > 1;
    let mut reader = Some(reader);
    let readers = Mutex::new(move || -> Box<dyn Read + Send> {
        if std::mem::take(&mut judged_before) {
            return Box::new((mail.text)());
        }
        Box::new(reader.take().expect("read once"))
    });
    ReceivedMail {
        envelope: mail.envelope,
        destinations: mail.destinations,
        received_at_unix_ms: mail.received_at_unix_ms,
        text: move || (readers.lock().expect("no panic"))(),
        session: None,
        refusals: mail.refusals,
        may_be_stored: mail.may_be_stored,
    }
}

/// Gives nothing until it is let go, which is when the other end is dropped,
/// then its text, or a failure when it has none.
struct HeldReader {
    reached: tokio::sync::mpsc::UnboundedSender<()>,
    held: mpsc::Receiver<()>,
    text: Option<&'static [u8]>,
}

impl Read for HeldReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let _ = self.reached.send(());
        let _ = self.held.recv();
        match &mut self.text {
            Some(text) => text.read(buffer),
            None => Err(io::ErrorKind::Other.into()),
        }
    }
}

struct HeldTurns {
    releases: Vec<mpsc::Sender<()>>,
    deliveries: JoinSet<()>,
}

impl HeldTurns {
    async fn release(mut self) {
        self.releases.clear();
        while let Some(delivery) = soon("a delivery", self.deliveries.join_next()).await {
            delivery.expect("a delivery");
        }
    }
}

/// A listener served by `smtp`.
struct Listening {
    at: SocketAddr,
    stop: CancellationToken,
    serving: JoinHandle<()>,
}

impl Listening {
    async fn start(smtp: Arc<Smtp>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let at = listener.local_addr().expect("an address");
        let stop = CancellationToken::new();
        let serving = tokio::spawn(smtp.run(listener, stop.clone()));
        Self { at, stop, serving }
    }

    async fn stop(self) {
        self.stop.cancel();
        soon("the listener ends", self.serving)
            .await
            .expect("ended");
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for S {}

/// A mail server that sends.
struct Peer(BufReader<Box<dyn Stream>>);

impl Peer {
    #[expect(
        clippy::disallowed_methods,
        reason = "connects to an address, which resolves no name"
    )]
    async fn connect(to: SocketAddr) -> Self {
        let stream = TcpStream::connect(to).await.expect("connected");
        Self(BufReader::new(Box::new(stream)))
    }

    /// Connects, and says all that comes before the text of a message.
    async fn ready_to_send(to: SocketAddr, way: Way) -> Self {
        let mut peer = Self::connect(to).await;
        assert!(peer.reply().await.starts_with("220 "));
        peer.begin(way).await;
        peer
    }

    /// Says all that comes before the text of a message.
    async fn begin(&mut self, way: Way) {
        self.begin_for(way.recipients()).await;
    }

    async fn begin_for(&mut self, recipients: &[&str]) {
        let mut commands = vec![
            "EHLO client.example.net".to_owned(),
            "MAIL FROM:<sender@example.net>".to_owned(),
        ];
        let recipients = recipients.iter();
        commands.extend(recipients.map(|recipient| format!("RCPT TO:<{recipient}>")));
        for command in commands {
            let reply = self.say(&format!("{command}\r\n")).await;
            assert!(reply.starts_with("250 "), "{command}: {reply}");
        }
        let reply = self.say("DATA\r\n").await;
        assert!(reply.starts_with("354 "), "{reply}");
    }

    /// Connects, names `unknown` recipients nobody has here, and leaves.
    async fn guess(to: SocketAddr, unknown: usize) {
        let mut peer = Self::connect(to).await;
        assert!(peer.reply().await.starts_with("220 "));
        peer.say("EHLO client.example.net\r\n").await;
        peer.say("MAIL FROM:<>\r\n").await;
        for _ in 0..unknown {
            let reply = peer.say(GUESS).await;
            assert!(reply.starts_with("550 5.1.1 "), "{reply}");
        }
        assert!(peer.say("QUIT\r\n").await.starts_with("221 "));
    }

    /// Makes the handshake with [`MAIL_HOST`], whose certificate is `pem`.
    async fn encrypt(self, root: &Path, pem: &str) -> Self {
        let file = root.join("certificate");
        std::fs::write(&file, pem).expect("written");
        let anchors = TrustAnchors::read(&file).await.expect("an anchor");
        let client = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
        let stream = client.connect(&anchors, MAIL_HOST, self.0.into_inner());
        Self(BufReader::new(Box::new(stream.await.expect("encrypted"))))
    }

    async fn send(&mut self, text: &str) {
        let sent = self.0.get_mut().write_all(text.as_bytes()).await;
        sent.expect("sent");
    }

    async fn say(&mut self, text: &str) -> String {
        self.send(text).await;
        self.reply().await
    }

    /// The last line of the next reply; nothing once the server closed.
    async fn reply(&mut self) -> String {
        self.reply_lines().await.pop().expect("a line")
    }

    async fn reply_lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let read = soon("a reply", self.0.read_line(&mut line)).await;
            read.expect("read");
            let is_last = line.as_bytes().get(3) != Some(&b'-');
            lines.push(line);
            if is_last {
                return lines;
            }
        }
    }
}

const GUESS: &str = "RCPT TO:<nobody@example.org>\r\n";

fn whole(text: &str) -> String {
    format!("{text}.\r\n")
}

#[tokio::test]
async fn a_message_is_stored_below_the_trace_headers_of_the_server() {
    for way in WAYS {
        let stage = Stage::new().await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        let reply = peer.say(&whole(TEXT)).await;
        let id = reply
            .strip_prefix("250 2.0.0 Message ")
            .and_then(|reply| reply.strip_suffix(" stored\r\n"))
            .unwrap_or_else(|| panic!("{reply}"));
        if way == Way::SeveralAccounts {
            // Nobody waited for the accounts.
            assert_eq!(stage.stored(stage.account).await, Vec::<String>::new());
            stage.assert_shown("tabellarius_inbound_records_open 1");
        }
        stage.assert_stored(way, 1).await;
        let stored = stage.stored(stage.account).await.remove(0);
        let start = format!(
            "Return-Path: <sender@example.net>\r\n\
             Authentication-Results: {MAIL_HOST};\r\n\
             \tx-tls=none smtp.version=plaintext\r\n\
             Received: from client.example.net ([127.0.0.1])\r\n\
             \tby {MAIL_HOST} with ESMTP id {id};\r\n\t"
        );
        let rest = stored.strip_prefix(&start);
        let rest = rest.unwrap_or_else(|| panic!("{stored}"));
        let (date, text) = rest.split_once("\r\n").expect("a date");
        assert!(date.ends_with(" +0000"), "{date}");
        assert_eq!(text, TEXT);

        let lines = [
            "tabellarius_smtp_events_total{event=\"message_stored\"} 1",
            "tabellarius_smtp_spool_memory_bytes 0",
            "tabellarius_smtp_spool_disk_bytes 0",
            "tabellarius_delivery_memory_bytes 0",
            "tabellarius_inbound_records_open 0",
            "tabellarius_inbound_copies_in_hand 0",
            "tabellarius_smtp_guessers 0",
        ];
        for line in lines {
            // What a copy held is given back after its commit.
            stage.shown(line).await;
        }
        listening.stop().await;
        // They hold nothing of the store, which closes while they are there.
        let metrics = Arc::clone(&stage.metrics);
        stage.close().await;
        let metrics = metrics.exposed();
        for line in lines {
            assert!(metrics.lines().any(|shown| shown == line), "{metrics}");
        }
    }
}

#[tokio::test]
async fn a_message_is_encrypted_on_its_way_once_there_is_a_certificate() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::connect(listening.at).await;
    peer.reply().await;
    let offers = |lines: &[String]| lines.iter().any(|line| line[4..].trim() == "STARTTLS");
    peer.send("EHLO client.example.net\r\n").await;
    assert!(!offers(&peer.reply_lines().await));
    let reply = peer.say("STARTTLS\r\n").await;
    assert!(reply.starts_with("454 4.7.0 "), "{reply}");

    let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
    let (issued, pem) = certificate::issue(&mail_host);
    stage.certificates.replace([(mail_host, issued)]);
    peer.send("EHLO client.example.net\r\n").await;
    assert!(offers(&peer.reply_lines().await));
    let reply = peer.say("STARTTLS\r\n").await;
    assert!(reply.starts_with("220 "), "{reply}");
    let mut peer = peer.encrypt(&stage.root, &pem).await;
    peer.begin(Way::OneAccount).await;
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("250 "), "{reply}");

    let stored = stage.stored(stage.account).await;
    let [stored] = &stored[..] else {
        panic!("{stored:?}");
    };
    let found = "\tx-tls=pass smtp.version=TLSv1.3";
    assert_eq!(stored.lines().nth(2), Some(found), "{stored}");
    let received = stored.lines().nth(4).expect("a line");
    let by = format!("\tby {MAIL_HOST} with ESMTPS id ");
    assert!(received.starts_with(&by), "{received}");
    assert!(received.contains(" tls TLS_"), "{received}");
    assert!(
        received.ends_with(" group X25519MLKEM768 (TLSv1.3);"),
        "{received}"
    );
    listening.stop().await;
    stage.close().await;
}

/// The limit is one for the listeners and the sessions together.
#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "reads the paused time of the test, which is that of the timers"
)]
async fn an_address_that_guesses_waits_and_keeps_its_place_when_it_leaves() {
    const SLOWED: &str = "tabellarius_smtp_events_total{event=\"too_many_unknown_recipients\"}";
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let listening = Listening::start(Arc::clone(&smtp)).await;
    let places = || {
        let places = std::iter::from_fn(|| smtp.admission.admit(listening.at.ip()));
        places.collect::<Vec<_>>().len()
    };
    let mut left = SMTP_GUESSES_MAX;
    while left > 0 {
        let guessed = left.min(SMTP_RECIPIENTS_REFUSED_MAX - 1);
        Peer::guess(listening.at, guessed).await;
        left -= guessed;
    }
    stage.assert_shown("tabellarius_smtp_guessers 1");
    assert!(!stage.metrics.exposed().contains(SLOWED));
    let are_free = || places() == SMTP_CONNECTIONS_PER_ADDRESS_MAX;
    until("the sessions ended", are_free).await;

    let mut peer = Peer::connect(listening.at).await;
    peer.reply().await;
    peer.say("EHLO client.example.net\r\n").await;
    peer.say("MAIL FROM:<>\r\n").await;
    tokio::time::pause();
    let begun = Instant::now();
    let reply = peer.say(GUESS).await;
    assert!(reply.starts_with("550 5.1.1 "), "{reply}");
    assert_eq!(begun.elapsed().as_secs(), SMTP_GUESS_WAIT.as_secs());
    // Others may share its address.
    let known = Instant::now();
    let reply = peer.say("RCPT TO:<user01@example.org>\r\n").await;
    assert!(reply.starts_with("250 "), "{reply}");
    assert!(known.elapsed() < SMTP_GUESS_WAIT / 2);
    tokio::time::resume();
    stage.assert_shown(&format!("{SLOWED} 1"));

    peer.send(GUESS).await;
    let twice = format!("{SLOWED} 2");
    until(&twice, || stage.metrics.exposed().contains(&twice)).await;
    tokio::time::pause();
    drop(peer);
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(places(), SMTP_CONNECTIONS_PER_ADDRESS_MAX - 1);
    sleep(SMTP_GUESS_WAIT).await;
    tokio::time::resume();
    let are_free = || places() == SMTP_CONNECTIONS_PER_ADDRESS_MAX;
    until("the sessions ended", are_free).await;
    drop(smtp);
    listening.stop().await;
    stage.close().await;
}

/// The sessions, the deliveries and the records judge the same words each on
/// their own: one the first took and another refuses would be deferred for
/// ever.
#[tokio::test]
async fn the_longest_and_the_oddest_names_taken_are_delivered() {
    const HELLO: &str = "EHLO a\r\n";
    const FROM_NOBODY: &str = "MAIL FROM:<>\r\n";
    const TO_USER: &str = "RCPT TO:<user01@example.org>\r\n";
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let hello = |name: &str| format!("EHLO {name}\r\n");
    let sender = |name: &str| format!("MAIL FROM:<{name}@example.org> SMTPUTF8\r\n");
    let envelope_id = |id: &str| format!("MAIL FROM:<> ENVID={id}\r\n");
    let tag = |tag: &str| format!("RCPT TO:<user01+{tag}@example.org>\r\n");
    let original = |address: &str| format!("{} ORCPT=rfc822;{address}\r\n", TO_USER.trim());
    let kind = |kind: &str| format!("{} ORCPT={kind};a\r\n", TO_USER.trim());

    // The commands of each message up to its first recipient.
    let mut tried = Vec::new();
    type LineOf<'a> = &'a dyn Fn(&str) -> String;
    let fields: [(&[&str], LineOf<'_>, &[&str]); 6] = [
        (&[], &hello, &[FROM_NOBODY, TO_USER]),
        (&[HELLO], &sender, &[TO_USER]),
        (&[HELLO], &envelope_id, &[TO_USER]),
        (&[HELLO, FROM_NOBODY], &tag, &[]),
        (&[HELLO, FROM_NOBODY], &original, &[]),
        (&[HELLO, FROM_NOBODY], &kind, &[]),
    ];
    for (before, line_of, after) in fields {
        let mut peer = Peer::connect(listening.at).await;
        peer.reply().await;
        // The bounds, with what is taken below and what is not above.
        let (mut taken, mut refused) = (1, 1 << 12);
        while refused - taken > 1 {
            for line in before {
                let reply = peer.say(line).await;
                assert!(reply.starts_with("250 "), "{reply}");
            }
            let length = usize::midpoint(taken, refused);
            let reply = peer.say(&line_of(&"a".repeat(length))).await;
            if reply.starts_with("250") {
                taken = length;
            } else {
                assert!(reply.starts_with('5'), "{reply}");
                refused = length;
            }
        }
        assert!(taken > 1);
        let mut lines: Vec<_> = before.iter().map(|line| (*line).to_owned()).collect();
        lines.push(line_of(&"a".repeat(taken)));
        lines.extend(after.iter().map(|line| (*line).to_owned()));
        tried.push(lines);
    }
    let controls = ('\0'..='\u{ff}').filter(|letter| letter.is_control());
    // These end the line, or the session.
    let controls = controls.filter(|letter| !matches!(letter, '\r' | '\n' | '\0'));
    let mut odd: Vec<_> = controls.map(|letter| format!("a{letter}b")).collect();
    odd.extend(["\u{e9}\u{2028}\u{202e}", "\u{e9}", "\" \""].map(str::to_owned));
    tried.extend(
        odd.iter()
            .map(|name| vec![hello(name), sender(name), TO_USER.to_owned()]),
    );

    for commands in &tried {
        for others in ["", "RCPT TO:<user02@example.org>\r\n"] {
            let mut peer = Peer::connect(listening.at).await;
            peer.reply().await;
            let text = whole(TEXT);
            let rest = [others, "DATA\r\n", &text];
            let rest = rest.iter().filter(|line| !line.is_empty());
            for line in commands.iter().map(String::as_str).chain(rest.copied()) {
                let mut reply = peer.say(line).await;
                if reply.starts_with('5') {
                    // An odd name that is not taken.
                    let instead = match line.as_bytes()[0] {
                        b'E' => HELLO,
                        b'M' => FROM_NOBODY,
                        _ => panic!("{line:?}: {reply}"),
                    };
                    reply = peer.say(instead).await;
                }
                assert!(reply.starts_with(['2', '3']), "{line:?}: {reply}");
            }
        }
    }
    stage.fan_out().await;
    assert_eq!(stage.stored(stage.account).await.len(), 2 * tried.len());
    assert_eq!(stage.stored(stage.other).await.len(), tried.len());
    listening.stop().await;
    stage.close().await;
}

#[tokio::test]
async fn the_metrics_show_what_the_mail_on_its_way_in_holds() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let small = stage.spooled(b"a").await;
    let large = stage
        .spooled(&vec![b'a'; 2 * SPOOL_MEMORY_PER_MESSAGE_BYTES])
        .await;
    let held = stage.hold_the_turns(Way::OneAccount).await;
    let metrics = stage.metrics.exposed();
    let spool = stage.store.spool();
    for (name, bytes) in [
        ("smtp_spool_memory_bytes", spool.memory_in_use() as u64),
        ("smtp_spool_disk_bytes", spool.disk_in_use() as u64),
        ("delivery_memory_bytes", stage.reception.memory_in_use()),
    ] {
        assert!(bytes > 0, "{name}");
        let line = format!("tabellarius_{name} {bytes}");
        assert!(metrics.lines().any(|shown| shown == line), "{metrics}");
    }
    held.release().await;
    drop((small, large, smtp));

    // A copy at its commit, and the message that waits for it.
    const POINT: PausePoint = PausePoint::AccountWriterCommit;
    let message = stage.message(stage.accounts(Way::SeveralAccounts), b"a");
    let outcome = stage.deliveries().store(message.await).await;
    assert_eq!(outcome, Outcome::Stored);
    stage.store.arm_pause(POINT).expect("armed");
    let copies = async {
        stage.paused_at(POINT).await;
        stage.assert_shown("tabellarius_inbound_records_open 1");
        stage.assert_shown("tabellarius_inbound_copies_in_hand 1");
        stage.store.release_pause(POINT).expect("open");
    };
    tokio::join!(stage.fan_out(), copies);
    stage.close().await;
}

#[tokio::test]
async fn an_account_closed_after_it_was_named_gets_nothing() {
    for way in WAYS {
        let stage = Stage::new().await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        // An account that serves a domain is not closed.
        let (domain, other) = (user().domain().clone(), address("user02"));
        stage
            .directory
            .set_postmaster(&stage.store, system(), 0, domain, other)
            .await
            .expect("set");
        stage
            .directory
            .change_account(&stage.store, system(), 0, user(), AccountChange::Delete)
            .await
            .expect("closed");
        let reply = peer.say(&whole(TEXT)).await;
        // One reply for all: the other account has it, and who sent it hears
        // nothing of this one.
        let (code, event, count) = match way {
            Way::OneAccount => ("550 5.2.1 ", "message_refused", 0),
            Way::SeveralAccounts => ("250 2.0.0 ", "message_stored", 1),
        };
        assert!(reply.starts_with(code), "{reply}");
        stage.fan_out().await;
        assert_eq!(
            stage.stored(stage.account).await,
            Vec::<String>::new(),
            "{way:?}"
        );
        assert_eq!(stage.stored(stage.other).await.len(), count);
        assert!(peer.say("NOOP\r\n").await.starts_with("250 "));
        stage.assert_shown(&format!(
            "tabellarius_smtp_events_total{{event=\"{event}\"}} 1"
        ));
        listening.stop().await;
        stage.close().await;
    }
}

/// The peer is told what it is told for one account.
#[tokio::test]
async fn a_message_whose_accounts_are_all_closed_is_refused() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peers = Vec::new();
    let named: [&[&str]; 2] = [Way::SeveralAccounts.recipients(), &["team@example.org"]];
    for recipients in named {
        let mut peer = Peer::connect(listening.at).await;
        assert!(peer.reply().await.starts_with("220 "));
        peer.begin_for(recipients).await;
        peers.push(peer);
    }
    // An account that serves a domain is not closed.
    let (domain, keeper) = (user().domain().clone(), address("user03"));
    let (directory, store) = (&stage.directory, &stage.store);
    let created = directory.create_account(store, system(), 0, keeper.clone(), |_, _| Ok(()));
    created.await.expect("created");
    let set = directory.set_postmaster(store, system(), 0, domain, keeper);
    set.await.expect("set");
    for closed in [user(), address("user02")] {
        directory
            .change_account(store, system(), 0, closed, AccountChange::Delete)
            .await
            .expect("closed");
    }
    for (number, mut peer) in (1..).zip(peers) {
        let reply = peer.say(&whole(TEXT)).await;
        assert!(reply.starts_with("550 5.2.1 "), "{reply}");
        stage.assert_shown(&format!(
            "tabellarius_smtp_events_total{{event=\"message_refused\"}} {number}"
        ));
    }
    stage.assert_shown("tabellarius_inbound_records_open 0");
    stage.assert_stored(Way::SeveralAccounts, 0).await;
    listening.stop().await;
    stage.close().await;
}

/// Mail for one account needs no record, so it is stored all the same.
#[tokio::test]
async fn mail_for_several_accounts_is_put_off_while_too_many_records_are_open() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    // They wait for an account that never takes them.
    let waiting = format!(
        "INSERT INTO inbound_records (id, accepted_at, body, envelope)
         WITH RECURSIVE counter(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counter)
         SELECT 'record ' || n, 0, 'body ' || n, x'' FROM counter LIMIT {}",
        INBOUND_OPEN_RECORDS_MAX - 1
    );
    let tampered = stage.store.tamper(DatabaseName::Queue, waiting).await;
    tampered.expect("open");
    let alerts = RecordingAlerts::default();
    let line = format!(
        "tabellarius_inbound_records_open {}",
        INBOUND_OPEN_RECORDS_MAX - 1
    );
    // The copies are made meanwhile, and the passes tell of the limit.
    let run_until_there_is_room = async |is_told: bool| {
        let run = stage
            .reception
            .run(&stage.store, &alerts, Duration::from_millis(10));
        let there_is = async {
            stage.shown(&line).await;
            let is_there = || alerts.raised().contains(&Alert::InboundRecordsFull);
            until("the alert", || is_there() == is_told).await;
        };
        tokio::select! {
            () = run => unreachable!("it never ends"),
            () = there_is => {}
        }
    };
    run_until_there_is_room(false).await;

    let send = async |way| {
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        peer.say(&whole(TEXT)).await
    };
    let last = send(Way::SeveralAccounts).await;
    assert!(last.starts_with("250 "), "{last}");
    for _ in 0..2 {
        let put_off = send(Way::SeveralAccounts).await;
        assert!(put_off.starts_with("451 4.3.0 "), "{put_off}");
        let taken = send(Way::OneAccount).await;
        assert!(taken.starts_with("250 "), "{taken}");
    }
    stage.assert_shown("tabellarius_smtp_events_total{event=\"message_deferred\"} 2");
    // Nothing was written for those that were put off.
    let bodies = std::fs::read_dir(stage.root.join("data/queue/blobs"));
    assert_eq!(bodies.expect("listed").count(), 1);

    // The one that has its copies makes room for another.
    run_until_there_is_room(true).await;
    let taken = send(Way::SeveralAccounts).await;
    assert!(taken.starts_with("250 "), "{taken}");
    stage.fan_out().await;
    assert_eq!(stage.stored(stage.account).await.len(), 4);
    assert_eq!(stage.stored(stage.other).await.len(), 2);
    listening.stop().await;
    stage.close().await;
}

/// The record holds it as the session took it: a message it could not hold
/// would be deferred each time it is sent. A longer name counts as one the relay
/// does not know, and the message is taken without it.
#[tokio::test]
async fn the_longest_client_name_a_relay_gives_is_recorded() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let relay = IpAddr::from([192, 0, 2, 25]);
    let relays = TrustedRelays::parse(&relay.to_string()).expect("a list");
    let mut sessions = JoinSet::new();
    let [longest, longer] =
        [INBOUND_HELLO_MAX_BYTES, INBOUND_HELLO_MAX_BYTES + 1].map(|size| "a".repeat(size));
    for (command, taken) in [("XFORWARD", "250 "), ("XCLIENT", "220 ")] {
        for name in [&longest, &longer] {
            let (stream, served) = tokio::io::duplex(1 << 12);
            let (goodbye, cut) = (CancellationToken::new(), CancellationToken::new());
            let server = Arc::clone(&smtp.server);
            sessions.spawn(serve(served, relays.peer(relay), server, goodbye, cut));
            let mut peer = Peer(BufReader::new(Box::new(stream)));
            assert!(peer.reply().await.starts_with("220 "));
            let hello = "EHLO relay.example.net\r\n";
            assert!(peer.say(hello).await.starts_with("250 "));
            let reply = peer.say(&format!("{command} HELO={name}\r\n")).await;
            assert!(reply.starts_with(taken), "{command}: {reply}");
            if command == "XCLIENT" {
                // The session begins again.
                assert!(peer.say(hello).await.starts_with("250 "));
            }
            let recipients = Way::SeveralAccounts.recipients().iter();
            let recipients = recipients.map(|recipient| format!("RCPT TO:<{recipient}>"));
            for line in std::iter::once("MAIL FROM:<>".to_owned()).chain(recipients) {
                let reply = peer.say(&format!("{line}\r\n")).await;
                assert!(reply.starts_with("250 "), "{line}: {reply}");
            }
            assert!(peer.say("DATA\r\n").await.starts_with("354 "));
            let reply = peer.say(&whole(TEXT)).await;
            assert!(reply.starts_with("250 "), "{command}: {reply}");
        }
    }
    stage.fan_out().await;
    for account in stage.accounts(Way::SeveralAccounts) {
        let messages = stage.messages(account).await.into_iter();
        let mut given: Vec<_> = messages.map(|(message, _)| message.client.helo).collect();
        given.sort_unstable();
        let known = Some(longest.clone());
        assert_eq!(given, [None, None, known.clone(), known]);
    }
    while let Some(session) = soon("a session", sessions.join_next()).await {
        session.expect("a session");
    }
    drop(smtp);
    stage.close().await;
}

/// Nothing the session says of a message is left out or changed on its way.
#[tokio::test]
async fn the_reception_gets_all_that_is_known_of_a_message() {
    let stage = Stage::new().await;
    for returned in [
        (Returned::Full, tabellarius_queue::Returned::Full),
        (Returned::Headers, tabellarius_queue::Returned::Headers),
    ] {
        assert_all_is_received(&stage, returned).await;
    }
    stage.close().await;
}

async fn assert_all_is_received(
    stage: &Stage,
    (returned, stored): (Returned, tabellarius_queue::Returned),
) {
    let (first, second) = (stage.account, stage.other);
    let mut message = stage.message(vec![first], TEXT.as_bytes()).await;
    message.received_at_unix_ms = 1_234;
    let named = |address: &str, tag: Option<&str>, accounts| tabellarius_smtp::Recipient {
        address: address.to_owned(),
        tag: tag.map(str::to_owned),
        accounts,
        notify: None,
        original: None,
    };
    let mut shop = named("user01+Shop@example.org", Some("Shop"), vec![first]);
    // Each says one thing, so that none can stand for another.
    shop.notify = Some(tabellarius_smtp::Notify {
        success: true,
        failure: false,
        delay: false,
    });
    let mut team = named("team@example.org", None, vec![first, second]);
    team.notify = Some(tabellarius_smtp::Notify {
        success: false,
        failure: true,
        delay: false,
    });
    shop.original = Some(tabellarius_smtp::OriginalRecipient {
        kind: "rfc822".to_owned(),
        address: "sales@example.com".to_owned(),
    });
    let relay = IpAddr::from([192, 0, 2, 25]);
    let relays = TrustedRelays::parse(&relay.to_string()).expect("a list");
    let mut peer = relays.peer(relay);
    let client = OriginalClient {
        address: Some(IpAddr::from([198, 51, 100, 7])),
        helo: Some("client.example.net".to_owned()),
    };
    peer.speak_for(client.clone());
    message.envelope = Envelope {
        peer,
        hello: "relay.example.net".to_owned(),
        sender: Some("sender@example.net".to_owned()),
        smtputf8: true,
        returned: Some(returned),
        id: Some("report-1".to_owned()),
        recipients: vec![shop, team],
        refusals: Refusals::Withheld,
    };
    let mail = received(message, &Arc::default());
    assert_eq!(mail.refusals, Refusals::Withheld);
    let expected = tabellarius_queue::Envelope {
        peer: relay,
        hello: "relay.example.net".to_owned(),
        client,
        received_id: "a2b3c4".to_owned(),
        received: ["from a", "by b", "today"].map(str::to_owned).into(),
        size: TEXT.len() as u64,
        sender: Some("sender@example.net".to_owned()),
        smtputf8: true,
        returned: Some(stored),
        id: Some("report-1".to_owned()),
        recipients: vec![
            tabellarius_queue::Recipient {
                address: "user01+Shop@example.org".to_owned(),
                notify: Some(tabellarius_queue::Notify {
                    success: true,
                    failure: false,
                    delay: false,
                }),
                original: Some(tabellarius_queue::OriginalRecipient {
                    kind: "rfc822".to_owned(),
                    address: "sales@example.com".to_owned(),
                }),
            },
            tabellarius_queue::Recipient {
                address: "team@example.org".to_owned(),
                notify: Some(tabellarius_queue::Notify {
                    success: false,
                    failure: true,
                    delay: false,
                }),
                original: None,
            },
        ],
    };
    assert!(mail.envelope == expected);
    let destinations: Vec<_> = mail
        .destinations
        .iter()
        .map(|to| (&to.accounts[..], to.tag.as_deref()))
        .collect();
    assert_eq!(
        destinations,
        [(&[first][..], Some("Shop")), (&[first, second][..], None)]
    );
    assert_eq!(mail.received_at_unix_ms, 1_234);
    // It is read again when its body has to be written again.
    for _ in 0..2 {
        let mut text = String::new();
        (mail.text)().read_to_string(&mut text).expect("read");
        assert_eq!(text, TEXT);
    }
}

/// What epic 4 judges a message by. It is personal data, so only the message
/// has it.
#[tokio::test]
async fn a_message_keeps_the_client_it_came_from_and_the_logs_do_not() {
    let (captured, _guard) = capture();
    let stage = Stage::new().await;
    let deliveries = stage.deliveries();
    let relay = IpAddr::from([192, 0, 2, 25]);
    let relays = TrustedRelays::parse(&relay.to_string()).expect("a list");
    let client = |address: Option<[u8; 4]>, helo: Option<&str>| OriginalClient {
        address: address.map(IpAddr::from),
        helo: helo.map(str::to_owned),
    };
    let named = client(Some([198, 51, 100, 7]), Some("client.example.net"));
    let from_relay = |named: Option<&OriginalClient>| {
        let mut peer = relays.peer(relay);
        if let Some(named) = named {
            peer.speak_for(named.clone());
        }
        peer
    };
    let mut stranger = relays.peer(IpAddr::from([192, 0, 2, 7]));
    stranger.speak_for(named.clone());
    let itself = client(Some([192, 0, 2, 7]), Some("peer.example.net"));
    let half = client(None, Some("client.example.net"));
    let longest = client(None, Some(&"a".repeat(255)));
    let every_record_is_told = || {
        let logged = captured.text();
        let count = |line| logged.matches(line).count();
        count("inbound record done") == count("inbound record accepted")
    };
    let cases = [
        (stranger, itself),
        (from_relay(Some(&named)), named.clone()),
        (from_relay(Some(&half)), half),
        (from_relay(Some(&longest)), longest),
        // Nothing is made up.
        (from_relay(None), OriginalClient::default()),
    ];
    for (peer, _) in &cases {
        for way in WAYS {
            let mut message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
            message.envelope.peer = peer.clone();
            message.envelope.hello = "peer.example.net".to_owned();
            assert_eq!(deliveries.store(message).await, Outcome::Stored);
            stage.fan_out_until(every_record_is_told).await;
        }
    }
    let of = async |account| {
        let messages = stage.messages(account).await.into_iter();
        messages
            .map(|(message, _)| message.client)
            .collect::<Vec<_>>()
    };
    let expected = cases.iter().map(|(_, client)| client.clone());
    let (first, second) = (of(stage.account).await, of(stage.other).await);
    assert!(second.iter().cloned().eq(expected.clone()));
    let twice = expected.flat_map(|client| [client.clone(), client]);
    assert!(first.into_iter().eq(twice));

    let shown = captured.text() + &stage.metrics.exposed();
    assert!(shown.contains("inbound record done"), "{shown}");
    for secret in ["198.51", "192.0.2", "example", "aaaa"] {
        assert!(!shown.contains(secret), "{secret}: {shown}");
    }
    drop(deliveries);
    stage.close().await;
}

/// Has the logs of this thread kept, for as long as the guard is.
pub(crate) fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (captured, guard)
}

/// What the sender cannot mend is no reason to have it give up.
#[tokio::test]
async fn a_fault_of_the_server_is_a_temporary_refusal() {
    let (captured, _guard) = capture();
    let mut read = 0;
    // The line of the last message, which is the only one of it and names
    // nobody.
    let mut assert_logged = |cause: &str| {
        let shown = captured.text().split_off(read);
        read += shown.len();
        let lines: Vec<_> = shown
            .lines()
            .filter(|line| line.contains("not stored"))
            .collect();
        let [line] = lines[..] else {
            panic!("{cause}: {shown}");
        };
        assert!(
            line.contains(" ERROR ") && line.contains("id=\"a2b3c4\""),
            "{line}"
        );
        assert!(line.contains(cause), "{cause}: {line}");
        for secret in ["user0", "example", "192.0.2", "forged"] {
            assert!(!shown.contains(secret), "{secret}: {shown}");
        }
    };
    let stage = Stage::new().await;
    let deliveries = Arc::new(stage.deliveries());
    let missing = AccountId::from_allocated(NonZeroU64::new(99).expect("not zero"));
    let another = AccountId::from_allocated(NonZeroU64::new(98).expect("not zero"));
    assert!(!stage.accounts(Way::SeveralAccounts).contains(&missing));
    for accounts in [vec![missing], vec![missing, another]] {
        let message = stage.message(accounts, TEXT.as_bytes()).await;
        assert_eq!(deliveries.store(message).await, Outcome::Temporary);
        assert_logged("the account does not exist");
    }

    for way in WAYS {
        let accounts = || stage.accounts(way);
        // Longer than what stays in memory, and altered at its end: the start
        // reads well.
        let text = vec![b'a'; 2 * SPOOL_MEMORY_PER_MESSAGE_BYTES];
        let message = stage.message(accounts(), &text).await;
        alter_the_end(&stage.root.join("data/spool"));
        assert_eq!(deliveries.store(message).await, Outcome::Temporary);
        assert_logged("the message could not be read");

        let mut message = stage.message(accounts(), TEXT.as_bytes()).await;
        message.received[1] = "by b\r\nSubject: forged".to_owned();
        assert_eq!(deliveries.store(message).await, Outcome::Temporary);
        assert_logged("a trace header holds a control character");
        stage.assert_stored(way, 0).await;
    }

    for error in [DeliveryError::NoRecipient, DeliveryError::SeveralAccounts] {
        assert_eq!(outcome_of(&error.into()), Outcome::Temporary);
    }
    assert_eq!(outcome_of(&ReceiveError::CutShort), Outcome::Temporary);
    drop(deliveries);
    stage.close().await;
}

/// Whether the record of the first is there is not known: only the next start
/// tells. That of the second is not, for sure.
#[tokio::test]
async fn a_record_that_is_not_known_to_be_committed_is_not_acknowledged() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    stage
        .store
        .fail_wal_sync(DatabaseName::Queue, WalSync::File)
        .expect("open");
    for deferred in 1..=2 {
        let mut peer = Peer::ready_to_send(listening.at, Way::SeveralAccounts).await;
        let reply = peer.say(&whole(TEXT)).await;
        assert!(reply.starts_with("451 4.3.0 "), "{reply}");
        stage.assert_shown(&format!(
            "tabellarius_smtp_events_total{{event=\"message_deferred\"}} {deferred}"
        ));
    }
    // One account needs no record.
    let mut peer = Peer::ready_to_send(listening.at, Way::OneAccount).await;
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    listening.stop().await;
}

/// Alters the last byte of the only file in `directory`.
fn alter_the_end(directory: &Path) {
    let entries = std::fs::read_dir(directory).expect("listed");
    let files: Vec<_> = entries.map(|entry| entry.expect("entry").path()).collect();
    let [file] = &files[..] else {
        panic!("{files:?}");
    };
    let mut bytes = std::fs::read(file).expect("read");
    *bytes.last_mut().expect("not empty") ^= 1;
    std::fs::write(file, bytes).expect("written");
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "reads the paused time of the test, which is that of the timers"
)]
async fn a_message_that_waits_too_long_is_given_up_and_never_stored() {
    for way in WAYS {
        let stage = Stage::new().await;
        let delivering = stage.delivering();
        let held = stage.hold_the_turns(way).await;
        let message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
        tokio::time::pause();
        let begun = tokio::time::Instant::now();
        assert_eq!(delivering.deliver(message).await, Outcome::Temporary);
        // The timers count in milliseconds.
        let waited = begun.elapsed();
        assert_eq!(waited.as_secs(), SMTP_DELIVERY_TIMEOUT.as_secs());
        tokio::time::resume();

        held.release().await;
        delivering.deliveries.ended().await;
        // It would have its turn before this one.
        let message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
        assert_eq!(delivering.deliver(message).await, Outcome::Stored);
        stage.assert_stored(way, 1).await;
        drop(delivering);
        stage.close().await;
    }
}

/// The gate alone sees to it. A recording goes on when its caller is dropped,
/// as it is here. A delivery to one account would stop with its caller, so the
/// test keeps that one: what it leaves on a thread of the store goes on alike.
#[tokio::test]
async fn a_message_half_read_when_it_is_too_late_is_never_stored() {
    for way in WAYS {
        let stage = Stage::new().await;
        let deliveries = stage.deliveries();
        let holders = Arc::strong_count(&stage.store);
        let (gate, text, mut reading, release) = held_text();
        let message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
        let mail = read_by(received(message, &gate), text);
        let (store, reception) = (Arc::clone(&stage.store), Arc::clone(&stage.reception));
        let receiving = async move { reception.receive(&store, mail).await.is_ok() };
        let receiving: Pin<Box<dyn Future<Output = bool> + Send>> = match way {
            Way::OneAccount => {
                let kept = tokio::spawn(receiving);
                Box::pin(async { kept.await.expect("no panic") })
            }
            Way::SeveralAccounts => Box::pin(receiving),
        };
        {
            let mut delivery = pin!(in_time(&gate, &deliveries.giving_up, too_late(), receiving));
            tokio::select! {
                _ = &mut delivery => panic!("the text is not read"),
                reached = soon("a reader", reading.recv()) => reached.expect("a reader"),
            }
            tokio::time::pause();
            assert!(delivery.await.is_none());
            tokio::time::resume();
        }
        drop(release);
        until("the delivery lets go of what it held", || {
            stage.reception.memory_in_use() == 0 && Arc::strong_count(&stage.store) == holders
        })
        .await;
        stage.assert_stored(way, 0).await;
        drop(deliveries);
        stage.close().await;
    }
}

/// The text of a message that cannot be read before the last part is dropped,
/// through the gate that is given, and what tells that a reader came to it.
fn held_text() -> (
    Arc<DeliveryGate>,
    GatedText<HeldReader>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
    mpsc::Sender<()>,
) {
    let gate = Arc::new(DeliveryGate::default());
    let (reached, reading) = tokio::sync::mpsc::unbounded_channel();
    let (release, held) = mpsc::channel();
    let text = GatedText {
        text: HeldReader {
            reached,
            held,
            text: Some(TEXT.as_bytes()),
        },
        gate: Arc::clone(&gate),
    };
    (gate, text, reading, release)
}

/// The reading cannot be interrupted, and keeps its memory until it finds the
/// gate closed. It does not keep the store. A recording does, until its
/// reading is over: [`Reception::finish`] waits for it.
#[tokio::test]
async fn a_delivery_dropped_in_its_reading_lets_the_store_go_at_once() {
    let stage = Stage::new().await;
    let (gate, text, mut reading, release) = held_text();
    let message = stage.message(vec![stage.account], TEXT.as_bytes()).await;
    let mail = read_by(received(message, &gate), text);
    let reception = Arc::clone(&stage.reception);
    {
        let deliveries = stage.deliveries();
        let delivery = reception.receive(&stage.store, mail);
        let mut delivery = pin!(in_time(&gate, &deliveries.giving_up, too_late(), delivery));
        tokio::select! {
            _ = &mut delivery => panic!("the text is not read"),
            reached = soon("a reader", reading.recv()) => reached.expect("a reader"),
        }
        deliveries.giving_up.cancel();
        assert!(delivery.await.is_none());
    }
    assert!(reception.memory_in_use() > 0);
    timeout(STOPPED_WITHIN, stage.close())
        .await
        .expect("nothing holds the store");
    assert!(reception.memory_in_use() > 0, "it is still reading");
    drop(release);
    until("the reading is over", || reception.memory_in_use() == 0).await;
}

/// The answer has to say what became of it.
#[tokio::test]
async fn a_message_read_in_time_is_waited_for() {
    for way in WAYS {
        let stage = Stage::new().await;
        let delivering = stage.delivering();
        stage.store.arm_pause(way.sealed()).expect("armed");
        let message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
        let mut answer = delivering.deliver(message);
        stage.paused_at(way.sealed()).await;
        tokio::time::pause();
        let late = tokio::time::timeout(2 * SMTP_DELIVERY_TIMEOUT, &mut answer).await;
        assert!(late.is_err(), "{late:?}");
        tokio::time::resume();
        stage.store.release_pause(way.sealed()).expect("open");
        assert_eq!(answer.await, Outcome::Stored);
        stage.assert_stored(way, 1).await;
        drop(delivering);
        stage.close().await;
    }
}

#[test]
fn a_delivery_goes_past_its_gate_or_finds_it_closed() {
    let gate = DeliveryGate::default();
    assert!(!gate.is_closed());
    assert!(gate.store());
    assert!(!gate.close(), "it is too late to give the message up");
    assert!(!gate.is_closed());

    let gate = DeliveryGate::default();
    assert!(gate.close());
    assert!(gate.is_closed());
    assert!(!gate.store());
    assert!(gate.close());
}

#[tokio::test]
async fn a_closed_gate_stops_the_reading_anywhere() {
    let stage = Stage::new().await;
    for read_before in 0..=TEXT.len() {
        let gate = Arc::new(DeliveryGate::default());
        let mut text = GatedText {
            text: stage.spooled(TEXT.as_bytes()).await.reader(),
            gate: Arc::clone(&gate),
        };
        let mut start = vec![0; read_before];
        text.read_exact(&mut start).expect("open");
        // A reader that asks for nothing does not know where the end is.
        assert_eq!(text.read(&mut []).expect("open"), 0);
        assert!(gate.close());
        let error = text.read(&mut [0]).expect_err("closed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
    stage.close().await;
}

/// NFR-14, with a delivery that fails in the middle.
#[tokio::test]
async fn a_panic_ends_its_session_alone_and_is_counted() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut other = Peer::ready_to_send(listening.at, Way::OneAccount).await;
    let mut peer = Peer::ready_to_send(listening.at, Way::OneAccount).await;
    stage.clock.is_broken.store(true, Ordering::Relaxed);
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("421 "), "{reply}");
    assert_eq!(peer.reply().await, "", "closed");
    stage.clock.is_broken.store(false, Ordering::Relaxed);

    let reply = other.say(&whole(TEXT)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    Peer::ready_to_send(listening.at, Way::OneAccount).await;
    stage.assert_stored(Way::OneAccount, 1).await;
    stage.assert_shown("tabellarius_smtp_events_total{event=\"session_panicked\"} 1");
    listening.stop().await;
    stage.close().await;
}

#[tokio::test]
async fn a_connection_past_a_limit_is_told_so_and_counted() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let listening = Listening::start(Arc::clone(&smtp)).await;
    let mut held = Vec::new();
    for _ in 0..SMTP_CONNECTIONS_PER_ADDRESS_MAX {
        held.push(Peer::ready_to_send(listening.at, Way::OneAccount).await);
    }
    stage.assert_shown("tabellarius_smtp_refused_connections_total 0");
    let mut peer = Peer::connect(listening.at).await;
    assert_eq!(peer.reply().await.as_bytes(), TURNED_AWAY);
    assert_eq!(peer.reply().await, "", "closed");
    stage.assert_shown("tabellarius_smtp_refused_connections_total 1");
    // The place of one that left is free once its session has ended.
    held.pop();
    let is_free = async {
        while Peer::connect(listening.at).await.reply().await.as_bytes() == TURNED_AWAY {
            sleep(Duration::from_millis(1)).await;
        }
    };
    soon("a place is free", is_free).await;

    let admission = Admission::new(CAPS);
    let from = |network: usize, link: usize| {
        let address = format!("2001:db8:{network:x}:{link:x}::1");
        address.parse::<IpAddr>().expect("an address")
    };
    let network: Vec<_> = (0..)
        .map_while(|link| admission.admit(from(0, link)))
        .collect();
    assert_eq!(network.len(), SMTP_CONNECTIONS_PER_NETWORK_MAX);
    let others: Vec<_> = (1..)
        .map_while(|network| admission.admit(from(network, 0)))
        .collect();
    assert_eq!(network.len() + others.len(), SMTP_CONNECTIONS_MAX);
    drop((smtp, held));
    listening.stop().await;
    stage.close().await;
}

/// It sends the message again, and that is another copy: the server cannot
/// know that it left.
#[tokio::test]
async fn the_message_of_a_peer_that_does_not_wait_is_stored_once() {
    for way in WAYS {
        let stage = Stage::new().await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        stage.store.arm_pause(way.commits()).expect("armed");
        peer.send(&whole(TEXT)).await;
        stage.paused_at(way.commits()).await;
        drop(peer);
        stage.store.release_pause(way.commits()).expect("open");
        listening.stop().await;
        stage.assert_stored(way, 1).await;
        stage.close().await;
    }
}

/// What is kept for the store after it is not theirs, nor is a time of their
/// own for the deliveries.
#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "reads the paused time of the test, which is that of the timers"
)]
async fn a_stop_takes_the_patience_of_the_drain_once() {
    let patience = Duration::from_secs(1);
    for way in WAYS {
        let stage = Stage::new().await;
        let smtp = stage.smtp(patience);
        let idle = Listening::start(Arc::clone(&smtp)).await;
        let busy = Listening::start(Arc::clone(&smtp)).await;
        let mut sending = Peer::ready_to_send(busy.at, way).await;
        sending.send(TEXT).await;
        let held = stage.hold_the_turns(way).await;
        let mut waiting = Peer::ready_to_send(busy.at, way).await;
        waiting.send(&whole(TEXT)).await;
        let mut under_way = smtp.deliveries.under_way.subscribe();
        let are_there = under_way.wait_for(|count| *count == 1);
        soon("1 deliveries", are_there).await.expect("one");
        drop(under_way);

        tokio::time::pause();
        let begun = Instant::now();
        let given_up = async {
            smtp.deliveries.giving_up.cancelled().await;
            begun.elapsed()
        };
        let stopped = async {
            idle.stop.cancel();
            // The time begins with the first listener that stops.
            sleep(patience / 4).await;
            busy.stop().await;
            let taken = begun.elapsed();
            idle.stop().await;
            taken
        };
        let (given_up, taken) = tokio::join!(given_up, stopped);
        // The timers count in milliseconds.
        let slack = Duration::from_millis(5);
        assert!(taken.abs_diff(patience) < slack, "{taken:?}");
        let given_up_at = patience.saturating_sub(DRAIN_ANSWER_RESERVE);
        assert!(given_up.abs_diff(given_up_at) < slack, "{given_up:?}");
        drop(smtp);
        tokio::time::resume();
        let reply = waiting.reply().await;
        assert!(reply.starts_with("451 "), "{reply}");
        for mut peer in [waiting, sending] {
            let reply = peer.reply().await;
            assert!(reply.starts_with("421 4.3.2 "), "{reply}");
            assert_eq!(peer.reply().await, "", "closed");
        }
        held.release().await;
        stage.assert_stored(way, 0).await;
        stage.close().await;
    }
}

/// The time is over at once here: the commit that began comes to its end and
/// its peer is told, and what still waits for its turn is not stored.
#[tokio::test]
async fn a_stop_waits_for_the_commits_under_way_and_gives_up_the_rest() {
    for way in WAYS {
        let stage = Stage::new().await;
        let smtp = stage.smtp(Duration::ZERO);
        let listening = Listening::start(Arc::clone(&smtp)).await;
        let mut committing = Peer::ready_to_send(listening.at, way).await;
        let mut waiting = Peer::ready_to_send(listening.at, way).await;
        stage.store.arm_pause(way.commits()).expect("armed");
        committing.send(&whole(TEXT)).await;
        stage.paused_at(way.commits()).await;
        let held = stage.hold(way, way.turns_beside_a_commit()).await;
        waiting.send(&whole(TEXT)).await;
        let mut under_way = smtp.deliveries.under_way.subscribe();
        let are_there = under_way.wait_for(|count| *count == 2);
        soon("2 deliveries", are_there).await.expect("two");
        drop((under_way, smtp));

        listening.stop.cancel();
        for code in ["451 4.3.0 ", "421 4.3.2 "] {
            let reply = timeout(STOPPED_WITHIN, waiting.reply()).await;
            let reply = reply.expect("it is given up");
            assert!(reply.starts_with(code), "{reply}");
        }
        assert!(!listening.serving.is_finished(), "a commit is under way");
        stage.store.release_pause(way.commits()).expect("open");
        listening.stop().await;
        for code in ["250 2.0.0 ", "421 4.3.2 "] {
            let reply = committing.reply().await;
            assert!(reply.starts_with(code), "{reply}");
        }
        held.release().await;
        stage.assert_stored(way, 1).await;
        for event in ["message_stored", "message_deferred"] {
            stage.assert_shown(&format!(
                "tabellarius_smtp_events_total{{event=\"{event}\"}} 1"
            ));
        }
        stage.close().await;
    }
}

/// The drain may be cut before the last commits are over: they have no
/// session any more, and nobody else to say what became of the message.
#[tokio::test]
async fn a_message_whose_session_was_dropped_has_one_line_and_one_count() {
    for way in WAYS {
        let (captured, _guard) = capture();
        let stage = Stage::new().await;
        for is_stored in [true, false] {
            let smtp = stage.smtp(PATIENCE);
            let listening = Listening::start(Arc::clone(&smtp)).await;
            let mut peer = Peer::ready_to_send(listening.at, way).await;
            let mut held = None;
            if is_stored {
                stage.store.arm_pause(way.commits()).expect("armed");
                peer.send(&whole(TEXT)).await;
                stage.paused_at(way.commits()).await;
            } else {
                held = Some(stage.hold_the_turns(way).await);
                peer.send(&whole(TEXT)).await;
            }
            let mut under_way = smtp.deliveries.under_way.subscribe();
            let are_there = under_way.wait_for(|count| *count == 1);
            soon("1 deliveries", are_there).await.expect("one");
            listening.serving.abort();
            assert!(listening.serving.await.expect_err("cut").is_cancelled());
            assert_eq!(peer.reply().await, "", "cut");
            if is_stored {
                stage.store.release_pause(way.commits()).expect("open");
            } else {
                smtp.deliveries.giving_up.cancel();
            }
            smtp.deliveries.ended().await;
            if let Some(held) = held {
                held.release().await;
            }
        }
        stage.assert_stored(way, 1).await;
        let log = captured.text();
        const STORED: &str = "message stored after its session ended";
        for line in [STORED, "message not stored, and its session had ended"] {
            assert_eq!(log.matches(line).count(), 1, "{log}");
        }
        // The account of the message, unless there are several.
        let stored = log.lines().find(|line| line.contains(STORED));
        let names_account = stored.expect("a line").contains("account=");
        assert_eq!(names_account, way == Way::OneAccount, "{log}");
        assert!(!log.contains("without a reply"), "{log}");
        stage.assert_shown("tabellarius_smtp_events_total{event=\"message_stored\"} 1");
        assert!(!stage.metrics.exposed().contains("message_deferred"));
        stage.close().await;
    }
}

/// Its session may have ended before it.
#[tokio::test]
async fn a_stop_gives_up_a_waiting_delivery_that_has_no_session() {
    for way in WAYS {
        let stage = Stage::new().await;
        let smtp = stage.smtp(Duration::ZERO);
        let listening = Listening::start(Arc::clone(&smtp)).await;
        let held = stage.hold_the_turns(way).await;
        let delivering = Delivering {
            deliveries: Arc::clone(&smtp.deliveries),
            site: Arc::new(stage.site()),
        };
        let message = stage.message(stage.accounts(way), TEXT.as_bytes()).await;
        let answer = delivering.deliver(message);
        let stopped = timeout(STOPPED_WITHIN, listening.stop());
        stopped.await.expect("the delivery is given up");
        let left = *smtp.deliveries.under_way.borrow();
        assert_eq!(left, 0, "the stop waits for it");
        assert_eq!(answer.await, Outcome::Temporary);
        held.release().await;
        drop((delivering, smtp));
        stage.assert_stored(way, 0).await;
        stage.close().await;
    }
}

/// Two listeners, for IPv4 and for IPv6: one without a session does not take
/// the patience of the other away.
#[tokio::test]
async fn an_idle_listener_leaves_the_messages_of_another_their_time() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let idle = Listening::start(Arc::clone(&smtp)).await;
    let busy = Listening::start(Arc::clone(&smtp)).await;
    let mut peer = Peer::ready_to_send(busy.at, Way::OneAccount).await;
    peer.send(TEXT).await;
    idle.stop().await;
    busy.stop.cancel();
    assert!(!smtp.deliveries.giving_up.is_cancelled());
    let reply = peer.say(".\r\n").await;
    assert!(reply.starts_with("250 "), "{reply}");
    assert!(peer.reply().await.starts_with("421 "));
    drop((peer, smtp));
    busy.stop().await;
    stage.assert_stored(Way::OneAccount, 1).await;
    stage.close().await;
}

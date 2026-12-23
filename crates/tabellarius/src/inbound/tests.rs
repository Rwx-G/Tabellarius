//! Port 25 on a store and a directory of its own, in this process, where a
//! test can hold a commit, a reading or the time. What the shipped binary
//! does is in the process tests.

use std::net::IpAddr;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;

use tabellarius_directory::AccountChange;
use tabellarius_smtp::Envelope;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{DatabaseName, PausePoint, Spooled};
use tabellarius_tls::{Certificates, ClientTls, PolicyText, TrustAnchors};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::HostSet;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    DELIVERIES_READ_AT_ONCE, SMTP_GUESS_WAIT, SMTP_GUESSES_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
    SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tabellarius_types::{Clock, SystemClock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::logging::tests::Captured;
use crate::registry::Registries;

#[path = "../../../smtp/tests/support/certificate.rs"]
mod certificate;

const MAIL_HOST: &str = "mail.example.com";
const TEXT: &str = "Subject: Hello\r\n\r\nThe text.\r\n";
/// What the tests give the sessions left at a stop: enough for any machine.
const PATIENCE: Duration = Duration::from_secs(60);
/// What a stop is waited for. A delivery that it does not give up ends by its
/// own limit, later than that.
const STOPPED_WITHIN: Duration = Duration::from_secs(SMTP_DELIVERY_TIMEOUT.as_secs() / 2);

/// The clock of the deliveries, which fails when it is told to.
#[derive(Default)]
struct FragileClock {
    is_broken: AtomicBool,
}

impl Clock for FragileClock {
    fn now_unix_ms(&self) -> i64 {
        assert!(!self.is_broken.load(Ordering::Relaxed), "a broken clock");
        SystemClock.now_unix_ms()
    }

    fn monotonic(&self) -> Duration {
        SystemClock.monotonic()
    }
}

/// A server that has the account `user01@example.org`.
struct Stage {
    root: PathBuf,
    store: Arc<Store>,
    directory: Arc<Directory>,
    pipeline: Arc<Delivery>,
    clock: Arc<FragileClock>,
    metrics: Arc<Metrics>,
    certificates: Arc<Certificates>,
    account: AccountId,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

fn user() -> Address {
    let domain = DomainName::parse("example.org").expect("a name");
    Address::new("user01", domain).expect("an address")
}

impl Stage {
    async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tabellarius-inbound-{}-{number}", std::process::id());
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let Registries { ops, intents, .. } = match Registries::assemble() {
            Ok(registries) => registries,
            Err(error) => panic!("{error}"),
        };
        let store = Store::open_with_intents(
            root.join("data"),
            test_master_keys(&root.join("credentials")).expect("the test KEK"),
            Arc::new(ops),
            Arc::new(intents),
            Arc::new(SystemClock),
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
        let created = directory
            .create_account(&store, system(), 0, user())
            .await
            .expect("created");
        let clock = Arc::new(FragileClock::default());
        Self {
            root,
            store,
            directory: Arc::new(directory),
            pipeline: Arc::new(Delivery::new(clock.clone())),
            clock,
            metrics: Arc::new(Metrics::new()),
            certificates: Arc::default(),
            account: created.id,
        }
    }

    fn deliveries(&self) -> Deliveries {
        Deliveries::new(
            Arc::clone(&self.store),
            Arc::clone(&self.directory),
            Arc::clone(&self.pipeline),
        )
    }

    fn site(&self) -> InboundSite {
        let sections = crate::settings::assemble().expect("settings");
        InboundSite {
            directory: Arc::clone(&self.directory),
            settings: sections.smtp_inbound,
            pseudonyms: Arc::new(Pseudonyms::new(Arc::new(SystemClock))),
            metrics: Arc::clone(&self.metrics),
        }
    }

    fn delivering(&self) -> Delivering {
        Delivering {
            deliveries: Arc::new(self.deliveries()),
            site: Arc::new(self.site()),
        }
    }

    fn smtp(&self, patience: Duration) -> Arc<Smtp> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let tls = Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::clone(&clock),
            Arc::clone(&self.certificates),
        ));
        let (site, deliveries) = (self.site(), self.deliveries());
        Arc::new(Smtp::new(site, deliveries, tls, clock, move || patience))
    }

    /// The messages of the account, as they are stored.
    async fn stored(&self) -> Vec<String> {
        let ids: Vec<i64> = self
            .store
            .read(DatabaseName::Account(self.account), |connection| {
                connection
                    .prepare("SELECT id FROM messages ORDER BY id")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .await
            .expect("read");
        let mut stored = Vec::new();
        for id in ids {
            let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
            let message = self
                .store
                .message(self.account, MessageId::from_allocated(id))
                .await;
            let blob = message.expect("read").expect("it is there").blob;
            let opened = self.store.open_account_blob(self.account, blob, Vec::new());
            let (_, bytes) = opened.await.expect("opened");
            stored.push(String::from_utf8(bytes).expect("text"));
        }
        stored
    }

    async fn spooled(&self, text: &[u8]) -> Spooled {
        let mut writer = self.store.spool().receive();
        writer.append(text).await.expect("spooled");
        writer.finish().await.expect("spooled")
    }

    /// A message for `account`, received whole.
    async fn message(&self, account: AccountId, text: &[u8]) -> Message {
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
                account,
                recipients: vec![tabellarius_smtp::Recipient {
                    address: user().to_string(),
                    tag: None,
                    notify: None,
                    original: None,
                }],
            },
            text: self.spooled(text).await,
        }
    }

    /// Waits until a job of the store is held at `point`.
    async fn paused_at(&self, point: PausePoint) {
        while !self.store.wait_paused(point, Duration::ZERO).expect("open") {
            sleep(Duration::from_millis(1)).await;
        }
    }

    /// Takes every turn to be read there is.
    async fn hold_the_turns(&self) -> HeldTurns {
        let (reached, mut reading) = tokio::sync::mpsc::unbounded_channel();
        let (mut releases, mut deliveries) = (Vec::new(), JoinSet::new());
        for _ in 0..DELIVERIES_READ_AT_ONCE {
            let (release, held) = mpsc::channel();
            releases.push(release);
            let reader = HeldReader {
                reached: reached.clone(),
                held,
                text: None,
            };
            let message = IncomingMessage::mail(&ReturnPath::null(), &[], 0, 1, reader);
            let (store, directory) = (Arc::clone(&self.store), Arc::clone(&self.directory));
            let (pipeline, account) = (Arc::clone(&self.pipeline), self.account);
            deliveries.spawn(async move {
                let recipients = [Recipient { account, tag: None }];
                let delivered = pipeline.deliver(&store, &directory, message, &recipients);
                assert!(delivered.await.is_err(), "the reading fails");
            });
        }
        for _ in 0..DELIVERIES_READ_AT_ONCE {
            reading.recv().await.expect("a reader");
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

    /// Closes the store, which everything else has to have let go.
    async fn close(self) {
        self.directory.finish().await;
        let store = Arc::clone(&self.store);
        drop(self);
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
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
        while let Some(delivery) = self.deliveries.join_next().await {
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
        self.serving.await.expect("ended");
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
    async fn ready_to_send(to: SocketAddr) -> Self {
        let mut peer = Self::connect(to).await;
        assert!(peer.reply().await.starts_with("220 "));
        peer.begin().await;
        peer
    }

    /// Says all that comes before the text of a message.
    async fn begin(&mut self) {
        for (command, code) in [
            ("EHLO client.example.net", "250 "),
            ("MAIL FROM:<sender@example.net>", "250 "),
            ("RCPT TO:<user01+Shop@example.org>", "250 "),
            ("DATA", "354 "),
        ] {
            let reply = self.say(&format!("{command}\r\n")).await;
            assert!(reply.starts_with(code), "{command}: {reply}");
        }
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
            self.0.read_line(&mut line).await.expect("read");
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
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::ready_to_send(listening.at).await;
    let reply = peer.say(&whole(TEXT)).await;
    let id = reply
        .strip_prefix("250 2.0.0 Message ")
        .and_then(|reply| reply.strip_suffix(" stored\r\n"))
        .unwrap_or_else(|| panic!("{reply}"));
    let stored = stage.stored().await;
    let [stored] = &stored[..] else {
        panic!("{stored:?}");
    };
    let start = format!(
        "Return-Path: <sender@example.net>\r\n\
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
        "tabellarius_smtp_guessers 0",
    ];
    for line in lines {
        stage.assert_shown(line);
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
    peer.begin().await;
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("250 "), "{reply}");

    let stored = stage.stored().await;
    let [stored] = &stored[..] else {
        panic!("{stored:?}");
    };
    let received = stored.lines().nth(2).expect("a line");
    let by = format!("\tby {MAIL_HOST} with ESMTPS id ");
    assert!(received.starts_with(&by), "{received}");
    assert!(received.contains(" tls TLS_"), "{received}");
    assert!(received.ends_with(" (TLSv1.3);"), "{received}");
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
    while places() < SMTP_CONNECTIONS_PER_ADDRESS_MAX {
        sleep(Duration::from_millis(1)).await;
    }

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
    while !stage.metrics.exposed().contains(&format!("{SLOWED} 2")) {
        sleep(Duration::from_millis(1)).await;
    }
    tokio::time::pause();
    drop(peer);
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(places(), SMTP_CONNECTIONS_PER_ADDRESS_MAX - 1);
    sleep(SMTP_GUESS_WAIT).await;
    tokio::time::resume();
    while places() < SMTP_CONNECTIONS_PER_ADDRESS_MAX {
        sleep(Duration::from_millis(1)).await;
    }
    drop(smtp);
    listening.stop().await;
    stage.close().await;
}

/// The sessions and the deliveries judge the same words each on their own: one
/// the first took and the second refuses would be deferred for ever.
#[tokio::test]
async fn the_longest_and_the_oddest_names_taken_are_delivered() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::connect(listening.at).await;
    peer.reply().await;
    let line_of = |command: &str, name: &str| match command {
        "MAIL" => format!("MAIL FROM:<{name}@example.org> SMTPUTF8\r\n"),
        _ => format!("EHLO {name}\r\n"),
    };
    let mut longest = Vec::new();
    for command in ["EHLO", "MAIL"] {
        // The bounds, with what is taken below and what is not above.
        let (mut taken, mut refused) = (1, 1 << 12);
        while refused - taken > 1 {
            let tried = usize::midpoint(taken, refused);
            let reply = peer.say(&line_of(command, &"a".repeat(tried))).await;
            if reply.starts_with("250") {
                taken = tried;
            } else {
                assert!(reply.starts_with('5'), "{reply}");
                refused = tried;
            }
            if command == "MAIL" {
                peer.say("RSET\r\n").await;
            }
        }
        longest.push("a".repeat(taken));
    }
    let names = |name: &str| (name.to_owned(), name.to_owned());
    let mut tried = vec![(longest[0].clone(), longest[1].clone())];
    let controls = ('\0'..='\u{ff}').filter(|letter| letter.is_control());
    // These end the line, or the session.
    let controls = controls.filter(|letter| !matches!(letter, '\r' | '\n' | '\0'));
    tried.extend(controls.map(|letter| names(&format!("a{letter}b"))));
    tried.push(names("\u{e9}\u{2028}\u{202e}"));
    tried.push(names("\u{e9}"));
    tried.push(names("\" \""));

    let mut delivered = 0;
    for (hello, sender) in tried {
        let mut peer = Peer::connect(listening.at).await;
        peer.reply().await;
        for (line, instead) in [
            (line_of("EHLO", &hello), Some("EHLO a")),
            (line_of("MAIL", &sender), Some("MAIL FROM:<>")),
            ("RCPT TO:<user01@example.org>\r\n".to_owned(), None),
            ("DATA\r\n".to_owned(), None),
            (whole(TEXT), None),
        ] {
            let mut reply = peer.say(&line).await;
            if let Some(instead) = instead.filter(|_| reply.starts_with('5')) {
                reply = peer.say(&format!("{instead}\r\n")).await;
            }
            assert!(
                reply.starts_with(['2', '3']),
                "{hello:?} {sender:?} {line:?}: {reply}"
            );
        }
        delivered += 1;
    }
    assert_eq!(stage.stored().await.len(), delivered);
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
    let held = stage.hold_the_turns().await;
    let metrics = stage.metrics.exposed();
    let spool = stage.store.spool();
    for (name, bytes) in [
        ("smtp_spool_memory_bytes", spool.memory_in_use() as u64),
        ("smtp_spool_disk_bytes", spool.disk_in_use() as u64),
        ("delivery_memory_bytes", stage.pipeline.memory_in_use()),
    ] {
        assert!(bytes > 0, "{name}");
        let line = format!("tabellarius_{name} {bytes}");
        assert!(metrics.lines().any(|shown| shown == line), "{metrics}");
    }
    held.release().await;
    drop((small, large, smtp));
    stage.close().await;
}

#[tokio::test]
async fn an_account_closed_after_it_was_named_gets_nothing() {
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::ready_to_send(listening.at).await;
    stage
        .directory
        .change_account(&stage.store, system(), 0, user(), AccountChange::Delete)
        .await
        .expect("closed");
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("550 5.2.1 "), "{reply}");
    assert_eq!(stage.stored().await, Vec::<String>::new());
    assert!(peer.say("NOOP\r\n").await.starts_with("250 "));
    stage.assert_shown("tabellarius_smtp_events_total{event=\"message_refused\"} 1");
    listening.stop().await;
    stage.close().await;
}

#[tokio::test]
async fn the_delivery_gets_the_tags_and_the_date_of_a_message() {
    let stage = Stage::new().await;
    let mut message = stage.message(stage.account, TEXT.as_bytes()).await;
    message.received_at_unix_ms = 1_234;
    message.envelope.recipients[0].tag = Some("Shop".to_owned());
    let (message, recipients) = incoming(message, &Arc::default()).expect("trace headers");
    let tags: Vec<_> = recipients.iter().map(|to| to.tag.as_deref()).collect();
    assert_eq!(tags, [Some("Shop")]);
    let delivered = stage
        .pipeline
        .deliver(&stage.store, &stage.directory, message, &recipients)
        .await
        .expect("delivered");
    let stored = stage.store.message(stage.account, delivered.place.id).await;
    let stored = stored.expect("read").expect("it is there");
    assert_eq!(stored.received_at_unix_ms, 1_234);
    stage.close().await;
}

/// What the sender cannot mend is no reason to have it give up.
#[tokio::test]
async fn a_fault_of_the_server_is_a_temporary_refusal() {
    let stage = Stage::new().await;
    let deliveries = Arc::new(stage.deliveries());
    let missing = AccountId::from_allocated(NonZeroU64::new(99).expect("not zero"));
    assert_ne!(missing, stage.account);
    let message = stage.message(missing, TEXT.as_bytes()).await;
    assert_eq!(deliveries.store(message).await, Outcome::Temporary);

    // Longer than what stays in memory, and altered at its end: the start
    // reads well.
    let text = vec![b'a'; 2 * SPOOL_MEMORY_PER_MESSAGE_BYTES];
    let message = stage.message(stage.account, &text).await;
    alter_the_end(&stage.root.join("data/spool"));
    assert_eq!(deliveries.store(message).await, Outcome::Temporary);

    let mut message = stage.message(stage.account, TEXT.as_bytes()).await;
    message.received[1] = "by b\r\nSubject: forged".to_owned();
    assert_eq!(deliveries.store(message).await, Outcome::Temporary);
    assert_eq!(stage.stored().await, Vec::<String>::new());

    for error in [DeliveryError::NoRecipient, DeliveryError::SeveralAccounts] {
        assert_eq!(outcome_of(&error), Outcome::Temporary);
    }
    drop(deliveries);
    stage.close().await;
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
    let stage = Stage::new().await;
    let delivering = stage.delivering();
    let held = stage.hold_the_turns().await;
    let message = stage.message(stage.account, TEXT.as_bytes()).await;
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
    let message = stage.message(stage.account, TEXT.as_bytes()).await;
    assert_eq!(delivering.deliver(message).await, Outcome::Stored);
    assert_eq!(stage.stored().await.len(), 1);
    drop(delivering);
    stage.close().await;
}

/// The gate alone sees to it: this delivery goes on without its caller.
#[tokio::test]
async fn a_message_half_read_when_it_is_too_late_is_never_stored() {
    let stage = Stage::new().await;
    let deliveries = stage.deliveries();
    let gate = Arc::new(TextGate::default());
    let (reached, mut reading) = tokio::sync::mpsc::unbounded_channel();
    let (release, held) = mpsc::channel();
    let text = GatedText {
        text: HeldReader {
            reached,
            held,
            text: Some(TEXT.as_bytes()),
        },
        gate: Arc::clone(&gate),
    };
    let message = IncomingMessage::mail(&ReturnPath::null(), &[], 0, TEXT.len(), text);
    let (store, directory) = (Arc::clone(&stage.store), Arc::clone(&stage.directory));
    let (pipeline, account) = (Arc::clone(&stage.pipeline), stage.account);
    let (ended, end) = tokio::sync::oneshot::channel();
    let delivery = tokio::spawn(async move {
        let recipients = [Recipient { account, tag: None }];
        let delivered = pipeline.deliver(&store, &directory, message, &recipients);
        let is_stored = delivered.await.is_ok();
        drop((store, directory));
        let _ = ended.send(is_stored);
    });
    {
        let mut delivery = pin!(deliveries.in_time(&gate, delivery));
        tokio::select! {
            _ = &mut delivery => panic!("the text is not read"),
            reached = reading.recv() => reached.expect("a reader"),
        }
        tokio::time::pause();
        assert!(delivery.await.is_none());
        tokio::time::resume();
    }
    drop(release);
    assert!(!end.await.expect("it goes on to its end"));
    assert_eq!(stage.stored().await, Vec::<String>::new());
    drop(deliveries);
    stage.close().await;
}

/// The reading cannot be interrupted, and keeps its memory until it finds the
/// gate closed. It does not keep the store.
#[tokio::test]
async fn a_delivery_dropped_in_its_reading_lets_the_store_go_at_once() {
    let stage = Stage::new().await;
    let gate = Arc::new(TextGate::default());
    let (reached, mut reading) = tokio::sync::mpsc::unbounded_channel();
    let (release, held) = mpsc::channel();
    let text = GatedText {
        text: HeldReader {
            reached,
            held,
            text: Some(TEXT.as_bytes()),
        },
        gate: Arc::clone(&gate),
    };
    let message = IncomingMessage::mail(&ReturnPath::null(), &[], 0, TEXT.len(), text);
    let recipients = [Recipient {
        account: stage.account,
        tag: None,
    }];
    let pipeline = Arc::clone(&stage.pipeline);
    {
        let deliveries = stage.deliveries();
        let delivery = pipeline.deliver(&stage.store, &stage.directory, message, &recipients);
        let mut delivery = pin!(deliveries.in_time(&gate, delivery));
        tokio::select! {
            _ = &mut delivery => panic!("the text is not read"),
            reached = reading.recv() => reached.expect("a reader"),
        }
        deliveries.giving_up.cancel();
        assert!(delivery.await.is_none());
    }
    assert!(pipeline.memory_in_use() > 0);
    timeout(STOPPED_WITHIN, stage.close())
        .await
        .expect("nothing holds the store");
    assert!(pipeline.memory_in_use() > 0, "it is still reading");
    drop(release);
    while pipeline.memory_in_use() > 0 {
        sleep(Duration::from_millis(1)).await;
    }
}

/// The answer has to say what became of it.
#[tokio::test]
async fn a_message_read_in_time_is_waited_for() {
    const POINT: PausePoint = PausePoint::AccountBlobSealed;
    let stage = Stage::new().await;
    let delivering = stage.delivering();
    stage.store.arm_pause(POINT).expect("armed");
    let message = stage.message(stage.account, TEXT.as_bytes()).await;
    let mut answer = delivering.deliver(message);
    stage.paused_at(POINT).await;
    tokio::time::pause();
    let late = tokio::time::timeout(2 * SMTP_DELIVERY_TIMEOUT, &mut answer).await;
    assert!(late.is_err(), "{late:?}");
    tokio::time::resume();
    stage.store.release_pause(POINT).expect("open");
    assert_eq!(answer.await, Outcome::Stored);
    assert_eq!(stage.stored().await.len(), 1);
    drop(delivering);
    stage.close().await;
}

#[test]
fn a_text_is_read_to_its_end_or_not_at_all() {
    let read = |state| {
        let gate = TextGate::default();
        gate.pass(state);
        gate.close()
    };
    assert!(read(TextState::Open));
    assert!(read(TextState::Closed));
    assert!(!read(TextState::ReadToItsEnd));
}

#[tokio::test]
async fn a_closed_gate_stops_the_reading_anywhere() {
    let stage = Stage::new().await;
    for read_before in 0..=TEXT.len() {
        let gate = Arc::new(TextGate::default());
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
    let mut other = Peer::ready_to_send(listening.at).await;
    let mut peer = Peer::ready_to_send(listening.at).await;
    stage.clock.is_broken.store(true, Ordering::Relaxed);
    let reply = peer.say(&whole(TEXT)).await;
    assert!(reply.starts_with("421 "), "{reply}");
    assert_eq!(peer.reply().await, "", "closed");
    stage.clock.is_broken.store(false, Ordering::Relaxed);

    let reply = other.say(&whole(TEXT)).await;
    assert!(reply.starts_with("250 "), "{reply}");
    Peer::ready_to_send(listening.at).await;
    assert_eq!(stage.stored().await.len(), 1);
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
        held.push(Peer::ready_to_send(listening.at).await);
    }
    stage.assert_shown("tabellarius_smtp_refused_connections_total 0");
    let mut peer = Peer::connect(listening.at).await;
    assert_eq!(peer.reply().await.as_bytes(), TURNED_AWAY);
    assert_eq!(peer.reply().await, "", "closed");
    stage.assert_shown("tabellarius_smtp_refused_connections_total 1");
    // The place of one that left is free once its session has ended.
    held.pop();
    while Peer::connect(listening.at).await.reply().await.as_bytes() == TURNED_AWAY {
        sleep(Duration::from_millis(1)).await;
    }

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
    const POINT: PausePoint = PausePoint::AccountWriterCommit;
    let stage = Stage::new().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::ready_to_send(listening.at).await;
    stage.store.arm_pause(POINT).expect("armed");
    peer.send(&whole(TEXT)).await;
    stage.paused_at(POINT).await;
    drop(peer);
    stage.store.release_pause(POINT).expect("open");
    listening.stop().await;
    assert_eq!(stage.stored().await.len(), 1);
    stage.close().await;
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
    let stage = Stage::new().await;
    let smtp = stage.smtp(patience);
    let idle = Listening::start(Arc::clone(&smtp)).await;
    let busy = Listening::start(Arc::clone(&smtp)).await;
    let mut sending = Peer::ready_to_send(busy.at).await;
    sending.send(TEXT).await;
    let held = stage.hold_the_turns().await;
    let mut waiting = Peer::ready_to_send(busy.at).await;
    waiting.send(&whole(TEXT)).await;
    let mut under_way = smtp.deliveries.under_way.subscribe();
    under_way.wait_for(|count| *count == 1).await.expect("one");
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
    assert_eq!(stage.stored().await, Vec::<String>::new());
    stage.close().await;
}

/// The time is over at once here: the commit that began comes to its end and
/// its peer is told, and what still waits for its turn is not stored.
#[tokio::test]
async fn a_stop_waits_for_the_commits_under_way_and_gives_up_the_rest() {
    const POINT: PausePoint = PausePoint::AccountWriterCommit;
    let stage = Stage::new().await;
    let smtp = stage.smtp(Duration::ZERO);
    let listening = Listening::start(Arc::clone(&smtp)).await;
    let mut committing = Peer::ready_to_send(listening.at).await;
    let mut waiting = Peer::ready_to_send(listening.at).await;
    stage.store.arm_pause(POINT).expect("armed");
    committing.send(&whole(TEXT)).await;
    stage.paused_at(POINT).await;
    let held = stage.hold_the_turns().await;
    waiting.send(&whole(TEXT)).await;
    let mut under_way = smtp.deliveries.under_way.subscribe();
    under_way.wait_for(|count| *count == 2).await.expect("two");
    drop((under_way, smtp));

    listening.stop.cancel();
    for code in ["451 4.3.0 ", "421 4.3.2 "] {
        let reply = timeout(STOPPED_WITHIN, waiting.reply()).await;
        let reply = reply.expect("it is given up");
        assert!(reply.starts_with(code), "{reply}");
    }
    assert!(!listening.serving.is_finished(), "a commit is under way");
    stage.store.release_pause(POINT).expect("open");
    listening.stop().await;
    for code in ["250 2.0.0 ", "421 4.3.2 "] {
        let reply = committing.reply().await;
        assert!(reply.starts_with(code), "{reply}");
    }
    held.release().await;
    assert_eq!(stage.stored().await.len(), 1);
    for event in ["message_stored", "message_deferred"] {
        stage.assert_shown(&format!(
            "tabellarius_smtp_events_total{{event=\"{event}\"}} 1"
        ));
    }
    stage.close().await;
}

/// The drain may be cut before the last commits are over: they have no
/// session any more, and nobody else to say what became of the message.
#[tokio::test]
async fn a_message_whose_session_was_dropped_has_one_line_and_one_count() {
    const POINT: PausePoint = PausePoint::AccountWriterCommit;
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let stage = Stage::new().await;
    for is_stored in [true, false] {
        let smtp = stage.smtp(PATIENCE);
        let listening = Listening::start(Arc::clone(&smtp)).await;
        let mut peer = Peer::ready_to_send(listening.at).await;
        let mut held = None;
        if is_stored {
            stage.store.arm_pause(POINT).expect("armed");
            peer.send(&whole(TEXT)).await;
            stage.paused_at(POINT).await;
        } else {
            held = Some(stage.hold_the_turns().await);
            peer.send(&whole(TEXT)).await;
        }
        let mut under_way = smtp.deliveries.under_way.subscribe();
        under_way.wait_for(|count| *count == 1).await.expect("one");
        listening.serving.abort();
        assert!(listening.serving.await.expect_err("cut").is_cancelled());
        assert_eq!(peer.reply().await, "", "cut");
        if is_stored {
            stage.store.release_pause(POINT).expect("open");
        } else {
            smtp.deliveries.giving_up.cancel();
        }
        smtp.deliveries.ended().await;
        if let Some(held) = held {
            held.release().await;
        }
    }
    assert_eq!(stage.stored().await.len(), 1);
    let log = captured.text();
    for line in [
        "message stored after its session ended",
        "message not stored, and its session had ended",
    ] {
        assert_eq!(log.matches(line).count(), 1, "{log}");
    }
    assert!(!log.contains("without a reply"), "{log}");
    stage.assert_shown("tabellarius_smtp_events_total{event=\"message_stored\"} 1");
    assert!(!stage.metrics.exposed().contains("message_deferred"));
    stage.close().await;
}

/// Its session may have ended before it.
#[tokio::test]
async fn a_stop_gives_up_a_waiting_delivery_that_has_no_session() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(Duration::ZERO);
    let listening = Listening::start(Arc::clone(&smtp)).await;
    let held = stage.hold_the_turns().await;
    let delivering = Delivering {
        deliveries: Arc::clone(&smtp.deliveries),
        site: Arc::new(stage.site()),
    };
    let message = stage.message(stage.account, TEXT.as_bytes()).await;
    let answer = delivering.deliver(message);
    let stopped = timeout(STOPPED_WITHIN, listening.stop());
    stopped.await.expect("the delivery is given up");
    let left = *smtp.deliveries.under_way.borrow();
    assert_eq!(left, 0, "the stop waits for it");
    assert_eq!(answer.await, Outcome::Temporary);
    held.release().await;
    drop((delivering, smtp));
    assert_eq!(stage.stored().await, Vec::<String>::new());
    stage.close().await;
}

/// Two listeners, for IPv4 and for IPv6: one without a session does not take
/// the patience of the other away.
#[tokio::test]
async fn an_idle_listener_leaves_the_messages_of_another_their_time() {
    let stage = Stage::new().await;
    let smtp = stage.smtp(PATIENCE);
    let idle = Listening::start(Arc::clone(&smtp)).await;
    let busy = Listening::start(Arc::clone(&smtp)).await;
    let mut peer = Peer::ready_to_send(busy.at).await;
    peer.send(TEXT).await;
    idle.stop().await;
    busy.stop.cancel();
    assert!(!smtp.deliveries.giving_up.is_cancelled());
    let reply = peer.say(".\r\n").await;
    assert!(reply.starts_with("250 "), "{reply}");
    assert!(peer.reply().await.starts_with("421 "));
    drop((peer, smtp));
    busy.stop().await;
    assert_eq!(stage.stored().await.len(), 1);
    stage.close().await;
}

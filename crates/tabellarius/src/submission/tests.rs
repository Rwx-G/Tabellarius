//! Ports 465 and 587 in this process, over real sockets, a real TLS client and
//! the services of a server: what the shipped binary does is in the process
//! tests, and what a session answers in those of `smtp`.

use std::num::NonZeroU64;

use tabellarius_delivery::{Delivery, Reception};
use tabellarius_identity::{Failure, KnownRecipient, SuppressionPeriod, Unsubscribed};
use tabellarius_queue::{DeliveryStatus, Outbound, SendingPeriod, SuppressionCause};
use tabellarius_smtp::Guesses;
use tabellarius_store::{Batch, DatabaseName, PausePoint};
use tabellarius_tls::{Certificates, ClientStream, ClientTls, PolicyText, ServerTls, TrustAnchors};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use tabellarius_types::limits::SUPPRESSION_LIST_RETENTION;
use tabellarius_types::{Clock as _, SystemClock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::inbound::tests::{capture, certificate};
use crate::sending_tests::{MAIL_HOST, SHOP, Server, Site, USER};
use crate::settings::{Sections, assemble};

/// What the tests give the sessions left at a stop: enough for any machine.
const PATIENCE: Duration = Duration::from_secs(60);
/// What is waited for when nothing should come.
const A_WHILE: Duration = Duration::from_millis(200);
const SENDER: &str = "shop@example.org";
const PORTS: [SubmissionPort; 2] = [SubmissionPort::Tls, SubmissionPort::StartTls];

/// A server with the Sending identity [`SHOP`], and its two listeners.
struct Stage {
    site: Site,
    server: Server,
    reception: Reception,
    submissions: Arc<Submissions>,
    settings: Arc<Settings>,
    metrics: Arc<Metrics>,
    giving_up: CancellationToken,
    secret: String,
    anchors: TrustAnchors,
    tls: SocketAddr,
    starttls: SocketAddr,
    stop: CancellationToken,
    serving: Vec<JoinHandle<()>>,
}

impl Stage {
    async fn new(name: &str, patience: Duration) -> Self {
        let site = Site::new(&format!("submission-{name}"));
        let server = site.first_start().await;
        server.create_shop().await;
        let (_, secret) = server.credential().await;
        let Sections {
            registry,
            smtp_inbound,
            outbound,
            ..
        } = assemble().expect("registered");
        let settings = Settings::load(registry, &server.store).await;
        let settings = Arc::new(settings.expect("loaded").0);
        let clock: Arc<dyn tabellarius_types::Clock> = Arc::new(SystemClock);
        let reception = Reception::new(
            Arc::clone(&clock),
            Arc::new(Delivery::new(Arc::clone(&clock))),
            Arc::clone(&server.directory),
        );
        let counts = SendingCounts::load(&server.store, Arc::clone(&clock)).await;
        let counts = Arc::new(counts.expect("read"));
        let queue = Outbound::new(Arc::clone(&clock)).with_suppressions(
            Arc::clone(&server.identities),
            outbound.suppression_retention(),
        );
        let queue = Arc::new(queue);
        let submissions = reception.submissions(Arc::clone(&queue), Arc::clone(&counts));
        let submissions = Arc::new(submissions);
        let (metrics, giving_up) = (Arc::new(Metrics::new()), CancellationToken::new());
        let stored = StoredIdentities {
            store: Arc::clone(&server.store),
            auth: Arc::clone(&server.auth),
            identities: Arc::clone(&server.identities),
            directory: Arc::clone(&server.directory),
            submissions: Arc::clone(&submissions),
            counts,
            queue,
            inbound: smtp_inbound,
            outbound,
            settings: Arc::clone(&settings),
            metrics: Arc::clone(&metrics),
            faults: SignInFaults::new(Arc::clone(&clock)),
            lookup_faults: SignInFaults::new(Arc::clone(&clock)),
            giving_up: giving_up.clone(),
        };

        let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
        let (issued, pem) = certificate::issue(&mail_host);
        let certificates = Arc::new(Certificates::default());
        certificates.replace([(mail_host, issued)]);
        let file = site.0.join("anchor.pem");
        std::fs::write(&file, pem).expect("written");
        let anchors = TrustAnchors::read(&file).await.expect("an anchor");
        let policy = Arc::new(PolicyText::default);
        let tls = ServerTls::new(policy, Arc::clone(&clock), certificates);
        let ports = Arc::new(SubmissionPorts::new(
            SubmissionServer::new(
                Arc::new(stored),
                server.store.spool().clone(),
                Arc::clone(&clock),
                Arc::new(tls),
                Arc::new(Guesses::new(Arc::clone(&clock))),
            ),
            giving_up.clone(),
            Arc::clone(&metrics),
            Arc::new(Pseudonyms::new(clock)),
            move || patience,
        ));
        let stop = CancellationToken::new();
        let mut serving = Vec::new();
        let mut listen = async |port| {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
            let at = listener.local_addr().expect("an address");
            let run = Arc::clone(&ports).run(port, listener, stop.clone());
            serving.push(tokio::spawn(run));
            at
        };
        let tls = listen(SubmissionPort::Tls).await;
        let starttls = listen(SubmissionPort::StartTls).await;
        Self {
            site,
            server,
            reception,
            submissions,
            settings,
            metrics,
            giving_up,
            secret,
            anchors,
            tls,
            starttls,
            stop,
            serving,
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "connects to an address, which resolves no name"
    )]
    async fn dial(&self, port: SubmissionPort) -> Client<TcpStream> {
        let to = match port {
            SubmissionPort::Tls => self.tls,
            SubmissionPort::StartTls => self.starttls,
        };
        Client(BufReader::new(
            TcpStream::connect(to).await.expect("connected"),
        ))
    }

    /// A client over TLS that has said `EHLO`.
    async fn client(&self, port: SubmissionPort) -> Client<ClientStream<TcpStream>> {
        let mut client = self.dial(port).await;
        if port == SubmissionPort::StartTls {
            assert!(client.reply().await.starts_with("220 "));
            let offered = client.say("EHLO app.example\r\n").await;
            assert!(offered.contains("STARTTLS"), "{offered}");
            assert!(client.say("STARTTLS\r\n").await.starts_with("220 "));
        }
        let tls = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
        let stream = tls.connect(&self.anchors, MAIL_HOST, client.0.into_inner());
        let mut client = Client(BufReader::new(stream.await.expect("encrypted")));
        if port == SubmissionPort::Tls {
            assert!(client.reply().await.starts_with("220 "));
        }
        let offered = client.say("EHLO app.example\r\n").await;
        assert!(offered.contains("AUTH PLAIN LOGIN"), "{offered}");
        client
    }

    /// The same, signed in as [`SHOP`].
    async fn shop(&self, port: SubmissionPort) -> Client<ClientStream<TcpStream>> {
        let mut client = self.client(port).await;
        let answer = client.sign_in(SHOP, &self.secret).await;
        assert!(answer.starts_with("235 2.7.0 "), "{answer}");
        client
    }

    /// How many submissions wait in the queue.
    async fn queued(&self) -> i64 {
        let sql = "SELECT count(*) FROM outbound_messages";
        let count = self
            .server
            .store
            .read(tabellarius_store::DatabaseName::Queue, move |reader| {
                reader.query_row(sql, [], |row| row.get(0))
            });
        count.await.expect("read")
    }

    /// Waits until the metrics show `line`, whole.
    async fn shown(&self, line: &str) {
        let is_shown = async {
            while !self.metrics.exposed().lines().any(|shown| shown == line) {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let is_shown = timeout(PATIENCE, is_shown).await;
        is_shown.unwrap_or_else(|_| panic!("{line}: {}", self.metrics.exposed()));
    }

    async fn ended(&mut self) {
        for serving in self.serving.drain(..) {
            serving.await.expect("no panic");
        }
    }

    /// Stops all, and closes the store, which everything has let go then.
    async fn close(mut self) {
        self.stop.cancel();
        self.ended().await;
        self.submissions.finish().await;
        self.reception.finish().await;
        let Self {
            site,
            server,
            reception,
            submissions,
            ..
        } = self;
        drop((reception, submissions));
        server.stop().await;
        drop(site);
    }
}

struct Client<S>(BufReader<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn send(&mut self, text: &str) {
        let stream = self.0.get_mut();
        stream.write_all(text.as_bytes()).await.expect("sent");
        stream.flush().await.expect("sent");
    }

    /// The next reply, whole; nothing once the server closed.
    async fn reply(&mut self) -> String {
        let mut reply = String::new();
        loop {
            let begins = reply.len();
            // A socket closed with bytes unread fails instead.
            let read = self.0.read_line(&mut reply).await.unwrap_or_default();
            if read == 0 || reply.as_bytes().get(begins + 3) != Some(&b'-') {
                return reply;
            }
        }
    }

    async fn say(&mut self, text: &str) -> String {
        self.send(text).await;
        self.reply().await
    }

    async fn sign_in(&mut self, login: &str, secret: &str) -> String {
        use base64::Engine;
        let credentials = format!("\0{login}\0{secret}");
        let credentials = base64::engine::general_purpose::STANDARD.encode(credentials);
        self.say(&format!("AUTH PLAIN {credentials}\r\n")).await
    }

    /// Comes to where a message to [`USER`] is waited for.
    async fn begin(&mut self) {
        for (command, code) in [
            (format!("MAIL FROM:<{SENDER}>\r\n"), "250 "),
            (format!("RCPT TO:<{USER}>\r\n"), "250 "),
            ("DATA\r\n".to_owned(), "354 "),
        ] {
            let reply = self.say(&command).await;
            assert!(reply.starts_with(code), "{command}: {reply}");
        }
    }

    async fn submit(&mut self) -> String {
        self.begin().await;
        self.say(&message()).await
    }
}

fn message() -> String {
    format!("From: {SENDER}\r\nSubject: An order\r\n\r\nA private text\r\n.\r\n")
}

#[tokio::test]
async fn an_identity_submits_on_either_port_and_no_log_says_who_or_what() {
    let (captured, _guard) = capture();
    let stage = Stage::new("either", PATIENCE).await;
    stage.server.create_account().await;
    for port in PORTS {
        let mut client = stage.shop(port).await;
        let answer = client.submit().await;
        assert!(answer.starts_with("250 2.0.0 "), "{answer}");
        // No mail leaves before an Administrator says so.
        client.say(&format!("MAIL FROM:<{SENDER}>\r\n")).await;
        let answer = client.say("RCPT TO:<a@elsewhere.example>\r\n").await;
        assert!(answer.starts_with("451 4.3.2 "), "{answer}");
    }
    assert_eq!(stage.queued().await, 2);
    stage
        .shown("tabellarius_submission_events_total{event=\"message_stored\"} 2")
        .await;
    let log = captured.text();
    let queued = log
        .lines()
        .filter(|line| line.contains("submission queued"));
    assert_eq!(queued.count(), 2, "{log}");
    for private in [
        SENDER,
        USER,
        SHOP,
        "127.0.0.1",
        "app.example",
        "private",
        &stage.secret,
    ] {
        assert!(!log.contains(private), "{private}: {log}");
    }
    stage.close().await;
}

#[tokio::test]
async fn a_suppressed_recipient_is_refused_and_recorded_with_and_without_a_message() {
    let (captured, _guard) = capture();
    let stage = Stage::new("suppressed", PATIENCE).await;
    stage.server.create_account().await;
    let (store, identities) = (&stage.server.store, &stage.server.identities);
    let (identity, _) = identities.snapshot().iter().next().expect("the shop");
    let now = SystemClock.now_unix_ms();
    let system = Actor::new(Principal::System);
    let sending = stage
        .settings
        .set(store, system, now, "outbound.sending", "on");
    sending.await.expect("set");
    let (alone, with_others) = ("gone@elsewhere.example", "gone2@elsewhere.example");
    // Another server had the domain of the last one when it said so.
    let failures = [alone, with_others, USER].map(|recipient| Failure {
        identity,
        recipient,
        cause: SuppressionCause::InvalidAddress,
        delivery: DeliveryId::from_allocated(NonZeroU64::new(7).expect("not zero")),
        code: Some(550),
        enhanced: Some("5.1.1".to_owned()),
        answer: None,
    });
    let period = SuppressionPeriod {
        now_unix_ms: now,
        lasts: SUPPRESSION_LIST_RETENTION,
    };
    let batch = Batch::new(Actor::new(Principal::System), Origin::System, now);
    let added = identities.submit_failures(store, batch, &failures, period);
    added.await.expect("committed");

    let mut client = stage.shop(SubmissionPort::Tls).await;
    let named = |address: &str| format!("RCPT TO:<{}>\r\n", address.to_uppercase());
    for (command, code) in [
        (format!("MAIL FROM:<{SENDER}>\r\n"), "250 2.1.0 "),
        (named(alone), "550 5.7.1 "),
        ("DATA\r\n".to_owned(), "554 5.5.1 "),
        ("RSET\r\n".to_owned(), "250 "),
        (format!("MAIL FROM:<{SENDER}>\r\n"), "250 2.1.0 "),
        (named(with_others), "550 5.7.1 "),
        (named(USER), "250 2.1.5 "),
        ("DATA\r\n".to_owned(), "354 "),
        (message(), "250 2.0.0 "),
    ] {
        let reply = client.say(&command).await;
        assert!(reply.starts_with(code), "{command}: {reply}");
    }
    stage
        .shown("tabellarius_submission_events_total{event=\"recipient_suppressed\"} 2")
        .await;
    // They may have been mailed to elsewhere before their domain came here: what
    // they asked for holds.
    let known = KnownRecipient {
        identity,
        recipient: USER.to_owned(),
        address: AddressKey::of(USER).expect("an address"),
    };
    let delivery = DeliveryId::from_allocated(NonZeroU64::new(8).expect("not zero"));
    let asked = identities.unsubscribe(store, known, delivery, now, |_| ());
    assert_eq!(asked.await.expect("committed"), Unsubscribed::Now);
    client.say(&format!("MAIL FROM:<{SENDER}>\r\n")).await;
    let reply = client.say(&named(USER)).await;
    assert!(reply.starts_with("550 5.7.1 "), "{reply}");
    client.say("RSET\r\n").await;
    stage.submissions.finish().await;
    let sql = "SELECT group_concat(line, ' ') FROM (
                   SELECT recipient_key || ':' || (message IS NULL) AS line
                   FROM delivery_records WHERE status = ?1 ORDER BY line)";
    let suppressed = u8::from(DeliveryStatus::Suppressed);
    let read = store.read(DatabaseName::Queue, move |reader| {
        reader.query_row(sql, [suppressed], |row| row.get::<_, String>(0))
    });
    let expected = format!("{with_others}:0 {alone}:1 {USER}:1");
    assert_eq!(read.await.expect("read"), expected);
    let log = captured.text();
    for private in [USER, "elsewhere.example"] {
        assert!(!log.to_lowercase().contains(private), "{log}");
    }
    drop(client);
    stage.close().await;
}

/// Its client would take a right App password for one that works here, and
/// whoever guesses would learn it.
#[tokio::test]
async fn an_account_is_refused_as_a_wrong_secret_is() {
    let stage = Stage::new("account", PATIENCE).await;
    let account = stage.server.create_account().await;
    let phone = stage.server.app_password(account).await;
    let mut client = stage.client(SubmissionPort::Tls).await;
    let wrong = client.sign_in(SHOP, "a secret of nobody").await;
    assert!(wrong.starts_with("535 5.7.8 "), "{wrong}");
    for (login, secret) in [(USER, &phone), ("nobody", &stage.secret)] {
        assert_eq!(client.sign_in(login, secret).await, wrong, "{login}");
    }
    let answer = client.say(&format!("MAIL FROM:<{USER}>\r\n")).await;
    assert!(answer.starts_with("530 5.7.0 "), "{answer}");
    drop(client);
    stage.close().await;
}

#[tokio::test]
async fn a_session_ends_with_the_credential_it_was_opened_with() {
    let stage = Stage::new("revoked", PATIENCE).await;
    stage.server.create_account().await;
    let (id, secret) = stage.server.credential().await;
    let mut revoked = stage.client(SubmissionPort::Tls).await;
    revoked.sign_in(SHOP, &secret).await;
    let mut other = stage.shop(SubmissionPort::StartTls).await;
    stage.server.revoke(id).await;
    let told = revoked.reply().await;
    assert!(told.starts_with("421 "), "{told}");
    assert_eq!(revoked.reply().await, "", "closed");
    assert!(other.submit().await.starts_with("250 "));
    drop((revoked, other));
    stage.close().await;
}

#[tokio::test]
async fn strangers_have_few_places_and_leave_them_when_they_sign_in() {
    let stage = Stage::new("strangers", PATIENCE).await;
    let mut signed_in = Vec::new();
    for port in PORTS {
        signed_in.push(stage.shop(port).await);
    }
    let mut strangers = Vec::new();
    for _ in 0..SUBMISSION_STRANGERS_PER_ADDRESS_MAX {
        strangers.push(stage.client(SubmissionPort::Tls).await);
    }
    let refused = "tabellarius_submission_refused_connections_total";
    stage.shown(&format!("{refused} 0")).await;
    let mut told = stage.dial(SubmissionPort::StartTls).await;
    assert_eq!(told.reply().await.as_bytes(), TURNED_AWAY);
    assert_eq!(told.reply().await, "", "closed");
    let mut untold = stage.dial(SubmissionPort::Tls).await;
    let mut heard = Vec::new();
    let _ = untold.0.read_to_end(&mut heard).await;
    assert_eq!(heard, b"", "closed without a word");
    stage.shown(&format!("{refused} 2")).await;

    // One place is free once its client signed in.
    let answer = strangers[0].sign_in(SHOP, &stage.secret).await;
    assert!(answer.starts_with("235 "), "{answer}");
    strangers.push(stage.client(SubmissionPort::StartTls).await);
    drop((signed_in, strangers));
    stage.close().await;
}

#[test]
fn the_places_are_those_of_the_limits() {
    let peer = |network: usize, link: usize| {
        let address = format!("2001:db8:{network:x}:{link:x}::1");
        address.parse().expect("an address")
    };
    for (caps, all, here) in [
        (
            CAPS,
            SUBMISSION_CONNECTIONS_MAX,
            SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX,
        ),
        (
            STRANGER_CAPS,
            SUBMISSION_STRANGERS_MAX,
            SUBMISSION_STRANGERS_PER_ADDRESS_MAX,
        ),
    ] {
        // One address, then one network.
        for spread in [0, 1] {
            let admission = Admission::new(caps);
            let open: Vec<_> = (0..)
                .map_while(|at| admission.admit(peer(0, at * spread)))
                .collect();
            assert_eq!(open.len(), here);
            let others: Vec<_> = (here..)
                .map_while(|at| admission.admit(peer(at, 0)))
                .collect();
            assert_eq!(open.len() + others.len(), all);
        }
    }
}

#[tokio::test]
async fn a_stop_ends_the_idle_sessions_and_waits_for_a_commit() {
    let mut stage = Stage::new("stop", Duration::ZERO).await;
    stage.server.create_account().await;
    let mut idle = stage.client(SubmissionPort::Tls).await;
    let mut committing = stage.shop(SubmissionPort::StartTls).await;
    committing.begin().await;
    let commit = PausePoint::WriterCommit;
    stage.server.store.arm_pause(commit).expect("armed");
    committing.send(&message()).await;
    let store = Arc::clone(&stage.server.store);
    while !store.wait_paused(commit, Duration::ZERO).expect("open") {
        sleep(Duration::from_millis(1)).await;
    }

    stage.stop.cancel();
    let told = idle.reply().await;
    assert!(told.starts_with("421 4.3.2 "), "{told}");
    assert!(timeout(A_WHILE, committing.reply()).await.is_err());
    store.release_pause(commit).expect("open");
    drop(store);
    timeout(PATIENCE, stage.ended()).await.expect("they end");
    for code in ["250 2.0.0 ", "421 4.3.2 "] {
        let reply = committing.reply().await;
        assert!(reply.starts_with(code), "{reply}");
    }
    assert_eq!(stage.queued().await, 1);
    stage.close().await;
}

/// Its client keeps it, so it must never be stored afterwards.
#[tokio::test]
async fn a_message_that_comes_to_its_commit_too_late_is_given_up() {
    let (captured, _guard) = capture();
    let stage = Stage::new("late", PATIENCE).await;
    stage.server.create_account().await;
    let mut client = stage.shop(SubmissionPort::Tls).await;
    client.begin().await;
    stage.giving_up.cancel();
    let answer = client.say(&message()).await;
    assert!(answer.starts_with("451 4.3.0 "), "{answer}");
    stage.submissions.finish().await;
    assert_eq!(stage.queued().await, 0);
    let log = captured.text();
    assert!(log.contains("waited too long to be stored"), "{log}");
    drop(client);
    stage.close().await;
}

#[test]
fn only_what_the_client_can_mend_is_told_as_such() {
    let recipient = |reason| SubmitError::Recipient { place: 0, reason };
    for period in SendingPeriod::ALL {
        for none in [NoPlaces::Ever(period), NoPlaces::Now(period)] {
            let told = outcome_of(&SubmitError::NoPlaces(none));
            assert_eq!(told, Submitted::NoPlaces(none));
        }
    }
    for reason in [
        RecipientRefusal::Unroutable,
        RecipientRefusal::Unknown,
        RecipientRefusal::Closed,
    ] {
        assert_eq!(outcome_of(&recipient(reason)), Submitted::RecipientGone);
    }
    for error in [
        recipient(RecipientRefusal::NoPostmaster),
        SubmitError::TooManyOpenRecords,
        SubmitError::GivenUp,
        SubmitError::Unknown(None),
    ] {
        assert!(error.is_temporary(), "{error}");
        assert_eq!(outcome_of(&error), Submitted::NotStored, "{error}");
        // A log that says so of one that goes out is believed.
        let is_said_lost = became_of(&error).contains("was not stored");
        assert_eq!(is_said_lost, !error.may_be_stored(), "{error}");
    }
}

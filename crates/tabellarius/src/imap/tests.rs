//! Ports 993 and 143 in this process, over real sockets and a real TLS
//! client, with accounts made up: what the shipped binary does is in the
//! process tests.

use std::future::pending;
use std::num::NonZeroU64;

use tabellarius_delivery::Delivery;
use tabellarius_tls::{Certificates, ClientStream, ClientTls, PolicyText, TrustAnchors};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::TLS_FAULT_LOG_INTERVAL;
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use self::mail_store::empty_store;
use super::*;
use crate::inbound::tests::{capture, certificate};
use crate::settings::assemble;

#[path = "../../../imap/tests/mail_store/mod.rs"]
pub(crate) mod mail_store;

const MAIL_HOST: &str = "mail.example.com";
/// What the tests give the sign-ins left at a stop: enough for any machine.
const PATIENCE: Duration = Duration::from_secs(60);
/// What is waited for when nothing should come.
const A_WHILE: Duration = Duration::from_millis(200);

/// Whoever says their password is `right` has `account`. The user `slow`
/// has it once they are let in, and `stuck` never has an answer.
#[derive(Clone)]
struct Accounts {
    account: AccountId,
    asked: Arc<Notify>,
    let_in: Arc<Notify>,
}

impl SignIn for Accounts {
    fn sign_in(&self, credential: Credential, _: Peer) -> SigningIn<'_> {
        Box::pin(async move {
            self.asked.notify_one();
            match credential.username.as_str() {
                "slow" => self.let_in.notified().await,
                "stuck" => pending().await,
                _ => {}
            }
            let signed_in = SignedIn {
                account: self.account,
                until: Box::pin(pending()),
            };
            (*credential.password == "right")
                .then_some(signed_in)
                .ok_or(SignInFailure::Refused)
        })
    }
}

/// The two listeners of a server.
pub(crate) struct Stage {
    accounts: Accounts,
    metrics: Arc<Metrics>,
    anchors: TrustAnchors,
    tls: SocketAddr,
    starttls: SocketAddr,
    stop: CancellationToken,
    serving: Vec<JoinHandle<()>>,
}

impl Stage {
    async fn new(patience: Duration) -> Self {
        Self::with(patience, Arc::new(SystemClock), true).await
    }

    /// `clock` is that of the handshakes and of what is logged of them.
    async fn with(patience: Duration, clock: Arc<dyn Clock>, has_certificate: bool) -> Self {
        let account = AccountId::from_allocated(NonZeroU64::new(7).expect("not zero"));
        Self::over(empty_store(), account, patience, clock, has_certificate).await
    }

    /// The listeners of a server that has this mail, where everybody has `account`.
    pub(crate) async fn of(mail: mail_store::Kept, account: AccountId) -> Self {
        Self::over(mail, account, PATIENCE, Arc::new(SystemClock), true).await
    }

    async fn over(
        (store, directory): mail_store::Kept,
        account: AccountId,
        patience: Duration,
        clock: Arc<dyn Clock>,
        has_certificate: bool,
    ) -> Self {
        let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
        let certificates = Arc::new(Certificates::default());
        let (issued, pem) = certificate::issue(&mail_host);
        if has_certificate {
            certificates.replace([(mail_host.clone(), issued)]);
        }
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("tabellarius-imap-{}-{number}.pem", std::process::id());
        let file = std::env::temp_dir().join(name);
        std::fs::write(&file, pem).expect("written");
        let anchors = TrustAnchors::read(&file).await.expect("an anchor");
        std::fs::remove_file(&file).expect("removed");

        let hosts = Arc::new(HostSet::new(mail_host).expect("short"));
        let metrics = Arc::new(Metrics::new());
        let accounts = Accounts {
            account,
            asked: Arc::default(),
            let_in: Arc::default(),
        };
        let asked = accounts.clone();
        let imap = Arc::new(Imap::new(
            Mail {
                store,
                delivery: Arc::new(Delivery::new(Arc::new(SystemClock))),
                directory,
                settings: assemble().expect("registered").smtp_inbound,
            },
            move |_| Box::new(asked.clone()),
            Arc::new(ServerTls::new(
                Arc::new(PolicyText::default),
                clock,
                certificates,
            )),
            watch::Sender::new(hosts).subscribe(),
            Arc::clone(&metrics),
            Arc::new(Pseudonyms::new(Arc::new(SystemClock))),
            move || patience,
        ));
        let stop = CancellationToken::new();
        let mut serving = Vec::new();
        let mut listen = async |port| {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
            let at = listener.local_addr().expect("an address");
            let run = Arc::clone(&imap).run(port, listener, stop.clone());
            serving.push(tokio::spawn(run));
            at
        };
        let tls = listen(ImapPort::Tls).await;
        let starttls = listen(ImapPort::StartTls).await;
        Self {
            accounts,
            metrics,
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
    async fn dial(&self, port: ImapPort) -> Client<TcpStream> {
        let to = match port {
            ImapPort::Tls => self.tls,
            ImapPort::StartTls => self.starttls,
        };
        Client(BufReader::new(
            TcpStream::connect(to).await.expect("connected"),
        ))
    }

    /// Nothing when the handshake fails.
    async fn try_handshake(
        &self,
        client: Client<TcpStream>,
    ) -> Option<Client<ClientStream<TcpStream>>> {
        let tls = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
        let stream = tls.connect(&self.anchors, MAIL_HOST, client.0.into_inner());
        Some(Client(BufReader::new(stream.await.ok()?)))
    }

    async fn handshake(&self, client: Client<TcpStream>) -> Client<ClientStream<TcpStream>> {
        self.try_handshake(client).await.expect("encrypted")
    }

    /// A client over TLS on port 993, once it was greeted.
    pub(crate) async fn client(&self) -> Client<ClientStream<TcpStream>> {
        self.client_of(ImapPort::Tls).await
    }

    /// A client over TLS, once it was greeted.
    async fn client_of(&self, port: ImapPort) -> Client<ClientStream<TcpStream>> {
        let mut client = self.dial(port).await;
        if port == ImapPort::StartTls {
            assert!(client.line().await.starts_with("* OK [CAPABILITY "));
            assert!(client.say("a STARTTLS\r\n").await.starts_with("a OK "));
            return self.handshake(client).await;
        }
        let mut client = self.handshake(client).await;
        assert!(client.line().await.starts_with("* OK [CAPABILITY "));
        client
    }

    fn shows(&self, line: &str) -> bool {
        self.metrics.exposed().lines().any(|shown| shown == line)
    }

    /// Waits until the metrics show `line`, whole.
    async fn shown(&self, line: &str) {
        while !self.shows(line) {
            sleep(Duration::from_millis(1)).await;
        }
    }

    /// Stops the listeners, which let the store go.
    pub(crate) async fn stop(mut self) {
        self.stop.cancel();
        self.ended().await;
    }

    /// Waits until the listeners have ended.
    async fn ended(&mut self) {
        for serving in self.serving.drain(..) {
            serving.await.expect("no panic");
        }
    }
}

pub(crate) struct Client<S>(BufReader<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn send(&mut self, text: &str) {
        let stream = self.0.get_mut();
        stream.write_all(text.as_bytes()).await.expect("sent");
        stream.flush().await.expect("sent");
    }

    /// The next line; nothing once the server closed.
    async fn line(&mut self) -> String {
        let mut line = String::new();
        // A socket closed with bytes unread fails instead.
        let _ = self.0.read_line(&mut line).await;
        line
    }

    async fn say(&mut self, text: &str) -> String {
        self.send(text).await;
        self.line().await
    }

    /// Has the server do `command`, and gives all it answers.
    pub(crate) async fn done(&mut self, command: &str) -> String {
        self.send(&format!("t {command}\r\n")).await;
        let mut answer = String::new();
        loop {
            let line = self.line().await;
            answer += &line;
            if line.starts_with("t ") {
                assert!(line.starts_with("t OK "), "{command}: {answer}");
                return answer;
            }
            assert!(!line.is_empty(), "{command}: {answer}");
        }
    }

    /// Appends the message `text` to `mailbox`.
    pub(crate) async fn append(&mut self, mailbox: &str, text: &str) {
        let command = format!("APPEND {mailbox} (\\Seen) {{{}+}}\r\n{text}", text.len());
        self.done(&command).await;
    }
}

#[tokio::test]
async fn a_client_signs_in_on_either_port_once_it_is_encrypted() {
    let stage = Stage::new(PATIENCE).await;
    let mut client = stage.client().await;
    let answer = client.say("a LOGIN user01 right\r\n").await;
    assert!(answer.starts_with("a OK [CAPABILITY "), "{answer}");

    let mut client = stage.dial(ImapPort::StartTls).await;
    assert!(client.line().await.contains(" STARTTLS "));
    let answer = client.say("a LOGIN user01 right\r\n").await;
    assert!(answer.starts_with("a NO [PRIVACYREQUIRED] "), "{answer}");
    let answer = client.say("b STARTTLS\r\n").await;
    assert!(answer.starts_with("b OK "), "{answer}");
    let mut client = stage.handshake(client).await;
    // It is not greeted again.
    let answer = client.say("c AUTHENTICATE PLAIN AHgAcmlnaHQ=\r\n").await;
    assert!(answer.starts_with("c OK [CAPABILITY "), "{answer}");
    let answer = client.say("d LOGOUT\r\n").await;
    assert_eq!(answer, "* BYE Goodbye\r\n");
    assert_eq!(client.line().await, "d OK Goodbye\r\n");
    assert_eq!(client.line().await, "");
    assert!(stage.shows("tabellarius_tls_failed_handshakes_total 0"));
}

#[tokio::test]
async fn a_handshake_that_fails_ends_the_connection_and_is_counted() {
    let stage = Stage::new(PATIENCE).await;
    let mut client = stage.dial(ImapPort::Tls).await;
    client.send("a LOGIN user01 right\r\n").await;
    let _ = client.0.read_to_end(&mut Vec::new()).await;
    stage
        .shown("tabellarius_tls_failed_handshakes_total 1")
        .await;

    // Whether the bytes are there when the server looks or not.
    let mut client = stage.dial(ImapPort::StartTls).await;
    client.line().await;
    client.send("a STARTTLS\r\nb LOGIN user01 right\r\n").await;
    let _ = client.0.read_to_end(&mut Vec::new()).await;
    let refused = "tabellarius_imap_events_total{event=\"bytes_before_tls\"} 1";
    while !stage.shows(refused) && !stage.shows("tabellarius_tls_failed_handshakes_total 2") {
        sleep(Duration::from_millis(1)).await;
    }
    let asked = timeout(A_WHILE, stage.accounts.asked.notified()).await;
    assert!(asked.is_err(), "nobody was asked");
}

#[tokio::test]
async fn strangers_have_few_places_and_leave_them_when_they_sign_in() {
    let stage = Stage::new(PATIENCE).await;
    let mut signed_in = Vec::new();
    let mut strangers = Vec::new();
    for _ in 0..5 {
        let mut client = stage.client().await;
        client.say("a LOGIN user01 right\r\n").await;
        signed_in.push(client);
    }
    for _ in 0..IMAP_STRANGERS_PER_ADDRESS_MAX {
        strangers.push(stage.client().await);
    }
    assert!(stage.shows("tabellarius_imap_refused_connections_total 0"));

    let mut refused = stage.dial(ImapPort::StartTls).await;
    assert_eq!(refused.line().await.as_bytes(), TURNED_AWAY);
    assert_eq!(refused.line().await, "", "closed");
    let mut refused = stage.dial(ImapPort::Tls).await;
    let mut heard = Vec::new();
    let _ = refused.0.read_to_end(&mut heard).await;
    assert_eq!(heard, b"", "closed without a word");
    assert!(stage.shows("tabellarius_imap_refused_connections_total 2"));
    assert!(stage.shows("tabellarius_tls_failed_handshakes_total 0"));

    // One place is free once its peer signed in, and one once it left.
    let answer = strangers[0].say("a LOGIN user01 right\r\n").await;
    assert!(answer.starts_with("a OK "), "{answer}");
    let more = stage.client().await;
    drop(strangers.pop());
    let mut last = stage.dial(ImapPort::StartTls).await;
    while last.line().await.as_bytes() == TURNED_AWAY {
        sleep(Duration::from_millis(1)).await;
        last = stage.dial(ImapPort::StartTls).await;
    }
    drop(more);
}

#[test]
fn the_places_are_those_of_the_limits() {
    let peer = |network: usize, link: usize| {
        let address = format!("2001:db8:{network:x}:{link:x}::1");
        address.parse().expect("an address")
    };
    for (caps, all, here) in [
        (CAPS, IMAP_CONNECTIONS_MAX, IMAP_CONNECTIONS_PER_ADDRESS_MAX),
        (
            STRANGER_CAPS,
            IMAP_STRANGERS_MAX,
            IMAP_STRANGERS_PER_ADDRESS_MAX,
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
async fn a_stop_ends_the_idle_sessions_at_once_and_answers_a_sign_in() {
    let mut stage = Stage::new(PATIENCE).await;
    let mut idle = stage.client().await;
    let mut in_plaintext = stage.dial(ImapPort::StartTls).await;
    in_plaintext.line().await;
    let mut in_handshake = stage.dial(ImapPort::Tls).await;
    let mut slow = stage.client().await;
    slow.send("a LOGIN slow right\r\n").await;
    stage.accounts.asked.notified().await;

    stage.stop.cancel();
    let bye = "* BYE The server is stopping\r\n";
    assert_eq!(idle.line().await, bye);
    assert_eq!(in_plaintext.line().await, bye);
    assert_eq!(in_handshake.line().await, "");
    assert!(timeout(A_WHILE, slow.line()).await.is_err(), "it waits");
    stage.accounts.let_in.notify_one();
    assert!(slow.line().await.starts_with("a OK "));
    assert_eq!(slow.line().await, bye);
    drop((idle, in_plaintext, slow));
    let ended = timeout(PATIENCE / 2, stage.ended()).await;
    ended.expect("the listeners do not wait for their patience");
}

#[tokio::test]
async fn a_sign_in_that_outlasts_the_drain_is_cut() {
    let mut stage = Stage::new(A_WHILE).await;
    let mut stuck = stage.client().await;
    stuck.send("a LOGIN stuck right\r\n").await;
    stage.accounts.asked.notified().await;
    stage.stop.cancel();
    assert_eq!(stuck.line().await, "* BYE The server is stopping\r\n");
    timeout(PATIENCE, stage.ended()).await.expect("cut");
}

/// Whichever listener they came by.
#[tokio::test]
async fn the_sessions_share_one_server() {
    let stage = Stage::new(PATIENCE).await;
    let mut open = Vec::new();
    let ports = [ImapPort::Tls, ImapPort::StartTls];
    let max = tabellarius_types::limits::IMAP_SESSIONS_PER_ACCOUNT_MAX;
    for port in ports.into_iter().cycle().take(max) {
        let mut client = stage.client_of(port).await;
        let answer = client.say("a LOGIN user01 right\r\n").await;
        assert!(answer.starts_with("a OK "), "{answer}");
        open.push(client);
    }
    for port in ports {
        let mut client = stage.client_of(port).await;
        let answer = client.say("a LOGIN user01 right\r\n").await;
        assert!(answer.starts_with("a NO [LIMIT] "), "{answer}");
    }
    stage
        .shown("tabellarius_imap_events_total{event=\"too_many_sessions\"} 2")
        .await;
}

/// Whoever connects again and again does not fill the log with it.
#[tokio::test]
async fn a_mail_host_without_a_certificate_is_an_error_logged_once_in_a_while() {
    let (captured, _guard) = capture();
    let clock = Arc::new(ManualClock::new(0));
    let stage = Stage::with(PATIENCE, clock.clone(), false).await;
    let almost = Duration::from_secs(1);
    let mut failed = 0;
    for (elapsed, expected) in [
        (Duration::ZERO, 1),
        (TLS_FAULT_LOG_INTERVAL - almost, 1),
        (almost, 2),
    ] {
        clock.elapse(elapsed);
        for _ in 0..3 {
            let client = stage.dial(ImapPort::Tls).await;
            assert!(stage.try_handshake(client).await.is_none());
            failed += 1;
            stage
                .shown(&format!("tabellarius_tls_failed_handshakes_total {failed}"))
                .await;
        }
        let log = captured.text();
        let logged = log.lines().filter(|line| line.contains("ERROR")).count();
        assert_eq!(logged, expected, "{log}");
    }
}

#[test]
fn a_sign_in_that_cannot_be_judged_is_logged_once_in_a_while() {
    let clock = Arc::new(ManualClock::new(0));
    let faults = SignInFaults::new(clock.clone());
    let almost = Duration::from_millis(1);
    for (elapsed, is_logged) in [
        (Duration::ZERO, true),
        (SIGN_IN_FAULT_LOG_INTERVAL - almost, false),
        (almost, true),
    ] {
        clock.elapse(elapsed);
        assert_eq!(faults.is_to_log(), is_logged);
        assert!(!faults.is_to_log());
    }
}

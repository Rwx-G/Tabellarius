//! What a session holds in memory at most, against what is reserved for it:
//! alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[path = "../../types/tests/support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[path = "../../dns/tests/support/sockets.rs"]
mod sockets;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;
mod unread;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use memory::private_memory;
use scratch::Scratch;
use tabellarius_crypto::CHUNK_LEN;
use tabellarius_directory::{AccountState, Recipient, Recipients, Resolution, Step};
use tabellarius_dns::{BlocklistAnswer, Dns, Question, TestResult, TrustAnchor};
use tabellarius_smtp::{
    CopyOutcome, Deliver, Event, Guesses, Message, OpenSessions, Outcome, RefusedRecipients,
    Server, ShadowCopy, Site, serve,
};
use tabellarius_spam::reputation::{self, Ask, Pending, Reputation, Wanted};
use tabellarius_spam::{ClientCheck, ClientChecks, SenderCheck};
use tabellarius_tls::verifier::connect_to_go_on_with_handshakes;
use tabellarius_tls::{Certificates, PolicyText, ServerTls};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Switch};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ALIAS_TARGETS_MAX, CLIENT_CHECK_BYTES, CLIENT_CHECKS_AT_ONCE, CLIENT_NAMES_MAX,
    MESSAGE_SIZE_MAX_DEFAULT_BYTES, SESSION_READ_BUFFER_BYTES, SMTP_CONNECTIONS_MAX,
    SMTP_RECIPIENTS_MAX, SMTP_SESSION_BYTES, SPOOL_MEMORY_PER_MESSAGE_BYTES,
};
use tabellarius_types::peer::{OriginalClient, Peer};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use unread::{End, TLS_RECORD_BYTES, Unread, leave_unread, read_until};

/// Takes every address, the tag of which is all of its local part, for as
/// many accounts as an Alias may lead to.
struct Anybody;

impl Site for Anybody {
    fn mail_host(&self) -> DomainName {
        DomainName::parse("mail.example.org").expect("a domain name")
    }

    fn resolve(&self, local_part: &str, _: Option<&str>) -> Resolution {
        Resolution::Found(Recipients {
            step: Step::Account,
            tag: Some(local_part.to_owned()),
            accounts: (1..=ALIAS_TARGETS_MAX as u64)
                .filter_map(NonZeroU64::new)
                .map(|number| Recipient {
                    id: AccountId::from_allocated(number),
                    state: AccountState::Active,
                })
                .collect(),
        })
    }

    fn hosts(&self, _: &DomainName) -> bool {
        true
    }

    fn max_message_size(&self) -> usize {
        MESSAGE_SIZE_MAX_DEFAULT_BYTES
    }

    fn check_sender(
        &self,
        _: &OriginalClient,
        _: Option<&str>,
        _: &DomainName,
    ) -> Option<SenderCheck> {
        None
    }

    fn can_judge(&self, _: &Peer) -> bool {
        false
    }

    fn check_client(&self, _: &Peer, _: Option<&ClientCheck>) -> Option<ClientCheck> {
        None
    }

    fn note_refused(&self, _: RefusedRecipients) {
        panic!("no list has anybody")
    }

    fn takes_copies(&self, _: &Peer) -> bool {
        false
    }

    fn peer_pseudonym(&self, _: IpAddr) -> String {
        String::new()
    }

    fn account_pseudonym(&self, _: AccountId) -> String {
        String::new()
    }

    fn count(&self, event: Event) {
        assert_ne!(event, Event::TimedOut);
    }
}

struct Nowhere;

impl Deliver for Nowhere {
    fn deliver(&self, _: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        Box::pin(async { panic!("no message ends") })
    }

    fn judge(&self, _: ShadowCopy) -> Pin<Box<dyn Future<Output = CopyOutcome> + Send + '_>> {
        Box::pin(async { panic!("no message ends") })
    }
}

/// Everything a peer can have a session hold: the longest envelope, and a
/// message that just went to its file but for its last chunk.
fn longest_session() -> Vec<u8> {
    let domain = format!("{}.example.org", ["d"; 85].join("."));
    let mut sent = format!(
        "EHLO {}\r\nMAIL FROM:<{}@{domain}> ENVID={}\r\n",
        "h".repeat(255),
        "s".repeat(64),
        "e".repeat(100),
    );
    for _ in 0..SMTP_RECIPIENTS_MAX {
        sent += &format!(
            "RCPT TO:<{}@{domain}> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;{}\r\n",
            "r".repeat(64),
            "o".repeat(490),
        );
    }
    sent += "DATA\r\n";
    let line = "0123456789abcdef0123456789abcd\r\n";
    let size = SPOOL_MEMORY_PER_MESSAGE_BYTES + CHUNK_LEN - SESSION_READ_BUFFER_BYTES as usize;
    sent += &line.repeat(size / line.len());
    sent.into_bytes()
}

/// Has a session over TLS in which everything of `sent` is read, and `unread`
/// is not. Gives the connection, without what the client of the test held of
/// it.
async fn fill(
    sessions: &mut JoinSet<()>,
    server: &Arc<Server>,
    sent: &[u8],
    unread: Unread,
) -> End {
    // Small, since what it holds counts too.
    let (peer, stream) = tokio::io::duplex(1 << 10);
    let stream = End::new(stream);
    let had_at_rest = stream.had_at_rest.clone();
    let peer_address = Peer::direct(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    let (goodbye, cut) = (CancellationToken::new(), CancellationToken::new());
    sessions.spawn(serve(stream, peer_address, server.clone(), goodbye, cut));

    let mut peer = End::new(peer);
    peer.write_all(b"EHLO a\r\nSTARTTLS\r\n")
        .await
        .expect("sent");
    read_until(&mut peer, "220 2.0.0 ").await;
    let connected = connect_to_go_on_with_handshakes(support::MAIL_HOST, peer).await;
    let peer = connected.expect("the handshake is made");
    leave_unread(peer, sent, "354 ", unread, &had_at_rest, sessions).await
}

/// Where a nameserver of this test answers.
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(127, 0, 53, 61);

/// Says that an address has as many names as are looked at, and nothing of
/// anything else: every lookup about a client is then under way.
fn answer_with_names_alone() {
    const PTR: u8 = 12;
    sockets::serve(NAMESERVER, |query, _| {
        let name = query[12..].iter().position(|byte| *byte == 0);
        let question = 12 + name.expect("a name") + 5;
        if query[question - 4..question] != [0, PTR, 0, 1] {
            return None;
        }
        let mut answer = query[..question].to_vec();
        answer[2] |= 0x80;
        answer[3] = 0x80;
        answer[6..12].fill(0);
        answer[7] = CLIENT_NAMES_MAX as u8;
        for number in 0..CLIENT_NAMES_MAX as u8 {
            answer.extend([0xc0, 12, 0, PTR, 0, 1, 0, 0, 0, 60, 0, 4 * 62 + 1]);
            for _ in 0..4 {
                answer.push(61);
                answer.extend([b'a' + number; 61]);
            }
            answer.push(0);
        }
        Some(answer)
    });
}

/// Has every service that needs a key in use.
struct AnyKey;

impl reputation::Key for AnyKey {
    fn expose(&self) -> &str {
        "a-key"
    }
}

/// The lists, asked through the DNS, and in use all the same.
struct InUse(Arc<Dns>);

impl Ask for InUse {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(async {})
    }

    fn test<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async { Some(TestResult::Passed) })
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
        service: &'a Service,
        key: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(self.0.reputation(service, key, question))
    }
}

/// The checks of clients over a DNS that says nothing but their names.
async fn silent_checks(scratch: &Scratch) -> ClientChecks {
    answer_with_names_alone();
    let resolv_conf = scratch.root().join("resolv.conf");
    std::fs::write(&resolv_conf, format!("nameserver {NAMESERVER}\n")).expect("written");
    let dns = Arc::new(Dns::new(tabellarius_dns::Settings {
        resolv_conf,
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| ()),
    }));
    dns.check().await;
    let reputation = Reputation::new(reputation::Settings {
        catalog: Service::CATALOG,
        asks: Arc::new(InUse(Arc::clone(&dns))),
        wanted: Box::new(|_| Wanted {
            install_type: InstallType::Personal,
            switch: Switch::Auto,
            key: Some(Arc::new(AnyKey)),
        }),
        changes: tokio::sync::watch::channel(0).1,
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        is_hosted: Box::new(|_| false),
        counted: Box::new(|_, _| ()),
    });
    let reputation = Arc::new(reputation.with_test_addresses());
    // It ends with the runtime.
    tokio::spawn(Arc::clone(&reputation).run());
    reputation.test(None).await.expect("known");
    ClientChecks::new(reputation, dns)
}

/// What one check of a client holds while all its lookups are under way, and while
/// it waits for its turns. A session has one at once, however many messages it
/// brings.
async fn measure_client_checks(scratch: &Scratch) -> [u64; 2] {
    const WARM_UP: usize = 8;
    // Within it, each question is sent a second time. What a check holds grows
    // no more then.
    const SENT_TWICE: Duration = Duration::from_millis(900);
    // One that waits for its turns sends nothing.
    const BEGUN: Duration = Duration::from_millis(300);
    let checks = silent_checks(scratch).await;
    let begin = |number: usize| {
        // Each of a network of its own. Those of IPv4 have every list, and leave
        // no turn to those of IPv6 after them.
        let network = number as u32;
        let address = match number < CLIENT_CHECKS_AT_ONCE {
            true => IpAddr::V4(Ipv4Addr::from_bits(0xc000_0202 + (network << 8))),
            false => IpAddr::V6(Ipv6Addr::from_bits(
                (0x2001_0db8 << 96) + (u128::from(network) << 80) + 1,
            )),
        };
        let check = checks.begin(&Peer::direct(address));
        check.expect("something to ask")
    };
    let mut open = Vec::with_capacity(SMTP_CONNECTIONS_MAX);
    let mut measured = [0; 2];
    // They have their turns for three seconds, past the end of this. What they
    // send a second time would count as of those that are measured.
    open.extend((0..WARM_UP).map(begin));
    tokio::time::sleep(SENT_TWICE).await;
    for (held, (upto, time)) in measured.iter_mut().zip([
        (CLIENT_CHECKS_AT_ONCE, SENT_TWICE),
        (4 * CLIENT_CHECKS_AT_ONCE, BEGUN),
    ]) {
        let before = private_memory();
        let more = open.len()..upto;
        let count = more.len() as u64;
        open.extend(more.map(begin));
        tokio::time::sleep(time).await;
        *held = private_memory().saturating_sub(before) / count;
    }
    // None has an answer that ends it.
    assert!(open.iter().all(ClientCheck::is_worth_waiting_for));
    measured
}

#[tokio::test]
async fn a_session_holds_no_more_than_what_is_reserved() {
    const SESSIONS: usize = 100;
    let scratch = Scratch::open("memory").await;
    let clock = Arc::new(SystemClock);
    let certificates = Arc::new(Certificates::default());
    let mail_host = Anybody.mail_host();
    let (issued, _) = support::certificate::issue(&mail_host);
    certificates.replace([(mail_host, issued)]);
    let server = Arc::new(Server {
        site: Arc::new(Anybody),
        delivery: Arc::new(Nowhere),
        bounces: Arc::new(support::FakeBounces::default()),
        unsubscribes: Arc::new(support::FakeUnsubscribes::default()),
        spool: scratch.store.spool().clone(),
        clock: clock.clone(),
        tls: Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            clock.clone(),
            certificates,
        )),
        guesses: Arc::new(Guesses::new(clock)),
        open: OpenSessions::default(),
    });
    let sent = longest_session();
    let mut sessions = JoinSet::new();
    let mut peers = Vec::with_capacity(2 * (WARM_UP + SESSIONS));
    // What the first ones take once and for all is not theirs.
    const WARM_UP: usize = 10;
    let mut measured = Vec::new();
    for unread in [Unread::Record, Unread::HandshakeMessage] {
        for _ in 0..WARM_UP {
            peers.push(fill(&mut sessions, &server, &sent, unread).await);
        }
        let before = private_memory();
        for _ in 0..SESSIONS {
            peers.push(fill(&mut sessions, &server, &sent, unread).await);
        }
        // They are all open still, so none has the memory of another one.
        assert_eq!(scratch.spool_files().len(), peers.len());
        assert_eq!(sessions.len(), peers.len());
        assert_eq!(scratch.store.spool().memory_in_use(), 0);
        let held = private_memory().saturating_sub(before) / SESSIONS as u64;
        println!("{unread:?}: {held} bytes for each session, {SMTP_SESSION_BYTES} reserved");
        measured.push(held);
    }
    let [with_record, with_message] = measured[..] else {
        panic!("{measured:?}");
    };
    // The envelope with the accounts, and the cut record.
    let accounts = SMTP_RECIPIENTS_MAX * ALIAS_TARGETS_MAX * size_of::<AccountId>();
    assert!(
        with_record > (60_000 + accounts + TLS_RECORD_BYTES) as u64,
        "nothing was measured"
    );
    assert!(with_message > with_record, "the fullest is another one");
    let [under_way, waiting] = measure_client_checks(&scratch).await;
    println!("a client check: {under_way} bytes, {CLIENT_CHECK_BYTES} reserved");
    println!("one that waits for its turns: {waiting} bytes, in what the session has");
    assert!(under_way > 16 * waiting, "nothing was measured");
    assert!(under_way <= CLIENT_CHECK_BYTES, "{under_way}");
    let with_check = with_message + waiting;
    assert!(with_check <= SMTP_SESSION_BYTES, "{with_check}");
    sessions.shutdown().await;
}

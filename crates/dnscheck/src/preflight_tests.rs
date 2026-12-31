//! The checks of a host over answers made up here, and mail servers of the
//! tests on the loopback interface.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_dns::{
    Absence, Answer, Blocklist, BlocklistAnswer, Found, RData, RecordType, Unusable, Validation,
    rdata,
};
use tabellarius_types::egress::reputation::Reading;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{PREFLIGHT_DEADLINE, PREFLIGHT_PTR_NAMES_MAX};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::{Instant, sleep};

use crate::Answering;
use crate::outbound::CheckName;
use crate::preflight::{
    Eventually, Family, Host, NamedBlocklist, Network, PROVIDERS, Report, Resolver, Sender,
    Sources, Subject, Verdict, run_on,
};

pub(crate) const MAIL_HOST: &str = "mail.example.com";
const PUBLIC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 25);
const REVERSE: &str = "25.2.0.192.in-addr.arpa";
const LIST: &str = "bl.example.org";
pub(crate) const PUBLIC_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x25);
pub(crate) const REVERSE_IPV6: &str =
    "5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";

/// The answers of the DNS. A question without one is about an absent name.
#[derive(Clone)]
pub(crate) struct Zone {
    validation: Validation,
    answers: Vec<(String, RecordType, Answer)>,
    pub(crate) asked: Arc<Mutex<Vec<String>>>,
    /// How long each lookup takes.
    pub(crate) delay: Duration,
}

impl Zone {
    /// Nothing but what the reverse DNS of [`PUBLIC`] needs.
    pub(crate) fn right() -> Self {
        Self {
            validation: Validation::Available,
            answers: Vec::new(),
            asked: Arc::default(),
            delay: Duration::ZERO,
        }
        .with(REVERSE, RecordType::PTR, ptr(&[MAIL_HOST]))
        .with(MAIL_HOST, RecordType::A, a(PUBLIC))
    }

    pub(crate) fn with(mut self, name: &str, record_type: RecordType, answer: Answer) -> Self {
        self.answers
            .retain(|(of, of_type, _)| of != name || *of_type != record_type);
        self.answers.push((name.to_owned(), record_type, answer));
        self
    }

    /// The provider at `place` has its mail server at `address`.
    fn with_provider(self, place: usize, address: Ipv4Addr) -> Self {
        let exchanger = format!("mx{place}.example.net");
        self.with(PROVIDERS[place], RecordType::MX, mx(&exchanger))
            .with(&format!("{exchanger}."), RecordType::A, a(address))
    }

    fn answer(&self, name: &str, record_type: RecordType) -> Answer {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
        self.answers
            .iter()
            .find(|(of, of_type, _)| of == name && *of_type == record_type)
            .map_or_else(absent, |(_, _, answer)| answer.clone())
    }
}

impl Resolver for Zone {
    fn validation(&self) -> Eventually<'_, Validation> {
        Box::pin(async { self.validation.clone() })
    }

    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        let answer = self.answer(name, record_type);
        Box::pin(async move {
            sleep(self.delay).await;
            answer
        })
    }

    fn blocklist<'a>(
        &'a self,
        list: Blocklist<'a>,
        entry: &'a str,
    ) -> Eventually<'a, BlocklistAnswer> {
        let answer = self.answer(&format!("{entry}.{}", list.zone), RecordType::A);
        let codes: Vec<Ipv4Addr> = match &answer {
            Answer::Insecure(Found::Records(records)) => records
                .iter()
                .filter_map(|record| match record {
                    RData::A(rdata::A(code)) => Some(*code),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let unknown = codes
            .iter()
            .find(|code| list.codes.read(**code) == Reading::Undocumented);
        let answer = match (answer, unknown) {
            (Answer::Insecure(Found::Absent(_)), _) => BlocklistAnswer::NotListed,
            (Answer::Insecure(_), Some(code)) => {
                BlocklistAnswer::Unavailable(Unusable::Undocumented(vec![*code]))
            }
            (Answer::Insecure(_), None) => BlocklistAnswer::Listed(codes),
            _ => BlocklistAnswer::Unavailable(Unusable::NoAnswer),
        };
        Box::pin(async move {
            sleep(self.delay).await;
            answer
        })
    }
}

impl crate::Lookup for Zone {
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        Resolver::lookup(self, name, record_type)
    }
}

pub(crate) fn absent() -> Answer {
    Answer::Insecure(Found::Absent(Absence::Name))
}

pub(crate) fn unavailable() -> Answer {
    Answer::Unavailable {
        reason: "no answer in time".to_owned(),
    }
}

fn a(address: Ipv4Addr) -> Answer {
    Answer::Insecure(Found::Records(vec![RData::A(rdata::A(address))]))
}

pub(crate) fn aaaa(address: Ipv6Addr) -> Answer {
    Answer::Insecure(Found::Records(vec![RData::AAAA(rdata::AAAA(address))]))
}

pub(crate) fn ptr(names: &[&str]) -> Answer {
    let records = names
        .iter()
        .map(|name| RData::PTR(rdata::PTR(format!("{name}.").parse().expect("a name"))))
        .collect();
    Answer::Insecure(Found::Records(records))
}

fn mx(exchanger: &str) -> Answer {
    exchangers(&[(10, exchanger)])
}

fn exchangers(records: &[(u16, &str)]) -> Answer {
    let records = records.iter().map(|&(preference, exchanger)| {
        let exchanger = format!("{exchanger}.").parse().expect("a name");
        RData::MX(rdata::MX::new(preference, exchanger))
    });
    Answer::Insecure(Found::Records(records.collect()))
}

fn host() -> Host {
    Host {
        mail_host: DomainName::parse(MAIL_HOST).expect("a name"),
        addresses: vec![PUBLIC.into()],
        sources: Sources::default(),
        blocklists: Vec::new(),
        clock_is_synchronized: Ok(true),
    }
}

/// A network with a route over IPv4 alone, whose mail servers listen on
/// `smtp_port`.
fn ipv4_alone(smtp_port: u16) -> Network {
    Network {
        smtp_port,
        source_towards: |address| (Family::of(address) == Family::Ipv4).then_some(PUBLIC.into()),
    }
}

async fn checked(zone: Zone, host: Host, network: Network) -> Report {
    run_on(Arc::new(zone), host, network).await
}

/// The time of the runtime, which a paused clock moves.
fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

#[track_caller]
fn verdict(report: &Report, subject: &Subject) -> Verdict {
    let mut of_subject = report
        .checks
        .iter()
        .filter(|check| check.subject == *subject);
    let check = of_subject
        .next()
        .unwrap_or_else(|| panic!("no check of {subject}: {report:#?}"));
    assert!(of_subject.next().is_none(), "{subject} twice: {report:#?}");
    check.verdict.clone()
}

fn failure(verdict: Verdict) -> (String, String) {
    match verdict {
        Verdict::Failed { found, fix } => (found, fix),
        other => panic!("no failure: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Port 25

/// What a mail server of the tests does with a connection.
#[derive(Clone, Copy)]
enum Greets {
    With(&'static str),
    /// Greets, and stays when it is told goodbye.
    AndStays,
    /// Closes the connection at once.
    Never,
    /// Holds the connection without a word.
    Silently,
    /// Lines without an end.
    Endlessly,
}

const HELLO: &str = "220 mx.example.net ESMTP\r\n";

/// Mail servers of the first providers, on one port, with everything each
/// received.
struct Servers {
    port: u16,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn server_address(place: usize) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 25, u8::try_from(place + 1).expect("few"))
}

/// Listeners at the first `count` addresses, on one port. A port that is free at
/// the first may be that of another test at the next ones: another is then taken.
async fn on_one_port(count: usize) -> (u16, Vec<TcpListener>) {
    'ports: loop {
        let mut port = 0;
        let mut listeners = Vec::new();
        for place in 0..count {
            let address = SocketAddr::new(server_address(place).into(), port);
            let listener = match TcpListener::bind(address).await {
                Err(error) if port != 0 && error.kind() == ErrorKind::AddrInUse => continue 'ports,
                bound => bound.expect("bound"),
            };
            port = listener.local_addr().expect("bound").port();
            listeners.push(listener);
        }
        return (port, listeners);
    }
}

async fn serve(greetings: &[Greets]) -> Servers {
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (port, listeners) = on_one_port(greetings.len()).await;
    for (listener, &greets) in listeners.into_iter().zip(greetings) {
        let received = Arc::clone(&received);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accepted");
            match greets {
                Greets::With(greeting) => {
                    stream.write_all(greeting.as_bytes()).await.expect("sent");
                }
                Greets::AndStays => {
                    stream.write_all(HELLO.as_bytes()).await.expect("sent");
                    let mut quit = [0; 6];
                    stream.read_exact(&mut quit).await.expect("read");
                    return std::future::pending().await;
                }
                Greets::Never => return,
                Greets::Silently => std::future::pending().await,
                Greets::Endlessly => {
                    while stream.write_all(b"220-more\r\n").await.is_ok() {}
                    return;
                }
            }
            let mut commands = Vec::new();
            stream.read_to_end(&mut commands).await.expect("read");
            received
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(commands);
        });
    }
    Servers { port, received }
}

/// The verdict on IPv4 with a mail server per one of `greetings`; the DNS
/// does not answer about the other providers.
async fn port_25(greetings: &[Greets]) -> (Verdict, Vec<Vec<u8>>) {
    let servers = serve(greetings).await;
    let mut zone = Zone::right();
    for (place, provider) in PROVIDERS.iter().enumerate() {
        zone = if place < greetings.len() {
            zone.with_provider(place, server_address(place))
        } else {
            zone.with(provider, RecordType::MX, unavailable())
        };
    }
    let report = checked(zone, host(), ipv4_alone(servers.port)).await;
    let received = servers
        .received
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let ipv6 = verdict(&report, &Subject::OutboundPort25(Family::Ipv6));
    assert!(
        matches!(ipv6, Verdict::NotRun { fix: None, .. }),
        "{ipv6:?}"
    );
    (
        verdict(&report, &Subject::OutboundPort25(Family::Ipv4)),
        received,
    )
}

#[tokio::test]
async fn port_25_passes_when_every_provider_greets_and_hears_quit_alone() {
    let several_lines = "220-mx.example.net\r\n220-be patient\r\n220 ready\r\n";
    let greetings: Vec<Greets> = PROVIDERS
        .iter()
        .enumerate()
        .map(|(place, _)| Greets::With(if place == 0 { several_lines } else { HELLO }))
        .collect();
    let (verdict, received) = port_25(&greetings).await;
    assert!(matches!(verdict, Verdict::Passed { .. }), "{verdict:?}");
    assert_eq!(received, vec![b"QUIT\r\n".to_vec(); PROVIDERS.len()]);
}

/// What to do about a provider that turned the address away, and about one
/// that may greet another time.
const TURNED_AWAY: &str = "reverse DNS and the blocklists";
const LATER: &str = "run the checks again later";

#[tokio::test]
async fn a_provider_that_does_not_greet_is_a_warning_beside_one_that_does() {
    for (greets, expected, advised, not_advised) in [
        (
            Greets::With("421 later\r\n"),
            "answered 421",
            LATER,
            TURNED_AWAY,
        ),
        (
            Greets::With("554 5.7.1 go away\r\n"),
            "answered 554",
            TURNED_AWAY,
            LATER,
        ),
        (
            Greets::With("HTTP/1.1 400\r\n"),
            "not a mail server",
            LATER,
            TURNED_AWAY,
        ),
        (
            Greets::With("2x0 odd\r\n"),
            "not a mail server",
            LATER,
            TURNED_AWAY,
        ),
        (
            Greets::Never,
            "closed without a greeting",
            LATER,
            TURNED_AWAY,
        ),
        (
            Greets::Endlessly,
            "greeting without an end",
            LATER,
            TURNED_AWAY,
        ),
    ] {
        let mut greetings = vec![Greets::With(HELLO); PROVIDERS.len()];
        greetings[1] = greets;
        let (verdict, _) = port_25(&greetings).await;
        let Verdict::Warning { found, advice } = verdict else {
            panic!("{expected}: {verdict:?}")
        };
        assert!(found.contains(expected), "{expected}: {found}");
        assert!(found.contains(PROVIDERS[1]), "{found}");
        assert!(advice.contains(advised), "{expected}: {advice}");
        assert!(!advice.contains(not_advised), "{expected}: {advice}");
    }
}

/// The routes of [`ipv4_alone`], but none to the second mail server.
fn without_a_route_to_the_second(smtp_port: u16) -> Network {
    Network {
        smtp_port,
        source_towards: |address| {
            (Family::of(address) == Family::Ipv4 && address != IpAddr::from(server_address(1)))
                .then_some(PUBLIC.into())
        },
    }
}

#[tokio::test]
async fn a_provider_that_cannot_be_tried_is_named_beside_one_that_greets() {
    let provider = PROVIDERS[1];
    let exchanger = "mx1.example.net.";
    // Its exchanger was that of `with_provider` before.
    let changed: [(&str, RecordType, Answer, &str); 5] = [
        (provider, RecordType::MX, unavailable(), "no answer in time"),
        (exchanger, RecordType::A, unavailable(), "no answer in time"),
        // A null MX (RFC 7505), an address in the place of a name, a name
        // that does not exist.
        (provider, RecordType::MX, mx(""), "no mail exchanger"),
        (
            provider,
            RecordType::MX,
            mx("192.0.2.1"),
            "192.0.2.1 has no IPv4 address",
        ),
        (
            provider,
            RecordType::MX,
            mx("absent.example.net"),
            "absent.example.net has no IPv4 address",
        ),
    ];
    let cases = changed
        .into_iter()
        .map(|(name, record_type, answer, expected)| {
            let change = move |zone: Zone| zone.with(name, record_type, answer.clone());
            (Some(change), expected)
        })
        .chain([(None, "no route to it")]);
    for (change, expected) in cases {
        let servers = serve(&[Greets::With(HELLO); 4]).await;
        let mut zone = Zone::right();
        for (place, _) in PROVIDERS.iter().enumerate() {
            zone = zone.with_provider(place, server_address(place));
        }
        let network = match change {
            Some(change) => {
                zone = change(zone);
                ipv4_alone(servers.port)
            }
            None => without_a_route_to_the_second(servers.port),
        };
        let report = checked(zone, host(), network).await;
        let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
        let Verdict::Warning { found, .. } = ipv4 else {
            panic!("{expected}: {ipv4:?}")
        };
        assert!(found.contains(&format!("{provider}: ")), "{found}");
        assert!(found.contains(expected), "{expected}: {found}");
    }
}

/// A DNS that makes up what it says of the providers leaves nothing to
/// connect to, which says nothing of the port.
#[tokio::test]
async fn port_25_is_not_run_when_no_provider_has_a_mail_exchanger() {
    let mut zone = Zone::right();
    for provider in PROVIDERS {
        zone = zone.with(provider, RecordType::MX, mx(""));
    }
    let report = checked(zone, host(), ipv4_alone(25)).await;
    let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
    let Verdict::NotRun { reason, fix } = ipv4 else {
        panic!("{ipv4:?}")
    };
    for provider in PROVIDERS {
        assert!(reason.contains(provider), "{reason}");
    }
    assert!(fix.expect("one").contains("resolv.conf"));
    assert!(!report.passed());
}

#[tokio::test]
async fn the_mail_exchanger_with_the_lowest_preference_is_tried() {
    let servers = serve(&[Greets::With(HELLO)]).await;
    let both = exchangers(&[(20, "backup.example.net"), (5, "mx0.example.net")]);
    let zone =
        Zone::right()
            .with_provider(0, server_address(0))
            .with(PROVIDERS[0], RecordType::MX, both);
    let report = checked(zone, host(), ipv4_alone(servers.port)).await;
    let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
    let Verdict::Warning { found, .. } = ipv4 else {
        panic!("{ipv4:?}")
    };
    assert!(found.starts_with(&format!("{} greeted", PROVIDERS[0])));
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_stays_after_goodbye_has_greeted() {
    let (verdict, _) = port_25(&[Greets::AndStays; 4]).await;
    assert!(matches!(verdict, Verdict::Passed { .. }), "{verdict:?}");
}

/// The paused clock goes to the deadline as soon as every task waits.
#[tokio::test(start_paused = true)]
async fn a_provider_that_says_nothing_is_left_at_the_deadline() {
    let (verdict, received) = port_25(&[Greets::Silently]).await;
    let (found, _) = failure(verdict);
    assert!(found.contains("no greeting in time"), "{found}");
    assert_eq!(received, Vec::<Vec<u8>>::new());
}

/// As behind a firewall that drops: the queue of the listener is full, so
/// the kernel answers no new connection.
#[tokio::test(start_paused = true)]
async fn a_connection_that_never_opens_is_left_at_the_deadline() {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .bind(SocketAddr::new(server_address(0).into(), 0))
        .expect("bound");
    let address = socket.local_addr().expect("bound");
    let _listener = socket.listen(0).expect("listens");
    let mut waiting = Vec::new();
    for _ in 0..3 {
        waiting.push(tokio::spawn(async move {
            let socket = TcpSocket::new_v4().expect("a socket");
            let stream = socket.connect(address).await;
            std::future::pending::<()>().await;
            drop(stream);
        }));
    }
    tokio::task::yield_now().await;
    let zone = Zone::right().with_provider(0, server_address(0));
    let report = checked(zone, host(), ipv4_alone(address.port())).await;
    let (found, fix) = failure(verdict(&report, &Subject::OutboundPort25(Family::Ipv4)));
    assert!(found.contains("no connection in time"), "{found}");
    assert!(fix.contains("ask the hosting provider to open"), "{fix}");
}

#[tokio::test]
async fn port_25_fails_when_none_greets_and_says_what_to_ask() {
    // A listener that is gone leaves a port that refuses.
    let closed = {
        let listener = std::net::TcpListener::bind((server_address(0), 0)).expect("bound");
        listener.local_addr().expect("bound").port()
    };
    let zone = Zone::right().with_provider(0, server_address(0));
    let report = checked(zone, host(), ipv4_alone(closed)).await;
    let (found, fix) = failure(verdict(&report, &Subject::OutboundPort25(Family::Ipv4)));
    assert!(found.contains("refused"), "{found}");
    assert!(fix.contains("ask the hosting provider to open"), "{fix}");
    assert!(!report.passed());

    // Turned away by all, the port is not what is wrong.
    let (verdict, _) = port_25(&[Greets::With("554 no\r\n")]).await;
    let (_, fix) = failure(verdict);
    assert!(fix.contains("the port is open"), "{fix}");
    assert!(fix.contains(TURNED_AWAY), "{fix}");
    // Put off, it may do another time.
    let (verdict, _) = port_25(&[Greets::With("421 busy\r\n")]).await;
    let (_, fix) = failure(verdict);
    assert!(fix.contains("the port is open"), "{fix}");
    assert!(fix.contains(LATER), "{fix}");
}

#[tokio::test]
async fn port_25_passes_over_ipv6_alone() {
    let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .expect("bound");
    let smtp_port = listener.local_addr().expect("bound").port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accepted");
            stream.write_all(HELLO.as_bytes()).await.expect("sent");
        }
    });
    let mut zone = Zone::right();
    for provider in PROVIDERS {
        zone = zone
            .with(provider, RecordType::MX, mx("mx.example.net"))
            .with(
                "mx.example.net.",
                RecordType::AAAA,
                aaaa(Ipv6Addr::LOCALHOST),
            );
    }
    let ipv6_alone = Network {
        smtp_port,
        source_towards: |address| {
            (Family::of(address) == Family::Ipv6).then_some(PUBLIC_IPV6.into())
        },
    };
    let report = checked(zone, host(), ipv6_alone).await;
    let ipv6 = verdict(&report, &Subject::OutboundPort25(Family::Ipv6));
    assert!(matches!(ipv6, Verdict::Passed { .. }), "{ipv6:?}");
    let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
    assert!(
        matches!(ipv4, Verdict::NotRun { fix: None, .. }),
        "{ipv4:?}"
    );
}

/// The large providers do not all take mail over IPv6.
#[tokio::test]
async fn a_provider_without_an_ipv6_address_is_not_missed_over_ipv6() {
    let mut zone = Zone::right();
    for (place, _) in PROVIDERS.iter().enumerate() {
        zone = zone.with_provider(place, server_address(place));
    }
    let both = Network {
        smtp_port: 25,
        source_towards: |address| match Family::of(address) {
            Family::Ipv4 => None,
            Family::Ipv6 => Some(PUBLIC_IPV6.into()),
        },
    };
    let report = checked(zone, host(), both).await;
    let ipv6 = verdict(&report, &Subject::OutboundPort25(Family::Ipv6));
    let Verdict::NotRun { reason, .. } = ipv6 else {
        panic!("{ipv6:?}")
    };
    assert!(reason.contains("no provider asked has an IPv6"), "{reason}");
}

/// A nameserver that drops every question about IPv6 is no fault of a host
/// that has none.
#[tokio::test]
async fn the_dns_is_not_asked_for_a_family_without_a_route() {
    let mut zone = Zone::right();
    for (place, _) in PROVIDERS.iter().enumerate() {
        zone = zone.with_provider(place, server_address(place)).with(
            &format!("mx{place}.example.net."),
            RecordType::AAAA,
            unavailable(),
        );
    }
    let servers = serve(&[Greets::With(HELLO); 4]).await;
    let report = checked(zone, host(), ipv4_alone(servers.port)).await;
    let ipv6 = verdict(&report, &Subject::OutboundPort25(Family::Ipv6));
    let Verdict::NotRun { reason, fix: None } = ipv6 else {
        panic!("{ipv6:?}")
    };
    assert!(reason.contains("no route over IPv6"), "{reason}");
    assert!(report.passed(), "{report:#?}");
}

/// The port was not tried, so nobody is asked to open it.
#[tokio::test]
async fn routes_that_lead_to_no_provider_are_no_blocked_port() {
    let mut zone = Zone::right();
    for (place, _) in PROVIDERS.iter().enumerate() {
        zone = zone.with_provider(place, server_address(place));
    }
    let elsewhere = Network {
        smtp_port: 25,
        source_towards: |address| (address == Family::Ipv4.anywhere()).then_some(PUBLIC.into()),
    };
    let report = checked(zone, host(), elsewhere).await;
    let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
    let Verdict::NotRun { reason, .. } = ipv4 else {
        panic!("{ipv4:?}")
    };
    assert!(reason.contains("no route over IPv4"), "{reason}");
}

/// Hosts drop the documentation ranges, and more.
#[test]
fn the_routes_are_read_towards_the_internet() {
    for family in Family::ALL {
        let address = family.anywhere();
        assert_eq!(Family::of(address), family);
        assert_eq!(tabellarius_types::reach::unreachable(address), None);
        let documentation = match address {
            IpAddr::V4(address) => address.is_documentation(),
            IpAddr::V6(address) => address.segments()[..2] == [0x2001, 0xdb8],
        };
        assert!(!documentation, "{address}");
    }
}

#[tokio::test]
async fn port_25_is_not_run_without_a_route_or_an_answer_of_the_dns() {
    let ipv4 = Subject::OutboundPort25(Family::Ipv4);
    let mut zone = Zone::right();
    for (place, _) in PROVIDERS.iter().enumerate() {
        zone = zone.with_provider(place, server_address(place));
    }
    let without_route = Network {
        smtp_port: 25,
        source_towards: |_| None,
    };
    let report = checked(zone, host(), without_route).await;
    let Verdict::NotRun { reason, fix } = verdict(&report, &ipv4) else {
        panic!("{report:#?}")
    };
    assert!(reason.contains("no route over IPv4"), "{reason}");
    assert!(fix.expect("one").contains("route to the internet"));
    assert!(!report.passed(), "a host without any network is not fit");

    let mut zone = Zone::right();
    for provider in PROVIDERS {
        zone = zone.with(provider, RecordType::MX, unavailable());
    }
    let report = checked(zone, host(), ipv4_alone(25)).await;
    let Verdict::NotRun { reason, fix } = verdict(&report, &ipv4) else {
        panic!("{report:#?}")
    };
    assert!(reason.contains("the DNS did not answer"), "{reason}");
    assert!(fix.is_some());
    assert!(!report.passed());
}

// ---------------------------------------------------------------------------
// Reverse DNS

async fn reverse(zone: Zone) -> Verdict {
    let report = checked(zone, host(), ipv4_alone(25)).await;
    verdict(
        &report,
        &Subject::ReverseDns(Sender::Address(PUBLIC.into())),
    )
}

#[tokio::test]
async fn the_reverse_dns_passes_when_the_name_is_the_mail_host_and_leads_back() {
    let found = reverse(Zone::right()).await;
    assert!(matches!(found, Verdict::Passed { .. }), "{found:?}");

    // One of several is enough, and it is looked for among all of them.
    let mut several = many_names();
    several.push("MAIL.example.com".to_owned());
    let several: Vec<&str> = several.iter().map(String::as_str).collect();
    let found = reverse(Zone::right().with(REVERSE, RecordType::PTR, ptr(&several))).await;
    assert!(matches!(found, Verdict::Passed { .. }), "{found:?}");
}

/// As many names as are followed, which lead nowhere.
fn many_names() -> Vec<String> {
    (0..PREFLIGHT_PTR_NAMES_MAX)
        .map(|index| format!("host{index}.example.net"))
        .collect()
}

#[tokio::test]
async fn a_name_other_than_the_mail_host_is_a_warning() {
    let zone = Zone::right()
        .with(REVERSE, RecordType::PTR, ptr(&["host25.example.net"]))
        .with("host25.example.net", RecordType::A, a(PUBLIC));
    let Verdict::Warning { found, advice } = reverse(zone).await else {
        panic!("no warning")
    };
    assert!(found.contains("host25.example.net"), "{found}");
    assert!(advice.contains(MAIL_HOST), "{advice}");
}

#[tokio::test]
async fn an_address_without_a_name_that_leads_back_fails() {
    let elsewhere = a(Ipv4Addr::new(192, 0, 2, 99));
    let mut past_the_last = many_names();
    past_the_last.push("last.example.net".to_owned());
    let past_the_last: Vec<&str> = past_the_last.iter().map(String::as_str).collect();
    for (zone, expected) in [
        (
            Zone::right().with(REVERSE, RecordType::PTR, absent()),
            "no PTR record",
        ),
        (
            Zone::right().with(MAIL_HOST, RecordType::A, elsewhere),
            "does not lead back",
        ),
        (
            Zone::right().with(MAIL_HOST, RecordType::A, absent()),
            "does not lead back",
        ),
        (
            Zone::right()
                .with(REVERSE, RecordType::PTR, ptr(&past_the_last))
                .with("last.example.net", RecordType::A, a(PUBLIC)),
            "does not lead back",
        ),
        (
            Zone::right().with(REVERSE, RecordType::PTR, ptr(&["a_b.example.com"])),
            "a_b.example.com is no host name",
        ),
    ] {
        let (found, fix) = failure(reverse(zone).await);
        assert!(found.contains(expected), "{expected}: {found}");
        assert!(fix.contains("ask the hosting provider"), "{fix}");
        assert!(fix.contains(&PUBLIC.to_string()), "{fix}");
    }
    let (found, _) =
        failure(reverse(Zone::right().with(REVERSE, RecordType::PTR, Answer::Bogus)).await);
    assert!(found.contains("bogus"), "{found}");

    // The nameservers answer: the zone of the name is what is wrong.
    let forward = Zone::right().with(MAIL_HOST, RecordType::A, Answer::Bogus);
    let (found, fix) = failure(reverse(forward).await);
    assert!(found.contains("bogus"), "{found}");
    assert!(
        fix.contains(&format!("signatures of the zone of {MAIL_HOST}")),
        "{fix}"
    );
    assert!(!fix.contains("resolv.conf"), "{fix}");
    let of_the_provider = Zone::right()
        .with(REVERSE, RecordType::PTR, ptr(&["host25.example.net"]))
        .with("host25.example.net", RecordType::A, Answer::Bogus);
    let (_, fix) = failure(reverse(of_the_provider).await);
    assert!(fix.contains("ask the hosting provider"), "{fix}");
    assert!(fix.contains("host25.example.net is broken"), "{fix}");
}

#[tokio::test]
async fn a_dns_that_does_not_answer_leaves_the_reverse_dns_open() {
    for zone in [
        Zone::right().with(REVERSE, RecordType::PTR, unavailable()),
        Zone::right().with(MAIL_HOST, RecordType::A, unavailable()),
    ] {
        let found = reverse(zone).await;
        assert!(
            matches!(found, Verdict::NotRun { fix: Some(_), .. }),
            "{found:?}"
        );
    }
}

#[tokio::test]
async fn an_ipv6_address_is_looked_up_nibble_by_nibble_and_back() {
    let zone = Zone::right()
        .with(REVERSE_IPV6, RecordType::PTR, ptr(&[MAIL_HOST]))
        .with(MAIL_HOST, RecordType::AAAA, aaaa(PUBLIC_IPV6));
    let host = Host {
        addresses: vec![PUBLIC_IPV6.into()],
        ..host()
    };
    let subject = Subject::ReverseDns(Sender::Address(PUBLIC_IPV6.into()));
    let report = checked(zone.clone(), host.clone(), ipv4_alone(25)).await;
    let found = verdict(&report, &subject);
    assert!(matches!(found, Verdict::Passed { .. }), "{found:?}");

    let without = zone.with(MAIL_HOST, RecordType::AAAA, absent());
    let report = checked(without, host, ipv4_alone(25)).await;
    let (_, fix) = failure(verdict(&report, &subject));
    assert!(fix.contains("AAAA 2001:db8::25"), "{fix}");
}

#[tokio::test]
async fn a_host_behind_address_translation_is_asked_for_its_public_address() {
    let private = Network {
        smtp_port: 25,
        source_towards: |address| {
            (Family::of(address) == Family::Ipv4).then_some(Ipv4Addr::new(10, 0, 0, 10).into())
        },
    };
    let unnamed = Host {
        addresses: Vec::new(),
        ..host()
    };
    let report = checked(Zone::right(), unnamed, private).await;
    let subject = Subject::ReverseDns(Sender::Unknown(Family::Ipv4));
    let Verdict::NotRun { reason, fix } = verdict(&report, &subject) else {
        panic!("{report:#?}")
    };
    assert!(reason.contains("10.0.0.10, which is private"), "{reason}");
    assert!(fix.expect("one").contains("public address"));
    assert!(!report.passed());

    // Named, it is checked; the family without a route is said to be one.
    let report = checked(Zone::right(), host(), private).await;
    let named = Subject::ReverseDns(Sender::Address(PUBLIC.into()));
    assert!(matches!(verdict(&report, &named), Verdict::Passed { .. }));
    let ipv6 = verdict(&report, &Subject::ReverseDns(Sender::Unknown(Family::Ipv6)));
    let Verdict::NotRun { reason, fix: None } = ipv6 else {
        panic!("{ipv6:?}")
    };
    assert!(reason.contains("no route over IPv6"), "{reason}");
}

/// Mail leaves from the one that is set and from no other.
#[tokio::test]
async fn an_address_that_is_set_is_checked_in_the_place_of_that_of_the_route() {
    let set = Ipv4Addr::new(192, 0, 2, 26);
    let host = Host {
        addresses: Vec::new(),
        sources: Sources {
            ipv4: Some(set),
            ipv6: Some(PUBLIC_IPV6),
        },
        ..host()
    };
    let report = checked(Zone::right(), host.clone(), ipv4_alone(25)).await;
    for address in [IpAddr::from(set), PUBLIC_IPV6.into()] {
        let subject = Subject::ReverseDns(Sender::Address(address));
        failure(verdict(&report, &subject));
    }
    let of_the_route = Subject::ReverseDns(Sender::Address(PUBLIC.into()));
    let mut checks = report.checks.iter();
    assert!(checks.all(|check| check.subject != of_the_route));

    // A private one has a public one, which has to be named.
    let private = Host {
        addresses: vec![PUBLIC.into()],
        sources: Sources {
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 10)),
            ipv6: None,
        },
        ..host
    };
    let report = checked(Zone::right(), private, ipv4_alone(25)).await;
    let passed = verdict(&report, &of_the_route);
    assert!(matches!(passed, Verdict::Passed { .. }), "{passed:?}");
}

/// The server refuses a report that lacks one.
#[tokio::test]
async fn a_report_has_a_finding_under_each_name_whatever_the_host() {
    let none = Network {
        smtp_port: 25,
        source_towards: |_| None,
    };
    let list: NamedBlocklist = LIST.parse().expect("a list");
    for network in [none, ipv4_alone(25)] {
        for addresses in [vec![], vec![PUBLIC.into(), PUBLIC_IPV6.into()]] {
            for blocklists in [vec![], vec![list.clone()]] {
                let host = Host {
                    addresses: addresses.clone(),
                    blocklists,
                    ..host()
                };
                let findings = checked(Zone::right(), host, network).await.findings();
                let names: Vec<CheckName> = findings.iter().map(|(name, _)| *name).collect();
                assert_eq!(names, CheckName::ALL);
            }
        }
    }
}

/// The network of the host may let one of its addresses out and not another.
#[tokio::test]
async fn port_25_is_tried_from_the_address_that_is_set() {
    let set = Ipv4Addr::new(127, 0, 26, 1);
    let listener = TcpListener::bind((server_address(0), 0))
        .await
        .expect("bound");
    let port = listener.local_addr().expect("bound").port();
    let seen = tokio::spawn(async move {
        let (mut stream, from) = listener.accept().await.expect("accepted");
        stream.write_all(HELLO.as_bytes()).await.expect("sent");
        from.ip()
    });
    let zone = Zone::right().with_provider(0, server_address(0));
    let from = |ipv4| Host {
        sources: Sources {
            ipv4: Some(ipv4),
            ipv6: None,
        },
        ..host()
    };
    let port_25 = Subject::OutboundPort25(Family::Ipv4);
    let report = checked(zone.clone(), from(set), ipv4_alone(port)).await;
    let tried = verdict(&report, &port_25);
    assert!(matches!(tried, Verdict::Warning { .. }), "{tried:?}");
    assert_eq!(seen.await.expect("seen"), IpAddr::from(set));

    // Not one of this host.
    let report = checked(zone, from(PUBLIC), ipv4_alone(port)).await;
    let (found, fix) = failure(verdict(&report, &port_25));
    assert!(found.contains("cannot send from 192.0.2.25"), "{found}");
    assert!(fix.contains(Sources::setting(Family::Ipv4)), "{fix}");
    assert!(!fix.contains("provider"), "{fix}");
}

/// Naming the address that is in order does not hide the one mail leaves
/// from.
#[tokio::test]
async fn the_address_of_the_default_route_is_checked_beside_those_named() {
    let other = Ipv4Addr::new(192, 0, 2, 26);
    let host = Host {
        addresses: vec![other.into(), other.into()],
        ..host()
    };
    let report = checked(Zone::right(), host, ipv4_alone(25)).await;
    let of = |address: Ipv4Addr| Subject::ReverseDns(Sender::Address(address.into()));
    assert!(matches!(
        verdict(&report, &of(PUBLIC)),
        Verdict::Passed { .. }
    ));
    failure(verdict(&report, &of(other)));
}

#[tokio::test]
async fn the_address_of_the_default_route_is_checked_when_none_is_named() {
    let unnamed = Host {
        addresses: Vec::new(),
        ..host()
    };
    let report = checked(Zone::right(), unnamed, ipv4_alone(25)).await;
    let subject = Subject::ReverseDns(Sender::Address(PUBLIC.into()));
    assert!(matches!(verdict(&report, &subject), Verdict::Passed { .. }));
}

// ---------------------------------------------------------------------------
// Clock, DNSSEC, blocklists

#[tokio::test]
async fn the_clock_fails_when_nothing_keeps_it_and_never_passes_unknown() {
    let with_clock = async |clock_is_synchronized| {
        let host = Host {
            clock_is_synchronized,
            ..host()
        };
        let report = checked(Zone::right(), host, ipv4_alone(25)).await;
        verdict(&report, &Subject::Clock)
    };
    assert!(matches!(with_clock(Ok(true)).await, Verdict::Passed { .. }));
    let (_, fix) = failure(with_clock(Ok(false)).await);
    assert!(fix.contains("time service"), "{fix}");
    let unknown = with_clock(Err("not permitted".to_owned())).await;
    assert!(
        matches!(unknown, Verdict::NotRun { fix: Some(_), .. }),
        "{unknown:?}"
    );
}

#[tokio::test]
async fn dnssec_is_what_the_self_check_of_the_resolver_found() {
    let report = checked(Zone::right(), host(), ipv4_alone(25)).await;
    assert!(matches!(
        verdict(&report, &Subject::Dnssec),
        Verdict::Passed { .. }
    ));
    let zone = Zone {
        validation: Validation::Unavailable {
            reason: "no signature".to_owned(),
        },
        ..Zone::right()
    };
    let report = checked(zone, host(), ipv4_alone(25)).await;
    let (found, fix) = failure(verdict(&report, &Subject::Dnssec));
    assert_eq!(found, "no signature");
    assert!(fix.contains("resolv.conf"), "{fix}");
}

async fn blocklist(zone: Zone) -> (Verdict, Report) {
    blocklist_about(LIST, PUBLIC.into(), zone).await
}

async fn blocklist_about(list: &str, address: IpAddr, zone: Zone) -> (Verdict, Report) {
    let host = Host {
        addresses: vec![address],
        blocklists: vec![list.parse().expect("a list")],
        ..host()
    };
    let report = checked(zone, host, ipv4_alone(25)).await;
    let zone = DomainName::parse(LIST).expect("a name");
    let subject = Subject::Blocklist(Some((zone, Sender::Address(address))));
    (verdict(&report, &subject), report)
}

#[tokio::test]
async fn a_blocklist_is_believed_when_it_lists_its_test_entry() {
    let test_entry = format!("2.0.0.127.{LIST}");
    let entry = format!("25.2.0.192.{LIST}");
    let listing = a(NamedBlocklist::DEFAULT_CODE);
    let answering = Zone::right().with(&test_entry, RecordType::A, listing.clone());

    let (clean, _) = blocklist(answering.clone()).await;
    assert!(matches!(clean, Verdict::Passed { .. }), "{clean:?}");

    let (listed, report) = blocklist(answering.clone().with(&entry, RecordType::A, listing)).await;
    let (found, fix) = failure(listed);
    assert!(found.contains("127.0.0.2"), "{found}");
    assert!(fix.contains(LIST), "{fix}");
    assert!(!report.passed());

    let undocumented = a(Ipv4Addr::new(127, 255, 255, 254));
    let everything = format!("1.0.0.127.{LIST}");
    for zone in [
        // One that lists what no list may.
        answering
            .clone()
            .with(&everything, RecordType::A, a(NamedBlocklist::DEFAULT_CODE)),
        // A list that is gone, misspelled, or refuses everything asked.
        Zone::right(),
        Zone::right().with(&test_entry, RecordType::A, undocumented.clone()),
        answering.clone().with(&entry, RecordType::A, undocumented),
        answering.with(&entry, RecordType::A, unavailable()),
    ] {
        let (verdict, _) = blocklist(zone).await;
        let Verdict::NotRun { reason, fix: None } = verdict else {
            panic!("{verdict:?}")
        };
        assert!(reason.starts_with("unavailable"), "{reason}");
        assert!(reason.contains("every code"), "{reason}");
    }
}

/// RFC 5782, section 5: a list of IPv6 addresses has test entries of its
/// own, and many lists hold one family alone.
#[tokio::test]
async fn a_blocklist_is_believed_about_the_families_it_covers() {
    let listing = a(NamedBlocklist::DEFAULT_CODE);
    let mapped = |last: &str| format!("{last}.0.0.0.0.0.f.7.f.f.f.f{}.{LIST}", ".0".repeat(20));
    let ipv4 = Zone::right().with(&format!("2.0.0.127.{LIST}"), RecordType::A, listing.clone());
    let about = |zone| blocklist_about(LIST, PUBLIC_IPV6.into(), zone);
    let (verdict, _) = about(ipv4.clone()).await;
    assert!(
        matches!(verdict, Verdict::NotRun { fix: None, .. }),
        "{verdict:?}"
    );
    let both = ipv4.with(&mapped("2"), RecordType::A, listing.clone());
    let (verdict, _) = about(both.clone()).await;
    assert!(matches!(verdict, Verdict::Passed { .. }), "{verdict:?}");
    let (verdict, _) = about(both.with(&mapped("1"), RecordType::A, listing)).await;
    assert!(
        matches!(verdict, Verdict::NotRun { fix: None, .. }),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn the_codes_named_for_a_blocklist_are_the_ones_that_mean_a_listing() {
    let policy = a(Ipv4Addr::new(127, 0, 0, 10));
    let zone = Zone::right()
        .with(
            &format!("2.0.0.127.{LIST}"),
            RecordType::A,
            a(NamedBlocklist::DEFAULT_CODE),
        )
        .with(&format!("25.2.0.192.{LIST}"), RecordType::A, policy);
    let named = format!("{LIST}=127.0.0.2,127.0.0.10");
    let (listed, _) = blocklist_about(&named, PUBLIC.into(), zone.clone()).await;
    let (found, _) = failure(listed);
    assert!(found.contains("127.0.0.10"), "{found}");
    let (unnamed, _) = blocklist_about(LIST, PUBLIC.into(), zone).await;
    assert!(
        matches!(unnamed, Verdict::NotRun { fix: None, .. }),
        "{unnamed:?}"
    );
}

#[tokio::test]
async fn no_blocklist_is_asked_unless_one_is_named() {
    let zone = Zone::right();
    let asked = Arc::clone(&zone.asked);
    let report = checked(zone, host(), ipv4_alone(25)).await;
    assert!(matches!(
        verdict(&report, &Subject::Blocklist(None)),
        Verdict::NotRun { fix: None, .. }
    ));
    // The names of the reverse DNS and of the providers, and no other.
    for name in asked.lock().unwrap_or_else(PoisonError::into_inner).iter() {
        assert!(
            [REVERSE, MAIL_HOST].contains(&name.as_str()) || PROVIDERS.contains(&name.as_str()),
            "{name}"
        );
    }
}

#[test]
fn a_blocklist_is_named_by_its_zone_and_its_codes() {
    for refused in [
        "",
        "list",
        "a.example=",
        "a.example=192.0.2.1",
        "a.example=127.0.0.2,",
    ] {
        assert!(refused.parse::<NamedBlocklist>().is_err(), "{refused:?}");
    }
}

// ---------------------------------------------------------------------------
// The whole report

#[tokio::test]
async fn a_warning_and_a_check_that_need_not_be_made_let_a_report_pass() {
    let servers = serve(&[Greets::With(HELLO), Greets::With("421 later\r\n")]).await;
    let zone = Zone::right()
        .with_provider(0, server_address(0))
        .with_provider(1, server_address(1));
    let report = checked(zone, host(), ipv4_alone(servers.port)).await;
    let verdicts: Vec<&Verdict> = report.checks.iter().map(|check| &check.verdict).collect();
    assert!(
        verdicts
            .iter()
            .any(|verdict| matches!(verdict, Verdict::Warning { .. })),
        "{report:#?}"
    );
    assert!(
        verdicts
            .iter()
            .any(|verdict| matches!(verdict, Verdict::NotRun { fix: None, .. })),
        "{report:#?}"
    );
    assert!(report.passed(), "{report:#?}");
}

/// A host with everything named, on a DNS so slow that the questions about
/// it have to be asked at the same time.
#[tokio::test(start_paused = true)]
async fn names_addresses_and_lists_are_asked_about_at_the_same_time() {
    const DELAY: Duration = Duration::from_secs(5);
    let mut names = many_names();
    names[PREFLIGHT_PTR_NAMES_MAX - 1] = MAIL_HOST.to_owned();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let zone = Zone {
        delay: DELAY,
        ..Zone::right()
            .with(REVERSE, RecordType::PTR, ptr(&names))
            .with(
                &format!("2.0.0.127.{LIST}"),
                RecordType::A,
                a(NamedBlocklist::DEFAULT_CODE),
            )
    };
    let named = (1..=16).map(|last| IpAddr::from(Ipv4Addr::new(192, 0, 2, last)));
    let host = Host {
        addresses: named.chain([PUBLIC.into()]).collect(),
        blocklists: vec![LIST.parse().expect("a list"); 4],
        ..host()
    };
    let start = now();
    let report = checked(zone, host, ipv4_alone(25)).await;
    let took = now() - start;
    // No check needs more than two questions after one another.
    assert!(took < 3 * DELAY, "{took:?}");
    let reverse = Subject::ReverseDns(Sender::Address(PUBLIC.into()));
    assert!(matches!(verdict(&report, &reverse), Verdict::Passed { .. }));
}

#[tokio::test(start_paused = true)]
async fn everything_ends_at_the_deadline_with_what_is_known_by_then() {
    let zone = Zone {
        delay: 10 * PREFLIGHT_DEADLINE,
        ..Zone::right()
    };
    let host = Host {
        blocklists: vec![LIST.parse().expect("a list")],
        ..host()
    };
    let start = now();
    let report = checked(zone, host, ipv4_alone(25)).await;
    assert_eq!(now() - start, PREFLIGHT_DEADLINE);
    for subject in [
        Subject::OutboundPort25(Family::Ipv4),
        Subject::ReverseDns(Sender::Address(PUBLIC.into())),
    ] {
        let open = verdict(&report, &subject);
        assert!(
            matches!(open, Verdict::NotRun { fix: Some(_), .. }),
            "{subject}: {open:?}"
        );
    }
    assert!(!report.passed());

    // One provider that takes all the time there is does not take the
    // verdict of those that greeted along.
    let servers = serve(&[Greets::With(HELLO), Greets::Silently]).await;
    let zone = Zone::right()
        .with_provider(0, server_address(0))
        .with_provider(1, server_address(1));
    let late = Zone {
        delay: (PREFLIGHT_DEADLINE - Duration::from_secs(1)) / 2,
        ..zone
    };
    let start = now();
    let report = checked(
        late,
        crate::preflight_tests::host(),
        ipv4_alone(servers.port),
    )
    .await;
    assert_eq!(now() - start, PREFLIGHT_DEADLINE);
    let ipv4 = verdict(&report, &Subject::OutboundPort25(Family::Ipv4));
    let Verdict::Warning { found, .. } = ipv4 else {
        panic!("{ipv4:?}")
    };
    assert!(found.starts_with(&format!("{} greeted", PROVIDERS[0])));
    assert!(
        found.contains(&format!("{}: the DNS answered too late", PROVIDERS[1])),
        "its silence is not held against the port: {found}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_dns_that_never_tells_whether_it_validates_is_left_at_the_deadline() {
    struct Mute;
    impl Resolver for Mute {
        fn validation(&self) -> Eventually<'_, Validation> {
            Box::pin(std::future::pending())
        }
        fn lookup<'a>(&'a self, _: &'a str, _: RecordType) -> Answering<'a> {
            Box::pin(std::future::pending())
        }
        fn blocklist<'a>(
            &'a self,
            _: Blocklist<'a>,
            _: &'a str,
        ) -> Eventually<'a, BlocklistAnswer> {
            Box::pin(std::future::pending())
        }
    }
    let start = now();
    let report = run_on(Arc::new(Mute), host(), ipv4_alone(25)).await;
    assert_eq!(now() - start, PREFLIGHT_DEADLINE);
    failure(verdict(&report, &Subject::Dnssec));
}

#[tokio::test]
async fn the_report_is_in_the_order_of_the_subjects() {
    let host = Host {
        blocklists: vec![LIST.parse().expect("a list")],
        ..host()
    };
    let report = checked(Zone::right(), host, ipv4_alone(25)).await;
    let subjects: Vec<String> = report
        .checks
        .iter()
        .map(|check| check.subject.to_string())
        .collect();
    assert_eq!(
        subjects,
        [
            "DNSSEC validation",
            "clock",
            "outgoing port 25 over IPv4",
            "outgoing port 25 over IPv6",
            "reverse DNS of 192.0.2.25",
            "reverse DNS of the IPv6 address",
            "blocklist bl.example.org about 192.0.2.25",
            "blocklist bl.example.org about the IPv6 address",
        ]
    );
}

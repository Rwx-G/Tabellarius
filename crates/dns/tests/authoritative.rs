//! The authoritative nameservers of a zone, asked one by one: a nameserver of
//! the host that says which they are, and those of the zone, each with a zone
//! of its own.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, CNAME, NS, SOA, TXT};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::BinEncodable;
use tabellarius_crypto::DkimKey;
use tabellarius_dns::{
    DkimRecordFound, Dns, PublishedText, ServerSays, ServerText, Settings, TrustAnchor,
};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::dkim::{DkimKeyType, DkimRecord, Selector};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DNS_ALIASES_MAX, DNS_AUTHORITATIVE_SERVERS_MAX, DNS_TXT_CHARACTERS_MAX, DNS_TXT_RECORDS_MAX,
};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

const RECORD: &str = "_acme-challenge.imap.example.org";
/// The value looked for.
const WANTED: &str = "new";

fn name(text: &str) -> Name {
    let mut name = Name::from_ascii(text).expect("a name");
    name.set_fqdn(true);
    name
}

fn text(value: &str) -> RData {
    RData::TXT(TXT::try_new([value.as_bytes()].into_iter()).expect("short"))
}

fn alias(target: &str) -> RData {
    RData::CNAME(CNAME(name(target)))
}

/// How a server answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// With what it holds, as a nameserver of the zone.
    Holding,
    /// With what it holds, as one that is none.
    Lame,
    /// The zone, but for what is under it, which others know.
    Referring,
    Refusing,
    Silent,
}

#[derive(Default)]
struct State {
    records: Vec<(Name, RData)>,
    mode: Option<Mode>,
    /// The names it does not answer about.
    ignored: Vec<Name>,
    /// The questions that asked for recursion.
    recursions: usize,
}

/// A nameserver on an address of its own.
struct Server {
    address: Ipv4Addr,
    state: Arc<Mutex<State>>,
    _serving: JoinSet<()>,
}

impl Server {
    async fn start(records: &[(&str, RData)]) -> Self {
        static NEXT: AtomicU8 = AtomicU8::new(10);
        let [_, _, high, low] = std::process::id().to_be_bytes();
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let address = Ipv4Addr::new(127, number, high, low);
        let socket = UdpSocket::bind((address, 53))
            .await
            .expect("port 53 is bound by root, which the tests run as in the CI image");
        let state = Arc::new(Mutex::new(State::default()));
        let mut serving = JoinSet::new();
        serving.spawn(serve(socket, Arc::clone(&state)));
        let server = Self {
            address,
            state,
            _serving: serving,
        };
        server.hold(records);
        server
    }

    fn hold(&self, records: &[(&str, RData)]) {
        let records = records.iter();
        self.state.lock().expect("sound").records = records
            .map(|(owner, data)| (name(owner), data.clone()))
            .collect();
    }

    fn set(&self, mode: Mode) {
        self.state.lock().expect("sound").mode = Some(mode);
    }

    fn at(&self) -> RData {
        RData::A(A(self.address))
    }
}

async fn serve(socket: UdpSocket, state: Arc<Mutex<State>>) {
    let mut buffer = [0; 4_096];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await.expect("received");
        let request = Message::from_vec(&buffer[..length]).expect("a query");
        let Some(response) = respond(&request, &mut state.lock().expect("sound")) else {
            continue;
        };
        let bytes = response.to_bytes().expect("encoded");
        socket.send_to(&bytes, peer).await.expect("sent");
    }
}

fn respond(request: &Message, state: &mut State) -> Option<Message> {
    let query = request.queries.first()?;
    let mode = state.mode.unwrap_or(Mode::Holding);
    if state.ignored.contains(query.name()) {
        return None;
    }
    state.recursions += usize::from(request.metadata.recursion_desired);
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.add_query(query.clone());
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    let is_referred = mode == Mode::Referring && query.query_type() != RecordType::SOA;
    response.metadata.authoritative = mode != Mode::Lame && !is_referred;
    match mode {
        Mode::Silent => return None,
        Mode::Refusing => response.metadata.response_code = ResponseCode::Refused,
        Mode::Referring if query.query_type() != RecordType::SOA => {
            let other = RData::NS(NS(name("ns.example.net")));
            response.add_authority(Record::from_rdata(query.name().clone(), 300, other));
        }
        // Whatever zone it is asked about.
        Mode::Holding | Mode::Referring if query.query_type() == RecordType::SOA => {
            let (server, person) = (name("ns1.example.org"), name("admin.example.org"));
            let soa = RData::SOA(SOA::new(server, person, 1, 1, 1, 1, 1));
            response.add_answer(Record::from_rdata(query.name().clone(), 300, soa));
        }
        Mode::Holding | Mode::Lame | Mode::Referring => {
            // As a zone does, it gives the alias in the place of what is
            // asked.
            let held = |(owner, data): &&(Name, RData)| {
                owner == query.name()
                    && (data.record_type() == query.query_type() || matches!(data, RData::CNAME(_)))
            };
            for (owner, data) in state.records.iter().filter(held) {
                response.add_answer(Record::from_rdata(owner.clone(), 300, data.clone()));
            }
        }
    }
    Some(response)
}

/// A resolver asking `host`, whose `resolv.conf` is removed on drop.
struct Resolver {
    dns: Arc<Dns>,
    resolv_conf: PathBuf,
}

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.resolv_conf);
    }
}

impl Resolver {
    async fn asking(host: &Server) -> Self {
        let resolv_conf =
            std::env::temp_dir().join(format!("tabellarius-dns-{}.conf", host.address));
        let text = format!(
            "nameserver {}\noptions timeout:1 attempts:1\n",
            host.address
        );
        std::fs::write(&resolv_conf, text).expect("written");
        let dns = Dns::new(Settings {
            resolv_conf: resolv_conf.clone(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(ManualClock::new(0)),
            cache_usage: Box::new(|_| {}),
        });
        // Nothing here is signed, which is not looked at.
        dns.check().await;
        Self {
            dns: Arc::new(dns),
            resolv_conf,
        }
    }

    async fn published(&self) -> Result<PublishedText, String> {
        self.dns.published_text(RECORD, WANTED).await
    }
}

fn values(values: &[&str]) -> ServerSays {
    ServerSays::Values(values.iter().map(|&value| value.to_owned()).collect())
}

/// What the servers `ns1` and on say at `name`.
fn published(name: &str, said: &[ServerSays]) -> Result<PublishedText, String> {
    let servers = said.iter().enumerate().map(|(at, says)| ServerText {
        server: format!("ns{}.example.org", at + 1),
        says: says.clone(),
    });
    Ok(PublishedText {
        name: name.to_owned(),
        servers: servers.collect(),
    })
}

/// The records of the host for a zone `apex` with `servers`.
fn delegation(
    apex: &'static str,
    servers: &[(&'static str, &Server)],
) -> Vec<(&'static str, RData)> {
    let names = servers
        .iter()
        .map(|(server, _)| (apex, RData::NS(NS(name(server)))));
    let addresses = servers.iter().map(|(server, at)| (*server, at.at()));
    names.chain(addresses).collect()
}

#[tokio::test]
async fn each_nameserver_of_the_zone_is_asked_by_itself_and_again() {
    let first = Server::start(&[(RECORD, text("new"))]).await;
    let second = Server::start(&[]).await;
    let host = Server::start(&delegation(
        "example.org",
        &[("ns1.example.org", &first), ("ns2.example.org", &second)],
    ))
    .await;
    let resolver = Resolver::asking(&host).await;
    assert_eq!(
        resolver.published().await,
        published(RECORD, &[values(&["new"]), values(&[])])
    );
    // Nothing of that is remembered.
    second.hold(&[(RECORD, text("old")), (RECORD, text("new"))]);
    assert_eq!(
        resolver.published().await,
        published(RECORD, &[values(&["new"]), values(&["new", "old"])])
    );
    for server in [&first, &second] {
        assert_eq!(server.state.lock().expect("sound").recursions, 0);
    }
}

#[tokio::test]
async fn a_server_that_says_nothing_of_use_is_told_from_one_without_the_record() {
    let servers = [
        Server::start(&[(RECORD, text("new"))]).await,
        Server::start(&[(RECORD, text("new"))]).await,
        Server::start(&[(RECORD, text("new"))]).await,
        Server::start(&[(RECORD, text(&"x".repeat(200)))]).await,
    ];
    let names = [
        "ns1.example.org",
        "ns2.example.org",
        "ns3.example.org",
        "ns4.example.org",
    ];
    let named: Vec<_> = names.into_iter().zip(&servers).collect();
    let mut known = delegation("example.org", &named);
    known.push(("example.org", RData::NS(NS(name("ns5.example.org")))));
    let host = Server::start(&known).await;
    let resolver = Resolver::asking(&host).await;
    for (server, mode) in servers
        .iter()
        .zip([Mode::Silent, Mode::Refusing, Mode::Lame])
    {
        server.set(mode);
    }
    let found = resolver.published().await.expect("the servers are known");
    let reasons: Vec<&str> = found
        .servers
        .iter()
        .filter_map(|server| match &server.says {
            ServerSays::Silent(reason) => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(reasons.len(), 4, "{found:?}");
    assert!(reasons[0].contains("in time"), "{reasons:?}");
    assert!(reasons[1].contains("Refused"), "{reasons:?}");
    assert!(reasons[2].contains("not as a nameserver"), "{reasons:?}");
    assert!(reasons[3].contains("no address"), "{reasons:?}");
    let cut = "x".repeat(DNS_TXT_CHARACTERS_MAX);
    assert_eq!(found.servers[3].says, values(&[&cut]));
}

/// A former nameserver, or one that never had the zone, knows nothing of the
/// record: that says nothing of whether it is published.
#[tokio::test]
async fn an_empty_answer_counts_from_a_nameserver_of_the_zone_alone() {
    let first = Server::start(&[]).await;
    let host = Server::start(&delegation("example.org", &[("ns1.example.org", &first)])).await;
    let resolver = Resolver::asking(&host).await;
    assert_eq!(
        resolver.published().await,
        published(RECORD, &[values(&[])])
    );
    for mode in [Mode::Lame, Mode::Referring] {
        first.set(mode);
        let found = resolver.published().await.expect("the server is known");
        let ServerSays::Silent(reason) = &found.servers[0].says else {
            panic!("{found:?}");
        };
        assert!(reason.contains("not as a nameserver"), "{reason}");
    }
}

#[tokio::test]
async fn the_value_looked_for_is_found_among_any_number_of_others() {
    let mut records: Vec<_> = (0..=DNS_TXT_RECORDS_MAX)
        .map(|number| (RECORD, text(&format!("old{number}"))))
        .collect();
    records.push((RECORD, text(WANTED)));
    let first = Server::start(&records).await;
    let host = Server::start(&delegation("example.org", &[("ns1.example.org", &first)])).await;
    let resolver = Resolver::asking(&host).await;
    let found = resolver.published().await.expect("the server is known");
    let ServerSays::Values(values) = &found.servers[0].says else {
        panic!("{found:?}");
    };
    assert_eq!(values.len(), DNS_TXT_RECORDS_MAX);
    assert!(values.iter().any(|value| value == WANTED), "{values:?}");
}

/// A host may have no way to the addresses of one family.
#[tokio::test]
async fn one_address_of_a_server_that_answers_is_enough_but_two_must_agree() {
    let (one, other) = (Server::start(&[]).await, Server::start(&[]).await);
    one.hold(&[(RECORD, text("new"))]);
    other.set(Mode::Silent);
    let mut known = delegation("example.org", &[("ns1.example.org", &one)]);
    known.push(("ns1.example.org", other.at()));
    let host = Server::start(&known).await;
    let resolver = Resolver::asking(&host).await;
    assert_eq!(
        resolver.published().await,
        published(RECORD, &[values(&["new"])])
    );
    other.set(Mode::Holding);
    let found = resolver.published().await.expect("known");
    let said: Vec<_> = found
        .servers
        .into_iter()
        .map(|server| server.says)
        .collect();
    assert_eq!(said, [values(&[]), values(&["new"])]);

    // Whoever asks there gets that refusal too, a receiver or the
    // certification authority.
    for (mode, expected) in [
        (Mode::Refusing, "Refused"),
        (Mode::Lame, "not as a nameserver"),
    ] {
        other.set(mode);
        let found = resolver.published().await.expect("known");
        let [right, refusing] = &found.servers[..] else {
            panic!("{found:?}");
        };
        assert_eq!(right.says, values(&["new"]));
        assert_eq!(right.server, refusing.server);
        assert!(
            matches!(&refusing.says, ServerSays::Silent(reason) if reason.contains(expected)),
            "{refusing:?}"
        );
    }
}

/// Each lookup of an address that gets no answer takes a second at least.
#[tokio::test]
async fn nameservers_without_an_address_do_not_wait_for_each_other() {
    let names: Vec<String> = (0..DNS_AUTHORITATIVE_SERVERS_MAX)
        .map(|number| format!("ns{number}.example.org"))
        .collect();
    let known: Vec<_> = names
        .iter()
        .map(|server| ("example.org", RData::NS(NS(name(server)))))
        .collect();
    let host = Server::start(&known).await;
    host.state.lock().expect("sound").ignored = names.iter().map(|server| name(server)).collect();
    let resolver = Resolver::asking(&host).await;
    let one_after_the_other = Duration::from_secs(DNS_AUTHORITATIVE_SERVERS_MAX as u64);
    let found = tokio::time::timeout(one_after_the_other / 2, resolver.published()).await;
    let found = found
        .expect("they are looked up at once")
        .expect("the servers are known");
    assert_eq!(found.servers.len(), names.len());
    for server in &found.servers {
        assert!(matches!(server.says, ServerSays::Silent(_)), "{server:?}");
    }
}

#[tokio::test]
async fn an_alias_every_server_has_is_followed_to_its_own_zone() {
    const TARGET: &str = "imap.challenges.example.net";
    let first = Server::start(&[(RECORD, alias(TARGET))]).await;
    let second = Server::start(&[]).await;
    let target = Server::start(&[(TARGET, text("new"))]).await;
    let mut known = delegation(
        "example.org",
        &[("ns1.example.org", &first), ("ns2.example.org", &second)],
    );
    known.extend(delegation(
        "challenges.example.net",
        &[("ns.example.net", &target)],
    ));
    // A name with an alias is never the top of a zone, whatever zone the
    // alias leads to.
    known.push(("imap.example.org", alias("challenges.example.net")));
    known.push((RECORD, alias(TARGET)));
    let host = Server::start(&known).await;
    let resolver = Resolver::asking(&host).await;
    assert_eq!(
        resolver.published().await,
        published(RECORD, &[ServerSays::Alias(TARGET.to_owned()), values(&[])])
    );
    second.hold(&[(RECORD, alias(TARGET))]);
    assert_eq!(
        resolver.published().await,
        Ok(PublishedText {
            name: TARGET.to_owned(),
            servers: vec![ServerText {
                server: "ns.example.net".to_owned(),
                says: values(&["new"]),
            }],
        })
    );
    // It leads to itself.
    for server in [&first, &second] {
        server.hold(&[(RECORD, alias(RECORD))]);
    }
    let error = resolver.published().await.expect_err("endless");
    assert!(error.contains("chain of aliases"), "{error}");
}

#[tokio::test]
async fn a_chain_of_aliases_is_followed_as_far_as_allowed() {
    let server = Server::start(&[]).await;
    let host = Server::start(&delegation("example.org", &[("ns1.example.org", &server)])).await;
    let resolver = Resolver::asking(&host).await;
    for (aliases, is_allowed) in [(DNS_ALIASES_MAX, true), (DNS_ALIASES_MAX + 1, false)] {
        let names: Vec<String> = (1..=aliases)
            .map(|number| format!("a{number}.example.org"))
            .collect();
        let names: Vec<&str> = [RECORD]
            .into_iter()
            .chain(names.iter().map(String::as_str))
            .collect();
        let links = names.windows(2).map(|link| (link[0], alias(link[1])));
        let mut records: Vec<_> = links.collect();
        records.push((names[aliases], text(WANTED)));
        server.hold(&records);
        let found = resolver.published().await;
        if is_allowed {
            assert_eq!(found, published(names[aliases], &[values(&[WANTED])]));
        } else {
            let error = found.expect_err("too long");
            assert!(error.contains("chain of aliases"), "{error}");
        }
    }
}

#[tokio::test]
async fn a_zone_that_cannot_be_asked_says_why() {
    let host = Server::start(&[]).await;
    let resolver = Resolver::asking(&host).await;
    let error = resolver.published().await.expect_err("no zone");
    assert!(error.contains("no zone holds"), "{error}");
    let many: Vec<(&str, RData)> = (0..=DNS_AUTHORITATIVE_SERVERS_MAX)
        .map(|number| {
            let server = name(&format!("ns{number}.example.org"));
            ("example.org", RData::NS(NS(server)))
        })
        .collect();
    host.hold(&many);
    let error = resolver.published().await.expect_err("too many");
    assert!(error.contains("nameservers"), "{error}");
    host.hold(&many[1..]);
    let found = resolver.published().await.expect("as many as allowed");
    assert_eq!(found.servers.len(), DNS_AUTHORITATIVE_SERVERS_MAX);
    host.set(Mode::Silent);
    let error = resolver.published().await.expect_err("silent");
    assert!(error.contains("gives no answer"), "{error}");
    let wrong = resolver.dns.published_text("not a..name", WANTED).await;
    assert!(wrong.is_err());
}

/// The record of `key`, as an Administrator is told to publish it.
fn record_of(key: &DkimKey) -> DkimRecord {
    let selector = Selector::parse("s1").expect("a selector");
    let domain = DomainName::parse("example.org").expect("a name");
    let text = key.public_key().record_text();
    DkimRecord::new(&selector, &domain, text).expect("short")
}

fn strings<'a>(strings: impl IntoIterator<Item = &'a str>) -> RData {
    let strings = strings.into_iter().map(str::as_bytes);
    RData::TXT(TXT::try_new(strings).expect("each is short"))
}

/// A text in strings of another length than those that were printed.
fn split_anew(value: &str) -> RData {
    let mut strings_of_it = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (string, after) = rest.split_at(rest.len().min(100));
        strings_of_it.push(string);
        rest = after;
    }
    strings(strings_of_it)
}

#[tokio::test]
async fn the_record_of_a_dkim_key_is_right_when_the_key_verifies_under_it() {
    for key_type in DkimKeyType::ALL {
        let key = DkimKey::generate(key_type).expect("generated");
        let record = record_of(&key);
        let another = record_of(&DkimKey::generate(key_type).expect("generated"));
        let of_another_type = DkimKeyType::ALL
            .into_iter()
            .find(|other| *other != key_type)
            .and_then(|other| DkimKey::generate(other).ok())
            .map(|key| record_of(&key))
            .expect("another type");
        let printed = || strings(record.strings());
        let (_, public_key) = record.value().split_once("p=").expect("a key");
        // As providers and people write it.
        let rewritten = format!("v=DKIM1;p= {public_key} ;t=s; k={key_type};");
        let cut = &record.value()[..record.value().len() - 8];
        let tagged =
            |tags: &str| split_anew(&format!("v=DKIM1; {tags}; k={key_type}; p={public_key}"));
        let unpadded = public_key.trim_end_matches('=');
        let cases = [
            (vec![printed()], "right"),
            (vec![split_anew(record.value())], "right"),
            (vec![split_anew(&rewritten)], "right"),
            (vec![], "missing"),
            (vec![printed(), printed()], "several"),
            (vec![printed(), text("v=spf1 -all")], "several"),
            (vec![strings(another.strings())], "another key"),
            (vec![strings(of_another_type.strings())], "another type"),
            (vec![text(&format!("v=DKIM1; k={key_type}; p="))], "revokes"),
            (vec![text("v=spf1 -all")], "no record of a DKIM key"),
            (vec![tagged("h=sha256:sha1")], "right"),
            (vec![tagged("h=sha1")], "SHA-256"),
            (vec![tagged("h=sha3")], "SHA-256"),
            (vec![tagged("s=*")], "right"),
            (vec![tagged("s=tlsrpt")], "email"),
            (vec![tagged("t=s")], "right"),
            (vec![tagged("t=s:y")], "only tested"),
        ];
        let mut cases = Vec::from(cases);
        if unpadded != public_key {
            let unpadded = split_anew(&format!("v=DKIM1; k={key_type}; p={unpadded}"));
            cases.push((vec![unpadded], "padded base64"));
        }
        let server = Server::start(&[]).await;
        let host = Server::start(&delegation("example.org", &[("ns1.example.org", &server)])).await;
        let resolver = Resolver::asking(&host).await;
        let found = async || {
            let probe = key.probe().expect("signed");
            let found = resolver.dns.published_dkim_record(record.name(), probe);
            let found = found.await.expect("the server is known");
            assert_eq!(found.name, record.name());
            found.servers[0].says.clone()
        };
        for (records, expected) in cases {
            let held: Vec<_> = records
                .into_iter()
                .map(|data| (record.name(), data))
                .collect();
            server.hold(&held);
            let is_as_expected = match found().await {
                ServerSays::Values(DkimRecordFound::Right) => expected == "right",
                ServerSays::Values(DkimRecordFound::Missing) => expected == "missing",
                ServerSays::Values(DkimRecordFound::Several(2)) => expected == "several",
                ServerSays::Values(DkimRecordFound::Wrong { problem, text }) => {
                    assert!(text.len() <= 2 * DNS_TXT_CHARACTERS_MAX, "{text}");
                    problem.contains(expected)
                }
                _ => false,
            };
            assert!(
                is_as_expected,
                "{key_type}, {expected}: {:?}",
                found().await
            );
        }
        server.hold(&[(record.name(), split_anew(cut))]);
        assert!(matches!(
            found().await,
            ServerSays::Values(DkimRecordFound::Wrong { .. })
        ));
        server.set(Mode::Silent);
        assert!(matches!(found().await, ServerSays::Silent(_)));
    }
}

/// As when one of them still has the record of an older key.
#[tokio::test]
async fn each_nameserver_is_told_with_what_it_has_of_a_dkim_key() {
    let key = DkimKey::generate(DkimKeyType::Rsa).expect("generated");
    let old = record_of(&DkimKey::generate(DkimKeyType::Rsa).expect("generated"));
    let record = record_of(&key);
    let first = Server::start(&[(record.name(), strings(record.strings()))]).await;
    let second = Server::start(&[(record.name(), strings(old.strings()))]).await;
    let host = Server::start(&delegation(
        "example.org",
        &[("ns1.example.org", &first), ("ns2.example.org", &second)],
    ))
    .await;
    let resolver = Resolver::asking(&host).await;
    let probe = key.probe().expect("signed");
    let found = resolver
        .dns
        .published_dkim_record(record.name(), probe)
        .await
        .expect("the servers are known");
    let said: Vec<_> = found.servers.iter().map(|server| &server.says).collect();
    assert!(
        matches!(
            said[..],
            [
                ServerSays::Values(DkimRecordFound::Right),
                ServerSays::Values(DkimRecordFound::Wrong { .. })
            ]
        ),
        "{said:?}"
    );
    let ServerSays::Values(DkimRecordFound::Wrong { text, .. }) = said[1] else {
        unreachable!("it matched");
    };
    // What the two keys have in common ends within the first half.
    let is_of = |record: &DkimRecord| text.ends_with(&record.value()[record.value().len() - 32..]);
    assert!(is_of(&old) && !is_of(&record), "{text}");
}

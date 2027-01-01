//! A network of mail servers in memory, each of which answers as a test says,
//! and a queue whose mail is delivered to them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_crypto::{SigningKey, SigningKeyType};
use tabellarius_directory::DirectoryFamily;
use tabellarius_dns::rdata::MX;
use tabellarius_dns::{Absence, Answer as Dns, Dane, Found, HostAddresses, RData, Undecided};
use tabellarius_fetch::{
    Failure, FailureKind, Found as Applied, KeepError, KeptPolicy, Policy, PolicyId,
};
use tabellarius_identity::{DkimKeys, Identities, IdentityFamily, UnsubscribeKeys};
use tabellarius_queue::{
    Attempt, DeliveryRecord, DeliveryStatus, Envelope, Findings, Outbound, OutboundMessage,
    OutboundRecipient, QueueFamily, Recipient, Route, Source, TlsFallbacks, TlsRequirement, TlsWay,
    Unsubscribes, attempts, delivery_record, submit,
};
use tabellarius_smtp::outbound::{Delivery, Event, Network, ReturnPath, Signer, Site, Sources};
use tabellarius_store::{
    DatabaseName, IntentRegistry, JOURNAL_COMMIT_INTERVAL, KeyringFamily, MailboxFamily, Registry,
    SequenceFamily, Store,
};
use tabellarius_tls::{
    Accepted, Certificate, Certificates, ClientTls, PolicyText, ServerTls, Serves, TrustAnchors,
    TrustAnchorsError,
};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::OUTBOUND_HANDSHAKE_TIMEOUT;
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::certificate::{Held, issue_with, pem};
use crate::scratch::Scratch;

/// The name of this server.
pub const MAIL_HOST: &str = "mail.example.org";
/// The host the links of List mail are on.
pub const WEB_HOST: &str = "www.example.org";
const YEAR_2000_UNIX_MS: i64 = 946_684_800_000;
/// The name a server of somebody else has its certificate by.
const PEER_HOST: &str = "unrelated.example.net";
/// What the rule of a peer is asked for the greeting, and for the end of a
/// message.
pub const CONNECT: &str = "CONNECT";
pub const END: &str = ".";

/// When a message of a test is given up, by the clock of the test.
pub const LIFE: Duration = Duration::from_secs(5 * 24 * 60 * 60);

pub fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

pub fn address(host: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, host).into()
}

/// Says when something may go on.
#[derive(Clone)]
pub struct Gate(Arc<dyn Fn() -> bool + Send + Sync>);

impl Gate {
    pub fn new(is_open: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(is_open))
    }

    async fn passed(&self) {
        while !self.0() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Gate")
    }
}

/// What a peer does instead of what it would.
#[derive(Clone, Debug)]
pub enum Say {
    /// It sends this, whose end of line is added.
    Reply(String),
    /// The same, once the gate is open.
    Once(Gate, String),
    /// It says nothing more, and does not close.
    Silence,
    Close,
}

pub fn reply(text: &str) -> Option<Say> {
    Some(Say::Reply(text.to_owned()))
}

/// What a peer does with `STARTTLS`.
#[derive(Clone)]
pub enum Tls {
    None,
    /// The handshake works.
    Works(Arc<ServerTls>),
    /// It offers a version that is too old, as far as a client can see.
    Old,
    /// How it goes depends on the first message of the client, which may be
    /// `long` ([`LONG`]) or `short`.
    ByLength {
        server: Arc<ServerTls>,
        long: Shake,
        short: Shake,
    },
}

/// The first message from which a middlebox of the tests drops it, in bytes: that
/// of a hybrid key exchange is longer, and that of classical groups is not.
pub const LONG: usize = 1_000;

/// How a handshake goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shake {
    Works,
    /// The connection ends.
    Cut,
    /// Nobody answers, and the time a handshake may take passes at once, for
    /// whatever else is under way too.
    Silent,
    /// The server refuses the version.
    Version,
    /// It refuses for another reason.
    Alert,
    /// It works, and the connection ends with the first command over it.
    CutAfter,
    /// It works, and nobody answers the first command over it. The time passes as
    /// with [`Shake::Silent`].
    SilentAfter,
}

impl Shake {
    pub const ALL: [Self; 7] = [
        Self::Works,
        Self::Cut,
        Self::Silent,
        Self::Version,
        Self::Alert,
        Self::CutAfter,
        Self::SilentAfter,
    ];
}

impl Tls {
    /// The same server of TLS, whose handshakes go so.
    pub fn by_length(self, long: Shake, short: Shake) -> Self {
        let Self::Works(server) = self else {
            panic!("it has no TLS that works");
        };
        Self::ByLength {
            server,
            long,
            short,
        }
    }
}

type Rule = Arc<dyn Fn(&str) -> Option<Say> + Send + Sync>;

/// A mail server of somebody else.
#[derive(Clone)]
pub struct Peer {
    offers: Vec<String>,
    rule: Rule,
    tls: Tls,
}

impl Peer {
    /// One that takes everything, and offers `offers`.
    pub fn new(offers: &[&str]) -> Self {
        Self {
            offers: offers.iter().map(|&offer| offer.to_owned()).collect(),
            rule: Arc::new(|_| None),
            tls: Tls::None,
        }
    }

    /// The same, but for what `rule` says of a command.
    pub fn but(mut self, rule: impl Fn(&str) -> Option<Say> + Send + Sync + 'static) -> Self {
        self.rule = Arc::new(rule);
        self
    }

    /// The same with `STARTTLS`.
    pub fn with(mut self, tls: Tls) -> Self {
        self.offers.push("STARTTLS".to_owned());
        self.tls = tls;
        self
    }
}

/// The DER form of the certificate `pem`.
pub fn der(pem: &str) -> Vec<u8> {
    let lines = pem.lines().filter(|line| !line.starts_with('-'));
    let digits = lines.flat_map(str::bytes).filter(|&byte| byte != b'=');
    let (mut bytes, mut bits, mut count) = (Vec::new(), 0_u32, 0);
    for digit in digits {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from(bits >> count & 0xff).expect("a byte"));
        }
    }
    bytes
}

/// A server of TLS with a certificate nobody vouches for.
pub fn works() -> Tls {
    shows("unrelated.example.net", |_| ()).0
}

/// A server of TLS with a certificate for `host` and the one of the authority
/// that vouches for it, whose DER form comes with it.
pub fn shows_chain(host: &str) -> (Tls, Vec<u8>) {
    let (certificate, authority) = issue_below(&name(host));
    (serves(certificate), authority)
}

/// A certificate for `name` with that of the authority that vouches for it,
/// whose DER form comes with it.
fn issue_below(name: &DomainName) -> (Certificate, Vec<u8>) {
    let authority_key = KeyPair::generate().expect("generated");
    let mut authority = CertificateParams::new(vec![]).expect("no name");
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let of_authority = authority.self_signed(&authority_key).expect("signed");
    let key = Arc::new(SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated"));
    let params = CertificateParams::new(vec![name.as_str().to_owned()]).expect("a name");
    let issuer = Issuer::from_params(&authority, &authority_key);
    let signed = params.signed_by(&Held(key.clone()), &issuer);
    let chain = pem(signed.expect("signed").der()) + &pem(of_authority.der());
    let certificate = Certificate::from_chain(chain.as_bytes(), key, std::slice::from_ref(name));
    (certificate.expect("accepted"), of_authority.der().to_vec())
}

/// A server of TLS with a certificate for `host`, which vouches for itself, and
/// its PEM form. `change` makes it another one.
pub fn shows(host: &str, change: impl FnOnce(&mut CertificateParams)) -> (Tls, String) {
    let (certificate, pem) = issue_with(&name(host), change);
    (serves(certificate), pem)
}

/// The same, which knows the groups `groups` alone.
pub fn shows_with_groups(host: &str, groups: &str) -> (Tls, String) {
    let (certificate, pem) = issue_with(&name(host), |_| ());
    let policy = PolicyText {
        groups: groups.to_owned(),
        ..PolicyText::default()
    };
    (serves_by(policy, certificate), pem)
}

fn serves(certificate: Certificate) -> Tls {
    serves_by(PolicyText::default(), certificate)
}

fn serves_by(policy: PolicyText, certificate: Certificate) -> Tls {
    let certificates = Arc::new(Certificates::default());
    // Whatever name it is asked for.
    certificates.replace([(name(PEER_HOST), certificate)]);
    // It shows one whose time is over by now, too.
    let clock = Arc::new(ManualClock::new(YEAR_2000_UNIX_MS));
    let tls = ServerTls::new(Arc::new(move || policy.clone()), clock, certificates);
    Tls::Works(Arc::new(tls))
}

/// What a policy lookup of a test finds.
#[derive(Clone)]
enum Asked {
    Found(Applied),
    /// The policy that is kept cannot be read.
    Unreadable,
    /// It does not come, until the test says another thing.
    Nothing,
}

/// What was said over one connection.
#[derive(Clone, Debug, Default)]
pub struct Conversation {
    pub address: Option<IpAddr>,
    pub source: Option<IpAddr>,
    /// The commands.
    pub lines: Vec<String>,
    /// The messages, without their last dot.
    pub bodies: Vec<String>,
    pub is_over_tls: bool,
    /// Whether the first message of its handshake was long, where that counts.
    pub was_long: Option<bool>,
}

impl Conversation {
    /// How many commands begin with `verb`.
    pub fn count(&self, verb: &str) -> usize {
        let lines = self.lines.iter();
        lines.filter(|line| line.starts_with(verb)).count()
    }
}

/// What is found for a domain that has no policy.
pub fn none_found() -> Applied {
    Applied {
        policy: None,
        failure: None,
        not_kept: None,
        unread: None,
    }
}

/// The policy of a domain that was not had.
pub fn not_had(kind: FailureKind) -> Applied {
    Applied {
        failure: Some(Failure {
            kind,
            reason: "a reason".to_owned(),
        }),
        ..none_found()
    }
}

/// A policy of `mode` for `hosts`.
pub fn policy(mode: MtaStsMode, hosts: &[&str]) -> KeptPolicy {
    let hosts: String = hosts.iter().map(|host| format!("mx: {host}\n")).collect();
    let text = format!("version: STSv1\nmode: {mode}\n{hosts}max_age: 604800\n");
    KeptPolicy {
        id: PolicyId::parse("1").expect("an id"),
        policy: Policy::parse(text.as_bytes()).expect("a policy"),
        fetched_at_unix_ms: SystemClock.now_unix_ms(),
    }
}

/// How the network answers a connection.
#[derive(Clone)]
enum Host {
    Peer(Peer),
    /// It refuses connections.
    Refuses,
    /// It answers nothing at all.
    Dead,
}

#[derive(Default)]
struct World {
    mail: BTreeMap<String, Dns>,
    addresses: BTreeMap<String, HostAddresses>,
    /// The end of the aliases of a domain.
    ends: BTreeMap<String, String>,
    dane: BTreeMap<String, Result<Dane, Undecided>>,
    policies: BTreeMap<String, Asked>,
    /// The domains whose policy was asked for, and the hosts whose TLSA records
    /// were.
    asked: Vec<String>,
    authorities: Option<TrustAnchors>,
    /// How many more times the DNS answers for the servers of a domain.
    lookups: BTreeMap<String, usize>,
    hosts: BTreeMap<IpAddr, Host>,
    own: BTreeSet<IpAddr>,
    heard: Vec<Conversation>,
    /// Every address that was connected to, in order.
    dialed: Vec<IpAddr>,
    panics: bool,
    /// Whether the DNS cannot be asked yet.
    is_starting: bool,
}

/// The network of a test.
#[derive(Clone, Default)]
pub struct Net(Arc<Mutex<World>>);

impl Net {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives `domain` these servers.
    pub fn mx(&self, domain: &str, servers: &[(u16, &str)]) {
        let records = servers.iter().map(|&(preference, server)| {
            let server = match server {
                "." => ".".to_owned(),
                server => format!("{server}."),
            };
            RData::MX(MX::new(preference, server.parse().expect("a name")))
        });
        self.mail(domain, Dns::Insecure(Found::Records(records.collect())));
    }

    /// The same, proven by DNSSEC.
    pub fn secure_mx(&self, domain: &str, servers: &[(u16, &str)]) {
        self.mx(domain, servers);
        let mut world = self.world();
        if let Some(Dns::Insecure(found)) = world.mail.get(domain).cloned() {
            world.mail.insert(domain.to_owned(), Dns::Secure(found));
        }
    }

    /// Makes `domain` an alias of `end`.
    pub fn alias(&self, domain: &str, end: &str) {
        let (domain, end) = (domain.to_owned(), end.to_owned());
        self.world().ends.insert(domain, end);
    }

    /// Has the DNS say `dane` of the TLSA records of `host`.
    pub fn dane(&self, host: &str, dane: Result<Dane, Undecided>) {
        self.world().dane.insert(host.to_owned(), dane);
    }

    /// How many times the policy of the domain `name` was asked for, or the TLSA
    /// records of that host.
    pub fn asked(&self, name: &str) -> usize {
        let world = self.world();
        world.asked.iter().filter(|asked| *asked == name).count()
    }

    /// Has the DNS answer `answer` for the servers of `domain`.
    pub fn mail(&self, domain: &str, answer: Dns) {
        self.world().mail.insert(domain.to_owned(), answer);
    }

    /// Gives `host` these addresses.
    pub fn a(&self, host: &str, addresses: &[IpAddr]) {
        let known = HostAddresses {
            found: addresses.to_vec(),
            missing: None,
        };
        self.world().addresses.insert(host.to_owned(), known);
    }

    /// Has the DNS give these addresses of `host`, and no answer for the others.
    pub fn a_partly(&self, host: &str, addresses: &[IpAddr]) {
        let known = HostAddresses {
            found: addresses.to_vec(),
            missing: Some("timed out".to_owned()),
        };
        self.world().addresses.insert(host.to_owned(), known);
    }

    /// Has the DNS answer `count` times more for the servers of `domain`, and
    /// then take its time until this is called again.
    pub fn answers(&self, domain: &str, count: usize) {
        self.world().lookups.insert(domain.to_owned(), count);
    }

    /// Whether the DNS gave all those answers for `domain`.
    pub fn is_silent(&self, domain: &str) -> bool {
        self.world().lookups.get(domain) == Some(&0)
    }

    fn may_answer(&self, domain: &DomainName) -> bool {
        match self.world().lookups.get_mut(domain.as_str()) {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }

    /// Gives `domain` a policy of `mode` for `hosts`.
    pub fn policy(&self, domain: &str, mode: MtaStsMode, hosts: &[&str]) {
        let found = Applied {
            policy: Some(policy(mode, hosts)),
            ..none_found()
        };
        self.found(domain, found);
    }

    /// Has the policy of `domain` be `found`.
    pub fn found(&self, domain: &str, found: Applied) {
        let found = Asked::Found(found);
        self.world().policies.insert(domain.to_owned(), found);
    }

    /// Has the policy kept for `domain` be one that cannot be read.
    pub fn unreadable(&self, domain: &str) {
        let domain = domain.to_owned();
        self.world().policies.insert(domain, Asked::Unreadable);
    }

    /// Has the policy of `domain` not come until another is said.
    pub fn silent_policy(&self, domain: &str) {
        let domain = domain.to_owned();
        self.world().policies.insert(domain, Asked::Nothing);
    }

    /// Has the system trust `authorities`, or have none that can be read.
    pub fn trust(&self, authorities: Option<TrustAnchors>) {
        self.world().authorities = authorities;
    }

    pub fn peer(&self, address: IpAddr, peer: Peer) {
        self.world().hosts.insert(address, Host::Peer(peer));
    }

    pub fn refuse(&self, address: IpAddr) {
        self.world().hosts.insert(address, Host::Refuses);
    }

    pub fn dead(&self, address: IpAddr) {
        self.world().hosts.insert(address, Host::Dead);
    }

    /// Makes `address` one of this host.
    pub fn own(&self, address: IpAddr) {
        self.world().own.insert(address);
    }

    /// Whether the DNS has nobody to ask yet, as when a server starts.
    pub fn starts(&self, is_starting: bool) {
        self.world().is_starting = is_starting;
    }

    /// Has every connection made from now on panic, or none.
    pub fn panic(&self, panics: bool) {
        self.world().panics = panics;
    }

    /// A domain with one server of its own at `host`, which is `peer`.
    pub fn domain(&self, domain: &str, host: u8, peer: Peer) {
        let server = format!("mx.{domain}");
        self.mx(domain, &[(10, &server)]);
        self.a(&server, &[address(host)]);
        self.peer(address(host), peer);
    }

    pub fn heard(&self) -> Vec<Conversation> {
        self.world().heard.clone()
    }

    pub fn dialed(&self) -> Vec<IpAddr> {
        self.world().dialed.clone()
    }

    fn note(&self, number: usize, note: impl FnOnce(&mut Conversation)) {
        note(&mut self.world().heard[number]);
    }

    /// A connection to `peer`, whose conversation is kept.
    pub fn connect_to(&self, peer: Peer, to: Option<IpAddr>, from: Option<IpAddr>) -> DuplexStream {
        let (near, far) = tokio::io::duplex(64 * 1024);
        self.answer(peer, to, from, far);
        near
    }

    /// Has `peer` talk over `stream`, and keeps what is said.
    pub fn answer(
        &self,
        peer: Peer,
        to: Option<IpAddr>,
        from: Option<IpAddr>,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) {
        let mut world = self.world();
        let number = world.heard.len();
        world.heard.push(Conversation {
            address: to,
            source: from,
            ..Conversation::default()
        });
        drop(world);
        tokio::spawn(converse(self.clone(), number, peer, stream));
    }
}

impl Network for Net {
    type Stream = DuplexStream;

    async fn ready(&self) {
        while self.world().is_starting {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    async fn servers_of(&self, domain: &DomainName) -> (Dns, String) {
        while !self.may_answer(domain) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let world = self.world();
        let known = world.mail.get(domain.as_str()).cloned();
        let end = world.ends.get(domain.as_str()).cloned();
        (
            known.unwrap_or(Dns::Insecure(Found::Absent(Absence::Name))),
            end.unwrap_or_else(|| domain.to_string()),
        )
    }

    async fn dane(&self, host: &DomainName) -> Result<Dane, Undecided> {
        let mut world = self.world();
        world.asked.push(host.to_string());
        if let Some(known) = world.dane.get(host.as_str()) {
            return known.clone();
        }
        // Whether a host is signed is told by its addresses.
        match world.addresses.get(host.as_str()) {
            Some(HostAddresses {
                found,
                missing: Some(reason),
            }) if found.is_empty() => Err(Undecided::Unavailable {
                reason: reason.clone(),
            }),
            _ => Ok(Dane::DoesNotApply),
        }
    }

    async fn addresses_of(&self, host: &DomainName) -> HostAddresses {
        let known = self.world().addresses.get(host.as_str()).cloned();
        known.unwrap_or_default()
    }

    async fn policy_of(&self, domain: &DomainName) -> Result<Arc<Applied>, KeepError> {
        self.world().asked.push(domain.to_string());
        loop {
            match self.world().policies.get(domain.as_str()) {
                None => return Ok(Arc::new(none_found())),
                Some(Asked::Found(found)) => return Ok(Arc::new(found.clone())),
                Some(Asked::Unreadable) => return Err(KeepError::new("damaged")),
                Some(Asked::Nothing) => {}
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    async fn authorities(&self) -> Result<TrustAnchors, TrustAnchorsError> {
        let known = self.world().authorities.clone();
        known.ok_or(TrustAnchorsError::NoBundle(Vec::new()))
    }

    fn is_own(&self, address: IpAddr) -> bool {
        self.world().own.contains(&address)
    }

    async fn connect(&self, to: IpAddr, from: Option<IpAddr>) -> io::Result<DuplexStream> {
        let (host, panics) = {
            let mut world = self.world();
            world.dialed.push(to);
            (world.hosts.get(&to).cloned(), world.panics)
        };
        assert!(!panics, "the test asked for it");
        match host {
            Some(Host::Peer(peer)) => Ok(self.connect_to(peer, Some(to), from)),
            Some(Host::Refuses) | None => Err(io::ErrorKind::ConnectionRefused.into()),
            Some(Host::Dead) => std::future::pending().await,
        }
    }
}

/// How a conversation ended.
enum Over<S> {
    Done,
    StartsTls(S),
}

async fn converse(
    net: Net,
    number: usize,
    peer: Peer,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) {
    let mut stream = BufReader::new(stream);
    let greeting = (peer.rule)(CONNECT).unwrap_or(Say::Reply("220 mx ESMTP".to_owned()));
    if say(&mut stream, greeting).await.is_none() {
        return;
    }
    let Ok(Over::StartsTls(stream)) = talk(&net, number, &peer, stream).await else {
        return;
    };
    let mut stream = stream.into_inner();
    match &peer.tls {
        Tls::None => {}
        Tls::Works(server) => talk_over_tls(&net, number, &peer, server, stream).await,
        Tls::ByLength {
            server,
            long,
            short,
        } => {
            // The type of a record, its version and its length, and the record.
            let mut record = vec![0; 5];
            if stream.read_exact(&mut record).await.is_err() {
                return;
            }
            let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
            record.resize(5 + length, 0);
            if stream.read_exact(&mut record[5..]).await.is_err() {
                return;
            }
            let shake = if length > LONG { long } else { short };
            net.note(number, |heard| heard.was_long = Some(length > LONG));
            let alert = match shake {
                Shake::Cut => return,
                Shake::Silent => {
                    pass_the_handshake_time().await;
                    return std::future::pending().await;
                }
                Shake::Version => 70,
                Shake::Alert => 40,
                Shake::Works | Shake::CutAfter | Shake::SilentAfter => {
                    let (read, write) = tokio::io::split(stream);
                    let stream = tokio::io::join(Cursor::new(record).chain(read), write);
                    let asked = Arc::new(Notify::new());
                    let peer = match shake {
                        Shake::CutAfter => peer.clone().but(|_| Some(Say::Close)),
                        Shake::SilentAfter => {
                            let asked = Arc::clone(&asked);
                            peer.clone().but(move |_| {
                                asked.notify_one();
                                Some(Say::Silence)
                            })
                        }
                        _ => peer.clone(),
                    };
                    let time_passes = async {
                        asked.notified().await;
                        pass_the_handshake_time().await;
                        std::future::pending::<()>().await;
                    };
                    tokio::select! {
                        () = talk_over_tls(&net, number, &peer, server, stream) => {}
                        () = time_passes => {}
                    }
                    return;
                }
            };
            let _ = stream.write_all(&[21, 3, 1, 0, 2, 2, alert]).await;
        }
        Tls::Old => {
            // Once the client said hello. An alert, fatal: protocol_version.
            let _ = stream.read(&mut [0; 1_024]).await;
            let _ = stream.write_all(&[21, 3, 1, 0, 2, 2, 70]).await;
        }
    }
}

/// Has the time go by that a handshake may take. The client waits for an answer,
/// in the same thread.
async fn pass_the_handshake_time() {
    tokio::time::pause();
    tokio::time::advance(OUTBOUND_HANDSHAKE_TIMEOUT).await;
    tokio::time::resume();
}

async fn talk_over_tls(
    net: &Net,
    number: usize,
    peer: &Peer,
    server: &ServerTls,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) {
    let serves = Serves::Smtp {
        mail_host: &name(PEER_HOST),
    };
    if let Ok(Accepted::Stream(stream)) = server.accept(stream, serves).await {
        net.note(number, |heard| heard.is_over_tls = true);
        let _ = talk(net, number, peer, BufReader::new(*stream)).await;
    }
}

/// Does what `what` says; `None` when that ends the conversation.
async fn say<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    what: Say,
) -> Option<()> {
    match what {
        Say::Once(gate, text) => {
            gate.passed().await;
            Box::pin(say(stream, Say::Reply(text))).await
        }
        Say::Reply(text) => {
            let sent = stream.write_all(format!("{text}\r\n").as_bytes()).await;
            sent.and(stream.flush().await).ok()
        }
        Say::Silence => std::future::pending().await,
        Say::Close => None,
    }
}

async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
    net: &Net,
    number: usize,
    peer: &Peer,
    mut stream: BufReader<S>,
) -> io::Result<Over<BufReader<S>>> {
    let mut accepted = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Ok(Over::Done);
        }
        let line = line.trim_end_matches("\r\n").to_owned();
        net.note(number, |heard| heard.lines.push(line.clone()));
        let verb = line.split([' ', ':']).next().unwrap_or_default();
        let usual = match verb {
            "EHLO" => {
                let lines: Vec<&str> = std::iter::once("mx.peer.example")
                    .chain(peer.offers.iter().map(String::as_str))
                    .collect();
                let last = lines.len() - 1;
                let lines = lines.iter().enumerate();
                let lines = lines.map(|(at, line)| match at == last {
                    true => format!("250 {line}"),
                    false => format!("250-{line}"),
                });
                lines.collect::<Vec<_>>().join("\r\n")
            }
            "STARTTLS" => "220 go on".to_owned(),
            "DATA" if accepted == 0 => "554 no valid recipients".to_owned(),
            "DATA" => "354 go on".to_owned(),
            "QUIT" => "221 bye".to_owned(),
            _ => "250 ok".to_owned(),
        };
        let what = (peer.rule)(&line).unwrap_or(Say::Reply(usual));
        let is = |code: &str| matches!(&what, Say::Reply(text) if text.starts_with(code));
        match verb {
            "MAIL" | "RSET" => accepted = 0,
            "RCPT" => accepted += usize::from(is("2")),
            _ => {}
        }
        let (begins, starts_tls) = (verb == "DATA" && is("3"), verb == "STARTTLS" && is("2"));
        if say(&mut stream, what).await.is_none() || verb == "QUIT" {
            return Ok(Over::Done);
        }
        if starts_tls {
            return Ok(Over::StartsTls(stream));
        }
        if begins {
            let mut body = String::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await? == 0 {
                    return Ok(Over::Done);
                }
                if line == ".\r\n" {
                    break;
                }
                body += &line;
            }
            net.note(number, |heard| heard.bodies.push(body));
            let what = (peer.rule)(END).unwrap_or(Say::Reply("250 ok queued as A1b2".to_owned()));
            if say(&mut stream, what).await.is_none() {
                return Ok(Over::Done);
            }
        }
    }
}

/// What a test learns of the events.
#[derive(Clone, Default)]
pub struct Counts(Arc<Mutex<Vec<String>>>);

impl Counts {
    pub fn of(&self, begins: &str) -> usize {
        let events = self.0.lock().unwrap();
        events
            .iter()
            .filter(|event| event.starts_with(begins))
            .count()
    }

    /// How many recipients ended since a Suppression list has them.
    pub fn suppressed(&self) -> usize {
        let events = self.0.lock().unwrap();
        events.iter().filter(|event| *event == "Suppressed").count()
    }

    /// How many connections failed that were made with `way`.
    pub fn failed_with(&self, way: TlsWay) -> usize {
        let events = self.0.lock().unwrap();
        let ends = format!(", {way:?})");
        let failed = events
            .iter()
            .filter(|event| event.starts_with("Connected(Failed") && event.ends_with(&ends));
        failed.count()
    }

    /// How many recipients ended because their time was over.
    pub fn expired(&self) -> usize {
        let events = self.0.lock().unwrap();
        let expired = events
            .iter()
            .filter(|event| event.contains("is_expired: true"));
        expired.count()
    }
}

/// A queue, and the delivery of its mail.
pub struct Stage {
    pub scratch: Scratch,
    pub net: Net,
    pub clock: Arc<ManualClock>,
    pub outbound: Arc<Outbound>,
    pub fallbacks: Arc<TlsFallbacks>,
    pub counts: Counts,
    pub is_on: Arc<Mutex<bool>>,
    pub sources: Arc<Mutex<Sources>>,
    pub hosted: Arc<Mutex<BTreeSet<DomainName>>>,
    pub signer: Arc<Signer>,
    pub identities: Arc<Identities>,
    pub unsubscribes: Arc<Unsubscribes>,
    /// Whether all the recipients share a return path, as those of no Sending
    /// identity may.
    pub shares_return_path: Arc<AtomicBool>,
    /// Whether a key signs the bounce tokens.
    pub has_key: Arc<AtomicBool>,
    /// What the settings say of TLS.
    pub policy: Arc<Mutex<PolicyText>>,
    stop: CancellationToken,
    patience: Arc<Mutex<Duration>>,
    worker: Option<JoinHandle<()>>,
    /// How many recipients were queued: a store gives their records the
    /// numbers from 1.
    queued: Mutex<u64>,
}

pub fn registry() -> Registry {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        // Whoever signs looks there whether the domain of an author is hosted.
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        // Whoever releases a message asks whether it is List mail.
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
        .family::<QueueFamily>();
    registry.build().expect("a registry")
}

/// The links of the List mail of `identities`, which leaves through `outbound`.
pub async fn unsubscribes(
    store: &Store,
    identities: &Arc<Identities>,
    outbound: &Arc<Outbound>,
) -> Arc<Unsubscribes> {
    let keys = UnsubscribeKeys::load(store, store.prune_time_unix_ms().unwrap_or(0)).await;
    let keys = Arc::new(keys.expect("loaded"));
    let (identities, outbound) = (Arc::clone(identities), Arc::clone(outbound));
    Arc::new(Unsubscribes::new(identities, keys, outbound))
}

/// Who signs the mail where no domain is hosted: nobody, whatever its author.
pub fn nobody_signs() -> Arc<Signer> {
    Arc::new(Signer::new(
        Arc::new(DkimKeys::default()),
        Arc::new(NoAlerts),
    ))
}

/// A message to `recipients` with `text`.
pub fn message(
    recipients: &[&str],
    text: &[u8],
    tls: TlsRequirement,
    now: i64,
) -> OutboundMessage<impl Fn() -> Cursor<Vec<u8>> + use<>> {
    let text = text.to_vec();
    let recipient = |address: &str| Recipient {
        address: address.to_owned(),
        notify: None,
        original: None,
    };
    OutboundMessage {
        source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
        kind: SendingIdentityType::Transactional,
        envelope: Envelope {
            peer: address(10),
            hello: "client.example.org".to_owned(),
            client: OriginalClient {
                address: None,
                helo: None,
            },
            received_id: "a2b3c4d5e6f7".to_owned(),
            received: vec!["from client.example.org".to_owned(), "by mail".to_owned()],
            size: text.len() as u64,
            sender: Some("sender@example.org".to_owned()),
            smtputf8: false,
            returned: None,
            id: None,
            recipients: Vec::new(),
        },
        recipients: recipients
            .iter()
            .map(|to| OutboundRecipient {
                recipient: recipient(to),
                route: Route::External,
            })
            .collect(),
        findings: Findings::default(),
        tls,
        submitted_at_unix_ms: now,
        expires_at_unix_ms: now + i64::try_from(LIFE.as_millis()).expect("small"),
        body: move || Cursor::new(text.clone()),
    }
}

/// The token of `delivery`, which the worker takes as it is.
pub fn token(delivery: DeliveryId) -> BounceToken {
    BounceToken::signed(1, delivery, |_| [0xa5; BounceToken::MAC_BYTES])
}

/// The return path of `number` for a message of an author at `domain`.
pub fn return_path(number: u64, domain: &str) -> ReturnPath {
    ReturnPath {
        token: token(delivery(number)),
        domain: Arc::new(name(domain)),
    }
}

pub fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

impl Stage {
    /// A queue nobody delivers from yet.
    pub async fn open(test: &str) -> Self {
        let intents = IntentRegistry::builder().build().expect("no handler");
        Self::open_with(test, registry(), intents).await
    }

    /// The same, in a store with what `registry` holds.
    pub async fn open_with(test: &str, registry: Registry, intents: IntentRegistry) -> Self {
        let directory = std::env::temp_dir();
        let scratch = Scratch::open_with(directory, test, registry, intents).await;
        let clock = Arc::new(ManualClock::new(SystemClock.now_unix_ms()));
        let identities = Identities::load(&scratch.store).await.expect("loaded");
        let identities = Arc::new(identities);
        let outbound = Arc::new(Outbound::new(Arc::clone(&clock) as _));
        let unsubscribes = unsubscribes(&scratch.store, &identities, &outbound).await;
        Self {
            identities,
            unsubscribes,
            scratch,
            net: Net::default(),
            outbound,
            fallbacks: Arc::default(),
            clock,
            counts: Counts::default(),
            is_on: Arc::new(Mutex::new(true)),
            sources: Arc::default(),
            hosted: Arc::default(),
            signer: nobody_signs(),
            shares_return_path: Arc::default(),
            has_key: Arc::new(AtomicBool::new(true)),
            policy: Arc::default(),
            stop: CancellationToken::new(),
            patience: Arc::default(),
            worker: None,
            queued: Mutex::new(0),
        }
    }

    /// The same, with its worker at work.
    pub async fn start(test: &str) -> Self {
        let mut stage = Self::open(test).await;
        stage.deliver(Duration::from_secs(60));
        stage
    }

    /// Starts the worker, whose attempts have `patience` at a stop.
    pub fn deliver(&mut self, patience: Duration) {
        self.deliver_over(self.net.clone(), patience);
    }

    /// The same over `network`, in place of that of the test.
    pub fn deliver_over(&mut self, network: impl Network, patience: Duration) {
        let (is_on, sources) = (Arc::clone(&self.is_on), Arc::clone(&self.sources));
        let (hosted, counts) = (Arc::clone(&self.hosted), self.counts.clone());
        let shares_return_path = Arc::clone(&self.shares_return_path);
        let has_key = Arc::clone(&self.has_key);
        let site = Site {
            mail_host: name(MAIL_HOST),
            is_on: Box::new(move || *is_on.lock().unwrap()),
            sources: Box::new(move || *sources.lock().unwrap()),
            is_hosted: Box::new(move |domain| hosted.lock().unwrap().contains(domain)),
            signer: Arc::clone(&self.signer),
            bounce_token: Box::new(move |delivery| {
                let delivery = match shares_return_path.load(Ordering::Relaxed) {
                    true => DeliveryId::from_allocated(NonZeroU64::MIN),
                    false => delivery,
                };
                Ok(has_key.load(Ordering::Relaxed).then(|| token(delivery)))
            }),
            unsubscribes: Arc::clone(&self.unsubscribes),
            web_host: name(WEB_HOST),
            happened: Box::new(move |event| {
                let event = match event {
                    Event::Open(_) | Event::Waiting(_) => return,
                    event => format!("{event:?}"),
                };
                counts.0.lock().unwrap().push(event);
            }),
        };
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        let policy = Arc::clone(&self.policy);
        let worker = Delivery::new(
            Arc::clone(&self.scratch.store),
            Arc::clone(&self.outbound),
            Arc::clone(&self.fallbacks),
            Arc::clone(&clock),
            ClientTls::new(Arc::new(move || policy.lock().unwrap().clone()), clock),
            network,
            site,
        );
        self.stop = CancellationToken::new();
        let stop = self.stop.clone();
        *self.patience.lock().unwrap() = patience;
        let patience = Arc::clone(&self.patience);
        let patience = move || *patience.lock().unwrap();
        self.worker = Some(tokio::spawn(worker.run(stop, patience)));
    }

    /// Queues `text` for `recipients`, and returns the number of the first one.
    pub async fn send(&self, recipients: &[&str], text: &str) -> u64 {
        self.queue(message(
            recipients,
            text.as_bytes(),
            TlsRequirement::Opportunistic,
            self.clock.now_unix_ms(),
        ))
        .await
    }

    pub async fn queue(&self, message: OutboundMessage<impl Fn() -> Cursor<Vec<u8>>>) -> u64 {
        let count = message.recipients.len() as u64;
        let store = &self.scratch.store;
        let actor = Actor::new(Principal::System);
        let queued = submit(store, actor, message, |_, batch| {
            store.submit(DatabaseName::Queue, batch)
        });
        queued.await.expect("queued");
        let mut number = self.queued.lock().unwrap();
        *number += count;
        self.outbound.queued();
        *number + 1 - count
    }

    pub async fn record(&self, number: u64) -> DeliveryRecord {
        let found = delivery_record(&self.scratch.store, delivery(number)).await;
        found.expect("read").expect("there")
    }

    /// The record of `number` once it is not `status` any more.
    pub async fn once_not(&self, number: u64, status: DeliveryStatus) -> DeliveryRecord {
        // A minute at least, whatever a peer does to the time ([`Shake::Silent`]).
        for _ in 0..30_000 {
            let record = self.record(number).await;
            if record.status != status {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{number} stays {status:?}")
    }

    /// The record of `number` once an attempt was made.
    pub async fn tried(&self, number: u64) -> DeliveryRecord {
        self.once_not(number, DeliveryStatus::Queued).await
    }

    /// The addresses `number` was tried at, once there are `count`: they are
    /// written after the results.
    pub async fn addresses(&self, number: u64, count: usize) -> Vec<Attempt> {
        // What is in the journal is committed once in a while, by this clock.
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        for _ in 0..30_000 {
            let due = self.scratch.store.commit_due_journals().await;
            due.expect("committed");
            let found = attempts(&self.scratch.store, delivery(number)).await;
            let found = found.expect("read");
            if found.len() >= count {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{number} was not tried at {count} addresses");
    }

    /// Ends the life of `number`, which waits, and returns its record.
    pub async fn outlive(&self, number: u64) -> DeliveryRecord {
        self.elapse(LIFE);
        let now = self.clock.now_unix_ms();
        loop {
            let record = self.record(number).await;
            if record.status != DeliveryStatus::Deferred {
                return record;
            }
            let expired = self.outbound.expire(&self.scratch.store, now).await;
            expired.expect("committed");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Moves the clock on, and has the worker look.
    pub fn elapse(&self, time: Duration) {
        self.clock.elapse(time);
        self.outbound.queued();
    }

    /// Stops the worker, and cuts the attempts it has.
    pub async fn stop_now(&mut self) {
        *self.patience.lock().unwrap() = Duration::ZERO;
        self.stop().await;
    }

    /// Stops the worker and waits for its end.
    pub async fn stop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker.await.expect("no panic");
        }
    }
}

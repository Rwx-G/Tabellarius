//! A network of mail servers in memory, each of which answers as a test says,
//! and a queue whose mail is delivered to them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_dns::rdata::MX;
use tabellarius_dns::{Absence, Answer as Dns, Found, HostAddresses, RData};
use tabellarius_identity::DkimKeys;
use tabellarius_queue::{
    Attempt, DeliveryRecord, DeliveryStatus, Envelope, Findings, Outbound, OutboundMessage,
    OutboundRecipient, QueueFamily, Recipient, Route, Source, TlsRequirement, attempts,
    delivery_record, submit,
};
use tabellarius_smtp::outbound::{Delivery, Event, Network, Signer, Site, Sources};
use tabellarius_store::{
    DatabaseName, IntentRegistry, JOURNAL_COMMIT_INTERVAL, KeyringFamily, Registry, SequenceFamily,
};
use tabellarius_tls::{Accepted, Certificates, ClientTls, PolicyText, ServerTls, Serves};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::certificate::issue;
use crate::scratch::Scratch;

/// The name of this server.
pub const MAIL_HOST: &str = "mail.example.org";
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

/// A server of TLS with a certificate nobody vouches for.
pub fn works() -> Tls {
    let certificates = Arc::new(Certificates::default());
    let host = name("unrelated.example.net");
    certificates.replace([(host.clone(), issue(&host).0)]);
    let policy = Arc::new(PolicyText::default);
    Tls::Works(Arc::new(ServerTls::new(
        policy,
        Arc::new(SystemClock),
        certificates,
    )))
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
}

impl Conversation {
    /// How many commands begin with `verb`.
    pub fn count(&self, verb: &str) -> usize {
        let lines = self.lines.iter();
        lines.filter(|line| line.starts_with(verb)).count()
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

    async fn servers_of(&self, domain: &DomainName) -> Dns {
        while !self.may_answer(domain) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let known = self.world().mail.get(domain.as_str()).cloned();
        known.unwrap_or(Dns::Insecure(Found::Absent(Absence::Name)))
    }

    async fn addresses_of(&self, host: &DomainName) -> HostAddresses {
        let known = self.world().addresses.get(host.as_str()).cloned();
        known.unwrap_or_default()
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
        Tls::Works(server) => {
            let serves = Serves::Smtp {
                mail_host: &name("unrelated.example.net"),
            };
            if let Ok(Accepted::Stream(stream)) = server.accept(stream, serves).await {
                net.note(number, |heard| heard.is_over_tls = true);
                let _ = talk(&net, number, &peer, BufReader::new(*stream)).await;
            }
        }
        Tls::Old => {
            // Once the client said hello. An alert, fatal: protocol_version.
            let _ = stream.read(&mut [0; 1_024]).await;
            let _ = stream.write_all(&[21, 3, 1, 0, 2, 2, 70]).await;
        }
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
    pub counts: Counts,
    pub is_on: Arc<Mutex<bool>>,
    pub sources: Arc<Mutex<Sources>>,
    pub hosted: Arc<Mutex<BTreeSet<DomainName>>>,
    pub signer: Arc<Signer>,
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
        .family::<QueueFamily>();
    registry.build().expect("a registry")
}

/// Who signs the mail where no domain has a key, and no message an author whose
/// domain could be looked for.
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
        Self {
            scratch,
            net: Net::default(),
            outbound: Arc::new(Outbound::new(Arc::clone(&clock) as _)),
            clock,
            counts: Counts::default(),
            is_on: Arc::new(Mutex::new(true)),
            sources: Arc::default(),
            hosted: Arc::default(),
            signer: nobody_signs(),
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
        let (is_on, sources) = (Arc::clone(&self.is_on), Arc::clone(&self.sources));
        let (hosted, counts) = (Arc::clone(&self.hosted), self.counts.clone());
        let site = Site {
            mail_host: name(MAIL_HOST),
            is_on: Box::new(move || *is_on.lock().unwrap()),
            sources: Box::new(move || *sources.lock().unwrap()),
            is_hosted: Box::new(move |domain| hosted.lock().unwrap().contains(domain)),
            signer: Arc::clone(&self.signer),
            happened: Box::new(move |event| {
                let event = match event {
                    Event::Open(_) | Event::Waiting(_) => return,
                    event => format!("{event:?}"),
                };
                counts.0.lock().unwrap().push(event);
            }),
        };
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        let worker = Delivery::new(
            Arc::clone(&self.scratch.store),
            Arc::clone(&self.outbound),
            Arc::clone(&clock),
            ClientTls::new(Arc::new(PolicyText::default), clock),
            self.net.clone(),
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
        let waited = async {
            loop {
                let record = self.record(number).await;
                if record.status != status {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(60), waited).await;
        waited.expect("it changes in time")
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

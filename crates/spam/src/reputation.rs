//! The reputation services in use (FR-16, AD-29): which of the catalog are, and
//! what they say.
//!
//! A service is in use about one kind of thing when it is switched on, its terms
//! allow it, and its last self-test about that kind passed. Until the first test
//! ends it is not asked. So one that refuses this host, that closed, or whose
//! test entry is wrong in the catalog, says nothing of anybody.
//!
//! # A service that begins to list everything
//!
//! An hour goes by between two tests, and a refusal is for good. So before an
//! address counts as one to refuse, the service is asked about the entry it may not
//! have, which is remembered for [`REPUTATION_CLEAN_REMEMBERED`]. One that has it
//! is out of use at once, with its alert, and a test is made: whether it comes back
//! is for the tests to say. One that does not say so refuses nobody.
//!
//! # Nobody switches a service off from outside
//!
//! Each service has turns of its own for each kind of thing it is asked about.
//! What a message is made of, which its author chooses, never takes the turns of
//! the question about the address it came from; and one message has a few of
//! those of its kind. A test takes no turn.
//!
//! # What is not known is said
//!
//! [`Opinion`] tells a thing that is not listed from one nothing was said of
//! ([`Opinion::Unavailable`]) and from one nobody was asked about
//! ([`Opinion::NotAsked`]). Neither of these is a clean answer.
//! [`Opinion::against`] says what counts against a message.
//!
//! # What a caller need not know
//!
//! A layer gives all it wants to know of one message at once, with the time by which
//! it has to know when that is less than a layer has. Everything is asked at the same
//! time, and is over within that time.
//! It leaves out what no service is to learn: an address that is not public,
//! and the domains of this server. It writes each domain as each service holds
//! it, and asks once about what comes several times.
//!
//! The address of a client is asked about before its message is there, with
//! [`ClientChecks`](crate::ClientChecks), which are told each answer as it comes.
//!
//! # A service that is silent holds nobody
//!
//! A recipient waits for the services that refuse clients. One that let the last
//! [`REPUTATION_LATE_ANSWERS_MAX`] of these waits go by is not waited for. It is
//! asked all the same, and its next answer in time is what ends that: no clock
//! is, and no answer a cache gave in its place.

use std::collections::BTreeSet;
use std::fmt;
use std::future::poll_fn;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;
use std::time::Duration;

use tabellarius_dns::Dns;
/// What an [`Ask`] takes and gives.
pub use tabellarius_dns::{
    BlocklistAnswer, FileDigest, FileHasher, Question, TestResult, Unusable,
};
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::egress::reputation::{
    Allowed, Asked, Class, InstallType, Reading, Service, Source, Standing, Switch,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    CLIENT_CHECKS_AT_ONCE, REPUTATION_ASKED_PER_MESSAGE_MAX, REPUTATION_CLEAN_REMEMBERED,
    REPUTATION_CLEAN_SILENCE_REMEMBERED, REPUTATION_LATE_ANSWERS_MAX, REPUTATION_LOOKUP_TIME_MAX,
    REPUTATION_LOOKUPS_AT_ONCE, REPUTATION_LOOKUPS_PER_MESSAGE, REPUTATION_TEST_INTERVAL,
    REPUTATION_TEST_RETRY_INTERVAL, REPUTATION_TURN_WAIT_MAX, SMTP_LISTING_WAIT_MAX,
};
use tabellarius_types::reach::is_public;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::compute::{SidePanic, now};

/// What an [`Ask`] gives later.
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asks the services. [`Dns`] does.
pub trait Ask: Send + Sync {
    /// Waits until a question has somebody to go to.
    fn ready(&self) -> Pending<'_, ()>;

    /// Whether `service`, asked with `key` or without one, answers this host
    /// about `asked`; none when it is not asked about that.
    fn test<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>>;

    /// The half of [`Ask::test`] that finds a service which lists everything: whether
    /// it holds what none may hold.
    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>>;

    /// What `service`, asked with `key` or without one, says about `question`;
    /// none when it is not asked about such a thing.
    fn ask<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>>;
}

impl Ask for Dns {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(self.first_check())
    }

    fn test<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(self.test_reputation(service, key, asked))
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(self.test_reputation_clean(service, key, asked))
    }

    fn ask<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(self.reputation(service, key, question))
    }
}

/// The key of a provider, read where a question is asked and shown nowhere.
pub trait Key: Send + Sync {
    /// The key.
    fn expose(&self) -> &str;
}

/// What the Operator wants of a service.
#[derive(Clone)]
pub struct Wanted {
    /// What the server is used for.
    pub install_type: InstallType,
    /// The switch of the service.
    pub switch: Switch,
    /// The key there is for it.
    pub key: Option<Arc<dyn Key>>,
}

impl Wanted {
    /// Whether `service` is to be asked.
    pub fn standing(&self, service: &Service) -> Standing {
        service.standing(self.install_type, self.switch, self.key.is_some())
    }

    fn key(&self) -> Option<&str> {
        self.key.as_deref().map(Key::expose)
    }
}

impl PartialEq for Wanted {
    fn eq(&self, other: &Self) -> bool {
        self.install_type == other.install_type
            && self.switch == other.switch
            && self.key() == other.key()
    }
}

/// Without the key.
impl fmt::Debug for Wanted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Wanted")
            .field("install_type", &self.install_type)
            .field("switch", &self.switch)
            .finish_non_exhaustive()
    }
}

/// What a [`Reputation`] is made of.
pub struct Settings {
    /// The services there are.
    pub catalog: &'static [Service],
    /// What asks them.
    pub asks: Arc<dyn Ask>,
    /// Reads what the Operator wants of one of them now.
    pub wanted: Box<dyn Fn(&'static Service) -> Wanted + Send + Sync>,
    /// Tells that `wanted` may have changed.
    pub changes: watch::Receiver<u64>,
    /// Where the alerts go.
    pub alerts: Arc<dyn AlertSink>,
    /// The clock dating the tests.
    pub clock: Arc<dyn Clock>,
    /// Whether a domain is one of this server, whose names no service learns.
    pub is_hosted: Box<dyn Fn(&DomainName) -> bool + Send + Sync>,
    /// Told each lookup by its service and what came of it, never what it was
    /// about.
    pub counted: Box<dyn Fn(&'static Service, Counted) + Send + Sync>,
}

/// What came of a lookup, as it is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    /// The thing is listed.
    Listed,
    /// The service says something of it that is nothing bad.
    Noted,
    /// It is not listed.
    NotListed,
    /// The service refused to answer this host.
    Refused,
    /// It answered with a code it does not document.
    Undocumented,
    /// It gave no answer, or none in time.
    NoAnswer,
    /// It was not asked: too many lookups were under way, for as long as whoever
    /// wanted to know waited.
    NoTurn,
}

impl Counted {
    /// Each of them.
    pub const ALL: &'static [Counted] = &[
        Counted::Listed,
        Counted::Noted,
        Counted::NotListed,
        Counted::Refused,
        Counted::Undocumented,
        Counted::NoAnswer,
        Counted::NoTurn,
    ];
}

/// What there is to know of one message. What is left empty is not asked about.
#[derive(Clone, Copy, Default)]
pub struct Subjects<'a> {
    /// The address of the client that sent it.
    pub address: Option<IpAddr>,
    /// The domains it names, those that say the most first.
    pub domains: &'a [DomainName],
    /// The files it carries, in the same order.
    pub files: &'a [FileDigest],
}

/// What the services say of the [`Subjects`] of a message.
#[derive(Clone, PartialEq, Eq)]
pub struct Said {
    /// Of the address.
    pub address: Vec<Answer>,
    /// Of the domains.
    pub domains: About<DomainName>,
    /// Of the files.
    pub files: About<FileDigest>,
}

/// What the services say of the domains, or of the files, of a message.
#[derive(Clone, PartialEq, Eq)]
pub struct About<T> {
    /// Each of them once, in the order they were given, with what each service
    /// says.
    pub each: Vec<(T, Vec<Answer>)>,
    /// How many others nobody was asked about, for the message has more than
    /// [`REPUTATION_ASKED_PER_MESSAGE_MAX`]. Nothing is known of them, and its
    /// author chose their number.
    pub left_out: usize,
}

/// What one service says of one thing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The service.
    pub service: &'static Service,
    /// What it says.
    pub opinion: Opinion,
}

/// What a service says of a thing, or why it says nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opinion {
    /// It lists it as something bad.
    Listed(Confidence),
    /// It says something of it that is nothing bad, as that its links count
    /// clicks. This is no sign against it.
    Noted,
    /// It does not list it.
    NotListed,
    /// It was asked, and gave nothing that can be used.
    Unavailable,
    /// It was not asked. This is no sign of anything, neither about the thing
    /// nor about the service.
    NotAsked(NotAsked),
}

impl Opinion {
    /// How much this counts against the thing; none when it does not.
    pub const fn against(&self) -> Option<Confidence> {
        match self {
            Opinion::Listed(confidence) => Some(*confidence),
            Opinion::Noted | Opinion::NotListed | Opinion::Unavailable | Opinion::NotAsked(_) => {
                None
            }
        }
    }

    /// Whether the service may well say something else of the same thing soon: it
    /// is there and had no answer, or is out of use until a test passes.
    pub(crate) const fn is_passing(&self) -> bool {
        match self {
            Opinion::Unavailable => true,
            Opinion::NotAsked(why) => match why {
                NotAsked::NotTested | NotAsked::TestFailed | NotAsked::NoTurn => true,
                NotAsked::Off
                | NotAsked::WithoutKey
                | NotAsked::NotPublic
                | NotAsked::Hosted
                | NotAsked::NotAName => false,
            },
            Opinion::Listed(_) | Opinion::Noted | Opinion::NotListed => false,
        }
    }

    /// The one that stands for `self` and `other`, two answers about one domain:
    /// what is known to be bad first, and what is known to be clean last.
    fn or(self, other: Self) -> Self {
        let rank = |opinion: &Self| match opinion {
            Opinion::Listed(Confidence::High) => 0,
            Opinion::Listed(Confidence::Low) => 1,
            Opinion::Noted => 2,
            Opinion::Unavailable => 3,
            Opinion::NotAsked(_) => 4,
            Opinion::NotListed => 5,
        };
        if rank(&other) < rank(&self) {
            other
        } else {
            self
        }
    }
}

/// How sure a listing is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// It counts among other signs, and refuses nothing.
    Low,
    /// The operator recommends to refuse the thing.
    High,
}

/// Why a service was not asked about a thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// It is off.
    Off,
    /// It is switched on, and cannot be asked without a key.
    WithoutKey,
    /// Its first test, or that with another key, has not ended.
    NotTested,
    /// Its last test failed.
    TestFailed,
    /// Too many other lookups were under way.
    NoTurn,
    /// No host of the Internet has this address.
    NotPublic,
    /// The domain is one of this server, or below one.
    Hosted,
    /// It makes no name the DNS can hold, being too long for instance.
    NotAName,
}

/// A service as it stands.
#[derive(Clone, Debug)]
pub struct ServiceState {
    /// The service.
    pub service: &'static Service,
    /// Whether it is to be asked.
    pub standing: Standing,
    /// Its switch.
    pub switch: Switch,
    /// What its terms allow the Install type.
    pub allowed: Allowed,
    /// Where it stands about each kind of thing it is asked about.
    pub kinds: Vec<(Asked, KindState)>,
    /// When its last test ended, UTC Unix milliseconds.
    pub tested_at_unix_ms: Option<i64>,
}

/// Where a service stands about one kind of thing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KindState {
    /// No test of it has ended, as it is switched now.
    NotTested,
    /// It is in use.
    InUse,
    /// It is not, for its last test failed for this reason.
    Failed(String),
}

/// The reputation services of the server.
pub struct Reputation {
    asks: Arc<dyn Ask>,
    wanted: Box<dyn Fn(&'static Service) -> Wanted + Send + Sync>,
    changes: watch::Receiver<u64>,
    alerts: Arc<dyn AlertSink>,
    clock: Arc<dyn Clock>,
    is_hosted: Box<dyn Fn(&DomainName) -> bool + Send + Sync>,
    counted: Box<dyn Fn(&'static Service, Counted) + Send + Sync>,
    slots: Vec<Slot>,
    /// The addresses of the tests are public to no one.
    #[cfg(any(test, feature = "test-addresses"))]
    takes_any_address: bool,
}

/// One service.
struct Slot {
    service: &'static Service,
    /// The turns of each kind of thing it is asked about. The two kinds of
    /// addresses have the same ones.
    turns: Vec<(Asked, Arc<Semaphore>)>,
    /// What it said of what it may not have, for each of `turns`. Held while it is
    /// asked: the others wait for that answer.
    clean: Vec<Mutex<Clean>>,
    /// Its lookups under way: an alert about it is cleared after them.
    under_way: watch::Sender<usize>,
    /// The questions about a client, in a row, it did not answer while a
    /// recipient would have waited.
    late: AtomicU32,
    held: watch::Sender<Held>,
    /// The tests an Operator asked for so far.
    requests: watch::Sender<u64>,
}

/// What a service said of what it may not have.
#[derive(Default)]
struct Clean {
    /// Whether it said that it has not, and until when that stands.
    last: Option<(Instant, bool)>,
    /// When it last had it.
    failed: Option<Instant>,
}

#[derive(Default)]
struct Held {
    tested: Option<Tested>,
    /// How many of [`Slot::requests`] had their test.
    served: u64,
}

struct Tested {
    /// The key it was tested with: the zone of another one is another zone.
    key: Option<Arc<dyn Key>>,
    at_unix_ms: i64,
    /// What each kind of thing gave: nothing, or why it failed.
    results: Vec<(Asked, Option<String>)>,
}

impl Tested {
    fn is_of(&self, wanted: &Wanted) -> bool {
        self.key.as_deref().map(Key::expose) == wanted.key()
    }
}

impl Slot {
    fn new(service: &'static Service) -> Self {
        let of_addresses = Arc::new(Semaphore::new(CLIENT_CHECKS_AT_ONCE));
        let turns = service.asked.iter().map(|(asked, _)| {
            let turns = match asked {
                Asked::Ipv4 | Asked::Ipv6 => Arc::clone(&of_addresses),
                Asked::Domain | Asked::File(_) => {
                    Arc::new(Semaphore::new(REPUTATION_LOOKUPS_AT_ONCE))
                }
            };
            (*asked, turns)
        });
        Self {
            service,
            turns: turns.collect(),
            clean: service.asked.iter().map(|_| Mutex::default()).collect(),
            under_way: watch::Sender::new(0),
            late: AtomicU32::new(0),
            held: watch::Sender::default(),
            requests: watch::Sender::new(0),
        }
    }

    /// Counts a lookup as under way until what it returns is dropped.
    fn begin(&self) -> UnderWay<'_> {
        self.under_way.send_modify(|count| *count += 1);
        UnderWay(&self.under_way)
    }

    /// What comes of `answer`, one about the address of a client, noting whether
    /// it came while a recipient would have waited. One that is there at once came
    /// from a cache, and tells nothing of the service.
    async fn noting_the_time(
        &self,
        answer: impl Future<Output = Option<BlocklistAnswer>>,
    ) -> Option<BlocklistAnswer> {
        let mut answer = pin!(answer);
        let at_once = poll_fn(|context| Poll::Ready(answer.as_mut().poll(context)));
        if let Poll::Ready(answer) = at_once.await {
            return answer;
        }
        let Ok(answer) = timeout(SMTP_LISTING_WAIT_MAX, &mut answer).await else {
            // It stops there: only how far it is from the most counts.
            let count = |late: u32| Some(late.saturating_add(1));
            let _ = self
                .late
                .try_update(Ordering::Relaxed, Ordering::Relaxed, count);
            return answer.await;
        };
        // A failure that comes at once has nobody wait, and is no answer.
        let is_none = matches!(
            answer,
            None | Some(BlocklistAnswer::Unavailable(Unusable::NoAnswer))
        );
        if !is_none {
            self.late.store(0, Ordering::Relaxed);
        }
        answer
    }

    /// The key to ask about `asked` with, when the service is in use.
    fn in_use(&self, wanted: Wanted, asked: Asked) -> Result<Option<Arc<dyn Key>>, NotAsked> {
        match wanted.standing(self.service) {
            Standing::On => {}
            Standing::Off => return Err(NotAsked::Off),
            Standing::WithoutKey => return Err(NotAsked::WithoutKey),
        }
        let held = self.held.borrow();
        let tested = held.tested.as_ref().filter(|tested| tested.is_of(&wanted));
        let results = tested.iter().flat_map(|tested| &tested.results);
        match results.into_iter().find(|(kind, _)| *kind == asked) {
            Some((_, None)) => Ok(wanted.key),
            Some((_, Some(_))) => Err(NotAsked::TestFailed),
            None => Err(NotAsked::NotTested),
        }
    }
}

/// A lookup that waits for its turn. It is counted when it leaves without one,
/// with its session for instance.
struct Queued<'a> {
    reputation: &'a Reputation,
    service: &'static Service,
    has_its_turn: bool,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        if !self.has_its_turn {
            (self.reputation.counted)(self.service, Counted::NoTurn);
        }
    }
}

struct UnderWay<'a>(&'a watch::Sender<usize>);

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// The lookups one message needs: the place of the service, that of the kind of
/// thing in it, and the thing.
struct Lookups {
    things: Vec<(usize, usize, Thing)>,
    /// The turns the message has of each service.
    turns: Vec<Arc<Semaphore>>,
    /// How long each waits for its turn; none for as long as somebody wants to know.
    turn_wait: Option<Duration>,
}

/// The lookups that tell what `service` says of one thing, by their places.
struct Planned {
    service: &'static Service,
    refused: Option<NotAsked>,
    lookups: Vec<usize>,
}

impl Planned {
    fn told(self, opinions: &[Opinion]) -> Answer {
        let told = self.lookups.iter().map(|place| opinions[*place].clone());
        let opinion = match self.refused {
            Some(why) => Opinion::NotAsked(why),
            // Each service has a name for each thing it is asked about.
            None => told.reduce(Opinion::or).unwrap_or(Opinion::Unavailable),
        };
        Answer {
            service: self.service,
            opinion,
        }
    }
}

/// The first [`REPUTATION_ASKED_PER_MESSAGE_MAX`] of `things` once each, and how
/// many more there are. Those `is_exempt` holds for are given with that, and take
/// no place.
fn distinct<T: Clone + Ord>(
    things: &[T],
    is_exempt: impl Fn(&T) -> bool,
) -> (Vec<(T, bool)>, usize) {
    let mut seen = BTreeSet::new();
    let (mut kept, mut taken, mut more) = (Vec::new(), 0, 0);
    for thing in things.iter().filter(|thing| seen.insert(*thing)) {
        let is_exempt = is_exempt(thing);
        if is_exempt || taken < REPUTATION_ASKED_PER_MESSAGE_MAX {
            taken += usize::from(!is_exempt);
            kept.push((thing.clone(), is_exempt));
        } else {
            more += 1;
        }
    }
    (kept, more)
}

/// What a lookup is about, held for the task that asks.
#[derive(Clone, PartialEq, Eq)]
enum Thing {
    Address(IpAddr),
    Domain(DomainName),
    File(FileDigest),
}

impl Thing {
    fn question(&self) -> Question<'_> {
        match self {
            Thing::Address(address) => Question::Address(*address),
            Thing::Domain(domain) => Question::Domain(domain),
            Thing::File(digest) => Question::File(digest),
        }
    }

    fn is_of(&self, asked: Asked) -> bool {
        match (self, asked) {
            // The address of an IPv4 host is one, however a socket writes it.
            (Thing::Address(address), Asked::Ipv4) => address.to_canonical().is_ipv4(),
            (Thing::Address(address), Asked::Ipv6) => address.to_canonical().is_ipv6(),
            (Thing::Domain(_), Asked::Domain) | (Thing::File(_), Asked::File(_)) => true,
            _ => false,
        }
    }
}

impl Reputation {
    /// The services of `settings`. None is in use until [`Reputation::run`]
    /// tested it.
    pub fn new(settings: Settings) -> Self {
        Self {
            asks: settings.asks,
            wanted: settings.wanted,
            changes: settings.changes,
            alerts: settings.alerts,
            clock: settings.clock,
            is_hosted: settings.is_hosted,
            counted: settings.counted,
            slots: settings.catalog.iter().map(Slot::new).collect(),
            #[cfg(any(test, feature = "test-addresses"))]
            takes_any_address: false,
        }
    }

    /// These services, asked about addresses that are not public too: those the
    /// tests have. No release build has this.
    #[cfg(any(test, feature = "test-addresses"))]
    pub fn with_test_addresses(self) -> Self {
        Self {
            takes_any_address: true,
            ..self
        }
    }

    /// Whether the services may learn `address`: one of a host of the Internet.
    pub(crate) fn may_ask_about(&self, address: IpAddr) -> bool {
        #[cfg(any(test, feature = "test-addresses"))]
        if self.takes_any_address {
            return true;
        }
        is_public(address)
    }

    /// Whether `domain` is one of this server, or below one.
    fn is_of_this_server(&self, domain: &DomainName) -> bool {
        let above = (1..).map_while(|labels| domain.parent(labels));
        (self.is_hosted)(domain) || above.into_iter().any(|domain| (self.is_hosted)(&domain))
    }

    /// What each service says of `subjects`, those of one message. It takes no
    /// longer than [`REPUTATION_TURN_WAIT_MAX`] and [`REPUTATION_LOOKUP_TIME_MAX`]
    /// together, that time once more for an address a service would refuse, and a
    /// caller that stops waiting ends the lookups.
    pub async fn ask(self: &Arc<Self>, subjects: Subjects<'_>) -> Said {
        let nobody_counts = SidePanic::default();
        self.ask_until(subjects, None, &nobody_counts).await
    }

    /// The services a recipient of the client at `address` waits for: those that
    /// refuse clients, are in use, and answered of late.
    pub(crate) fn worth_waiting_for(&self, address: IpAddr) -> Vec<&'static Service> {
        let address = Thing::Address(address);
        let slots = self.slots.iter().filter(|slot| {
            let mut kinds = slot.turns.iter().map(|(kind, _)| *kind);
            let kind = kinds.find(|kind| address.is_of(*kind));
            slot.service.refuses_addresses()
                && slot.late.load(Ordering::Relaxed) < REPUTATION_LATE_ANSWERS_MAX
                && kind.is_some_and(|kind| slot.in_use((self.wanted)(slot.service), kind).is_ok())
        });
        slots.map(|slot| slot.service).collect()
    }

    /// Asks each service but those of `answered` about `address`, the one of a
    /// client, and gives `heard` each answer as it comes. A lookup waits for its turn
    /// until the caller stops waiting: who sends the message is known once it is
    /// there, if not before.
    pub(crate) async fn ask_about_client(
        self: &Arc<Self>,
        address: IpAddr,
        answered: &[&'static Service],
        side_panic: &SidePanic,
        mut heard: impl FnMut(Answer),
    ) {
        let mut lookups = self.no_lookups(None);
        let refused = (!self.may_ask_about(address)).then_some(NotAsked::NotPublic);
        let mut planned = self.plan(&mut lookups, &Thing::Address(address), refused);
        planned.retain(|planned| !answered.contains(&planned.service));
        let is_open = |slot: usize| !answered.contains(&self.slots[slot].service);
        lookups.things.retain(|(slot, ..)| is_open(*slot));
        // Each of them has the one lookup of its place.
        let services: Vec<_> = planned.iter().map(|planned| planned.service).collect();
        let tell = |place: usize, opinion: &Opinion| {
            if let Some(&service) = services.get(place) {
                let opinion = opinion.clone();
                heard(Answer { service, opinion });
            }
        };
        self.look_all_up(lookups, None, side_panic, tell).await;
    }

    fn no_lookups(&self, turn_wait: Option<Duration>) -> Lookups {
        let turns = |_| Arc::new(Semaphore::new(REPUTATION_LOOKUPS_PER_MESSAGE));
        Lookups {
            things: Vec::new(),
            turns: self.slots.iter().map(turns).collect(),
            turn_wait,
        }
    }

    /// As [`Reputation::ask`], for who may have no more time than `until`: a service that has said
    /// nothing by then is [unavailable](Opinion::Unavailable), and the answers of
    /// the others are not lost. So is one whose lookup panics, which `side_panic` is told.
    pub(crate) async fn ask_until(
        self: &Arc<Self>,
        subjects: Subjects<'_>,
        until: Option<Instant>,
        side_panic: &SidePanic,
    ) -> Said {
        let mut lookups = self.no_lookups(Some(REPUTATION_TURN_WAIT_MAX));
        let address = subjects.address.map(|address| {
            let refused = (!self.may_ask_about(address)).then_some(NotAsked::NotPublic);
            self.plan(&mut lookups, &Thing::Address(address), refused)
        });
        let hosted = |domain: &DomainName| self.is_of_this_server(domain);
        let (domains, more_domains) = distinct(subjects.domains, hosted);
        let domains = domains.into_iter().map(|(domain, is_hosted)| {
            let refused = is_hosted.then_some(NotAsked::Hosted);
            let planned = self.plan(&mut lookups, &Thing::Domain(domain.clone()), refused);
            (domain, planned)
        });
        let domains: Vec<_> = domains.collect();
        let (files, more_files) = distinct(subjects.files, |_| false);
        let files = files.into_iter().map(|(file, _)| {
            let planned = self.plan(&mut lookups, &Thing::File(file), None);
            (file, planned)
        });
        let files: Vec<_> = files.collect();

        let opinions = self
            .look_all_up(lookups, until, side_panic, |_, _| ())
            .await;
        let told = |planned: Vec<Planned>| -> Vec<Answer> {
            planned
                .into_iter()
                .map(|planned| planned.told(&opinions))
                .collect()
        };
        Said {
            address: address.map(told).unwrap_or_default(),
            domains: About {
                each: domains
                    .into_iter()
                    .map(|(one, of)| (one, told(of)))
                    .collect(),
                left_out: more_domains,
            },
            files: About {
                each: files.into_iter().map(|(one, of)| (one, told(of))).collect(),
                left_out: more_files,
            },
        }
    }

    /// The lookups that tell what each service says of `thing`, added to
    /// `lookups` but for those that are there; none when it is `refused`.
    fn plan(
        &self,
        lookups: &mut Lookups,
        thing: &Thing,
        refused: Option<NotAsked>,
    ) -> Vec<Planned> {
        let mut planned = Vec::new();
        for (slot, held) in self.slots.iter().enumerate() {
            let Some(kind) = held.turns.iter().position(|(kind, _)| thing.is_of(*kind)) else {
                continue;
            };
            let names = match thing {
                _ if refused.is_some() => Vec::new(),
                Thing::Domain(domain) => {
                    let names = held.service.domains.names(domain);
                    names.into_iter().map(Thing::Domain).collect()
                }
                Thing::Address(_) | Thing::File(_) => vec![thing.clone()],
            };
            let places = names.into_iter().map(|name| {
                let lookup = (slot, kind, name);
                let known = lookups.things.iter().position(|one| *one == lookup);
                known.unwrap_or_else(|| {
                    lookups.things.push(lookup);
                    lookups.things.len() - 1
                })
            });
            planned.push(Planned {
                service: held.service,
                refused,
                lookups: places.collect(),
            });
        }
        planned
    }

    /// What came of each of `lookups`, in their order, by the time `until`. `heard`
    /// is told each with its place, as it comes.
    async fn look_all_up(
        self: &Arc<Self>,
        lookups: Lookups,
        until: Option<Instant>,
        side_panic: &SidePanic,
        mut heard: impl FnMut(usize, &Opinion),
    ) -> Vec<Opinion> {
        // What stands if a task panics, or is late.
        let mut opinions = vec![Opinion::Unavailable; lookups.things.len()];
        let mut under_way = JoinSet::new();
        let turn_wait = lookups.turn_wait;
        for (place, (slot, kind, thing)) in lookups.things.into_iter().enumerate() {
            let (this, of_message) = (Arc::clone(self), Arc::clone(&lookups.turns[slot]));
            under_way.spawn(side_panic.clone().watch(async move {
                let slot = &this.slots[slot];
                let opinion = this.look_up(slot, kind, &of_message, turn_wait, &thing);
                (place, opinion.await)
            }));
        }
        let gathered = async {
            while let Some(ended) = under_way.join_next().await {
                if let Ok((place, opinion)) = ended {
                    heard(place, &opinion);
                    opinions[place] = opinion;
                }
            }
        };
        match until {
            // Those left end with their set.
            Some(until) => drop(timeout_at(until, gathered).await),
            None => gathered.await,
        }
        opinions
    }

    async fn look_up(
        &self,
        slot: &Slot,
        kind: usize,
        of_message: &Semaphore,
        turn_wait: Option<Duration>,
        thing: &Thing,
    ) -> Opinion {
        let (asked, turns) = &slot.turns[kind];
        let service = slot.service;
        // One that is not in use has no turn to wait for.
        if let Err(why) = slot.in_use((self.wanted)(service), *asked) {
            return Opinion::NotAsked(why);
        }
        let mut queued = Queued {
            reputation: self,
            service,
            has_its_turn: false,
        };
        let turn = async { (of_message.acquire().await, turns.acquire().await) };
        let turn = match turn_wait {
            Some(time) => timeout(time, turn).await.ok(),
            None => Some(turn.await),
        };
        let Some(turn) = turn else {
            return Opinion::NotAsked(NotAsked::NoTurn);
        };
        queued.has_its_turn = true;
        // Before the service is looked at again: once it is seen to be off, the
        // lookups under way are all there will be.
        let _under_way = slot.begin();
        let key = match slot.in_use((self.wanted)(service), *asked) {
            Ok(key) => key,
            Err(why) => return Opinion::NotAsked(why),
        };
        let key = key.as_deref();
        let answer = async {
            let key = key.map(Key::expose);
            let answer = self.asks.ask(service, key, thing.question());
            let answer = timeout(REPUTATION_LOOKUP_TIME_MAX, answer).await;
            answer.unwrap_or(Some(BlocklistAnswer::Unavailable(Unusable::NoAnswer)))
        };
        let answer = match thing {
            Thing::Address(_) => slot.noting_the_time(answer).await,
            Thing::Domain(_) | Thing::File(_) => answer.await,
        };
        let (counted, opinion) = match answer {
            Some(BlocklistAnswer::Listed(codes)) => {
                let classes = codes.iter().map(|code| match service.codes.read(*code) {
                    Reading::Listed(class) => Some(class),
                    Reading::Refused(_) | Reading::Undocumented => None,
                });
                match classes.max().flatten() {
                    Some(Class::High) => (Counted::Listed, Opinion::Listed(Confidence::High)),
                    Some(Class::Low) => (Counted::Listed, Opinion::Listed(Confidence::Low)),
                    Some(Class::Note) => (Counted::Noted, Opinion::Noted),
                    None => (Counted::Undocumented, Opinion::Unavailable),
                }
            }
            Some(BlocklistAnswer::NotListed) => (Counted::NotListed, Opinion::NotListed),
            Some(BlocklistAnswer::Unavailable(why)) => match why {
                Unusable::Refused(..) => (Counted::Refused, Opinion::Unavailable),
                Unusable::Undocumented(_) => (Counted::Undocumented, Opinion::Unavailable),
                Unusable::NoAnswer => (Counted::NoAnswer, Opinion::Unavailable),
                Unusable::CannotBeAsked => return Opinion::NotAsked(NotAsked::NotAName),
            },
            // The service has no zone without a key, or is not asked about this.
            None => return Opinion::NotAsked(NotAsked::NotTested),
        };
        (self.counted)(service, counted);
        let would_refuse =
            matches!(thing, Thing::Address(_)) && opinion == Opinion::Listed(Confidence::High);
        // What comes now is one question for all who wait for it.
        drop(turn);
        match would_refuse && !self.is_clean(slot, kind, key).await {
            true => Opinion::Unavailable,
            false => opinion,
        }
    }

    /// Whether the service of `slot`, asked with `key`, says that it does not have
    /// what no service may have. One that has it is out of use from here on.
    async fn is_clean(&self, slot: &Slot, kind: usize, key: Option<&dyn Key>) -> bool {
        let mut clean = slot.clean[kind].lock().await;
        if let Some((until, is_clean)) = clean.last
            && now() < until
        {
            return is_clean;
        }
        let asked = slot.turns[kind].0;
        let tested = self
            .asks
            .test_clean(slot.service, key.map(Key::expose), asked);
        let result = timeout(REPUTATION_LOOKUP_TIME_MAX, tested).await;
        let result = result.ok().flatten().unwrap_or(TestResult::NoAnswer);
        let is_clean = result == TestResult::Passed;
        let now = now();
        // A silence is for the tests to judge.
        let is_silent = result == TestResult::NoAnswer;
        let remembered = match is_silent {
            true => REPUTATION_CLEAN_SILENCE_REMEMBERED,
            false => REPUTATION_CLEAN_REMEMBERED,
        };
        clean.last = Some((now + remembered, is_clean));
        if !is_clean && !is_silent {
            let before = clean.failed.replace(now);
            // One that passed its test and fails again soon would do so each time.
            let is_again = before.is_some_and(|before| now - before < REPUTATION_TEST_INTERVAL);
            self.put_out_of_use(slot, asked, &result, key, !is_again);
        }
        is_clean
    }

    /// Has the service of `slot` as if its test about `asked` with `key` had just
    /// given `result`, and has that test made at once when it `is_to_test`, or when
    /// its turn comes. The lookup that found it is under way, so an alert that is
    /// cleared after those is cleared after this.
    fn put_out_of_use(
        &self,
        slot: &Slot,
        asked: Asked,
        result: &TestResult,
        key: Option<&dyn Key>,
        is_to_test: bool,
    ) {
        let service = slot.service;
        let reason = result.told(service.keyed_zone.is_some() && key.is_some());
        slot.held.send_modify(|held| {
            let tested = held.tested.iter_mut();
            let tested = tested
                .filter(|tested| tested.key.as_deref().map(Key::expose) == key.map(Key::expose));
            for (kind, failed) in tested.flat_map(|tested| &mut tested.results) {
                if *kind == asked {
                    *failed = Some(reason.clone());
                }
            }
        });
        self.alerts.raise(Alert::ReputationTestFailed {
            service: service.name(),
            asked,
            reason,
        });
        if is_to_test {
            slot.requests.send_modify(|requests| *requests += 1);
        }
    }

    /// Whether a service in use tells of files: without one there is no digest
    /// to make.
    pub fn tells_of_files(&self) -> bool {
        self.slots.iter().any(|slot| {
            let asked = slot.turns.iter().map(|(asked, _)| *asked);
            let mut about_files = asked.filter(|asked| matches!(asked, Asked::File(_)));
            about_files.any(|asked| slot.in_use((self.wanted)(slot.service), asked).is_ok())
        })
    }

    /// Each service as it stands, in the order of the catalog.
    pub fn services(&self) -> Vec<ServiceState> {
        self.slots.iter().map(|slot| self.state(slot)).collect()
    }

    fn state(&self, slot: &Slot) -> ServiceState {
        let service = slot.service;
        let wanted = (self.wanted)(service);
        let standing = wanted.standing(service);
        let held = slot.held.borrow();
        let tested = held
            .tested
            .as_ref()
            .filter(|tested| standing == Standing::On && tested.is_of(&wanted));
        let kinds = service.asked.iter().map(|(asked, _)| {
            let results = tested.iter().flat_map(|tested| &tested.results);
            let result = results.into_iter().find(|(kind, _)| kind == asked);
            let state = match result {
                None => KindState::NotTested,
                Some((_, None)) => KindState::InUse,
                Some((_, Some(reason))) => KindState::Failed(reason.clone()),
            };
            (*asked, state)
        });
        ServiceState {
            service,
            standing,
            switch: wanted.switch,
            allowed: service.allowed(wanted.install_type),
            kinds: kinds.collect(),
            tested_at_unix_ms: tested.map(|tested| tested.at_unix_ms),
        }
    }

    /// Tests now the service named `name`, or every one without a name, and says
    /// how each stands then. One that is off is not asked. None when no service
    /// has this name. It ends only while [`Reputation::run`] does its work.
    pub async fn test(&self, name: Option<&str>) -> Option<Vec<ServiceState>> {
        let named = |slot: &&Slot| name.is_none_or(|name| slot.service.name() == name);
        let slots: Vec<&Slot> = self.slots.iter().filter(named).collect();
        if slots.is_empty() {
            return None;
        }
        let mut awaited = Vec::new();
        for slot in &slots {
            let mut number = 0;
            slot.requests.send_modify(|requests| {
                *requests += 1;
                number = *requests;
            });
            awaited.push((slot, number));
        }
        for (slot, number) in awaited {
            let mut held = slot.held.subscribe();
            // The sender lives as long as `self`.
            let _ = held.wait_for(|held| held.served >= number).await;
        }
        Some(slots.into_iter().map(|slot| self.state(slot)).collect())
    }

    /// Tests each service that is on, at once, every
    /// [`REPUTATION_TEST_INTERVAL`] and after each change of what is wanted of
    /// it, and clears the alerts of those that are off. It never ends, unless
    /// the work on one of them panics.
    pub async fn run(self: Arc<Self>) {
        let mut tests = JoinSet::new();
        for number in 0..self.slots.len() {
            let this = Arc::clone(&self);
            tests.spawn(async move { this.keep_tested(&this.slots[number]).await });
        }
        // The first to end takes the others with it.
        let _ = tests.join_next().await;
    }

    async fn keep_tested(&self, slot: &Slot) {
        let service = slot.service;
        let mut changes = self.changes.clone();
        let mut requests = slot.requests.subscribe();
        // What gave no answer at the last test. One lost packet is no news.
        let mut silent: Vec<Asked> = Vec::new();
        let mut is_ready = false;
        loop {
            changes.mark_unchanged();
            let request = *requests.borrow_and_update();
            let wanted = (self.wanted)(service);
            if wanted.standing(service) != Standing::On {
                slot.held.send_modify(|held| held.tested = None);
                let mut under_way = slot.under_way.subscribe();
                tokio::select! {
                    // The sender lives as long as `self`.
                    _ = under_way.wait_for(|count| *count == 0) => {}
                    () = self.other_than(&wanted, service, &mut changes) => continue,
                }
                self.clear_alerts(service);
                slot.held.send_modify(|held| held.served = request);
                tokio::select! {
                    () = self.other_than(&wanted, service, &mut changes) => {}
                    _ = requests.changed() => {}
                }
                continue;
            }
            let is_known = |tested: &Tested| tested.is_of(&wanted);
            if !slot.held.borrow().tested.as_ref().is_some_and(is_known) {
                silent.clear();
            }
            if !is_ready {
                tokio::select! {
                    () = self.asks.ready() => is_ready = true,
                    // Whoever asks for a test has it now.
                    _ = requests.changed() => is_ready = true,
                    () = self.other_than(&wanted, service, &mut changes) => {}
                }
                continue;
            }
            // A request that comes now has a test after this one, with all the
            // others that come: they would put off every test otherwise.
            let results = tokio::select! {
                results = self.test_each_kind(service, wanted.key()) => results,
                // It would tell of a zone nobody asks any more.
                () = self.other_than(&wanted, service, &mut changes) => continue,
            };
            let has_silence = results
                .iter()
                .any(|(_, _, result)| *result == TestResult::NoAnswer);
            let has_key = service.keyed_zone.is_some() && wanted.key.is_some();
            let mut told = Vec::new();
            for (asked, source, result) in results {
                let reason = why_failed(&result, source, has_key);
                self.tell(service, asked, &result, reason.as_deref(), &mut silent);
                told.push((asked, reason));
            }
            let is_out_of_use = told.iter().all(|(_, reason)| reason.is_some());
            let tested = Tested {
                key: wanted.key.clone(),
                at_unix_ms: self.clock.now_unix_ms(),
                results: told,
            };
            slot.held.send_modify(|held| {
                held.tested = Some(tested);
                held.served = request;
            });
            if is_out_of_use {
                // The alerts of the tests say it now. A lookup under way may
                // still raise the one about a code, and none begins.
                let mut under_way = slot.under_way.subscribe();
                let _ = under_way.wait_for(|count| *count == 0).await;
                self.alerts.clear(&AlertKey::blocklist_code(service.name()));
            }
            let interval = match has_silence {
                true => REPUTATION_TEST_RETRY_INTERVAL,
                false => REPUTATION_TEST_INTERVAL,
            };
            tokio::select! {
                () = sleep(interval) => {}
                () = self.other_than(&wanted, service, &mut changes) => {}
                _ = requests.changed() => {}
            }
        }
    }

    /// Waits until something else than `wanted` is wanted of `service`.
    async fn other_than(
        &self,
        wanted: &Wanted,
        service: &'static Service,
        changes: &mut watch::Receiver<u64>,
    ) {
        while (self.wanted)(service) == *wanted {
            if changes.changed().await.is_err() {
                // Nothing changes any more.
                std::future::pending::<()>().await;
            }
        }
    }

    /// What the test of `service` about `asked` gives, in the time a lookup has:
    /// one that takes longer never answers about anybody. A silence is no news
    /// before the second in a row, for a packet may be lost.
    async fn test_one(
        &self,
        service: &'static Service,
        key: Option<&str>,
        asked: Asked,
    ) -> TestResult {
        for _ in 0..2 {
            let test = self.asks.test(service, key, asked);
            // It is on, so it has a zone, and the kinds are its own.
            if let Ok(Some(result)) = timeout(REPUTATION_LOOKUP_TIME_MAX, test).await
                && result != TestResult::NoAnswer
            {
                return result;
            }
        }
        TestResult::NoAnswer
    }

    /// What the test of each kind of thing gives, with where the entry a list is
    /// to hold comes from. All are made at the same time.
    async fn test_each_kind(
        &self,
        service: &'static Service,
        key: Option<&str>,
    ) -> Vec<(Asked, Source, TestResult)> {
        let mut tests: Vec<_> = service
            .asked
            .iter()
            .map(|(asked, test)| {
                let result = Box::pin(self.test_one(service, key, *asked));
                (*asked, test.listed.source, result, None)
            })
            .collect();
        poll_fn(|context| {
            let mut is_over = true;
            for (_, _, pending, result) in &mut tests {
                if result.is_none() {
                    match pending.as_mut().poll(context) {
                        Poll::Ready(found) => *result = Some(found),
                        Poll::Pending => is_over = false,
                    }
                }
            }
            match is_over {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        })
        .await;
        tests
            .into_iter()
            .map(|(asked, source, _, result)| {
                (asked, source, result.unwrap_or(TestResult::NoAnswer))
            })
            .collect()
    }

    /// Raises or clears the alert of the test of `service` about `asked`.
    fn tell(
        &self,
        service: &'static Service,
        asked: Asked,
        result: &TestResult,
        reason: Option<&str>,
        silent: &mut Vec<Asked>,
    ) {
        let was_silent = silent.contains(&asked);
        silent.retain(|kind| *kind != asked);
        if *result == TestResult::NoAnswer {
            silent.push(asked);
            if !was_silent {
                return;
            }
        }
        match reason {
            None => {
                let key = AlertKey::reputation_test(service.name(), asked);
                self.alerts.clear(&key);
            }
            Some(reason) => self.alerts.raise(Alert::ReputationTestFailed {
                service: service.name(),
                asked,
                reason: reason.to_owned(),
            }),
        }
    }

    fn clear_alerts(&self, service: &Service) {
        for (asked, _) in service.asked {
            let key = AlertKey::reputation_test(service.name(), *asked);
            self.alerts.clear(&key);
        }
        self.alerts.clear(&AlertKey::blocklist_code(service.name()));
    }
}

/// Why `result` is no pass, for an Operator. `source` is where the entry the
/// list is to hold comes from: a test that its operator does not document may be
/// what is wrong.
fn why_failed(result: &TestResult, source: Source, has_key: bool) -> Option<String> {
    let told = match result {
        TestResult::Passed => return None,
        _ => result.told(has_key),
    };
    Some(match (result, source) {
        (TestResult::TestEntryNotListed, Source::Rfc5782 | Source::Ours) => format!(
            "{told}. The operator of the list does not document that entry, so the list may work and the test be wrong"
        ),
        _ => told,
    })
}

#[cfg(test)]
#[path = "reputation_tests.rs"]
mod tests;

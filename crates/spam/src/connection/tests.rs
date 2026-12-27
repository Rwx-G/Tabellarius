//! What is found out about a client, over a DNS and lists written here.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Duration;

use mail_auth_tab::dns::{
    Answer as Found, Record, RecordType, Resolver, ResolverFuture, ResponseCode,
};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::egress::reputation::{Asked, InstallType, Switch};
use tabellarius_types::limits::{
    CLIENT_CHECKS_AT_ONCE, CLIENT_NAMES_BEFORE_WAIT, CLIENT_NAMES_MAX, CLIENT_NAMES_PER_NETWORK,
    CLIENT_NAMES_TIME_MAX, REPUTATION_CLEAN_REMEMBERED, REPUTATION_CLEAN_SILENCE_REMEMBERED,
    REPUTATION_LATE_ANSWERS_MAX, REPUTATION_LOOKUP_TIME_MAX, REPUTATION_TEST_INTERVAL,
    REPUTATION_TURN_WAIT_MAX, SMTP_CONNECTIONS_MAX, SMTP_LISTING_WAIT_MAX,
};
use tabellarius_types::peer::{OriginalClient, Peer, TrustedRelays};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::*;
use crate::authentication::UNAUTHENTICATED;
use crate::compute::SidePanic;
use crate::decision::Thresholds;
use crate::filter::{Filter, MessageVerdict, Refusals};
use crate::greylist::Client;
use crate::layer::{Layers, ServerRound};
use crate::mail::{Envelope, Session};
use crate::refusal::RefusalReason;
use crate::reputation::{
    self, Ask, BlocklistAnswer, NotAsked, Opinion, Pending, Question, TestResult, Unusable, Wanted,
};
use crate::test_support::{AT, Site, judged_in_time};

const ZEN: &str = "spamhaus-zen";
pub(crate) const SPAMCOP: &str = "spamcop";
const PSBL: &str = "psbl";
pub(crate) const SOON: Duration = Duration::from_millis(20);
pub(crate) const CLIENT: &str = dynamic::tests::ADDRESS;

pub(crate) fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

fn service(name: &str) -> &'static Service {
    Service::named(name).expect("in the catalog")
}

/// The codes with which a list says that it has something.
fn code_of(name: &str) -> Ipv4Addr {
    let listings = service(name).codes.listings;
    // SURBL tells its lists by the bits of one code.
    listings
        .first()
        .map_or(Ipv4Addr::new(127, 0, 0, 64), |code| code.address)
}

/// The lists, which have nothing unless told otherwise, and the DNS.
#[derive(Default)]
pub(crate) struct World {
    /// What a list says of anything, and after how long.
    lists: Mutex<BTreeMap<&'static str, (Duration, BlocklistAnswer)>>,
    /// The lists that list everything.
    closed: Mutex<Vec<&'static str>>,
    /// How long they take to say that they do not.
    clean_after: Mutex<Duration>,
    /// The things the lists were asked about.
    asked: Mutex<Vec<(&'static str, String)>>,
    names: Mutex<BTreeMap<String, Zone>>,
}

/// What the DNS has at a name.
#[derive(Clone)]
pub(crate) enum Zone {
    Names(Vec<&'static str>),
    Addresses(Vec<&'static str>),
    /// They come after this time.
    Slow(Duration, Vec<&'static str>),
    Failure,
    Silence,
    /// The code that asks fails.
    Broken,
}

/// Has the code that asks a list fail.
fn broken() -> (Duration, BlocklistAnswer) {
    (Duration::MAX, BlocklistAnswer::NotListed)
}

impl World {
    fn list(&self, name: &'static str, after: Duration, code: Option<Ipv4Addr>) {
        let says = code.map_or(BlocklistAnswer::NotListed, |code| {
            BlocklistAnswer::Listed(vec![code])
        });
        self.answer(name, after, says);
    }

    fn answer(&self, name: &'static str, after: Duration, says: BlocklistAnswer) {
        let mut lists = self.lists.lock().expect("held");
        lists.insert(name, (after, says));
    }

    /// Has no list have anything, and say so without a wait.
    pub(crate) fn know_nothing_at_once(&self) {
        for service in Service::CATALOG {
            self.list(service.name(), Duration::ZERO, None);
        }
    }

    pub(crate) fn lists(&self, name: &'static str) {
        self.list(name, SOON, Some(code_of(name)));
    }

    pub(crate) fn at(&self, name: &str, zone: Zone) {
        self.names
            .lock()
            .expect("held")
            .insert(name.to_owned(), zone);
    }

    /// Has the reverse zone of [`CLIENT`] say `names`.
    pub(crate) fn client_is(&self, names: &[&'static str]) {
        self.at("7.100.51.198.in-addr.arpa", Zone::Names(names.to_vec()));
    }

    fn asked(&self) -> Vec<(&'static str, String)> {
        std::mem::take(&mut *self.asked.lock().expect("held"))
    }
}

impl Ask for World {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    fn test<'a>(
        &'a self,
        service: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        let closed = self.closed.lock().expect("held");
        let result = match closed.contains(&service.name()) {
            true => TestResult::ListsEverything,
            false => TestResult::Passed,
        };
        Box::pin(std::future::ready(Some(result)))
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async move {
            let after = *self.clean_after.lock().expect("held");
            sleep(after).await;
            self.test(service, key, asked).await
        })
    }

    fn ask<'a>(
        &'a self,
        service: &'a Service,
        _: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(async move {
            let about = match question {
                Question::Address(address) => address.to_string(),
                Question::Domain(domain) => domain.to_string(),
                Question::File(_) => String::new(),
            };
            let name = service.name();
            self.asked.lock().expect("held").push((name, about));
            let says = self.lists.lock().expect("held").get(name).cloned();
            assert!(says != Some(broken()), "made to panic");
            let (after, says) = says.unwrap_or((SOON, BlocklistAnswer::NotListed));
            // What a cache has is there at once.
            if !after.is_zero() {
                sleep(after).await;
            }
            Some(says)
        })
    }
}

impl Resolver for World {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(async move {
            let mut zone = self.names.lock().expect("held").get(name).cloned();
            if let Some(Zone::Slow(time, addresses)) = zone {
                sleep(time).await;
                zone = Some(Zone::Addresses(addresses));
            }
            let records: Vec<_> = match (zone, record_type) {
                (Some(Zone::Failure), _) => return Found::Unavailable("a fault".to_owned()),
                (Some(Zone::Broken), _) => panic!("made to panic"),
                (Some(Zone::Silence), _) => std::future::pending().await,
                (Some(Zone::Names(names)), RecordType::Ptr) => names
                    .into_iter()
                    .map(|name| Record::Ptr(format!("{name}.")))
                    .collect(),
                (Some(Zone::Addresses(addresses)), RecordType::A | RecordType::Aaaa) => {
                    let addresses = addresses.into_iter().map(address);
                    addresses
                        .filter(|address| address.is_ipv4() == (record_type == RecordType::A))
                        .map(|address| match address {
                            IpAddr::V4(address) => Record::A(address),
                            IpAddr::V6(address) => Record::Aaaa(address),
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
            match records.is_empty() {
                true => Found::Absent {
                    code: ResponseCode::NXDomain,
                    negative_ttl: None,
                },
                false => Found::Records {
                    records,
                    expires: None,
                },
            }
        })
    }
}

struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _: Alert) {}
    fn clear(&self, _: &AlertKey) {}
}

/// The services over a [`World`], tested.
pub(crate) struct Stage {
    pub(crate) world: Arc<World>,
    pub(crate) reputation: Arc<Reputation>,
    pub(crate) checks: ClientChecks,
    _running: JoinSet<()>,
    _changes: watch::Sender<u64>,
}

impl Stage {
    pub(crate) async fn new(install_type: InstallType) -> Self {
        Self::made(install_type, true).await
    }

    async fn made(install_type: InstallType, takes_any_address: bool) -> Self {
        let world = Arc::new(World::default());
        let changes = watch::Sender::new(0);
        let reputation = Reputation::new(reputation::Settings {
            catalog: Service::CATALOG,
            asks: Arc::clone(&world) as Arc<dyn Ask>,
            wanted: Box::new(move |_| Wanted {
                install_type,
                switch: Switch::Auto,
                key: None,
            }),
            changes: changes.subscribe(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(ManualClock::new(AT)),
            is_hosted: Box::new(|_| false),
            counted: Box::new(|_, _| ()),
        });
        let reputation = Arc::new(match takes_any_address {
            true => reputation.with_test_addresses(),
            false => reputation,
        });
        let mut running = JoinSet::new();
        running.spawn(Arc::clone(&reputation).run());
        sleep(SOON).await;
        let checks = ClientChecks::new(Arc::clone(&reputation), Arc::clone(&world) as _);
        Self {
            world,
            reputation,
            checks,
            _running: running,
            _changes: changes,
        }
    }

    fn check(&self) -> ClientCheck {
        let check = self.checks.begin(&Peer::direct(address(CLIENT)));
        check.expect("something to ask")
    }

    /// How long a recipient of a client waits, and the list that refuses it then.
    async fn recipient(&self) -> (Duration, Option<&'static str>) {
        let check = self.check();
        let began = now();
        if check.is_worth_waiting_for() {
            let _ = timeout(SMTP_LISTING_WAIT_MAX, check.wait_for_lists()).await;
        }
        let refused = check.refused_by().map(Service::name);
        let waited = now() - began;
        // The message comes, and the lists answer meanwhile.
        sleep(2 * SOON).await;
        (waited, refused)
    }

    async fn name(&self) -> ReverseName {
        self.check().name(now() + CONNECTION_TIME_MAX).await
    }
}

/// The hosts of a large sender are one client, and those of lines are not.
#[tokio::test(start_paused = true)]
async fn the_greylist_knows_a_client_by_the_name_that_leads_back() {
    let stage = Stage::new(InstallType::Personal).await;
    let client = async || {
        let check = stage.check();
        check.client(&check.name(now() + CONNECTION_TIME_MAX).await)
    };
    let unnamed = client().await;
    assert_eq!(unnamed, Client::new(address(CLIENT), &ReverseName::Absent));
    for (text, is_known) in [
        ("a.out.example.net", true),
        ("198-51-100-7.example.net", false),
    ] {
        stage.world.client_is(&[text]);
        stage.world.at(text, Zone::Addresses(vec![CLIENT]));
        assert_eq!(client().await != unnamed, is_known, "{text}");
    }
}

fn confirmed(text: &str, is_dynamic: bool) -> ReverseName {
    ReverseName::Confirmed {
        name: name(text),
        is_dynamic,
    }
}

#[tokio::test(start_paused = true)]
async fn a_reverse_name_counts_when_it_leads_back() {
    const NONE: &[&str] = &[];
    let unconfirmed = |is_dynamic| ReverseName::Unconfirmed { is_dynamic };
    let mail = "mail.example.net";
    let line = "198-51-100-7.dsl.example.net";
    for (names, zones, expected) in [
        (NONE, vec![], ReverseName::Absent),
        (&[mail], vec![], unconfirmed(false)),
        (&[line], vec![], unconfirmed(true)),
        (&[line, mail], vec![], unconfirmed(false)),
        (&["not_a_host"], vec![], unconfirmed(false)),
        (
            &[mail],
            vec![(mail, Zone::Addresses(vec!["203.0.113.9"]))],
            unconfirmed(false),
        ),
        (
            &[mail],
            vec![(mail, Zone::Addresses(vec!["203.0.113.9", CLIENT]))],
            confirmed(mail, false),
        ),
        (
            &[line],
            vec![(line, Zone::Addresses(vec![CLIENT]))],
            confirmed(line, true),
        ),
        // The one of a server stands for the client, whatever comes first.
        (
            &[line, mail],
            vec![
                (line, Zone::Addresses(vec![CLIENT])),
                (mail, Zone::Addresses(vec![CLIENT])),
            ],
            confirmed(mail, false),
        ),
        // One without an answer could have been the one.
        (
            &[mail],
            vec![(mail, Zone::Failure)],
            ReverseName::Unavailable,
        ),
        (
            &[mail],
            vec![(mail, Zone::Silence)],
            ReverseName::Unavailable,
        ),
        (
            &[line, mail],
            vec![(line, Zone::Failure), (mail, Zone::Addresses(vec![CLIENT]))],
            confirmed(mail, false),
        ),
    ] {
        let stage = Stage::new(InstallType::Personal).await;
        stage.world.client_is(names);
        for (name, zone) in zones {
            stage.world.at(name, zone);
        }
        assert_eq!(stage.name().await, expected, "{names:?}");
    }
}

/// The zone of one name that is silent, or slow, hides none that leads back.
#[tokio::test(start_paused = true)]
async fn a_name_that_leads_back_is_not_lost_for_a_silent_one() {
    let (first, last) = ("a.example.com", "mail.example.net");
    for (leads_back, silent, waits) in [
        (first, last, Duration::ZERO),
        // The first one stands for the client if it answers in time.
        (last, first, CLIENT_NAMES_BEFORE_WAIT),
    ] {
        let stage = Stage::new(InstallType::Personal).await;
        stage.world.client_is(&[first, last]);
        stage.world.at(leads_back, Zone::Addresses(vec![CLIENT]));
        stage.world.at(silent, Zone::Silence);
        let began = now();
        assert_eq!(stage.name().await, confirmed(leads_back, false));
        assert_eq!(now() - began, waits, "{leads_back}");
    }
}

/// The one that stands for a client is the first of those that lead back in time,
/// in whatever order they do.
#[tokio::test(start_paused = true)]
async fn the_first_name_that_leads_back_stands_whichever_answers_first() {
    let stage = Stage::new(InstallType::Personal).await;
    let names = ["a.example.com", "b.example.com", "mail.example.net"];
    stage.world.client_is(&names);
    for (name, time) in names.into_iter().zip([3, 1, 2]) {
        let slow = Zone::Slow(SOON * time, vec![CLIENT]);
        stage.world.at(name, slow);
    }
    assert_eq!(stage.name().await, confirmed(names[0], false));
    // The time of the first one is over: the best of the others stands.
    let late = Zone::Slow(CLIENT_NAMES_BEFORE_WAIT * 2, vec![CLIENT]);
    stage.world.at(names[0], late);
    assert_eq!(stage.name().await, confirmed(names[1], false));
}

impl Stage {
    /// Begins `count` checks of clients whose reverse zones are silent, `each` of
    /// one network.
    fn silent(&self, count: usize, each: usize) -> Vec<ClientCheck> {
        let begin = |number: usize| {
            let (network, host) = (number / each, number % each);
            let zone = format!("{host}.{network}.0.203.in-addr.arpa");
            self.world.at(&zone, Zone::Silence);
            let address = address(&format!("203.0.{network}.{host}"));
            self.checks.begin(&Peer::direct(address)).expect("one")
        };
        (0..count).map(begin).collect()
    }
}

/// A network whose zone is silent has the others wait for nothing, and its turns go
/// on.
#[tokio::test(start_paused = true)]
async fn a_few_silent_networks_do_not_take_every_turn() {
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.client_is(&["mail.example.net"]);
    let leads_back = Zone::Addresses(vec![CLIENT]);
    stage.world.at("mail.example.net", leads_back);
    let silent = stage.silent(100, 25);
    sleep(SOON).await;
    let began = now();
    for _ in 0..20 {
        assert_eq!(stage.name().await, confirmed("mail.example.net", false));
        assert_eq!(now(), began);
    }
    // Each of them has its turn all the same.
    let rounds = 25_u32.div_ceil(u32::try_from(CLIENT_NAMES_PER_NETWORK).expect("few"));
    let last = silent.last().expect("one");
    let found = last.name(began + CLIENT_NAMES_TIME_MAX * rounds).await;
    assert_eq!(found, ReverseName::Unavailable);
    let time = now() - began + SOON;
    assert_eq!(time, CLIENT_NAMES_TIME_MAX * rounds);
    // Nothing is left of a network without a client.
    assert_eq!(stage.checks.networks_present(), 0);
    let some = stage.silent(8, 2);
    sleep(SOON).await;
    assert_eq!(stage.checks.networks_present(), 4);
    drop(some);
    sleep(SOON).await;
    assert_eq!(stage.checks.networks_present(), 0);
}

/// The names of a crowd are looked at in turns, and each client has its own.
#[tokio::test(start_paused = true)]
async fn the_names_of_many_clients_are_looked_at_in_turns() {
    let stage = Stage::new(InstallType::Personal).await;
    let silent = stage.silent(CLIENT_CHECKS_AT_ONCE, CLIENT_NAMES_PER_NETWORK);
    sleep(SOON).await;
    let last = stage.check();
    stage.world.client_is(&["mail.example.net"]);
    let leads_back = Zone::Addresses(vec![CLIENT]);
    stage.world.at("mail.example.net", leads_back);
    let began = now();
    let found = last.name(now() + CONNECTION_TIME_MAX).await;
    assert_eq!(found, confirmed("mail.example.net", false));
    assert_eq!(now() - began, CLIENT_NAMES_TIME_MAX - SOON);
    drop(silent);
}

/// The time is over while a name that leads back is there.
#[tokio::test(start_paused = true)]
async fn the_end_of_the_time_keeps_the_name_that_leads_back() {
    let stage = Stage::new(InstallType::Personal).await;
    let names = ["a.example.com", "mail.example.net"];
    stage.world.client_is(&names);
    stage.world.at(names[0], Zone::Silence);
    stage.world.at(names[1], Zone::Addresses(vec![CLIENT]));
    let resolver = Arc::clone(&stage.world) as Arc<dyn Resolver>;
    let until = now() + CLIENT_NAMES_BEFORE_WAIT / 2;
    let found = client::reverse_name(resolver, address(CLIENT), until, &SidePanic::default()).await;
    assert_eq!((found, now()), (confirmed(names[1], false), until));
}

#[tokio::test(start_paused = true)]
async fn a_few_names_are_looked_at_for_so_long() {
    let stage = Stage::new(InstallType::Personal).await;
    let names = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
    ];
    assert_eq!(names.len(), CLIENT_NAMES_MAX + 1);
    stage.world.client_is(&names);
    stage.world.at("e.example", Zone::Addresses(vec![CLIENT]));
    let unconfirmed = ReverseName::Unconfirmed { is_dynamic: false };
    assert_eq!(stage.name().await, unconfirmed);

    for zone in [Zone::Silence, Zone::Failure] {
        stage.world.at("7.100.51.198.in-addr.arpa", zone);
        let began = now();
        assert_eq!(stage.name().await, ReverseName::Unavailable);
        assert!(now() - began <= CLIENT_NAMES_TIME_MAX + SOON);
    }
}

#[tokio::test(start_paused = true)]
async fn a_recipient_waits_for_the_lists_that_refuse_alone() {
    let stage = Stage::new(InstallType::Personal).await;
    // The others are silent.
    for (asked, late) in [(SPAMCOP, SPAMCOP), (PSBL, PSBL)] {
        assert_eq!(asked, late);
        stage.world.list(late, REPUTATION_LOOKUP_TIME_MAX * 2, None);
    }
    assert_eq!(stage.recipient().await, (SOON, None));
    stage.world.lists(ZEN);
    assert_eq!(stage.recipient().await, (SOON, Some(ZEN)));

    // One that is no sign alone refuses nobody.
    stage.world.list(ZEN, SOON, None);
    stage.world.lists(SPAMCOP);
    assert_eq!(stage.recipient().await, (SOON, None));
}

#[tokio::test(start_paused = true)]
async fn an_organization_without_a_key_has_nobody_wait_or_be_refused() {
    let stage = Stage::new(InstallType::Organization).await;
    stage.world.lists(ZEN);
    stage.world.lists(SPAMCOP);
    assert_eq!(stage.recipient().await, (Duration::ZERO, None));
    let answers = stage.check().answers(now() + CONNECTION_TIME_MAX).await;
    let of = |name| {
        let mut answers = answers.iter();
        let answer = answers.find(|answer| answer.service.name() == name);
        answer.map(|answer| answer.opinion.clone())
    };
    assert!(matches!(of(ZEN), Some(Opinion::NotAsked(_))));
    assert_eq!(of(SPAMCOP), Some(Opinion::Listed(Confidence::Low)));
}

/// The first ones pay for it, and no clock has to go by before it is waited for
/// again: its own answer does it.
#[tokio::test(start_paused = true)]
async fn a_silent_list_holds_the_first_sessions_alone_until_it_answers() {
    let stage = Stage::new(InstallType::Personal).await;
    for silence in [
        REPUTATION_LOOKUP_TIME_MAX * 2,
        // It answers, too late for a recipient.
        SMTP_LISTING_WAIT_MAX + SOON,
    ] {
        stage.world.list(ZEN, silence, Some(code_of(ZEN)));
        for session in 0..200 {
            let expected = match session < REPUTATION_LATE_ANSWERS_MAX {
                true => SMTP_LISTING_WAIT_MAX,
                false => Duration::ZERO,
            };
            assert_eq!(stage.recipient().await, (expected, None), "{session}");
            if session >= REPUTATION_LATE_ANSWERS_MAX {
                stage.world.asked();
                let check = stage.check();
                check.answers(now() + CONNECTION_TIME_MAX).await;
                let asked = stage.world.asked();
                assert!(asked.iter().any(|(list, _)| *list == ZEN), "{session}");
            }
        }

        // What a cache has of it is there at once, and tells nothing of it.
        stage.world.list(ZEN, Duration::ZERO, None);
        assert_eq!(stage.recipient().await, (Duration::ZERO, None));
        stage.world.list(ZEN, silence, None);
        assert_eq!(stage.recipient().await, (Duration::ZERO, None));

        // It is back. The next one has it asked, and does not wait.
        stage.world.lists(ZEN);
        assert_eq!(stage.recipient().await, (Duration::ZERO, None));
        for _ in 0..3 {
            assert_eq!(stage.recipient().await, (SOON, Some(ZEN)));
        }
    }
}

/// One that fails at once has not answered: it does not have the recipients wait for
/// it again.
#[tokio::test(start_paused = true)]
async fn a_failure_that_comes_soon_does_not_bring_a_silent_list_back() {
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.list(ZEN, REPUTATION_LOOKUP_TIME_MAX * 2, None);
    for _ in 1..REPUTATION_LATE_ANSWERS_MAX {
        let waited = stage.recipient().await;
        assert_eq!(waited, (SMTP_LISTING_WAIT_MAX, None));
    }
    let failure = BlocklistAnswer::Unavailable(Unusable::NoAnswer);
    stage.world.answer(ZEN, SOON, failure);
    assert_eq!(stage.recipient().await, (SOON, None));
    stage.world.list(ZEN, REPUTATION_LOOKUP_TIME_MAX * 2, None);
    let last = stage.recipient().await;
    assert_eq!(last, (SMTP_LISTING_WAIT_MAX, None));
    assert_eq!(stage.recipient().await, (Duration::ZERO, None));
}

/// As many clients as there are places, all listed, and a list that takes its time.
#[tokio::test(start_paused = true)]
async fn a_burst_of_listed_clients_is_seen_by_a_slow_list() {
    for (clients, latency) in [
        (64, 100),
        (64, 500),
        (64, 800),
        (64, 1_000),
        (64, 1_400),
        (SMTP_CONNECTIONS_MAX, 100),
        (SMTP_CONNECTIONS_MAX, 400),
    ] {
        let stage = Stage::new(InstallType::Personal).await;
        let code = code_of(ZEN);
        let latency = Duration::from_millis(latency);
        stage.world.list(ZEN, latency, Some(code));
        *stage.world.clean_after.lock().expect("held") = latency;
        let checks: Vec<_> = (0..clients).map(|_| stage.check()).collect();
        let until = now() + CONNECTION_TIME_MAX;
        for check in &checks {
            check.answers(until).await;
        }
        let through = checks.iter().filter(|check| check.listed_by().is_none());
        assert_eq!(through.count(), 0, "{clients} clients, {latency:?}");
    }
}

/// The wait for a turn is not lost while the message is on its way.
#[tokio::test(start_paused = true)]
async fn a_client_that_finds_no_turn_is_asked_about_later() {
    let stage = Stage::new(InstallType::Personal).await;
    stage
        .world
        .list(ZEN, REPUTATION_LOOKUP_TIME_MAX * 2, Some(code_of(ZEN)));
    let silent: Vec<_> = (0..CLIENT_CHECKS_AT_ONCE).map(|_| stage.check()).collect();
    sleep(SOON).await;
    let last = stage.check();
    sleep(REPUTATION_TURN_WAIT_MAX).await;
    stage.world.lists(ZEN);
    sleep(REPUTATION_LOOKUP_TIME_MAX).await;
    assert_eq!(last.listed_by().map(Service::name), Some(ZEN));
    drop(silent);
}

/// Who is listed is refused, until the list lists what none may have. Nobody is
/// refused from then on, and its own test brings it back.
#[tokio::test(start_paused = true)]
async fn a_list_that_begins_to_list_everything_refuses_nobody() {
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.lists(ZEN);
    assert_eq!(stage.recipient().await, (SOON, Some(ZEN)));
    stage.world.closed.lock().expect("held").push(ZEN);
    sleep(REPUTATION_CLEAN_REMEMBERED).await;
    let checks: Vec<_> = (0..64).map(|_| stage.check()).collect();
    sleep(SOON * 2).await;
    for check in &checks {
        assert_eq!(check.listed_by(), None);
        assert!(!check.is_worth_waiting_for());
    }
    // It is out of use: it is not asked, nor waited for.
    stage.world.asked();
    assert_eq!(stage.recipient().await, (Duration::ZERO, None));
    let asked = stage.world.asked();
    assert!(asked.iter().all(|(list, _)| *list != ZEN), "{asked:?}");

    stage.world.closed.lock().expect("held").clear();
    sleep(REPUTATION_TEST_INTERVAL).await;
    assert_eq!(stage.recipient().await, (SOON, Some(ZEN)));
}

/// What a check has no answer to is asked again, and nothing else is.
#[tokio::test(start_paused = true)]
async fn what_had_no_answer_is_asked_again() {
    let stage = Stage::new(InstallType::Personal).await;
    let peer = Peer::direct(address(CLIENT));
    let zone = "7.100.51.198.in-addr.arpa";
    stage
        .world
        .list(ZEN, REPUTATION_LOOKUP_TIME_MAX * 2, Some(code_of(ZEN)));
    stage.world.at(zone, Zone::Failure);
    let first = stage.check();
    sleep(SOON * 2).await;
    // The list may still answer, whatever became of the name.
    assert_eq!(first.name(now()).await, ReverseName::Unavailable);
    assert!(!first.is_to_begin_again(), "it is under way");
    first.answers(now() + CONNECTION_TIME_MAX).await;
    assert!(first.is_to_begin_again());
    assert_eq!(first.listed_by(), None);

    stage.world.lists(ZEN);
    stage.world.asked();
    let second = stage.checks.begin_again(&peer, &first).expect("one");
    assert!(second.is_worth_waiting_for());
    second.answers(now() + CONNECTION_TIME_MAX).await;
    let asked: Vec<_> = stage
        .world
        .asked()
        .into_iter()
        .map(|(list, _)| list)
        .collect();
    assert_eq!(asked, [ZEN]);
    assert_eq!(second.listed_by().map(Service::name), Some(ZEN));
    // Each list has one answer, those of before and the new one.
    let services = async |check: &ClientCheck| {
        let answers = check.answers(now()).await;
        let mut names: Vec<_> = answers.iter().map(|answer| answer.service.name()).collect();
        names.sort_unstable();
        names
    };
    assert_eq!(services(&second).await, services(&first).await);
    assert!(
        services(&second).await.len() > 1,
        "the others answered before"
    );
    // Who is refused is, whatever else is not known.
    assert_eq!(second.name(now()).await, ReverseName::Unavailable);
    assert!(!second.is_to_begin_again());

    // One of the others, whose answer is not taken for that of the first list.
    stage.world.list(ZEN, SOON, None);
    let time = REPUTATION_LOOKUP_TIME_MAX * 2;
    stage.world.list(PSBL, time, None);
    let first = stage.check();
    first.answers(now() + CONNECTION_TIME_MAX).await;
    stage.world.lists(PSBL);
    let second = stage.checks.begin_again(&peer, &first).expect("one");
    let answers = second.answers(now() + CONNECTION_TIME_MAX).await;
    let against = answers
        .iter()
        .filter(|answer| answer.opinion.against().is_some());
    let against: Vec<_> = against.map(|answer| answer.service.name()).collect();
    assert_eq!(against, [PSBL]);

    // The name alone.
    stage.world.list(PSBL, SOON, None);
    let first = stage.check();
    first.answers(now() + CONNECTION_TIME_MAX).await;
    assert!(first.is_to_begin_again());
    stage.world.client_is(&["mail.example.net"]);
    let leads_back = Zone::Addresses(vec![CLIENT]);
    stage.world.at("mail.example.net", leads_back);
    stage.world.asked();
    let second = stage.checks.begin_again(&peer, &first).expect("one");
    assert!(!second.is_worth_waiting_for(), "the list has answered");
    let named = confirmed("mail.example.net", false);
    assert_eq!(second.name(now() + SOON).await, named);
    second.answers(now() + SOON).await;
    assert_eq!(
        (stage.world.asked(), services(&second).await),
        (vec![], services(&first).await)
    );
    assert!(!second.is_to_begin_again());
    // A name that is known stands.
    stage.world.at(zone, Zone::Silence);
    let third = stage.checks.begin_again(&peer, &second).expect("one");
    assert_eq!(third.name(now()).await, named);
}

/// One lost question about the clean entry frees a listed client of one message, and
/// not of its session.
#[tokio::test(start_paused = true)]
async fn a_lost_question_does_not_free_a_listed_client() {
    let stage = Stage::new(InstallType::Personal).await;
    let peer = Peer::direct(address(CLIENT));
    stage.world.lists(ZEN);
    *stage.world.clean_after.lock().expect("held") = REPUTATION_LOOKUP_TIME_MAX * 2;
    let first = stage.check();
    first.answers(now() + CONNECTION_TIME_MAX).await;
    assert_eq!(first.listed_by(), None);
    *stage.world.clean_after.lock().expect("held") = SOON;
    sleep(REPUTATION_CLEAN_SILENCE_REMEMBERED).await;
    assert!(first.is_to_begin_again());
    let second = stage.checks.begin_again(&peer, &first).expect("one");
    let waited = timeout(SMTP_LISTING_WAIT_MAX, second.wait_for_lists()).await;
    waited.expect("in time");
    assert_eq!(second.refused_by().map(Service::name), Some(ZEN));
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_late_for_a_recipient_is_there_for_the_message() {
    let stage = Stage::new(InstallType::Personal).await;
    let late = SMTP_LISTING_WAIT_MAX + SOON;
    stage.world.list(ZEN, late, Some(code_of(ZEN)));
    let check = stage.check();
    let waited = timeout(SMTP_LISTING_WAIT_MAX, check.wait_for_lists()).await;
    assert!(waited.is_err() && check.refused_by().is_none());
    sleep(2 * SOON).await;
    assert_eq!(check.refused_by().map(Service::name), Some(ZEN));
}

#[tokio::test(start_paused = true)]
async fn a_relay_is_refused_nothing_and_its_client_is_judged() {
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.lists(ZEN);
    let relays = TrustedRelays::parse("192.0.2.25").expect("a list");
    let mut relay = relays.peer(address("192.0.2.25"));
    // Nobody knows its client, and it is not taken for it.
    assert!(!stage.checks.can_judge(&relay) && stage.checks.begin(&relay).is_none());
    relay.speak_for(OriginalClient {
        address: Some(address(CLIENT)),
        helo: None,
    });
    stage.world.asked();
    let check = stage.checks.begin(&relay).expect("a client");
    assert!(!check.is_worth_waiting_for());
    check.answers(now() + CONNECTION_TIME_MAX).await;
    assert_eq!(check.refused_by(), None);
    assert_eq!(check.listed_by().map(Service::name), Some(ZEN));
    let asked = stage.world.asked();
    assert!(!asked.is_empty() && asked.iter().all(|(_, about)| about == CLIENT));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_asked_about_an_address_of_no_host_of_the_internet() {
    let stage = Stage::made(InstallType::Personal, false).await;
    for text in ["127.0.0.1", "10.0.0.10", "fd00::1", CLIENT] {
        let peer = Peer::direct(address(text));
        assert!(!stage.checks.can_judge(&peer), "{text}");
        assert!(stage.checks.begin(&peer).is_none(), "{text}");
    }
    assert!(stage.checks.can_judge(&Peer::direct(address("9.9.9.9"))));
    assert_eq!(stage.world.asked(), []);
}

/// A message of a client, judged by the layer alone.
async fn judged(
    stage: &Stage,
    site: &Site,
    check: Option<ClientCheck>,
    talked_early: bool,
    recipients: usize,
) -> MessageVerdict {
    let judged = judged_and_counted(stage, site, check, talked_early, recipients);
    judged.await.0
}

/// The same, with how many panics of the layer were counted.
async fn judged_and_counted(
    stage: &Stage,
    site: &Site,
    check: Option<ClientCheck>,
    talked_early: bool,
    recipients: usize,
) -> (MessageVerdict, u64) {
    let round = ServerRound::new().with(Connection::new(Arc::clone(&stage.reputation)));
    let layers = Layers::none().then_server(round);
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let text = b"From: a@author.example\r\n\r\nThe body.\r\n";
    let envelope = Envelope {
        sender: Some("b@sender.example".to_owned()),
        recipients: vec!["user01@example.org".to_owned(); recipients],
        session: Some(Session {
            mail_host: name("mail.example.org"),
            tls_version: None,
            sender_check: None,
            client_check: check,
            talked_early,
            greylisting: crate::Greylisting::default(),
        }),
        ..Envelope::default()
    };
    let message = Arc::new(tabellarius_mime::read(text));
    let mail = Arc::new(Mail::new(text, message, Arc::new(envelope)));
    let pool = site.store().blocking();
    let judge = async || {
        let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
        judged.await
    };
    let verdict = judged_in_time(judge).await;
    assert_eq!(verdict.failures, []);
    let health = filter.health().next().expect("the layer");
    (verdict, health.panics)
}

/// The message is judged as when nobody answers, and one panic counts for one message.
#[tokio::test]
async fn a_task_that_panics_is_counted_for_the_layer() {
    let site = Site::open("connection-broken").await;
    tokio::time::pause();
    let stage = Stage::new(InstallType::Personal).await;
    let world = &stage.world;
    let judge = async |check: &ClientCheck| {
        let check = Some(check.clone());
        let (verdict, panics) = judged_and_counted(&stage, &site, check, true, 1).await;
        assert!(!verdict.is_deferred);
        let signals = signals(&verdict)
            .into_iter()
            .map(|(name, ..)| name.to_owned());
        (signals.collect::<Vec<_>>(), panics)
    };
    let reverse = "7.100.51.198.in-addr.arpa";

    // The question about the address, then the one about a name of it.
    for names in [None, Some("mail.example.com")] {
        world.at(reverse, Zone::Broken);
        if let Some(name) = names {
            world.client_is(&[name]);
            world.at(name, Zone::Broken);
        }
        let check = stage.check();
        assert_eq!(judge(&check).await, (vec!["talks-early".to_owned()], 1));
        // It has no part in the next message of the session.
        assert_eq!(judge(&check).await.1, 0);
    }

    // A list about the client, whose panic is not lost when it is asked about again.
    let (after, says) = broken();
    world.at(reverse, Zone::Failure);
    world.answer(ZEN, after, says);
    let check = stage.check();
    sleep(2 * SOON).await;
    world.know_nothing_at_once();
    let again = stage
        .checks
        .begin_again(&Peer::direct(address(CLIENT)), &check);
    let again = again.expect("something to ask");
    assert_eq!(judge(&again).await, (vec!["talks-early".to_owned()], 1));

    // One about the domains of the message.
    let (after, says) = broken();
    world.answer("surbl", after, says);
    assert_eq!(
        judge(&stage.check()).await,
        (vec!["talks-early".to_owned()], 1)
    );
    tokio::time::resume();
}

fn signals(verdict: &MessageVerdict) -> Vec<(&str, Score, Option<&str>)> {
    let signals = verdict.findings.signals().iter();
    let mut signals: Vec<_> = signals
        .map(|signal| (signal.name.as_str(), signal.score, signal.detail.as_deref()))
        .collect();
    signals.sort_unstable();
    signals
}

#[tokio::test]
async fn the_layer_gives_what_was_found_by_its_time() {
    let site = Site::open("connection").await;
    tokio::time::pause();
    let stage = Stage::new(InstallType::Personal).await;
    let verdict = judged(&stage, &site, Some(stage.check()), true, 10).await;
    let expected = [
        ("many-recipients", Score::hundredths(50), Some("10")),
        ("no-reverse-name", NO_REVERSE_NAME, None),
        ("talks-early", TALKS_EARLY, None),
    ];
    assert_eq!(signals(&verdict), expected);
    let asked = stage.world.asked();
    let about = |name: &str| {
        let asked = asked.iter().filter(|(list, _)| *list == name);
        asked.map(|(_, about)| about.as_str()).collect::<Vec<_>>()
    };
    assert_eq!(about(ZEN), [CLIENT]);
    assert_eq!(about("surbl"), ["author.example", "sender.example"]);

    // A list that is late for the recipients refuses the message, and one that
    // never answers takes nothing from the others.
    let late = SMTP_LISTING_WAIT_MAX + SOON;
    stage.world.list(ZEN, late, Some(code_of(ZEN)));
    stage.world.list("surbl", CONNECTION_TIME_MAX * 2, None);
    let code = code_of("spamhaus-dbl");
    stage.world.list("spamhaus-dbl", SOON, Some(code));
    let began = now();
    let verdict = judged(&stage, &site, Some(stage.check()), false, 1).await;
    assert!(now() - began <= CONNECTION_TIME_MAX + SOON);
    let listed = RefusalReason::Hard(HardSignal::HighConfidenceListing);
    assert_eq!(verdict.refusal, Some(listed));
    let expected = [
        ("domain-listed", DOMAIN_LISTED.first, Some("spamhaus-dbl")),
        ("high-confidence-listing", Score::ZERO, Some(ZEN)),
        ("no-reverse-name", NO_REVERSE_NAME, None),
    ];
    assert_eq!(signals(&verdict), expected);
    tokio::time::resume();
}

fn listed(name: &str, confidence: Confidence) -> Answer {
    Answer {
        service: service(name),
        opinion: Opinion::Listed(confidence),
    }
}

fn nothing() -> Evidence {
    Evidence {
        name: Some(confirmed("mail.example.net", false)),
        talked_early: false,
        of_address: Vec::new(),
        of_domains: Vec::new(),
        recipients: 1,
    }
}

fn score(evidence: &Evidence) -> Score {
    let mut findings = ServerFindings::default();
    findings.add(Connection::NAME, Ok(evidence.weigh()));
    findings.score()
}

#[test]
fn what_is_not_known_costs_nothing() {
    assert_eq!(nothing().weigh(), ServerReport::new());
    let answer = |opinion| Answer {
        service: service(ZEN),
        opinion,
    };
    let answers = || {
        vec![
            answer(Opinion::Noted),
            answer(Opinion::NotListed),
            answer(Opinion::Unavailable),
            answer(Opinion::NotAsked(NotAsked::Off)),
        ]
    };
    for name in [None, Some(ReverseName::Unavailable)] {
        let evidence = Evidence {
            name,
            of_address: answers(),
            of_domains: answers(),
            ..nothing()
        };
        assert_eq!(evidence.weigh(), ServerReport::new());
    }
}

#[test]
fn each_other_list_adds_less_up_to_a_most() {
    let low = |name| listed(name, Confidence::Low);
    let lists = [SPAMCOP, PSBL, "sem-black", "abusix-combined"];
    let mut scores = Vec::new();
    for count in 0..=lists.len() {
        let of_address = lists[..count].iter().copied().map(low).collect();
        scores.push(score(&Evidence {
            of_address,
            ..nothing()
        }));
    }
    let expected = [0, 150, 225, 300, 300].map(Score::hundredths);
    assert_eq!(scores, expected);
    // The two domains of a message on one list are one listing.
    let of_domains = vec![low("surbl"), low("surbl")];
    let evidence = Evidence {
        of_domains,
        ..nothing()
    };
    assert_eq!(score(&evidence), DOMAIN_LISTED.first);
}

#[test]
fn the_recipients_count_once_they_are_many() {
    for (recipients, expected) in [(9, 0), (10, 50), (15, 50), (29, 50), (30, 100), (100, 100)] {
        let evidence = Evidence {
            recipients,
            ..nothing()
        };
        assert_eq!(
            score(&evidence),
            Score::hundredths(expected),
            "{recipients}"
        );
    }
}

/// The worst an honest small server without any authentication has: the name its
/// provider gave it leads nowhere, and somebody listed its address.
fn of_a_small_server(name: ReverseName) -> Score {
    let evidence = Evidence {
        name: Some(name),
        of_address: vec![listed(SPAMCOP, Confidence::Low)],
        ..nothing()
    };
    score(&evidence) + UNAUTHENTICATED
}

#[test]
fn no_small_server_goes_to_junk_for_what_it_is() {
    let worst = of_a_small_server(ReverseName::Unconfirmed { is_dynamic: true });
    assert_eq!(worst, Score::points(5));
    assert!(worst < Thresholds::default().junk);
    assert!(of_a_small_server(ReverseName::Absent) < Thresholds::default().junk);
}

/// The names large hosting providers give to a server until it has its own, in
/// their public shapes. None costs it more than a point, and none has its mail
/// in Junk with everything else against it.
#[test]
fn the_default_names_of_hosting_providers_cost_little() {
    let client = address(CLIENT);
    for (text, points) in [
        ("ec2-198-51-100-7.compute-1.amazonaws.com", 100),
        ("ec2-198-51-100-7.eu-west-3.compute.amazonaws.com", 100),
        ("7.100.51.198.bc.googleusercontent.com", 100),
        ("198-51-100-7.ip.linodeusercontent.com", 100),
        ("198.51.100.7.vultrusercontent.com", 100),
        ("7-100-51-198.instances.scw.cloud", 100),
        ("ip198-51-100-7.pbiaas.com", 100),
        ("static.7.100.51.198.clients.your-server.de", 0),
        ("ip7.ip-198-51-100.eu", 0),
        ("vps-1a2b3c4d.vps.ovh.net", 0),
        ("vmi1234567.contaboserver.net", 0),
    ] {
        let is_dynamic = dynamic::is_dynamic(&name(text), client);
        let evidence = Evidence {
            name: Some(confirmed(text, is_dynamic)),
            ..nothing()
        };
        assert_eq!(score(&evidence), Score::hundredths(points), "{text}");
        let unconfirmed = Evidence {
            name: Some(ReverseName::Unconfirmed { is_dynamic }),
            ..nothing()
        };
        let expected = REVERSE_NAME_UNCONFIRMED + Score::hundredths(points);
        assert_eq!(score(&unconfirmed), expected, "{text}");
        let worst = of_a_small_server(ReverseName::Unconfirmed { is_dynamic });
        assert!(worst < Thresholds::default().junk, "{text}: {worst}");
    }
}

#[test]
fn a_client_is_not_refused_for_its_points() {
    let catalog = || Service::CATALOG.iter();
    let low = |service: &Service| listed(service.name(), Confidence::Low);
    let scores = [
        ReverseName::Absent,
        ReverseName::Unconfirmed { is_dynamic: true },
    ]
    .map(|name| {
        score(&Evidence {
            name: Some(name),
            talked_early: true,
            of_address: catalog().map(low).collect(),
            of_domains: catalog().map(low).collect(),
            recipients: usize::MAX,
        })
    });
    for score in scores {
        assert!(score < Thresholds::default().refusal, "{score}");
    }
}

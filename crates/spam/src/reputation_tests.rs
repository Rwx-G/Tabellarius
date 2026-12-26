use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_types::ManualClock;
use tabellarius_types::egress::reputation::Provider;
use tabellarius_types::limits::SPAM_LAYER_TIME_MAX;

use super::*;
use crate::test_support::AT;

const ZEN: &str = "spamhaus-zen";
const HIGH: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const REFUSED: TestResult = TestResult::Refused(Ipv4Addr::new(127, 255, 255, 254), "a reason");

struct TestKey(String);

impl Key for TestKey {
    fn expose(&self) -> &str {
        &self.0
    }
}

/// What an [`Asker`] does with a lookup.
#[derive(Clone)]
enum Says {
    Now(BlocklistAnswer),
    /// Nothing, for longer than the resolver lets it.
    Never,
    /// A refusal after this time, with the alert the resolver raises about it.
    RefusesAfter(Duration),
    Panics,
}

/// The services as the test wants them.
struct Asker {
    is_ready: watch::Sender<bool>,
    tests: Mutex<BTreeMap<(&'static str, Asked), TestResult>>,
    /// The services whose test panics.
    panics_about: Mutex<Vec<&'static str>>,
    /// How long a test takes.
    test_time: Mutex<Duration>,
    says: Mutex<BTreeMap<&'static str, Says>>,
    /// What a service says of the entry it may not have, none when it says nothing.
    cleans: Mutex<BTreeMap<&'static str, Option<TestResult>>>,
    /// The services asked about it.
    asked_clean: Mutex<Vec<(&'static str, Asked)>>,
    /// The tests made: of which service, about what, with a key or not.
    tested: Mutex<Vec<(&'static str, Asked, Option<String>)>>,
    asked: Mutex<Vec<&'static str>>,
    /// The same, with the key and what each was about.
    questions: Mutex<Vec<(&'static str, Option<String>, String)>>,
    at_once: Mutex<BTreeMap<&'static str, (usize, usize)>>,
    alerts: Arc<Alerts>,
}

impl Ask for Asker {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(async {
            let _ = self.is_ready.subscribe().wait_for(|ready| *ready).await;
        })
    }

    fn test<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async move {
            let made = (service.name(), asked, key.map(str::to_owned));
            self.tested.lock().expect("held").push(made);
            let time = *self.test_time.lock().expect("held");
            sleep(time).await;
            if self
                .panics_about
                .lock()
                .expect("held")
                .contains(&service.name())
            {
                panic!("a fault of the test");
            }
            let tests = self.tests.lock().expect("held");
            let result = tests.get(&(service.name(), asked));
            Some(result.cloned().unwrap_or(TestResult::Passed))
        })
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        _: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        let name = service.name();
        self.asked_clean.lock().expect("held").push((name, asked));
        let result = self.cleans.lock().expect("held").get(name).cloned();
        Box::pin(async move {
            match result {
                None => Some(TestResult::Passed),
                Some(Some(result)) => Some(result),
                Some(None) => std::future::pending().await,
            }
        })
    }

    fn ask<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(async move {
            let name = service.name();
            self.asked.lock().expect("held").push(name);
            let about = match question {
                Question::Address(address) => address.to_string(),
                Question::Domain(domain) => domain.to_string(),
                Question::File(digest) => format!("{:?}", digest.as_bytes()),
            };
            let made = (name, key.map(str::to_owned), about);
            self.questions.lock().expect("held").push(made);
            {
                let mut at_once = self.at_once.lock().expect("held");
                let (now, most) = at_once.entry(name).or_default();
                *now += 1;
                *most = (*most).max(*now);
            }
            let _over = Over(self, name);
            let says = self.says.lock().expect("held").get(name).cloned();
            Some(match says {
                None => BlocklistAnswer::NotListed,
                Some(Says::Now(answer)) => answer,
                Some(Says::Never) => std::future::pending().await,
                Some(Says::Panics) => panic!("a fault of the test"),
                Some(Says::RefusesAfter(time)) => {
                    sleep(time).await;
                    let code = Ipv4Addr::new(127, 255, 255, 254);
                    self.alerts.raise(Alert::UnusableBlocklistCode {
                        list: name.to_owned(),
                        code,
                        refusal: Some("a reason"),
                    });
                    BlocklistAnswer::Unavailable(Unusable::Refused(code, "a reason"))
                }
            })
        })
    }
}

struct Over<'a>(&'a Asker, &'static str);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        let mut at_once = self.0.at_once.lock().expect("held");
        at_once.get_mut(self.1).expect("counted").0 -= 1;
    }
}

/// The alerts that are open, with their texts.
#[derive(Default)]
struct Alerts {
    open: Mutex<Vec<(AlertKey, String)>>,
    raised: AtomicUsize,
}

impl Alerts {
    fn open(&self) -> Vec<(AlertKey, String)> {
        self.open.lock().expect("held").clone()
    }

    /// How many were raised since the last call.
    fn raised(&self) -> usize {
        self.raised.swap(0, Ordering::Relaxed)
    }

    fn of(&self, name: &str, asked: Asked) -> Option<String> {
        let key = AlertKey::reputation_test(name, asked);
        let open = self.open().into_iter().find(|(open, _)| *open == key);
        open.map(|(_, text)| text)
    }
}

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        self.clear(&alert.key());
        self.raised.fetch_add(1, Ordering::Relaxed);
        let mut open = self.open.lock().expect("held");
        open.push((alert.key(), alert.to_string()));
    }

    fn clear(&self, key: &AlertKey) {
        let mut open = self.open.lock().expect("held");
        open.retain(|(open, _)| open != key);
    }
}

struct Operator {
    install_type: InstallType,
    switches: BTreeMap<&'static str, Switch>,
    keys: BTreeMap<Provider, String>,
    hosted: Vec<DomainName>,
}

struct Stage {
    reputation: Arc<Reputation>,
    asker: Arc<Asker>,
    alerts: Arc<Alerts>,
    operator: Arc<Mutex<Operator>>,
    changes: watch::Sender<u64>,
    counted: Arc<Mutex<Vec<(&'static str, Counted)>>>,
    running: JoinSet<()>,
}

impl Stage {
    fn new(install_type: InstallType) -> Self {
        let alerts = Arc::new(Alerts::default());
        let asker = Arc::new(Asker {
            is_ready: watch::Sender::new(true),
            tests: Mutex::default(),
            panics_about: Mutex::default(),
            test_time: Mutex::default(),
            says: Mutex::default(),
            cleans: Mutex::default(),
            asked_clean: Mutex::default(),
            tested: Mutex::default(),
            asked: Mutex::default(),
            questions: Mutex::default(),
            at_once: Mutex::default(),
            alerts: Arc::clone(&alerts),
        });
        let operator = Arc::new(Mutex::new(Operator {
            install_type,
            switches: BTreeMap::new(),
            keys: BTreeMap::new(),
            hosted: Vec::new(),
        }));
        let changes = watch::Sender::new(0);
        let counted: Arc<Mutex<Vec<_>>> = Arc::default();
        let (wants, counts) = (Arc::clone(&operator), Arc::clone(&counted));
        let hosts = Arc::clone(&operator);
        let reputation = Reputation::new(Settings {
            catalog: Service::CATALOG,
            asks: Arc::clone(&asker) as Arc<dyn Ask>,
            wanted: Box::new(move |service| {
                let operator = wants.lock().expect("held");
                let switch = operator.switches.get(service.name());
                let provider = service.keyed_zone.map(|keyed| keyed.provider);
                let key = provider.and_then(|provider| operator.keys.get(&provider));
                Wanted {
                    install_type: operator.install_type,
                    switch: switch.copied().unwrap_or(Switch::Auto),
                    key: key.map(|key| Arc::new(TestKey(key.clone())) as Arc<dyn Key>),
                }
            }),
            changes: changes.subscribe(),
            alerts: Arc::clone(&alerts) as Arc<dyn AlertSink>,
            clock: Arc::new(ManualClock::new(AT)),
            is_hosted: Box::new(move |domain| hosts.lock().expect("held").hosted.contains(domain)),
            counted: Box::new(move |service, what| {
                counts.lock().expect("held").push((service.name(), what));
            }),
        });
        Self {
            reputation: Arc::new(reputation.with_test_addresses()),
            asker,
            alerts,
            operator,
            changes,
            counted,
            running: JoinSet::new(),
        }
    }

    /// The services of a Personal server, tested.
    async fn started() -> Self {
        let mut stage = Self::new(InstallType::Personal);
        stage.run().await;
        stage
    }

    async fn run(&mut self) {
        self.running.spawn(Arc::clone(&self.reputation).run());
        settle().await;
    }

    async fn change(&self, change: impl FnOnce(&mut Operator)) {
        change(&mut self.operator.lock().expect("held"));
        self.changes.send_modify(|count| *count += 1);
        settle().await;
    }

    async fn switch(&self, name: &'static str, switch: Switch) {
        self.change(|operator| {
            operator.switches.insert(name, switch);
        })
        .await;
    }

    fn tests_give(&self, name: &'static str, asked: Asked, result: TestResult) {
        let mut tests = self.asker.tests.lock().expect("held");
        tests.insert((name, asked), result);
    }

    fn says(&self, name: &'static str, says: Says) {
        self.asker.says.lock().expect("held").insert(name, says);
    }

    /// Has the service `name` say `clean` of the entry it may not have.
    fn says_of_clean(&self, name: &'static str, clean: Option<TestResult>) {
        self.asker.cleans.lock().expect("held").insert(name, clean);
    }

    fn state(&self, name: &str) -> ServiceState {
        let mut services = self.reputation.services().into_iter();
        let found = services.find(|state| state.service.name() == name);
        found.expect("in the catalog")
    }

    fn kind(&self, name: &str, asked: Asked) -> KindState {
        let mut kinds = self.state(name).kinds.into_iter();
        kinds.find(|(kind, _)| *kind == asked).expect("asked").1
    }

    /// The tests made since the last call.
    fn tested(&self) -> Vec<(&'static str, Asked, Option<String>)> {
        std::mem::take(&mut *self.asker.tested.lock().expect("held"))
    }

    /// What the service `name` was asked since the last call, with the key.
    fn questions_to(&self, name: &str) -> Vec<(Option<String>, String)> {
        let made = std::mem::take(&mut *self.asker.questions.lock().expect("held"));
        let made = made.into_iter().filter(|(service, ..)| *service == name);
        made.map(|(_, key, about)| (key, about)).collect()
    }

    fn asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.asker.asked.lock().expect("held"))
    }

    async fn of_zen(&self, address: IpAddr) -> Opinion {
        opinion_of(ZEN, &address_of(&self.reputation, address).await)
    }
}

fn opinion_of(name: &str, answers: &[Answer]) -> Opinion {
    let mut answers = answers.iter();
    let found = answers.find(|answer| answer.service.name() == name);
    found.expect("a service of these").opinion.clone()
}

async fn address_of(reputation: &Arc<Reputation>, address: IpAddr) -> Vec<Answer> {
    let address = Some(address);
    let subjects = Subjects {
        address,
        ..Subjects::default()
    };
    reputation.ask(subjects).await.address
}

async fn about_domains(reputation: &Arc<Reputation>, domains: &[DomainName]) -> About<DomainName> {
    let subjects = Subjects {
        domains,
        ..Subjects::default()
    };
    reputation.ask(subjects).await.domains
}

/// What is said of each of `domains` that is asked about.
async fn domains_of(reputation: &Arc<Reputation>, domains: &[DomainName]) -> Vec<Vec<Answer>> {
    let about = about_domains(reputation, domains).await;
    about.each.into_iter().map(|(_, answers)| answers).collect()
}

async fn files_of(reputation: &Arc<Reputation>, files: &[FileDigest]) -> Vec<Vec<Answer>> {
    let subjects = Subjects {
        files,
        ..Subjects::default()
    };
    let about = reputation.ask(subjects).await.files;
    about.each.into_iter().map(|(_, answers)| answers).collect()
}

/// Lets whatever can go on do so. The time of these tests stands still but for
/// this.
async fn settle() {
    sleep(Duration::from_millis(1)).await;
}

fn listed() -> Says {
    Says::Now(BlocklistAnswer::Listed(vec![HIGH]))
}

fn domains(count: usize) -> Vec<DomainName> {
    let names = (0..count).map(|number| format!("n{number}.example"));
    names
        .map(|name| DomainName::parse(&name).expect("a name"))
        .collect()
}

/// The names of the services `is_wanted` holds for.
fn names(is_wanted: impl Fn(&Service) -> bool) -> BTreeSet<&'static str> {
    let catalog = Service::CATALOG.iter();
    catalog
        .filter(|service| is_wanted(service))
        .map(Service::name)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn the_services_tested_and_asked_are_those_the_terms_allow() {
    for install_type in InstallType::ALL {
        let mut stage = Stage::new(install_type);
        stage.run().await;
        let free = names(|service| service.allowed(install_type) == Allowed::Free);
        let tested = stage.tested().into_iter();
        let tested: BTreeSet<_> = tested
            .map(|(name, _, key)| {
                assert_eq!(key, None);
                name
            })
            .collect();
        assert_eq!(tested, free);
        for state in stage.reputation.services() {
            let is_free = free.contains(state.service.name());
            for (_, kind) in state.kinds {
                assert_eq!(kind == KindState::InUse, is_free);
            }
        }

        let answers = address_of(&stage.reputation, PEER).await;
        let digest = FileDigest::of(b"a file").expect("not empty");
        let of_files = files_of(&stage.reputation, &[digest]).await;
        let of_domains = domains_of(&stage.reputation, &domains(1)).await;
        let answers = answers.into_iter().chain(of_files.into_iter().flatten());
        for answer in answers.chain(of_domains.into_iter().flatten()) {
            let name = answer.service.name();
            let expected = match free.contains(name) {
                true => Opinion::NotListed,
                false => Opinion::NotAsked(NotAsked::Off),
            };
            assert_eq!(answer.opinion, expected, "{name}");
        }
        let asked: BTreeSet<_> = stage.asked().into_iter().collect();
        let of_ipv4 = |service: &Service| {
            let mut kinds = service.asked.iter();
            kinds.any(|(asked, _)| *asked != Asked::Ipv6)
        };
        let expected = names(|service| free.contains(service.name()) && of_ipv4(service));
        assert_eq!(asked, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_service_is_not_asked_before_its_first_test_ended() {
    let mut stage = Stage::new(InstallType::Personal);
    stage.asker.is_ready.send_replace(false);
    stage.says(ZEN, listed());
    let not_tested = Opinion::NotAsked(NotAsked::NotTested);
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    stage.run().await;
    // Nobody can be asked yet, which is no failure of a service.
    assert_eq!(stage.tested(), []);
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    *stage.asker.test_time.lock().expect("held") = Duration::from_secs(2);
    stage.asker.is_ready.send_replace(true);
    settle().await;
    assert!(!stage.tested().is_empty());
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    assert_eq!(stage.asked(), Vec::<&str>::new());
    sleep(Duration::from_secs(2)).await;
    assert_eq!(stage.of_zen(PEER).await, Opinion::Listed(Confidence::High));
    assert_eq!(stage.state(ZEN).tested_at_unix_ms, Some(AT));
}

/// Whatever a list that does not work says of an address, it is not asked.
#[tokio::test(start_paused = true)]
async fn a_service_that_fails_its_test_says_nothing_of_anybody() {
    for result in [
        REFUSED,
        TestResult::TestEntryNotListed,
        TestResult::OtherCodes(vec![HIGH]),
        TestResult::ListsEverything,
        TestResult::OtherCodesForClean(vec![HIGH]),
        TestResult::NoAnswer,
    ] {
        let mut stage = Stage::new(InstallType::Personal);
        stage.says(ZEN, listed());
        stage.tests_give(ZEN, Asked::Ipv4, result.clone());
        stage.run().await;
        let failed = Opinion::NotAsked(NotAsked::TestFailed);
        assert_eq!(stage.of_zen(PEER).await, failed, "{result:?}");
        assert!(!stage.asked().contains(&ZEN), "{result:?}");
        // The other kind passed, and is in use.
        let ipv6 = "2001:db8::1".parse().expect("an address");
        assert_eq!(stage.of_zen(ipv6).await, Opinion::Listed(Confidence::High));
        assert_eq!(stage.kind(ZEN, Asked::Ipv6), KindState::InUse);

        let alert = stage.alerts.of(ZEN, Asked::Ipv4);
        assert_eq!(alert.is_none(), result == TestResult::NoAnswer);
        if let Some(text) = alert {
            assert!(text.contains(&result.told(false)), "{text}");
        }
        assert_eq!(stage.alerts.of(ZEN, Asked::Ipv6), None);

        stage.tests_give(ZEN, Asked::Ipv4, TestResult::Passed);
        sleep(REPUTATION_TEST_INTERVAL).await;
        assert_eq!(stage.of_zen(PEER).await, Opinion::Listed(Confidence::High));
        assert_eq!(stage.alerts.open(), []);
    }
}

/// Between two tests, nobody is refused by a service that has what none may have.
#[tokio::test(start_paused = true)]
async fn a_service_that_begins_to_list_everything_is_out_of_use_at_once() {
    let high = Opinion::Listed(Confidence::High);
    let ipv6 = "2001:db8::1".parse().expect("an address");
    for result in [
        TestResult::ListsEverything,
        TestResult::OtherCodesForClean(vec![HIGH]),
        REFUSED,
    ] {
        let stage = Stage::started().await;
        stage.says(ZEN, listed());
        assert_eq!(stage.of_zen(PEER).await, high);
        // It is asked anew after its time, and not before.
        stage.says_of_clean(ZEN, Some(result.clone()));
        sleep(REPUTATION_CLEAN_REMEMBERED - Duration::from_secs(1)).await;
        assert_eq!(stage.of_zen(PEER).await, high);
        let asked = std::mem::take(&mut *stage.asker.asked_clean.lock().expect("held"));
        assert_eq!(asked, [(ZEN, Asked::Ipv4)]);

        sleep(Duration::from_secs(1)).await;
        stage.tests_give(ZEN, Asked::Ipv4, result.clone());
        stage.tested();
        assert_eq!(stage.of_zen(PEER).await, Opinion::Unavailable, "{result:?}");
        let failed = Opinion::NotAsked(NotAsked::TestFailed);
        assert_eq!(stage.of_zen(PEER).await, failed);
        let alert = stage.alerts.of(ZEN, Asked::Ipv4).expect("raised");
        assert!(alert.contains(&result.told(false)), "{alert}");
        // The other kind stands, and a test is made at once.
        assert_eq!(stage.alerts.of(ZEN, Asked::Ipv6), None);
        settle().await;
        assert!(stage.tested().contains(&(ZEN, Asked::Ipv4, None)));
        assert_eq!(stage.kind(ZEN, Asked::Ipv6), KindState::InUse);
        assert_ne!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);

        // It comes back with a test that passes.
        stage.says_of_clean(ZEN, Some(TestResult::Passed));
        stage.tests_give(ZEN, Asked::Ipv4, TestResult::Passed);
        sleep(REPUTATION_TEST_INTERVAL).await;
        assert_eq!(stage.of_zen(PEER).await, high);
        assert_eq!(stage.of_zen(ipv6).await, high);
        assert_eq!(stage.alerts.open(), []);
    }
}

/// One nobody can ask says nothing of the service, and refuses nobody meanwhile.
#[tokio::test(start_paused = true)]
async fn a_service_that_does_not_say_what_it_may_not_have_refuses_nobody() {
    let stage = Stage::started().await;
    stage.says(ZEN, listed());
    stage.says_of_clean(ZEN, None);
    let mut asking = JoinSet::new();
    for _ in 0..CLIENT_CHECKS_AT_ONCE {
        let reputation = Arc::clone(&stage.reputation);
        asking.spawn(async move { address_of(&reputation, PEER).await });
    }
    let began = now();
    while let Some(ended) = asking.join_next().await {
        let answers = ended.expect("told");
        assert_eq!(opinion_of(ZEN, &answers), Opinion::Unavailable);
    }
    // One of them asks, and all have its answer.
    assert_eq!(now() - began, REPUTATION_LOOKUP_TIME_MAX);
    let asked = stage.asker.asked_clean.lock().expect("held").len();
    assert_eq!(asked, 1);
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);
    assert_eq!((stage.alerts.open(), stage.alerts.raised()), (vec![], 0));

    // One lost packet is soon forgotten.
    stage.says_of_clean(ZEN, Some(TestResult::Passed));
    assert_eq!(stage.of_zen(PEER).await, Opinion::Unavailable);
    sleep(REPUTATION_CLEAN_SILENCE_REMEMBERED).await;
    let high = Opinion::Listed(Confidence::High);
    assert_eq!(stage.of_zen(PEER).await, high);
}

/// A service that passes each test and then has what none may have, as one of
/// several servers of it may: its alert stays, and does not come and go.
#[tokio::test(start_paused = true)]
async fn a_service_that_fails_again_after_its_test_is_out_of_use_until_the_next() {
    let stage = Stage::started().await;
    stage.says(ZEN, listed());
    stage.says_of_clean(ZEN, Some(TestResult::ListsEverything));
    stage.alerts.raised();
    for hour in 0..5 {
        for _ in 0..REPUTATION_TEST_INTERVAL.as_secs() {
            assert_ne!(stage.of_zen(PEER).await, Opinion::Listed(Confidence::High));
            sleep(Duration::from_secs(1)).await;
        }
        let raised = stage.alerts.raised();
        assert!((1..=2).contains(&raised), "{raised} in the hour {hour}");
        assert!(stage.alerts.of(ZEN, Asked::Ipv4).is_some());
    }
    // It is back with a test after it is right.
    stage.says_of_clean(ZEN, Some(TestResult::Passed));
    sleep(REPUTATION_TEST_INTERVAL).await;
    let high = Opinion::Listed(Confidence::High);
    assert_eq!(stage.of_zen(PEER).await, high);
    assert_eq!(stage.alerts.open(), []);
    // One fault long after another is tested at once.
    stage.says_of_clean(ZEN, Some(TestResult::ListsEverything));
    sleep(REPUTATION_TEST_INTERVAL).await;
    assert_eq!(stage.of_zen(PEER).await, Opinion::Unavailable);
    stage.says_of_clean(ZEN, Some(TestResult::Passed));
    sleep(REPUTATION_CLEAN_REMEMBERED).await;
    assert_eq!(stage.of_zen(PEER).await, high);
}

/// As many clients of both kinds of addresses are asked about at once as of one.
#[tokio::test(start_paused = true)]
async fn both_kinds_of_addresses_share_the_turns() {
    let stage = Stage::started().await;
    stage.says(ZEN, Says::Never);
    let mut asking = JoinSet::new();
    let ipv6: IpAddr = "2001:db8::1".parse().expect("an address");
    for address in [PEER, ipv6] {
        for _ in 0..CLIENT_CHECKS_AT_ONCE {
            let reputation = Arc::clone(&stage.reputation);
            asking.spawn(async move { address_of(&reputation, address).await });
        }
    }
    settle().await;
    let (now, _) = stage.asker.at_once.lock().expect("held")[ZEN];
    assert_eq!(now, CLIENT_CHECKS_AT_ONCE);
}

#[tokio::test(start_paused = true)]
async fn silence_is_told_at_the_second_test_in_a_row() {
    let mut stage = Stage::new(InstallType::Personal);
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::NoAnswer);
    stage.run().await;
    assert_eq!(stage.alerts.open(), []);
    // It is asked again soon, and one that answers begins the count again.
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::Passed);
    sleep(REPUTATION_TEST_RETRY_INTERVAL).await;
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::NoAnswer);
    sleep(REPUTATION_TEST_INTERVAL).await;
    assert!(matches!(stage.kind(ZEN, Asked::Ipv4), KindState::Failed(_)));
    assert_eq!(stage.alerts.open(), []);
    sleep(REPUTATION_TEST_RETRY_INTERVAL).await;
    let text = stage.alerts.of(ZEN, Asked::Ipv4).expect("raised");
    assert!(text.contains("no answer"), "{text}");
    assert_eq!(stage.alerts.open().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_test_nobody_documents_is_told_as_a_doubt() {
    let mut stage = Stage::new(InstallType::Personal);
    let result = TestResult::TestEntryNotListed;
    let with_ours = Service::CATALOG.iter().flat_map(|service| {
        let kinds = service.asked.iter();
        kinds.map(move |(asked, test)| (service, *asked, test.listed.source))
    });
    let with_ours: Vec<_> = with_ours
        .filter(|(service, ..)| service.allowed(InstallType::Personal) == Allowed::Free)
        .collect();
    for (service, asked, _) in &with_ours {
        stage.tests_give(service.name(), *asked, result.clone());
    }
    stage.run().await;
    for (service, asked, source) in with_ours {
        let text = stage.alerts.of(service.name(), asked).expect("raised");
        let is_doubted = text.contains("the test be wrong");
        assert_eq!(is_doubted, source != Source::Operator, "{text}");
    }
}

#[tokio::test(start_paused = true)]
async fn each_change_is_followed_by_a_test_at_once() {
    let stage = Stage::started().await;
    stage.tested();
    let is_of = |name: &str| {
        let service = Service::named(name).expect("in the catalog");
        service.asked.iter().map(|(asked, _)| *asked)
    };
    stage.switch(ZEN, Switch::Off).await;
    assert_eq!(stage.tested(), []);
    assert_eq!(stage.of_zen(PEER).await, Opinion::NotAsked(NotAsked::Off));
    for switch in [Switch::On, Switch::Auto] {
        stage.switch(ZEN, switch).await;
        let expected: Vec<_> = is_of(ZEN).map(|asked| (ZEN, asked, None)).collect();
        assert_eq!(stage.tested(), expected);
        assert_eq!(stage.of_zen(PEER).await, Opinion::NotListed);
    }

    // With a key another zone is asked, which is tested first.
    *stage.asker.test_time.lock().expect("held") = Duration::from_secs(1);
    let key = "a-key";
    let set = |operator: &mut Operator| {
        operator.keys.insert(Provider::Spamhaus, key.to_owned());
    };
    stage.change(set).await;
    let not_tested = Opinion::NotAsked(NotAsked::NotTested);
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(stage.of_zen(PEER).await, Opinion::NotListed);
    let tested = stage.tested();
    assert!(
        tested
            .iter()
            .all(|(_, _, with)| with.as_deref() == Some(key))
    );
    let tested: BTreeSet<_> = tested.into_iter().map(|(name, ..)| name).collect();
    let of_provider = names(|service| {
        let keyed = service.keyed_zone;
        keyed.is_some_and(|keyed| keyed.provider == Provider::Spamhaus)
            && service.personal != Allowed::PaidKey
    });
    assert_eq!(tested, of_provider);

    // A key that is refused does not lead back to the zone without one.
    stage.tests_give(ZEN, Asked::Ipv4, REFUSED);
    sleep(REPUTATION_TEST_INTERVAL + Duration::from_secs(1)).await;
    let failed = Opinion::NotAsked(NotAsked::TestFailed);
    assert_eq!(stage.of_zen(PEER).await, failed);
    assert!(
        stage
            .tested()
            .iter()
            .all(|(name, _, with)| { !of_provider.contains(name) || with.as_deref() == Some(key) })
    );
    for (_, text) in stage.alerts.open() {
        assert!(!text.contains(key), "{text}");
    }
}

#[tokio::test(start_paused = true)]
async fn another_install_type_switches_the_services_off_with_their_alerts() {
    let mut stage = Stage::new(InstallType::Personal);
    for (asked, _) in Service::named(ZEN).expect("in the catalog").asked {
        stage.tests_give(ZEN, *asked, REFUSED);
    }
    stage.tests_give("psbl", Asked::Ipv4, REFUSED);
    stage.run().await;
    assert!(stage.alerts.of(ZEN, Asked::Ipv4).is_some());
    stage
        .change(|operator| operator.install_type = InstallType::Organization)
        .await;
    assert_eq!(stage.state(ZEN).standing, Standing::Off);
    assert_eq!(stage.of_zen(PEER).await, Opinion::NotAsked(NotAsked::Off));
    let open = stage.alerts.open();
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(stage.alerts.of("psbl", Asked::Ipv4).is_some());

    stage.switch("abusix-combined", Switch::On).await;
    let without_key = Opinion::NotAsked(NotAsked::WithoutKey);
    let answers = address_of(&stage.reputation, PEER).await;
    assert_eq!(opinion_of("abusix-combined", &answers), without_key);
}

/// An alert of an earlier run is about a service nobody asks now.
#[tokio::test(start_paused = true)]
async fn the_alerts_of_a_service_that_is_off_at_the_start_are_cleared() {
    let mut stage = Stage::new(InstallType::Organization);
    for service in Service::CATALOG {
        stage.alerts.raise(Alert::UnusableBlocklistCode {
            list: service.name().to_owned(),
            code: HIGH,
            refusal: None,
        });
    }
    stage.asker.is_ready.send_replace(false);
    stage.run().await;
    let open = stage.alerts.open().into_iter().map(|(key, _)| key);
    let on = Service::CATALOG.iter();
    let on = on.filter(|service| service.organization == Allowed::Free);
    let expected: Vec<_> = on
        .map(|service| AlertKey::blocklist_code(service.name()))
        .collect();
    assert_eq!(open.collect::<Vec<_>>(), expected);
}

#[tokio::test(start_paused = true)]
async fn a_lookup_under_way_leaves_no_alert_about_a_service_switched_off() {
    let stage = Stage::started().await;
    stage.says(ZEN, Says::RefusesAfter(Duration::from_secs(1)));
    let reputation = Arc::clone(&stage.reputation);
    let asking = tokio::spawn(async move { address_of(&reputation, PEER).await });
    settle().await;
    assert!(stage.asked().contains(&ZEN));
    stage.switch(ZEN, Switch::Off).await;
    // It answers after the switch, with a code that opens an alert.
    let answers = asking.await.expect("no panic");
    assert_eq!(opinion_of(ZEN, &answers), Opinion::Unavailable);
    settle().await;
    assert_eq!(stage.alerts.open(), []);
    // The same without the switch: the alert is there.
    stage.switch(ZEN, Switch::On).await;
    assert_eq!(stage.of_zen(PEER).await, Opinion::Unavailable);
    assert_eq!(stage.alerts.open().len(), 1);
}

/// A flood of names, of a list that no longer answers, is what the author of a
/// message can do. The address of the client is asked about all the same.
#[tokio::test(start_paused = true)]
async fn what_messages_are_made_of_takes_no_turn_of_the_address() {
    let stage = Stage::started().await;
    stage.says(ZEN, listed());
    let of_domains = names(|service| {
        let mut kinds = service.asked.iter();
        kinds.any(|(asked, _)| *asked == Asked::Domain)
    });
    for name in &of_domains {
        stage.says(name, Says::Never);
    }
    // One address list that is as slow does not hold the others either.
    stage.says("spamcop", Says::Never);
    let mut flood = JoinSet::new();
    for _ in 0..4 * REPUTATION_LOOKUPS_AT_ONCE {
        let reputation = Arc::clone(&stage.reputation);
        flood.spawn(async move {
            let names = domains(REPUTATION_ASKED_PER_MESSAGE_MAX);
            domains_of(&reputation, &names).await;
            address_of(&reputation, PEER).await;
        });
    }
    settle().await;
    for _ in 0..CLIENT_CHECKS_AT_ONCE {
        let reputation = Arc::clone(&stage.reputation);
        flood.spawn(async move {
            address_of(&reputation, PEER).await;
        });
    }
    settle().await;
    let began = now();
    let answers = address_of(&stage.reputation, PEER).await;
    assert_eq!(opinion_of(ZEN, &answers), Opinion::Listed(Confidence::High));
    assert_eq!(opinion_of("psbl", &answers), Opinion::NotListed);
    let no_turn = Opinion::NotAsked(NotAsked::NoTurn);
    assert_eq!(opinion_of("spamcop", &answers), no_turn);
    assert!(now() - began < SPAM_LAYER_TIME_MAX);
    let at_once = stage.asker.at_once.lock().expect("held").clone();
    for (name, (_, most)) in at_once {
        let most_allowed = match of_domains.contains(name) {
            true => REPUTATION_LOOKUPS_AT_ONCE,
            false => CLIENT_CHECKS_AT_ONCE,
        };
        assert!(most <= most_allowed, "{name}: {most}");
    }
    let counted = stage.counted.lock().expect("held");
    assert!(counted.contains(&("spamcop", Counted::NoTurn)));
}

#[tokio::test(start_paused = true)]
async fn one_message_has_a_few_turns_and_what_was_not_asked_is_said() {
    let stage = Stage::started().await;
    const DBL: &str = "spamhaus-dbl";
    let more = REPUTATION_ASKED_PER_MESSAGE_MAX + 3;
    let about = about_domains(&stage.reputation, &domains(more)).await;
    assert_eq!(about.each.len(), REPUTATION_ASKED_PER_MESSAGE_MAX);
    assert_eq!(about.left_out, 3);
    for ((asked, answers), given) in about.each.iter().zip(domains(more)) {
        assert_eq!(*asked, given);
        assert_eq!(opinion_of(DBL, answers), Opinion::NotListed, "{given}");
    }

    stage.says(DBL, Says::Never);
    let began = now();
    let answers = domains_of(&stage.reputation, &domains(more)).await;
    let took = now() - began;
    assert!(took <= REPUTATION_TURN_WAIT_MAX + REPUTATION_LOOKUP_TIME_MAX);
    let opinions = answers.iter().map(|answers| opinion_of(DBL, answers));
    let opinions: Vec<_> = opinions.collect();
    let count = |opinion| opinions.iter().filter(|found| **found == opinion).count();
    assert_eq!(count(Opinion::Unavailable), REPUTATION_LOOKUPS_PER_MESSAGE);
    assert_eq!(
        count(Opinion::NotAsked(NotAsked::NoTurn)),
        REPUTATION_ASKED_PER_MESSAGE_MAX - REPUTATION_LOOKUPS_PER_MESSAGE
    );
    assert_eq!(count(Opinion::NotListed), 0);
    // The list that is slow costs the message none of the others.
    for answers in &answers[..REPUTATION_ASKED_PER_MESSAGE_MAX] {
        assert_eq!(opinion_of("surbl", answers), Opinion::NotListed);
    }
}

#[tokio::test(start_paused = true)]
async fn each_answer_is_told_and_counted_as_what_it_is() {
    let stage = Stage::started().await;
    let unavailable = |why| Says::Now(BlocklistAnswer::Unavailable(why));
    let refused = Unusable::Refused(HIGH, "a reason");
    for (says, opinion, counted) in [
        (
            listed(),
            Opinion::Listed(Confidence::High),
            Some(Counted::Listed),
        ),
        (
            Says::Now(BlocklistAnswer::NotListed),
            Opinion::NotListed,
            Some(Counted::NotListed),
        ),
        (
            unavailable(refused),
            Opinion::Unavailable,
            Some(Counted::Refused),
        ),
        (
            unavailable(Unusable::Undocumented(vec![HIGH])),
            Opinion::Unavailable,
            Some(Counted::Undocumented),
        ),
        (
            unavailable(Unusable::NoAnswer),
            Opinion::Unavailable,
            Some(Counted::NoAnswer),
        ),
        (
            Says::Now(BlocklistAnswer::Listed(vec![Ipv4Addr::new(
                198, 51, 100, 1,
            )])),
            Opinion::Unavailable,
            Some(Counted::Undocumented),
        ),
        (Says::Never, Opinion::Unavailable, Some(Counted::NoAnswer)),
        // The name was the fault, so nothing is counted against the service.
        (
            unavailable(Unusable::CannotBeAsked),
            Opinion::NotAsked(NotAsked::NotAName),
            None,
        ),
    ] {
        stage.says(ZEN, says);
        stage.counted.lock().expect("held").clear();
        assert_eq!(stage.of_zen(PEER).await, opinion);
        let all = stage.counted.lock().expect("held").clone();
        let of_zen: Vec<_> = all.into_iter().filter(|(name, _)| *name == ZEN).collect();
        let expected: Vec<_> = counted.into_iter().map(|counted| (ZEN, counted)).collect();
        assert_eq!(of_zen, expected);
    }
}

/// A list by bits gives several things at once, one of which is no bad sign.
#[tokio::test(start_paused = true)]
async fn the_class_of_an_answer_is_the_highest_of_its_codes() {
    let stage = Stage::started().await;
    let surbl = async |codes: Vec<Ipv4Addr>| {
        stage.says("surbl", Says::Now(BlocklistAnswer::Listed(codes)));
        let answers = domains_of(&stage.reputation, &domains(1)).await;
        opinion_of("surbl", &answers[0])
    };
    let code = |bits| Ipv4Addr::new(127, 0, 0, bits);
    let codes = Service::named("surbl").expect("in the catalog").codes;
    let bit = |class| {
        let found = codes.bits.iter().find(|bit| bit.class == class);
        found.expect("one").bit
    };
    let (note, low) = (bit(Class::Note), bit(Class::Low));
    assert_eq!(surbl(vec![code(note)]).await, Opinion::Noted);
    for found in [vec![code(note | low)], vec![code(note), code(low)]] {
        assert_eq!(surbl(found).await, Opinion::Listed(Confidence::Low));
    }
}

#[tokio::test(start_paused = true)]
async fn an_operator_has_a_test_made_now() {
    let stage = Stage::started().await;
    stage.tested();
    assert!(stage.reputation.test(Some("nobody")).await.is_none());
    stage.tests_give(ZEN, Asked::Ipv4, REFUSED);
    let found = stage.reputation.test(Some(ZEN)).await.expect("known");
    let [found] = &found[..] else {
        panic!("{found:?}");
    };
    assert!(matches!(
        found.kinds[0],
        (Asked::Ipv4, KindState::Failed(_))
    ));
    let of = |tested: Vec<(&'static str, Asked, Option<String>)>| {
        let names = tested.into_iter().map(|(name, ..)| name);
        names.collect::<BTreeSet<_>>()
    };
    assert_eq!(of(stage.tested()), BTreeSet::from([ZEN]));

    // One under way goes to its end, and one more serves all who asked since.
    let time = REPUTATION_LOOKUP_TIME_MAX / 2;
    *stage.asker.test_time.lock().expect("held") = time;
    let first = Arc::clone(&stage.reputation);
    let first = tokio::spawn(async move { first.test(None).await });
    sleep(time / 2).await;
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::Passed);
    let began = now();
    let mut asking = JoinSet::new();
    for _ in 0..5 {
        let reputation = Arc::clone(&stage.reputation);
        asking.spawn(async move { reputation.test(None).await.expect("every one").len() });
    }
    let all = asking.join_all().await;
    assert_eq!(all, [Service::CATALOG.len(); 5]);
    assert!(now() - began <= 2 * time);
    assert!(first.await.expect("no panic").is_some());
    let tested = stage.tested();
    let free = names(|service| service.personal == Allowed::Free);
    let of_zen = tested
        .iter()
        .filter(|(name, asked, _)| (*name, *asked) == (ZEN, Asked::Ipv4));
    assert_eq!(of_zen.count(), 2);
    assert_eq!(of(tested), free);

    // One that is off is not asked for a test either.
    stage.switch(ZEN, Switch::Off).await;
    stage.tested();
    let off = stage.reputation.test(Some(ZEN)).await.expect("known");
    assert_eq!(off[0].standing, Standing::Off);
    assert_eq!(stage.tested(), []);
}

/// Neither the work that follows the settings nor its turn has come yet.
#[tokio::test(start_paused = true)]
async fn a_lookup_is_made_as_the_settings_are_when_it_leaves() {
    let stage = Stage::started().await;
    // The zone of another key was never tested.
    let set = |key: Option<&str>| {
        let mut operator = stage.operator.lock().expect("held");
        operator.keys.clear();
        let key = key.map(|key| (Provider::Spamhaus, key.to_owned()));
        operator.keys.extend(key);
    };
    set(Some("a-key"));
    let not_tested = Opinion::NotAsked(NotAsked::NotTested);
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    assert!(!stage.asked().contains(&ZEN));
    set(None);

    stage.says(ZEN, Says::RefusesAfter(Duration::from_secs(1)));
    let mut asking = JoinSet::new();
    for _ in 0..=CLIENT_CHECKS_AT_ONCE {
        let reputation = Arc::clone(&stage.reputation);
        asking.spawn(async move { opinion_of(ZEN, &address_of(&reputation, PEER).await) });
    }
    settle().await;
    stage.switch(ZEN, Switch::Off).await;
    let opinions = asking.join_all().await;
    let off = Opinion::NotAsked(NotAsked::Off);
    assert_eq!(opinions.iter().filter(|found| **found == off).count(), 1);
    let asked = stage.asked().into_iter().filter(|name| *name == ZEN);
    assert_eq!(asked.count(), CLIENT_CHECKS_AT_ONCE);
}

/// Somebody who asks again and again gets tests, and puts none off.
#[tokio::test(start_paused = true)]
async fn requests_that_never_stop_put_off_no_test() {
    let stage = Stage::started().await;
    *stage.asker.test_time.lock().expect("held") = Duration::from_secs(2);
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::ListsEverything);
    let mut asking = JoinSet::new();
    for _ in 0..10 {
        let reputation = Arc::clone(&stage.reputation);
        asking.spawn(async move { reputation.test(Some(ZEN)).await });
        sleep(Duration::from_secs(1)).await;
    }
    assert!(matches!(stage.kind(ZEN, Asked::Ipv4), KindState::Failed(_)));
    assert!(stage.alerts.of(ZEN, Asked::Ipv4).is_some());
}

/// No service learns the address of a network of this host, and the test entry of
/// the lists is no client.
#[tokio::test(start_paused = true)]
async fn an_address_that_is_not_public_is_told_to_nobody() {
    let mut stage = Stage::new(InstallType::Personal);
    let reputation = Arc::get_mut(&mut stage.reputation).expect("alone");
    reputation.takes_any_address = false;
    stage.run().await;
    stage.says(ZEN, listed());
    stage.asked();
    for text in [
        "10.0.0.5",
        "192.168.1.4",
        "127.0.0.2",
        "::1",
        "fe80::1",
        "fd00::1",
        "0.0.0.0",
        "100.64.0.1",
        "192.0.2.1",
        "2001:db8::1",
        "::ffff:10.0.0.5",
    ] {
        let answers = address_of(&stage.reputation, text.parse().expect("one")).await;
        assert!(!answers.is_empty(), "{text}");
        for answer in answers {
            let not_public = Opinion::NotAsked(NotAsked::NotPublic);
            assert_eq!(answer.opinion, not_public, "{text}");
        }
        assert_eq!(stage.asked(), Vec::<&str>::new(), "{text}");
    }
    let public = "9.9.9.9".parse().expect("an address");
    assert_eq!(
        stage.of_zen(public).await,
        Opinion::Listed(Confidence::High)
    );
}

/// However a socket writes the address of an IPv4 client.
#[tokio::test(start_paused = true)]
async fn a_mapped_address_is_asked_about_as_ipv4() {
    let stage = Stage::started().await;
    let IpAddr::V4(peer) = PEER else {
        panic!("not IPv4");
    };
    let mapped = address_of(&stage.reputation, peer.to_ipv6_mapped().into()).await;
    assert_eq!(mapped, address_of(&stage.reputation, PEER).await);
    assert!(mapped.iter().any(|answer| answer.service.name() == "psbl"));
}

/// The alert of the test says why the service is out of use. That about its codes
/// would stay for good, since nobody asks it any more.
#[tokio::test(start_paused = true)]
async fn a_service_out_of_use_keeps_no_alert_about_its_codes() {
    let stage = Stage::started().await;
    stage.says(ZEN, Says::RefusesAfter(Duration::from_secs(1)));
    let code = AlertKey::blocklist_code(ZEN);
    let is_open = || stage.alerts.open().iter().any(|(key, _)| *key == code);
    stage.of_zen(PEER).await;
    assert!(is_open());
    // While it is asked about the others, its codes still matter.
    stage.tests_give(ZEN, Asked::Ipv4, REFUSED);
    stage.reputation.test(Some(ZEN)).await;
    settle().await;
    assert!(is_open());
    stage.tests_give(ZEN, Asked::Ipv6, REFUSED);
    // One is under way when the test ends.
    let reputation = Arc::clone(&stage.reputation);
    let ipv6 = "2001:db8::1".parse().expect("an address");
    let asking = tokio::spawn(async move { address_of(&reputation, ipv6).await });
    settle().await;
    stage.reputation.test(Some(ZEN)).await;
    asking.await.expect("no panic");
    settle().await;
    assert!(!is_open());
    assert!(stage.alerts.of(ZEN, Asked::Ipv4).is_some());
}

/// One that answers its test too late never answers about anybody.
#[tokio::test(start_paused = true)]
async fn a_test_has_the_time_of_a_lookup() {
    let mut stage = Stage::new(InstallType::Personal);
    let limit = REPUTATION_LOOKUP_TIME_MAX;
    *stage.asker.test_time.lock().expect("held") = limit - Duration::from_millis(1);
    stage.run().await;
    sleep(limit).await;
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);
    *stage.asker.test_time.lock().expect("held") = limit + Duration::from_millis(1);
    let began = now();
    stage.reputation.test(Some(ZEN)).await;
    // A packet may have been lost: it is tested twice.
    assert_eq!(now() - began, 2 * limit);
    let KindState::Failed(reason) = stage.kind(ZEN, Asked::Ipv4) else {
        panic!("in use");
    };
    assert!(reason.contains("no answer"), "{reason}");
}

/// The author of a message repeats a name to hide another behind the limit.
#[tokio::test(start_paused = true)]
async fn what_comes_twice_is_asked_once_and_takes_one_place() {
    let stage = Stage::started().await;
    let bad = DomainName::parse("bad.example").expect("a name");
    let mut names = vec![domains(1).remove(0); REPUTATION_ASKED_PER_MESSAGE_MAX];
    names.push(bad.clone());
    stage.questions_to("surbl");
    let about = about_domains(&stage.reputation, &names).await;
    assert_eq!(about.left_out, 0);
    let asked: Vec<_> = about.each.iter().map(|(name, _)| name.clone()).collect();
    assert_eq!(asked, [names[0].clone(), bad]);
    assert_eq!(stage.questions_to("surbl").len(), 2);

    let digest = |bytes: &[u8]| FileDigest::of(bytes).expect("not empty");
    let mut files = vec![digest(b"same"); REPUTATION_ASKED_PER_MESSAGE_MAX];
    files.push(digest(b"other"));
    assert_eq!(files_of(&stage.reputation, &files).await.len(), 2);
    assert_eq!(stage.questions_to("cymru-mhr").len(), 2);
}

/// Each thing goes to the services as it is, and no service sees another one.
#[tokio::test(start_paused = true)]
async fn each_service_is_asked_about_the_thing_in_its_own_form() {
    let stage = Stage::started().await;
    let name = |text| DomainName::parse(text).expect("a name");
    let host = name("a.b.shop.example");
    stage.asker.questions.lock().expect("held").clear();
    domains_of(&stage.reputation, std::slice::from_ref(&host)).await;
    let made = stage.asker.questions.lock().expect("held").clone();
    let asked = |service: &str| -> BTreeSet<String> {
        let made = made.iter().filter(|(name, ..)| *name == service);
        made.map(|(.., about)| about.clone()).collect()
    };
    for service in Service::CATALOG {
        let is_asked = service
            .asked
            .iter()
            .any(|(asked, _)| *asked == Asked::Domain)
            && service.personal == Allowed::Free;
        let names = service.domains.names(&host);
        let names = names.iter().map(DomainName::to_string);
        let expected: BTreeSet<_> = names.filter(|_| is_asked).collect();
        assert_eq!(asked(service.name()), expected, "{}", service.name());
    }
    assert!(asked("spamhaus-dbl").contains("a.b.shop.example"));
    assert_eq!(asked("uribl").len(), 2);
    // Two hosts of one domain share the question about it.
    stage.questions_to("uribl");
    let hosts = [name("www.shop.example"), name("mail.shop.example")];
    domains_of(&stage.reputation, &hosts).await;
    assert_eq!(stage.questions_to("uribl").len(), 3);

    let digest = FileDigest::of(b"a file").expect("not empty");
    files_of(&stage.reputation, &[digest]).await;
    let of_file = (None, format!("{:?}", digest.as_bytes()));
    assert_eq!(stage.questions_to("cymru-mhr"), [of_file]);
    stage.of_zen(PEER).await;
    assert_eq!(stage.questions_to(ZEN), [(None, PEER.to_string())]);
}

/// What is known to be bad wins over what is not, whichever name it was found
/// under, and a name that got no answer leaves the other no clean one.
#[test]
fn the_worst_of_two_answers_about_a_domain_stands() {
    let no_turn = Opinion::NotAsked(NotAsked::NoTurn);
    let from_the_worst = [
        Opinion::Listed(Confidence::High),
        Opinion::Listed(Confidence::Low),
        Opinion::Noted,
        Opinion::Unavailable,
        no_turn,
        Opinion::NotListed,
    ];
    for (place, worse) in from_the_worst.iter().enumerate() {
        for better in &from_the_worst[place..] {
            assert_eq!(worse.clone().or(better.clone()), *worse);
            assert_eq!(better.clone().or(worse.clone()), *worse);
        }
        let expected = match worse {
            Opinion::Listed(confidence) => Some(*confidence),
            _ => None,
        };
        assert_eq!(worse.against(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn no_service_learns_a_domain_of_this_server() {
    let stage = Stage::started().await;
    let name = |text| DomainName::parse(text).expect("a name");
    stage
        .change(|operator| operator.hosted.push(name("example.org")))
        .await;
    stage.asked();
    let mut names = vec![name("example.org"), name("www.mail.example.org")];
    let answers = domains_of(&stage.reputation, &names).await;
    for answer in answers.iter().flatten() {
        assert_eq!(answer.opinion, Opinion::NotAsked(NotAsked::Hosted));
    }
    assert_eq!(answers.len(), 2);
    assert_eq!(stage.asked(), Vec::<&str>::new());
    // They take no place of those that are asked about.
    names.push(name("notexample.org"));
    names.extend(domains(REPUTATION_ASKED_PER_MESSAGE_MAX - 1));
    let about = about_domains(&stage.reputation, &names).await;
    assert_eq!(about.left_out, 0);
    assert_eq!(opinion_of("surbl", &about.each[2].1), Opinion::NotListed);
}

/// One call for a whole message ends within the time of a layer, when no service
/// answers at all.
#[tokio::test(start_paused = true)]
async fn all_that_is_asked_of_a_message_fits_the_time_of_a_layer() {
    let stage = Stage::started().await;
    for service in Service::CATALOG {
        stage.says(service.name(), Says::Never);
    }
    let names = domains(REPUTATION_ASKED_PER_MESSAGE_MAX);
    let file = FileDigest::of(b"a file").expect("not empty");
    let subjects = Subjects {
        address: Some(PEER),
        domains: &names,
        files: &[file],
    };
    let began = now();
    let said = stage.reputation.ask(subjects).await;
    assert!(now() - began < SPAM_LAYER_TIME_MAX);
    assert_eq!(opinion_of(ZEN, &said.address), Opinion::Unavailable);
    assert_eq!(said.files.each.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_lookup_has_the_key_that_nothing_shows() {
    let stage = Stage::started().await;
    let key = "a-key-of-the-tests";
    let wanted = Wanted {
        install_type: InstallType::Personal,
        switch: Switch::Auto,
        key: Some(Arc::new(TestKey(key.to_owned()))),
    };
    assert!(!format!("{wanted:?}").contains(key));
    stage
        .change(|operator| {
            operator.keys.insert(Provider::Spamhaus, key.to_owned());
        })
        .await;
    stage.questions_to(ZEN);
    assert_eq!(stage.of_zen(PEER).await, Opinion::NotListed);
    let expected = (Some(key.to_owned()), PEER.to_string());
    assert_eq!(stage.questions_to(ZEN), [expected]);

    // A wrong key is one reason for a list to say nothing of its test entry.
    stage.tests_give(ZEN, Asked::Ipv4, TestResult::TestEntryNotListed);
    stage.tests_give("psbl", Asked::Ipv4, TestResult::TestEntryNotListed);
    stage.reputation.test(None).await;
    let reason = |name| stage.alerts.of(name, Asked::Ipv4).expect("raised");
    assert!(
        reason(ZEN).contains("or the key is wrong"),
        "{}",
        reason(ZEN)
    );
    assert!(!reason("psbl").contains("key"), "{}", reason("psbl"));
}

/// The test of a zone nobody asks any more tells nothing of the one asked now.
#[tokio::test(start_paused = true)]
async fn a_change_during_a_test_begins_another_one() {
    let stage = Stage::started().await;
    *stage.asker.test_time.lock().expect("held") = Duration::from_secs(2);
    let reputation = Arc::clone(&stage.reputation);
    let asking = tokio::spawn(async move { reputation.test(Some(ZEN)).await });
    sleep(Duration::from_secs(1)).await;
    stage.tested();
    let key = "a-key";
    let set = |operator: &mut Operator| {
        operator.keys.insert(Provider::Spamhaus, key.to_owned());
    };
    stage.change(set).await;
    // At once, and not when the first ends.
    let tested = stage.tested();
    assert!(
        tested.contains(&(ZEN, Asked::Ipv4, Some(key.to_owned()))),
        "{tested:?}"
    );
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::NotTested);
    asking.await.expect("no panic");
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);

    let reputation = Arc::clone(&stage.reputation);
    let asking = tokio::spawn(async move { reputation.test(Some(ZEN)).await });
    sleep(Duration::from_secs(1)).await;
    stage.switch(ZEN, Switch::Off).await;
    let state = asking.await.expect("no panic").expect("known").remove(0);
    assert_eq!(
        (state.standing, state.tested_at_unix_ms),
        (Standing::Off, None)
    );
}

/// What a service gave before it was switched off is no test of it now.
#[tokio::test(start_paused = true)]
async fn a_service_switched_on_again_is_tested_before_it_is_asked() {
    let stage = Stage::started().await;
    stage.says(ZEN, listed());
    *stage.asker.test_time.lock().expect("held") = Duration::from_secs(1);
    stage.switch(ZEN, Switch::Off).await;
    let state = stage.state(ZEN);
    assert_eq!(state.tested_at_unix_ms, None);
    assert!(
        state
            .kinds
            .iter()
            .all(|(_, kind)| *kind == KindState::NotTested)
    );
    stage.switch(ZEN, Switch::On).await;
    let not_tested = Opinion::NotAsked(NotAsked::NotTested);
    assert_eq!(stage.of_zen(PEER).await, not_tested);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(stage.of_zen(PEER).await, Opinion::Listed(Confidence::High));
}

/// The state shown is that of the settings as they are, even before the work that
/// follows them saw the change.
#[tokio::test(start_paused = true)]
async fn the_state_shown_is_that_of_the_settings_now() {
    let stage = Stage::started().await;
    assert!(stage.state(ZEN).tested_at_unix_ms.is_some());
    let change = |change: &dyn Fn(&mut Operator)| change(&mut stage.operator.lock().expect("held"));
    change(&|operator| {
        operator.keys.insert(Provider::Spamhaus, "a-key".to_owned());
    });
    assert_eq!(stage.state(ZEN).tested_at_unix_ms, None);
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::NotTested);
    change(&|operator| operator.keys.clear());
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::InUse);
    change(&|operator| {
        operator.switches.insert(ZEN, Switch::Off);
    });
    assert_eq!(stage.state(ZEN).tested_at_unix_ms, None);
    assert_eq!(stage.kind(ZEN, Asked::Ipv4), KindState::NotTested);
}

/// A silence of the service switched off, or asked with another key, is not the
/// first of two.
#[tokio::test(start_paused = true)]
async fn a_change_begins_the_count_of_silences_again() {
    type Change = fn(&mut Operator);
    let off: Change = |operator| {
        operator.switches.insert(ZEN, Switch::Off);
    };
    let on: Change = |operator| {
        operator.switches.insert(ZEN, Switch::On);
    };
    let key: Change = |operator| {
        operator.keys.insert(Provider::Spamhaus, "a-key".to_owned());
    };
    for changes in [&[off, on][..], &[key]] {
        let mut stage = Stage::new(InstallType::Personal);
        stage.tests_give(ZEN, Asked::Ipv4, TestResult::NoAnswer);
        stage.run().await;
        for change in changes {
            stage.change(change).await;
        }
        assert!(matches!(stage.kind(ZEN, Asked::Ipv4), KindState::Failed(_)));
        assert_eq!(stage.alerts.of(ZEN, Asked::Ipv4), None);
        sleep(REPUTATION_TEST_RETRY_INTERVAL).await;
        assert!(stage.alerts.of(ZEN, Asked::Ipv4).is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_panics_is_no_clean_answer() {
    let stage = Stage::started().await;
    stage.says(ZEN, Says::Panics);
    assert_eq!(stage.of_zen(PEER).await, Opinion::Unavailable);
}

/// A job that ends stops the server, where a service nobody tests would stay as its
/// last test left it.
#[tokio::test(start_paused = true)]
async fn the_work_ends_when_that_on_one_service_panics() {
    let stage = Stage::new(InstallType::Personal);
    stage.asker.panics_about.lock().expect("held").push(ZEN);
    let work = tokio::spawn(Arc::clone(&stage.reputation).run());
    let ended = timeout(REPUTATION_TEST_RETRY_INTERVAL, work).await;
    ended.expect("in time").expect("no panic of its own");
}

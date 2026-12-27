//! The layer in its filter, with services that say what the test wants.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tabellarius_types::ManualClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Switch};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_HELD_AFTER, SPAM_LAYER_TIME_MAX, spam_text_memory_bytes,
};
use tokio::sync::watch;

use super::*;
use crate::compute::{AllJobs, Borrowed, Lender, now};
use crate::reputation::{
    Answer, Ask, BlocklistAnswer, Confidence, Pending, Question, Settings, TestResult, Wanted,
};
use crate::test_support::{AT, Site, by_hand, judged_in_time};
use crate::turns::Client;
use crate::{Envelope, Filter, Layers, Refusals, ServerRound, Thresholds};

/// What the services know, and what they were asked.
#[derive(Default)]
struct Services {
    /// The domains each has, by its name.
    listed: Vec<(&'static str, &'static str)>,
    /// None of them answers.
    are_silent: AtomicBool,
    /// This one never does.
    silent: Option<&'static str>,
    /// The code that asks this one fails.
    broken: Option<&'static str>,
    asked: Mutex<Vec<String>>,
}

impl Ask for Services {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    fn test<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(std::future::ready(Some(TestResult::Passed)))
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
        _: Option<&'a str>,
        question: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        let Question::Domain(domain) = question else {
            panic!("the layer asks about domains alone");
        };
        Box::pin(async move {
            let asked = format!("{} {domain}", service.name());
            self.asked.lock().expect("held").push(asked);
            assert!(self.broken != Some(service.name()), "made to panic");
            if self.are_silent.load(Ordering::Relaxed) || self.silent == Some(service.name()) {
                std::future::pending::<()>().await;
            }
            let is_listed = self.listed.contains(&(service.name(), domain.as_str()));
            Some(if is_listed {
                let code = match service.name() {
                    "spamhaus-dbl" => [127, 0, 1, 2],
                    "surbl" => [127, 0, 0, 64],
                    other => panic!("no code of {other} is known here"),
                };
                BlocklistAnswer::Listed(vec![code.into()])
            } else {
                BlocklistAnswer::NotListed
            })
        })
    }
}

/// A server with this layer alone, and services that say what the test wants.
struct Stage {
    site: Site,
    filter: Filter,
    reputation: Arc<Reputation>,
    services: Arc<Services>,
    running: tokio::task::JoinSet<()>,
    _changes: watch::Sender<u64>,
}

impl Stage {
    async fn with(name: &str, services: Services) -> Self {
        Self::lending(name, services, usize::MAX).await
    }

    /// The same, with so much memory for one text and what is kept of it.
    async fn lending(name: &str, services: Services, bytes: usize) -> Self {
        Self::lent_by(name, services, Arc::new(Purse(bytes))).await
    }

    async fn lent_by(name: &str, services: Services, lender: Arc<dyn Lender>) -> Self {
        let services = Arc::new(services);
        let changes = watch::Sender::new(0);
        let reputation = Arc::new(Reputation::new(Settings {
            catalog: Service::CATALOG,
            asks: Arc::clone(&services) as Arc<dyn Ask>,
            wanted: Box::new(|_| Wanted {
                install_type: InstallType::Personal,
                switch: Switch::Auto,
                key: None,
            }),
            changes: changes.subscribe(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(ManualClock::new(AT)),
            is_hosted: Box::new(|domain| domain.as_str() == "hosted.example"),
            counted: Box::new(|_, _| ()),
        }));
        let mut running = tokio::task::JoinSet::new();
        running.spawn(Arc::clone(&reputation).run());
        assert!(reputation.test(None).await.is_some());
        let round = ServerRound::new().with(MessageContent::new(Arc::clone(&reputation)));
        let layers = Layers::none().then_server(round);
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        Self {
            site: Site::open(name).await,
            filter: filter.borrowing_from(lender),
            reputation,
            services,
            running,
            _changes: changes,
        }
    }

    /// What the layer finds in a page.
    async fn judge(&self, page: &str) -> Arc<ServerFindings> {
        self.judge_again(&mail(page)).await
    }

    async fn judge_again(&self, mail: &Arc<Mail>) -> Arc<ServerFindings> {
        let pool = self.site.store().blocking();
        let judge = async || {
            let judged = self.filter.judge_message(&pool, mail, &[], Refusals::Made);
            judged.await
        };
        let verdict = judged_in_time(judge).await;
        assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
        verdict.findings
    }

    /// The same on a clock moved by hand, which goes on once a service is asked.
    async fn judge_while_time_goes_by(&self, page: &str) -> Arc<ServerFindings> {
        self.asked();
        let time_goes_by = async {
            while self.services.asked.lock().expect("held").is_empty() {
                tokio::task::yield_now().await;
            }
            loop {
                tokio::time::advance(Duration::from_millis(50)).await;
                for _ in 0..50 {
                    tokio::task::yield_now().await;
                }
            }
        };
        tokio::select! {
            findings = self.judge(page) => findings,
            () = time_goes_by => unreachable!("it has no end"),
        }
    }

    fn asked(&self) -> Vec<String> {
        let mut asked = std::mem::take(&mut *self.services.asked.lock().expect("held"));
        asked.sort_unstable();
        asked
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.running.abort_all();
    }
}

/// A message that is `page`.
fn mail(page: &str) -> Arc<Mail> {
    let bytes = format!("From: a@shop.example\r\nContent-Type: text/html\r\n\r\n{page}");
    let bytes = bytes.into_bytes();
    let message = Arc::new(tabellarius_mime::read(&bytes));
    Arc::new(Mail::new(bytes, message, Arc::new(Envelope::default())))
}

fn named(findings: &ServerFindings) -> Vec<(&str, i32, Option<&str>)> {
    let signals = findings.signals().iter();
    signals
        .map(|signal| {
            let points = signal.score.in_hundredths();
            (&*signal.name, points, signal.detail.as_deref())
        })
        .collect()
}

const TEXT: &str = "<p>Our shop has new shoes for you this week, and they are all made by hand in the \
    village where my grandfather had his. Come and see them, or write to us if you want a pair that \
    fits, for we also make shoes to measure and mend the old ones.</p>";

fn to(hosts: &[&str]) -> String {
    let links = hosts
        .iter()
        .map(|host| format!("<a href=https://{host}/path?u=param>See</a> "));
    TEXT.to_owned() + &links.collect::<String>()
}

#[tokio::test]
async fn the_worst_domain_counts_once_and_the_services_are_named() {
    let services = Services {
        listed: vec![
            ("spamhaus-dbl", "one.example"),
            ("spamhaus-dbl", "two.example"),
            ("surbl", "two.example"),
        ],
        ..Services::default()
    };
    let stage = Stage::with("content-listed", services).await;
    let findings = stage.judge(&to(&["fine.example", "one.example"])).await;
    let detail = "one.example: spamhaus-dbl";
    assert_eq!(named(&findings), [("link-listed", 400, Some(detail))]);
    let findings = stage.judge(&to(&["one.example", "two.example"])).await;
    let detail = "two.example: spamhaus-dbl, surbl";
    assert_eq!(
        named(&findings),
        [("link-listed-by-several", 650, Some(detail))]
    );
    let tokens = findings.facts().tokens();
    assert!(tokens.iter().any(|token| token == "link-listed-by-several"));
    assert_eq!(
        findings.facts().link_domains(),
        ["one.example", "two.example"]
    );
    assert!(stage.judge(TEXT).await.signals().is_empty());
}

/// What the other service says counts, as when one gives no answer.
#[tokio::test]
async fn a_lookup_that_panics_is_counted_for_the_layer() {
    let services = Services {
        listed: vec![("spamhaus-dbl", "one.example")],
        broken: Some("surbl"),
        ..Services::default()
    };
    let stage = Stage::with("content-broken", services).await;
    let findings = stage.judge(&to(&["one.example", "two.example"])).await;
    let detail = "one.example: spamhaus-dbl";
    assert_eq!(named(&findings)[0], ("link-listed", 400, Some(detail)));
    assert_eq!(named(&findings)[1].2, Some("surbl"));
    let panics: Vec<_> = stage.filter.health().map(|of| of.panics).collect();
    assert_eq!(panics, [1]);
}

/// Each service has each name once, and nothing else of the message.
#[tokio::test]
async fn a_service_learns_the_name_of_a_host_and_nothing_more() {
    let stage = Stage::with("content-asked", Services::default()).await;
    let page = to(&[
        "a.example",
        "a.example",
        "mail.hosted.example",
        "www.google.com/url?q=//b.example",
    ]);
    stage.judge(&page).await;
    let asked = stage.asked();
    let mut names: Vec<_> = asked
        .iter()
        .map(|asked| asked.split_once(' ').expect("two"))
        .collect();
    let count = names.len();
    names.dedup();
    assert_eq!(names.len(), count);
    let names: std::collections::BTreeSet<_> = names.into_iter().map(|(_, name)| name).collect();
    // The page has its redirector with a path after the parameter.
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        ["a.example", "b.example"]
    );
}

/// A server whose DNS is dead judges on what it has, in the time of the layer.
#[tokio::test]
async fn silent_services_cost_a_message_their_own_points_alone() {
    let hidden = format!(
        "<p style=display:none>{}</p>",
        "Words nobody reads but a filter. ".repeat(3)
    );
    by_hand(async {
        let services = Services {
            listed: vec![("spamhaus-dbl", "one.example")],
            silent: Some("surbl"),
            ..Services::default()
        };
        let stage = Stage::with("content-silent", services).await;
        let findings = stage
            .judge_while_time_goes_by(&(to(&["one.example"]) + &hidden))
            .await;
        let points: Vec<_> = named(&findings)
            .into_iter()
            .map(|(name, points, _)| (name, points))
            .collect();
        assert_eq!(
            points,
            [
                ("hidden-text", 350),
                ("link-listed", 400),
                ("link-lists-silent", 0)
            ]
        );
        assert_eq!(named(&findings)[2].2, Some("surbl"));

        stage.services.are_silent.store(true, Ordering::Relaxed);
        let hosts: Vec<_> = (0..40).map(|at| format!("n{at}.example")).collect();
        let hosts: Vec<_> = hosts.iter().map(String::as_str).collect();
        let began = now();
        let findings = stage
            .judge_while_time_goes_by(&(to(&hosts) + &hidden))
            .await;
        assert!(now() - began < SPAM_LAYER_TIME_MAX);
        let names: Vec<_> = named(&findings)
            .into_iter()
            .map(|(name, ..)| name)
            .collect();
        assert_eq!(
            names,
            [
                "link-domains-left-out",
                "hidden-text",
                "link-lists-silent",
                "without-deceit-capped"
            ]
        );
    })
    .await;
}

/// Lends no more than this at a time.
struct Purse(usize);

impl Lender for Purse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        (bytes <= self.0).then(|| Borrowed::new(()))
    }
}

#[tokio::test]
async fn a_message_nobody_has_the_memory_to_read_is_judged_on_its_header() {
    let stage = Stage::lending("content-memory", Services::default(), 0).await;
    let findings = stage.judge(&to(&["http.example"])).await;
    assert_eq!(named(&findings), [("content-without-memory", 0, None)]);
    assert!(stage.asked().is_empty());
}

/// Lends what it is asked for once it is `open`, and counts it.
#[derive(Default)]
struct Ledger {
    is_open: AtomicBool,
    asked: Mutex<Vec<usize>>,
    lent: Arc<AtomicUsize>,
}

struct Lent(usize, Arc<AtomicUsize>);

impl Drop for Lent {
    fn drop(&mut self) {
        self.1.fetch_sub(self.0, Ordering::Relaxed);
    }
}

impl Lender for Ledger {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        if !self.is_open.load(Ordering::Relaxed) {
            return None;
        }
        self.asked.lock().expect("held").push(bytes);
        self.lent.fetch_add(bytes, Ordering::Relaxed);
        Some(Borrowed::new(Lent(bytes, Arc::clone(&self.lent))))
    }
}

/// A server that has no memory for a moment reads the message at the next
/// question, and counts all that it takes until the message is gone.
#[tokio::test]
async fn what_a_text_takes_is_borrowed_and_given_back() {
    let ledger = Arc::new(Ledger::default());
    let lender = Arc::clone(&ledger) as Arc<dyn Lender>;
    let stage = Stage::lent_by("content-lent", Services::default(), lender).await;
    let page = to(&["http.example"]);
    let mail = mail(&page);
    let findings = stage.judge_again(&mail).await;
    assert_eq!(named(&findings), [("content-without-memory", 0, None)]);
    ledger.is_open.store(true, Ordering::Relaxed);
    let findings = stage.judge_again(&mail).await;
    assert!(named(&findings).is_empty(), "nothing of no memory is kept");
    let kept = Content::of(mail.message(), mail.bytes()).memory();
    let beside = spam_text_memory_bytes(page.len()) - SPAM_CONTENT_MAX_BYTES;
    let asked = std::mem::take(&mut *ledger.asked.lock().expect("held"));
    assert_eq!(asked[..2], [SPAM_CONTENT_MAX_BYTES, beside]);
    let lent = ledger.lent.load(Ordering::Relaxed);
    assert_eq!(asked[2..], [lent], "the rest is given back");
    assert!(
        kept <= lent && lent < SPAM_CONTENT_MAX_BYTES,
        "{kept} of {lent}"
    );
    drop(mail);
    assert_eq!(ledger.lent.load(Ordering::Relaxed), 0);
}

/// However many it is for.
#[tokio::test]
async fn a_message_to_a_hundred_recipients_is_read_and_asked_about_once() {
    let ledger = Arc::new(Ledger::default());
    ledger.is_open.store(true, Ordering::Relaxed);
    let lender = Arc::clone(&ledger) as Arc<dyn Lender>;
    let stage = Stage::lent_by("content-hundred", Services::default(), lender).await;
    let mail = mail(&to(&["one.example"]));
    let accounts: Vec<_> = (1..=100)
        .filter_map(std::num::NonZeroU64::new)
        .map(AccountId::from_allocated)
        .collect();
    let pool = stage.site.store().blocking();
    let judged = stage
        .filter
        .judge_message(&pool, &mail, &accounts, Refusals::Made);
    assert!(judged.await.failures.is_empty());
    assert_eq!(ledger.asked.lock().expect("held").len(), 3);
    let mut asked = stage.asked();
    assert!(asked.contains(&"spamhaus-dbl one.example".to_owned()));
    let count = asked.len();
    asked.dedup();
    assert_eq!(asked.len(), count, "{asked:?}");
}

/// Lends as `ledger` does, once the test lets the threads that ask go on.
#[derive(Default)]
struct Gate {
    ledger: Ledger,
    waiting: AtomicUsize,
    is_open: AtomicBool,
}

impl Lender for Gate {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        while !self.is_open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_micros(100));
        }
        self.ledger.lend(bytes)
    }
}

/// The messages that are read when the time ends, and those that wait for them, are
/// judged without the layer, which their verdicts say. Nothing is left behind.
#[tokio::test]
async fn a_layer_that_gives_up_under_load_leaves_nothing_behind() {
    const AT_ONCE: usize = 10;
    let gate = Arc::new(Gate::default());
    gate.ledger.is_open.store(true, Ordering::Relaxed);
    let lender = Arc::clone(&gate) as Arc<dyn Lender>;
    let stage = Arc::new(Stage::lent_by("content-load", Services::default(), lender).await);
    by_hand(async {
        let failures = |stage: Arc<Stage>| async move {
            let (pool, mail) = (stage.site.store().blocking(), mail(TEXT));
            let filter = &stage.filter;
            let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
            judged.await.failures
        };
        let mut judged = tokio::task::JoinSet::new();
        for _ in 0..AT_ONCE {
            judged.spawn(failures(Arc::clone(&stage)));
        }
        while gate.waiting.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        // The time of a layer goes by once its task has heard that the thread
        // began, which may be after the thread got here.
        let time_goes_by = async {
            loop {
                tokio::time::advance(SPAM_LAYER_TIME_MAX + Duration::from_millis(5)).await;
                tokio::task::yield_now().await;
            }
        };
        let given_up = tokio::select! {
            given_up = judged.join_all() => given_up,
            () = time_goes_by => unreachable!("it has no end"),
        };
        let mut late = 0;
        for failure in given_up.into_iter().flatten() {
            assert_eq!(failure.layer, "content");
            assert!(matches!(failure.cause, Cause::Late | Cause::Held));
            late += usize::from(failure.cause == Cause::Late);
        }
        assert!(late > 0);
        // The threads end what they do, and give all of it back.
        gate.is_open.store(true, Ordering::SeqCst);
        while !failures(Arc::clone(&stage)).await.is_empty() {
            tokio::task::yield_now().await;
        }
        while gate.ledger.lent.load(Ordering::Relaxed) > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// A layer that has used most of its time still tells what it has.
#[tokio::test]
async fn time_is_kept_to_answer() {
    by_hand(async {
        let services = Services {
            are_silent: AtomicBool::new(true),
            ..Services::default()
        };
        let stage = Stage::with("content-answers", services).await;
        let left = Duration::from_millis(400);
        let end = now() + SPAM_LAYER_TIME_MAX;
        let compute = Compute::new(
            stage.site.store().blocking(),
            Arc::new(Purse(usize::MAX)),
            (
                AllJobs::new(SPAM_HELD_AFTER).of_one_layer(),
                Client::default(),
            ),
            left,
            (end, end),
            Arc::default(),
        );
        let layer = MessageContent::new(Arc::clone(&stage.reputation));
        let (page, earlier) = (mail(&to(&["one.example"])), ServerFindings::default());
        let began = now();
        let judged = layer.judge(&page, &earlier, &compute);
        let time_goes_by = async {
            loop {
                tokio::task::yield_now().await;
                if !stage.services.asked.lock().expect("held").is_empty() {
                    tokio::time::advance(Duration::from_millis(10)).await;
                }
            }
        };
        tokio::select! {
            report = judged => assert!(report.is_ok()),
            () = time_goes_by => unreachable!("it has no end"),
        }
        let took = now() - began;
        assert!(took <= Duration::from_millis(200), "{took:?} of {left:?}");
    })
    .await;
}

fn said(domain: &str, opinions: &[Opinion]) -> (DomainName, Vec<Answer>) {
    let answers = Service::CATALOG.iter().zip(opinions);
    let answers = answers.map(|(service, opinion)| Answer {
        service,
        opinion: opinion.clone(),
    });
    let domain = DomainName::parse(domain).expect("a name");
    (domain, answers.collect())
}

#[test]
fn of_domains_that_are_listed_alike_the_first_is_told() {
    let listed = || Opinion::Listed(Confidence::High);
    let about = About {
        each: vec![
            said("fine.example", &[Opinion::NotListed]),
            said("first.example", &[listed()]),
            said("second.example", &[listed()]),
        ],
        left_out: 0,
    };
    let (domain, services) = most_listed(&about, |_| false).expect("one is listed");
    assert_eq!((domain.as_str(), services.len()), ("first.example", 1));
    let is_own = |domain: &DomainName| domain.as_str() == "first.example";
    let (domain, _) = most_listed(&about, is_own).expect("one is listed");
    assert_eq!(domain.as_str(), "second.example");
}

/// Who had no turn was to be asked, and said nothing.
#[test]
fn a_service_nobody_had_the_time_to_ask_is_silent() {
    let of = |why: NotAsked| {
        let about = About {
            each: vec![said("a.example", &[Opinion::NotAsked(why)])],
            left_out: 0,
        };
        silent(&about).len()
    };
    let silent = [NotAsked::NoTurn, NotAsked::NotTested, NotAsked::TestFailed];
    assert_eq!(silent.map(of), [1; 3]);
    let not_asked = [
        NotAsked::Off,
        NotAsked::WithoutKey,
        NotAsked::Hosted,
        NotAsked::NotAName,
    ];
    assert_eq!(not_asked.map(of), [0; 4]);
}

/// Of a message whose texts nobody had the time for, it is known at once.
#[tokio::test]
async fn texts_that_are_given_up_wait_for_no_turn() {
    let stage = Stage::with("content-given-up", Services::default()).await;
    let end = now() + SPAM_LAYER_TIME_MAX;
    let compute = Compute::new(
        stage.site.store().blocking(),
        Arc::new(Purse(usize::MAX)),
        (
            AllJobs::new(SPAM_HELD_AFTER).of_one_layer(),
            Client::default(),
        ),
        SPAM_LAYER_TIME_MAX,
        (end, end),
        Arc::default(),
    );
    let mail = mail("<p>Hello</p>");
    mail.give_texts_up();
    tokio::select! {
        biased;
        read = crate::content::read(&mail, &compute) => {
            assert_eq!(read.err(), Some(Cause::Late));
        }
        () = std::future::ready(()) => panic!("it waits"),
    }
}

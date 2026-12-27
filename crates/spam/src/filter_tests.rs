//! The filter over layers written here, on the blocking pool of a real store.

use std::marker::PhantomData;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::{
    DELIVERY_JUDGED_MEMORY_BYTES, DELIVERY_SMALL_KEPT_MAX_BYTES, SPAM_COMPUTE_AT_ONCE,
    SPAM_CONTENT_MAX_BYTES, SPAM_LAYER_TIME_MAX, SPAM_LAYERS_MAX, SPAM_LONG_COMPUTE_AT_ONCE,
    SPAM_SHORT_WORK_TIME, SPAM_SIGNAL_DETAIL_MAX_BYTES, SPAM_SIGNALS_PER_LAYER_MAX,
    SPAM_TEXT_SOURCE_MAX_BYTES, spam_text_memory_bytes,
};
use tokio::sync::Barrier;
use tokio::time::timeout;

use super::*;
use crate::author::AlignedBy;
use crate::compute::{AllJobs, Borrowed};
use crate::facts::Facts;
use crate::findings::{AccountReport, ServerReport};
use crate::layer::{AccountLayer, AccountRound, Protection, ServerLayer, ServerRound};
use crate::refusal::HardSignal;
use crate::score::Score;
use crate::test_support::{Site, by_hand};

/// Far more than anything here takes, unless it hangs.
const SOON: Duration = Duration::from_secs(4);

trait Named: Send + Sync + 'static {
    const NAME: &'static str;
    const TIME: Duration = SPAM_LAYER_TIME_MAX;
}

macro_rules! names {
    ($($name:ident = $text:literal within $time:expr;)*) => {
        $(struct $name;
        impl Named for $name {
            const NAME: &'static str = $text;
            const TIME: Duration = $time;
        })*
    };
}

names! {
    First = "first" within SPAM_LAYER_TIME_MAX;
    Second = "second" within SPAM_LAYER_TIME_MAX;
    Third = "third" within SPAM_LAYER_TIME_MAX;
    Hasty = "hasty" within Duration::from_millis(50);
    AlsoHasty = "also-hasty" within Duration::from_millis(50);
    Quick = "quick" within Duration::from_secs(1);
    Greedy = "greedy" within Duration::from_secs(60);
}

/// More than the clock rounds a time up by.
const A_BIT: Duration = Duration::from_millis(5);

async fn until(is_so: impl Fn() -> bool) {
    while !is_so() {
        tokio::task::yield_now().await;
    }
}

/// Moves the clock by `time`, once the tasks know what the threads did before.
async fn pass(time: Duration) {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(time).await;
}

type ServerJudge =
    dyn Fn(Arc<Mail>, ServerFindings, Compute) -> Judging<ServerReport> + Send + Sync;

/// A server layer that does what the test says.
struct Server<N>(Box<ServerJudge>, PhantomData<N>);

impl<N: Named> ServerLayer for Server<N> {
    const NAME: &'static str = N::NAME;
    const TIME: Duration = N::TIME;

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        self.0(Arc::clone(mail), earlier.clone(), compute.clone()).await
    }
}

fn server<N, F>(
    judge: impl Fn(Arc<Mail>, ServerFindings, Compute) -> F + Send + Sync + 'static,
) -> Server<N>
where
    F: Future<Output = Result<ServerReport, Cause>> + Send + 'static,
{
    let judge = move |mail, earlier, compute| -> Judging<ServerReport> {
        Box::pin(judge(mail, earlier, compute))
    };
    Server(Box::new(judge), PhantomData)
}

/// One that is never evaluated, and has to be.
struct Awaited(Cause);

impl ServerLayer for Awaited {
    const NAME: &'static str = "awaited";
    const MUST_JUDGE: bool = true;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        Err(self.0)
    }
}

/// One that always gives `report`.
fn finds<N>(report: ServerReport) -> Server<N> {
    server(move |_, _, _| std::future::ready(Ok(report.clone())))
}

/// An account layer that gives so many points to the messages of an account.
struct Points<N>(i32, PhantomData<N>);

impl<N: Named> AccountLayer for Points<N> {
    const NAME: &'static str = N::NAME;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        account: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let tag = account.tag.as_deref();
        Ok(AccountReport::new().signal("points", Score::points(self.0), tag))
    }
}

/// Some accounts know the author of every message, or nobody can tell.
struct Protects(Result<Vec<AccountId>, Cause>);

impl Protection for Protects {
    const NAME: &'static str = "protects";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        account: AccountId,
        of_the_server: &ServerFindings,
    ) -> Result<Standing, Cause> {
        Ok(
            if self.0.as_ref().map_err(|cause| *cause)?.contains(&account) {
                Standing::Known(of_the_server.author_proof())
            } else {
                Standing::NotKnown
            },
        )
    }
}

/// Never answers, or panics.
struct Broken {
    panics: bool,
}

impl Protection for Broken {
    const NAME: &'static str = "broken";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        _: &ServerFindings,
    ) -> Result<Standing, Cause> {
        assert!(!self.panics, "on purpose");
        std::future::pending().await
    }
}

const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);

fn number(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn account(id: u64) -> Account {
    Account {
        id: number(id),
        tag: None,
    }
}

fn mail() -> Arc<Mail> {
    marked(false)
}

/// The same message, which a layer here takes for a slow one or not.
fn marked(is_slow: bool) -> Arc<Mail> {
    let bytes = b"Subject: Hello\r\n\r\nHello".to_vec();
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let envelope = crate::Envelope {
        smtputf8: is_slow,
        ..crate::Envelope::default()
    };
    Arc::new(Mail::new(bytes, message, Arc::new(envelope)))
}

fn filter(layers: Layers) -> Filter {
    Filter::new(layers, Thresholds::default).expect("a filter")
}

fn points(points: i32) -> ServerReport {
    ServerReport::new().signal("points", Score::points(points), None)
}

struct Judge {
    site: Site,
    filter: Filter,
}

impl Judge {
    async fn with(name: &str, layers: Layers) -> Self {
        Self {
            site: Site::open(name).await,
            filter: filter(layers),
        }
    }

    /// One for which work never ends once nobody waits for it, and that may lose no
    /// thread.
    async fn without_patience(name: &str, layers: Layers) -> Self {
        Self::losing(0, name, layers).await
    }

    /// The same, which may lose this many threads.
    async fn losing(most: usize, name: &str, layers: Layers) -> Self {
        let jobs = AllJobs::losing(most, Duration::ZERO);
        let filter = Filter::losing(jobs, layers, Thresholds::default);
        Self {
            site: Site::open(name).await,
            filter: filter.expect("a filter"),
        }
    }

    async fn message(&self, accounts: &[u64], refusals: Refusals) -> MessageVerdict {
        self.mail(&mail(), accounts, refusals).await
    }

    async fn mail(&self, mail: &Arc<Mail>, accounts: &[u64], of: Refusals) -> MessageVerdict {
        let accounts: Vec<_> = accounts.iter().copied().map(number).collect();
        let pool = self.site.store().blocking();
        let judged = self.filter.judge_message(&pool, mail, &accounts, of);
        judged.await
    }

    async fn copy(&self, of: &MessageVerdict, id: u64) -> AccountVerdict {
        let (pool, mail) = (self.site.store().blocking(), mail());
        let account = account(id);
        let judged = self
            .filter
            .judge_account(&pool, &mail, &of.findings, &account);
        judged.await
    }

    /// A message of one account, that may be refused.
    async fn one(&self) -> MessageVerdict {
        self.message(&[1], Refusals::Made).await
    }
}

/// The cause each layer was not evaluated for, in their order.
fn causes(findings: &ServerFindings) -> Vec<Option<&str>> {
    let layers = findings.found.layers.iter();
    layers.map(|layer| layer.not_evaluated.as_deref()).collect()
}

#[tokio::test]
async fn without_a_layer_a_message_scores_zero_and_goes_to_the_inbox() {
    let judge = Judge {
        site: Site::open("no-layer").await,
        filter: Filter::without_layers(),
    };
    let verdict = judge.one().await;
    assert_eq!(verdict.refusal, None);
    let copy = judge.copy(&verdict, 1).await;
    assert_eq!(copy.decision, Decision::Inbox);
    assert_eq!(copy.record.score, Score::ZERO);
    assert_eq!(copy.record.thresholds, Thresholds::default());
    assert!(copy.record.layers.is_empty() && copy.record.signals.is_empty());
}

#[tokio::test]
async fn an_account_layer_files_a_copy_and_never_refuses_the_message() {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(points(5))))
        .then_account(AccountRound::new().with(Points::<Second>(40, PhantomData)));
    let judge = Judge::with("account-layer", layers).await;
    let verdict = judge.one().await;
    assert_eq!(verdict.refusal, None);
    let copy = judge.copy(&verdict, 1).await;
    assert_eq!(copy.decision, Decision::Junk);
    assert_eq!(copy.record.score, Score::points(45));
    let layers: Vec<_> = copy
        .record
        .signals
        .iter()
        .map(|found| &found.layer)
        .collect();
    assert_eq!(layers, [Second::NAME, First::NAME]);
}

#[tokio::test]
async fn the_thresholds_are_read_for_each_message() {
    let junk = Arc::new(AtomicUsize::new(6));
    let read = Arc::clone(&junk);
    let layers = Layers::none().then_server(ServerRound::new().with(finds::<First>(points(5))));
    let thresholds = move || Thresholds {
        junk: Score::points(i32::try_from(read.load(Ordering::Relaxed)).expect("small")),
        refusal: Score::points(15),
    };
    let judge = Judge {
        site: Site::open("thresholds").await,
        filter: Filter::new(layers, thresholds).expect("a filter"),
    };
    let verdict = judge.one().await;
    assert_eq!(judge.copy(&verdict, 1).await.decision, Decision::Inbox);
    junk.store(5, Ordering::Relaxed);
    let copy = judge.copy(&verdict, 1).await;
    assert_eq!(copy.decision, Decision::Junk);
    assert_eq!(copy.record.thresholds.junk, Score::points(5));
}

#[tokio::test]
async fn a_round_reads_what_the_one_before_found_and_its_layers_run_at_once() {
    let meeting = Arc::new(Barrier::new(2));
    let meets = || {
        let meeting = Arc::clone(&meeting);
        move |_, earlier: ServerFindings, _| {
            let meeting = Arc::clone(&meeting);
            async move {
                assert!(!earlier.has_evaluated(Third::NAME));
                meeting.wait().await;
                Ok(points(1))
            }
        }
    };
    let last = server::<Third, _>(|_, earlier, _| async move {
        assert!(earlier.has_evaluated(First::NAME) && earlier.has_evaluated(Second::NAME));
        Ok(ServerReport::new().signal("doubled", earlier.score(), None))
    });
    let both = ServerRound::new()
        .with(server::<First, _>(meets()))
        .with(server::<Second, _>(meets()));
    let layers = Layers::none()
        .then_server(both)
        .then_server(ServerRound::new().with(last));
    let judge = Judge::with("rounds", layers).await;
    let verdict = timeout(SOON, judge.one()).await.expect("they met");
    assert_eq!(verdict.findings.score(), Score::points(4));
    assert_eq!(verdict.failures, []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_layer_that_fails_is_named_and_the_others_count() {
    // Gone at the end of the test, whatever its end is.
    let (_blocked_until, blocks) = std::sync::mpsc::channel::<()>();
    let blocks = std::sync::Mutex::new(blocks);
    let blocks = Arc::new(blocks);
    let round = ServerRound::new;
    let failing = [
        (
            First::NAME,
            Cause::Panicked,
            round().with(server::<First, _>(|_, _, _| async { panic!("on purpose") })),
        ),
        (
            First::NAME,
            Cause::Unavailable,
            round().with(server::<First, _>(|_, _, _| async {
                Err(Cause::Unavailable)
            })),
        ),
        (
            Hasty::NAME,
            Cause::Late,
            round().with(server::<Hasty, _>(|_, _, _| std::future::pending())),
        ),
        // It does not even let its time go by.
        (
            Hasty::NAME,
            Cause::Late,
            round().with(server::<Hasty, _>(move |_, _, _| {
                let blocks = Arc::clone(&blocks);
                async move {
                    let _ = blocks.lock().expect("no panic").recv();
                    Ok(points(50))
                }
            })),
        ),
    ];
    for (place, (layer, cause, round)) in failing.into_iter().enumerate() {
        let layers = Layers::none().then_server(round.with(finds::<Second>(points(7))));
        let judge = Judge::with(&format!("failing-{place}"), layers).await;
        let verdict = timeout(SOON, judge.one()).await;
        let verdict = verdict.expect("nobody waits for it");
        assert_eq!(causes(&verdict.findings), [Some(cause.name()), None]);
        assert_eq!(verdict.findings.score(), Score::points(7));
        assert_eq!(verdict.failures, [LayerFailure { layer, cause }]);
        let copy = judge.copy(&verdict, 1).await;
        assert_eq!(copy.decision, Decision::Junk);
        assert_eq!(copy.record.layers, verdict.findings.found.layers);
    }
}

/// However many rounds are late.
#[tokio::test]
async fn an_evaluation_ends_in_its_time() {
    let late = |_, _, _| std::future::pending();
    let layers = Layers::none()
        .then_server(ServerRound::new().with(server::<First, _>(late)))
        .then_server(ServerRound::new().with(server::<Second, _>(late)))
        .then_server(ServerRound::new().with(server::<Third, _>(late)))
        .protected_by(Protects(Ok(vec![number(1)])));
    let judge = Judge::with("time", layers).await;
    tokio::time::pause();
    let began = sleep(Duration::ZERO).deadline();
    let verdict = judge.one().await;
    let taken = sleep(Duration::ZERO).deadline() - began;
    assert!(
        taken >= SPAM_EVALUATION_TIME_MAX && taken < SPAM_EVALUATION_TIME_MAX + SPAM_LAYER_TIME_MAX
    );
    assert_eq!(verdict.failures.len(), 3);
    assert_eq!(verdict.refusal, None);
}

/// Work that keeps its threads until it is let go.
#[derive(Clone, Default)]
struct Spinning {
    may_end: Arc<AtomicBool>,
    threads: Arc<AtomicUsize>,
}

impl Spinning {
    fn spins(
        &self,
    ) -> impl Fn(Arc<Mail>, ServerFindings, Compute) -> Judging<ServerReport> + use<> {
        let spinning = self.clone();
        move |_, _, compute| {
            let Self { may_end, threads } = spinning.clone();
            Box::pin(async move {
                let spun = compute.run(move |_| {
                    threads.fetch_add(1, Ordering::SeqCst);
                    while !may_end.load(Ordering::SeqCst) {
                        std::thread::yield_now();
                    }
                    threads.fetch_sub(1, Ordering::SeqCst);
                    Ok(points(1))
                });
                spun.await
            })
        }
    }

    /// Lets the work go until every layer of `judge` serves again.
    async fn let_go(&self, judge: &Judge) {
        self.may_end.store(true, Ordering::SeqCst);
        let again = async {
            while !judge.one().await.failures.is_empty() {
                tokio::task::yield_now().await;
            }
        };
        timeout(SOON, again).await.expect("it serves again");
    }

    /// What `judge` says when `count` threads were kept from it in time. On a
    /// machine that is busy a layer may be given up before its work has a
    /// thread: no thread is lost then, and it is done again.
    async fn keeping<T>(&self, count: usize, judge: &Judge, one: impl AsyncFn() -> T) -> T {
        loop {
            let found = one().await;
            if self.threads.load(Ordering::SeqCst) == count {
                return found;
            }
            self.let_go(judge).await;
            self.may_end.store(false, Ordering::SeqCst);
        }
    }
}

/// Reads the message as a layer should.
fn reads(_: Arc<Mail>, _: ServerFindings, compute: Compute) -> Judging<ServerReport> {
    Box::pin(async move {
        let read = compute.run(|budget| {
            budget.step()?;
            Ok(points(2))
        });
        read.await
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn work_that_never_stops_costs_its_layer_and_no_other() {
    let spinning = Spinning::default();
    let round = ServerRound::new()
        .with(server::<Hasty, _>(spinning.spins()))
        .with(server::<First, _>(reads));
    let judge = Judge::without_patience("spinning", Layers::none().then_server(round)).await;
    let verdict = spinning.keeping(1, &judge, || judge.one()).await;
    assert_eq!(causes(&verdict.findings), [Some("late"), None]);
    for _ in 0..20 {
        let verdict = timeout(SOON, judge.one()).await.expect("in time");
        assert_eq!(causes(&verdict.findings), [Some("held"), None]);
        assert_eq!(verdict.findings.score(), Score::points(2));
    }
    spinning.let_go(&judge).await;
}

/// The threads of `judge`, by layer: whether some are lost, whether none is left.
fn threads(judge: &Judge) -> Vec<(bool, bool)> {
    let threads = judge.filter.health();
    threads.map(|of| (of.are_lost, of.are_held)).collect()
}

/// Another job has the place of one that never ends, as often as threads may be lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_thread_is_made_up_for_until_there_are_too_many() {
    let spinning = Spinning::default();
    let is_costly = Arc::new(AtomicBool::new(true));
    let (spins, costly) = (spinning.spins(), Arc::clone(&is_costly));
    let hasty = server::<Hasty, _>(move |mail, found, compute| {
        match costly.swap(false, Ordering::SeqCst) {
            true => spins(mail, found, compute),
            false => reads(mail, found, compute),
        }
    });
    let round = ServerRound::new()
        .with(hasty)
        .with(server::<First, _>(reads));
    let judge = Judge::losing(2, "lost", Layers::none().then_server(round)).await;
    let one = async |lost: usize| loop {
        is_costly.store(true, Ordering::SeqCst);
        let verdict = timeout(SOON, judge.one()).await.expect("in time");
        // One that had no thread in time took none.
        if spinning.threads.load(Ordering::SeqCst) == lost {
            return verdict;
        }
    };
    for lost in 1..=2 {
        assert_eq!(causes(&one(lost).await.findings), [Some("late"), None]);
        for _ in 0..3 {
            let verdict = timeout(SOON, judge.one()).await.expect("in time");
            assert_eq!(causes(&verdict.findings), [None, None]);
        }
        assert_eq!(threads(&judge), [(true, false), (false, false)]);
    }
    // This one keeps its place.
    assert_eq!(causes(&one(3).await.findings), [Some("late"), None]);
    let verdict = timeout(SOON, judge.one()).await.expect("in time");
    assert_eq!(causes(&verdict.findings), [Some("held"), None]);
    assert_eq!(threads(&judge), [(true, true), (false, false)]);
    // Work that ends gives back what it had.
    spinning.let_go(&judge).await;
    until(|| spinning.threads.load(Ordering::SeqCst) == 0).await;
    until(|| threads(&judge) == [(false, false); 2]).await;
}

/// As many as may run at once: no other work starts, and the layers without any
/// go on.
#[tokio::test(flavor = "multi_thread")]
async fn the_threads_that_can_be_lost_are_counted() {
    let spinning = Spinning::default();
    let round = ServerRound::new()
        .with(server::<Hasty, _>(spinning.spins()))
        .with(server::<AlsoHasty, _>(spinning.spins()));
    let next = ServerRound::new()
        .with(server::<First, _>(reads))
        .with(finds::<Second>(points(7)));
    assert_eq!(SPAM_COMPUTE_AT_ONCE, 2, "one more layer has to spin here");
    let layers = Layers::none().then_server(round).then_server(next);
    let judge = Judge::without_patience("all-spinning", layers).await;
    let verdict = spinning
        .keeping(SPAM_COMPUTE_AT_ONCE, &judge, || judge.one())
        .await;
    let held = Some("held");
    assert_eq!(
        causes(&verdict.findings),
        [Some("late"), Some("late"), held, None]
    );
    let verdict = judge.one().await;
    assert_eq!(causes(&verdict.findings), [held, held, held, None]);
    assert_eq!(verdict.findings.score(), Score::points(7));
    // The operator is told of each of them, whoever holds the threads.
    let is_missed = |cause: &Option<&str>| *cause == held;
    let explained: Vec<_> = causes(&verdict.findings).iter().map(is_missed).collect();
    let told: Vec<_> = judge.filter.health().map(|of| of.are_held).collect();
    assert_eq!(told, explained);
    // The store has its other threads.
    let other = judge.site.store().run_blocking(|| ());
    timeout(SOON, other).await.expect("a thread").expect("run");
    spinning.let_go(&judge).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn work_that_fails_is_a_panic_of_its_layer() {
    let fails = |_, _, compute: Compute| async move {
        let failed = compute.run(|_| -> Result<ServerReport, _> { panic!("on purpose") });
        failed.await
    };
    let round = ServerRound::new().with(server::<First, _>(fails));
    let judge = Judge::with("panicking-work", Layers::none().then_server(round)).await;
    for _ in 0..3 {
        let verdict = timeout(SOON, judge.one()).await.expect("in time");
        assert_eq!(causes(&verdict.findings), [Some("panicked")]);
    }
}

/// One that has to judge, and whose code fails: on a thread, or off it.
struct Breaks {
    on_a_thread: bool,
}

impl ServerLayer for Breaks {
    const NAME: &'static str = "breaks";
    const MUST_JUDGE: bool = true;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        assert!(self.on_a_thread, "on purpose");
        let failed = compute.run(|_| -> Result<ServerReport, _> { panic!("on purpose") });
        failed.await
    }
}

/// Whoever finds what a reader fails on has nothing accepted with it. The operator can
/// be told of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_a_layer_that_must_judge_fails_on_is_deferred() {
    for on_a_thread in [true, false] {
        let round = ServerRound::new()
            .with(Breaks { on_a_thread })
            .with(finds::<First>(points(0)));
        let name = format!("breaks-{on_a_thread}");
        let judge = Judge::with(&name, Layers::none().then_server(round)).await;
        for count in 1..=2 {
            let verdict = timeout(SOON, judge.one()).await.expect("in time");
            assert_eq!(causes(&verdict.findings), [Some("panicked"), None]);
            assert!(verdict.is_deferred && verdict.refusal.is_none());
            assert_eq!(
                verdict.unjudged_by,
                [LayerFailure {
                    layer: Breaks::NAME,
                    cause: Cause::Panicked
                }]
            );
            let panics: Vec<_> = judge.filter.health().map(|of| of.panics).collect();
            assert_eq!(panics, [count, 0]);
        }
    }
}

/// A message is given up when the server stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_judgement_that_is_dropped_leaves_nothing_behind() {
    let held = Arc::new(());
    let (holds, also) = (Arc::clone(&held), Arc::clone(&held));
    let waits = server::<First, _>(move |_, _, _| {
        let holds = Arc::clone(&holds);
        async move {
            std::future::pending::<()>().await;
            drop(holds);
            Ok(points(1))
        }
    });
    let is_at_work = Arc::new(AtomicBool::new(false));
    let begins = Arc::clone(&is_at_work);
    let works = server::<Second, _>(move |_, _, compute| {
        let (holds, begins) = (Arc::clone(&also), Arc::clone(&begins));
        async move {
            let work = compute.run(move |budget| {
                let _holds = &holds;
                begins.store(true, Ordering::SeqCst);
                loop {
                    budget.step()?;
                    std::thread::yield_now();
                }
            });
            work.await
        }
    });
    let round = ServerRound::new().with(waits).with(works);
    let judge = Judge::with("dropped", Layers::none().then_server(round)).await;
    tokio::select! {
        _ = judge.one() => panic!("it ended"),
        () = until(|| is_at_work.load(Ordering::SeqCst)) => {}
    }
    let gone = async {
        while Arc::strong_count(&held) > 3 {
            tokio::task::yield_now().await;
        }
    };
    timeout(SOON, gone).await.expect("aborted and stopped");
}

#[tokio::test]
async fn a_refusal_for_the_score_is_withheld_for_one_protected_account() {
    let of = |protection| {
        Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(points(15).author_proof(ALIGNED))))
            .protected_by(protection)
    };
    let nobody = Judge::with("nobody", of(Protects(Ok(vec![number(9)])))).await;
    let refused = nobody.message(&[1, 2], Refusals::Made).await;
    assert_eq!(refused.refusal, Some(RefusalReason::ScoreTooHigh));
    assert_eq!(refused.findings.withheld(), None);

    let one = Judge::with("one", of(Protects(Ok(vec![number(2)])))).await;
    let accepted = one.message(&[1, 2], Refusals::Made).await;
    assert_eq!(accepted.refusal, None);
    let withheld = accepted.findings.withheld().expect("withheld");
    assert_eq!(withheld.reason, RefusalReason::ScoreTooHigh.code());
    let copies = [one.copy(&accepted, 1).await, one.copy(&accepted, 2).await];
    assert_eq!(
        copies.clone().map(|copy| copy.decision),
        [Decision::Junk, Decision::Inbox]
    );
    assert_eq!(copies.map(|copy| copy.record.is_protected), [false, true]);

    // Nobody can say: the message is not lost, and is not in the way.
    let silent = Judge::with("silent", of(Protects(Err(Cause::Unavailable)))).await;
    let accepted = silent.one().await;
    assert_eq!(accepted.refusal, None);
    assert_eq!(accepted.failures.len(), 1);
    assert_eq!(silent.copy(&accepted, 1).await.decision, Decision::Junk);
}

#[tokio::test]
async fn a_protected_account_has_a_message_below_the_refusal_in_its_inbox() {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(points(6).author_proof(ALIGNED))))
        .protected_by(Protects(Ok(vec![number(1)])));
    let judge = Judge::with("protected", layers).await;
    let verdict = judge.one().await;
    assert_eq!(judge.copy(&verdict, 1).await.decision, Decision::Inbox);
    assert_eq!(judge.copy(&verdict, 2).await.decision, Decision::Junk);
}

/// Its friends are not turned away while a resolver is down, nor is whoever
/// takes their name let in.
#[tokio::test]
async fn mail_that_may_be_that_of_a_known_author_is_accepted_and_goes_to_junk() {
    for (proof, score, refusal) in [
        (AuthorProof::Undetermined, 15, None),
        (AuthorProof::Undetermined, 6, None),
        (
            AuthorProof::NotAligned,
            15,
            Some(RefusalReason::ScoreTooHigh),
        ),
        (AuthorProof::NotAligned, 6, None),
    ] {
        let report = points(score).author_proof(proof);
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .protected_by(Protects(Ok(vec![number(1)])));
        let judge = Judge::with(&format!("proof-{proof:?}-{score}"), layers).await;
        let verdict = judge.one().await;
        assert_eq!(verdict.refusal, refusal, "{proof:?} {score}");
        let copy = judge.copy(&verdict, 1).await;
        assert_eq!(copy.decision, Decision::Junk, "{proof:?} {score}");
        assert_eq!(copy.record.standing, Some(Standing::Known(proof)));
        assert!(!copy.record.is_protected);
    }
}

/// Reads what the author is to the account.
struct ReadsStanding;

impl AccountLayer for ReadsStanding {
    const NAME: &'static str = "reads-standing";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let standing = earlier.standing().map_or("untold", Standing::code);
        Ok(AccountReport::new().signal(standing, Score::ZERO, None))
    }
}

/// The score decides nothing here: the standing is told all the same.
#[tokio::test]
async fn the_standing_is_asked_for_each_copy_read_by_its_layers_and_kept() {
    let of = |protection| {
        let report = ServerReport::new().author_proof(ALIGNED);
        Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .then_account(AccountRound::new().with(ReadsStanding))
            .protected_by(protection)
    };
    let judge = Judge::with("standing", of(Protects(Ok(vec![number(1)])))).await;
    let verdict = judge.message(&[1, 2], Refusals::Made).await;
    let silent = Judge::with("untold", of(Protects(Err(Cause::Unavailable)))).await;
    for (judge, id, standing) in [
        (&judge, 1, Some(Standing::Known(ALIGNED))),
        (&judge, 2, Some(Standing::NotKnown)),
        (&silent, 1, None),
    ] {
        let copy = judge.copy(&verdict, id).await;
        assert_eq!(copy.decision, Decision::Inbox);
        assert_eq!(copy.record.standing, standing);
        let read = copy.record.signals.iter().map(|signal| &*signal.name);
        let read: Vec<_> = read.collect();
        assert_eq!(read, [standing.map_or("untold", Standing::code)]);
        assert_eq!(copy.failures.len(), usize::from(standing.is_none()));
    }
}

#[tokio::test]
async fn a_protection_that_panics_or_is_late_leaves_the_message_in_junk() {
    for (panics, cause) in [(true, Cause::Panicked), (false, Cause::Late)] {
        let report = points(15).author_proof(ALIGNED);
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .protected_by(Broken { panics });
        let judge = Judge::with(&format!("protection-{panics}"), layers).await;
        tokio::time::pause();
        let verdict = judge.one().await;
        let copy = judge.copy(&verdict, 1).await;
        tokio::time::resume();
        assert_eq!(verdict.refusal, None);
        assert_eq!(copy.decision, Decision::Junk);
        assert_eq!(copy.record.standing, None);
        assert!(copy.is_unsure);
        let layer = Broken::NAME;
        for failures in [verdict.failures, copy.failures] {
            assert_eq!(failures, [LayerFailure { layer, cause }]);
        }
        // Once for the message, and twice for the copy, whose account is asked again.
        let count = if panics { 3 } else { 0 };
        let health = judge.filter.health();
        let health: Vec<_> = health.map(|of| (of.layer, of.panics)).collect();
        assert_eq!(health, [(First::NAME, 0), (layer, count)]);
    }
}

#[tokio::test]
async fn a_hard_signal_passes_over_the_protection() {
    for &signal in HardSignal::ALL {
        let report = ServerReport::new()
            .refuse(signal, None)
            .author_proof(ALIGNED);
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .protected_by(Protects(Ok(vec![number(1)])));
        let judge = Judge::with(signal.code(), layers).await;
        let refused = judge.one().await;
        assert_eq!(refused.refusal, Some(RefusalReason::Hard(signal)));

        let withheld = judge.message(&[1], Refusals::Withheld).await;
        assert_eq!(withheld.refusal, None);
        let copy = judge.copy(&withheld, 1).await;
        assert_eq!(copy.decision, Decision::Junk);
        let reason = copy.record.withheld.expect("withheld").reason;
        assert_eq!(reason, signal.code());
    }
}

/// What a copy is judged by is what the record of its message has.
#[tokio::test]
async fn a_copy_is_filed_alike_from_the_findings_that_were_kept() {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(points(15).file_to_junk("q", None))));
    let judge = Judge::with("kept", layers).await;
    let mut verdict = judge.message(&[1], Refusals::Withheld).await;
    let copy = judge.copy(&verdict, 1).await;
    let bytes = verdict.findings.to_bytes().expect("encoded");
    verdict.findings = Arc::new(ServerFindings::from_bytes(&bytes).expect("read"));
    let later = judge.copy(&verdict, 1).await;
    assert_eq!((later.decision, later.record), (copy.decision, copy.record));
}

#[test]
fn layers_nobody_could_tell_apart_make_no_filter() {
    let twice = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(points(1))))
        .then_account(AccountRound::new().with(Points::<First>(1, PhantomData)));
    let refused = Filter::new(twice, Thresholds::default).err();
    assert_eq!(refused, Some(InvalidLayers::SameName { name: First::NAME }));
    let mut round = ServerRound::new();
    for _ in 0..=SPAM_LAYERS_MAX {
        round = round.with(finds::<First>(points(1)));
    }
    let refused = Filter::new(Layers::none().then_server(round), Thresholds::default).err();
    let count = SPAM_LAYERS_MAX + 1;
    assert_eq!(refused, Some(InvalidLayers::TooMany { count }));
}

/// Protects a message whose sender the layers told to be who it says.
struct Proven;

impl Protection for Proven {
    const NAME: &'static str = "proven";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        found: &ServerFindings,
    ) -> Result<Standing, Cause> {
        Ok(if found.facts().tokens() == ["proven"] {
            Standing::Known(ALIGNED)
        } else {
            Standing::NotKnown
        })
    }
}

/// Reads what the server layers told, and tells it to the round after it.
struct Tells;

impl AccountLayer for Tells {
    const NAME: &'static str = "tells";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        server: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let facts = server.facts().link_domains().iter();
        let facts = facts.fold(Facts::new(), |facts, domain| facts.token(domain));
        Ok(AccountReport::new().tell(facts))
    }
}

/// Files to Junk a message the round before told of `example.net`.
struct Follows;

impl AccountLayer for Follows {
    const NAME: &'static str = "follows";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        let report = AccountReport::new();
        Ok(if earlier.facts().tokens() == ["example.net"] {
            report.file_to_junk("followed", None)
        } else {
            report
        })
    }
}

/// The record of a message has no room for what a layer explained, and all that
/// is decided on.
#[tokio::test]
async fn a_copy_is_judged_alike_when_its_record_left_signals_out() {
    let mut links = ServerReport::new().tell(Facts::new().link_domain("example.net"));
    let detail = "d".repeat(SPAM_SIGNAL_DETAIL_MAX_BYTES);
    for _ in 0..SPAM_SIGNALS_PER_LAYER_MAX {
        links = links.signal(&"n".repeat(64), Score::hundredths(60), Some(&detail));
    }
    let proof = ServerReport::new().tell(Facts::new().token("proven"));
    for (report, protects) in [(proof, true), (ServerReport::new(), false)] {
        let round = ServerRound::new()
            .with(finds::<First>(report))
            .with(finds::<Second>(links.clone()))
            .with(finds::<Third>(links.clone()))
            .with(finds::<Quick>(links.clone()))
            .with(finds::<Hasty>(links.clone()))
            .with(finds::<AlsoHasty>(links.clone()))
            .with(finds::<Greedy>(links.clone()));
        let judge = |name, accounts: Layers| {
            let layers = accounts.protected_by(Proven);
            async move { Judge::with(name, layers).await }
        };
        let protected = judge("cut", Layers::none().then_server(round)).await;
        let mut verdict = protected.message(&[1], Refusals::Withheld).await;
        assert_eq!(
            verdict.findings.withheld().map(|one| one.is_protected),
            Some(protects)
        );
        let accounts = Layers::none()
            .then_account(AccountRound::new().with(Tells))
            .then_account(AccountRound::new().with(Follows));
        let follows = judge("cut-accounts", accounts).await;
        let direct = [
            protected.copy(&verdict, 1).await.decision,
            follows.copy(&verdict, 1).await.decision,
        ];
        let expected = if protects {
            Decision::Inbox
        } else {
            Decision::Junk
        };
        assert_eq!(direct, [expected, Decision::Junk]);
        let bytes = verdict.findings.to_bytes().expect("encoded");
        verdict.findings = Arc::new(ServerFindings::from_bytes(&bytes).expect("read"));
        assert!(verdict.findings.found.left_out > 0);
        let later = [
            protected.copy(&verdict, 1).await.decision,
            follows.copy(&verdict, 1).await.decision,
        ];
        assert_eq!(later, direct);
    }
}

/// A server that refuses nothing says which refusals it would have made.
#[tokio::test]
async fn a_withheld_refusal_says_whether_a_protection_holds_it_back() {
    let judge = async |name: &str, protection| {
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(points(15))))
            .protected_by(protection);
        Judge::with(name, layers).await
    };
    for (name, protection, is_protected) in [
        ("of-a-mode", Protects(Ok(vec![number(9)])), false),
        ("of-an-account", Protects(Ok(vec![number(2)])), true),
        ("of-nobody-knows", Protects(Err(Cause::Late)), true),
    ] {
        let judge = judge(name, protection).await;
        let made = judge.message(&[1, 2], Refusals::Made).await;
        assert_eq!(made.refusal.is_none(), is_protected, "{name}");
        let withheld = judge.message(&[1, 2], Refusals::Withheld).await;
        assert_eq!(withheld.refusal, None);
        assert_eq!(withheld.failures, made.failures);
        let withheld = withheld.findings.withheld().expect("withheld").clone();
        assert_eq!(withheld.is_protected, is_protected, "{name}");
        assert!(withheld.is_for_the_score);
    }
}

/// To come again later costs a friend little: only one who is proved is spared.
#[tokio::test]
async fn a_message_is_deferred_unless_it_is_refused_protected_or_never_refused() {
    let defers = |proof| {
        let report = ServerReport::new().defer("unknown", Some("first contact"));
        report.author_proof(proof)
    };
    let refuses = defers(ALIGNED).refuse(HardSignal::DmarcReject, None);
    let spam = |proof| defers(proof).signal("points", Score::points(15), None);
    let (undetermined, forged) = (AuthorProof::Undetermined, AuthorProof::NotAligned);
    let known = || Protects(Ok(vec![number(1)]));
    let nobody = || Protects(Ok(vec![number(9)]));
    let silent = || Protects(Err(Cause::Late));
    let (made, withheld) = (Refusals::Made, Refusals::Withheld);
    // Whether it is deferred, refused, and not deferred for whom it is for.
    let (is_deferred, is_refused) = ([true, false, false], [false, true, false]);
    let (is_accepted, is_withheld) = ([false; 3], [false, false, true]);
    for (place, (report, protection, refusals, expected)) in [
        (defers(ALIGNED), known(), made, is_accepted),
        (defers(ALIGNED), known(), withheld, is_accepted),
        (defers(ALIGNED), nobody(), made, is_deferred),
        (defers(ALIGNED), nobody(), withheld, is_withheld),
        // Nobody can say: the message is not kept waiting for that.
        (defers(ALIGNED), silent(), made, is_accepted),
        (defers(undetermined), known(), made, is_deferred),
        (defers(undetermined), known(), withheld, is_withheld),
        (defers(undetermined), silent(), made, is_deferred),
        (defers(forged), known(), made, is_deferred),
        (defers(forged), silent(), made, is_deferred),
        (refuses.clone(), known(), made, is_refused),
        (refuses, known(), withheld, is_accepted),
        (spam(ALIGNED), nobody(), made, is_refused),
        (spam(ALIGNED), known(), made, is_accepted),
        (spam(undetermined), known(), made, is_accepted),
        (spam(forged), known(), made, is_refused),
    ]
    .into_iter()
    .enumerate()
    {
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .protected_by(protection);
        let judge = Judge::with(&format!("defers-{place}"), layers).await;
        let mut verdict = judge.message(&[1], refusals).await;
        let found = [
            verdict.is_deferred,
            verdict.refusal.is_some(),
            verdict.findings.withheld_deferral(),
        ];
        assert_eq!(found, expected, "{place}");
        // It says nothing of the copy but in what explains it.
        if expected == is_withheld {
            let bytes = verdict.findings.to_bytes().expect("encoded");
            verdict.findings = Arc::new(ServerFindings::from_bytes(&bytes).expect("read"));
            let copy = judge.copy(&verdict, 1).await;
            assert_eq!(copy.decision, Decision::Inbox);
            assert!(copy.record.withheld_deferral && copy.record.withheld.is_none());
        }
    }
    // A layer that has to judge defers what it does not, whatever the cause. What it
    // might have refused, it might have whoever the author is: a proven friend is told to
    // come again as well.
    for &cause in Cause::ALL {
        for (refusals, protects, proof) in [
            (Refusals::Made, false, ALIGNED),
            (Refusals::Made, true, ALIGNED),
            (Refusals::Made, true, undetermined),
            (Refusals::Withheld, false, ALIGNED),
        ] {
            let proves = finds::<First>(ServerReport::new().author_proof(proof));
            let layers = Layers::none()
                .then_server(ServerRound::new().with(Awaited(cause)).with(proves))
                .protected_by(Protects(Ok(vec![number(if protects { 1 } else { 9 })])));
            let name = format!(
                "awaited-{}-{refusals:?}-{protects}-{}",
                cause.name(),
                proof == ALIGNED
            );
            let judge = Judge::with(&name, layers).await;
            let verdict = judge.message(&[1], refusals).await;
            let expected = refusals == Refusals::Made;
            assert_eq!(verdict.is_deferred, expected, "{name}");
            let expected = refusals == Refusals::Withheld;
            assert_eq!(verdict.findings.withheld_deferral(), expected, "{name}");
        }
    }
    // Also when their mail is spared a refusal for its score.
    let spam = ServerReport::new().signal("points", Score::points(15), None);
    let proves = finds::<First>(spam.author_proof(ALIGNED));
    let layers = Layers::none()
        .then_server(ServerRound::new().with(Awaited(Cause::Held)).with(proves))
        .protected_by(Protects(Ok(vec![number(1)])));
    let judge = Judge::with("awaited-spared", layers).await;
    let verdict = judge.message(&[1], Refusals::Made).await;
    assert!(verdict.refusal.is_none() && verdict.is_deferred);
}

#[tokio::test]
async fn an_account_layer_files_to_junk_whatever_the_score_and_the_protection() {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(
            ServerReport::new().tell(Facts::new().link_domain("example.net")),
        )))
        .then_account(AccountRound::new().with(Tells))
        .then_account(AccountRound::new().with(Follows))
        .protected_by(Protects(Ok(vec![number(1)])));
    let judge = Judge::with("files", layers).await;
    let verdict = judge.one().await;
    let copy = judge.copy(&verdict, 1).await;
    assert_eq!(copy.record.score, Score::ZERO);
    assert_eq!(copy.decision, Decision::Junk);
}

/// An account layer that fails.
struct Fails;

impl AccountLayer for Fails {
    const NAME: &'static str = "fails";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        Err(Cause::Unavailable)
    }
}

#[tokio::test]
async fn what_fails_for_a_copy_is_named() {
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(points(7))))
        .then_account(AccountRound::new().with(Fails))
        .protected_by(Protects(Err(Cause::Late)));
    let judge = Judge::with("copy-fails", layers).await;
    let verdict = judge.one().await;
    assert_eq!(verdict.failures, []);
    let copy = judge.copy(&verdict, 1).await;
    assert_eq!(copy.decision, Decision::Junk);
    let failure = |layer, cause| LayerFailure { layer, cause };
    let expected = [
        failure(Fails::NAME, Cause::Unavailable),
        failure(Protects::NAME, Cause::Late),
    ];
    assert_eq!(copy.failures, expected);
    let layers = copy.record.layers.iter();
    let layers: Vec<_> = layers
        .filter_map(|layer| Some((&*layer.name, layer.not_evaluated.as_deref()?)))
        .collect();
    let named = expected.map(|failure| (failure.layer, failure.cause.name()));
    assert_eq!(layers, named);
}

/// Tells that every author is known, after so long.
struct Slow(Duration);

impl Protection for Slow {
    const NAME: &'static str = "slow";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        _: AccountId,
        found: &ServerFindings,
    ) -> Result<Standing, Cause> {
        tokio::time::sleep(self.0).await;
        Ok(Standing::Known(found.author_proof()))
    }
}

/// An account that is busy holds back the mail whose place it decides, and no
/// other.
#[tokio::test]
async fn an_account_is_waited_for_when_its_answer_decides() {
    let busy = 4 * SPAM_STANDING_TIME;
    let never = 2 * SPAM_EVALUATION_TIME_MAX;
    let not_aligned = AuthorProof::NotAligned;
    for (place, (score, proof, takes, decision, is_unsure)) in [
        (0, ALIGNED, never, Decision::Inbox, false),
        (5, ALIGNED, never, Decision::Inbox, false),
        (7, not_aligned, never, Decision::Junk, false),
        (7, AuthorProof::Undetermined, never, Decision::Junk, false),
        (7, ALIGNED, busy, Decision::Inbox, false),
        (7, ALIGNED, never, Decision::Junk, true),
    ]
    .into_iter()
    .enumerate()
    {
        let report = points(score).author_proof(proof);
        let layers = Layers::none()
            .then_server(ServerRound::new().with(finds::<First>(report)))
            .then_account(AccountRound::new().with(ReadsStanding))
            .protected_by(Slow(takes));
        let judge = Judge::with(&format!("waits-{place}"), layers).await;
        let verdict = judge.one().await;
        tokio::time::pause();
        let began = now();
        let copy = judge.copy(&verdict, 1).await;
        let taken = now() - began;
        tokio::time::resume();
        assert_eq!(
            (copy.decision, copy.is_unsure),
            (decision, is_unsure),
            "{place}"
        );
        // Its layers are not kept waiting.
        assert_eq!(copy.record.signals.last().expect("one").name, "untold");
        let is_waited_for = score == 7 && proof == ALIGNED;
        assert_eq!(copy.record.standing.is_some(), is_waited_for && !is_unsure);
        assert_eq!(
            copy.failures.len(),
            usize::from(copy.record.standing.is_none())
        );
        let most = match (is_waited_for, is_unsure) {
            (false, _) => SPAM_STANDING_TIME,
            (true, false) => SPAM_STANDING_TIME + busy,
            (true, true) => SPAM_STANDING_TIME + SPAM_LAYER_TIME_MAX,
        };
        let slack = Duration::from_millis(100);
        assert!((most..most + slack).contains(&taken), "{place}: {taken:?}");
    }
}

/// One account does not take the time of all the layers.
#[tokio::test]
async fn no_account_is_asked_for_longer_than_a_layer() {
    let report = points(15).author_proof(ALIGNED);
    let layers = Layers::none()
        .then_server(ServerRound::new().with(finds::<First>(report)))
        .protected_by(Slow(2 * SPAM_EVALUATION_TIME_MAX));
    let judge = Judge::with("one-account", layers).await;
    tokio::time::pause();
    let began = now();
    let verdict = judge.message(&[1], Refusals::Made).await;
    let taken = now() - began;
    assert_eq!(verdict.refusal, None);
    assert_eq!(verdict.failures.len(), 1);
    assert!(taken >= SPAM_LAYER_TIME_MAX && taken < SPAM_LAYER_TIME_MAX + SPAM_STANDING_TIME);
}

/// Layers that are late leave less time to the account, and none beyond that of
/// the message.
#[tokio::test]
async fn an_account_has_what_time_late_layers_leave() {
    let late = || server::<Greedy, _>(|_, _, _| std::future::pending());
    let proves = finds::<First>(points(15).author_proof(ALIGNED));
    let layers = Layers::none()
        .then_server(ServerRound::new().with(late()).with(proves))
        .protected_by(Slow(2 * SPAM_EVALUATION_TIME_MAX));
    let judge = Judge::with("late-layers", layers).await;
    tokio::time::pause();
    let began = now();
    let verdict = judge.one().await;
    let taken = now() - began;
    assert_eq!(verdict.refusal, None);
    assert_eq!(verdict.failures.len(), 2);
    assert!(taken >= 2 * SPAM_LAYER_TIME_MAX && taken <= SPAM_EVALUATION_TIME_MAX + A_BIT);
}

/// It keeps some of what is left to tell what it has.
#[tokio::test]
async fn a_layer_knows_when_the_time_of_the_message_ends() {
    const SLOW: Duration = Duration::from_secs(4);
    let left = Arc::new(std::sync::Mutex::new(Duration::ZERO));
    let told = Arc::clone(&left);
    let slow = |_, _, _| async {
        sleep(SLOW).await;
        Ok(ServerReport::new())
    };
    let looks = server::<Third, _>(move |_, _, compute: Compute| {
        *told.lock().expect("held") = compute.until() - now();
        std::future::ready(Ok(ServerReport::new()))
    });
    let layers = Layers::none()
        .then_server(ServerRound::new().with(server::<First, _>(slow)))
        .then_server(ServerRound::new().with(server::<Second, _>(slow)))
        .then_server(ServerRound::new().with(looks));
    let judge = Judge::with("end-of-message", layers).await;
    tokio::time::pause();
    assert_eq!(judge.one().await.failures, []);
    let left = *left.lock().expect("held");
    assert!(left <= SPAM_EVALUATION_TIME_MAX - 2 * SLOW, "{left:?}");
}

/// Whatever it asks for.
#[tokio::test]
async fn no_layer_has_more_time_than_there_is_for_one() {
    let late = server::<Greedy, _>(|_, _, _| std::future::pending());
    let judge = Judge::with(
        "greedy",
        Layers::none().then_server(ServerRound::new().with(late)),
    )
    .await;
    tokio::time::pause();
    let began = now();
    let verdict = judge.one().await;
    let taken = now() - began;
    assert_eq!(causes(&verdict.findings), [Some("late")]);
    assert!(taken < SPAM_LAYER_TIME_MAX + Duration::from_millis(100));
}

/// Work that goes on until the test ends it, or its budget.
#[derive(Default)]
struct AtWork {
    begun: AtomicUsize,
    /// Those that began before this many had are to end.
    may_end: AtomicUsize,
    ended: AtomicUsize,
    /// How many ended for their budget.
    stopped: AtomicUsize,
    /// The most there were at once.
    most: AtomicUsize,
}

impl AtWork {
    fn works(&self, budget: &crate::Budget) -> Result<(), crate::Stopped> {
        let place = self.begun.fetch_add(1, Ordering::SeqCst);
        self.most.fetch_max(self.now(), Ordering::SeqCst);
        let mut done = Ok(());
        while done.is_ok() && place >= self.may_end.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_micros(100));
            done = budget.step();
        }
        if done.is_err() {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
        self.ended.fetch_add(1, Ordering::SeqCst);
        done
    }

    /// Those that ended are read first: they are among those that began.
    fn now(&self) -> usize {
        let ended = self.ended.load(Ordering::SeqCst);
        self.begun.load(Ordering::SeqCst) - ended
    }

    /// Waits until so many had to stop, and so many are at work.
    async fn are(&self, stopped: usize, now: usize) {
        until(|| self.stopped.load(Ordering::SeqCst) == stopped && self.now() == now).await;
    }

    /// Ends what is at work, and waits for it.
    async fn end(&self) {
        let begun = self.begun.load(Ordering::SeqCst);
        self.may_end.store(begun, Ordering::SeqCst);
        until(|| self.ended.load(Ordering::SeqCst) >= begun).await;
    }
}

/// A layer whose work is that of `at_work`.
fn takes(
    at_work: &Arc<AtWork>,
) -> impl Fn(Arc<Mail>, ServerFindings, Compute) -> Judging<ServerReport> + use<> {
    let at_work = Arc::clone(at_work);
    move |_, _, compute| {
        let at_work = Arc::clone(&at_work);
        Box::pin(async move {
            let work = compute.run(move |budget| at_work.works(budget));
            work.await.map(|()| points(1))
        })
    }
}

/// Each layer has one thread for its short work, all of them those there are,
/// and what waits for one is judged by it in the end.
#[tokio::test]
async fn the_work_of_the_layers_takes_no_more_threads_than_it_may() {
    const MESSAGES: usize = 40;
    // Together the messages need more time than the layer has for each.
    const EACH: Duration = Duration::from_millis(30);
    let most = async |name: &str, round, layers: usize, at_once, at_work: Arc<AtWork>| {
        let judge = Arc::new(Judge::with(name, Layers::none().then_server(round)).await);
        let mut judged = JoinSet::new();
        for _ in 0..MESSAGES {
            let judge = Arc::clone(&judge);
            judged.spawn(async move { judge.one().await.failures });
        }
        let began = now();
        at_work.are(0, at_once).await;
        while at_work.ended.load(Ordering::SeqCst) < layers * MESSAGES {
            until(|| at_work.now() > 0).await;
            pass(EACH).await;
            at_work.end().await;
        }
        assert!(now() - began > Quick::TIME);
        while let Some(failures) = judged.join_next().await {
            assert_eq!(failures.expect("no panic"), []);
        }
        assert_eq!(at_work.stopped.load(Ordering::SeqCst), 0);
        at_work.most.load(Ordering::SeqCst)
    };
    let alone = Arc::default();
    let round = ServerRound::new().with(server::<Quick, _>(takes(&alone)));
    let all = Arc::default();
    let rounds = ServerRound::new()
        .with(server::<First, _>(takes(&all)))
        .with(server::<Second, _>(takes(&all)))
        .with(server::<Third, _>(takes(&all)))
        .with(server::<Quick, _>(takes(&all)));
    by_hand(async {
        assert_eq!(most("one-turn", round, 1, 1, alone).await, 1);
        let at_once = SPAM_COMPUTE_AT_ONCE;
        assert_eq!(most("all-turns", rounds, 4, at_once, all).await, at_once);
    })
    .await;
}

#[tokio::test]
async fn long_work_has_a_thread_of_its_own_and_no_more() {
    let at_work = Arc::<AtWork>::default();
    let round = ServerRound::new()
        .with(server::<First, _>(takes(&at_work)))
        .with(server::<Second, _>(takes(&at_work)))
        .with(server::<Third, _>(takes(&at_work)))
        .with(server::<Greedy, _>(takes(&at_work)));
    let judge = Judge::with("long", Layers::none().then_server(round)).await;
    let there_are = SPAM_COMPUTE_AT_ONCE + SPAM_LONG_COMPUTE_AT_ONCE;
    assert_eq!(SPAM_COMPUTE_AT_ONCE, 2, "the four layers are two after two");
    let works = async {
        at_work.are(0, SPAM_COMPUTE_AT_ONCE).await;
        pass(SPAM_SHORT_WORK_TIME + A_BIT).await;
        at_work.are(2, there_are).await;
        pass(SPAM_SHORT_WORK_TIME + A_BIT).await;
        for _ in 0..4 {
            at_work.are(4, SPAM_LONG_COMPUTE_AT_ONCE).await;
            at_work.end().await;
        }
    };
    let (verdict, ()) = by_hand(async { tokio::join!(judge.one(), works) }).await;
    assert_eq!(verdict.failures, []);
    assert_eq!(at_work.most.load(Ordering::SeqCst), there_are);
}

/// Eight messages that need more time than their layer has together, then small
/// ones: those are judged at once. What waits for its turn leaves the rounds
/// after it the time they need.
#[tokio::test]
async fn slow_messages_cost_the_others_nothing() {
    const SLOW: usize = 8;
    let at_work = Arc::<AtWork>::default();
    let slow_work = Arc::clone(&at_work);
    let works = move |mail: Arc<Mail>, _, compute: Compute| {
        let slow_work = Arc::clone(&slow_work);
        async move {
            let is_slow = mail.envelope().smtputf8;
            let work = compute.run(move |budget| {
                if is_slow {
                    slow_work.works(budget)
                } else {
                    budget.step()
                }
            });
            work.await.map(|()| points(20))
        }
    };
    let layers = Layers::none()
        .then_server(ServerRound::new().with(server::<First, _>(works)))
        .then_server(ServerRound::new().with(finds::<Second>(points(1))));
    let judge = Arc::new(Judge::with("slow", layers).await);
    by_hand(async {
        let began = now();
        let mut slow = JoinSet::new();
        for _ in 0..SLOW {
            let judge = Arc::clone(&judge);
            slow.spawn(async move { judge.mail(&marked(true), &[1], Refusals::Made).await });
        }
        // Each has its short time, beside the first one that goes on.
        for stopped in 0..SLOW {
            at_work.are(stopped, 1 + usize::from(stopped > 0)).await;
            pass(SPAM_SHORT_WORK_TIME + A_BIT).await;
        }
        at_work.are(SLOW, 1).await;
        let small_began = now();
        for _ in 0..3 {
            let small = marked(false);
            let small = judge.mail(&small, &[1], Refusals::Made).await;
            assert_eq!(small.refusal, Some(RefusalReason::ScoreTooHigh));
        }
        assert_eq!(now(), small_began, "they waited");
        // One is done, the next one goes on, and the others have waited half of
        // the evaluation: they are judged without the layer.
        at_work.end().await;
        at_work.are(SLOW, 1).await;
        pass(SPAM_EVALUATION_TIME_MAX / 2 + A_BIT - (now() - began)).await;
        let mut evaluated = Vec::new();
        while let Some(verdict) = slow.join_next().await {
            let findings = verdict.expect("no panic").findings;
            assert!(findings.has_evaluated(Second::NAME));
            evaluated.push(findings.has_evaluated(First::NAME));
            if evaluated.len() == SLOW - 1 {
                at_work.end().await;
            }
        }
        let evaluated = evaluated.iter().filter(|&&is| is).count();
        assert_eq!(evaluated, 2, "of {SLOW}");
    })
    .await;
}

/// Those that wait for a turn know at once that there is none to come.
#[tokio::test]
async fn nobody_waits_for_a_layer_whose_work_does_not_stop() {
    let spinning = Spinning::default();
    let round = ServerRound::new().with(server::<Hasty, _>(spinning.spins()));
    let judge = Judge::without_patience("waiting-for-it", Layers::none().then_server(round)).await;
    by_hand(async {
        let is_late = async {
            until(|| spinning.threads.load(Ordering::SeqCst) == 1).await;
            pass(Hasty::TIME + A_BIT).await;
        };
        let (one, two, three, ()) = tokio::join!(judge.one(), judge.one(), judge.one(), is_late);
        let mut found = [one, two, three].map(|one| one.failures[0].cause.name());
        found.sort_unstable();
        assert_eq!(found, ["held", "held", "late"]);
        spinning.let_go(&judge).await;
    })
    .await;
}

struct PanicsAtDrop;

impl Drop for PanicsAtDrop {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            panic!("on purpose");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_a_layer_is_dropped_costs_that_layer() {
    let round = ServerRound::new()
        .with(server::<Hasty, _>(|_, _, _| async {
            let _held = PanicsAtDrop;
            std::future::pending::<()>().await;
            Ok(points(1))
        }))
        .with(server::<AlsoHasty, _>(
            |_, _, compute: Compute| async move {
                let held = PanicsAtDrop;
                let work = compute.run(move |_| {
                    let _held = &held;
                    Ok(points(1))
                });
                work.await
            },
        ))
        .with(finds::<First>(points(7)));
    let judge = Judge::with("panics-at-drop", Layers::none().then_server(round)).await;
    for _ in 0..3 {
        let verdict = timeout(SOON, judge.one()).await.expect("in time");
        assert!(verdict.findings.has_evaluated(First::NAME));
        assert!(!verdict.findings.has_evaluated(Hasty::NAME));
    }
}

/// Lends as many bytes as there are.
struct Purse(Arc<tokio::sync::Semaphore>);

impl Lender for Purse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        let bytes = u32::try_from(bytes).ok()?;
        let lent = Arc::clone(&self.0).try_acquire_many_owned(bytes).ok()?;
        Some(Borrowed::new(lent))
    }
}

/// Not when its layer is given up.
#[tokio::test]
async fn borrowed_memory_is_back_once_the_work_it_is_for_ended() {
    let end = Arc::new(AtomicBool::new(false));
    let is_at_work = Arc::new(AtomicBool::new(false));
    let (ends, begins) = (Arc::clone(&end), Arc::clone(&is_at_work));
    let borrows = server::<Hasty, _>(move |_, _, compute: Compute| {
        let (ends, begins) = (Arc::clone(&ends), Arc::clone(&begins));
        async move {
            let memory = compute.borrow(60).ok_or(Cause::Unavailable)?;
            let work = compute.run(move |_| {
                let _memory = &memory;
                begins.store(true, Ordering::SeqCst);
                while !ends.load(Ordering::Relaxed) {
                    std::thread::yield_now();
                }
                Ok(points(1))
            });
            work.await
        }
    });
    let asks_too_much = server::<First, _>(|_, _, compute: Compute| async move {
        assert!(compute.borrow(101).is_none());
        Ok(points(2))
    });
    let round = ServerRound::new().with(borrows).with(asks_too_much);
    let purse = Arc::new(tokio::sync::Semaphore::new(100));
    let mut judge = Judge::with("borrows", Layers::none().then_server(round)).await;
    judge.filter = judge
        .filter
        .borrowing_from(Arc::new(Purse(Arc::clone(&purse))));
    by_hand(async {
        let is_late = async {
            until(|| is_at_work.load(Ordering::SeqCst)).await;
            pass(Hasty::TIME + A_BIT).await;
        };
        let (verdict, ()) = tokio::join!(judge.one(), is_late);
        assert_eq!(causes(&verdict.findings), [Some("late"), None]);
        assert_eq!(purse.available_permits(), 40, "the work goes on");
        end.store(true, Ordering::Relaxed);
        until(|| purse.available_permits() == 100).await;
    })
    .await;
}

/// Before anything else runs: the task of the layer had no turn to end yet.
#[tokio::test]
async fn work_left_behind_is_counted_at_once() {
    for (name, is_dropped) in [("left-late", false), ("left-dropped", true)] {
        let spinning = Spinning::default();
        let round = ServerRound::new().with(server::<Hasty, _>(spinning.spins()));
        let judge = Judge::without_patience(name, Layers::none().then_server(round)).await;
        by_hand(async {
            let ends = async {
                until(|| spinning.threads.load(Ordering::SeqCst) == 1).await;
                if !is_dropped {
                    pass(Hasty::TIME + A_BIT).await;
                    std::future::pending::<()>().await;
                }
            };
            let verdict = tokio::select! {
                verdict = judge.one() => Some(verdict),
                () = ends => None,
            };
            let is_held = judge.filter.health().any(|layer| layer.are_held);
            let causes = verdict.as_ref().map(|verdict| causes(&verdict.findings));
            let late = (!is_dropped).then(|| vec![Some("late")]);
            assert_eq!((causes, is_held), (late, true), "{name}");
            spinning.let_go(&judge).await;
        })
        .await;
        tokio::time::resume();
    }
}

/// Asks for the texts of the message, and gives them to the test.
fn reads_texts<N: Named>(
    given: &Arc<std::sync::Mutex<Vec<Arc<crate::content::Content>>>>,
) -> Server<N> {
    let given = Arc::clone(given);
    server::<N, _>(move |mail: Arc<Mail>, _, compute: Compute| {
        let given = Arc::clone(&given);
        async move {
            let content = mail.content(&compute).await?;
            given.lock().expect("not poisoned").push(content);
            Ok(ServerReport::new())
        }
    })
}

/// Those of one round at once, and that of the next.
#[tokio::test(flavor = "multi_thread")]
async fn the_texts_of_a_message_are_read_once_for_all_its_layers() {
    let given = Arc::default();
    let first = ServerRound::new()
        .with(reads_texts::<First>(&given))
        .with(reads_texts::<Second>(&given));
    let layers = Layers::none()
        .then_server(first)
        .then_server(ServerRound::new().with(reads_texts::<Third>(&given)));
    let memory = 64 * 1024 * 1024;
    let purse = Arc::new(tokio::sync::Semaphore::new(memory));
    let mut judge = Judge::with("reads-once", layers).await;
    judge.filter = judge
        .filter
        .borrowing_from(Arc::new(Purse(Arc::clone(&purse))));
    let mail = mail();
    let verdict = judge.mail(&mail, &[1], Refusals::Made).await;
    assert_eq!(causes(&verdict.findings), [None, None, None]);
    {
        let given = given.lock().expect("not poisoned");
        assert_eq!((given.len(), &*given[0].text), (3, "Hello"));
        assert!(given.iter().all(|it| Arc::ptr_eq(it, &given[0])));
        // What is kept is counted, and no more than that.
        assert_eq!(memory - purse.available_permits(), given[0].memory());
    }
    drop((given, mail));
    drop(judge);
    assert_eq!(purse.available_permits(), memory);
}

/// How far the clock of [`SlowPurse`] goes at once.
const TICK: Duration = Duration::from_millis(10);

/// Memory to read a page with that is there only once the time of the work is over,
/// however fast the machine is: at the end of the short lane, then at that of [`Quick`]
/// in the long one, and at the end of the short lane for whoever comes next.
struct SlowPurse {
    purse: Purse,
    ticks: Arc<AtomicUsize>,
    readings: AtomicUsize,
}

impl Lender for SlowPurse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        // Asked for first, by each work that reads.
        if bytes == SPAM_CONTENT_MAX_BYTES {
            let time = match self.readings.fetch_add(1, Ordering::SeqCst) {
                1 => Quick::TIME,
                _ => SPAM_SHORT_WORK_TIME,
            };
            let ticks = || self.ticks.load(Ordering::SeqCst);
            // The work is told a little after it began, and by a task.
            let end = ticks() + (time.as_millis() / TICK.as_millis()) as usize + 5;
            while ticks() < end {
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        self.purse.lend(bytes)
    }
}

/// A page nobody had the time for costs the message that time once: the other layers
/// are late as well, at once, and nobody takes it for an empty one.
#[tokio::test]
async fn a_page_there_was_no_time_for_is_not_read_again() {
    let given = Arc::default();
    let layers = Layers::none()
        .then_server(ServerRound::new().with(reads_texts::<Quick>(&given)))
        .then_server(ServerRound::new().with(reads_texts::<Second>(&given)))
        .then_server(ServerRound::new().with(reads_texts::<Third>(&given)));
    let mut judge = Judge::with("reads-too-long", layers).await;
    let ticks = Arc::new(AtomicUsize::new(0));
    let lender = SlowPurse {
        purse: Purse(Arc::new(tokio::sync::Semaphore::new(64 * 1024 * 1024))),
        ticks: Arc::clone(&ticks),
        readings: AtomicUsize::new(0),
    };
    judge.filter = judge.filter.borrowing_from(Arc::new(lender));
    let bytes = b"Content-Type: text/html\r\n\r\n<p>a<b>b</b>".to_vec();
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let mail = Arc::new(Mail::new(bytes, message, Arc::default()));
    by_hand(async {
        let began = now();
        let goes_by = async {
            loop {
                pass(TICK).await;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        };
        let verdict = tokio::select! {
            verdict = judge.mail(&mail, &[1], Refusals::Made) => verdict,
            () = goes_by => unreachable!("time never ends"),
        };
        let late = Some("late");
        assert_eq!(causes(&verdict.findings), [late, late, late]);
        // Each of the others may have begun before the first one saw that it was over.
        assert!(now() - began < Quick::TIME + 3 * SPAM_SHORT_WORK_TIME);
        assert!(mail.are_texts_given_up() && !mail.has_read_content());
    })
    .await;
}

/// Without memory for a page the layers go on, and it is tried again for the
/// next one.
#[tokio::test(flavor = "multi_thread")]
async fn without_memory_nothing_is_read_and_it_is_told() {
    let given: Arc<std::sync::Mutex<Vec<Arc<crate::content::Content>>>> = Arc::default();
    let purse = Arc::new(tokio::sync::Semaphore::new(1_000));
    let fills = Arc::clone(&purse);
    let layers = Layers::none()
        .then_server(ServerRound::new().with(reads_texts::<First>(&given)))
        .then_server(ServerRound::new().with(server::<Second, _>(move |_, _, _| {
            fills.add_permits(64 * 1024 * 1024);
            async { Ok(points(1)) }
        })))
        .then_server(ServerRound::new().with(reads_texts::<Third>(&given)));
    let mut judge = Judge::with("reads-nothing", layers).await;
    judge.filter = judge.filter.borrowing_from(Arc::new(Purse(purse)));
    let verdict = timeout(SOON, judge.one()).await.expect("it waits for none");
    assert_eq!(causes(&verdict.findings), [None, None, None]);
    let given = given.lock().expect("not poisoned");
    let told: Vec<_> = given
        .iter()
        .map(|it| {
            (
                &*it.text,
                it.unread.for_want_of_memory,
                it.unread.past_a_limit,
            )
        })
        .collect();
    assert_eq!(told, [("", true, false), ("Hello", false, false)]);
}

/// Has two pages read at the same moment: who has the memory for one waits a while
/// for another to have some too.
#[derive(Default)]
struct Meeting {
    /// The pages that are read, and the most there were at once.
    pages: std::sync::Mutex<(usize, usize)>,
    changed: std::sync::Condvar,
}

struct Met {
    purse: Purse,
    meeting: Arc<Meeting>,
}

/// The memory of a page that is read.
struct Page {
    meeting: Arc<Meeting>,
    _lent: Borrowed,
}

impl Drop for Page {
    fn drop(&mut self) {
        self.meeting.pages.lock().expect("not poisoned").0 -= 1;
    }
}

impl Lender for Met {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        let lent = self.purse.lend(bytes)?;
        // What is kept of a page is borrowed apart.
        if bytes <= SPAM_CONTENT_MAX_BYTES {
            return Some(lent);
        }
        let mut pages = self.meeting.pages.lock().expect("not poisoned");
        pages.0 += 1;
        pages.1 = pages.1.max(pages.0);
        self.meeting.changed.notify_all();
        // The first one has no other beside it until its short turn is over.
        let a_while = 10 * SPAM_SHORT_WORK_TIME;
        let waited = self
            .meeting
            .changed
            .wait_timeout_while(pages, a_while, |pages| pages.1 < 2);
        drop(waited.expect("not poisoned"));
        Some(Borrowed::new(Page {
            meeting: Arc::clone(&self.meeting),
            _lent: lent,
        }))
    }
}

/// Each is judged by its text, however little memory the other left it.
#[tokio::test(flavor = "multi_thread")]
async fn two_of_the_largest_pages_are_judged_at_once() {
    let line = format!("<p>{}</p>\r\n", "word ".repeat(200));
    let page = line.repeat(SPAM_TEXT_SOURCE_MAX_BYTES / line.len());
    let bytes = format!("Content-Type: text/html\r\n\r\n{page}").into_bytes();
    let mail = || {
        let message = Arc::new(tabellarius_mime::read(&bytes));
        Arc::new(Mail::new(bytes.clone(), message, Arc::default()))
    };
    // Two messages that keep the most hold the rest.
    let free = DELIVERY_JUDGED_MEMORY_BYTES - 2 * DELIVERY_SMALL_KEPT_MAX_BYTES;
    let free = usize::try_from(free).expect("it fits");
    assert!(free < 2 * spam_text_memory_bytes(page.len()));
    let purse = Arc::new(tokio::sync::Semaphore::new(free));
    let meeting = Arc::new(Meeting::default());
    let given = Arc::default();
    let round = ServerRound::new().with(reads_texts::<First>(&given));
    let mut judge = Judge::with("two-pages", Layers::none().then_server(round)).await;
    judge.filter = judge.filter.borrowing_from(Arc::new(Met {
        purse: Purse(Arc::clone(&purse)),
        meeting: Arc::clone(&meeting),
    }));
    let (one, other) = (mail(), mail());
    let both = async {
        tokio::join!(
            judge.mail(&one, &[1], Refusals::Made),
            judge.mail(&other, &[1], Refusals::Made)
        )
    };
    let (first, second) = timeout(2 * SOON, both).await.expect("nothing waits");
    for verdict in [first, second] {
        assert_eq!(causes(&verdict.findings), [None]);
    }
    assert_eq!(*meeting.pages.lock().expect("not poisoned"), (0, 2));
    let given = given.lock().expect("not poisoned");
    assert_eq!(given.len(), 2);
    assert!(given.iter().all(|content| content.characters > 10_000));
    let kept: usize = given.iter().map(|content| content.memory()).sum();
    assert_eq!(free - purse.available_permits(), kept);
}

/// Lends all that is asked for, once the reader has kept its thread for long.
struct SlowLender(Arc<AtomicBool>);

impl Lender for SlowLender {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        if !self.0.swap(true, Ordering::Relaxed) {
            std::thread::sleep(Quick::TIME * 5 / 4);
        }
        Some(Borrowed::new(()))
    }
}

/// A layer whose own time is short is not late for what another one does.
#[tokio::test(flavor = "multi_thread")]
async fn the_time_of_a_layer_does_not_go_by_while_another_reads() {
    let given = Arc::default();
    let has_started = Arc::new(AtomicBool::new(false));
    let started = Arc::clone(&has_started);
    let waits = server::<Quick, _>(move |mail: Arc<Mail>, _, compute: Compute| {
        let started = Arc::clone(&started);
        async move {
            while !started.load(Ordering::Relaxed) {
                tokio::task::yield_now().await;
            }
            mail.content(&compute).await?;
            Ok(ServerReport::new())
        }
    });
    let round = ServerRound::new()
        .with(reads_texts::<First>(&given))
        .with(waits);
    let mut judge = Judge::with("waits-for-texts", Layers::none().then_server(round)).await;
    judge.filter = judge
        .filter
        .borrowing_from(Arc::new(SlowLender(has_started)));
    let verdict = timeout(SOON, judge.one()).await.expect("in time");
    assert_eq!(causes(&verdict.findings), [None, None]);
}

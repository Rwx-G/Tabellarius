//! A store for the tests of the modules.

use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_pim::PimFamily;
use tabellarius_search::SearchFamily;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    DatabaseName, JOURNAL_COMMIT_INTERVAL, KeyringFamily, MailboxFamily, Registry, SequenceFamily,
    Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{SPAM_COMPUTE_AT_ONCE, SPAM_HELD_AFTER, SPAM_LONG_COMPUTE_AT_ONCE};

use crate::compute::{AllJobs, Borrowed, Lender, now};
use crate::decision::Thresholds;
use crate::filter::{Filter, MessageVerdict, Refusals};
use crate::layer::{Layers, ServerLayer, ServerRound};
use crate::mail::Mail;
use crate::{Cause, Compute, ServerFindings, ServerReport, SpamFamily};

#[path = "../tests/support/draws.rs"]
pub(crate) mod draws;
#[path = "../../mime/tests/support/files.rs"]
pub(crate) mod made;

/// 2026-12-06T00:00:00Z.
pub(crate) const AT: i64 = 1_796_515_200_000;

/// Runs `test` on a clock that stands still but when the test moves it, however
/// slow the machine is.
pub(crate) async fn by_hand<T>(test: impl Future<Output = T>) -> T {
    tokio::time::pause();
    // The clock would jump to the next timer once every task waits, and work on
    // the threads of the store is none it knows of.
    let hangs = async {
        for _ in 0..600_000 {
            std::thread::sleep(Duration::from_micros(100));
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        biased;
        given = test => given,
        () = hangs => panic!("it hangs"),
    }
}

/// Work that does not stop when it is told keeps every thread of a lane: the short
/// one, or the long one.
#[derive(Clone)]
struct Stubborn<const N: usize> {
    in_the_long_lane: bool,
    may_end: Arc<AtomicBool>,
    threads: Arc<AtomicUsize>,
}

impl<const N: usize> ServerLayer for Stubborn<N> {
    const NAME: &'static str = ["stubborn", "as-stubborn"][N];
    const TIME: Duration = Duration::from_millis(200);

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let Self {
            in_the_long_lane,
            may_end,
            threads,
        } = self.clone();
        let is_first = AtomicBool::new(true);
        let work = compute.run(move |budget| {
            let stops = in_the_long_lane && is_first.swap(false, Ordering::SeqCst);
            threads.fetch_add(usize::from(!stops), Ordering::SeqCst);
            while !may_end.load(Ordering::SeqCst) {
                if stops {
                    budget.step()?;
                }
                std::thread::yield_now();
            }
            threads.fetch_sub(usize::from(!stops), Ordering::SeqCst);
            Ok(ServerReport::new())
        });
        work.await
    }
}

/// `mail`, which the layer of `round` that `name` names refuses, is never accepted
/// because others keep the threads of a lane from it: it is put off until they are
/// there, however long the work that has them goes on. What it refuses without a thread,
/// `at_a_glance`, it refuses meanwhile.
pub(crate) async fn is_put_off_while_there_is_no_thread(
    round: impl Fn() -> ServerRound,
    name: &'static str,
    mail: &Arc<Mail>,
    at_a_glance: Option<&Arc<Mail>>,
) {
    struct Plenty;
    impl Lender for Plenty {
        fn lend(&self, _: usize) -> Option<Borrowed> {
            Some(Borrowed::new(()))
        }
    }
    for in_the_long_lane in [false, true] {
        let (may_end, threads) = (Arc::default(), Arc::new(AtomicUsize::new(0)));
        let first = Stubborn::<0> {
            in_the_long_lane,
            may_end: Arc::clone(&may_end),
            threads: Arc::clone(&threads),
        };
        let second = Stubborn::<1> {
            in_the_long_lane,
            may_end: Arc::clone(&may_end),
            threads: Arc::clone(&threads),
        };
        let layers = Layers::none()
            .then_server(ServerRound::new().with(first).with(second))
            .then_server(round());
        let jobs = AllJobs::losing(0, SPAM_HELD_AFTER);
        let filter = Filter::losing(jobs, layers, Thresholds::default).expect("a filter");
        let filter = filter.borrowing_from(Arc::new(Plenty));
        let site = Site::open(name).await;
        let pool = site.store().blocking();
        let judge_this = |mail| filter.judge_message(&pool, mail, &[], Refusals::Made);
        let judge = || judge_this(mail);
        let is_held = || filter.threads().filter(|of| of.are_held).count();
        by_hand(async {
            let goes_by = async {
                loop {
                    for _ in 0..20 {
                        tokio::task::yield_now().await;
                    }
                    tokio::time::advance(Duration::from_millis(10)).await;
                }
            };
            let mut goes_by = pin!(goes_by);
            let taken = match in_the_long_lane {
                false => SPAM_COMPUTE_AT_ONCE,
                true => SPAM_LONG_COMPUTE_AT_ONCE,
            };
            // A message that came before takes them. Time goes by meanwhile only as
            // long as it has to for the long lane.
            let first_has_them = async {
                while threads.load(Ordering::SeqCst) < taken {
                    if in_the_long_lane {
                        tokio::time::advance(Duration::from_millis(1)).await;
                    }
                    tokio::task::yield_now().await;
                }
                goes_by.as_mut().await;
            };
            tokio::select! {
                _ = judge() => {}
                () = first_has_them => {}
            }
            assert_eq!(threads.load(Ordering::SeqCst), taken);
            assert_eq!(is_held(), 0);
            let verdict = tokio::select! {
                verdict = judge() => verdict,
                () = goes_by.as_mut() => unreachable!("time never ends"),
            };
            let is_accepted = verdict.refusal.is_none() && !verdict.is_deferred;
            assert!(!is_accepted, "{in_the_long_lane}: {:?}", verdict.failures);
            tokio::time::advance(SPAM_HELD_AFTER).await;
            assert_eq!(is_held(), taken);
            let verdict = tokio::select! {
                verdict = judge() => verdict,
                () = goes_by.as_mut() => unreachable!("time never ends"),
            };
            let failed = verdict.failures.iter().find(|failed| failed.layer == name);
            match failed.map(|failed| failed.cause) {
                Some(cause) => {
                    assert_eq!((cause, verdict.is_deferred), (Cause::Held, true));
                    let mut told = filter.threads();
                    assert!(told.any(|of| of.layer == name && of.are_held && of.defers));
                }
                // It needed no thread of the long lane.
                None => assert!(in_the_long_lane && verdict.refusal.is_some()),
            }
            if let Some(mail) = at_a_glance {
                let verdict = tokio::select! {
                    verdict = judge_this(mail) => verdict,
                    () = goes_by.as_mut() => unreachable!("time never ends"),
                };
                assert!(is_held() >= taken);
                assert!(verdict.refusal.is_some(), "{:?}", verdict.failures);
            }
            // They are there again: it is judged.
            may_end.store(true, Ordering::SeqCst);
            loop {
                let verdict = judge().await;
                if verdict.failures.is_empty() {
                    assert!(verdict.refusal.is_some());
                    break;
                }
            }
            assert_eq!(is_held(), 0);
        })
        .await;
        tokio::time::resume();
    }
}

/// The verdict of `judge`, asked again while a layer had not the time: other work
/// of the machine makes one late now and then, and it is held until the work that
/// was given up has ended.
pub(crate) async fn judged_in_time(judge: impl AsyncFn() -> MessageVerdict) -> MessageVerdict {
    let mut verdict = judge().await;
    for _ in 1..10 {
        let mut failures = verdict.failures.iter();
        if !failures.any(|failed| matches!(failed.cause, Cause::Late | Cause::Held)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        verdict = judge().await;
    }
    verdict
}

/// How long `work` takes, the first time that is less than `most`: other work of
/// the machine makes it late now and then, and a fault each time.
pub(crate) async fn once_within(most: Duration, mut work: impl AsyncFnMut()) -> Duration {
    let mut all = Vec::new();
    for _ in 0..10 {
        let began = now();
        work().await;
        let took = now() - began;
        if took < most {
            return took;
        }
        all.push(took);
    }
    panic!("never within {most:?}: {all:?}");
}

/// A store in a directory of its own, removed on drop.
pub(crate) struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    pub(crate) store: Option<Arc<Store>>,
}

impl Drop for Site {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    pub(crate) async fn open(name: &str) -> Self {
        // The store of one that was dropped may still be closing.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = format!("tabellarius-spam-{}-{number}-{name}", std::process::id());
        let root = std::env::temp_dir().join(root);
        std::fs::create_dir_all(root.join("data")).expect("created");
        let mut site = Self {
            root,
            clock: Arc::new(ManualClock::new(AT)),
            store: None,
        };
        site.start().await;
        site
    }

    pub(crate) async fn start(&mut self) {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<SpamFamily>()
            .family::<PimFamily>()
            .family::<MailboxFamily>()
            .family::<SearchFamily>()
            .build()
            .expect("registry");
        let keys = test_master_keys(&self.root.join("credentials")).expect("KEK");
        let data = self.root.join("data");
        let clock = Arc::clone(&self.clock);
        let store = Store::open(data, keys, Arc::new(registry), clock).await;
        self.store = Some(Arc::new(store.expect("opened")));
    }

    pub(crate) async fn close(&mut self) {
        let store = self.store.take().and_then(Arc::into_inner);
        let store = store.expect("the last holder");
        store.close().await.expect("closed");
    }

    pub(crate) async fn start_again(&mut self) {
        self.close().await;
        self.start().await;
    }

    pub(crate) fn clock(&self) -> &ManualClock {
        &self.clock
    }

    /// Its data directory.
    pub(crate) fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    pub(crate) fn store(&self) -> &Arc<Store> {
        self.store.as_ref().expect("open")
    }

    /// Writes the journal rows handed over so far.
    pub(crate) async fn commit(&self) {
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        let committed = self.store().commit_due_journals().await;
        committed.expect("committed");
        let failures = self.store().journal_failures(DatabaseName::Global);
        assert!(failures.expect("open").last.is_none());
    }
}

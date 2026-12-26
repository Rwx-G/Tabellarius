//! A store for the tests of the modules.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_pim::PimFamily;
use tabellarius_search::SearchFamily;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    DatabaseName, JOURNAL_COMMIT_INTERVAL, KeyringFamily, MailboxFamily, Registry, SequenceFamily,
    Store,
};
use tabellarius_types::ManualClock;

use crate::compute::now;
use crate::filter::MessageVerdict;
use crate::{Cause, SpamFamily};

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

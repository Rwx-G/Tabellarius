//! What the mail servers of others are remembered by.

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::Clock;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{TLS_FALLBACK_RETENTION, TLS_FALLBACKS_UNWRITTEN_MAX};

use super::*;
use crate::{FallbackNotKept, TlsFallback, TlsFallbacks};

const TABLE: &str = "tls_fallbacks";
const HOST: &str = "mx.example.net";

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

/// A store with what a server remembers.
struct Kept {
    site: Site,
    clock: Arc<ManualClock>,
    store: Store,
    fallbacks: TlsFallbacks,
}

impl Kept {
    async fn open(test: &str) -> Self {
        let site = Site::new(test);
        let clock = Arc::new(ManualClock::new(AT));
        let store = site.open_at(Arc::clone(&clock)).await;
        Self {
            site,
            clock,
            store,
            fallbacks: TlsFallbacks::default(),
        }
    }

    async fn remember(&self, host: &str, way: TlsFallback) -> Result<(), FallbackNotKept> {
        let now = self.clock.now_unix_ms();
        let host = name(host);
        self.fallbacks.remember(&self.store, &host, way, now).await
    }

    async fn forget(&self, host: &str) -> Result<(), FallbackNotKept> {
        self.fallbacks.forget(&self.store, &name(host)).await
    }

    async fn read(&self, host: &str) -> Option<TlsFallback> {
        let now = self.clock.now_unix_ms();
        let read = self.fallbacks.read(&self.store, &name(host), now).await;
        read.expect("readable")
    }

    async fn commit(&self) {
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        self.store.commit_due_journals().await.expect("committed");
    }

    async fn prune(&self) {
        let now = self.clock.now_unix_ms();
        let pruned = self.fallbacks.prune(&self.store, now).await;
        pruned.expect("pruned");
        self.commit().await;
    }

    /// The same data after a start.
    async fn restart(self) -> Self {
        self.store.close().await.expect("closed");
        let store = self.site.open_at(Arc::clone(&self.clock)).await;
        Self {
            store,
            fallbacks: TlsFallbacks::default(),
            ..self
        }
    }

    /// Has the journal fail from now on, or work again.
    async fn fail_writes(&self, fail: bool) {
        let statement = match fail {
            true => {
                "CREATE TRIGGER no_insert BEFORE INSERT ON tls_fallbacks
                     BEGIN SELECT RAISE(ABORT, 'full'); END;
                 CREATE TRIGGER no_delete BEFORE DELETE ON tls_fallbacks
                     BEGIN SELECT RAISE(ABORT, 'full'); END"
            }
            false => "DROP TRIGGER no_insert; DROP TRIGGER no_delete",
        };
        let changed = self.store.tamper(QUEUE, statement).await;
        changed.expect("altered");
    }
}

#[tokio::test]
async fn a_server_is_remembered_and_forgotten_at_once_and_after_a_start() {
    let mut kept = Kept::open("remembered").await;
    assert_eq!(kept.read(HOST).await, None);
    for &way in TlsFallback::ALL {
        kept.remember(HOST, way).await.expect("kept");
        assert_eq!(kept.read(HOST).await, Some(way), "before its commit");
        kept.commit().await;
        assert_eq!(count(&kept.store, TABLE).await, 1, "one row a server");
        kept = kept.restart().await;
        assert_eq!(kept.read(HOST).await, Some(way));
        assert_eq!(kept.read("mx.example.org").await, None);
    }
    kept.forget(HOST).await.expect("kept");
    assert_eq!(kept.read(HOST).await, None, "before its commit");
    kept.commit().await;
    assert_eq!(count(&kept.store, TABLE).await, 0);
    let kept = kept.restart().await;
    assert_eq!(kept.read(HOST).await, None);
}

#[tokio::test]
async fn a_server_is_remembered_for_seven_days_from_the_failure_and_then_deleted() {
    let lasts = milliseconds(TLS_FALLBACK_RETENTION);
    for is_written in [false, true] {
        let kept = Kept::open("seven-days").await;
        kept.remember(HOST, TlsFallback::Plaintext)
            .await
            .expect("kept");
        if is_written {
            kept.commit().await;
        }
        kept.clock.set(AT + lasts - 1);
        // To read it does not make it last.
        assert_eq!(kept.read(HOST).await, Some(TlsFallback::Plaintext));
        kept.prune().await;
        assert_eq!(count(&kept.store, TABLE).await, 1);
        kept.clock.set(AT + lasts);
        assert_eq!(kept.read(HOST).await, None);
        kept.prune().await;
        assert_eq!(count(&kept.store, TABLE).await, 0);
    }
}

#[tokio::test]
async fn one_from_a_time_that_did_not_come_yet_does_not_count() {
    let kept = Kept::open("ahead").await;
    let lasts = milliseconds(TLS_FALLBACK_RETENTION);
    kept.clock.set(AT + 2 * lasts);
    kept.remember(HOST, TlsFallback::Plaintext)
        .await
        .expect("kept");
    kept.commit().await;
    kept.clock.set(AT);
    assert_eq!(kept.read(HOST).await, None);
    kept.prune().await;
    assert_eq!(count(&kept.store, TABLE).await, 0, "nobody would ever");
}

#[tokio::test]
async fn a_change_whose_commit_failed_is_read_and_written_again() {
    let kept = Kept::open("failed").await;
    let there = "mx.example.org";
    kept.remember(there, TlsFallback::Plaintext)
        .await
        .expect("kept");
    kept.commit().await;
    kept.prune().await;
    kept.fail_writes(true).await;
    kept.remember(HOST, TlsFallback::Classical)
        .await
        .expect("the journal has it");
    kept.forget(there).await.expect("the journal has it");
    kept.commit().await;
    assert_eq!(count(&kept.store, TABLE).await, 1, "as before");
    for _ in 0..2 {
        assert_eq!(kept.read(HOST).await, Some(TlsFallback::Classical));
        assert_eq!(kept.read(there).await, None);
        kept.fail_writes(false).await;
        kept.prune().await;
        kept.fail_writes(true).await;
    }
    let kept = kept.restart().await;
    assert_eq!(kept.read(HOST).await, Some(TlsFallback::Classical));
    assert_eq!(kept.read(there).await, None);
}

#[tokio::test]
async fn what_waits_for_the_journal_is_bounded_and_makes_room_once_written() {
    let kept = Kept::open("places").await;
    for number in 0..TLS_FALLBACKS_UNWRITTEN_MAX {
        let host = format!("mx{number}.example.net");
        kept.remember(&host, TlsFallback::Classical)
            .await
            .expect("a place");
    }
    // The clock of the store stands still, and nothing is committed.
    for refused in [
        kept.remember(HOST, TlsFallback::Classical).await,
        kept.forget("mx0.example.net").await,
    ] {
        assert!(matches!(refused, Err(FallbackNotKept::NoRoom)));
    }
    assert_eq!(kept.read(HOST).await, None);
    let first = kept.read("mx0.example.net").await;
    assert_eq!(first, Some(TlsFallback::Classical));
    kept.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    kept.remember(HOST, TlsFallback::Plaintext)
        .await
        .expect("a place");
    assert_eq!(kept.read(HOST).await, Some(TlsFallback::Plaintext));
}

#[tokio::test]
async fn a_row_that_makes_no_sense_is_an_error_and_goes_with_the_next_change() {
    let kept = Kept::open("damaged").await;
    let damaged = format!("INSERT INTO tls_fallbacks VALUES ('{HOST}', 9, {AT})");
    let written = kept.store.tamper(QUEUE, damaged).await;
    written.expect("altered");
    let now = kept.clock.now_unix_ms();
    let read = kept.fallbacks.read(&kept.store, &name(HOST), now).await;
    assert!(read.is_err());
    kept.remember(HOST, TlsFallback::Classical)
        .await
        .expect("kept");
    kept.prune().await;
    let kept = kept.restart().await;
    assert_eq!(kept.read(HOST).await, Some(TlsFallback::Classical));
}

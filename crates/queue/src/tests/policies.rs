//! The policies other domains publish, as they are kept.

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::Clock;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{MTA_STS_MAX_AGE_MAX, MTA_STS_UNWRITTEN_BYTES};

use super::*;
use crate::{MtaStsPolicies, PolicyNotKept, StoredPolicy};

const TABLE: &str = "mta_sts_policies";
const DAY: i64 = 24 * 3_600_000;

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

/// One fetched `at`, which lasts for a day.
fn policy(id: &str, at: i64) -> StoredPolicy {
    StoredPolicy {
        id: id.to_owned(),
        text: format!("the policy {id}").into(),
        fetched_at_unix_ms: at,
        expires_at_unix_ms: at + DAY,
    }
}

/// A store with the policies of a server.
struct Kept {
    site: Site,
    clock: Arc<ManualClock>,
    store: Store,
    policies: MtaStsPolicies,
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
            policies: MtaStsPolicies::default(),
        }
    }

    async fn write(&self, domain: &str, policy: StoredPolicy) -> Result<(), PolicyNotKept> {
        let domain = name(domain);
        self.policies.write(&self.store, &domain, policy).await
    }

    async fn read(&self, domain: &str) -> Option<StoredPolicy> {
        let read = self.policies.read(&self.store, &name(domain)).await;
        read.expect("readable")
    }

    async fn commit(&self) {
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        self.store.commit_due_journals().await.expect("committed");
    }

    async fn prune(&self) {
        let now = self.clock.now_unix_ms();
        let pruned = self.policies.prune(&self.store, now).await;
        pruned.expect("pruned");
        self.commit().await;
    }

    /// The same data after a start.
    async fn restart(self) -> Self {
        self.store.close().await.expect("closed");
        let store = self.site.open_at(Arc::clone(&self.clock)).await;
        Self {
            store,
            policies: MtaStsPolicies::default(),
            ..self
        }
    }

    /// Has the writes of the journal fail from now on, or work again.
    async fn fail_writes(&self, fail: bool) {
        let statement = match fail {
            true => {
                "CREATE TRIGGER full BEFORE INSERT ON mta_sts_policies
                     BEGIN SELECT RAISE(ABORT, 'full'); END"
            }
            false => "DROP TRIGGER full",
        };
        let changed = self.store.tamper(QUEUE, statement).await;
        changed.expect("altered");
    }
}

#[tokio::test]
async fn a_policy_is_read_back_before_its_commit_and_after_a_start() {
    let kept = Kept::open("kept").await;
    assert_eq!(kept.read("example.net").await, None);
    for id in ["1", "2"] {
        let written = policy(id, AT);
        let done = kept.write("example.net", written.clone()).await;
        done.expect("written");
        assert_eq!(kept.read("example.net").await, Some(written));
    }
    assert_eq!(count(&kept.store, TABLE).await, 0, "the journal waits");
    kept.commit().await;
    assert_eq!(count(&kept.store, TABLE).await, 1, "one row a domain");
    let kept = kept.restart().await;
    assert_eq!(kept.read("example.net").await, Some(policy("2", AT)));
    assert_eq!(kept.read("example.org").await, None);
}

#[tokio::test]
async fn a_policy_goes_once_it_expired_and_not_before() {
    let kept = Kept::open("expired").await;
    let done = kept.write("example.net", policy("1", AT)).await;
    done.expect("written");
    let longer = StoredPolicy {
        expires_at_unix_ms: AT + milliseconds(MTA_STS_MAX_AGE_MAX),
        ..policy("2", AT)
    };
    let done = kept.write("example.org", longer.clone()).await;
    done.expect("written");
    kept.commit().await;
    kept.clock.set(AT + DAY - 1);
    kept.prune().await;
    assert_eq!(kept.read("example.net").await, Some(policy("1", AT)));
    kept.clock.set(AT + DAY);
    kept.prune().await;
    assert_eq!(kept.read("example.net").await, None);
    assert_eq!(kept.read("example.org").await, Some(longer));
}

/// Nobody may write to the domain again, and look at the time of its policy.
#[tokio::test]
async fn one_fetched_while_the_clock_was_ahead_is_kept_for_its_own_time() {
    let ahead = AT + milliseconds(MTA_STS_MAX_AGE_MAX);
    for is_written in [true, false] {
        let kept = Kept::open("ahead").await;
        let done = kept.write("example.net", policy("1", ahead)).await;
        done.expect("written");
        if is_written {
            kept.commit().await;
            kept.clock.set(AT);
        }
        kept.prune().await;
        assert_eq!(kept.read("example.net").await, Some(policy("1", AT)));
        let kept = kept.restart().await;
        assert_eq!(kept.read("example.net").await, Some(policy("1", AT)));
    }
}

#[tokio::test]
async fn a_policy_whose_commit_failed_is_read_and_written_again() {
    let kept = Kept::open("failed").await;
    kept.fail_writes(true).await;
    let done = kept.write("example.net", policy("1", AT)).await;
    done.expect("the journal has it");
    kept.commit().await;
    assert_eq!(count(&kept.store, TABLE).await, 0);
    assert_eq!(kept.read("example.net").await, Some(policy("1", AT)));
    kept.fail_writes(false).await;
    kept.prune().await;
    assert_eq!(count(&kept.store, TABLE).await, 1);
}

#[tokio::test]
async fn what_waits_for_the_journal_is_bounded_and_makes_room_once_written() {
    let kept = Kept::open("room").await;
    let large = |id| StoredPolicy {
        text: "x".repeat(MTA_STS_UNWRITTEN_BYTES * 2 / 5).into(),
        ..policy(id, AT)
    };
    for domain in ["a.example", "b.example"] {
        kept.write(domain, large("1")).await.expect("room");
    }
    // The clock of the store stands still, and nothing is committed.
    let refused = kept.write("c.example", large("1")).await;
    assert!(matches!(refused, Err(PolicyNotKept::NoRoom)), "{refused:?}");
    assert_eq!(kept.read("c.example").await, None);
    assert_eq!(kept.read("a.example").await, Some(large("1")));
    kept.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    kept.write("c.example", large("2")).await.expect("room");
    for (domain, id) in [("a.example", "1"), ("b.example", "1"), ("c.example", "2")] {
        assert_eq!(kept.read(domain).await, Some(large(id)), "{domain}");
    }
}

#[tokio::test]
async fn a_table_that_cannot_be_read_is_an_error_and_no_absence() {
    let kept = Kept::open("unreadable").await;
    let broken = kept.store.tamper(QUEUE, "DROP TABLE mta_sts_policies");
    broken.await.expect("altered");
    let read = kept.policies.read(&kept.store, &name("example.net")).await;
    assert!(read.is_err());
}

#[test]
fn a_policy_does_not_show_its_text() {
    let shown = format!("{:?}", policy("1", AT));
    assert!(!shown.contains("the policy"), "{shown}");
}

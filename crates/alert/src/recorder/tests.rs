//! The sink over real stores: one alert per condition, what a refused or
//! late op costs, pruning, listing and replay.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{KeyringFamily, LifecycleRegistry, PausePoint, Registry, SequenceFamily};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::{HeldEffect, UnsignedEffect};
use tabellarius_types::egress::reputation::Asked;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{ALERT_RETENTION, ALERTS_LISTED_MAX};

use super::*;
use crate::{AlertFamily, Listing, list, prune};

const GLOBAL: DatabaseName = DatabaseName::Global;
const START_UNIX_MS: i64 = 1_796_515_200_000;

/// The directories and the clock of the stores of one test.
struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
}

impl Site {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "tabellarius-alert-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        Self {
            root,
            clock: Arc::new(ManualClock::new(START_UNIX_MS)),
        }
    }

    fn registry() -> Arc<Registry> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AlertFamily>()
            .build();
        Arc::new(registry.expect("registry"))
    }

    /// The store in the directory `name`, and the sink over it.
    async fn open(&self, name: &str) -> (Store, Alerts) {
        let data = self.root.join(name);
        std::fs::create_dir_all(&data).expect("created");
        let keys = test_master_keys(&self.root.join("credentials")).expect("the test KEK");
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        let store = Store::open(data, keys, Self::registry(), Arc::clone(&clock))
            .await
            .expect("opened");
        let alerts = Alerts::load(&store, clock).await.expect("loaded");
        (store, alerts)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Keeps what is logged on the thread of a test.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

/// What stops the logging when dropped.
type Logging = (tracing::subscriber::DefaultGuard, tracing::Dispatch);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("sound").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn start(&self) -> Logging {
        let log = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || log.clone())
            .finish();
        // With one subscriber alive, `tracing` disables for good a log line
        // that a thread without it, that of another test, comes to first.
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        (tracing::subscriber::set_default(subscriber), second)
    }

    fn times(&self, text: &str) -> usize {
        let log = self.0.lock().expect("sound");
        String::from_utf8_lossy(&log).matches(text).count()
    }
}

fn growth_of(database: &str) -> Alert {
    Alert::OpLogGrowthWithoutSnapshot {
        database: database.to_owned(),
        entries: 11,
        threshold: 10,
    }
}

/// Stores everything that waits.
async fn settle(alerts: &Alerts, store: &Store) {
    while alerts.store_next(store).await {}
}

async fn logged_ops(store: &Store) -> usize {
    store.recorded_oplog(GLOBAL).await.expect("read").len()
}

/// The subjects of `listing` with whether each is open.
fn shown(listing: &Listing) -> Vec<(&str, bool)> {
    listing
        .alerts
        .iter()
        .map(|alert| (alert.subject.as_str(), alert.cleared_at_unix_ms.is_none()))
        .collect()
}

#[tokio::test]
async fn a_lasting_condition_has_one_alert_and_a_returning_one_another() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    alerts.raise(growth_of("global.db"));
    alerts.raise(growth_of("global.db"));
    settle(&alerts, &store).await;
    let after_one = logged_ops(&store).await;
    alerts.raise(growth_of("global.db"));
    alerts.clear(&AlertKey::op_log_growth("queue.db"));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, after_one, "nothing changed");
    let listing = list(&store).await.expect("listed");
    assert_eq!(shown(&listing), [("global.db", true)]);
    assert_eq!(listing.alerts[0].raised_at_unix_ms, START_UNIX_MS);
    assert_eq!(listing.alerts[0].text, growth_of("global.db").to_string());
    store.close().await.expect("closed");

    // The condition lasts across the restart, ends, and returns after one.
    let (store, alerts) = site.open("data").await;
    alerts.raise(growth_of("global.db"));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, after_one);
    site.clock.advance(1_000);
    alerts.clear(&AlertKey::op_log_growth("global.db"));
    alerts.clear(&AlertKey::op_log_growth("global.db"));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, after_one + 1);
    store.close().await.expect("closed");

    let (store, alerts) = site.open("data").await;
    site.clock.advance(1_000);
    alerts.raise(growth_of("global.db"));
    settle(&alerts, &store).await;
    let listing = list(&store).await.expect("listed");
    assert_eq!(shown(&listing), [("global.db", true), ("global.db", false)]);
    assert_eq!(listing.alerts[0].raised_at_unix_ms, START_UNIX_MS + 2_000);
    assert_eq!(
        listing.alerts[1].cleared_at_unix_ms,
        Some(START_UNIX_MS + 1_000)
    );
    store.close().await.expect("closed");
}

fn left_open(reason: &str) -> Alert {
    Alert::IntentLeftOpen {
        kind: IntentKind::TEST_GLOBAL_NOTES,
        id: "flow-1".to_owned(),
        reason: reason.to_owned(),
    }
}

#[tokio::test]
async fn the_text_of_an_open_alert_follows_its_reason() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let shown = async |store: &Store| -> Vec<(String, i64)> {
        let listing = list(store).await.expect("listed");
        let alerts = listing.alerts.into_iter();
        alerts
            .map(|alert| (alert.text, alert.raised_at_unix_ms))
            .collect()
    };
    let says = |reason: &str| vec![(left_open(reason).to_string(), START_UNIX_MS)];
    alerts.raise(left_open("the disk is full"));
    settle(&alerts, &store).await;
    site.clock.advance(1_000);
    alerts.raise(left_open("a file is in the way"));
    settle(&alerts, &store).await;
    assert_eq!(shown(&store).await, says("a file is in the way"));
    let ops = logged_ops(&store).await;
    alerts.raise(left_open("a file is in the way"));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, ops, "nothing changed");
    store.close().await.expect("closed");

    // The text is read back, so only another one is stored.
    let (store, alerts) = site.open("data").await;
    let ops = logged_ops(&store).await;
    alerts.raise(left_open("a file is in the way"));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, ops);

    // One that is refused is tried again, and the alert stays open meanwhile.
    let (broken, _) = site.open("broken").await;
    broken
        .stop_writer(GLOBAL, "the test stops it")
        .expect("stopped");
    alerts.raise(left_open("the disk is full"));
    settle(&alerts, &broken).await;
    assert_eq!(alerts.open(AlertKind::IntentOpen).len(), 1);
    alerts.raise(left_open("the disk is full"));
    settle(&alerts, &store).await;
    assert_eq!(shown(&store).await, says("the disk is full"));
}

/// Each check finds another figure, and storing each would never end.
#[tokio::test]
async fn an_alert_about_a_figure_keeps_the_one_it_was_raised_with() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let growth = |entries| Alert::OpLogGrowthWithoutSnapshot {
        database: "global.db".to_owned(),
        entries,
        threshold: 10,
    };
    alerts.raise(growth(11));
    settle(&alerts, &store).await;
    let ops = logged_ops(&store).await;
    alerts.raise(growth(12));
    settle(&alerts, &store).await;
    assert_eq!(logged_ops(&store).await, ops);
}

#[tokio::test]
async fn changes_made_before_any_is_stored_are_stored_in_order() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let key = AlertKey::op_log_growth("global.db");
    alerts.raise(growth_of("global.db"));
    alerts.clear(&key);
    alerts.raise(growth_of("global.db"));
    settle(&alerts, &store).await;
    let listing = list(&store).await.expect("listed");
    assert_eq!(shown(&listing), [("global.db", true), ("global.db", false)]);
    assert_eq!(alerts.open(AlertKind::OpLogGrowth), [key]);
    assert_eq!(alerts.open(AlertKind::DnsValidation), []);
}

#[tokio::test]
async fn a_change_global_db_refuses_is_tried_again_when_it_is_made_again() {
    let site = Site::new();
    let (broken, alerts) = site.open("broken").await;
    let (sound, _) = site.open("sound").await;
    broken
        .stop_writer(GLOBAL, "the test stops it")
        .expect("stopped");

    alerts.raise(growth_of("global.db"));
    settle(&alerts, &broken).await;
    assert_eq!(alerts.open(AlertKind::OpLogGrowth), []);
    alerts.raise(growth_of("global.db"));
    settle(&alerts, &sound).await;
    assert_eq!(
        shown(&list(&sound).await.expect("listed")),
        [("global.db", true)]
    );

    // A refused clear leaves the alert open, to be cleared again.
    let key = AlertKey::op_log_growth("global.db");
    alerts.clear(&key);
    settle(&alerts, &broken).await;
    assert_eq!(
        alerts.open(AlertKind::OpLogGrowth),
        std::slice::from_ref(&key)
    );
    alerts.clear(&key);
    settle(&alerts, &sound).await;
    assert_eq!(
        shown(&list(&sound).await.expect("listed")),
        [("global.db", false)]
    );
}

#[tokio::test]
async fn what_is_not_recorded_is_logged_once() {
    let site = Site::new();
    let (broken, alerts) = site.open("broken").await;
    broken
        .stop_writer(GLOBAL, "the test stops it")
        .expect("stopped");
    let log = Log::default();
    let _logging = log.start();
    for _ in 0..2 {
        alerts.raise(growth_of("refused.db"));
        settle(&alerts, &broken).await;
    }
    assert_eq!(log.times("alert not recorded: op-log-growth refused.db"), 1);
    assert_eq!(log.times("alert: the op log of refused.db"), 1);

    let (_, alerts) = site.open("data").await;
    for number in 0..ALERTS_OPEN_MAX {
        alerts.raise(growth_of(&format!("accounts/{number}/account.db")));
    }
    for _ in 0..2 {
        alerts.raise(growth_of("dropped.db"));
    }
    assert_eq!(
        log.times("alert not recorded, too many at once: the op log of dropped.db"),
        1
    );
}

#[tokio::test]
async fn what_the_server_checks_is_still_open_after_a_start() {
    // One of each kind but the flows and their consumers, which a build may
    // not have any more.
    let alert_of = |kind| match kind {
        AlertKind::ConsumerLag => None,
        AlertKind::OpLogGrowth => Some(growth_of("global.db")),
        AlertKind::IntentOpen => Some(left_open("a reason")),
        AlertKind::IntentsOpen => Some(Alert::IntentsLeftOpen { unnamed: 1 }),
        AlertKind::InboundRecords => Some(Alert::InboundRecordsWait { unnamed: 1 }),
        AlertKind::InboundRecordsUnread => Some(Alert::InboundRecordsUnread {
            since_unix_ms: START_UNIX_MS,
        }),
        AlertKind::InboundRecordsFull => Some(Alert::InboundRecordsFull),
        AlertKind::DnsValidation => Some(Alert::DnsValidationUnavailable {
            reason: "a reason".to_owned(),
        }),
        AlertKind::BlocklistCode => Some(Alert::UnusableBlocklistCode {
            list: "zen.example.org".to_owned(),
            code: [127, 0, 0, 99].into(),
            refusal: None,
        }),
        AlertKind::ReputationTest => Some(Alert::ReputationTestFailed {
            service: "spamcop",
            asked: Asked::Ipv4,
            reason: "a reason".to_owned(),
        }),
        AlertKind::CertificateExpiry => Some(Alert::CertificateExpiring {
            group: "example.org".to_owned(),
            names: vec!["imap.example.org".to_owned()],
            not_after_unix_ms: START_UNIX_MS,
            expired: false,
            reason: "a reason".to_owned(),
        }),
        AlertKind::DnsRecord => Some(Alert::DnsRecordAwaited {
            group: "example.org".to_owned(),
            records: vec!["a record".to_owned()],
            not_after_unix_ms: START_UNIX_MS,
            expired: false,
            since_unix_ms: START_UNIX_MS,
        }),
        AlertKind::ShadowCopies => Some(Alert::ShadowCopiesMissing {
            last_at_unix_ms: Some(START_UNIX_MS),
        }),
        AlertKind::ShadowEnd => Some(Alert::ShadowEndsSoon {
            at_unix_ms: START_UNIX_MS,
        }),
        AlertKind::SpamLayer => Some(Alert::SpamLayerHeld {
            layer: "files",
            effect: HeldEffect::PutOff,
        }),
        AlertKind::SpamLayerPanics => Some(Alert::SpamLayerPanics {
            layer: "files",
            effect: tabellarius_types::alert::PanicEffect::PutOff,
        }),
        AlertKind::SpamRestart => Some(Alert::SpamRestart {
            at_unix_ms: START_UNIX_MS,
        }),
        AlertKind::SpamLearning => Some(Alert::SpamNotLearning {
            accounts: 1,
            since_unix_ms: START_UNIX_MS,
        }),
        AlertKind::DomainUnsigned => Some(Alert::DomainUnsigned {
            domain: DomainName::parse("example.org").expect("a name"),
            effect: UnsignedEffect::Leaves,
            has_waiting: false,
        }),
        AlertKind::DomainsUnsigned => Some(Alert::DomainsUnsigned { unnamed: 1 }),
        AlertKind::SendingPolicy => Some(Alert::SendingRefusedForPolicy {
            identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
            name: "shop".to_owned(),
            recipients: 1,
            last_code: "5.7.26".to_owned(),
            domains: vec!["example.net".to_owned()],
        }),
    };
    let raised: Vec<Alert> = AlertKind::ALL.into_iter().filter_map(alert_of).collect();
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    for alert in &raised {
        alerts.raise(alert.clone());
    }
    settle(&alerts, &store).await;
    drop(alerts);
    store.close().await.expect("closed");
    let (store, alerts) = site.open("data").await;
    for alert in &raised {
        let key = alert.key();
        assert_eq!(alerts.open(key.kind()), [key]);
        // Which the next check raises again, for nothing.
        alerts.raise(alert.clone());
    }
    settle(&alerts, &store).await;
    let listing = list(&store).await.expect("listed");
    assert_eq!(listing.alerts.len(), raised.len());
}

#[tokio::test]
async fn an_alert_nothing_checks_any_more_is_cleared_at_the_start() {
    let site = Site::new();
    let (store, _) = site.open("data").await;
    let raise = |kind: &str, subject: &str| {
        AlertOp::RaiseAlert(RaiseAlert {
            id: None,
            kind: kind.to_owned(),
            subject: subject.to_owned(),
            text: "left by another build".to_owned(),
            at_unix_ms: START_UNIX_MS,
        })
    };
    let left = [
        raise("a-kind-of-another-build", "x"),
        raise("intent-open", "65535 flow-1"),
        raise("consumer-lag", "removed global.db queue.db"),
        raise("op-log-growth", "global.db"),
    ];
    store
        .submit(GLOBAL, batch(left, START_UNIX_MS))
        .await
        .expect("committed");
    store.close().await.expect("closed");

    site.clock.advance(1_000);
    let (store, alerts) = site.open("data").await;
    let listing = list(&store).await.expect("listed");
    let open: Vec<&str> = listing
        .alerts
        .iter()
        .filter(|alert| alert.cleared_at_unix_ms.is_none())
        .map(|alert| alert.kind.as_str())
        .collect();
    assert_eq!(open, ["op-log-growth"]);
    let cleared = listing.alerts[1..].iter().map(|a| a.cleared_at_unix_ms);
    assert!(
        cleared.eq([Some(START_UNIX_MS + 1_000); 3]),
        "{:?}",
        listing.alerts
    );
    assert_eq!(alerts.state().open.len(), 1);
}

#[tokio::test]
async fn a_caller_does_not_wait_for_a_writer_that_is_held() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let (store, alerts) = (Arc::new(store), Arc::new(alerts));
    store.arm_pause(PausePoint::WriterCommit).expect("armed");
    let recording = tokio::spawn({
        let (store, alerts) = (Arc::clone(&store), Arc::clone(&alerts));
        async move { alerts.record(store).await }
    });
    alerts.raise(growth_of("global.db"));
    while !store
        .wait_paused(PausePoint::WriterCommit, Duration::ZERO)
        .expect("open")
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    alerts.raise(growth_of("queue.db"));
    alerts.clear(&AlertKey::op_log_growth("global.db"));
    store.release_pause(PausePoint::WriterCommit).expect("open");
    loop {
        let listing = list(&store).await.expect("listed");
        if shown(&listing) == [("queue.db", true), ("global.db", false)] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    recording.abort();
    assert!(recording.await.expect_err("aborted").is_cancelled());
    let store = Arc::into_inner(store).expect("the recorder let the store go");
    store.close().await.expect("closed");
}

#[tokio::test]
async fn a_burst_keeps_to_its_bound_and_what_it_dropped_comes_back() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let database = |number: usize| format!("accounts/{number}/account.db");
    for number in 0..=ALERTS_OPEN_MAX {
        alerts.raise(growth_of(&database(number)));
    }
    assert_eq!(alerts.state().waiting.len(), ALERTS_OPEN_MAX);
    settle(&alerts, &store).await;
    let dropped = growth_of(&database(ALERTS_OPEN_MAX));
    alerts.raise(dropped.clone());
    settle(&alerts, &store).await;
    assert!(!alerts.state().open.contains_key(&dropped.key()));

    alerts.clear(&AlertKey::op_log_growth(&database(0)));
    alerts.raise(dropped.clone());
    settle(&alerts, &store).await;
    assert!(alerts.state().open.contains_key(&dropped.key()));
    assert_eq!(alerts.state().refused, BTreeSet::new());
}

#[tokio::test]
async fn a_long_text_is_cut_between_two_characters() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    alerts.raise(Alert::DnsValidationUnavailable {
        reason: "\u{e9}".repeat(ALERT_TEXT_MAX_BYTES),
    });
    settle(&alerts, &store).await;
    let text = &list(&store).await.expect("listed").alerts[0].text;
    assert!((ALERT_TEXT_MAX_BYTES - 1..=ALERT_TEXT_MAX_BYTES).contains(&text.len()));
}

#[tokio::test]
async fn an_alert_is_pruned_once_its_retention_after_it_cleared_passed() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let retention = i64::try_from(ALERT_RETENTION.as_millis()).expect("fits");
    for database in ["cleared.db", "open.db"] {
        alerts.raise(growth_of(database));
    }
    site.clock.advance(5_000);
    alerts.clear(&AlertKey::op_log_growth("cleared.db"));
    settle(&alerts, &store).await;
    let before = logged_ops(&store).await;

    let kept_until = START_UNIX_MS + 5_000 + retention;
    prune(&store, kept_until).await.expect("nothing to prune");
    assert_eq!(logged_ops(&store).await, before, "no empty prune is logged");
    prune(&store, kept_until + 1).await.expect("pruned");
    assert_eq!(
        shown(&list(&store).await.expect("listed")),
        [("open.db", true)]
    );
}

#[tokio::test]
async fn a_listing_shows_the_open_alerts_first_and_counts_what_it_leaves_out() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    alerts.raise(growth_of("oldest.db"));
    for _ in 0..=ALERTS_LISTED_MAX {
        site.clock.advance(1);
        alerts.raise(growth_of("flapping.db"));
        alerts.clear(&AlertKey::op_log_growth("flapping.db"));
        settle(&alerts, &store).await;
    }
    let listing = list(&store).await.expect("listed");
    assert_eq!(listing.alerts.len(), ALERTS_LISTED_MAX);
    assert_eq!(listing.omitted, 2);
    assert_eq!(shown(&listing)[0], ("oldest.db", true));
    let cleared: Vec<i64> = listing.alerts[1..]
        .iter()
        .map(|alert| alert.cleared_at_unix_ms.expect("cleared"))
        .collect();
    assert!(cleared.is_sorted_by(|later, earlier| later > earlier));
}

#[tokio::test]
async fn an_alert_stored_during_a_listing_is_not_said_to_be_left_out() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    let is_over = std::sync::atomic::AtomicBool::new(false);
    let storing = async {
        for number in 0..ALERTS_OPEN_MAX {
            alerts.raise(growth_of(&format!("account-{number}")));
            settle(&alerts, &store).await;
        }
        is_over.store(true, Ordering::Relaxed);
    };
    let listing = async {
        while !is_over.load(Ordering::Relaxed) {
            assert_eq!(list(&store).await.expect("listed").omitted, 0);
        }
    };
    tokio::join!(storing, listing);
}

#[tokio::test]
async fn replay_rebuilds_the_same_alerts() {
    let site = Site::new();
    let (store, alerts) = site.open("data").await;
    for database in ["cleared.db", "pruned.db", "open.db"] {
        alerts.raise(growth_of(database));
    }
    alerts.clear(&AlertKey::op_log_growth("pruned.db"));
    alerts.raise(left_open("the first reason"));
    alerts.raise(left_open("the second reason"));
    settle(&alerts, &store).await;
    let retention = i64::try_from(ALERT_RETENTION.as_millis()).expect("fits");
    prune(&store, START_UNIX_MS + retention + 1)
        .await
        .expect("pruned");
    alerts.clear(&AlertKey::op_log_growth("cleared.db"));
    settle(&alerts, &store).await;

    let lifecycle = LifecycleRegistry::builder(&Site::registry())
        .build()
        .expect("lifecycle");
    let recorded = store.recorded_oplog(GLOBAL).await.expect("read");
    let (rebuilt, _) = site.open("rebuilt").await;
    rebuilt.replay(GLOBAL, recorded).await.expect("replayed");
    let dump = store.logical_dump(GLOBAL, &lifecycle).await.expect("dump");
    assert!(
        dump.contains("cleared.db")
            && dump.contains("the second reason")
            && !dump.contains("pruned.db"),
        "{dump}"
    );
    assert_eq!(
        rebuilt
            .logical_dump(GLOBAL, &lifecycle)
            .await
            .expect("dump"),
        dump
    );
}

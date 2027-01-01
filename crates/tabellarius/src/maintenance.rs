//! The background work of the store: its maintenance call on a timer, and
//! what that call and the start left undone, in the log or as alerts.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_alert::Alerts;
use tabellarius_auth::Auth;
use tabellarius_identity::{
    SuppressionPeriod, prune_known_recipients, prune_suppressions, remove_deleted_lists,
};
use tabellarius_queue::{AttemptSweep, MtaStsPolicies, Outbound, SendingCounts, TlsFallbacks};
use tabellarius_store::{
    IntentFailed, IntentId, IntentSweep, MaintenanceReport, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertKind, AlertSink};
use tabellarius_types::id::AccountId;
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{CHANGE_PRUNE_INTERVAL, INTENT_SWEEP_FAILURES_REPORTED};
use tabellarius_types::utc::Utc;
use tokio::time::sleep;

use crate::logging::{Scrubber, describe};

/// What has rows that go with time, apart from the store itself.
pub(crate) struct Tended {
    pub(crate) auth: Arc<Auth>,
    pub(crate) outbound: Arc<Outbound>,
    pub(crate) sending_counts: Arc<SendingCounts>,
    /// The MTA-STS policies of other domains.
    pub(crate) policies: Arc<MtaStsPolicies>,
    /// What reached the mail servers that TLS did not.
    pub(crate) fallbacks: Arc<TlsFallbacks>,
    /// How long the Delivery history is kept.
    pub(crate) history_retention: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Told how many recipients on other servers ended, their time over.
    pub(crate) expired: Box<dyn Fn(u64) + Send + Sync>,
    /// How long an entry of a Suppression list counts.
    pub(crate) suppression_retention: Box<dyn Fn() -> Duration + Send + Sync>,
}

/// Calls [`Store::maintain`] every `interval` until the store is closed,
/// follows the intents the startup sweep and that call leave open, and
/// ends the outbound mail past its time, removes the Suppression lists and the
/// known recipients that a deletion left, and prunes what is past its retention.
/// Once a day it goes through the accounts, of which `account_after` gives the
/// first or the one after another, and prunes the records of their changes.
/// `scrubber` makes what the alerts quote fit to be stored and shown.
pub(crate) async fn run(
    store: Arc<Store>,
    alerts: Arc<Alerts>,
    tended: Tended,
    account_after: impl Fn(Option<AccountId>) -> Option<AccountId>,
    scrubber: Scrubber,
    clock: Arc<dyn Clock>,
    interval: Duration,
) {
    let mut failures = Repeats::default();
    let mut daily = DailyPass::default();
    let mut attempts = AttemptSweep::default();
    // What the last call left open: an intent started since the start, too.
    let mut last = None;
    loop {
        // First, for what the start and an earlier run left open.
        let start = store.intent_sweep();
        let (latest, earlier) = match &last {
            Some(last) => (last, Some(start)),
            None => (start, None),
        };
        let followed = follow_intents(&store, &alerts, &scrubber, latest, earlier).await;
        // Here, so that a long one holds no start back.
        let removed = remove_deleted_lists(&store).await;
        sleep(interval).await;
        let Ok(report) = store.maintain(&*alerts).await else {
            return;
        };
        let mut problems = problems(&report);
        if let Err(error) = followed {
            let reason = describe(&error);
            problems.push(format!("the open intents cannot be read: {reason}").into());
        }
        if let Err(error) = removed {
            let reason = describe(&error);
            let what = "the Suppression lists of deleted Sending identities cannot be removed";
            problems.push(format!("{what}: {reason}").into());
        }
        // With the mark it raised. By the mark alone, a clock that was set back
        // would have the rows it dates deleted before their time.
        if report.wall_clock_high_water_unix_ms.is_some()
            && let Ok(now) = store.prune_time_unix_ms()
        {
            match tended.outbound.expire(&store, now).await {
                Ok(0) => {}
                Ok(ended) => (tended.expired)(ended),
                Err(error) => {
                    let reason = describe(&error);
                    problems.push(format!("the outbound mail cannot expire: {reason}").into());
                }
            }
            let kept_for = (tended.history_retention)();
            let suppressed = SuppressionPeriod {
                now_unix_ms: now,
                lasts: (tended.suppression_retention)(),
            };
            for (what, pruned) in [
                ("alerts", tabellarius_alert::prune(&store, now).await),
                (
                    "inbound records",
                    tabellarius_queue::prune(&store, now).await,
                ),
                (
                    "Delivery history",
                    tabellarius_queue::prune_history(&store, now, kept_for).await,
                ),
                (
                    "entries of the Suppression lists",
                    prune_suppressions(&store, suppressed).await,
                ),
                (
                    "recipients of List mail",
                    prune_known_recipients(&store, now).await,
                ),
                (
                    "rows of the attempts to deliver",
                    attempts.go_on(&store).await,
                ),
                (
                    "counts of sent mail",
                    tended.sending_counts.prune(&store).await,
                ),
                (
                    "MTA-STS policies of other domains",
                    tended.policies.prune(&store, now).await,
                ),
                (
                    "ways to the mail servers that TLS did not reach",
                    tended.fallbacks.prune(&store, now).await,
                ),
                (
                    "rows of the rejection log",
                    tabellarius_spam::prune_rejections(&store, now).await,
                ),
                (
                    "rows of the greylist",
                    tabellarius_spam::prune_greylist(&store).await,
                ),
                (
                    "texts of spam",
                    tabellarius_spam::prune_texts(&store, now).await,
                ),
                (
                    "Activation links and sign-ins",
                    tended.auth.prune(&store, now).await,
                ),
            ] {
                if let Err(error) = pruned {
                    let reason = describe(&error);
                    problems.push(format!("the old {what} cannot be pruned: {reason}").into());
                }
            }
            if let Some(account) = daily.next(clock.monotonic(), &account_after)
                && let Err(error) = store.prune_changes(account, now).await
            {
                daily.failed(account);
                let reason = describe(&error);
                let what = format!("the old changes of account {account} cannot be pruned");
                problems.push(format!("{what}: {reason}").into());
            }
        }
        for text in failures.new_ones(problems) {
            tracing::error!("store maintenance: {text}");
        }
        log_progress(&report);
        // A call that found another one under way ran nothing.
        if !report.skipped {
            last = Some(report.intents);
        }
    }
}

/// Goes through the accounts, one at each call, every
/// [`CHANGE_PRUNE_INTERVAL`]. One that is closed is opened for it, so doing
/// all at once would open them all at once.
#[derive(Default)]
struct DailyPass {
    /// By the monotonic clock: the other one can stand still or go back.
    begun: Option<Duration>,
    is_under_way: bool,
    last: Option<AccountId>,
    /// Those that failed, for the end of the pass.
    failed: Vec<AccountId>,
    /// The accounts are through, and those that failed have their second turn.
    is_second_turn: bool,
}

impl DailyPass {
    /// The account whose turn it is `now`, by the monotonic clock. A start of the
    /// server begins a pass: nothing tells when the last one was, and one that
    /// finds nothing old writes nothing.
    fn next(
        &mut self,
        now: Duration,
        account_after: impl Fn(Option<AccountId>) -> Option<AccountId>,
    ) -> Option<AccountId> {
        if !self.is_under_way {
            let next = self.begun.map(|begun| begun + CHANGE_PRUNE_INTERVAL);
            if next.is_some_and(|next| now < next) {
                return None;
            }
            self.begun = Some(now);
            self.last = None;
            self.failed.clear();
            self.is_second_turn = false;
        }
        if !self.is_second_turn {
            self.last = account_after(self.last);
            self.is_second_turn = self.last.is_none();
        }
        let turn = if self.is_second_turn {
            self.failed.pop()
        } else {
            self.last
        };
        self.is_under_way = turn.is_some();
        turn
    }

    /// The turn of `account` failed: it gets one more in this pass, since the
    /// next one is a day away. One that fails again waits for that.
    fn failed(&mut self, account: AccountId) {
        if !self.is_second_turn {
            self.failed.push(account);
        }
    }
}

/// Raises an alert for each intent that `latest` or `earlier` left open and
/// that still is, and clears the alerts about the others. Raising them once
/// would lose those the sink could not take. An alert that is open says what
/// `latest` does: the reason of `earlier` may be of the past.
async fn follow_intents(
    store: &Store,
    alerts: &Alerts,
    scrubber: &Scrubber,
    latest: &IntentSweep,
    earlier: Option<&IntentSweep>,
) -> Result<(), StoreError> {
    for key in alerts.open(AlertKind::IntentOpen) {
        let Some((kind, id)) = key.intent() else {
            continue;
        };
        let Ok(id) = IntentId::new(id) else {
            continue;
        };
        if !is_open(store, kind, &id).await? {
            alerts.clear(&key);
        }
    }
    for failed in &latest.failed {
        if is_open(store, failed.kind, &failed.id).await? {
            alerts.raise(alert_about(failed, scrubber));
        }
    }
    let alerted = alerts.open(AlertKind::IntentOpen);
    for failed in earlier.iter().flat_map(|sweep| &sweep.failed) {
        let alert = alert_about(failed, scrubber);
        if !alerted.contains(&alert.key()) && is_open(store, failed.kind, &failed.id).await? {
            alerts.raise(alert);
        }
    }
    let unnamed = earlier.map_or(0, |sweep| sweep.unreported);
    let unnamed = unnamed.max(latest.unreported);
    if unnamed == 0 && alerts.open(AlertKind::IntentsOpen).is_empty() {
        return Ok(());
    }
    if store.open_intents().await? <= INTENT_SWEEP_FAILURES_REPORTED as u64 {
        alerts.clear(&AlertKey::intents_open());
    } else if unnamed > 0 {
        alerts.raise(Alert::IntentsLeftOpen { unnamed });
    }
    Ok(())
}

fn alert_about(failed: &IntentFailed, scrubber: &Scrubber) -> Alert {
    Alert::IntentLeftOpen {
        kind: failed.kind,
        id: failed.id.to_string(),
        reason: scrubber.text(&describe(&failed.failure)),
    }
}

async fn is_open(store: &Store, kind: IntentKind, id: &IntentId) -> Result<bool, StoreError> {
    match store.intent(kind, id).await {
        Ok(intent) => Ok(intent.is_some_and(|intent| intent.completed_at_unix_ms.is_none())),
        // A store holding an open intent of such a kind does not open.
        Err(StoreError::UnregisteredIntentKind { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

fn sweep_problems(sweep: &IntentSweep) -> impl Iterator<Item = String> + '_ {
    let unreported =
        (sweep.unreported > 0).then(|| format!("{} more intents stay open", sweep.unreported));
    let failed = sweep.failed.iter().map(|failed| describe(failed));
    failed.chain(unreported)
}

/// A line to log, and what it is about: the text without the figures that
/// change from one round to the next.
struct Message {
    subject: String,
    text: String,
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self {
            subject: text.clone(),
            text,
        }
    }
}

fn problems(report: &MaintenanceReport) -> Vec<Message> {
    let mut problems: Vec<Message> = report
        .failures
        .iter()
        .map(|failure| {
            let place = failure
                .database
                .map(|name| format!(" of {name}"))
                .unwrap_or_default();
            let step = failure.step;
            format!("{step:?}{place} failed: {}", describe(&failure.error)).into()
        })
        .collect();
    problems.extend(sweep_problems(&report.intents).map(Message::from));
    if let Some(anomaly) = &report.wall_clock_anomaly {
        problems.push(Message {
            subject: "wall clock".to_owned(),
            text: format!(
                "the wall clock jumped ahead: it reads {}, and the store does not follow it beyond {}. Set the clock right if it is wrong; if it is right, the store follows it by itself after a while",
                Utc(anomaly.clock_unix_ms),
                Utc(anomaly.allowed_unix_ms)
            ),
        });
    }
    if report.freshness_records_failed > 0 {
        problems.push(
            "records of a database's progress were refused"
                .to_owned()
                .into(),
        );
    }
    problems
}

fn log_progress(report: &MaintenanceReport) {
    for generation in &report.server_dek_rotations {
        tracing::info!(?generation, "the server key rotated");
    }
    for (account, generation) in &report.account_dek_rotations {
        tracing::info!(%account, ?generation, "an account key rotated");
    }
    for generation in &report.retired_server_deks {
        tracing::info!(?generation, "a server key generation was retired");
    }
    for (account, generation) in &report.retired_account_deks {
        tracing::info!(%account, ?generation, "an account key generation was retired");
    }
}

/// The subjects of the previous round, so what lasts is logged when it
/// starts, or starts again, and not at every round.
#[derive(Default)]
struct Repeats(BTreeSet<String>);

impl Repeats {
    /// The texts of `messages` whose subject the previous round had not.
    fn new_ones(&mut self, messages: impl IntoIterator<Item = Message>) -> Vec<String> {
        let previous = std::mem::take(&mut self.0);
        messages
            .into_iter()
            .filter(|message| {
                self.0.insert(message.subject.clone()) && !previous.contains(&message.subject)
            })
            .map(|message| message.text)
            .collect()
    }
}

/// What a server without accounts has.
#[cfg(test)]
pub(crate) fn tended_by_nobody(clock: &Arc<tabellarius_types::ManualClock>) -> Tended {
    Tended {
        auth: auth_of_nobody(),
        outbound: Arc::new(Outbound::new(Arc::clone(clock) as _)),
        sending_counts: Arc::new(SendingCounts::new(Arc::clone(clock) as _)),
        policies: Arc::default(),
        fallbacks: Arc::default(),
        history_retention: Box::new(|| tabellarius_types::limits::DELIVERY_HISTORY_RETENTION),
        expired: Box::new(|_| ()),
        suppression_retention: Box::new(|| tabellarius_types::limits::SUPPRESSION_LIST_RETENTION),
    }
}

#[cfg(test)]
fn auth_of_nobody() -> Arc<Auth> {
    use std::net::IpAddr;

    use tabellarius_auth::{
        Accounts, Admission, BreachedPasswords, Limits, OnIdentityStop, OnStop, Principal,
        SendingIdentities,
    };
    use tabellarius_types::SystemClock;
    use tabellarius_types::address::Address;
    use tabellarius_types::id::SendingIdentityId;

    struct Nobody;

    impl Accounts for Nobody {
        fn at(&self, _: &Address) -> Option<Principal> {
            None
        }

        fn of(&self, _: AccountId) -> Option<Principal> {
            None
        }

        fn on_stop(&self, _: OnStop) {}

        fn address_of(&self, _: AccountId) -> Option<Address> {
            None
        }
    }

    impl SendingIdentities for Nobody {
        fn named(&self, _: &str) -> Option<SendingIdentityId> {
            None
        }

        fn admits(&self, _: SendingIdentityId, _: IpAddr) -> Option<Admission> {
            None
        }

        fn on_stop(&self, _: OnIdentityStop) {}
    }

    let auth = Auth::new(
        Arc::new(Nobody),
        Arc::new(Nobody),
        BreachedPasswords::EMBEDDED,
        Arc::new(SystemClock),
        Limits::default,
        |_, _| (),
    );
    Arc::new(auth.expect("a key"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{self, Cursor};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    use tabellarius_alert::{AlertFamily, StoredAlert};
    use tabellarius_auth::{AuthFamily, AuthOp, IssueActivationLink, PrincipalType};
    use tabellarius_identity::{OfIdentity, RemoveSuppressionList};
    use tabellarius_queue::{
        AppliedPolicy, Attempt, AttemptDetail, Envelope, Findings, InboundId, InboundMessage,
        OutboundMessage, OutboundRecipient, Outcome, Protection, QueueFamily, Recipient, Route,
        Source, Target, TlsFallback, TlsRequirement, TlsWay, attempts, record_attempts,
    };
    use tabellarius_spam::SpamFamily;
    use tabellarius_store::test_families::{
        Alpha, AlphaOp, Beta, CreateWidget, GlobalNotes, NoteFanOut, create_test_account,
        test_master_keys,
    };
    use tabellarius_store::{
        Batch, DatabaseName, IntentFailure, IntentHome, IntentRegistry, JOURNAL_COMMIT_INTERVAL,
        KeyringFamily, MailboxFamily, MailboxName, MailboxOp, MailboxRole, MaintenanceFailure,
        MaintenanceStep, Registry, SequenceFamily, WallClockAnomaly,
    };
    use tabellarius_types::ManualClock;
    use tabellarius_types::actor::{Actor, Origin, Principal};
    use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
    use tabellarius_types::limits::{
        ALERT_RETENTION, ALERTS_OPEN_MAX, CHANGE_LOG_RETENTION, INBOUND_RECORD_RETENTION,
    };
    use tabellarius_types::peer::OriginalClient;
    use tabellarius_types::sending::SendingIdentityType;

    use super::*;
    use crate::bootstrap::LogLevel;
    use crate::logging::tests::{Captured, scrubber};

    #[test]
    fn a_lasting_failure_is_new_once_and_again_after_it_went() {
        let mut repeats = Repeats::default();
        let round = |messages: &[&str]| -> Vec<Message> {
            messages.iter().map(|m| (*m).to_owned().into()).collect()
        };
        assert_eq!(repeats.new_ones(round(&["a", "b"])), ["a", "b"]);
        assert_eq!(repeats.new_ones(round(&["b", "c"])), ["c"]);
        assert_eq!(repeats.new_ones(round(&["a"])), ["a"]);
    }

    fn left_open() -> IntentSweep {
        left_open_for(IntentFailure::Panicked {
            message: "the secret".to_owned(),
        })
    }

    fn left_open_for(failure: IntentFailure) -> IntentSweep {
        IntentSweep {
            completed: 0,
            failed: vec![IntentFailed {
                home: IntentHome::Global,
                kind: IntentKind::TEST_GLOBAL_NOTES,
                id: IntentId::new("flow-1").expect("an id"),
                failure,
            }],
            unreported: 3,
        }
    }

    /// What `log` writes to the service log.
    fn logged(log: impl FnOnce()) -> String {
        let captured = Captured::default();
        let output = captured.clone();
        let subscriber =
            crate::logging::subscriber(LogLevel::Info, scrubber(), false, move || output.clone());
        tracing::subscriber::with_default(subscriber, log);
        captured.text()
    }

    #[test]
    fn a_report_names_every_problem_with_its_cause_and_no_panic_message() {
        let report = |clock_unix_ms| MaintenanceReport {
            failures: vec![MaintenanceFailure {
                step: MaintenanceStep::BlobCollection,
                database: Some(DatabaseName::Queue),
                error: StoreError::Io {
                    action: "list",
                    path: "/data/queue/blobs".into(),
                    source: io::Error::other("the disk is gone"),
                },
            }],
            intents: left_open(),
            wall_clock_anomaly: Some(WallClockAnomaly {
                recorded_unix_ms: 1,
                clock_unix_ms,
                allowed_unix_ms: 2,
            }),
            freshness_records_failed: 1,
            ..MaintenanceReport::default()
        };
        let mut repeats = Repeats::default();
        let log = logged(|| {
            for text in repeats.new_ones(problems(&report(50))) {
                tracing::error!("{text}");
            }
        });
        for expected in [
            "BlobCollection of queue.db failed: cannot list /data/queue/blobs: the disk is gone",
            "flow-1",
            "panicked (message withheld)",
            "3 more intents stay open",
            "the wall clock jumped ahead",
            "progress were refused",
        ] {
            assert!(log.contains(expected), "no `{expected}`: {log}");
        }
        assert!(!log.contains("the secret"), "{log}");
        assert_eq!(
            repeats.new_ones(problems(&report(60))),
            Vec::<String>::new(),
            "only the clock moved"
        );
    }

    #[test]
    fn the_alert_about_an_intent_leaves_a_panic_message_and_an_account_out() {
        let text = alert_about(&left_open().failed[0], &scrubber()).to_string();
        assert!(text.contains("panicked"), "{text}");
        assert!(!text.contains("the secret"), "{text}");

        let account = AccountId::from_allocated(std::num::NonZeroU64::MIN);
        let mut failed = left_open().failed.remove(0);
        failed.failure = IntentFailure::FollowUp {
            target: DatabaseName::Account(account),
            source: Box::new(StoreError::Io {
                action: "create",
                path: format!("/data/accounts/{account}").into(),
                source: io::Error::other("the disk is full"),
            }),
        };
        let text = alert_about(&failed, &scrubber()).to_string();
        assert!(text.contains("the disk is full"), "{text}");
        assert!(text.contains("accounts/account-"), "{text}");
        assert!(!text.contains(&account.to_string()), "{text}");
    }

    /// A store of its own directory, with the clock it reads.
    pub(crate) struct Site {
        root: PathBuf,
        pub(crate) clock: Arc<ManualClock>,
        pub(crate) store: Arc<Store>,
    }

    impl Drop for Site {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Site {
        pub(crate) async fn open(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("tabellarius-{label}-{}", std::process::id()));
            std::fs::create_dir_all(root.join("data")).expect("created");
            let families = Registry::builder()
                .family::<KeyringFamily>()
                .family::<SequenceFamily>()
                .family::<AlertFamily>()
                .family::<QueueFamily>()
                .family::<AuthFamily>()
                .family::<SpamFamily>()
                .family::<tabellarius_identity::IdentityFamily>()
                .family::<MailboxFamily>()
                .family::<Alpha>()
                .family::<Beta>();
            let handlers = IntentRegistry::builder()
                .handler(GlobalNotes)
                .owned_flow::<RemoveSuppressionList>();
            let clock = Arc::new(ManualClock::new(0));
            let store = Store::open_with_intents(
                root.join("data"),
                test_master_keys(&root.join("credentials")).expect("the test KEK"),
                Arc::new(families.build().expect("families")),
                Arc::new(handlers.build().expect("handlers")),
                Arc::clone(&clock) as _,
            )
            .await
            .expect("opened");
            Self {
                root,
                clock,
                store: Arc::new(store),
            }
        }

        async fn alerts(&self) -> Arc<Alerts> {
            let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
            Arc::new(Alerts::load(&self.store, clock).await.expect("loaded"))
        }

        /// Starts the intent `flow-1`, which nothing completes yet.
        async fn start_flow(&self) -> IntentId {
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 0);
            batch.push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
                id: None,
                label: "starts the flow".to_owned(),
            }));
            let id = IntentId::new("flow-1").expect("an id");
            let notes = NoteFanOut {
                text: "a note".to_owned(),
                accounts: Vec::new(),
                server: true,
                home: false,
            };
            self.store
                .start_intent::<GlobalNotes>(id.clone(), &notes, batch)
                .await
                .expect("started");
            id
        }

        /// Issues an Activation link that expired when the clock started.
        async fn expired_link(&self) {
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 0);
            let issue = IssueActivationLink {
                account: AccountId::from_allocated(std::num::NonZeroU64::MIN),
                principal: PrincipalType::User,
                generation: 1,
                hash: [1; 32],
                issued_at_unix_ms: 0,
                expires_at_unix_ms: 0,
            };
            batch.push::<AuthFamily>(AuthOp::IssueActivationLink(issue));
            let issued = self.store.submit(DatabaseName::Global, batch).await;
            issued.expect("issued");
        }

        async fn links(&self) -> i64 {
            let count = self.store.read(DatabaseName::Global, |connection| {
                let count = "SELECT count(*) FROM auth_activation_links";
                connection.query_row(count, [], |row| row.get(0))
            });
            count.await.expect("read")
        }

        /// Accepts a message for one account, whose copy is delivered at the
        /// time `at`.
        async fn closed_record(&self, at: i64) -> InboundId {
            let account = AccountId::from_allocated(std::num::NonZeroU64::MIN);
            let message = InboundMessage {
                envelope: Envelope {
                    peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    hello: String::new(),
                    client: OriginalClient::default(),
                    received_id: String::new(),
                    received: Vec::new(),
                    size: 0,
                    sender: None,
                    smtputf8: false,
                    returned: None,
                    id: None,
                    recipients: Vec::new(),
                },
                findings: Findings::default(),
                targets: vec![Target { account, tag: None }],
                accepted_at_unix_ms: 0,
                body: || Cursor::new(b"x"),
            };
            let system = || Actor::new(Principal::System);
            let accepted = tabellarius_queue::accept(&self.store, system(), message, |_, batch| {
                self.store.submit(DatabaseName::Queue, batch)
            });
            let (record, _) = accepted.await.expect("accepted");
            let outcomes = [(account, Outcome::Delivered)];
            tabellarius_queue::set_outcomes(&self.store, system(), at, record, outcomes)
                .await
                .expect("closed");
            record
        }

        /// Queues a message for another server that expires at the time `at`.
        async fn waiting_submission(&self, at: i64) {
            let nobody = tabellarius_types::id::SendingIdentityId::from_allocated;
            let message = OutboundMessage {
                source: Source::Identity(nobody(std::num::NonZeroU64::MIN)),
                kind: SendingIdentityType::Transactional,
                envelope: Envelope {
                    peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    hello: String::new(),
                    client: OriginalClient::default(),
                    received_id: String::new(),
                    received: Vec::new(),
                    size: 1,
                    sender: None,
                    smtputf8: false,
                    returned: None,
                    id: None,
                    recipients: Vec::new(),
                },
                recipients: vec![OutboundRecipient {
                    recipient: Recipient {
                        address: "a@example.net".to_owned(),
                        notify: None,
                        original: None,
                    },
                    route: Route::External,
                }],
                findings: Findings::default(),
                tls: TlsRequirement::Opportunistic,
                submitted_at_unix_ms: 0,
                expires_at_unix_ms: at,
                body: || Cursor::new(b"x"),
            };
            let system = Actor::new(Principal::System);
            let queued = tabellarius_queue::submit(&self.store, system, message, |_, batch| {
                self.store.submit(DatabaseName::Queue, batch)
            });
            queued.await.expect("queued");
        }

        /// How many messages that left are known, and how many of them wait.
        async fn submissions(&self) -> (i64, i64) {
            let counted = self.store.read(DatabaseName::Queue, |connection| {
                connection.query_row(
                    "SELECT count(*), count(*) FILTER (WHERE closed_at IS NULL)
                     FROM outbound_messages",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            });
            counted.await.expect("read")
        }

        /// Waits until the store holds alerts that are as `expected` says.
        async fn wait_for(&self, expected: impl Fn(&[StoredAlert]) -> bool) {
            loop {
                let listing = tabellarius_alert::list(&self.store).await.expect("listed");
                if expected(&listing.alerts) {
                    return;
                }
                sleep(Duration::from_millis(1)).await;
            }
        }
    }

    fn lasts(alert: &StoredAlert) -> bool {
        alert.cleared_at_unix_ms.is_none()
    }

    const PATIENCE: Duration = Duration::from_secs(30);

    fn flow_alert() -> Alert {
        Alert::IntentLeftOpen {
            kind: IntentKind::TEST_GLOBAL_NOTES,
            id: "flow-1".to_owned(),
            reason: "the handler failed".to_owned(),
        }
    }

    fn list_alert(list: &str) -> Alert {
        Alert::UnusableBlocklistCode {
            list: list.to_owned(),
            code: Ipv4Addr::LOCALHOST,
            refusal: None,
        }
    }

    #[tokio::test]
    async fn an_intent_left_open_has_its_alert_until_it_completes() {
        let site = Site::open("follow").await;
        let id = site.start_flow().await;
        let alerts = site.alerts().await;
        // Of a kind an earlier build ran, and this one does not.
        alerts.raise(Alert::IntentLeftOpen {
            kind: IntentKind::TEST_QUEUE_NOTES,
            id: "flow-0".to_owned(),
            reason: "the handler failed".to_owned(),
        });
        alerts.raise(Alert::IntentsLeftOpen { unnamed: 1 });

        let follow = || async {
            let sweep = left_open();
            let followed = follow_intents(&site.store, &alerts, &scrubber(), &sweep, None).await;
            followed.expect("read");
        };
        follow().await;

        let kind = IntentKind::TEST_GLOBAL_NOTES;
        let open = || alerts.open(AlertKind::IntentOpen);
        assert_eq!(open(), [AlertKey::intent_open(kind, "flow-1")]);
        assert_eq!(
            alerts.open(AlertKind::IntentsOpen),
            [],
            "one open intent is one that is named"
        );
        site.store.run_intent(kind, &id).await.expect("completed");
        follow().await;
        assert_eq!(open(), []);
        follow().await;
        assert_eq!(open(), [], "it is not raised again");
    }

    #[tokio::test]
    async fn an_alert_about_an_intent_says_why_the_last_run_failed() {
        let site = Site::open("reason").await;
        site.start_flow().await;
        let alerts = site.alerts().await;
        let start = left_open();
        let last = left_open_for(IntentFailure::Completion(Box::new(StoreError::Closed)));
        let (first_reason, last_reason) = ("panicked", "marking it complete failed");
        let elsewhere = IntentSweep::default();
        let recording = alerts.record(Arc::clone(&site.store));
        let rounds = async {
            // A run may leave out an intent the start named.
            for (round, (latest, earlier, reason)) in [
                (&start, None, first_reason),
                (&last, Some(&start), last_reason),
                (&elsewhere, Some(&start), last_reason),
            ]
            .into_iter()
            .enumerate()
            {
                follow_intents(&site.store, &alerts, &scrubber(), latest, earlier)
                    .await
                    .expect("read");
                // What is stored next comes after what this round changed.
                let next = list_alert(&format!("round{round}.example"));
                alerts.raise(next.clone());
                site.wait_for(|alerts| alerts.iter().any(|alert| alert.text == next.to_string()))
                    .await;
                let listing = tabellarius_alert::list(&site.store).await.expect("listed");
                let about = |alert: &&StoredAlert| alert.kind == "intent-open";
                let texts: Vec<&str> = listing
                    .alerts
                    .iter()
                    .filter(about)
                    .map(|alert| alert.text.as_str())
                    .collect();
                assert_eq!(texts.len(), 1, "{texts:?}");
                assert!(texts[0].contains(reason), "{reason}: {texts:?}");
            }
        };
        tokio::select! {
            () = recording => unreachable!("it never ends"),
            done = tokio::time::timeout(PATIENCE, rounds) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn an_alert_about_an_intent_that_found_no_room_comes_back() {
        let site = Site::open("comes-back").await;
        site.start_flow().await;
        let alerts = site.alerts().await;
        for number in 0..ALERTS_OPEN_MAX {
            alerts.raise(list_alert(&format!("list{number}.example")));
        }
        let recording = alerts.record(Arc::clone(&site.store));
        let raised_again = async {
            let sweep = left_open();
            let scrubber = scrubber();
            let follow = || follow_intents(&site.store, &alerts, &scrubber, &sweep, None);
            follow().await.expect("read");
            site.wait_for(|alerts| alerts.len() == ALERTS_OPEN_MAX)
                .await;
            assert_eq!(alerts.open(AlertKind::IntentOpen), []);
            alerts.clear(&AlertKey::blocklist_code("list0.example"));
            follow().await.expect("read");
            site.wait_for(|alerts| alerts.iter().any(|alert| alert.kind == "intent-open"))
                .await;
        };
        tokio::select! {
            () = recording => unreachable!("it never ends"),
            done = tokio::time::timeout(PATIENCE, raised_again) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn a_round_follows_the_store_the_intents_and_what_is_old() {
        let site = Site::open("round").await;
        let alerts = site.alerts().await;
        alerts.raise(list_alert("ended.example"));
        alerts.clear(&AlertKey::blocklist_code("ended.example"));
        site.store.alert_past(0).expect("open");
        let elapsed = ALERT_RETENTION.max(INBOUND_RECORD_RETENTION) + Duration::from_millis(1);
        let old = site.closed_record(0).await;
        let now = i64::try_from(elapsed.as_millis()).expect("small");
        let recent = site.closed_record(now).await;
        site.expired_link().await;
        assert_eq!(site.links().await, 1);

        let recording = alerts.record(Arc::clone(&site.store));
        let rounds = async {
            site.wait_for(|alerts| alerts.iter().any(|alert| !lasts(alert)))
                .await;
            site.clock.elapse(elapsed);
            // An intent has a limited time to complete: this one starts now.
            site.start_flow().await;
            alerts.raise(flow_alert());
            run(
                Arc::clone(&site.store),
                Arc::clone(&alerts),
                tended_by_nobody(&site.clock),
                |_| None,
                scrubber(),
                Arc::clone(&site.clock) as _,
                Duration::from_millis(1),
            )
            .await;
        };
        // The first round completes the intent, so the next one clears its
        // alert.
        let done = async {
            site.wait_for(|alerts| {
                let of = |kind: &str| alerts.iter().find(|alert| alert.kind == kind);
                of("op-log-growth").is_some_and(lasts)
                    && of("intent-open").is_some_and(|alert| !lasts(alert))
                    && of("blocklist-code").is_none()
            })
            .await;
            let is_there = async |record| {
                let found = tabellarius_queue::record(&site.store, record).await;
                found.expect("read").is_some()
            };
            while is_there(old).await || site.links().await > 0 {
                sleep(Duration::from_millis(1)).await;
            }
            assert!(is_there(recent).await, "its time has not passed");
        };
        tokio::select! {
            () = recording => unreachable!("it never ends"),
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, done) => done.expect("in time"),
        }
    }

    /// The mark of the store is a month and more ahead of a clock that was set
    /// right: what the clock dates has its time all the same.
    #[tokio::test]
    async fn a_clock_that_was_set_right_has_nothing_deleted_before_its_time() {
        let site = Site::open("set-right").await;
        let alerts = site.alerts().await;
        let retention = i64::try_from(INBOUND_RECORD_RETENTION.as_millis()).expect("small");
        let right = 2 * retention;
        site.clock.set(right + 2 * retention);
        site.store.maintain(&*alerts).await.expect("ran");
        site.clock.set(right);
        let old = site.closed_record(right - retention - 1).await;
        let recent = site.closed_record(right).await;
        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            tended_by_nobody(&site.clock),
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let is_there = async |record| {
            let found = tabellarius_queue::record(&site.store, record).await;
            found.expect("read").is_some()
        };
        let pruned = async {
            while is_there(old).await {
                sleep(Duration::from_millis(1)).await;
            }
            assert!(is_there(recent).await, "its time has not passed");
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, pruned) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn outbound_mail_expires_and_its_history_goes_after_the_time_that_is_set() {
        use std::sync::atomic::Ordering::Relaxed;
        const KEPT: Duration = Duration::from_secs(60);
        let site = Site::open("outbound").await;
        site.waiting_submission(1_000).await;
        site.waiting_submission(i64::MAX).await;
        // Of a record that is gone.
        let gone = std::num::NonZeroU64::new(1_000).expect("not zero");
        let gone = DeliveryId::from_allocated(gone);
        let detail = AttemptDetail {
            mx: "mx.example.net".to_owned(),
            address: Some(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
            source: None,
            way: TlsWay::Offered,
            protection: Protection::Undecided,
            policy: AppliedPolicy::None,
            failure: None,
            policy_failure: None,
            answer: None,
        };
        let attempt = Attempt {
            delivery: gone,
            tried: 1,
            at_unix_ms: 0,
            detail,
        };
        let recorded = record_attempts(&site.store, vec![attempt]).await;
        recorded.expect("recorded");
        let alerts = site.alerts().await;
        let ended = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            Tended {
                history_retention: Box::new(|| KEPT),
                expired: Box::new({
                    let ended = Arc::clone(&ended);
                    move |count| {
                        ended.fetch_add(count, Relaxed);
                    }
                }),
                ..tended_by_nobody(&site.clock)
            },
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let until = async |expected| {
            while site.submissions().await != expected {
                sleep(Duration::from_millis(1)).await;
            }
        };
        let done = async {
            site.clock.elapse(Duration::from_secs(1));
            until((2, 1)).await;
            while ended.load(Relaxed) != 1 {
                sleep(Duration::from_millis(1)).await;
            }
            site.clock.elapse(KEPT * 2);
            until((1, 1)).await;
            let left = async || attempts(&site.store, gone).await.expect("read");
            while !left().await.is_empty() {
                // The journal has its turn by this clock.
                site.clock.elapse(JOURNAL_COMMIT_INTERVAL);
                sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, done) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn what_expired_on_a_suppression_list_goes_after_the_time_that_is_set() {
        const LASTS: Duration = Duration::from_secs(60);
        let site = Site::open("suppressions").await;
        let add = "INSERT INTO sending_suppressions
                       (identity, address, recipient, cause, delivery, at)
                   VALUES (1, 'old@example.net', 'old@example.net', 1, 1, 0),
                          (1, 'new@example.net', 'new@example.net', 1, 2, 60000)";
        let added = site.store.tamper(DatabaseName::Queue, add).await;
        added.expect("added");
        site.clock.elapse(LASTS);
        let alerts = site.alerts().await;
        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            Tended {
                suppression_retention: Box::new(|| LASTS),
                ..tended_by_nobody(&site.clock)
            },
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let left = async || -> Vec<String> {
            let read = site.store.read(DatabaseName::Queue, |connection| {
                let mut select = connection.prepare("SELECT address FROM sending_suppressions")?;
                let rows = select.query_map([], |row| row.get(0))?;
                rows.collect()
            });
            read.await.expect("read")
        };
        let pruned = async {
            while left().await.len() > 1 {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(left().await, ["new@example.net"]);
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, pruned) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn what_a_mail_server_is_remembered_by_goes_after_its_time() {
        use tabellarius_types::limits::TLS_FALLBACK_RETENTION;

        let site = Site::open("fallbacks").await;
        let tended = tended_by_nobody(&site.clock);
        let fallbacks = Arc::clone(&tended.fallbacks);
        for host in ["old.example.net", "new.example.net"] {
            let host = tabellarius_types::host::DomainName::parse(host).expect("a name");
            let now = site.clock.now_unix_ms();
            let kept = fallbacks.remember(&site.store, &host, TlsFallback::Classical, now);
            kept.await.expect("kept");
            site.clock.elapse(TLS_FALLBACK_RETENTION / 2);
            site.store.commit_due_journals().await.expect("committed");
        }
        let alerts = site.alerts().await;
        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            tended,
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let left = async || -> Vec<String> {
            let read = site.store.read(DatabaseName::Queue, |connection| {
                let mut select = connection.prepare("SELECT host FROM tls_fallbacks")?;
                let rows = select.query_map([], |row| row.get(0))?;
                rows.collect()
            });
            read.await.expect("read")
        };
        let pruned = async {
            while left().await.len() > 1 {
                // The journal has its turn by this clock.
                site.clock.elapse(JOURNAL_COMMIT_INTERVAL);
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(left().await, ["new.example.net"]);
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, pruned) => done.expect("in time"),
        }
    }

    /// The server stopped between the deletion of an identity and the removal
    /// of its list. The first round does it, whatever the interval.
    #[tokio::test]
    async fn the_suppression_list_that_a_deletion_left_goes_right_after_the_start() {
        let site = Site::open("suppressions-left").await;
        let add = "INSERT INTO sending_suppressions
                       (identity, address, recipient, cause, delivery, at)
                   VALUES (1, 'a@example.net', 'a@example.net', 1, 1, 0),
                          (2, 'a@example.net', 'a@example.net', 1, 2, 0)";
        let added = site.store.tamper(DatabaseName::Queue, add).await;
        added.expect("added");
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 0);
        batch.push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "for the deletion".to_owned(),
        }));
        let gone = OfIdentity {
            id: SendingIdentityId::from_allocated(std::num::NonZeroU64::MIN),
        };
        let id = IntentId::new("1").expect("an id");
        let started = site
            .store
            .start_owned::<RemoveSuppressionList>(id, &gone, batch);
        started.await.expect("started");

        let rounds = run(
            Arc::clone(&site.store),
            site.alerts().await,
            tended_by_nobody(&site.clock),
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            PATIENCE * 2,
        );
        let left = async || -> Vec<i64> {
            let read = site.store.read(DatabaseName::Queue, |connection| {
                let mut select = connection.prepare("SELECT identity FROM sending_suppressions")?;
                let rows = select.query_map([], |row| row.get(0))?;
                rows.collect()
            });
            read.await.expect("read")
        };
        let removed = async {
            while left().await.len() > 1 {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(left().await, [2]);
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, removed) => done.expect("in time"),
        }
    }

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(std::num::NonZeroU64::new(number).expect("not zero"))
    }

    #[test]
    fn a_pass_takes_one_account_at_a_time_and_begins_once_a_day() {
        let day = u64::try_from(CHANGE_PRUNE_INTERVAL.as_millis()).expect("small");
        let mut pass = DailyPass::default();
        let mut next = |now, accounts: &[u64]| {
            let after = |last: Option<AccountId>| {
                let mut accounts = accounts.iter().map(|&number| account(number));
                accounts.find(|&account| last.is_none_or(|last| account > last))
            };
            pass.next(Duration::from_millis(now), after)
        };
        assert_eq!(next(5, &[1, 3]), Some(account(1)));
        // One created meanwhile, and one that went.
        assert_eq!(next(6, &[2, 3]), Some(account(2)));
        assert_eq!(next(7, &[1, 2]), None);
        assert_eq!(next(8, &[1, 2, 3]), None, "the pass ended");
        assert_eq!(next(4 + day, &[1]), None);
        // One that lasts more than a day goes to its end.
        assert_eq!(next(5 + day, &[1, 3]), Some(account(1)));
        assert_eq!(next(5 + 3 * day, &[1, 3]), Some(account(3)));
        assert_eq!(next(6 + 3 * day, &[1, 3]), None);
        assert_eq!(next(7 + 3 * day, &[1, 3]), Some(account(1)));
    }

    #[test]
    fn an_account_that_fails_has_one_more_turn_at_the_end_of_the_pass() {
        let day = CHANGE_PRUNE_INTERVAL;
        let mut pass = DailyPass::default();
        let after = |last: Option<AccountId>| {
            let mut accounts = (1..=3).map(account);
            accounts.find(|&account| last.is_none_or(|last| account > last))
        };
        for begun in [Duration::ZERO, day] {
            let mut turns = Vec::new();
            while let Some(turn) = pass.next(begun, after) {
                turns.push(turn);
                assert!(turns.len() < 10, "it ends");
                if turn != account(2) {
                    pass.failed(turn);
                }
            }
            turns[3..].sort();
            assert_eq!(turns, [1, 2, 3, 1, 3].map(account));
            assert_eq!(
                pass.next(begun + day - Duration::from_millis(1), after),
                None
            );
        }
    }

    /// The first turn of the first account fails, and what made it fail is
    /// gone before the pass ends. The clock stands still, so it is no later
    /// pass that prunes it.
    #[tokio::test]
    async fn the_old_changes_of_every_account_are_pruned() {
        let site = Site::open("prune-changes").await;
        let alerts = site.alerts().await;
        let accounts = [account(1), account(2)];
        for account in accounts {
            create_test_account(&site.store, account)
                .await
                .expect("created");
            let create = MailboxOp::create_role_mailboxes(1);
            let rename = |mailbox| {
                let name = MailboxName::parse("Old mail").expect("a name");
                MailboxOp::rename_mailbox(mailbox, name)
            };
            let commit = async |op| {
                let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 0);
                batch.push::<MailboxFamily>(op);
                let committed = site
                    .store
                    .submit(DatabaseName::Account(account), batch)
                    .await;
                committed.expect("committed");
            };
            commit(create).await;
            let mailboxes = site.store.mailboxes(account).await.expect("read");
            let mut mailboxes = mailboxes.iter();
            let archive = mailboxes.find(|found| found.role == Some(MailboxRole::Archive));
            commit(rename(archive.expect("every account has it").id)).await;
        }
        site.clock
            .elapse(CHANGE_LOG_RETENTION + Duration::from_millis(1));
        let changes = async |account| -> i64 {
            let count = site
                .store
                .read(DatabaseName::Account(account), |connection| {
                    connection.query_row("SELECT count(*) FROM changelog", [], |row| row.get(0))
                });
            count.await.expect("read")
        };
        assert!(changes(account(1)).await > 0 && changes(account(2)).await > 0);
        let rename = async |from, to| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            let renamed = site.store.tamper(DatabaseName::Account(account(1)), sql);
            renamed.await.expect("renamed");
        };
        rename("vanished", "hidden").await;
        let is_mended = std::cell::Cell::new(false);

        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            tended_by_nobody(&site.clock),
            |last| match last {
                None => Some(account(1)),
                Some(last) if last == account(1) => Some(account(2)),
                // The second one again and again, until the first can do.
                Some(_) => (!is_mended.get()).then_some(account(2)),
            },
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let pruned = async {
            while changes(account(2)).await > 0 {
                sleep(Duration::from_millis(1)).await;
            }
            assert!(changes(account(1)).await > 0, "its turn came first");
            rename("hidden", "vanished").await;
            is_mended.set(true);
            while changes(account(1)).await > 0 {
                sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, pruned) => done.expect("in time"),
        }
    }

    #[tokio::test]
    async fn a_prune_that_fails_is_logged() {
        let site = Site::open("prune-fails").await;
        let alerts = site.alerts().await;
        site.clock.elapse(INBOUND_RECORD_RETENTION * 2);
        let broken = "DROP TABLE inbound_targets".to_owned();
        let broken = site.store.tamper(DatabaseName::Queue, broken).await;
        broken.expect("dropped");

        let captured = Captured::default();
        let output = captured.clone();
        let subscriber =
            crate::logging::subscriber(LogLevel::Info, scrubber(), false, move || output.clone());
        let _guard = tracing::subscriber::set_default(subscriber);
        let rounds = run(
            Arc::clone(&site.store),
            alerts,
            tended_by_nobody(&site.clock),
            |_| None,
            scrubber(),
            Arc::clone(&site.clock) as _,
            Duration::from_millis(1),
        );
        let logged = async {
            while !captured
                .text()
                .contains("the old inbound records cannot be pruned: ")
            {
                sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = rounds => unreachable!("the store stays open"),
            done = tokio::time::timeout(PATIENCE, logged) => done.expect("in time"),
        }
    }
}

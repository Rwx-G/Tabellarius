//! Who an identity may not write to any more: what puts a recipient on its list,
//! what becomes of mail for one that is there, and what stays in the history.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use tabellarius_audit::AuditFamily;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_identity::{
    Identities, IdentityFamily, LimitsAsked, NewIdentity, RemoveSuppressionList, SuppressionCause,
    SuppressionPeriod,
};
use tabellarius_store::{MailboxFamily, OpFamily};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    DELIVERY_HISTORY_RETENTION, OUTBOUND_CLAIM_LOST_PAUSE, OUTBOUND_MESSAGES_PER_PRUNE,
    POLICY_FAILURE_DOMAINS_TOLD, SUPPRESSED_RECORD_INTERVAL,
};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};

use super::outbound::{
    all, claim, delivery, due_after, external, history, kinds, millis, queue, try_queue,
};
use super::*;
use crate::{
    Answer, AnsweredCommand, AttemptResult, BounceRefused, BounceReport, DeliveryStatus,
    EnhancedCode, EventDetail, Outbound, OutboundMessage, PolicyFailures, Reply, Source,
    SuppressedBy, SuppressedRecipient, policy_failures, prune_history, record_suppressed,
    suppressed_op,
};

const DAY: u64 = 24 * 60 * 60;
const HOUR: i64 = 3_600_000;
const GONE: &str = "User01@example.net";

/// A server with one identity, that of the messages of [`queue`].
struct Shop {
    store: Arc<Store>,
    outbound: Outbound,
    identities: Arc<Identities>,
    clock: Arc<ManualClock>,
    /// How long an entry counts, in seconds.
    lasts: Arc<AtomicU64>,
    _site: Site,
}

fn identity(number: u64) -> Source {
    let number = NonZeroU64::new(number).expect("not zero");
    Source::Identity(SendingIdentityId::from_allocated(number))
}

fn key(address: &str) -> AddressKey {
    AddressKey::of(address).expect("an address")
}

impl Shop {
    async fn open(name: &str) -> Self {
        let site = Site::new(&format!("suppressed-{name}"));
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .family::<QueueFamily>()
            .family::<IdentityFamily>()
            .build()
            .expect("registry");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .owned_flow::<RemoveSuppressionList>()
            .build()
            .expect("handlers");
        let clock = Arc::new(ManualClock::new(AT));
        let store = Store::open_with_intents(
            site.0.join("data"),
            test_master_keys(&site.0.join("credentials")).expect("KEK"),
            Arc::new(registry),
            Arc::new(intents),
            Arc::clone(&clock) as _,
        );
        let store = Arc::new(store.await.expect("opened"));
        let domain = |name| DomainName::parse(name).expect("a name");
        let server = HostSet::new(domain("mail.example.com")).expect("short");
        let directory = Directory::load(server, Vec::new(), &store).await;
        let directory = directory.expect("loaded");
        let hosted = directory.create_domain(&store, system(), AT, domain("example.org"), None);
        hosted.await.expect("added");
        directory.finish().await;
        let identities = Arc::new(Identities::load(&store).await.expect("loaded"));
        let new = NewIdentity {
            name: SendingIdentityName::parse_typed("shop").expect("a name"),
            kind: SendingIdentityType::Transactional,
            senders: [AllowedSender::parse_typed("shop@example.org").expect("a sender")].into(),
            sources: [].into(),
            limits: LimitsAsked::default(),
        };
        let created = identities.create(&store, system(), AT, new).await;
        created.expect("created");
        let lasts = Arc::new(AtomicU64::new(180 * DAY));
        let asked = Arc::clone(&lasts);
        let lasts_now = move || Duration::from_secs(asked.load(Ordering::Relaxed));
        let outbound = Outbound::new(Arc::clone(&clock) as _)
            .with_suppressions(Arc::clone(&identities), Box::new(lasts_now));
        Self {
            store,
            outbound,
            identities,
            clock,
            lasts,
            _site: site,
        }
    }

    async fn suppression(&self, source: Source, address: &str) -> Option<SuppressedBy> {
        let address = key(address);
        let found = self.outbound.suppression(&self.store, source, &address);
        found.await.expect("read")
    }

    async fn is_suppressed(&self, address: &str) -> bool {
        self.suppression(identity(1), address).await.is_some()
    }

    /// Queues a message for `recipients` and has each refused as said, all in one
    /// transaction.
    async fn refuse(&self, recipients: &[(&str, AttemptResult)]) {
        let to = recipients.iter().map(|(address, _)| external(address));
        queue(&self.store, to.collect()).await;
        let claim = claim(&self.outbound, &self.store).await;
        let results = claim.recipients.iter().map(|claimed| {
            let address = &claimed.recipient.address;
            let found = recipients.iter().find(|(known, _)| known == address);
            (claimed.delivery, found.expect("one of them").1.clone())
        });
        let now = self.clock.now_unix_ms();
        let finished = self
            .outbound
            .finish(&self.store, &claim, now, results.collect());
        finished.await.expect("committed");
    }

    /// Records `report` of the delivery `number`.
    async fn report(&self, number: u64, report: BounceReport) -> Result<(), QueueError> {
        let now = self.clock.now_unix_ms();
        let recorded = self
            .outbound
            .record_bounce(&self.store, delivery(number), now, report);
        recorded.await
    }

    /// Has no entry added until [`Shop::mend_the_lists`].
    async fn break_the_lists(&self) {
        let table = IdentityFamily::TABLES
            .iter()
            .find(|table| table.database == tabellarius_store::DatabaseKind::Queue);
        let table = table.expect("the lists").name;
        let fails = format!(
            "CREATE TRIGGER fails BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'no'); END"
        );
        self.store.tamper(QUEUE, fails).await.expect("added");
    }

    async fn mend_the_lists(&self) {
        let works = "DROP TRIGGER fails";
        self.store.tamper(QUEUE, works).await.expect("dropped");
    }

    /// Takes `address` off the list, as an Administrator does.
    async fn remove(&self, address: &str) {
        let period = SuppressionPeriod {
            now_unix_ms: AT,
            lasts: Duration::from_secs(DAY),
        };
        let name = SendingIdentityName::parse_typed("shop").expect("a name");
        let (identities, key) = (&self.identities, key(address));
        let removed = identities.remove_suppression(&self.store, system(), AT, name, key, period);
        assert!(removed.await.expect("removed"));
    }

    /// Records a refusal of `address` without a message at `at`.
    async fn record(&self, source: Source, address: &str, at: i64) {
        let refused = vec![self.refused(address)];
        let recorded = record_suppressed(&self.store, source, at, refused);
        recorded.await.expect("recorded");
    }

    fn refused(&self, address: &str) -> SuppressedRecipient {
        SuppressedRecipient {
            address: address.to_owned(),
            by: by(),
        }
    }

    async fn policies(&self, since: i64, now: i64) -> BTreeMap<u64, PolicyFailures> {
        let found = policy_failures(&self.store, since, now).await;
        let found = found.expect("read").into_iter();
        found.map(|(id, it)| (id.allocated().get(), it)).collect()
    }
}

fn by() -> SuppressedBy {
    SuppressedBy {
        cause: SuppressionCause::InvalidAddress,
        failure: delivery(7),
        expires_at_unix_ms: Some(AT + HOUR),
    }
}

fn answer(command: AnsweredCommand, code: u16, enhanced: [u8; 3]) -> Answer {
    let [class, subject, detail] = enhanced;
    Answer::from(Reply {
        host: "mx.example.net".into(),
        command,
        code,
        enhanced: Some(EnhancedCode {
            class,
            subject: subject.into(),
            detail: detail.into(),
        }),
        text: "said so".to_owned(),
        remote_id: None,
    })
}

fn no_mailbox(command: AnsweredCommand) -> AttemptResult {
    AttemptResult::Refused(answer(command, 550, [5, 1, 1]))
}

fn for_policy() -> AttemptResult {
    AttemptResult::Refused(answer(AnsweredCommand::EndOfData, 550, [5, 7, 26]))
}

#[tokio::test]
async fn a_dead_address_is_on_the_list_of_its_identity_once_it_failed() {
    let shop = Shop::open("dead").await;
    assert!(!shop.is_suppressed(GONE).await);
    shop.refuse(&[(GONE, no_mailbox(AnsweredCommand::RcptTo))])
        .await;
    let by = shop.suppression(identity(1), "user01@EXAMPLE.net").await;
    let by = by.expect("suppressed");
    assert_eq!(by.cause, SuppressionCause::InvalidAddress);
    assert_eq!(by.failure, delivery(1));
    assert_eq!(
        by.expires_at_unix_ms,
        Some(AT + 180 * millis(Duration::from_secs(DAY)))
    );
    assert_eq!(shop.suppression(identity(2), GONE).await, None);
    assert!(!shop.is_suppressed("user02@example.net").await);
    // The setting of the moment counts.
    shop.clock.elapse(Duration::from_secs(2 * DAY));
    assert!(shop.is_suppressed(GONE).await);
    shop.lasts.store(DAY, Ordering::Relaxed);
    assert!(!shop.is_suppressed(GONE).await);
}

/// An answer to a message for several says of none that it is the one.
#[tokio::test]
async fn an_answer_to_a_message_counts_for_the_one_it_went_to() {
    let shop = Shop::open("alone").await;
    let (at_rcpt, at_end) = (AnsweredCommand::RcptTo, AnsweredCommand::EndOfData);
    let [a, b, c] = ["a@example.net", "b@example.net", "c@example.net"];
    shop.refuse(&[(a, no_mailbox(at_end)), (b, no_mailbox(at_end))])
        .await;
    assert!(!shop.is_suppressed(a).await && !shop.is_suppressed(b).await);
    shop.refuse(&[(a, no_mailbox(at_rcpt)), (b, no_mailbox(at_rcpt))])
        .await;
    assert!(shop.is_suppressed(a).await && shop.is_suppressed(b).await);
    // The other one never was in the message.
    let others = [
        ("d@example.net", no_mailbox(at_rcpt)),
        (c, no_mailbox(at_end)),
    ];
    shop.refuse(&others).await;
    assert!(shop.is_suppressed(c).await);
}

#[tokio::test]
async fn what_says_nothing_of_the_address_puts_nobody_on_the_list() {
    let shop = Shop::open("others").await;
    let at_rcpt = AnsweredCommand::RcptTo;
    let results = [
        for_policy(),
        AttemptResult::Refused(answer(at_rcpt, 552, [5, 2, 2])),
        AttemptResult::Refused(Answer::Own(crate::OwnCause::DomainAbsent)),
        AttemptResult::Deferred(answer(at_rcpt, 450, [5, 1, 1])),
        AttemptResult::Delivered(answer(at_rcpt, 250, [2, 1, 5])),
    ];
    for (number, result) in results.into_iter().enumerate() {
        let address = format!("user{number}@example.net");
        shop.refuse(&[(&address, result.clone())]).await;
        assert!(!shop.is_suppressed(&address).await, "{result:?}");
    }
}

/// Whatever ends the server between the two would leave one without the other.
#[tokio::test]
async fn a_failure_and_its_entry_are_stored_together_or_not_at_all() {
    let shop = Shop::open("together").await;
    queue(&shop.store, vec![external(GONE)]).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    let results = all(&claim, &no_mailbox(AnsweredCommand::RcptTo));
    shop.break_the_lists().await;
    let finished = shop
        .outbound
        .finish(&shop.store, &claim, AT, results.clone());
    finished.await.expect_err("the entry is refused");
    use DeliveryStatus::{BouncedSync, Queued, Submitted};
    assert_eq!(kinds(&shop.store, 1).await, [Submitted, Queued]);
    assert!(!shop.is_suppressed(GONE).await);

    shop.mend_the_lists().await;
    let finished = shop.outbound.finish(&shop.store, &claim, AT, results);
    finished.await.expect("committed");
    assert_eq!(
        kinds(&shop.store, 1).await,
        [Submitted, Queued, BouncedSync]
    );
    assert!(shop.is_suppressed(GONE).await);
}

#[tokio::test]
async fn mail_that_waits_ends_for_who_is_suppressed_by_now() {
    use DeliveryStatus::{Queued, Submitted, Suppressed};
    let shop = Shop::open("waits").await;
    let recipients = ["user01@example.net", "b@example.net"].map(external);
    queue(&shop.store, recipients.into()).await;
    let alone = queue(&shop.store, vec![external(GONE)]).await;
    let mut both = claim(&shop.outbound, &shop.store).await;
    let mut one = claim(&shop.outbound, &shop.store).await;
    assert_eq!(one.message, alone);
    let ended = shop.outbound.end_suppressed(&shop.store, &mut both).await;
    assert_eq!(ended.expect("read"), []);
    assert_eq!(both.recipients.len(), 2);

    shop.refuse(&[(GONE, no_mailbox(AnsweredCommand::RcptTo))])
        .await;
    let ended = shop.outbound.end_suppressed(&shop.store, &mut both).await;
    assert_eq!(ended.expect("committed"), [delivery(1)]);
    let left = both
        .recipients
        .iter()
        .map(|it| it.recipient.address.as_str());
    assert_eq!(left.collect::<Vec<_>>(), ["b@example.net"]);
    let results = all(&both, &super::outbound::delivered());
    let finished = shop.outbound.finish(&shop.store, &both, AT, results);
    finished.await.expect("the other one goes on");
    assert_eq!(kinds(&shop.store, 1).await, [Submitted, Queued, Suppressed]);
    let events = history(&shop.store, 1).await.events;
    let by = events[2].detail.suppressed_by.expect("the reason");
    assert_eq!(
        (by.cause, by.failure),
        (SuppressionCause::InvalidAddress, delivery(4))
    );

    let ended = shop.outbound.end_suppressed(&shop.store, &mut one).await;
    assert_eq!(ended.expect("committed"), [delivery(3)]);
    assert!(one.recipients.is_empty());
    drop((both, one));
    let all = BTreeSet::new();
    let none = shop.outbound.claim(&shop.store, i64::MAX, &all).await;
    assert!(none.expect("read").is_none(), "nothing waits");
    let due = due_after(&shop.outbound, &shop.store, AT).await;
    assert_eq!(due, None, "no claim is lost");
    assert_eq!(shop._site.files(), Vec::<String>::new());
}

/// Who gives the results again does not know whether they were stored.
#[tokio::test]
async fn results_given_again_put_back_no_entry_that_was_removed() {
    let shop = Shop::open("again").await;
    queue(&shop.store, vec![external(GONE)]).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    let finish = async || {
        let results = all(&claim, &no_mailbox(AnsweredCommand::RcptTo));
        let finished = shop.outbound.finish(&shop.store, &claim, AT, results);
        finished.await.expect("committed");
    };
    finish().await;
    assert!(shop.is_suppressed(GONE).await);
    shop.remove(GONE).await;
    finish().await;
    assert!(!shop.is_suppressed(GONE).await);
}

/// It may say that nobody may write to that one. It says nothing of the others.
#[tokio::test]
async fn an_entry_that_cannot_be_read_holds_back_its_recipient_alone() {
    use DeliveryStatus::{Delivered, Queued, Submitted, Suppressed};
    let shop = Shop::open("damaged").await;
    let dead = ["dead@example.net", GONE];
    shop.refuse(&dead.map(|it| (it, no_mailbox(AnsweredCommand::RcptTo))))
        .await;
    let change_cause = async |by: i16| {
        let sql = format!(
            "UPDATE sending_suppressions SET cause = cause + {by} WHERE address = '{}'",
            key(GONE).as_str()
        );
        let changed = shop.store.tamper(QUEUE, sql).await;
        changed.expect("changed");
    };
    change_cause(200).await;
    let to = [GONE, "a@example.net", dead[0]];
    queue(&shop.store, to.map(external).into()).await;
    let mut first = claim(&shop.outbound, &shop.store).await;
    let ended = shop.outbound.end_suppressed(&shop.store, &mut first).await;
    assert_eq!(ended.expect("the others go on"), [delivery(5)]);
    let results = all(&first, &super::outbound::delivered());
    assert_eq!(results.len(), 1);
    let finished = shop.outbound.finish(&shop.store, &first, AT, results);
    finished.await.expect("committed");
    drop(first);
    for (number, last) in [(3, Queued), (4, Delivered), (5, Suppressed)] {
        let kinds = kinds(&shop.store, number).await;
        assert_eq!(kinds.last(), Some(&last), "{number}: {kinds:?}");
        assert!(kinds.starts_with(&[Submitted, Queued]));
    }

    // It is looked at again, and alone there.
    shop.clock.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    let mut again = claim(&shop.outbound, &shop.store).await;
    let ended = shop.outbound.end_suppressed(&shop.store, &mut again).await;
    assert_eq!(ended.expect("read"), []);
    assert!(again.recipients.is_empty());
    drop(again);
    change_cause(-200).await;
    shop.clock.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    let mut again = claim(&shop.outbound, &shop.store).await;
    let ended = shop.outbound.end_suppressed(&shop.store, &mut again).await;
    assert_eq!(ended.expect("committed"), [delivery(3)]);
}

/// An application may name a dead address with each of its messages.
#[tokio::test]
async fn a_refusal_is_recorded_once_an_hour_whatever_the_messages() {
    let shop = Shop::open("with-each").await;
    let store = &shop.store;
    let submit = async |at: i64| {
        let message = OutboundMessage {
            submitted_at_unix_ms: at,
            ..super::outbound::leaving(b"x", vec![external("b@example.net")])
        };
        let refused = vec![shop.refused(GONE)];
        let queued = crate::submit(store, system(), message, |message, mut batch| {
            batch.push::<QueueFamily>(suppressed_op(Some(message), identity(1), at, refused));
            store.submit(QUEUE, batch)
        });
        queued.await.expect("queued");
    };
    submit(AT).await;
    submit(AT + HOUR - 1).await;
    shop.record(identity(1), GONE, AT + HOUR - 1).await;
    assert_eq!(count(store, "delivery_records").await, 2 + 1);
    submit(AT + HOUR).await;
    assert_eq!(count(store, "delivery_records").await, 3 + 2);
}

#[tokio::test]
async fn a_refusal_is_recorded_with_the_message_the_others_had() {
    let shop = Shop::open("with").await;
    let message = super::outbound::leaving(b"x", vec![external("b@example.net")]);
    let refused = vec![shop.refused(GONE), shop.refused("c@example.net")];
    let store = &shop.store;
    let queued = crate::submit(store, system(), message, |message, mut batch| {
        batch.push::<QueueFamily>(suppressed_op(Some(message), identity(1), AT, refused));
        store.submit(QUEUE, batch)
    });
    let (id, _) = queued.await.expect("queued");
    for (number, address) in [(2, GONE), (3, "c@example.net")] {
        let record = history(store, number).await;
        assert_eq!((record.message, &*record.recipient), (Some(id), address));
        assert_eq!(kinds(store, number).await, [DeliveryStatus::Suppressed]);
        assert_eq!(record.events[0].detail.suppressed_by, Some(by()));
    }
    // It was not queued for them, and they go with it.
    let claim = claim(&shop.outbound, store).await;
    assert_eq!(claim.recipients.len(), 1);
    let results = all(&claim, &super::outbound::delivered());
    let finished = shop.outbound.finish(store, &claim, AT + HOUR, results);
    finished.await.expect("committed");
    // One without a message goes by itself.
    shop.record(identity(1), "d@example.net", AT).await;
    let retention = DELIVERY_HISTORY_RETENTION;
    let pruned = prune_history(store, AT + millis(retention) + 1, retention);
    pruned.await.expect("pruned");
    assert_eq!(count(store, "delivery_records").await, 3);
    assert_eq!(count(store, "delivery_events").await, 3 + 2);
    let pruned = prune_history(store, AT + HOUR + millis(retention) + 1, retention);
    pruned.await.expect("pruned");
    assert_eq!(count(store, "delivery_records").await, 0);
}

#[tokio::test]
async fn without_a_message_a_refusal_is_recorded_once_an_hour() {
    let shop = Shop::open("without").await;
    let store = &shop.store;
    shop.record(identity(1), GONE, AT).await;
    let commits = count(store, "oplog").await;
    for (address, at) in [
        (GONE, AT),
        ("user01@example.net", AT + HOUR - 1),
        // The clock went back.
        (GONE, AT - HOUR),
    ] {
        shop.record(identity(1), address, at).await;
    }
    assert_eq!(count(store, "oplog").await, commits, "nothing is written");
    assert_eq!(millis(SUPPRESSED_RECORD_INTERVAL), HOUR);

    // One of several is new.
    let refused = vec![shop.refused(GONE), shop.refused("b@example.net")];
    let recorded = record_suppressed(store, identity(1), AT + 1, refused);
    recorded.await.expect("recorded");
    assert_eq!(count(store, "delivery_records").await, 2);
    shop.record(identity(2), GONE, AT).await;
    shop.record(identity(1), GONE, AT + HOUR).await;
    assert_eq!(count(store, "delivery_records").await, 4);
    let record = history(store, 1).await;
    assert_eq!((record.message, &*record.recipient), (None, GONE));
    assert_eq!(record.status, DeliveryStatus::Suppressed);

    // A record of mail that was taken is none of these.
    try_queue(
        store,
        super::outbound::leaving(b"x", vec![external("d@example.net")]),
    )
    .await
    .expect("queued");
    shop.record(identity(1), "d@example.net", AT).await;
    assert_eq!(count(store, "delivery_records").await, 6);
}

/// Two transactions may end at once, and both look before either writes.
#[tokio::test]
async fn two_refusals_at_once_are_one_record() {
    let shop = Shop::open("at-once").await;
    let one = || record_suppressed(&shop.store, identity(1), AT, vec![shop.refused(GONE)]);
    for recorded in <[_; 2]>::from(tokio::join!(one(), one())) {
        recorded.expect("recorded");
    }
    assert_eq!(count(&shop.store, "delivery_records").await, 1);
}

#[tokio::test]
async fn a_record_without_a_message_goes_by_its_own_time() {
    let shop = Shop::open("prune").await;
    let store = &shop.store;
    let many = OUTBOUND_MESSAGES_PER_PRUNE + 1;
    for number in 0..many {
        let address = format!("user{number}@example.net");
        shop.record(identity(1), &address, AT).await;
    }
    shop.record(identity(1), "kept@example.net", AT + 1).await;
    let open = queue(store, vec![external("open@example.net")]).await;
    let retention = DELIVERY_HISTORY_RETENTION;
    let past = AT + millis(retention);
    prune_history(store, past, retention).await.expect("pruned");
    let all = i64::try_from(many + 2).expect("small");
    assert_eq!(count(store, "delivery_records").await, all);
    prune_history(store, past + 1, retention)
        .await
        .expect("pruned");
    assert_eq!(count(store, "delivery_records").await, 2);
    assert_eq!(count(store, "delivery_events").await, 3);
    let open_record = history(store, u64::try_from(all).expect("small")).await;
    assert_eq!(open_record.message, Some(open));
}

/// What a report of a receiver says of `status`, and of another address than the
/// one written to or not.
fn report([class, subject, detail]: [u8; 3], is_another_address: bool) -> BounceReport {
    BounceReport {
        remote_host: Some("mx.example.net".to_owned()),
        status: Some(EnhancedCode {
            class,
            subject: subject.into(),
            detail: detail.into(),
        }),
        text: (!is_another_address).then(|| "said so".to_owned()),
        is_another_address,
        ..BounceReport::default()
    }
}

/// The detail of an event is of one of three kinds, each with its version.
#[test]
fn the_detail_of_an_event_is_read_as_it_was_written() {
    let attempt = EventDetail {
        number: Some(3),
        answer: Some(answer(AnsweredCommand::RcptTo, 450, [4, 2, 1])),
        next_attempt_at_unix_ms: Some(AT),
        ..EventDetail::default()
    };
    let bounce = EventDetail {
        report: Some(Box::new(report([5, 1, 1], false))),
        ..EventDetail::default()
    };
    let suppressed = EventDetail {
        suppressed_by: Some(by()),
        ..EventDetail::default()
    };
    for (version, detail) in (1..).zip([attempt, bounce, suppressed]) {
        let row = detail.to_row().expect("encoded");
        assert_eq!(row[0], version);
        assert_eq!(EventDetail::from_row(&row).expect("read"), detail);
    }
    assert!(EventDetail::from_row(&[9, 0]).is_err());
}

#[tokio::test]
async fn a_report_counts_as_an_answer_does() {
    let shop = Shop::open("reported").await;
    let (invalid, policy) = ([5, 1, 1], [5, 7, 26]);
    let cases = [
        (invalid, false, true),
        (invalid, true, false),
        ([5, 2, 2], false, false),
        ([4, 1, 1], false, false),
        (policy, false, false),
    ];
    for (number, (status, is_another_address, is_suppressed)) in (1..).zip(cases) {
        let address = format!("User{number}@example.net");
        let taken = AttemptResult::Delivered(answer(AnsweredCommand::EndOfData, 250, [2, 0, 0]));
        shop.refuse(&[(&address, taken)]).await;
        assert!(!shop.is_suppressed(&address).await);
        let told = report(status, is_another_address);
        shop.report(number, told).await.expect("recorded");
        assert_eq!(
            shop.is_suppressed(&address).await,
            is_suppressed,
            "{status:?}"
        );
    }
    let by = shop.suppression(identity(1), "user1@example.net").await;
    assert_eq!(by.expect("suppressed").failure, delivery(1));
    let found = shop.policies(AT, i64::MAX).await;
    let expected = PolicyFailures {
        recipients: 1,
        last_code: "5.7.26".to_owned(),
        domains: vec!["example.net".to_owned()],
    };
    assert_eq!(found, BTreeMap::from([(1, expected)]));
}

#[tokio::test]
async fn a_bounce_and_its_entry_are_stored_together_and_once() {
    let shop = Shop::open("bounce-together").await;
    let taken = AttemptResult::Delivered(answer(AnsweredCommand::EndOfData, 250, [2, 0, 0]));
    shop.refuse(&[(GONE, taken)]).await;
    shop.break_the_lists().await;
    let told = report([5, 1, 1], false);
    let refused = shop.report(1, told.clone()).await;
    refused.expect_err("the entry is refused");
    let status = async || history(&shop.store, 1).await.status;
    assert_eq!(status().await, DeliveryStatus::Delivered);
    shop.mend_the_lists().await;
    shop.report(1, told.clone()).await.expect("recorded");
    assert_eq!(status().await, DeliveryStatus::BouncedAsync);
    assert!(shop.is_suppressed(GONE).await);

    // The same report again, once an Administrator removed the entry.
    shop.remove(GONE).await;
    let again = shop.report(1, told).await;
    assert!(
        matches!(
            again,
            Err(QueueError::BounceRefused(BounceRefused::FailedAlready))
        ),
        "{again:?}"
    );
    assert!(!shop.is_suppressed(GONE).await);
}

#[tokio::test]
async fn what_policies_refused_is_told_of_each_identity_and_of_the_time_asked_alone() {
    let shop = Shop::open("policy").await;
    assert_eq!(shop.policies(0, i64::MAX).await, BTreeMap::new());
    let domains = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "a.example",
    ];
    for (number, domain) in domains.iter().enumerate() {
        let address = format!("user{number}@{domain}");
        shop.refuse(&[(&address, for_policy())]).await;
        shop.clock.elapse(Duration::from_secs(1));
    }
    // None of these is for a policy.
    shop.refuse(&[(GONE, no_mailbox(AnsweredCommand::RcptTo))])
        .await;
    shop.record(identity(1), GONE, AT).await;
    let last = AT + 4_000;
    let all = shop.policies(AT, last).await;
    let expected = PolicyFailures {
        recipients: 5,
        last_code: "5.7.26".to_owned(),
        domains: ["a.example", "d.example", "c.example"]
            .map(str::to_owned)
            .into(),
    };
    assert_eq!(expected.domains.len(), POLICY_FAILURE_DOMAINS_TOLD);
    assert_eq!(all, BTreeMap::from([(1, expected)]));
    for (since, now, recipients) in [(AT + 1, last, 4), (AT, last - 1, 4), (last, last, 1)] {
        let found = shop.policies(since, now).await;
        assert_eq!(found[&1].recipients, recipients, "{since} to {now}");
    }
    assert_eq!(shop.policies(last + 1, i64::MAX).await.len(), 0);
}

/// The last answer of a message whose time was over says why, 4.7 included.
#[tokio::test]
async fn a_message_that_expired_for_a_policy_counts_as_one() {
    let shop = Shop::open("expired").await;
    super::outbound::record_time(&shop.store).await;
    queue(&shop.store, vec![external("a@example.net"), external(GONE)]).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    let over = super::outbound::EXPIRES + 1;
    shop.clock
        .elapse(Duration::from_millis((over - AT).unsigned_abs()));
    super::outbound::record_time(&shop.store).await;
    let deferred = [[4, 7, 1], [4, 1, 1]]
        .map(|enhanced| AttemptResult::Deferred(answer(AnsweredCommand::RcptTo, 450, enhanced)));
    let deliveries = claim.recipients.iter().map(|recipient| recipient.delivery);
    let results = deliveries.zip(deferred).collect();
    let finished = shop
        .outbound
        .finish(&shop.store, &claim, over, results)
        .await;
    assert!(finished.expect("committed"), "expired");
    assert!(!shop.is_suppressed(GONE).await);
    let found = shop.policies(AT, i64::MAX).await;
    assert_eq!(found[&1].recipients, 1);
    assert_eq!(found[&1].last_code, "4.7.1");
}

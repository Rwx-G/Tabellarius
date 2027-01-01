//! Who an identity may not write to any more: what puts a recipient on its list,
//! what becomes of mail for one that is there, and what stays in the history.

use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tabellarius_audit::AuditFamily;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_identity::{
    Identities, IdentityFamily, LimitsAsked, NewIdentity, RemoveSuppressionList, SuppressionCause,
    SuppressionPeriod, UnsubscribeKeys,
};
use tabellarius_store::{MailboxFamily, OpFamily};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{DeliveryId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{
    DELIVERY_HISTORY_RETENTION, OUTBOUND_CLAIM_LOST_PAUSE, OUTBOUND_MESSAGES_PER_PRUNE,
    POLICY_FAILURE_DOMAINS_TOLD, SUPPRESSED_RECORD_INTERVAL, UNSUBSCRIBE_ENDS_MAX,
};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, Unsubscriber};

use super::outbound::{
    all, claim, delivery, due_after, external, history, kinds, millis, queue, try_queue,
};
use super::*;
use crate::{
    Answer, AnsweredCommand, AttemptResult, BounceRefused, BounceReport, Claim, DeliveryStatus,
    EnhancedCode, EventDetail, LookedUp, Outbound, OutboundMessage, PolicyFailures, Reply, Source,
    SuppressedBy, SuppressedRecipient, UnsubscribeWay, Unsubscribes, policy_failures,
    prune_history, record_suppressed, suppressed_op,
};

const DAY: u64 = 24 * 60 * 60;
const HOUR: i64 = 3_600_000;
const GONE: &str = "User01@example.net";

/// A server with one identity, that of the messages of [`queue`].
struct Shop {
    store: Arc<Store>,
    outbound: Arc<Outbound>,
    identities: Arc<Identities>,
    clock: Arc<ManualClock>,
    /// How long an entry counts, in seconds.
    lasts: Arc<AtomicU64>,
    /// How many copies the unsubscribes said they ended, commit by commit.
    ended: Arc<Mutex<Vec<usize>>>,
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
            outbound: Arc::new(outbound),
            identities,
            clock,
            lasts,
            ended: Arc::default(),
            _site: site,
        }
    }

    async fn suppression(&self, source: Source, address: &str) -> Option<SuppressedBy> {
        let address = key(address);
        let found = self
            .outbound
            .suppression(&self.store, source, &address, false);
        found.await.expect("read")
    }

    /// Ends those of `claim` a list has, as the worker does before an attempt.
    async fn end_suppressed(&self, claim: &mut Claim) -> Result<Vec<DeliveryId>, QueueError> {
        let looked = self
            .outbound
            .look_up(&self.store, claim, |_| true, false)
            .await?;
        let is_out = |delivery: &DeliveryId| looked.is_out(*delivery);
        claim
            .recipients
            .retain(|claimed| !is_out(&claimed.delivery));
        Ok(looked.ended)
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

    /// Queues List mail for `recipients`: each is known from then on.
    async fn queue_list(&self, recipients: &[&str]) {
        let to = recipients.iter().map(|address| external(address));
        let mut message = super::outbound::leaving(b"x", to.collect());
        message.kind = SendingIdentityType::List;
        try_queue(&self.store, message).await.expect("queued");
    }

    /// Whoever `address`, a recipient of List mail, is by the message of the delivery
    /// `number`.
    async fn known(&self, address: &str, number: u64) -> Unsubscriber {
        let to = key(address).as_str().to_owned();
        let known = self.store.read(QUEUE, move |connection| {
            let sql = "SELECT id FROM sending_recipients WHERE address = ?1";
            connection.query_row(sql, [to], |row| row.get::<_, i64>(0))
        });
        let recipient = known.await.expect("known").unsigned_abs();
        let recipient = NonZeroU64::new(recipient).expect("not zero");
        Unsubscriber {
            recipient: SendingRecipientId::from_allocated(recipient),
            delivery: delivery(number),
        }
    }

    async fn unsubscribes(&self) -> Arc<Unsubscribes> {
        let keys = UnsubscribeKeys::load(&self.store, AT).await;
        let keys = Arc::new(keys.expect("loaded"));
        let ended = Arc::clone(&self.ended);
        let count = move |more| ended.lock().unwrap().push(more);
        let (identities, outbound) = (Arc::clone(&self.identities), Arc::clone(&self.outbound));
        let unsubscribes = Unsubscribes::new(identities, keys, outbound);
        Arc::new(unsubscribes.with_ended(Box::new(count)))
    }

    /// Has `address` unsubscribe by that message.
    async fn unsubscribe(&self, address: &str, number: u64) -> UnsubscribeOutcome {
        let of = self.known(address, number).await;
        let unsubscribes = self.unsubscribes().await;
        let way = UnsubscribeWay::Link;
        let outcome = unsubscribes.unsubscribe(&self.store, of, way, AT, |_| ());
        outcome.await
    }

    fn ended(&self) -> Vec<usize> {
        std::mem::take(&mut *self.ended.lock().unwrap())
    }

    async fn waiting(&self) -> i64 {
        count(&self.store, "outbound_recipients").await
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
    let ended = shop.end_suppressed(&mut both).await;
    assert_eq!(ended.expect("read"), []);
    assert_eq!(both.recipients.len(), 2);

    shop.refuse(&[(GONE, no_mailbox(AnsweredCommand::RcptTo))])
        .await;
    let ended = shop.end_suppressed(&mut both).await;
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

    let ended = shop.end_suppressed(&mut one).await;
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
    let ended = shop.end_suppressed(&mut first).await;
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
    let ended = shop.end_suppressed(&mut again).await;
    assert_eq!(ended.expect("read"), []);
    assert!(again.recipients.is_empty());
    drop(again);
    change_cause(-200).await;
    shop.clock.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    let mut again = claim(&shop.outbound, &shop.store).await;
    let ended = shop.end_suppressed(&mut again).await;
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

/// The detail of an event is of one kind alone, each with its version.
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
    let unsubscribed = EventDetail {
        unsubscribed_by: Some(UnsubscribeWay::Mail),
        ..EventDetail::default()
    };
    for (version, detail) in (1..).zip([attempt, bounce, suppressed, unsubscribed]) {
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

/// Whoever asks for no more mail after a refusal does not undo it.
#[tokio::test]
async fn an_unsubscribe_hides_no_refusal_for_a_policy() {
    let shop = Shop::open("policy-unsubscribed").await;
    let recipients = ["a@example.net", "b@example.net"];
    shop.queue_list(&recipients).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    let taken = AttemptResult::Delivered(answer(AnsweredCommand::EndOfData, 250, [2, 0, 0]));
    let results = vec![(delivery(1), for_policy()), (delivery(2), taken)];
    let finished = shop.outbound.finish(&shop.store, &claim, AT, results);
    finished.await.expect("committed");
    let told = shop.report(2, report([5, 7, 26], false)).await;
    told.expect("recorded");
    let before = shop.policies(AT, AT).await;
    assert_eq!(before[&1].recipients, 2);
    for (number, address) in (1..).zip(recipients) {
        let outcome = shop.unsubscribe(address, number).await;
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
        let events = history(&shop.store, number).await.events;
        let last = events.last().expect("one");
        assert_eq!(last.kind, DeliveryStatus::Unsubscribed);
    }
    assert_eq!(shop.policies(AT, AT).await, before);
}

#[tokio::test]
async fn mail_that_waits_ends_for_who_unsubscribed_meanwhile() {
    use DeliveryStatus::{Queued, Submitted, Suppressed, Unsubscribed};
    let shop = Shop::open("unsubscribed").await;
    shop.queue_list(&[GONE, "b@example.net"]).await;
    let mut waits = claim(&shop.outbound, &shop.store).await;
    let outcome = shop.unsubscribe(GONE, 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    let record = history(&shop.store, 1).await;
    assert_eq!(record.status, Suppressed, "before anybody looks");
    assert_eq!(shop.ended(), [], "the claim may have sent it");
    // Whoever has the copy in hand finds them on the list, and adds nothing.
    let looked = shop.outbound.look_up(&shop.store, &waits, |_| true, false);
    let expected = LookedUp {
        ended: Vec::new(),
        had_ended: vec![delivery(1)],
        unread: Vec::new(),
    };
    assert_eq!(looked.await.expect("read"), expected);
    let ended = shop.end_suppressed(&mut waits).await;
    assert_eq!(ended.expect("read"), []);
    assert_eq!(waits.recipients.len(), 1, "the other one goes on");
    let record = history(&shop.store, 1).await;
    assert_eq!(record.status, Suppressed);
    let by = record.events.last().and_then(|it| it.detail.suppressed_by);
    let expected = SuppressedBy {
        cause: SuppressionCause::Unsubscribed,
        failure: delivery(1),
        expires_at_unix_ms: None,
    };
    assert_eq!(by, Some(expected));
    assert_eq!(
        kinds(&shop.store, 1).await,
        [Submitted, Queued, Unsubscribed, Suppressed]
    );
    // However long ago.
    shop.clock.elapse(Duration::from_secs(1_000 * DAY));
    assert!(shop.is_suppressed(GONE).await);
}

/// The list goes with its identity, and a copy may wait for days.
#[tokio::test]
async fn an_unsubscribe_ends_every_copy_of_the_identity_that_waits() {
    use DeliveryStatus::{Queued, Suppressed};
    let shop = Shop::open("unsubscribed-all").await;
    let (store, outbound) = (&shop.store, &shop.outbound);
    // One had its first attempt, and one is of another identity.
    shop.queue_list(&[GONE]).await;
    let tried = claim(outbound, store).await;
    let results = all(&tried, &super::outbound::deferred());
    let finished = outbound.finish(store, &tried, AT, results).await;
    finished.expect("committed");
    drop(tried);
    shop.queue_list(&["b@example.net", "USER01@example.net"])
        .await;
    let mut of_others = super::outbound::leaving(b"x", vec![external(GONE)]);
    of_others.source = identity(2);
    try_queue(store, of_others).await.expect("queued");

    let outcome = shop.unsubscribe(GONE, 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    assert_eq!(shop.ended(), [2]);
    for (number, status) in [(1, Suppressed), (2, Queued), (3, Suppressed), (4, Queued)] {
        let record = history(store, number).await;
        assert_eq!(record.status, status, "{number}");
        let by = record.events.last().and_then(|it| it.detail.suppressed_by);
        let failure = by.map(|by| (by.cause, by.failure));
        let expected = (SuppressionCause::Unsubscribed, delivery(1));
        assert_eq!(failure, (status == Suppressed).then_some(expected));
    }
    // The body of the first one had nobody left.
    assert_eq!(shop._site.files().len(), 2);

    let gone = "DELETE FROM sending_suppressions";
    store.tamper(QUEUE, gone).await.expect("changed");
    assert!(!shop.is_suppressed(GONE).await, "the list is gone");
    let skip = BTreeSet::new();
    let mut left = Vec::new();
    while let Some(claim) = outbound.claim(store, i64::MAX, &skip).await.expect("read") {
        left.extend(claim.recipients.iter().map(|one| one.delivery));
        let results = all(&claim, &super::outbound::delivered());
        let finished = outbound.finish(store, &claim, AT, results).await;
        finished.expect("committed");
    }
    left.sort_unstable();
    assert_eq!(left, [delivery(2), delivery(4)]);
}

/// Queues List mail for [`GONE`], as the delivery 1, and `more` copies, each later
/// than the one before.
async fn queue_many(shop: &Shop, more: usize) {
    shop.queue_list(&[GONE]).await;
    let more = format!(
        "WITH RECURSIVE n (i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM n
                                  WHERE i <= {more})
         INSERT INTO delivery_records
         SELECT i, message, origin, submitter, recipient, recipient_key, submitted_at + i,
                status, status_at FROM delivery_records, n;
         INSERT INTO outbound_recipients
         SELECT delivery_records.id, 1, domain, next_attempt_at, tries, parameters
         FROM outbound_recipients, delivery_records WHERE delivery_records.id > 1"
    );
    shop.store.tamper(QUEUE, more).await.expect("added");
}

/// Somebody may have thousands of them, and the list goes with the identity.
#[tokio::test]
async fn an_unsubscribe_ends_every_copy_in_commits_of_so_many() {
    let shop = Shop::open("unsubscribed-many").await;
    queue_many(&shop, 2 * UNSUBSCRIBE_ENDS_MAX).await;
    let outcome = shop.unsubscribe(GONE, 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    let most = UNSUBSCRIBE_ENDS_MAX;
    assert_eq!(shop.ended(), [most, most, 1]);
    assert_eq!(shop.waiting().await, 0);
    let record = history(&shop.store, 1).await;
    assert_eq!(record.status, DeliveryStatus::Suppressed);
    assert_eq!(shop._site.files().len(), 0);

    // What a stop left is ended by the next time they ask.
    shop.queue_list(&[GONE]).await;
    let outcome = shop.unsubscribe(GONE, 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Again);
    assert_eq!(shop.ended(), [1]);
    assert_eq!(shop.waiting().await, 0);
}

/// They are on the list by then, and the look before the next attempt ends it.
#[tokio::test]
async fn a_copy_that_cannot_be_ended_now_leaves_the_unsubscribe_as_it_is() {
    let shop = Shop::open("unsubscribed-left").await;
    queue_many(&shop, UNSUBSCRIBE_ENDS_MAX).await;
    let fails = "CREATE TRIGGER fails BEFORE DELETE ON outbound_recipients WHEN OLD.delivery = 1
                 BEGIN SELECT RAISE(ABORT, 'no'); END";
    shop.store.tamper(QUEUE, fails).await.expect("added");
    let outcome = shop.unsubscribe(GONE, 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    assert_eq!(shop.ended(), [UNSUBSCRIBE_ENDS_MAX], "the latest first");
    shop.mend_the_lists().await;
    let mut left = claim(&shop.outbound, &shop.store).await;
    assert_eq!(left.recipients.len(), 1);
    let ended = shop.end_suppressed(&mut left).await;
    assert_eq!(ended.expect("committed"), [delivery(1)]);
}

/// A copy of the same message that its claim does not have waits like any other.
#[tokio::test]
async fn a_copy_that_was_put_off_is_told_of_while_the_claim_has_another() {
    let shop = Shop::open("unsubscribed-put-off").await;
    shop.queue_list(&[GONE, "b@example.net"]).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    let results = vec![(delivery(1), super::outbound::deferred())];
    let finished = shop.outbound.finish(&shop.store, &claim, AT, results);
    finished.await.expect("committed");
    for (address, number, ended) in [(GONE, 1, vec![1]), ("b@example.net", 2, vec![])] {
        let outcome = shop.unsubscribe(address, number).await;
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
        assert_eq!(shop.ended(), ended, "{address}");
    }
    assert_eq!(shop.waiting().await, 0);
}

/// Otherwise a copy that was told not to be sent could be.
#[tokio::test]
async fn nobody_claims_a_copy_while_an_unsubscribe_ends_it() {
    let shop = Shop::open("unsubscribed-claim").await;
    shop.queue_list(&[GONE]).await;
    let of = shop.known(GONE, 1).await;
    let unsubscribes = shop.unsubscribes().await;
    let (store, outbound) = (&shop.store, &shop.outbound);
    store.arm_pause(PausePoint::WriterCommit).expect("open");
    let way = UnsubscribeWay::Link;
    let unsubscribing = unsubscribes.unsubscribe(store, of, way, AT, |_| ());
    let skip = BTreeSet::new();
    let claiming = async {
        wait_paused(store, PausePoint::WriterCommit).await;
        let mut claiming = pin!(outbound.claim(store, AT, &skip));
        let early = tokio::time::timeout(Duration::from_millis(50), claiming.as_mut()).await;
        store.release_pause(PausePoint::WriterCommit).expect("open");
        assert!(early.is_err(), "{early:?}");
        claiming.await.expect("read")
    };
    let (outcome, claimed) = tokio::join!(unsubscribing, claiming);
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    assert!(claimed.is_none(), "{claimed:?}");
    assert_eq!(shop.ended(), [1]);
}

/// A client may close its connection while the commit waits for the disk.
#[tokio::test]
async fn an_unsubscribe_goes_to_its_end_when_nobody_waits_for_it_any_more() {
    let shop = Shop::open("unsubscribed-gone").await;
    shop.queue_list(&[GONE]).await;
    let of = shop.known(GONE, 1).await;
    let unsubscribes = shop.unsubscribes().await;
    let store = &shop.store;
    store.arm_pause(PausePoint::WriterCommit).expect("open");
    let heard = Arc::new(Mutex::new(Vec::new()));
    let hears = Arc::clone(&heard);
    let over = move |outcome| hears.lock().unwrap().push(outcome);
    {
        let way = UnsubscribeWay::Link;
        let mut asked = pin!(unsubscribes.unsubscribe(store, of, way, AT, over));
        tokio::select! {
            early = asked.as_mut() => panic!("nothing is committed: {early:?}"),
            () = wait_paused(store, PausePoint::WriterCommit) => {}
        }
    }
    assert_eq!(*heard.lock().unwrap(), []);
    store.release_pause(PausePoint::WriterCommit).expect("open");
    unsubscribes.finish().await;
    assert_eq!(*heard.lock().unwrap(), [UnsubscribeOutcome::Unsubscribed]);
    assert_eq!(shop.ended(), [1]);
    assert_eq!(shop._site.files().len(), 0);
}

/// The ids of a database that was put back are given again.
#[tokio::test]
async fn an_unsubscribe_says_nothing_in_the_record_of_somebody_else() {
    let shop = Shop::open("unsubscribed-other").await;
    shop.queue_list(&[GONE, "b@example.net"]).await;
    let before = history(&shop.store, 2).await;
    let outcome = shop.unsubscribe(GONE, 2).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    assert!(shop.is_suppressed(GONE).await);
    assert_eq!(history(&shop.store, 2).await, before);
}

/// Another server said that an address is none; what a person asked for is so
/// wherever their mail is.
#[tokio::test]
async fn in_a_domain_that_is_hosted_here_an_unsubscribe_alone_counts() {
    let shop = Shop::open("hosted").await;
    let dead = "dead@example.net";
    shop.refuse(&[(dead, no_mailbox(AnsweredCommand::RcptTo))])
        .await;
    shop.queue_list(&[GONE]).await;
    assert_eq!(
        shop.unsubscribe(GONE, 2).await,
        UnsubscribeOutcome::Unsubscribed
    );
    queue(&shop.store, vec![external(dead), external(GONE)]).await;
    let claim = claim(&shop.outbound, &shop.store).await;
    for (is_hosted, expected) in [(true, vec![false, true]), (false, vec![true, true])] {
        let found = [dead, GONE].map(|address| {
            let (source, key) = (identity(1), key(address));
            let (outbound, store) = (&shop.outbound, &shop.store);
            async move {
                let found = outbound.suppression(store, source, &key, is_hosted).await;
                found.expect("read").is_some()
            }
        });
        let [dead, gone] = found;
        assert_eq!([dead.await, gone.await], expected[..], "{is_hosted}");
    }
    let looked = shop.outbound.look_up(&shop.store, &claim, |_| true, true);
    let expected = LookedUp {
        ended: vec![delivery(4)],
        had_ended: Vec::new(),
        unread: Vec::new(),
    };
    assert_eq!(looked.await.expect("committed"), expected);
}

/// Whoever asks while their copy is on its way gets that one, and no other; and
/// what becomes of it takes nothing from what they asked for.
#[tokio::test]
async fn what_becomes_of_a_copy_under_way_leaves_the_unsubscribe_as_it_is() {
    let results = [
        no_mailbox(AnsweredCommand::RcptTo),
        AttemptResult::Delivered(answer(AnsweredCommand::EndOfData, 250, [2, 0, 0])),
        super::outbound::deferred(),
    ];
    for (name, result) in ["refused", "reported", "deferred"].into_iter().zip(results) {
        let shop = Shop::open(&format!("under-way-{name}")).await;
        shop.queue_list(&[GONE]).await;
        let mut under_way = claim(&shop.outbound, &shop.store).await;
        let looked = shop.end_suppressed(&mut under_way);
        assert_eq!(looked.await.expect("read"), []);
        let outcome = shop.unsubscribe(GONE, 1).await;
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
        assert_eq!(shop.ended(), [], "nobody knows yet");
        let asked_for = shop.suppression(identity(1), GONE).await;
        let mut events = Vec::new();
        // The second time changes nothing.
        for _ in 0..2 {
            let results = all(&under_way, &result);
            let finished = shop.outbound.finish(&shop.store, &under_way, AT, results);
            finished.await.expect("committed");
            events.push(history(&shop.store, 1).await.events);
        }
        assert_eq!(events[0], events[1]);
        let status = match name {
            "reported" => {
                let told = shop.report(1, report([5, 1, 1], false)).await;
                told.expect("recorded");
                DeliveryStatus::BouncedAsync
            }
            "refused" => DeliveryStatus::BouncedSync,
            _ => DeliveryStatus::Suppressed,
        };
        let waiting = count(&shop.store, "outbound_recipients").await;
        assert_eq!(waiting, 0, "nobody tries again");
        assert_eq!(history(&shop.store, 1).await.status, status);
        assert_eq!(shop.suppression(identity(1), GONE).await, asked_for);
        assert_eq!(count(&shop.store, "sending_suppressions").await, 1);
    }
}

/// One of both comes first. Either way the next message does not leave.
#[tokio::test]
async fn an_unsubscribe_and_a_release_at_once_leave_the_list_and_the_history_whole() {
    use DeliveryStatus::{Delivered, Suppressed};
    let shop = Shop::open("unsubscribe-release").await;
    for round in 0..20 {
        let first = 2 * round + 1;
        let address = format!("user{round}@example.net");
        shop.queue_list(&[&address]).await;
        let mut claimed = claim(&shop.outbound, &shop.store).await;
        let release = async {
            // Later by a step each round.
            for _ in 0..round {
                tokio::task::yield_now().await;
            }
            let ended = shop.end_suppressed(&mut claimed).await;
            let ended = ended.expect("committed");
            let results = all(&claimed, &super::outbound::delivered());
            if !results.is_empty() {
                let finished = shop.outbound.finish(&shop.store, &claimed, AT, results);
                finished.await.expect("committed");
            }
            ended
        };
        let (outcome, ended) = tokio::join!(shop.unsubscribe(&address, first), release);
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
        let record = history(&shop.store, first).await;
        let expected = match ended.is_empty() {
            true => Delivered,
            false => Suppressed,
        };
        assert_eq!(record.status, expected);
        let asked = record.events.iter();
        let asked = asked.filter(|event| event.kind == DeliveryStatus::Unsubscribed);
        assert_eq!(asked.count(), 1);

        shop.queue_list(&[&address]).await;
        let mut next = claim(&shop.outbound, &shop.store).await;
        let ended = shop.end_suppressed(&mut next).await;
        assert_eq!(ended.expect("committed"), [delivery(first + 1)]);
    }
}

//! What becomes of a message that leaves, and of each of its recipients.

use std::collections::BTreeSet;

use tabellarius_store::OpFamily;
use tabellarius_types::Clock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    DELIVERY_HISTORY_RETENTION, OUTBOUND_ANSWER_TEXT_MAX_BYTES, OUTBOUND_CLAIM_LOST_PAUSE,
    OUTBOUND_EXPIRED_PER_COMMIT, OUTBOUND_MESSAGES_PER_PRUNE, OUTBOUND_RECIPIENTS_MAX,
    OUTBOUND_RETRY_PAUSES, outbound_retry_pause,
};
use tabellarius_types::sending::SendingIdentityType;

use super::*;
use crate::{
    Answer, AnsweredCommand, AttemptResult, Claim, DeliveryRecord, DeliveryStatus, InvalidMessage,
    Outbound, OutboundId, OutboundMessage, OutboundRecipient, OwnCause, Reply, Route, Source,
    TlsRequirement, delivery_record, prune_history, read_outbound_body, submit,
};

const HOUR: i64 = 3_600_000;
pub(super) const EXPIRES: i64 = AT + 120 * HOUR;

pub(super) fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).expect("small")
}

pub(super) fn external(address: &str) -> OutboundRecipient {
    OutboundRecipient {
        recipient: recipient(address),
        route: Route::External,
    }
}

pub(super) fn local(address: &str, accounts: &[u64]) -> OutboundRecipient {
    OutboundRecipient {
        recipient: recipient(address),
        route: Route::Local(accounts.iter().copied().map(target).collect()),
    }
}

pub(super) fn leaving(
    body: &[u8],
    recipients: Vec<OutboundRecipient>,
) -> OutboundMessage<impl Fn() -> Cursor<Vec<u8>> + use<>> {
    let body = body.to_vec();
    OutboundMessage {
        source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
        kind: SendingIdentityType::Transactional,
        envelope: envelope(),
        recipients,
        findings: Findings::default(),
        tls: TlsRequirement::Opportunistic,
        submitted_at_unix_ms: AT,
        expires_at_unix_ms: EXPIRES,
        body: move || Cursor::new(body.clone()),
    }
}

pub(super) async fn try_queue<R: std::io::Read + Send + 'static>(
    store: &Store,
    message: OutboundMessage<impl Fn() -> R>,
) -> Result<OutboundId, QueueError> {
    submit(store, system(), message, |_, batch| {
        store.submit(QUEUE, batch)
    })
    .await
    .map(|(message, _)| message)
}

pub(super) async fn queue(store: &Store, recipients: Vec<OutboundRecipient>) -> OutboundId {
    let queued = try_queue(store, leaving(b"x", recipients)).await;
    queued.expect("queued")
}

/// The outbound mail, with the clock that times its claims.
pub(super) fn outbound() -> (Outbound, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(AT));
    (Outbound::new(Arc::clone(&clock) as _), clock)
}

pub(super) async fn claim_at(outbound: &Outbound, store: &Store, now: i64) -> Option<Claim> {
    let claimed = outbound.claim(store, now, &BTreeSet::new()).await;
    claimed.expect("read")
}

pub(super) async fn due_after(outbound: &Outbound, store: &Store, now: i64) -> Option<i64> {
    let due = outbound.next_due(store, now, &BTreeSet::new()).await;
    due.expect("read")
}

pub(super) async fn claim(outbound: &Outbound, store: &Store) -> Claim {
    claim_at(outbound, store, AT)
        .await
        .expect("something is due")
}

/// Has the store take the time of its clock for true, unless it jumped.
pub(super) async fn record_time(store: &Store) {
    store.maintain(&NoAlerts).await.expect("open");
}

/// How far a clock that is wrong is from the time.
const JUMP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub(super) fn reply(code: u16) -> Answer {
    Answer::from(Reply {
        host: "mx.example.net".into(),
        command: AnsweredCommand::RcptTo,
        code,
        enhanced: None,
        text: "said so".to_owned(),
        remote_id: None,
    })
}

pub(super) fn delivered() -> AttemptResult {
    AttemptResult::Delivered(reply(250))
}

pub(super) fn deferred() -> AttemptResult {
    AttemptResult::Deferred(reply(450))
}

/// `result` for each recipient of `claim`.
pub(super) fn all(claim: &Claim, result: &AttemptResult) -> Vec<(DeliveryId, AttemptResult)> {
    let recipients = claim.recipients.iter();
    recipients
        .map(|recipient| (recipient.delivery, result.clone()))
        .collect()
}

pub(super) fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

pub(super) async fn history(store: &Store, number: u64) -> DeliveryRecord {
    let found = delivery_record(store, delivery(number)).await;
    found.expect("read").expect("there")
}

/// What happened to a recipient, in order.
pub(super) async fn kinds(store: &Store, number: u64) -> Vec<DeliveryStatus> {
    let record = history(store, number).await;
    let kinds: Vec<_> = record.events.iter().map(|event| event.kind).collect();
    assert_eq!(kinds.last(), Some(&record.status), "the last is the status");
    assert_eq!(
        record.events.last().map(|event| event.at_unix_ms),
        Some(record.status_at_unix_ms)
    );
    kinds
}

async fn is_open(store: &Store, message: OutboundId) -> bool {
    match read_outbound_body(store, message, Vec::new()).await {
        Ok(_) => true,
        Err(QueueError::MessageClosed { .. }) => false,
        Err(error) => panic!("{error}"),
    }
}

use DeliveryStatus::{
    BouncedAsync, BouncedSync, Deferred, Delivered, Dropped, Expired, Queued, Submitted,
    Unsubscribed,
};

/// The rows of every server hold these codes.
#[test]
fn a_status_keeps_its_code() {
    let known: Vec<(u8, DeliveryStatus)> = (0..=u8::MAX)
        .filter_map(|code| Some((code, DeliveryStatus::try_from(code).ok()?)))
        .collect();
    assert_eq!(
        known,
        [
            (1, Submitted),
            (2, Queued),
            (3, Deferred),
            (4, Delivered),
            (5, BouncedSync),
            (6, Expired),
            (7, Dropped),
            (8, BouncedAsync),
            (9, DeliveryStatus::Suppressed),
            (10, Unsubscribed),
        ]
    );
}

#[tokio::test]
async fn a_message_for_two_domains_is_due_at_once_in_both_and_whole_after_a_restart() {
    let site = Site::new("external");
    let store = site.open().await;
    let mut first = external("User03@example.net");
    first.recipient.notify = Some(crate::Notify {
        success: true,
        failure: true,
        delay: false,
    });
    let sent = leaving(
        "caf\u{e9}".as_bytes(),
        vec![first.clone(), external("b@example.com")],
    );
    let id = try_queue(&store, sent).await.expect("queued");
    assert_eq!(count(&store, "inbound_records").await, 0);
    store.close().await.expect("closed");

    let store = site.open().await;
    let (outbound, _) = outbound();
    let mut domains = Vec::new();
    let mut held = Vec::new();
    while let Some(claim) = claim_at(&outbound, &store, AT).await {
        assert_eq!((claim.message, claim.size), (id, 1));
        assert_eq!(claim.sender, envelope().sender);
        assert_eq!(claim.envelope.received, envelope().received);
        assert!(claim.envelope.has_eight_bit);
        assert_eq!(
            (claim.submitted_at_unix_ms, claim.expires_at_unix_ms),
            (AT, EXPIRES)
        );
        assert_eq!(claim.recipients.len(), 1);
        assert_eq!(claim.recipients[0].number, 1);
        if claim.domain.as_str() == "example.net" {
            assert_eq!(claim.recipients[0].recipient, first.recipient);
        }
        domains.push(claim.domain.to_string());
        held.push(claim);
    }
    domains.sort_unstable();
    assert_eq!(domains, ["example.com", "example.net"]);
    let read = read_outbound_body(&store, id, Vec::new()).await;
    assert_eq!(read.expect("read").1, "caf\u{e9}".as_bytes());
    for number in [1, 2] {
        assert_eq!(kinds(&store, number).await, [Submitted, Queued]);
        assert_eq!(history(&store, number).await.message, Some(id));
    }
}

#[tokio::test]
async fn the_address_of_the_client_is_in_no_row_of_a_message_that_leaves() {
    let site = Site::new("client");
    let store = site.open().await;
    queue(&store, vec![external("a@example.net")]).await;
    let envelopes: Vec<u8> = store
        .read(QUEUE, |connection| {
            connection.query_row("SELECT envelope FROM outbound_messages", [], |row| {
                row.get(0)
            })
        })
        .await
        .expect("read");
    let text = String::from_utf8_lossy(&envelopes).into_owned();
    assert!(!text.contains("client.example.net"), "{text}");
    for address in [[192, 0, 2, 10], [192, 0, 2, 7]] {
        assert!(!envelopes.windows(4).any(|bytes| bytes == address));
    }
}

#[tokio::test]
async fn an_alias_has_one_copy_an_account_and_is_delivered_with_the_last() {
    let site = Site::new("alias");
    let store = site.open().await;
    let (outbound, _) = outbound();
    // The last account has the message by two of its addresses.
    let id = queue(
        &store,
        vec![
            local("team@example.org", &[1, 2, 3]),
            local("c@example.org", &[3]),
        ],
    )
    .await;
    assert!(
        claim_at(&outbound, &store, AT).await.is_none(),
        "it does not leave"
    );
    assert_eq!(found(&store, id.inbound()).await.targets.len(), 3);

    set(&store, id.inbound(), 3, Outcome::Delivered)
        .await
        .expect("set");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued]);
    assert_eq!(kinds(&store, 2).await, [Submitted, Queued, Delivered]);
    set(&store, id.inbound(), 1, CLOSED).await.expect("set");
    assert!(is_open(&store, id).await);
    set(&store, id.inbound(), 2, Outcome::Delivered)
        .await
        .expect("set");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Delivered]);
    assert!(!is_open(&store, id).await);
    assert_eq!(count(&store, "outbound_accounts").await, 0);
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn a_local_recipient_whose_accounts_all_closed_meanwhile_is_dropped() {
    let site = Site::new("dropped");
    let store = site.open().await;
    let id = queue(&store, vec![local("a@example.org", &[1])]).await;
    set(&store, id.inbound(), 1, CLOSED).await.expect("set");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Dropped]);
    assert!(!is_open(&store, id).await);
}

#[tokio::test]
async fn the_body_stays_until_the_local_and_the_external_recipients_have_ended() {
    let site = Site::new("mixed");
    let store = site.open().await;
    let (outbound, _) = outbound();
    for local_first in [true, false] {
        let recipients = vec![external("a@example.net"), local("b@example.org", &[1])];
        let id = queue(&store, recipients).await;
        let body = [id.to_string()];
        let claim = claim(&outbound, &store).await;
        for step in [local_first, !local_first] {
            assert_eq!(site.files(), body, "one body for both");
            assert!(is_open(&store, id).await);
            if step {
                let copied = body_of(&store, id.inbound()).await;
                assert_eq!(copied.expect("read"), b"x");
                set(&store, id.inbound(), 1, Outcome::Delivered)
                    .await
                    .expect("set");
            } else {
                let results = all(&claim, &delivered());
                outbound
                    .finish(&store, &claim, AT, results)
                    .await
                    .expect("set");
            }
        }
        assert!(!is_open(&store, id).await, "{local_first}");
        assert_eq!(site.files(), Vec::<String>::new());
        assert_eq!(collect(&store).await, 0);
    }
}

#[tokio::test]
async fn a_deferred_recipient_is_due_at_each_step_of_the_schedule_and_never_past_its_expiry() {
    let site = Site::new("schedule");
    let store = site.open().await;
    let (outbound, _) = outbound();
    queue(&store, vec![external("a@example.net")]).await;
    let mut now = AT;
    let mut tries = 0;
    loop {
        let claim = claim_at(&outbound, &store, now).await.expect("due");
        tries += 1;
        assert_eq!(claim.recipients[0].number, tries);
        let results = all(&claim, &deferred());
        outbound
            .finish(&store, &claim, now, results)
            .await
            .expect("set");
        drop(claim);
        let due = due_after(&outbound, &store, now).await.expect("it waits");
        let pause = millis(outbound_retry_pause(tries));
        assert_eq!(due, (now + pause).min(EXPIRES));
        assert!(claim_at(&outbound, &store, due - 1).await.is_none());
        let record = history(&store, 1).await;
        let detail = &record.events.last().expect("an event").detail;
        assert_eq!(record.status, Deferred);
        assert_eq!(detail.number, Some(tries));
        assert_eq!(detail.answer, Some(reply(450)));
        assert_eq!(detail.next_attempt_at_unix_ms, Some(due));
        now = due;
        if now == EXPIRES {
            break;
        }
    }
    assert!(usize::try_from(tries).expect("small") > OUTBOUND_RETRY_PAUSES.len());
    assert!(
        claim_at(&outbound, &store, now).await.is_none(),
        "its time is over"
    );
    assert_eq!(outbound.expire(&store, now).await.expect("ended"), 1);
    let record = history(&store, 1).await;
    let detail = &record.events.last().expect("an event").detail;
    assert_eq!(
        (record.status, record.status_at_unix_ms),
        (Expired, EXPIRES)
    );
    assert_eq!(
        (detail.number, &detail.answer),
        (Some(tries), &Some(reply(450)))
    );
    assert_eq!(detail.next_attempt_at_unix_ms, None);
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn each_result_of_an_attempt_is_for_its_recipient() {
    let site = Site::new("results");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    let id = queue(&store, to.map(external).into()).await;
    let claim = claim(&outbound, &store).await;
    let results = [
        delivered(),
        deferred(),
        AttemptResult::Refused(Answer::Own(OwnCause::MessageTooLarge)),
    ];
    let recipients = claim.recipients.iter().map(|recipient| recipient.delivery);
    let results = recipients.zip(results).collect();
    outbound
        .finish(&store, &claim, AT, results)
        .await
        .expect("set");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Delivered]);
    assert_eq!(kinds(&store, 2).await, [Submitted, Queued, Deferred]);
    assert_eq!(kinds(&store, 3).await, [Submitted, Queued, BouncedSync]);
    assert!(is_open(&store, id).await, "one of them waits");
}

#[tokio::test]
async fn what_an_attempt_gives_in_parts_is_committed_in_parts() {
    let site = Site::new("parts");
    let store = site.open().await;
    let (outbound, clock) = outbound();
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    queue(&store, to.map(external).into()).await;
    let first = claim(&outbound, &store).await;
    let [one, second, third] = [0, 1, 2].map(|place| first.recipients[place].delivery);
    let part = vec![(one, delivered())];
    outbound
        .finish(&store, &first, AT, part)
        .await
        .expect("set");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Delivered]);
    assert!(
        claim_at(&outbound, &store, AT).await.is_none(),
        "the others are claimed"
    );
    let part = vec![(second, deferred())];
    outbound
        .finish(&store, &first, AT, part)
        .await
        .expect("set");
    drop(first);

    // The one without a result is due again, with the same try.
    assert!(claim_at(&outbound, &store, AT).await.is_none());
    clock.elapse(OUTBOUND_CLAIM_LOST_PAUSE);
    let again = claim(&outbound, &store).await;
    let left: Vec<_> = again
        .recipients
        .iter()
        .map(|each| (each.delivery, each.number))
        .collect();
    assert_eq!(left, [(third, 1)]);
}

#[tokio::test]
async fn results_of_a_recipient_that_is_not_in_the_claim_are_refused() {
    let site = Site::new("others");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let id = queue(
        &store,
        vec![external("a@example.net"), external("b@example.com")],
    )
    .await;
    let claim = claim(&outbound, &store).await;
    let mine = claim.recipients[0].delivery;
    let other = [delivery(1), delivery(2)]
        .into_iter()
        .find(|&each| each != mine);
    let other = other.expect("the other one");
    for results in [
        vec![(mine, delivered()), (other, delivered())],
        vec![(mine, delivered()), (mine, deferred())],
    ] {
        let refused = outbound.finish(&store, &claim, AT, results).await;
        assert!(
            matches!(refused, Err(QueueError::OtherResults { message }) if message == id),
            "{refused:?}"
        );
    }
    assert_eq!(count(&store, "outbound_recipients").await, 2);
}

#[tokio::test]
async fn results_given_twice_count_once() {
    let site = Site::new("twice");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let id = queue(
        &store,
        vec![external("a@example.net"), external("b@example.net")],
    )
    .await;
    let first = claim(&outbound, &store).await;
    for _ in 0..2 {
        let results = all(&first, &deferred());
        outbound
            .finish(&store, &first, AT, results)
            .await
            .expect("set");
    }
    drop(first);
    let due = AT + millis(outbound_retry_pause(1));
    assert_eq!(due_after(&outbound, &store, AT).await, Some(due));
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Deferred]);

    let last = claim_at(&outbound, &store, due).await.expect("due");
    for _ in 0..2 {
        let results = all(&last, &delivered());
        outbound
            .finish(&store, &last, due, results)
            .await
            .expect("set");
    }
    assert_eq!(
        kinds(&store, 1).await,
        [Submitted, Queued, Deferred, Delivered]
    );
    assert!(!is_open(&store, id).await);
}

#[tokio::test]
async fn a_claim_that_ends_without_results_is_due_again_after_a_minute() {
    let site = Site::new("lost");
    let store = site.open().await;
    let (outbound, clock) = outbound();
    queue(&store, vec![external("a@example.net")]).await;
    let lost = claim(&outbound, &store).await;
    assert!(
        claim_at(&outbound, &store, AT).await.is_none(),
        "it is claimed"
    );
    assert_eq!(due_after(&outbound, &store, AT).await, None);
    drop(lost);
    let pause = OUTBOUND_CLAIM_LOST_PAUSE;
    clock.elapse(pause - Duration::from_millis(1));
    assert!(
        claim_at(&outbound, &store, clock.now_unix_ms())
            .await
            .is_none()
    );
    let due = due_after(&outbound, &store, clock.now_unix_ms()).await;
    assert!(due.is_some_and(|due| (0..=2).contains(&(due - AT - millis(pause)))));
    clock.elapse(Duration::from_millis(1));
    let again = claim(&outbound, &store).await;
    assert_eq!(again.recipients[0].number, 1, "no try is counted");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued]);
}

#[tokio::test]
async fn a_restart_can_claim_again_what_was_claimed() {
    let site = Site::new("restart");
    let store = site.open().await;
    queue(&store, vec![external("a@example.net")]).await;
    let (before, _) = outbound();
    let held = claim(&before, &store).await;
    store.close().await.expect("closed");
    let store = site.open().await;
    let (after, _) = outbound();
    assert_eq!(claim(&after, &store).await.recipients, held.recipients);
}

#[tokio::test]
async fn the_results_of_an_attempt_count_past_the_expiry_but_nothing_is_tried_again() {
    let site = Site::new("passes");
    let (outbound, clock) = outbound();
    let store = site.open_at(Arc::clone(&clock)).await;
    record_time(&store).await;
    queue(
        &store,
        vec![external("a@example.net"), external("b@example.net")],
    )
    .await;
    let claimed = claim(&outbound, &store).await;
    clock.elapse(Duration::from_millis(1 + (EXPIRES - AT).unsigned_abs()));
    record_time(&store).await;
    assert_eq!(outbound.expire(&store, EXPIRES).await.expect("read"), 0);
    let recipients = claimed
        .recipients
        .iter()
        .map(|recipient| recipient.delivery);
    let results = recipients.zip([delivered(), deferred()]).collect();
    let finished = outbound.finish(&store, &claimed, EXPIRES + 1, results);
    assert!(finished.await.expect("set"), "its time was over");
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Delivered]);
    assert_eq!(kinds(&store, 2).await, [Submitted, Queued, Expired]);
    let last = history(&store, 2).await.events.pop().expect("an event");
    assert_eq!(last.detail.answer, Some(reply(450)), "it keeps the answer");
    assert_eq!(count(&store, "outbound_recipients").await, 0);
}

#[tokio::test]
async fn many_messages_expire_in_several_commits_and_the_others_stay() {
    let site = Site::new("expire");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let most = OUTBOUND_RECIPIENTS_MAX.min(OUTBOUND_EXPIRED_PER_COMMIT);
    let messages = OUTBOUND_EXPIRED_PER_COMMIT / most + 1;
    for _ in 0..messages {
        let to = (0..most).map(|number| external(&format!("u{number}@example.net")));
        queue(&store, to.collect()).await;
    }
    let later = OutboundMessage {
        expires_at_unix_ms: EXPIRES + 1,
        ..leaving(b"x", vec![external("a@example.net")])
    };
    let later = try_queue(&store, later).await.expect("queued");
    let ended = outbound.expire(&store, EXPIRES).await.expect("ended");
    assert_eq!(ended, (messages * most) as u64);
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Expired]);
    assert_eq!(site.files(), [later.to_string()]);
    assert_eq!(outbound.expire(&store, EXPIRES).await.expect("read"), 0);
}

#[tokio::test]
async fn a_domain_with_much_mail_hides_no_other_and_one_that_is_skipped_neither() {
    let site = Site::new("fair");
    let store = site.open().await;
    let (outbound, _) = outbound();
    for _ in 0..5 {
        queue(&store, vec![external("a@example.net")]).await;
    }
    queue(&store, vec![external("b@example.com")]).await;
    let busy = DomainName::parse("example.net").expect("a domain");
    let skip = BTreeSet::from([busy]);
    let claimed = outbound.claim(&store, AT, &skip).await.expect("read");
    let claimed = claimed.expect("due");
    assert_eq!(claimed.domain.as_str(), "example.com");
    assert!(
        outbound
            .claim(&store, AT, &skip)
            .await
            .expect("read")
            .is_none()
    );
    let counted = outbound.count(&store, AT).await.expect("read");
    assert_eq!((counted.waiting, counted.due), (6, 6));
    let counted = outbound.count(&store, AT - 1).await.expect("read");
    assert_eq!((counted.waiting, counted.due), (6, 0));
}

#[tokio::test]
async fn whoever_waits_for_mail_is_told_even_before_they_wait() {
    let (outbound, _) = outbound();
    outbound.queued();
    outbound.wait_queued().await;
    let waiting = outbound.wait_queued();
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        () = &mut waiting => panic!("nothing was queued since"),
        () = std::future::ready(()) => outbound.queued(),
    }
    waiting.await;
}

/// A store the build before made: it has the tables of the inbound records
/// alone.
#[tokio::test]
async fn an_older_store_ends_its_open_records_and_takes_mail_that_leaves() {
    let site = Site::new("older");
    let store = site.open().await;
    let open = for_two(&store, b"before").await;
    let tables = QueueFamily::TABLES.iter().map(|table| table.name);
    let newer = tables.filter(|name| !name.starts_with("inbound_"));
    let dropped: String = newer.map(|name| format!("DROP TABLE {name};")).collect();
    assert!(!dropped.is_empty());
    store.tamper(QUEUE, dropped).await.expect("dropped");
    store.close().await.expect("closed");

    let store = site.open().await;
    set(&store, open, 1, Outcome::Delivered).await.expect("set");
    assert!(
        set(&store, open, 2, Outcome::Delivered)
            .await
            .expect("closed")
    );
    let id = queue(
        &store,
        vec![external("a@example.net"), local("b@example.org", &[1])],
    )
    .await;
    assert!(is_open(&store, id).await);
}

#[tokio::test]
async fn a_message_that_cannot_be_read_hides_no_other() {
    let site = Site::new("damaged");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let bad = queue(&store, vec![external("a@example.net")]).await;
    let good = queue(&store, vec![external("b@example.net")]).await;
    let broken = format!("UPDATE outbound_messages SET envelope = x'ff' WHERE id = '{bad}'");
    store.tamper(QUEUE, broken).await.expect("altered");
    let claimed = claim(&outbound, &store).await;
    assert_eq!(claimed.message, good);
    assert!(claim_at(&outbound, &store, AT).await.is_none());
    assert_eq!(count(&store, "outbound_recipients").await, 2);
}

/// The maintenance waits for both: commits that change nothing end them.
#[tokio::test]
async fn what_does_not_expire_or_go_is_an_error_and_no_endless_loop() {
    let site = Site::new("outbound-stuck");
    let store = site.open().await;
    let (outbound, _) = outbound();
    queue(&store, vec![external("a@example.net")]).await;
    stays(&store, "DELETE", "outbound_recipients").await;
    let expired = in_time(outbound.expire(&store, EXPIRES)).await;
    let error = expired.expect_err("it waits still");
    assert!(
        matches!(error, QueueError::Store(StoreError::NothingCleared)),
        "{error:?}"
    );
    let again = "DROP TRIGGER stays";
    store.tamper(QUEUE, again).await.expect("dropped");
    assert_eq!(outbound.expire(&store, EXPIRES).await.expect("ended"), 1);

    stays(&store, "DELETE", "outbound_messages").await;
    let pruned = in_time(prune_history(&store, i64::MAX, DELIVERY_HISTORY_RETENTION)).await;
    assert!(
        matches!(pruned, Err(StoreError::NothingCleared)),
        "{pruned:?}"
    );
}

#[tokio::test]
async fn the_history_goes_with_its_message_and_an_open_one_stays() {
    let site = Site::new("prune");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let old = queue(&store, vec![external("a@example.net")]).await;
    let first = claim(&outbound, &store).await;
    assert_eq!(first.message, old);
    let results = all(&first, &delivered());
    outbound
        .finish(&store, &first, AT, results)
        .await
        .expect("set");
    let open = queue(&store, vec![external("b@example.net")]).await;

    let retention = DELIVERY_HISTORY_RETENTION;
    let past = AT + millis(retention);
    prune_history(&store, past, retention)
        .await
        .expect("pruned");
    assert!(
        delivery_record(&store, delivery(1))
            .await
            .expect("read")
            .is_some()
    );
    prune_history(&store, past + 1, retention)
        .await
        .expect("pruned");
    assert!(
        delivery_record(&store, delivery(1))
            .await
            .expect("read")
            .is_none()
    );
    prune_history(&store, i64::MAX, retention)
        .await
        .expect("pruned");
    assert!(is_open(&store, open).await);
    let left = ["outbound_messages", "delivery_records", "delivery_events"];
    let mut counts = Vec::new();
    for table in left {
        counts.push(count(&store, table).await);
    }
    assert_eq!(counts, [1, 1, 2]);
}

#[tokio::test]
async fn a_backlog_of_closed_messages_is_pruned_in_several_commits() {
    let site = Site::new("backlog");
    let store = site.open().await;
    let messages = OUTBOUND_MESSAGES_PER_PRUNE * 2 + 1;
    let rows = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {messages})
         INSERT INTO outbound_messages (id, origin, submitter, received_id, size, tls,
                submitted_at, expires_at, closed_at)
         SELECT 'closed-' || i, 1, 1, '', 0, 1, {AT}, {EXPIRES}, {AT} FROM n;
         INSERT INTO delivery_records (message, origin, submitter, recipient, recipient_key,
                submitted_at, status, status_at)
         SELECT position, 1, 1, 'a@example.net', 'a@example.net', {AT}, 4, {AT}
         FROM outbound_messages;
         INSERT INTO delivery_events (delivery, number, kind, at)
         SELECT id, 1, 4, {AT} FROM delivery_records"
    );
    store.tamper(QUEUE, rows).await.expect("added");
    prune_history(&store, i64::MAX, Duration::ZERO)
        .await
        .expect("pruned");
    for table in ["outbound_messages", "delivery_records", "delivery_events"] {
        assert_eq!(count(&store, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn a_message_nobody_can_have_is_refused_before_anything_is_written() {
    let site = Site::new("invalid");
    let store = site.open().await;
    let many = (0..=OUTBOUND_RECIPIENTS_MAX).map(|n| external(&format!("u{n}@example.net")));
    let refusal = async |recipients| match try_queue(&store, leaving(b"x", recipients)).await {
        Err(QueueError::Invalid(refusal)) => refusal,
        other => panic!("{other:?}"),
    };
    assert!(matches!(refusal(vec![]).await, InvalidMessage::NoRecipient));
    let literal = vec![external("a@example.net"), external("a@[192.0.2.1]")];
    assert!(matches!(
        refusal(literal).await,
        InvalidMessage::Unroutable { place: 1 }
    ));
    assert!(matches!(
        refusal(vec![local("a@example.org", &[])]).await,
        InvalidMessage::NoTarget
    ));
    assert!(matches!(
        refusal(many.collect()).await,
        InvalidMessage::TooManyRecipients { .. }
    ));
    assert_eq!(count(&store, "outbound_messages").await, 0);
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn what_a_receiver_says_is_cut_and_no_debug_output_shows_it() {
    let site = Site::new("cut");
    let store = site.open().await;
    let (outbound, _) = outbound();
    queue(&store, vec![external("secret@example.net")]).await;
    let claim = claim(&outbound, &store).await;
    let long = "\u{e9}secret".repeat(OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    let answer = Answer::from(Reply {
        host: long.as_str().into(),
        command: AnsweredCommand::EndOfData,
        code: 250,
        enhanced: None,
        text: long.clone(),
        remote_id: Some(long.clone()),
    });
    let results = all(&claim, &AttemptResult::Delivered(answer));
    let shown = format!("{claim:?} {results:?}");
    outbound
        .finish(&store, &claim, AT, results)
        .await
        .expect("set");
    let record = history(&store, 1).await;
    let shown = format!("{shown} {record:?}");
    assert!(!shown.contains("secret"), "{shown}");
    let last = record.events.last().expect("an event");
    let Some(Answer::Reply(kept)) = &last.detail.answer else {
        panic!("a reply");
    };
    assert!(long.starts_with(&kept.text));
    assert!(kept.text.len() <= OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    assert!(
        kept.text.len() + 1 >= OUTBOUND_ANSWER_TEXT_MAX_BYTES,
        "no more than needed"
    );
}

/// The body finds no room, or it does and the commit does not.
#[tokio::test]
async fn a_full_disk_refuses_a_submission_and_lets_the_others_end() {
    let Some(small_fs) = super::accept::small_fs() else {
        return;
    };
    let site = Site::under(&small_fs, "full-outbound");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let before = queue(&store, vec![external("a@example.net")]).await;
    let claimed = claim(&outbound, &store).await;
    for (length, left) in [(4 * 1024 * 1024, 512 * 1024), (1, 0)] {
        super::accept::fill(&site.0, left);
        let to = vec![external("b@example.net"), local("c@example.org", &[1])];
        let error = try_queue(&store, leaving(&vec![7; length], to)).await;
        let error = error.expect_err("no room");
        assert!(is_disk_full(&error), "{length}: {error:?}");
        std::fs::remove_file(site.0.join("filler")).expect("removed");
        assert_eq!(count(&store, "outbound_messages").await, 1);
        assert_eq!(count(&store, "inbound_records").await, 0);
        collect(&store).await;
        assert_eq!(site.files(), [before.to_string()], "nothing is left of it");
    }
    let results = all(&claimed, &delivered());
    outbound
        .finish(&store, &claimed, AT, results)
        .await
        .expect("set");
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn a_commit_that_fails_leaves_no_message_and_no_body() {
    let site = Site::new("fails");
    let store = site.open().await;
    let message = leaving(
        b"x",
        vec![external("a@example.net"), local("b@example.org", &[1])],
    );
    let failed = submit(&store, system(), message, |_, _| async {
        Err::<(), _>(StoreError::Closed)
    });
    assert!(failed.await.is_err());
    for table in ["outbound_messages", "delivery_records", "inbound_records"] {
        assert_eq!(count(&store, table).await, 0, "{table}");
    }
    collect(&store).await;
    assert_eq!(site.files(), Vec::<String>::new());
}

#[tokio::test]
async fn a_claim_that_is_given_back_is_due_at_once_and_its_domain_is_skipped_meanwhile() {
    let site = Site::new("release");
    let store = site.open().await;
    let (outbound, _) = outbound();
    queue(&store, vec![external("a@example.net")]).await;
    let first = claim(&outbound, &store).await;
    let domain = first.domain.clone();
    first.release();
    let busy = BTreeSet::from([domain]);
    let claimed = outbound.claim(&store, AT, &busy).await.expect("read");
    assert!(claimed.is_none());
    let due = outbound.next_due(&store, AT, &busy).await.expect("read");
    assert_eq!(due, None, "it waits for a connection to end");
    let again = claim(&outbound, &store).await;
    assert_eq!(again.recipients[0].number, 1, "no try is counted");
}

/// Whatever the clock, the holds and the domains without a connection: a
/// worker that finds nothing is never told to look again at once.
#[tokio::test]
async fn whoever_finds_nothing_has_nothing_to_do_until_later() {
    const DOMAINS: [&str; 3] = ["example.net", "example.com", "example.org"];
    const SEED: u64 = 52;
    let mut state = SEED;
    let mut below = move |bound: u64| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (mixed ^ (mixed >> 27)) % bound
    };
    let site = Site::new("nothing");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    let outbound = Outbound::new(Arc::clone(&clock) as _);
    let mut held = Vec::new();
    let (mut later, mut never) = (0, 0);
    for _ in 0..400 {
        let now = clock.now_unix_ms();
        match below(8) {
            0..=2 => {
                let to = (0..=below(3)).map(|number| {
                    let domain = DOMAINS[usize::try_from(below(3)).expect("small")];
                    external(&format!("u{number}@{domain}"))
                });
                let to = to.collect();
                let lifetime = i64::try_from(below(12)).expect("small") * HOUR / 2;
                let message = OutboundMessage {
                    submitted_at_unix_ms: now,
                    expires_at_unix_ms: now + lifetime,
                    ..leaving(b"x", to)
                };
                try_queue(&store, message).await.expect("queued");
            }
            3 => clock.elapse(Duration::from_micros(below(3_600_000_000))),
            4 => clock.elapse(Duration::from_micros(below(60_000_000))),
            5 => match below(2) {
                0 => clock.advance(millis(JUMP)),
                _ => clock.set(AT + millis(clock.monotonic())),
            },
            6 => {
                record_time(&store).await;
                let aged_to = store.prune_time_unix_ms().expect("open");
                outbound.expire(&store, aged_to).await.expect("ended");
            }
            _ => held.clear(),
        }
        let now = clock.now_unix_ms();
        let mut skip = BTreeSet::new();
        if below(3) == 0 {
            skip.insert(DomainName::parse(DOMAINS[0]).expect("a domain"));
        }
        while let Some(claim) = outbound.claim(&store, now, &skip).await.expect("read") {
            assert!(!skip.contains(&claim.domain));
            match below(4) {
                0 => {
                    let results = all(&claim, &deferred());
                    let finished = outbound.finish(&store, &claim, now, results).await;
                    finished.expect("set");
                }
                1 => held.push(claim),
                2 => {
                    skip.insert(claim.domain.clone());
                    claim.release();
                }
                _ => drop(claim),
            }
        }
        let due = outbound.next_due(&store, now, &skip).await.expect("read");
        assert!(due.is_none_or(|due| now < due), "{due:?} at {now}");
        later += usize::from(due.is_some());
        never += usize::from(due.is_none());
    }
    assert!(later > 0 && never > 0, "{later} {never}");
}

#[tokio::test]
async fn a_clock_that_jumps_during_an_attempt_ends_nobody_who_is_deferred() {
    let site = Site::new("jump");
    let (outbound, clock) = outbound();
    let store = site.open_at(Arc::clone(&clock)).await;
    record_time(&store).await;
    queue(&store, vec![external("a@example.net")]).await;
    let first = claim(&outbound, &store).await;
    clock.advance(millis(JUMP));
    record_time(&store).await;
    let ahead = clock.now_unix_ms();
    let results = all(&first, &deferred());
    let finished = outbound.finish(&store, &first, ahead, results).await;
    finished.expect("set");
    drop(first);
    assert_eq!(kinds(&store, 1).await, [Submitted, Queued, Deferred]);
    // It is tried no more while the clock says that its time is over.
    assert!(claim_at(&outbound, &store, ahead).await.is_none());
    assert_eq!(due_after(&outbound, &store, ahead).await, None);
    let aged_to = store.prune_time_unix_ms().expect("open");
    assert_eq!(outbound.expire(&store, aged_to).await.expect("read"), 0);

    clock.set(AT);
    let again = claim(&outbound, &store).await;
    assert_eq!(again.recipients[0].number, 2);
}

#[tokio::test]
async fn a_message_dated_by_a_clock_that_was_ahead_is_due_once_the_clock_is_right() {
    let site = Site::new("ahead");
    let store = site.open().await;
    let (outbound, _) = outbound();
    let ahead = AT + millis(JUMP);
    let message = OutboundMessage {
        submitted_at_unix_ms: ahead,
        expires_at_unix_ms: ahead + 120 * HOUR,
        ..leaving(b"x", vec![external("a@example.net")])
    };
    try_queue(&store, message).await.expect("queued");
    queue(&store, vec![external("b@example.net")]).await;
    let counted = outbound.count(&store, AT).await.expect("read");
    assert_eq!((counted.waiting, counted.due), (2, 2));
    assert!(
        due_after(&outbound, &store, AT)
            .await
            .is_some_and(|due| due <= AT)
    );
    let mut held = Vec::new();
    while let Some(claim) = claim_at(&outbound, &store, AT).await {
        held.push(claim);
    }
    assert_eq!(held.len(), 2);
    for claim in &held {
        let results = all(claim, &deferred());
        let finished = outbound.finish(&store, claim, AT, results).await;
        finished.expect("set");
    }
    drop(held);
    let due = AT + millis(outbound_retry_pause(1));
    assert_eq!(due_after(&outbound, &store, AT).await, Some(due));
}

#[tokio::test]
async fn a_message_that_expired_by_the_clock_alone_has_its_first_attempt() {
    let site = Site::new("untried");
    let (outbound, clock) = outbound();
    let store = site.open_at(Arc::clone(&clock)).await;
    record_time(&store).await;
    queue(&store, vec![external("a@example.net")]).await;
    clock.advance(millis(JUMP));
    let ahead = clock.now_unix_ms();
    assert_eq!(due_after(&outbound, &store, ahead).await, Some(ahead));
    let first = claim_at(&outbound, &store, ahead).await.expect("untried");
    let results = all(&first, &deferred());
    let finished = outbound.finish(&store, &first, ahead, results).await;
    finished.expect("set");
    drop(first);
    assert!(claim_at(&outbound, &store, ahead).await.is_none());
}

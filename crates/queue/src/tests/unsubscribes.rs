//! What a commit notes of the recipients of List mail, and what an unsubscribe
//! changes of a Delivery record.

use std::collections::BTreeSet;
use std::io::Read;

use tabellarius_identity::prune_known_recipients;
use tabellarius_types::Clock as _;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{DELIVERY_HISTORY_RETENTION, SENDING_RECIPIENT_RETENTION};
use tabellarius_types::sending::SendingIdentityType;

use super::outbound::{all, claim, deferred, delivered, delivery, external, leaving, local};
use super::outbound::{outbound, queue, record_time, try_queue};
use super::*;
use crate::unsubscribes::{RecordUnsubscribe, UnsubscribeWay};
use crate::{DeliveryStatus, QueueOp, delivery_record, prune_history, spool_outbound_body};

async fn unsubscribe(store: &Store, number: u64, way: UnsubscribeWay) {
    let mut batch = Batch::new(system(), tabellarius_types::actor::Origin::Delivery, AT);
    batch.push::<QueueFamily>(QueueOp::RecordUnsubscribe(RecordUnsubscribe {
        delivery: delivery(number),
        at_unix_ms: AT + 1,
        way,
    }));
    store.submit(QUEUE, batch).await.expect("committed");
}

#[tokio::test]
async fn an_unsubscribe_is_an_event_and_the_state_stays() {
    let site = Site::new("unsubscribe-event");
    let store = site.open().await;
    let (outbound, _) = outbound();
    for (number, result, way) in [
        (1, Some(delivered()), UnsubscribeWay::Link),
        (2, Some(deferred()), UnsubscribeWay::Mail),
        (3, None, UnsubscribeWay::Mail),
    ] {
        queue(&store, vec![external("user01@example.net")]).await;
        if let Some(result) = result {
            let claimed = claim(&outbound, &store).await;
            let results = all(&claimed, &result);
            let finished = outbound.finish(&store, &claimed, AT, results).await;
            finished.expect("recorded");
        }
        let record = || async {
            let found = delivery_record(&store, delivery(number)).await;
            found.expect("read").expect("there")
        };
        let before = record().await;
        unsubscribe(&store, number, way).await;
        let after = record().await;
        assert_eq!(after.status, before.status);
        assert_eq!(after.status_at_unix_ms, before.status_at_unix_ms);
        let (last, events) = after.events.split_last().expect("one");
        assert_eq!(events, before.events);
        assert_eq!(last.kind, DeliveryStatus::Unsubscribed);
        assert_eq!(last.at_unix_ms, AT + 1);
        assert_eq!(last.detail.unsubscribed_by, Some(way));
    }
}

/// What the last server said is in the report, whatever came since.
#[tokio::test]
async fn one_that_expires_afterwards_says_why_it_was_deferred() {
    let site = Site::new("unsubscribe-expired");
    let store = site.open().await;
    let (outbound, clock) = outbound();
    queue(&store, vec![external("user01@example.net")]).await;
    let claimed = claim(&outbound, &store).await;
    let results = all(&claimed, &deferred());
    let finished = outbound.finish(&store, &claimed, AT, results).await;
    finished.expect("recorded");
    drop(claimed);
    unsubscribe(&store, 1, UnsubscribeWay::Link).await;
    clock.elapse(Duration::from_secs(121 * 60 * 60));
    let expired = outbound.expire(&store, clock.now_unix_ms()).await;
    expired.expect("committed");
    let record = delivery_record(&store, delivery(1)).await;
    let record = record.expect("read").expect("there");
    assert_eq!(record.status, DeliveryStatus::Expired);
    let last = record.events.last().expect("one");
    assert_eq!(last.detail.answer.as_ref(), Some(deferred().answer()));
}

#[tokio::test]
async fn an_unsubscribe_by_an_old_message_brings_no_record_back() {
    let site = Site::new("unsubscribe-pruned");
    let store = site.open().await;
    let (outbound, clock) = outbound();
    queue(&store, vec![external("user01@example.net")]).await;
    let claimed = claim(&outbound, &store).await;
    let results = all(&claimed, &delivered());
    let finished = outbound.finish(&store, &claimed, AT, results).await;
    finished.expect("recorded");
    clock.elapse(DELIVERY_HISTORY_RETENTION + Duration::from_secs(60));
    let pruned = prune_history(&store, clock.now_unix_ms(), DELIVERY_HISTORY_RETENTION).await;
    pruned.expect("pruned");
    unsubscribe(&store, 1, UnsubscribeWay::Link).await;
    for table in ["delivery_records", "delivery_events"] {
        assert_eq!(count(&store, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn a_commit_of_list_mail_notes_its_external_recipients() {
    let site = Site::new("unsubscribe-known");
    let store = site.open().await;
    let to = || {
        vec![
            external("User01@example.net"),
            external("user01@EXAMPLE.net"),
            external("user02@example.net"),
            local("user03@example.org", &[1]),
        ]
    };
    try_queue(&store, leaving(b"x", to()))
        .await
        .expect("queued");
    assert_eq!(count(&store, "sending_recipients").await, 0);
    let list = || {
        let mut message = leaving(b"x", to());
        message.kind = SendingIdentityType::List;
        message
    };
    for _ in 0..2 {
        try_queue(&store, list()).await.expect("queued");
        assert_eq!(count(&store, "sending_recipients").await, 2);
    }
    let noted = store.read(QUEUE, |connection| {
        let mut select = connection.prepare("SELECT recipient FROM sending_recipients")?;
        let rows = select.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<BTreeSet<_>, _>>()
    });
    // As it was written last.
    let expected = ["user01@EXAMPLE.net", "user02@example.net"];
    let expected = expected.map(str::to_owned);
    assert_eq!(noted.await.expect("read"), expected.into());

    // Both or nothing.
    let gone = "ALTER TABLE outbound_messages RENAME TO gone";
    store.tamper(QUEUE, gone).await.expect("renamed");
    let mut other = list();
    other.recipients = vec![external("user04@example.net")];
    try_queue(&store, other).await.expect_err("no such table");
    assert_eq!(count(&store, "sending_recipients").await, 2);
}

/// A date that went back would have them forgotten while their links still work.
#[tokio::test]
async fn a_clock_that_is_behind_dates_no_recipient_back() {
    let day = milliseconds(Duration::from_secs(24 * 60 * 60));
    let site = Site::new("unsubscribe-clock");
    let clock = Arc::new(ManualClock::new(AT + 3 * day));
    let store = site.open_at(Arc::clone(&clock)).await;
    record_time(&store).await;
    clock.set(AT);
    let dates = || async {
        let read = store.read(QUEUE, |connection| {
            let mut select = connection.prepare("SELECT submitted_at FROM sending_recipients")?;
            let rows = select.query_map([], |row| row.get::<_, i64>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        });
        read.await.expect("read")
    };
    let send = || async {
        let mut message = leaving(b"x", vec![external("user01@example.net")]);
        assert_eq!(message.submitted_at_unix_ms, clock.now_unix_ms());
        message.kind = SendingIdentityType::List;
        try_queue(&store, message).await.expect("queued");
    };
    for when in ["a new one", "one that is known"] {
        send().await;
        assert_eq!(dates().await, [AT + 3 * day], "{when}");
    }
    let last = AT + 3 * day + milliseconds(SENDING_RECIPIENT_RETENTION);
    let pruned = prune_known_recipients(&store, last).await;
    pruned.expect("pruned");
    assert_eq!(dates().await.len(), 1);

    // By a clock that was ahead, they would be known for ever.
    let ahead = format!(
        "UPDATE sending_recipients SET submitted_at = {}",
        AT + 9 * day
    );
    store.tamper(QUEUE, ahead).await.expect("changed");
    send().await;
    assert_eq!(dates().await, [AT + 3 * day]);
}

#[tokio::test]
async fn a_body_is_spooled_without_the_fields_that_are_left_out() {
    let site = Site::new("unsubscribe-body");
    let store = site.open().await;
    let long = "a".repeat(200_000);
    let text =
        format!("X-Own: a\r\n b\r\nSubject: {long}\r\nx-own:c\r\n\r\nX-Own: of the text\r\n{long}");
    let to = vec![external("user01@example.net")];
    let message = try_queue(&store, leaving(text.as_bytes(), to)).await;
    let message = message.expect("queued");
    let rest = format!("Subject: {long}\r\n\r\nX-Own: of the text\r\n{long}");
    for (left_out, expected) in [(&[][..], &text), (&["X-Own"], &rest)] {
        let spooled = spool_outbound_body(&store, message, left_out).await;
        let spooled = spooled.expect("read");
        assert_eq!(spooled.size(), expected.len());
        let mut read = String::new();
        let mut reader = spooled.reader();
        reader.read_to_string(&mut read).expect("text");
        assert!(read == *expected, "{left_out:?}");
    }
}

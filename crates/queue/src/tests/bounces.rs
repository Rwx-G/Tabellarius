//! What a report of a receiver changes of a Delivery record.

use tabellarius_store::LifecycleRegistry;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{DeliveryId, SendingIdentityId};

use super::outbound::{all, claim, delivered, delivery, external, outbound, queue};
use super::*;
use crate::{
    AttemptResult, BounceRefused, BounceReport, DeliveryEvent, DeliveryStatus, EnhancedCode,
    EventDetail, OwnCause, Source, delivery_record, sent_delivery,
};

fn report(text: &str) -> BounceReport {
    let status = EnhancedCode {
        class: 5,
        subject: 1,
        detail: 1,
    };
    BounceReport {
        reporting_host: Some("relay.example.net".to_owned()),
        status: Some(status),
        code: Some(550),
        text: Some(text.to_owned()),
        ..BounceReport::default()
    }
}

/// The one recipient of a new message, after the attempt that gave `result`, if
/// there was any.
async fn after(store: &Store, number: u64, result: Option<AttemptResult>) -> DeliveryId {
    let (outbound, _) = outbound();
    queue(store, vec![external("User01@example.net")]).await;
    if let Some(result) = result {
        let claim = claim(&outbound, store).await;
        let finished = outbound.finish(store, &claim, AT, all(&claim, &result));
        finished.await.expect("set");
    }
    delivery(number)
}

/// Everything `queue.db` holds that an op wrote.
async fn dump(store: &Store) -> String {
    let lifecycle = LifecycleRegistry::builder(&registry()).build();
    let lifecycle = lifecycle.expect("lifecycle");
    store.logical_dump(QUEUE, &lifecycle).await.expect("dumped")
}

fn refused<T: std::fmt::Debug>(outcome: Result<T, QueueError>) -> BounceRefused {
    match outcome {
        Err(QueueError::BounceRefused(refused)) => refused,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn one_that_was_delivered_bounces_once_with_what_the_report_says() {
    let site = Site::new("bounce");
    let store = site.open().await;
    let id = after(&store, 1, Some(delivered())).await;
    let sent = sent_delivery(&store, id).await.expect("read");
    let sent = sent.expect("there");
    let identity = SendingIdentityId::from_allocated(NonZeroU64::MIN);
    assert_eq!(sent.source, Source::Identity(identity));
    assert_eq!(sent.address, "User01@example.net");
    assert_eq!(AddressKey::of("user01@example.net"), Some(sent.recipient));
    assert_eq!(sent.status, DeliveryStatus::Delivered);

    let bounced = outbound()
        .0
        .record_bounce(&store, id, AT + 5, report("gone"))
        .await;
    bounced.expect("recorded");
    let before = dump(&store).await;
    let again = outbound()
        .0
        .record_bounce(&store, id, AT + 6, report("gone"))
        .await;
    assert_eq!(refused(again), BounceRefused::FailedAlready);
    assert_eq!(dump(&store).await, before);
    store.close().await.expect("closed");

    let store = site.open().await;
    let record = delivery_record(&store, id).await.expect("read");
    let record = record.expect("there");
    assert_eq!(record.status, DeliveryStatus::BouncedAsync);
    let last = DeliveryEvent {
        kind: DeliveryStatus::BouncedAsync,
        at_unix_ms: AT + 5,
        detail: EventDetail {
            report: Some(Box::new(report("gone"))),
            ..EventDetail::default()
        },
    };
    assert_eq!(record.events.last(), Some(&last));
    let bounces = record.events.iter();
    let bounces = bounces.filter(|event| event.kind == DeliveryStatus::BouncedAsync);
    assert_eq!(bounces.count(), 1);
}

#[tokio::test]
async fn one_in_any_other_state_stays_as_it_is() {
    let site = Site::new("bounce-refused");
    let store = site.open().await;
    let own = crate::Answer::Own(OwnCause::NoMx);
    let cases = [
        (
            Some(AttemptResult::Refused(own.clone())),
            BounceRefused::FailedAlready,
        ),
        (None, BounceRefused::Waits),
    ];
    for (number, (result, expected)) in (1..).zip(cases) {
        let id = after(&store, number, result).await;
        let before = dump(&store).await;
        let outcome = outbound()
            .0
            .record_bounce(&store, id, AT, report("gone"))
            .await;
        assert_eq!(refused(outcome), expected);
        assert_eq!(dump(&store).await, before);
    }

    // The writer decides on the status alone, whatever led to it.
    let id = delivery(2);
    for status in DeliveryStatus::ALL {
        let code = u8::from(*status);
        let sql = format!("UPDATE delivery_records SET status = {code} WHERE id = 2");
        store.tamper(QUEUE, &sql).await.expect("written");
        let expected = match status {
            DeliveryStatus::Delivered => None,
            // The last one is no state either.
            DeliveryStatus::Submitted
            | DeliveryStatus::Queued
            | DeliveryStatus::Deferred
            | DeliveryStatus::Unsubscribed => Some(BounceRefused::Waits),
            _ => Some(BounceRefused::FailedAlready),
        };
        let outcome = outbound()
            .0
            .record_bounce(&store, id, AT, report("gone"))
            .await;
        match expected {
            None => outcome.expect("recorded"),
            Some(expected) => assert_eq!(refused(outcome), expected, "{status:?}"),
        }
    }

    let nobody = delivery(99);
    assert_eq!(sent_delivery(&store, nobody).await.expect("read"), None);
    let outcome = outbound()
        .0
        .record_bounce(&store, nobody, AT, report("gone"))
        .await;
    assert_eq!(refused(outcome), BounceRefused::NoSuchRecord);
}

#[test]
fn the_debug_of_a_report_shows_nothing_a_stranger_wrote() {
    let shown = format!("{:?}", report("user01@example.net is gone"));
    assert!(!shown.contains("example.net"), "{shown}");
    assert!(shown.contains("550"), "{shown}");
}

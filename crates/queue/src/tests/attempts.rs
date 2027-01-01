//! The addresses the tries went to.

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{DELIVERY_HISTORY_RETENTION, OUTBOUND_ANSWER_TEXT_MAX_BYTES};

use super::outbound::{all, claim, delivered, delivery, external, outbound, queue};
use super::*;
use crate::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt, AttemptDetail, AttemptSweep, Downgrade,
    OwnCause, Protection, Reply, attempts, prune_history, record_attempts,
};

const DAY: i64 = 24 * 3_600_000;

fn attempt(delivery: DeliveryId, tried: u32, host: u8, answer: Option<Answer>) -> Attempt {
    Attempt {
        delivery,
        tried,
        at_unix_ms: AT,
        detail: AttemptDetail {
            mx: format!("mx{host}.example.net"),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)),
            source: None,
            protection: Protection::Undecided,
            policy: AppliedPolicy::None,
            answer,
        },
    }
}

/// The rows of every server hold these codes.
#[test]
fn a_cause_and_what_an_attempt_met_keep_their_codes() {
    let known: Vec<(u8, OwnCause)> = (0..=u8::MAX)
        .filter_map(|code| Some((code, OwnCause::try_from(code).ok()?)))
        .collect();
    assert_eq!(
        known,
        [
            (1, OwnCause::NotReached),
            (2, OwnCause::NoMx),
            (3, OwnCause::OnlyOurselves),
            (4, OwnCause::MessageTooLarge),
            (5, OwnCause::ExtensionMissing),
            (6, OwnCause::DomainAbsent),
            (7, OwnCause::NoAddress),
            (8, OwnCause::NoDnsAnswer),
            (9, OwnCause::ConnectionLost),
            (10, OwnCause::TlsFailed),
            (11, OwnCause::Utf8Missing),
            (12, OwnCause::Internal),
            (13, OwnCause::LineEnds),
            (16, OwnCause::DkimKeysUnusable),
        ]
    );
    assert_eq!(u8::from(Downgrade::NotOffered), 1);
    assert_eq!(u8::from(Downgrade::NoExtensions), 2);
    assert_eq!(u8::from(AppliedPolicy::None), 1);
}

#[test]
fn a_cause_says_by_its_class_whether_it_is_final() {
    let code = |cause: OwnCause, is_final| {
        let code = cause.enhanced(is_final);
        (code.class, code.subject, code.detail)
    };
    for &cause in OwnCause::ALL {
        let (now, for_good) = (code(cause, false), code(cause, true));
        assert_eq!((now.0, for_good.0), (4, 5), "{cause:?}");
        assert_eq!((now.1, now.2), (for_good.1, for_good.2), "{cause:?}");
    }
    assert_eq!(code(OwnCause::NoMx, true), (5, 1, 10));
}

#[tokio::test]
async fn the_addresses_of_each_try_are_read_back_in_their_order() {
    let site = Site::new("attempts");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    let long = Answer::from(Reply {
        host: "mx2.example.net".into(),
        command: AnsweredCommand::Connect,
        code: 554,
        enhanced: None,
        text: "x".repeat(OUTBOUND_ANSWER_TEXT_MAX_BYTES + 1),
        remote_id: None,
    });
    let mut secured = attempt(delivery(1), 2, 1, Some(Answer::Own(OwnCause::TlsFailed)));
    secured.detail.protection = Protection::Tls {
        version: "TLSv1.3".to_owned(),
        group: Some("X25519".to_owned()),
    };
    secured.detail.source = Some(Ipv4Addr::new(192, 0, 2, 200).into());
    let mut plain = attempt(delivery(1), 2, 3, None);
    plain.detail.protection = Protection::Plaintext(Downgrade::NoExtensions);
    let first = attempt(delivery(1), 1, 9, None);
    let cut = attempt(delivery(1), 2, 2, Some(long));
    let of_another = attempt(delivery(2), 1, 7, None);
    for rows in [
        vec![secured.clone(), of_another.clone(), cut],
        vec![plain.clone(), first.clone()],
    ] {
        // Each is committed with its turn of the journal.
        clock.elapse(JOURNAL_COMMIT_INTERVAL);
        record_attempts(&store, rows).await.expect("recorded");
    }
    let found = attempts(&store, delivery(1)).await.expect("read");
    let [one, two, three, four] = found.as_slice() else {
        panic!("{found:?}");
    };
    assert_eq!((one, two, four), (&first, &secured, &plain));
    let Some(Answer::Reply(reply)) = &three.detail.answer else {
        panic!("{three:?}");
    };
    assert_eq!(reply.text.len(), OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    let other = attempts(&store, delivery(2)).await.expect("read");
    assert_eq!(other, [of_another]);
    let shown = format!("{found:?}");
    assert!(!shown.contains("example.net") && !shown.contains("192.0.2"));
}

#[tokio::test]
async fn the_attempts_go_once_their_delivery_record_is_gone() {
    let site = Site::new("attempts-pruned");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    let (outbound, _) = outbound();
    for address in ["a@example.net", "b@example.com"] {
        queue(&store, vec![external(address)]).await;
    }
    // The first message closes, and the other waits.
    let ended = claim(&outbound, &store).await;
    let results = all(&ended, &delivered());
    let gone = ended.recipients[0].delivery;
    let finished = outbound.finish(&store, &ended, AT, results).await;
    finished.expect("committed");
    let waits = claim(&outbound, &store).await.recipients[0].delivery;
    clock.elapse(JOURNAL_COMMIT_INTERVAL);
    let rows = vec![attempt(gone, 1, 1, None), attempt(waits, 1, 1, None)];
    record_attempts(&store, rows).await.expect("recorded");

    let mut sweep = AttemptSweep::default();
    sweep.go_on(&store).await.expect("swept");
    assert_eq!(count(&store, "outbound_attempts").await, 2);
    let later = AT + i64::try_from(DELIVERY_HISTORY_RETENTION.as_millis()).expect("small") + DAY;
    let pruned = prune_history(&store, later, DELIVERY_HISTORY_RETENTION).await;
    pruned.expect("pruned");
    clock.elapse(JOURNAL_COMMIT_INTERVAL);
    sweep.go_on(&store).await.expect("swept");
    assert!(attempts(&store, gone).await.expect("read").is_empty());
    assert_eq!(attempts(&store, waits).await.expect("read").len(), 1);
}

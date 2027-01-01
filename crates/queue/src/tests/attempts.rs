//! The addresses the tries went to.

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    DANE_RECORDS_RECORDED_MAX, DELIVERY_HISTORY_RETENTION, MTA_STS_FAILURE_MAX_CHARS,
    OUTBOUND_ANSWER_TEXT_MAX_BYTES,
};
use tabellarius_types::text::is_one_line;

use super::outbound::{all, claim, delivered, delivery, external, outbound, queue};
use super::*;
use crate::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt, AttemptDetail, AttemptSweep, Downgrade,
    FallbackCause, OwnCause, PolicyMode, Protection, Reply, TlsFailure, TlsFailureKind,
    TlsFallback, TlsWay, attempts, prune_history, record_attempts,
};

const DAY: i64 = 24 * 3_600_000;

pub(super) fn attempt(
    delivery: DeliveryId,
    tried: u32,
    host: u8,
    answer: Option<Answer>,
) -> Attempt {
    Attempt {
        delivery,
        tried,
        at_unix_ms: AT,
        detail: AttemptDetail {
            mx: format!("mx{host}.example.net"),
            address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host))),
            source: None,
            way: TlsWay::Offered,
            protection: Protection::Undecided,
            policy: AppliedPolicy::None,
            failure: None,
            policy_failure: None,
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
            (14, OwnCause::MtaStsUnmet),
            (15, OwnCause::MtaStsUnknown),
            (16, OwnCause::DkimKeysUnusable),
            (17, OwnCause::DaneUnmet),
            (18, OwnCause::DaneUnknown),
            (19, OwnCause::NoTurn),
        ]
    );
    assert_eq!(u8::from(Downgrade::NotOffered), 1);
    assert_eq!(u8::from(Downgrade::NoExtensions), 2);
    assert_eq!(u8::from(Downgrade::Fallback), 3);
    assert_eq!(u8::from(FallbackCause::Failure), 1);
    assert_eq!(u8::from(FallbackCause::Memory), 2);
    assert_eq!(u8::from(TlsFallback::Classical), 1);
    assert_eq!(u8::from(TlsFallback::Plaintext), 2);
    assert_eq!(u8::from(PolicyMode::Testing), 1);
    assert_eq!(u8::from(PolicyMode::Enforce), 2);
    // With the names of RFC 8460, section 4.3.
    let kinds = TlsFailureKind::ALL.iter();
    let kinds: Vec<_> = kinds
        .map(|&kind| (u8::from(kind), kind.report_name()))
        .collect();
    assert_eq!(
        kinds,
        [
            (1, Some("starttls-not-supported")),
            (2, Some("certificate-host-mismatch")),
            (3, Some("certificate-expired")),
            (4, Some("certificate-not-trusted")),
            (5, Some("validation-failure")),
            (6, Some("sts-policy-fetch-error")),
            (7, Some("sts-policy-invalid")),
            (8, Some("sts-webpki-invalid")),
            (9, None),
            (10, Some("tlsa-invalid")),
            (11, Some("dnssec-invalid")),
        ]
    );
}

/// A server of an earlier build wrote this one, with version 1.
#[test]
fn a_row_from_before_the_policies_is_read() {
    let mut row = vec![1, 14];
    row.extend(b"mx.example.net");
    // IPv4, no source, a protection that was not settled, no policy, and an
    // answer of our own with the code of `NotReached`.
    row.extend([0, 192, 0, 2, 1, 0, 0, 1, 1, 1, 1]);
    let read = AttemptDetail::from_row(&row).expect("read");
    let expected = AttemptDetail {
        mx: "mx.example.net".to_owned(),
        answer: Some(Answer::Own(OwnCause::NotReached)),
        ..attempt(delivery(1), 1, 1, None).detail
    };
    assert_eq!(read, expected);
    assert!(AttemptDetail::from_row(&[4, 0]).is_err());
}

/// A server of an earlier build wrote this one, with version 2.
#[test]
fn a_row_from_before_the_fallbacks_is_read() {
    let mut row = vec![2, 14];
    row.extend(b"mx.example.net");
    // An address of IPv4, no source, no TLS for it was not offered, the policy
    // `a` of `b.example` in the mode `testing`.
    row.extend([1, 0, 192, 0, 2, 1, 0, 1, 1, 1, 9]);
    row.extend(b"b.example");
    row.extend([1, b'a', 1]);
    // The server offers no `STARTTLS`, for the reason `c`, its policy was had,
    // and no answer.
    row.extend([1, 1, 1, b'c', 0, 0]);
    let read = AttemptDetail::from_row(&row).expect("read");
    let expected = AttemptDetail {
        mx: "mx.example.net".to_owned(),
        protection: Protection::Plaintext(Downgrade::NotOffered),
        policy: AppliedPolicy::MtaSts {
            domain: "b.example".to_owned(),
            id: "a".to_owned(),
            mode: PolicyMode::Testing,
        },
        failure: Some(TlsFailure::new(TlsFailureKind::StartTlsNotSupported, "c")),
        ..attempt(delivery(1), 1, 1, None).detail
    };
    assert_eq!(read, expected);
}

#[test]
fn the_records_of_a_server_are_kept_as_far_as_there_is_room() {
    let whole = format!("3 1 2 {}", "ab".repeat(64));
    let long = format!("{whole}cd");
    let records = [whole.clone(), long].into_iter().cycle();
    let many = records.take(2 * DANE_RECORDS_RECORDED_MAX);
    let AppliedPolicy::Dane { base, records } = AppliedPolicy::dane("mx.example.net", many) else {
        panic!("another policy");
    };
    assert_eq!(base, "mx.example.net");
    assert_eq!(records, vec![whole; DANE_RECORDS_RECORDED_MAX]);
}

#[test]
fn a_reason_is_one_short_line() {
    let long = format!("a\r\n{}", "\u{e9}".repeat(MTA_STS_FAILURE_MAX_CHARS));
    let failure = TlsFailure::new(TlsFailureKind::ValidationFailure, &long);
    assert_eq!(failure.reason.chars().count(), MTA_STS_FAILURE_MAX_CHARS);
    assert!(is_one_line(&failure.reason));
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
    secured.detail.way = TlsWay::Classical(FallbackCause::Failure);
    secured.detail.source = Some(Ipv4Addr::new(192, 0, 2, 200).into());
    let mut plain = attempt(delivery(1), 2, 3, None);
    plain.detail.protection = Protection::Plaintext(Downgrade::NoExtensions);
    plain.detail.way = TlsWay::Plaintext(FallbackCause::Memory);
    plain.detail.policy = AppliedPolicy::MtaSts {
        domain: "example.net".to_owned(),
        id: "1".to_owned(),
        mode: PolicyMode::Testing,
    };
    let failure = |kind| Some(TlsFailure::new(kind, "of mx3.example.net"));
    plain.detail.failure = failure(TlsFailureKind::StartTlsNotSupported);
    plain.detail.policy_failure = failure(TlsFailureKind::StsPolicyFetch);
    let mut first = attempt(delivery(1), 1, 9, None);
    first.detail.address = None;
    let records = ["3 1 1 0a0b".to_owned()];
    first.detail.policy = AppliedPolicy::dane("mx9.example.net", records.into_iter());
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

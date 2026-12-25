//! The rejection log in a real store.

use super::*;
use crate::findings::ServerReport;
use crate::refusal::HardSignal;
use crate::test_support::{AT, Site};

const SCORE: RefusalReason = RefusalReason::ScoreTooHigh;

fn findings() -> ServerFindings {
    let mut findings = ServerFindings::default();
    let report = ServerReport::new().signal("listed", Score::points(20), Some("zone.example.net"));
    findings.add("lists", Ok(report));
    findings
}

async fn refuse(site: &Site, at: i64, reason: RefusalReason, network: &str, sender: &str) {
    let rejection = Rejection {
        at_unix_ms: at,
        reason,
        client: Some(format!("client-of-{network}")),
        network: Some(network.to_owned()),
        sender: Some(sender),
        recipients: vec!["user01@example.org", "user02@example.org"],
        findings: &findings(),
    };
    let logged = log_rejection(site.store(), rejection).await;
    logged.expect("handed over");
}

async fn found(site: &Site, query: RejectionQuery) -> Vec<LoggedRejection> {
    let (mut found, mut after) = (Vec::new(), None);
    loop {
        let page = rejections(site.store(), query.clone(), after).await;
        let page = page.expect("read");
        assert!(page.rejections.len() <= REJECTIONS_PER_PAGE);
        found.extend(page.rejections);
        after = page.next;
        if after.is_none() {
            return found;
        }
    }
}

fn detailed(rows: &[LoggedRejection]) -> usize {
    let rows = rows.iter();
    rows.filter(|row| matches!(row.of, Logged::One(_))).count()
}

#[tokio::test]
async fn a_flood_does_not_hide_the_refusal_another_sender_suffers() {
    let mut site = Site::open("flood").await;
    let (share, others) = (REJECTIONS_PER_NETWORK_PER_HOUR, 7);
    for place in 0..share + others {
        // A server that starts again gives nobody another budget.
        if place == share / 2 {
            site.commit().await;
            site.start_again().await;
        }
        refuse(
            &site,
            AT + 1 + i64::from(place),
            SCORE,
            "flooding",
            "a@example.net",
        )
        .await;
    }
    refuse(&site, AT + 100, SCORE, "another", "user03@example.com").await;
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    assert_eq!(detailed(&rows), share as usize + 1);
    let last = rows.last().expect("rows");
    assert_eq!(
        (last.at_unix_ms, &last.of),
        (AT, &Logged::Others),
        "{rows:?}"
    );
    assert_eq!(last.count, u64::from(others));
    let of_the_other = RejectionQuery {
        sender_domain: Some("EXAMPLE.com".to_owned()),
        ..RejectionQuery::default()
    };
    assert_eq!(found(&site, of_the_other).await.len(), 1);

    // The next hour has its own.
    refuse(&site, AT + HOUR_MS, SCORE, "flooding", "a@example.net").await;
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    assert_eq!(detailed(&rows), share as usize + 2);
}

#[tokio::test]
async fn an_hour_has_so_many_rows_and_a_count_for_each_reason() {
    let site = Site::open("budget").await;
    let hard = RefusalReason::Hard(HardSignal::DmarcReject);
    for place in 0..REJECTIONS_PER_HOUR {
        let network = format!("n{}", place / REJECTIONS_PER_NETWORK_PER_HOUR);
        refuse(&site, AT, SCORE, &network, "a@example.net").await;
    }
    for (reason, times) in [(SCORE, 3), (hard, 2)] {
        for _ in 0..times {
            refuse(&site, AT + 1, reason, "late", "a@example.net").await;
        }
    }
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    assert_eq!(detailed(&rows), REJECTIONS_PER_HOUR as usize);
    let of = |reason: RefusalReason| {
        let rows = rows.iter().filter(|row| row.reason == reason.code());
        rows.filter(|row| row.of == Logged::Others)
            .map(|row| row.count)
            .collect::<Vec<_>>()
    };
    assert_eq!((of(SCORE), of(hard)), (vec![3], vec![2]));
    let only = RejectionQuery {
        reason: Some(hard.code().to_owned()),
        ..RejectionQuery::default()
    };
    assert_eq!(found(&site, only).await.len(), 1);
}

#[tokio::test]
async fn a_refusal_is_found_by_what_it_says() {
    let site = Site::open("search").await;
    refuse(&site, AT, SCORE, "n1", "User03@Example.NET").await;
    refuse(&site, AT + 1_000, SCORE, "n2", "user04@example.com").await;
    site.commit().await;
    let count = async |query| found(&site, query).await.len();
    let all = RejectionQuery::default();
    for (query, expected) in [
        (all.clone(), 2),
        (
            RejectionQuery {
                since_unix_ms: Some(AT + 1),
                ..all.clone()
            },
            1,
        ),
        (
            RejectionQuery {
                until_unix_ms: Some(AT),
                ..all.clone()
            },
            0,
        ),
        (
            RejectionQuery {
                until_unix_ms: Some(AT + 1),
                ..all.clone()
            },
            1,
        ),
        (
            RejectionQuery {
                sender_domain: Some("example.net".to_owned()),
                ..all.clone()
            },
            1,
        ),
        (
            RejectionQuery {
                sender_domain: Some("ample.net".to_owned()),
                ..all.clone()
            },
            0,
        ),
        (
            RejectionQuery {
                recipient: Some("USER02@example.org".to_owned()),
                ..all.clone()
            },
            2,
        ),
        (
            RejectionQuery {
                recipient: Some("user03@example.net".to_owned()),
                ..all.clone()
            },
            0,
        ),
    ] {
        assert_eq!(count(query.clone()).await, expected, "{query:?}");
    }
    let rows = found(&site, all).await;
    let Logged::One(latest) = &rows[0].of else {
        panic!("a refusal");
    };
    assert_eq!(latest.sender.as_deref(), Some("user04@example.com"));
    assert_eq!(latest.client.as_deref(), Some("client-of-n2"));
    assert_eq!(latest.signals, findings().signals());
    assert_eq!(latest.score, Score::points(20));
    assert!(
        !format!("{rows:?}").contains('@'),
        "no address in a debug form"
    );
}

#[tokio::test]
async fn the_details_fit_whatever_the_peer_said() {
    let site = Site::open("details").await;
    let address = format!("{}@example.org", "a".repeat(INBOUND_ADDRESS_MAX_BYTES - 12));
    let mut findings = ServerFindings::default();
    for layer in ["a", "b", "c"] {
        let mut report = ServerReport::new();
        for _ in 0..20 {
            report = report.signal(&"n".repeat(90), Score::points(1), Some(&"d".repeat(900)));
        }
        findings.add(layer, Ok(report));
    }
    let rejection = Rejection {
        at_unix_ms: AT,
        reason: SCORE,
        client: None,
        network: None,
        sender: Some(&address),
        recipients: vec![&address; 100],
        findings: &findings,
    };
    let bytes = rejection.details().expect("encoded");
    assert!(
        bytes.len() <= REJECTION_DETAILS_MAX_BYTES,
        "{}",
        bytes.len()
    );
    log_rejection(site.store(), rejection)
        .await
        .expect("logged");
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    let Logged::One(details) = &rows[0].of else {
        panic!("a refusal");
    };
    let recipients = details.recipients.len();
    assert!(recipients > 0);
    assert_eq!(recipients + details.recipients_left_out as usize, 100);
    assert!(!details.signals.is_empty());
    assert!(details.signals.iter().all(|one| one.detail.is_none()));
    assert_eq!(
        details.signals.len() + details.signals_left_out as usize,
        60
    );
    assert_eq!(details.score, Score::points(60));
}

#[tokio::test]
async fn the_oldest_rows_go_first() {
    let site = Site::open("prune").await;
    for place in 0..5 {
        refuse(&site, AT + place, SCORE, "n", "a@example.net").await;
    }
    site.commit().await;
    let retention = i64::try_from(REJECTION_LOG_RETENTION.as_millis()).expect("in range");
    prune_rejections(site.store(), AT + 2 + retention)
        .await
        .expect("handed over");
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    let left: Vec<_> = rows.iter().map(|row| row.at_unix_ms).collect();
    assert_eq!(left, [AT + 4, AT + 3]);
}

/// A row written by a build that knows another format does not hide the others.
#[test]
fn details_of_another_format_are_said_to_be_unreadable() {
    assert_eq!(Logged::of(None), Logged::Others);
    for bytes in [&[][..], &[DETAILS_V1 + 1, 0], &[DETAILS_V1, 7]] {
        assert_eq!(Logged::of(Some(bytes)), Logged::Unreadable);
    }
}

/// The rows keep the bytes they were written with.
#[test]
fn the_first_format_of_the_details_is_read_as_it_was() {
    let details = Rejection {
        at_unix_ms: AT,
        reason: SCORE,
        client: Some("peer-0011".to_owned()),
        network: Some("peer-2233".to_owned()),
        sender: Some("user03@example.net"),
        recipients: vec!["user01@example.org"],
        findings: &findings(),
    };
    let bytes = details.details().expect("encoded");
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex,
        include_str!("../tests/fixtures/rejection.v1.hex").trim_ascii_end()
    );
    let read = details_of(&bytes).expect("read");
    assert_eq!(read.signals, findings().signals());
    assert_eq!(read.recipients, ["user01@example.org"]);
}

async fn tamper(site: &Site, sql: String) {
    let altered = site.store().tamper(DatabaseName::Global, &sql).await;
    altered.expect("altered");
}

/// Rows of others, one a millisecond from `at` on, that count `count` each.
async fn insert_counts(site: &Site, rows: u32, at: i64, reason: &str) {
    let sql = format!(
        "WITH RECURSIVE n (n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n < {rows} - 1)
         INSERT INTO spam_rejections (at, reason, count) SELECT {at} + n, '{reason}', 1 FROM n"
    );
    tamper(site, sql).await;
}

/// A client nobody knows gives no network to count by.
#[tokio::test]
async fn the_refusals_of_unknown_clients_share_one_budget() {
    let site = Site::open("no-network").await;
    let findings = findings();
    for _ in 0..=REJECTIONS_PER_NETWORK_PER_HOUR {
        let rejection = Rejection {
            at_unix_ms: AT,
            reason: SCORE,
            client: None,
            network: None,
            sender: None,
            recipients: Vec::new(),
            findings: &findings,
        };
        log_rejection(site.store(), rejection)
            .await
            .expect("logged");
    }
    refuse(&site, AT, SCORE, "known", "a@example.net").await;
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    let share = REJECTIONS_PER_NETWORK_PER_HOUR as usize;
    assert_eq!(detailed(&rows), share + 1);
}

/// The hours that come after take nothing of the budget of this one.
#[tokio::test]
async fn a_clock_that_steps_back_finds_the_budget_of_its_hour() {
    let site = Site::open("steps-back").await;
    for _ in 0..REJECTIONS_PER_NETWORK_PER_HOUR {
        refuse(&site, AT + HOUR_MS, SCORE, "one", "a@example.net").await;
    }
    for at in [AT + HOUR_MS - 1, AT + HOUR_MS + 5, AT + 1, AT + HOUR_MS] {
        refuse(&site, at, SCORE, "one", "a@example.net").await;
    }
    site.commit().await;
    let rows = found(&site, RejectionQuery::default()).await;
    let at = |of: fn(&Logged) -> bool| {
        let rows = rows.iter().filter(|row| of(&row.of));
        rows.map(|row| (row.at_unix_ms - AT, row.count))
            .collect::<Vec<_>>()
    };
    let earlier: Vec<_> = at(|of| matches!(of, Logged::One(_)))
        .into_iter()
        .filter(|(at, _)| *at < HOUR_MS)
        .collect();
    assert_eq!(earlier, [(HOUR_MS - 1, 1), (1, 1)]);
    assert_eq!(at(|of| *of == Logged::Others), [(HOUR_MS, 2)]);
}

/// The row of an hour is dated its start, and is of all its moments.
#[tokio::test]
async fn the_count_of_an_hour_is_found_from_any_moment_of_it() {
    let site = Site::open("since").await;
    insert_counts(&site, 1, AT, SCORE.code()).await;
    for (since, expected) in [
        (AT, 1),
        (AT + 1, 1),
        (AT + HOUR_MS - 1, 1),
        (AT + HOUR_MS, 0),
        (i64::MIN, 1),
    ] {
        let query = RejectionQuery {
            since_unix_ms: Some(since),
            ..RejectionQuery::default()
        };
        assert_eq!(found(&site, query).await.len(), expected, "{since}");
    }
}

#[tokio::test]
async fn a_page_has_so_many_rows_and_looks_at_so_many() {
    let site = Site::open("pages").await;
    let (shown, read) = (REJECTIONS_PER_PAGE, REJECTIONS_READ_PER_PAGE);
    insert_counts(&site, read + 1, AT, SCORE.code()).await;
    let all = RejectionQuery::default();
    let page = rejections(site.store(), all, None).await.expect("read");
    assert_eq!(page.rejections.len(), shown);
    let last = page.rejections.last().expect("rows").at_unix_ms;
    assert_eq!(page.next.expect("others").at_unix_ms, last);

    // None of them has a sender. The page says so far it looked.
    let of_nobody = RejectionQuery {
        sender_domain: Some("example.net".to_owned()),
        ..RejectionQuery::default()
    };
    let page = rejections(site.store(), of_nobody.clone(), None).await;
    let page = page.expect("read");
    assert_eq!(page.rejections, []);
    let next = page.next.expect("one is left");
    assert_eq!(next.at_unix_ms, AT + 1);
    let page = rejections(site.store(), of_nobody, Some(next)).await;
    let page = page.expect("read");
    assert_eq!((page.rejections.len(), page.next), (0, None));
}

#[tokio::test]
async fn a_long_log_loses_its_oldest_rows_first() {
    let site = Site::open("long-prune").await;
    let retention = i64::try_from(REJECTION_LOG_RETENTION.as_millis()).expect("in range");
    let (batch, left) = (REJECTIONS_PER_PRUNE, 3);
    insert_counts(&site, batch + left, AT, SCORE.code()).await;
    let now = AT + i64::from(batch + left) + retention;
    for expected in [left as usize, 0] {
        prune_rejections(site.store(), now)
            .await
            .expect("handed over");
        site.commit().await;
        let rows = found(&site, RejectionQuery::default()).await;
        assert_eq!(rows.len(), expected);
        let oldest = AT + i64::from(batch);
        assert!(rows.iter().all(|row| row.at_unix_ms >= oldest));
    }
}

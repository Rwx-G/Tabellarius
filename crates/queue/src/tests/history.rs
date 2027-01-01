//! What a search of the Delivery history finds, page by page, and a record as one
//! sequence.

use std::collections::BTreeSet;
use std::time::Instant;

use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    DELIVERIES_PER_PAGE, DELIVERIES_READ_PER_PAGE, DELIVERY_STEPS_PAGE_MAX_BYTES,
    DELIVERY_STEPS_PER_PAGE, OUTBOUND_ANSWER_TEXT_MAX_BYTES, OUTBOUND_RETRY_PAUSES,
    SENDING_QUEUE_EXPIRY_MAX,
};

use super::attempts::attempt;
use super::outbound::{
    EXPIRES, all, claim_at, delivery, external, outbound, queue, record_time, reply,
};
use super::*;
use crate::{
    Answer, AttemptResult, BounceReport, DeliveryEvent, DeliveryHistory, DeliveryStatus,
    DeliveryStep, EventDetail, HistoryPosition, HistoryQuery, InvalidPlace, OwnCause, Source,
    StepPosition, read_delivery, record_attempts, search_history,
};

fn identity(number: u64) -> Source {
    let number = NonZeroU64::new(number).expect("not zero");
    Source::Identity(SendingIdentityId::from_allocated(number))
}

fn key(address: &str) -> Option<AddressKey> {
    Some(AddressKey::of(address).expect("an address"))
}

/// A record of the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    id: i64,
    identity: u64,
    /// The number of its recipient.
    recipient: u64,
    at: i64,
    status: DeliveryStatus,
}

fn address(recipient: u64) -> String {
    format!("User{recipient}@example.net")
}

async fn insert(store: &Store, rows: &[Row]) {
    for rows in rows.chunks(500) {
        let values: Vec<_> = rows
            .iter()
            .map(|row| {
                let (address, status) = (address(row.recipient), u8::from(row.status));
                let key = address.to_lowercase();
                let (id, identity, at) = (row.id, row.identity, row.at);
                format!("({id}, 1, {identity}, '{address}', '{key}', {at}, {status}, {at})")
            })
            .collect();
        let sql = format!(
            "INSERT INTO delivery_records (id, origin, submitter, recipient, recipient_key,
                    submitted_at, status, status_at) VALUES {}",
            values.join(",")
        );
        store.tamper(QUEUE, sql).await.expect("inserted");
    }
}

/// The ids `query` finds over all its pages, with how many pages there were.
/// `between` runs after each page.
async fn walk(
    store: &Store,
    query: &HistoryQuery,
    mut between: impl AsyncFnMut(usize),
) -> (Vec<i64>, usize) {
    let (mut found, mut after, mut pages) = (Vec::new(), None, 0);
    loop {
        let page = search_history(store, query.clone(), after).await;
        let page = page.expect("read");
        assert!(page.deliveries.len() <= DELIVERIES_PER_PAGE);
        pages += 1;
        let ids = page.deliveries.iter().map(|one| one.id.allocated().get());
        found.extend(ids.map(u64::cast_signed));
        if page.next.is_none() {
            return (found, pages);
        }
        assert!(page.next < Some(after.unwrap_or(END)), "it goes on");
        after = page.next;
        between(pages).await;
    }
}

const END: HistoryPosition = HistoryPosition {
    at_unix_ms: i64::MAX,
    id: i64::MAX,
};

/// What the model finds: every row by every filter.
fn expected(rows: &[Row], query: &HistoryQuery) -> Vec<i64> {
    let mut found: Vec<_> = rows
        .iter()
        .filter(|row| query.source.is_none_or(|it| it == identity(row.identity)))
        .filter(|row| {
            let wanted = query.recipient.as_ref();
            wanted.is_none_or(|it| Some(it) == key(&address(row.recipient)).as_ref())
        })
        .filter(|row| query.since_unix_ms.is_none_or(|since| row.at >= since))
        .filter(|row| query.until_unix_ms.is_none_or(|until| row.at < until))
        .filter(|row| query.status.is_none_or(|status| row.status == status))
        .collect();
    found.sort_by_key(|row| std::cmp::Reverse((row.at, row.id)));
    found.into_iter().map(|row| row.id).collect()
}

/// Every combination of filters, by the bits of a number.
fn queries() -> Vec<HistoryQuery> {
    let filters = (0..32_u32).map(|bits| {
        let has = |bit: u32| bits & (1 << bit) != 0;
        HistoryQuery {
            source: has(0).then(|| identity(2)),
            recipient: has(1).then(|| key("\"USER1\"@Example.NET")).flatten(),
            since_unix_ms: has(2).then_some(AT + 2),
            until_unix_ms: has(3).then_some(AT + 7),
            status: has(4).then_some(DeliveryStatus::Deferred),
        }
    });
    filters.collect()
}

/// A generator of numbers that look random, the same each time.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005);
        self.0 = self.0.wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % end
    }

    fn row(&mut self, id: i64, moments: std::ops::Range<i64>) -> Row {
        let statuses = [DeliveryStatus::Deferred, DeliveryStatus::Delivered];
        let length = (moments.end - moments.start).cast_unsigned();
        Row {
            id,
            identity: 1 + self.below(3),
            recipient: 1 + self.below(2),
            at: AT + moments.start + self.below(length).cast_signed(),
            status: statuses[usize::try_from(self.below(2)).expect("small")],
        }
    }
}

#[tokio::test]
async fn every_combination_of_filters_finds_what_a_simple_model_does() {
    let site = Site::new("history-model");
    let store = site.open().await;
    let mut numbers = Numbers(7);
    let rows: Vec<_> = (1..=1_200).map(|id| numbers.row(id, 0..10)).collect();
    insert(&store, &rows).await;
    for query in queries() {
        let (found, pages) = walk(&store, &query, async |_| ()).await;
        assert_eq!(found, expected(&rows, &query), "{query:?}");
        assert_eq!(
            pages,
            found.len().div_ceil(DELIVERIES_PER_PAGE),
            "{query:?}"
        );
    }
}

/// What came after the first page is not found, what goes is not either, and what
/// was there all the time is found once.
#[tokio::test]
async fn pages_hold_while_records_come_and_go() {
    let site = Site::new("history-moves");
    let store = site.open().await;
    let mut numbers = Numbers(11);
    for (place, query) in queries().into_iter().enumerate() {
        let emptied = store.tamper(QUEUE, "DELETE FROM delivery_records");
        emptied.await.expect("emptied");
        let rows: Vec<_> = (1..=600).map(|id| numbers.row(id, 0..10)).collect();
        insert(&store, &rows).await;
        let (mut next_id, mut gone) = (601, BTreeSet::new());
        let (found, _) = walk(&store, &query, async |_| {
            let come: Vec<_> = (next_id..next_id + 20)
                .map(|id| numbers.row(id, 10..12))
                .collect();
            next_id += 20;
            insert(&store, &come).await;
            let pruned = numbers.below(600).cast_signed() + 1;
            gone.insert(pruned);
            let pruned = format!("DELETE FROM delivery_records WHERE id = {pruned}");
            store.tamper(QUEUE, pruned).await.expect("pruned");
        })
        .await;
        let once: BTreeSet<_> = found.iter().collect();
        assert_eq!(once.len(), found.len(), "{place}: one is found twice");
        let found: Vec<_> = found.into_iter().filter(|id| !gone.contains(id)).collect();
        let mut expected = expected(&rows, &query);
        expected.retain(|id| !gone.contains(id));
        assert_eq!(found, expected, "{query:?}");
    }
}

#[tokio::test]
async fn records_of_one_moment_are_each_on_one_page() {
    let site = Site::new("history-moment");
    let store = site.open().await;
    let row = |id| Row {
        id,
        identity: 1,
        recipient: 1,
        at: AT,
        status: DeliveryStatus::Delivered,
    };
    insert(&store, &(1..=120).map(row).collect::<Vec<_>>()).await;
    let (found, pages) = walk(&store, &HistoryQuery::default(), async |_| ()).await;
    assert_eq!(found, (1..=120).rev().collect::<Vec<_>>());
    assert_eq!(pages, 3);
}

/// No page reads more than it may, so one that finds nothing has others after it.
#[tokio::test]
async fn a_rare_status_is_found_over_several_pages() {
    let site = Site::new("history-rare");
    let store = site.open().await;
    let read = i64::from(DELIVERIES_READ_PER_PAGE);
    let rows: Vec<_> = (1..=2 * read + 1)
        .map(|id| Row {
            id,
            identity: 1,
            recipient: 1,
            at: AT + id,
            status: match id {
                1 => DeliveryStatus::Expired,
                _ => DeliveryStatus::Delivered,
            },
        })
        .collect();
    insert(&store, &rows).await;
    let query = HistoryQuery {
        status: Some(DeliveryStatus::Expired),
        ..HistoryQuery::default()
    };
    let first = search_history(&store, query.clone(), None).await;
    let first = first.expect("read");
    assert!(first.deliveries.is_empty());
    let expected = HistoryPosition {
        at_unix_ms: AT + read + 2,
        id: read + 2,
    };
    assert_eq!(first.next, Some(expected));
    assert_eq!(walk(&store, &query, async |_| ()).await, (vec![1], 3));
}

#[tokio::test]
async fn a_recipient_is_compared_by_its_key_and_shown_as_it_was_written() {
    let site = Site::new("history-recipient");
    let store = site.open().await;
    for address in ["User01@example.net", "user01+a@example.net"] {
        queue(&store, vec![external(address)]).await;
    }
    for (asked, found) in [
        ("\"User01\"@EXAMPLE.net", &["User01@example.net"][..]),
        ("USER01+A@example.net", &["user01+a@example.net"]),
        ("user01+b@example.net", &[]),
    ] {
        let query = HistoryQuery {
            recipient: key(asked),
            ..HistoryQuery::default()
        };
        let page = search_history(&store, query, None).await.expect("read");
        let recipients = page.deliveries.iter().map(|one| one.recipient.as_str());
        assert_eq!(recipients.collect::<Vec<_>>(), found, "{asked}");
        let shown = format!("{page:?}");
        assert!(!shown.contains("example.net"), "{shown}");
    }
}

#[test]
fn a_place_is_read_back_from_its_text_and_any_other_text_is_refused() {
    let place = HistoryPosition {
        at_unix_ms: -5,
        id: 7,
    };
    assert_eq!(place.to_string().parse(), Ok(place));
    for text in ["", "1", "1.", "1.2.3", "1.x", "99999999999999999999.1"] {
        assert_eq!(text.parse::<HistoryPosition>(), Err(InvalidPlace), "{text}");
    }
    for text in ["1.2.3", "4294967295.0.1"] {
        let place: StepPosition = text.parse().expect("a place");
        assert_eq!(place.to_string(), text);
    }
    for text in ["", "1.2", "1.2.3.4", "-1.2.3", "1.2.4294967296"] {
        assert_eq!(text.parse::<StepPosition>(), Err(InvalidPlace), "{text}");
    }
}

async fn all_steps(store: &Store, number: u64) -> (Vec<DeliveryStep>, usize) {
    let (mut steps, mut after, mut pages) = (Vec::new(), None, 0);
    loop {
        let page = read_delivery(store, delivery(number), after).await;
        let page: DeliveryHistory = page.expect("read").expect("there");
        assert!(!page.steps.is_empty() && page.steps.len() <= DELIVERY_STEPS_PER_PAGE);
        pages += 1;
        steps.extend(page.steps);
        match page.next {
            Some(next) => after = Some(next),
            None => return (steps, pages),
        }
    }
}

/// One line for each step.
fn outline(steps: &[DeliveryStep]) -> Vec<String> {
    let lines = steps.iter().map(|step| match step {
        DeliveryStep::Event {
            event,
            misses_attempts,
        } => {
            let misses = if *misses_attempts {
                ", details missing"
            } else {
                ""
            };
            format!("{}{misses}", event.kind.name())
        }
        DeliveryStep::Attempt(attempt) => format!("{} {}", attempt.tried, attempt.detail.mx),
    });
    lines.collect()
}

/// The rows of a try are written after its result, and a clock may be set back.
#[tokio::test]
async fn a_record_has_its_attempts_before_their_results_and_says_which_are_lost() {
    let site = Site::new("history-steps");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    let (outbound, _) = outbound();
    queue(&store, vec![external("user01@example.net")]).await;
    let refused = AttemptResult::Deferred(reply(450));
    let unreached = AttemptResult::Deferred(Answer::Own(OwnCause::NoDnsAnswer));
    let taken = AttemptResult::Delivered(reply(250));
    let mut now = AT;
    for result in [&refused, &refused, &unreached, &taken] {
        let claim = claim_at(&outbound, &store, now).await.expect("due");
        let results = all(&claim, result);
        let finished = outbound.finish(&store, &claim, now, results).await;
        finished.expect("recorded");
        now += i64::try_from(OUTBOUND_RETRY_PAUSES[4].as_millis()).expect("small");
    }
    let answer = Some(reply(450));
    // Nothing is left of the second try.
    let rows = vec![
        attempt(delivery(1), 1, 1, answer.clone()),
        attempt(delivery(1), 1, 2, answer.clone()),
        attempt(delivery(1), 4, 3, Some(reply(250))),
    ];
    clock.elapse(JOURNAL_COMMIT_INTERVAL);
    record_attempts(&store, rows).await.expect("recorded");
    let report = BounceReport::default();
    let bounced = outbound
        .record_bounce(&store, delivery(1), AT - 1, report)
        .await;
    bounced.expect("recorded");

    let (steps, pages) = all_steps(&store, 1).await;
    assert_eq!(
        outline(&steps),
        [
            "submitted",
            "queued",
            "1 mx1.example.net",
            "1 mx2.example.net",
            "deferred",
            "deferred, details missing",
            // No server was asked, so nothing is missing.
            "deferred",
            "4 mx3.example.net",
            "delivered",
            "bounced-async",
        ]
    );
    assert_eq!(pages, 1);

    let read = read_delivery(&store, delivery(1), None).await;
    let read = read.expect("read").expect("there");
    assert_eq!(read.summary.status, DeliveryStatus::BouncedAsync);
    assert_eq!(read.summary.recipient, "user01@example.net");
    let message = read.message.as_ref().expect("a message");
    let given = envelope();
    assert_eq!(message.sender, given.sender);
    assert_eq!(message.received_id, given.received_id);
    assert_eq!(message.size, given.size);
    let shown = format!("{read:?}");
    assert!(!shown.contains("example"), "{shown}");

    let none = read_delivery(&store, delivery(2), None).await;
    assert_eq!(none.expect("read"), None);
}

/// A recipient that never got into a message.
#[tokio::test]
async fn a_record_without_a_message_is_read() {
    let site = Site::new("history-no-message");
    let store = site.open().await;
    let row = Row {
        id: 1,
        identity: 1,
        recipient: 1,
        at: AT,
        status: DeliveryStatus::Dropped,
    };
    insert(&store, &[row]).await;
    let read = read_delivery(&store, delivery(1), None).await;
    let read = read.expect("read").expect("there");
    assert_eq!((read.message, read.steps, read.next), (None, vec![], None));
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The record of a message that was tried for as long as one can be, each time at
/// as many servers as there can be, with the longest answers.
#[tokio::test]
async fn the_longest_record_is_read_a_part_at_a_time() {
    const ROWS_PER_TRY: usize = 14;
    let site = Site::new("history-longest");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    queue(&store, vec![external("user01@example.net")]).await;
    let pause = OUTBOUND_RETRY_PAUSES[4].as_secs();
    let tries = u32::try_from(SENDING_QUEUE_EXPIRY_MAX.as_secs() / pause).expect("few") + 5;
    let mut long = reply(450);
    if let Answer::Reply(reply) = &mut long {
        Arc::make_mut(reply).text = "\u{0}".repeat(OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    }
    for tried in 1..=tries {
        let detail = EventDetail {
            number: Some(tried),
            answer: Some(long.clone()),
            ..EventDetail::default()
        };
        let detail = hexadecimal(&detail.to_row().expect("encoded"));
        let kind = u8::from(DeliveryStatus::Deferred);
        let event = format!(
            "INSERT INTO delivery_events (delivery, number, kind, at, detail)
             VALUES (1, {}, {kind}, {AT}, x'{detail}')",
            tried + 2
        );
        store.tamper(QUEUE, event).await.expect("inserted");
    }
    let rows: Vec<_> = (1..=tries)
        .flat_map(|tried| {
            let long = long.clone();
            (0..ROWS_PER_TRY).map(move |_| attempt(delivery(1), tried, 1, Some(long.clone())))
        })
        .collect();
    clock.elapse(JOURNAL_COMMIT_INTERVAL);
    record_attempts(&store, rows).await.expect("recorded");

    let (steps, pages) = all_steps(&store, 1).await;
    let in_all = tries as usize * (1 + ROWS_PER_TRY) + 2;
    assert_eq!(steps.len(), in_all);
    let results = steps.iter().filter(|step| {
        matches!(step, DeliveryStep::Event { event, misses_attempts: false }
            if event.kind == DeliveryStatus::Deferred)
    });
    assert_eq!(results.count(), tries as usize);
    // An answer of that length is most of a row.
    let per_page = DELIVERY_STEPS_PAGE_MAX_BYTES / OUTBOUND_ANSWER_TEXT_MAX_BYTES;
    assert!(
        pages >= in_all / per_page.min(DELIVERY_STEPS_PER_PAGE),
        "{pages}"
    );

    // A page ends before the details go over what it may take, wherever it begins.
    let first = read_delivery(&store, delivery(1), None).await;
    let first = first.expect("read").expect("there").steps;
    let taken: usize = first
        .iter()
        .map(|step| match step {
            DeliveryStep::Event {
                event: DeliveryEvent { detail, .. },
                ..
            } => detail.to_row().expect("encoded").len(),
            DeliveryStep::Attempt(_) => OUTBOUND_ANSWER_TEXT_MAX_BYTES,
        })
        .sum();
    assert!(taken <= DELIVERY_STEPS_PAGE_MAX_BYTES, "{taken}");
}

/// The criterion of the story: a page of any search within a second over a million
/// records.
#[tokio::test]
#[ignore = "slow: sh scripts/check.sh latency"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
async fn a_page_comes_within_a_second_over_a_million_records() {
    const RECORDS: u32 = 1_000_000;
    let site = Site::new("history-million");
    let store = site.open().await;
    // One identity and one recipient have many, and nearly all were delivered.
    let filled = format!(
        "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {RECORDS})
         INSERT INTO delivery_records (id, origin, submitter, recipient, recipient_key,
                submitted_at, status, status_at)
         SELECT i, 1, 1 + (i % 10 = 0), 'User' || (i % 4) || '@example.net',
                'user' || (i % 4) || '@example.net', {AT} + i / 100, 4 - (i % 99991 = 0), {AT}
         FROM n"
    );
    store.tamper(QUEUE, filled).await.expect("filled");
    let mut slowest = (Duration::ZERO, String::new());
    for query in queries() {
        let (mut after, mut pages) = (None, 0);
        // The first pages, and those at the other end of the history.
        for start in [None, Some(AT + 2_000)] {
            after = start
                .map(|at_unix_ms| HistoryPosition { at_unix_ms, id: 1 })
                .or(after);
            for _ in 0..5 {
                let begun = Instant::now();
                let page = search_history(&store, query.clone(), after).await;
                let took = begun.elapsed();
                pages += 1;
                if took > slowest.0 {
                    slowest = (took, format!("{query:?}"));
                }
                assert!(took < Duration::from_secs(1), "{took:?}: {query:?}");
                after = page.expect("read").next;
                if after.is_none() {
                    break;
                }
            }
        }
        assert!(pages >= 2);
    }
    let (took, query) = slowest;
    println!("the slowest page took {took:?}: {query}");
}

/// The index each combination of filters finds its records by.
#[tokio::test]
async fn the_most_selective_filter_leads() {
    let site = Site::new("history-plans");
    let store = site.open().await;
    for query in queries() {
        let index = match (&query.recipient, query.source) {
            (Some(_), _) => "delivery_records_by_recipient (recipient_key=?",
            (None, Some(_)) => "delivery_records_by_submitter (origin=? AND submitter=?",
            (None, None) => "delivery_records_by_time (submitted_at>?",
        };
        let explain = format!("EXPLAIN QUERY PLAN {}", query.statement());
        let plan: Vec<String> = store
            .read(QUEUE, move |connection| {
                let mut explained = connection.prepare(&explain)?;
                for parameter in 1..=explained.parameter_count() {
                    explained.raw_bind_parameter(parameter, 1)?;
                }
                let mut rows = explained.raw_query();
                let mut plan = Vec::new();
                while let Some(row) = rows.next()? {
                    plan.push(row.get(3)?);
                }
                Ok(plan)
            })
            .await
            .expect("explained");
        let [step] = &plan[..] else {
            panic!("{query:?}: {plan:?}");
        };
        assert!(step.contains(index), "{query:?}: {step}");
    }
}

/// An expiry is the result of its try only when nothing else is.
#[tokio::test]
async fn an_expiry_says_what_is_missing_only_when_no_event_before_it_did() {
    let site = Site::new("history-expiry");
    let clock = Arc::new(ManualClock::new(AT));
    let store = site.open_at(Arc::clone(&clock)).await;
    record_time(&store).await;
    queue(&store, vec![external("user01@example.net")]).await;
    let (outbound, _) = outbound();
    let claim = claim_at(&outbound, &store, AT).await.expect("due");
    let results = all(&claim, &AttemptResult::Deferred(reply(450)));
    let finished = outbound.finish(&store, &claim, AT, results).await;
    finished.expect("recorded");
    // What is claimed does not expire.
    drop(claim);
    let over = EXPIRES + 1;
    assert_eq!(outbound.expire(&store, over).await.expect("expired"), 1);
    let (steps, _) = all_steps(&store, 1).await;
    let waited = [
        "submitted",
        "queued",
        "deferred, details missing",
        "expired",
    ];
    assert_eq!(outline(&steps), waited);

    // The time was over as the try ended, so the expiry is its result.
    queue(&store, vec![external("user02@example.net")]).await;
    let claim = claim_at(&outbound, &store, AT).await.expect("due");
    let results = all(&claim, &AttemptResult::Deferred(reply(450)));
    clock.elapse(Duration::from_millis((over - AT).unsigned_abs()));
    record_time(&store).await;
    let finished = outbound.finish(&store, &claim, over, results).await;
    assert!(finished.expect("recorded"), "it is expired");
    let (steps, _) = all_steps(&store, 2).await;
    let ended = ["submitted", "queued", "expired, details missing"];
    assert_eq!(outline(&steps), ended);
}

/// Who found no address to ask has nothing that a stop could have lost.
#[tokio::test]
async fn nothing_is_missing_of_a_try_that_reached_no_server() {
    let site = Site::new("history-unreached");
    let store = site.open().await;
    queue(&store, vec![external("user01@example.net")]).await;
    let (outbound, _) = outbound();
    let claim = claim_at(&outbound, &store, AT).await.expect("due");
    let unreached = AttemptResult::Deferred(Answer::Own(OwnCause::NotReached));
    let results = all(&claim, &unreached);
    let finished = outbound.finish(&store, &claim, AT, results).await;
    finished.expect("recorded");
    let (steps, _) = all_steps(&store, 1).await;
    assert_eq!(outline(&steps), ["submitted", "queued", "deferred"]);
}

//! The routes that say how often the spam filter was wrong, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::num::NonZeroU64;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    ACCOUNTS_PATH, DOMAINS_PATH, MetricFigures, MetricPage, MetricWeek, MistakeList, MistakeView,
    SPAM_METRIC_PATH, SPAM_MISTAKES_SEGMENT, WeekSpan, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{ACCOUNT_IDLE_CLOSE, DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::clock::{DAY_MS, WEEK_MS};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    SPAM_METRIC_ACCOUNTS_PER_PAGE, SPAM_METRIC_WEEKS, SPAM_METRIC_WEEKS_MAX,
};

/// 2026-12-06T00:00:00Z, a Sunday.
const AT: i64 = 1_796_515_200_000;
/// The Monday before it.
const MONDAY: i64 = AT - 6 * DAY_MS;

struct Api {
    peer: Router,
    store: Arc<Store>,
    clock: Arc<ManualClock>,
    _scratch: Scratch,
}

impl Api {
    /// The API as a local peer has it, with so many accounts, `user1@example.org` first.
    async fn new(name: &str, accounts: usize) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let admin = admin(SettingsBuilder::default(), &store, Arc::clone(&clock)).await;
        let api = Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            clock,
            _scratch: scratch,
        };
        let domain = json!({ "name": "example.org" });
        assert_eq!(api.post(DOMAINS_PATH, &domain).await.0, StatusCode::OK);
        for number in 1..=accounts {
            let account = json!({ "address": format!("user{number}@example.org") });
            let (status, text) = api.post(ACCOUNTS_PATH, &account).await;
            assert_eq!(status, StatusCode::OK, "{text}");
        }
        api
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn metric(&self, query: &Value) -> MetricPage {
        let (status, text) = self.post(SPAM_METRIC_PATH, query).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("a page")
    }

    async fn mistakes(&self, address: &str, query: &Value) -> (StatusCode, String) {
        let path = format!("{ACCOUNTS_PATH}/{address}%40example.org/{SPAM_MISTAKES_SEGMENT}");
        self.post(&path, query).await
    }

    /// Has the first account count two weeks and two mistakes.
    async fn counted(&self) {
        let rows = [
            format!("INSERT INTO spam_weeks (week, inbox, junk) VALUES ({MONDAY}, 118, 12)"),
            format!(
                "INSERT INTO spam_weeks (week, inbox, junk) VALUES ({MONDAY} - {WEEK_MS}, 9, 0)"
            ),
            format!("INSERT INTO spam_metric (id, since, last_word_at) VALUES (1, 5, {AT})"),
            format!(
                "INSERT INTO spam_mistakes (message_id, mistake, received_at, said_at)
                 VALUES (7, 'known-false-positive', {MONDAY}, {AT}),
                        (8, 'missed-spam', {MONDAY} - 1, {MONDAY})"
            ),
        ];
        for sql in rows {
            let written = self.store.tamper(DatabaseName::Account(account(1)), sql);
            written.await.expect("written");
        }
    }

    /// The readings of the audit log, with their reasons.
    async fn readings(&self) -> Vec<(String, Option<String>)> {
        let readings = self.store.read(DatabaseName::Global, |connection| {
            let mut entries = connection.prepare(
                "SELECT action, reason FROM audit_entries
                 WHERE action LIKE 'spam.%' ORDER BY position",
            )?;
            let rows = entries.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        });
        readings.await.expect("read")
    }
}

fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

#[tokio::test]
async fn the_figures_are_those_of_the_weeks_that_are_asked_for() {
    let api = Api::new("metric", 2).await;
    api.counted().await;
    let page = api.metric(&json!({})).await;
    let earlier = i64::from(SPAM_METRIC_WEEKS - 1) * WEEK_MS;
    let weeks = WeekSpan {
        first_unix_ms: MONDAY - earlier,
        last_unix_ms: MONDAY,
        current_unix_ms: MONDAY,
    };
    assert_eq!(page.weeks, weeks);
    assert_eq!(page.next, None);
    let addresses = page.accounts.iter().map(|of| of.address.address.as_str());
    let addresses: Vec<_> = addresses.collect();
    assert_eq!(addresses, ["user1@example.org", "user2@example.org"]);
    let week = |week_unix_ms, inbox, junk| MetricWeek {
        week_unix_ms,
        inbox,
        junk,
        missed_spam: 0,
        false_positives: 0,
        known_false_positives: 0,
    };
    let before = MetricWeek {
        missed_spam: 1,
        ..week(MONDAY - WEEK_MS, 9, 0)
    };
    let last = MetricWeek {
        false_positives: 1,
        known_false_positives: 1,
        ..week(MONDAY, 118, 12)
    };
    let figures = MetricFigures {
        weeks: vec![before, last],
        since_unix_ms: Some(5),
        last_move_at_unix_ms: Some(AT),
        not_counted_from_unix_ms: None,
        missed_moved_soon: 1,
    };
    assert_eq!(page.accounts[0].figures, Some(figures));
    let none = page.accounts[1].figures.as_ref().expect("read");
    assert_eq!((none.weeks.len(), none.since_unix_ms), (0, None));

    // The weeks are those of the moments, and one account is asked about alone.
    let one = json!({
        "account": "user1@example.org", "from_unix_ms": AT, "to_unix_ms": MONDAY,
    });
    let page = api.metric(&one).await;
    let [of] = &page.accounts[..] else {
        panic!("{page:?}");
    };
    assert_eq!(of.figures.as_ref().expect("read").weeks, [last]);
    assert_eq!(api.readings().await, [], "it is of no message");

    let too_many = i64::from(SPAM_METRIC_WEEKS_MAX) * WEEK_MS;
    for (query, status) in [
        (
            json!({ "account": "nobody@example.org" }),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({ "from_unix_ms": AT + WEEK_MS }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "from_unix_ms": AT - too_many }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "after": "there" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (json!({ "week": 1 }), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (found, text) = api.post(SPAM_METRIC_PATH, &query).await;
        assert_eq!(found, status, "{query}: {text}");
    }
}

/// The accounts that were closed are again, and those in use stay open; one that cannot
/// be read does not hide the others.
#[tokio::test]
async fn every_account_is_told_of_page_after_page_and_none_is_left_open() {
    let count = SPAM_METRIC_ACCOUNTS_PER_PAGE + 1;
    let api = Api::new("metric-pages", count).await;
    api.clock.elapse(ACCOUNT_IDLE_CLOSE);
    let closed = api.store.close_idle_accounts().await.expect("closed");
    assert_eq!(closed.closed.len(), count, "{closed:?}");
    // A User is there.
    let last = u64::try_from(count).expect("small");
    let used = [account(2), account(3), account(last)];
    for used in used {
        api.store.mail_usage(used).await.expect("read");
    }
    let broken = api.store.tamper(
        DatabaseName::Account(account(2)),
        "DROP TABLE spam_mistakes",
    );
    broken.await.expect("dropped");
    let first = api.metric(&json!({})).await;
    assert_eq!(first.accounts.len(), SPAM_METRIC_ACCOUNTS_PER_PAGE);
    let after = first.next.expect("another page");
    let second = api.metric(&json!({ "after": after })).await;
    assert_eq!((second.accounts.len(), second.next), (1, None));
    let accounts = first.accounts.iter().chain(&second.accounts);
    for (place, of) in accounts.enumerate() {
        let number = place + 1;
        assert_eq!(of.address.address, format!("user{number}@example.org"));
        assert_eq!(of.figures.is_none(), number == 2, "{number}");
    }
    assert_eq!(api.store.open_accounts().expect("open"), used);
    // To ask was no use of them.
    api.clock.elapse(ACCOUNT_IDLE_CLOSE);
    api.metric(&json!({})).await;
    let closed = api.store.close_idle_accounts().await.expect("closed");
    assert_eq!(closed.closed, used);
}

#[tokio::test]
async fn the_messages_are_shown_once_the_audit_log_has_the_reading() {
    let api = Api::new("mistakes", 1).await;
    api.counted().await;
    let (status, text) = api
        .mistakes("user1", &json!({ "reason": "a ticket" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let list: MistakeList = serde_json::from_str(&text).expect("a list");
    let view = |mistake: &str, received_at_unix_ms, moved_at_unix_ms| MistakeView {
        mistake: mistake.to_owned(),
        received_at_unix_ms,
        moved_at_unix_ms,
        place: None,
    };
    let expected = [
        view("known-false-positive", MONDAY, AT),
        view("missed-spam", MONDAY - 1, MONDAY),
    ];
    assert_eq!(list.messages, expected);
    assert_eq!(list.others, 0);
    let read = ("spam.verdict.read".to_owned(), Some("a ticket".to_owned()));
    assert_eq!(api.readings().await, [read]);

    let (status, _) = api.mistakes("nobody", &json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let altered = api
        .store
        .tamper(DatabaseName::Global, "DELETE FROM audit_end");
    altered.await.expect("altered");
    let (status, text) = api.mistakes("user1", &json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert!(text.contains("nothing is shown"), "{text}");
    assert!(!text.contains("missed-spam"), "{text}");
}

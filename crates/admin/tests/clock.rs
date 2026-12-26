//! The time of the store and the clock of the host, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{CLOCK_PATH, ClockStatus, for_local_peer, router};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::clock::DAY_MS;

const AT: i64 = 1_796_515_200_000;

async fn ask(peer: &Router, method: Method, body: Value) -> (StatusCode, String) {
    let request = Request::builder()
        .method(method)
        .uri(uri(CLOCK_PATH))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("valid");
    let (status, _, body) = call(peer.clone(), request).await;
    (status, String::from_utf8(body).expect("text"))
}

async fn standing(peer: &Router) -> ClockStatus {
    let (status, text) = ask(peer, Method::GET, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    serde_json::from_str(&text).expect("a status")
}

type Entry = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

async fn audited(store: &Store) -> Vec<Entry> {
    let read = store.read(DatabaseName::Global, |connection| {
        let mut entries = connection.prepare(
            "SELECT action, target, old_value, new_value, reason FROM audit_entries
             ORDER BY position",
        )?;
        let rows = entries.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?;
        rows.collect()
    });
    read.await.expect("read")
}

#[tokio::test]
async fn only_a_store_ahead_of_the_clock_is_set_back_and_the_audit_log_says_so() {
    let scratch = Scratch::new("clock-reset");
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let admin = admin(SettingsBuilder::default(), &store, Arc::clone(&clock)).await;
    let peer = for_local_peer(router(admin), 1000);
    store.maintain(&NoAlerts).await.expect("open");

    let followed = |clock_unix_ms| ClockStatus::Followed { clock_unix_ms };
    assert_eq!(standing(&peer).await, followed(AT));
    let (status, text) = ask(&peer, Method::POST, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(text.contains("nothing to set back"), "{text}");

    // A clock that is wrong itself is not taken for right.
    clock.set(AT + 40 * DAY_MS);
    let ahead = ClockStatus::Ahead {
        recorded_unix_ms: AT,
        clock_unix_ms: AT + 40 * DAY_MS,
    };
    assert_eq!(standing(&peer).await, ahead);
    let (status, text) = ask(&peer, Method::POST, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
    assert!(text.contains("set the clock right"), "{text}");
    assert_eq!(audited(&store).await, []);

    let right = AT - 40 * DAY_MS;
    clock.set(right);
    let behind = ClockStatus::Behind {
        recorded_unix_ms: AT,
        clock_unix_ms: right,
    };
    assert_eq!(standing(&peer).await, behind);
    let (status, text) = ask(&peer, Method::POST, json!({"reason": "a wrong date"})).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let answer: ClockStatus = serde_json::from_str(&text).expect("a status");
    assert_eq!(answer, behind);
    assert_eq!(standing(&peer).await, followed(right));
    assert_eq!(store.wall_time_unix_ms().expect("open"), right);
    let entry = (
        "clock.reset".to_owned(),
        "store".to_owned(),
        Some("2026-12-06 00:00:00 UTC".to_owned()),
        Some("2026-10-27 00:00:00 UTC".to_owned()),
        Some("a wrong date".to_owned()),
    );
    assert_eq!(audited(&store).await, [entry]);
}

//! The routes of the keys of the bounce tokens, over a real store.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use tabellarius_admin::{
    BOUNCE_KEYS_PATH, BOUNCE_KEYS_ROTATE_PATH, BounceKeyList, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::DatabaseName;
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{BOUNCE_KEY_TAKEN_AFTER, BOUNCE_KEYS_MAX};

const AT: i64 = 1_796_515_200_000;

#[tokio::test]
async fn the_key_is_shown_and_rotated_with_a_reason_until_there_are_too_many() {
    let scratch = Scratch::new("bounce-keys");
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let admin = admin(SettingsBuilder::default(), &store, clock).await;
    let peer = for_local_peer(router(admin), 1000);
    let send = async |method, path, body: &str| {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("valid");
        let (status, _, body) = call(peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    };
    let read = |(status, text): (StatusCode, String)| {
        assert_eq!(status, StatusCode::OK, "{text}");
        let list: BounceKeyList = serde_json::from_str(&text).expect("the document");
        let keys = list.keys.iter();
        keys.map(|key| (key.version, key.taken_until_unix_ms))
            .collect::<Vec<_>>()
    };

    let shown = read(send(Method::GET, BOUNCE_KEYS_PATH, "").await);
    assert_eq!(shown, [(1, None)]);
    let reason = r#"{"reason":"a leak"}"#;
    let rotated = read(send(Method::POST, BOUNCE_KEYS_ROTATE_PATH, reason).await);
    let until = AT + BOUNCE_KEY_TAKEN_AFTER.as_millis() as i64;
    assert_eq!(rotated, [(1, Some(until)), (2, None)]);
    assert_eq!(read(send(Method::GET, BOUNCE_KEYS_PATH, "").await), rotated);
    let audited: i64 = store
        .read(DatabaseName::Global, |connection| {
            let sql = "SELECT count(*) FROM audit_entries
                       WHERE action = 'bounce_key.rotate' AND reason = 'a leak'";
            connection.query_row(sql, [], |row| row.get(0))
        })
        .await
        .expect("read");
    assert_eq!(audited, 1);

    for _ in rotated.len()..BOUNCE_KEYS_MAX {
        read(send(Method::POST, BOUNCE_KEYS_ROTATE_PATH, "{}").await);
    }
    let (status, text) = send(Method::POST, BOUNCE_KEYS_ROTATE_PATH, "{}").await;
    assert_eq!(status, StatusCode::CONFLICT, "{text}");
}

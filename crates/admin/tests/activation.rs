//! The routes that issue and redeem Activation links, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    ACCOUNTS_PATH, ACTIVATION_PATH, AccountCreated, AccountView, Activated, BROKEN_RULES_MEMBER,
    CHANGES_SEGMENT, DOMAINS_PATH, PASSWORD_RESET_SEGMENT, PasswordResetIssued, for_local_peer,
    router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_types::ManualClock;
use tabellarius_types::limits::ACTIVATION_LINK_LIFETIME;
use tower::ServiceExt;

const AT: i64 = 1_796_515_200_000;
const USER: &str = "user01@example.org";
const PASSWORD: &str = "a password of its own";

struct Answer {
    status: StatusCode,
    body: Vec<u8>,
}

impl Answer {
    #[track_caller]
    fn read<T: serde::de::DeserializeOwned>(&self) -> T {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text());
        serde_json::from_slice(&self.body).expect("the document")
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn request(method: Method, path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri(path))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("valid")
}

async fn send(router: &Router, method: Method, path: &str, body: &Value) -> Answer {
    let (status, _, body) = call(router.clone(), request(method, path, body)).await;
    Answer { status, body }
}

/// The answer to a POST that issues a link, which no cache may keep.
async fn issued<T: serde::de::DeserializeOwned>(router: &Router, path: &str, body: &Value) -> T {
    let sent = router.clone().oneshot(request(Method::POST, path, body));
    let response = sent.await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    serde_json::from_slice(&body).expect("the document")
}

fn account(address: &str) -> String {
    format!("{ACCOUNTS_PATH}/{}", address.replace('@', "%40"))
}

fn reset(address: &str) -> String {
    format!("{}/{PASSWORD_RESET_SEGMENT}", account(address))
}

async fn activate(peer: &Router, link: &str, password: &str) -> Answer {
    let body = json!({ "link": link, "password": password });
    send(peer, Method::POST, ACTIVATION_PATH, &body).await
}

async fn pending(peer: &Router) -> Option<i64> {
    let shown = send(peer, Method::GET, &account(USER), &json!({})).await;
    assert!(!shown.text().contains('#'), "the link is not shown");
    shown
        .read::<AccountView>()
        .activation_link_expires_at_unix_ms
}

/// The API as a local peer has it, with [`USER`].
async fn api(scratch: &Scratch) -> (Router, AccountCreated) {
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(scratch, Arc::clone(&clock)).await;
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let peer = for_local_peer(api, 1000);
    let body = json!({ "name": "example.org" });
    let added = send(&peer, Method::POST, DOMAINS_PATH, &body).await;
    assert_eq!(added.status, StatusCode::OK);
    let body = json!({ "address": USER });
    let created = issued(&peer, ACCOUNTS_PATH, &body).await;
    (peer, created)
}

#[tokio::test]
async fn a_new_account_and_a_reset_give_a_link_that_sets_the_password() {
    let scratch = Scratch::new("activation");
    let (peer, created) = api(&scratch).await;
    let first = created.activation_link;
    let lifetime = i64::try_from(ACTIVATION_LINK_LIFETIME.as_millis()).expect("short");
    assert_eq!(first.expires_at_unix_ms, AT + lifetime);
    let url = first.url.expose();
    assert!(
        url.starts_with("https://mail.example.com/activate#"),
        "{url}"
    );
    assert_eq!(pending(&peer).await, Some(AT + lifetime));

    let answer: PasswordResetIssued = issued(&peer, &reset(USER), &json!({})).await;
    assert!(!answer.password_revoked, "it is kept unless asked for");
    let replaced = activate(&peer, url, PASSWORD).await;
    assert_eq!(replaced.status, StatusCode::UNPROCESSABLE_ENTITY);

    let revoke = json!({ "revoke_password": true });
    let answer: PasswordResetIssued = issued(&peer, &reset(USER), &revoke).await;
    assert!(answer.password_revoked);
    let second = answer.activation_link;

    let short = activate(&peer, second.url.expose(), "too short").await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(short.text().contains("at least 15"), "{}", short.text());
    for (password, rules) in [
        ("user01", &["too_short", "account_word"][..]),
        ("short-one", &["too_short", "breached"]),
        ("copper kettles sing at dawn", &["breached"]),
    ] {
        let refused = activate(&peer, second.url.expose(), password).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        let problem: Value = serde_json::from_slice(&refused.body).expect("JSON");
        assert_eq!(problem[BROKEN_RULES_MEMBER], json!(rules), "{problem}");
        assert!(!refused.text().contains(password), "{problem}");
    }

    let activated: Activated = activate(&peer, second.url.expose(), PASSWORD).await.read();
    assert_eq!(activated.address.expect("there").address, USER);
    assert_eq!(pending(&peer).await, None);
    let used = activate(&peer, second.url.expose(), PASSWORD).await;
    assert_eq!(used.status, replaced.status);
    assert_eq!(used.text(), replaced.text());
}

#[tokio::test]
async fn a_reset_is_refused_for_no_account_and_a_closed_one() {
    let scratch = Scratch::new("activation-refused");
    let (peer, _) = api(&scratch).await;
    let unknown = send(
        &peer,
        Method::POST,
        &reset("nobody@example.org"),
        &json!({}),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let path = format!("{}/{CHANGES_SEGMENT}", account(USER));
    send(&peer, Method::POST, &path, &json!({ "change": "delete" })).await;
    let closed = send(&peer, Method::POST, &reset(USER), &json!({})).await;
    assert_eq!(closed.status, StatusCode::CONFLICT, "{}", closed.text());
}

/// serde quotes the value it refuses.
#[tokio::test]
async fn a_body_that_is_refused_is_not_quoted() {
    let scratch = Scratch::new("activation-quoted");
    let (peer, _) = api(&scratch).await;
    for body in [
        json!("a secret"),
        json!({ "link": "a", "password": ["a secret"] }),
        json!({ "link": "a", "password": "b", "a secret": 1 }),
    ] {
        let answer = send(&peer, Method::POST, ACTIVATION_PATH, &body).await;
        assert!(answer.status.is_client_error(), "{body}");
        assert!(!answer.text().contains("secret"), "{}", answer.text());
    }
}

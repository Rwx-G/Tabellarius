//! The routes of the App passwords, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    ACCOUNTS_PATH, APP_PASSWORDS_SEGMENT, AppPasswordCreated, AppPasswordList, AppPasswordRevoked,
    AppPasswordUse, CHANGES_SEGMENT, DOMAINS_PATH, PASSWORD_RESET_SEGMENT, PasswordResetIssued,
    for_local_peer, router,
};
use tabellarius_auth::Protocol;
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{
    APP_PASSWORD_LABEL_MAX_CODE_POINTS, APP_PASSWORDS_PER_ACCOUNT_MAX,
};
use tower::ServiceExt;

const AT: i64 = 1_796_515_200_000;
const USER: &str = "user01@example.org";
const OTHER: &str = "user02@example.org";

struct Api {
    peer: Router,
    store: Arc<Store>,
    _scratch: Scratch,
}

struct Answer {
    status: StatusCode,
    text: String,
}

impl Answer {
    #[track_caller]
    fn read<T: serde::de::DeserializeOwned>(&self) -> T {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text);
        serde_json::from_str(&self.text).expect("the document")
    }

    #[track_caller]
    fn refused(&self, status: StatusCode, why: &str) {
        assert_eq!(self.status, status, "{}", self.text);
        assert!(self.text.contains(why), "{}", self.text);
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

fn below(address: &str, segment: &str) -> String {
    format!("{ACCOUNTS_PATH}/{}/{segment}", address.replace('@', "%40"))
}

impl Api {
    /// The API as a local peer has it, with [`USER`] and [`OTHER`].
    async fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let admin = admin(SettingsBuilder::default(), &store, clock).await;
        let api = Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            _scratch: scratch,
        };
        let domain = json!({ "name": "example.org" });
        api.send(Method::POST, DOMAINS_PATH, &domain).await;
        for address in [USER, OTHER] {
            let account = json!({ "address": address });
            let created = api.send(Method::POST, ACCOUNTS_PATH, &account).await;
            assert_eq!(created.status, StatusCode::OK, "{}", created.text);
        }
        api
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> Answer {
        let request = request(method, path, body);
        let (status, _, body) = call(self.peer.clone(), request).await;
        let text = String::from_utf8(body).expect("text");
        Answer { status, text }
    }

    async fn create(&self, address: &str, body: &Value) -> Answer {
        let path = below(address, APP_PASSWORDS_SEGMENT);
        self.send(Method::POST, &path, body).await
    }

    async fn list(&self, address: &str) -> Answer {
        let path = below(address, APP_PASSWORDS_SEGMENT);
        self.send(Method::GET, &path, &json!({})).await
    }

    async fn revoke(&self, address: &str, id: &str) -> Answer {
        let path = format!("{}/{id}", below(address, APP_PASSWORDS_SEGMENT));
        self.send(Method::DELETE, &path, &json!({ "reason": "it is lost" }))
            .await
    }
}

fn pixel(scopes: &[&str]) -> Value {
    json!({ "label": " Pixel ", "scopes": scopes })
}

#[tokio::test]
async fn an_app_password_is_created_listed_and_revoked() {
    let api = Api::new("app-passwords").await;
    let every = Protocol::ALL.map(Protocol::name);
    let path = below(USER, APP_PASSWORDS_SEGMENT);
    let sent = api
        .peer
        .clone()
        .oneshot(request(Method::POST, &path, &pixel(&every)));
    let response = sent.await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    let created: AppPasswordCreated = serde_json::from_slice(&body).expect("the document");
    assert_eq!(
        (created.address.address.as_str(), created.label.as_str()),
        (USER, "Pixel")
    );
    assert_eq!(created.scopes, every);
    let second: AppPasswordCreated = api.create(USER, &pixel(&["dav"])).await.read();
    assert_ne!(created.id, second.id);
    assert_ne!(created.secret, second.secret);
    assert!(created.secret.expose().contains('-'), "it is in groups");

    // What the first sign-in writes.
    let used = format!("INSERT INTO auth_app_password_uses VALUES (1, {AT}, 'imap')");
    let written = api.store.tamper(DatabaseName::Global, used).await;
    written.expect("written");
    let listed = api.list(USER).await;
    assert!(!listed.text.contains(created.secret.expose()));
    let listed: AppPasswordList = listed.read();
    assert_eq!(listed.address.address, USER);
    let [first, other] = &listed.app_passwords[..] else {
        panic!("{listed:?}");
    };
    assert_eq!((&first.id, &other.id), (&created.id, &second.id));
    assert_eq!(
        (first.label.as_str(), &first.scopes),
        ("Pixel", &created.scopes)
    );
    assert_eq!(first.created_at_unix_ms, AT);
    let used = AppPasswordUse {
        at_unix_ms: AT,
        protocol: Protocol::Imap.name().to_owned(),
    };
    assert_eq!((&first.last_use, &other.last_use), (&Some(used), &None));
    assert_eq!(
        api.list(OTHER)
            .await
            .read::<AppPasswordList>()
            .app_passwords,
        []
    );

    let none = "the account has no such App password";
    let of_another = api.revoke(OTHER, &created.id).await;
    of_another.refused(StatusCode::NOT_FOUND, none);
    let revoked: AppPasswordRevoked = api.revoke(USER, &created.id).await.read();
    assert_eq!(
        (revoked.address.address, revoked.id),
        (USER.to_owned(), created.id.clone())
    );
    let again = api.revoke(USER, &created.id).await;
    again.refused(StatusCode::NOT_FOUND, none);
    let listed: AppPasswordList = api.list(USER).await.read();
    assert_eq!(listed.app_passwords.len(), 1);
}

#[tokio::test]
async fn what_is_refused_stores_nothing_and_says_why() {
    let api = Api::new("app-passwords-refused").await;
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    let nothing = api.create(USER, &pixel(&[])).await;
    nothing.refused(unprocessable, "no scope is given");
    let unknown = api.create(USER, &pixel(&["imap", "web"])).await;
    unknown.refused(unprocessable, "there is no scope `web`");
    for protocol in Protocol::ALL {
        unknown.refused(unprocessable, protocol.name());
    }
    let long = "a".repeat(APP_PASSWORD_LABEL_MAX_CODE_POINTS + 1);
    for (label, why) in [
        (" ", "is empty"),
        (&long, "at most"),
        ("a\u{7}b", "one line"),
    ] {
        let body = json!({ "label": label, "scopes": ["imap"] });
        api.create(USER, &body).await.refused(unprocessable, why);
    }
    let listed: AppPasswordList = api.list(USER).await.read();
    assert_eq!(listed.app_passwords, []);

    api.revoke(USER, "not-an-id")
        .await
        .refused(unprocessable, "the id of the App password is refused");
    let nobody = "nobody@example.org";
    for answer in [
        api.create(nobody, &pixel(&["imap"])).await,
        api.list(nobody).await,
    ] {
        answer.refused(StatusCode::NOT_FOUND, "no account has");
    }

    for _ in 0..APP_PASSWORDS_PER_ACCOUNT_MAX {
        api.create(USER, &pixel(&["imap"]))
            .await
            .read::<AppPasswordCreated>();
    }
    api.create(USER, &pixel(&["imap"])).await.refused(
        StatusCode::CONFLICT,
        &APP_PASSWORDS_PER_ACCOUNT_MAX.to_string(),
    );
    let change = json!({ "change": "delete" });
    api.send(Method::POST, &below(OTHER, CHANGES_SEGMENT), &change)
        .await;
    api.create(OTHER, &pixel(&["imap"]))
        .await
        .refused(StatusCode::CONFLICT, "is closed");
}

#[tokio::test]
async fn a_password_reset_says_how_many_app_passwords_stay() {
    let api = Api::new("app-passwords-reset").await;
    for count in 0..3 {
        let before = api.list(USER).await.text;
        let body = json!({ "revoke_password": true });
        let path = below(USER, PASSWORD_RESET_SEGMENT);
        let reset = api.send(Method::POST, &path, &body).await;
        let reset: PasswordResetIssued = reset.read();
        assert_eq!(reset.app_passwords, count);
        assert_eq!(api.list(USER).await.text, before);
        let created = api.create(USER, &pixel(&["imap"])).await;
        created.read::<AppPasswordCreated>();
    }
}

//! The routes of the Sending identities, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    CHANGES_SEGMENT, DOMAINS_PATH, SENDING_IDENTITIES_PATH, SENDING_SECRETS_SEGMENT,
    SendingCredentialCreated, SendingCredentialList, SendingCredentialRevoked,
    SendingIdentityChanged, SendingIdentityDeleted, SendingIdentitySummary, SendingIdentityView,
    for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{DatabaseName, Store, WalSync};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::SENDING_CREDENTIALS_PER_IDENTITY_MAX;
use tabellarius_types::sending::{SendingIdentityType, SendingLimits};
use tower::ServiceExt;

const AT: i64 = 1_796_515_200_000;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;
const UNPROCESSABLE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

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

fn below(name: &str, segment: &str) -> String {
    format!("{SENDING_IDENTITIES_PATH}/{name}/{segment}")
}

/// What creates the identity `name`, which sends as an address of
/// `example.org`.
fn shop(name: &str) -> Value {
    json!({ "name": name, "type": "transactional", "senders": ["shop@example.org"] })
}

impl Api {
    /// The API as a local peer has it, with the Hosted domain `example.org`.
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
        api
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> Answer {
        let request = request(method, path, body);
        let (status, _, body) = call(self.peer.clone(), request).await;
        let text = String::from_utf8(body).expect("text");
        Answer { status, text }
    }

    async fn create(&self, body: &Value) -> Answer {
        self.send(Method::POST, SENDING_IDENTITIES_PATH, body).await
    }

    async fn list(&self) -> Vec<SendingIdentitySummary> {
        self.send(Method::GET, SENDING_IDENTITIES_PATH, &json!({}))
            .await
            .read()
    }

    async fn show(&self, name: &str) -> Answer {
        let path = format!("{SENDING_IDENTITIES_PATH}/{name}");
        self.send(Method::GET, &path, &json!({})).await
    }

    async fn change(&self, name: &str, change: Value) -> Answer {
        let body = json!({ "change": change, "reason": "a test" });
        self.send(Method::POST, &below(name, CHANGES_SEGMENT), &body)
            .await
    }

    async fn delete(&self, path: &str) -> Answer {
        self.send(Method::DELETE, path, &json!({})).await
    }
}

#[tokio::test]
async fn an_identity_is_created_shown_listed_changed_and_deleted() {
    let api = Api::new("sending").await;
    let created: SendingIdentityView = api.create(&shop("Shop")).await.read();
    assert_eq!(created.name, "shop");
    assert_eq!(created.kind, "transactional");
    assert!(!created.suspended && created.sources.is_empty());
    assert_eq!(created.limits, SendingLimits::default());
    assert_eq!(created.created_at_unix_ms, AT);
    assert_eq!(
        api.show("SHOP").await.read::<SendingIdentityView>(),
        created
    );
    let [listed] = &api.list().await[..] else {
        panic!("one was created");
    };
    assert_eq!(
        (&*listed.name, listed.senders, listed.sources),
        ("shop", 1, 0)
    );

    // A list is replaced as a whole, and the rest stays.
    let sources = ["::ffff:192.0.2.1", "192.0.2.1", "2001:db8::/32"];
    let replace = json!({ "replace": { "sources": sources, "limits": { "per_hour": 7 } } });
    let changed: SendingIdentityChanged = api.change("shop", replace.clone()).await.read();
    assert!(changed.changed);
    let limits = SendingLimits {
        per_hour: 7,
        ..SendingLimits::default()
    };
    assert_eq!(changed.limits, Some(limits));
    let shown: SendingIdentityView = api.show("shop").await.read();
    let mut expected = created;
    expected.limits = limits;
    expected.sources = vec!["192.0.2.1".to_owned(), "2001:db8::/32".to_owned()];
    assert_eq!(shown, expected);
    let again: SendingIdentityChanged = api.change("shop", replace).await.read();
    assert!(!again.changed);

    for (change, is_suspended) in [("suspend", true), ("resume", false)] {
        for is_first in [true, false] {
            let done: SendingIdentityChanged = api.change("shop", json!(change)).await.read();
            assert_eq!((done.changed, done.limits), (is_first, None));
            let shown: SendingIdentityView = api.show("shop").await.read();
            assert_eq!(shown.suspended, is_suspended);
        }
    }

    let path = format!("{SENDING_IDENTITIES_PATH}/shop");
    let deleted: SendingIdentityDeleted = api.delete(&path).await.read();
    assert_eq!(deleted.name, "shop");
    let none = "there is no Sending identity `shop`";
    api.delete(&path).await.refused(NOT_FOUND, none);
    api.show("shop").await.refused(NOT_FOUND, none);
    api.change("shop", json!("suspend"))
        .await
        .refused(NOT_FOUND, none);
    assert_eq!(api.list().await, []);
}

#[tokio::test]
async fn what_is_refused_stores_nothing_and_says_why() {
    let api = Api::new("sending-refused").await;
    let with = |key: &str, value: Value| {
        let mut body = shop("shop");
        body[key] = value;
        body
    };
    let address = "is not a Hosted domain";
    for (body, why) in [
        (with("name", json!("shop@example.org")), "begins and ends"),
        (with("type", json!("bulk")), "is one of"),
        (with("senders", json!([])), "needs one address at least"),
        (with("senders", json!(["*@*.example.org"])), "sender `*@*"),
        (
            with("senders", json!(["a*b*@example.org"])),
            "sender `a*b*@",
        ),
        (with("senders", json!(["shop@example.net"])), "example.net"),
        (with("senders", json!(["shop@sub.example.org"])), address),
        (
            with("sources", json!(["192.0.2.5/24"])),
            "source `192.0.2.5/24`",
        ),
        (with("limits", json!({ "per_minute": 0 })), "between 1 and"),
        (with("limits", json!({ "per_week": 1 })), "per_week"),
    ] {
        api.create(&body).await.refused(UNPROCESSABLE, why);
    }
    assert_eq!(api.list().await, []);

    let _: SendingIdentityView = api.create(&shop("shop")).await.read();
    let taken = "there is a Sending identity `shop` already";
    api.create(&shop("SHOP")).await.refused(CONFLICT, taken);
    let before = api.show("shop").await.text;
    for (replace, why) in [
        (json!({ "senders": [] }), "needs one address at least"),
        (json!({ "senders": ["shop@example.net"] }), "example.net"),
        (json!({ "sources": ["0.0.0.0/0"] }), "source `0.0.0.0/0`"),
        (json!({ "limits": { "per_message": 101 } }), "100"),
    ] {
        let refused = api.change("shop", json!({ "replace": replace })).await;
        refused.refused(UNPROCESSABLE, why);
    }
    assert_eq!(api.show("shop").await.text, before);
    let path = format!("{DOMAINS_PATH}/example.org");
    let used = api.delete(&path).await;
    used.refused(CONFLICT, "the Sending identity `shop`");
}

#[tokio::test]
async fn a_change_that_may_be_stored_is_not_said_to_be_refused() {
    let api = Api::new("sending-unknown").await;
    let _: SendingIdentityView = api.create(&shop("shop")).await.read();
    let global = DatabaseName::Global;
    api.store
        .fail_wal_sync(global, WalSync::File)
        .expect("open");
    let answer = api.change("shop", json!("suspend")).await;
    answer.refused(StatusCode::INTERNAL_SERVER_ERROR, "not known whether");
    let shown: SendingIdentityView = api.show("shop").await.read();
    assert!(shown.suspended);
}

#[tokio::test]
async fn a_credential_is_created_listed_and_revoked() {
    let api = Api::new("sending-secrets").await;
    for name in ["shop", "news"] {
        let _: SendingIdentityView = api.create(&shop(name)).await.read();
    }
    let path = below("shop", SENDING_SECRETS_SEGMENT);
    let body = json!({ "label": " web01 " });
    let sent = api
        .peer
        .clone()
        .oneshot(request(Method::POST, &path, &body));
    let response = sent.await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body_read = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    let created: SendingCredentialCreated =
        serde_json::from_slice(&body_read).expect("the document");
    assert_eq!((&*created.identity, &*created.label), ("shop", "web01"));
    assert!(created.secret.expose().contains('-'), "it is in groups");
    for _ in 1..SENDING_CREDENTIALS_PER_IDENTITY_MAX {
        let _: SendingCredentialCreated = api.send(Method::POST, &path, &body).await.read();
    }
    let most = SENDING_CREDENTIALS_PER_IDENTITY_MAX.to_string();
    let too_many = api.send(Method::POST, &path, &body).await;
    too_many.refused(CONFLICT, &most);
    let empty = api
        .send(Method::POST, &path, &json!({ "label": " " }))
        .await;
    empty.refused(UNPROCESSABLE, "is empty");

    // What the first sign-in writes.
    let used = format!(
        "INSERT INTO auth_sending_sign_ins
             (at, identity, credential, outcome, protocol, peer, count)
         VALUES ({AT}, 1, 1, 'signed_in', 'submission', '192.0.2.1', 1)"
    );
    let written = api.store.tamper(DatabaseName::Global, used).await;
    written.expect("written");
    let answer = api.send(Method::GET, &path, &json!({})).await;
    assert!(!answer.text.contains(created.secret.expose()));
    let listed: SendingCredentialList = answer.read();
    assert_eq!(
        listed.credentials.len(),
        SENDING_CREDENTIALS_PER_IDENTITY_MAX
    );
    let first = &listed.credentials[0];
    assert_eq!((&first.id, &*first.label), (&created.id, "web01"));
    assert_eq!(first.last_use_unix_ms, Some(AT));
    assert_eq!(listed.credentials[1].last_use_unix_ms, None);

    let none = "the Sending identity has no such credential";
    let of_another = below("news", SENDING_SECRETS_SEGMENT);
    let of_another = api.delete(&format!("{of_another}/{}", created.id)).await;
    of_another.refused(NOT_FOUND, none);
    let its_own = format!("{path}/{}", created.id);
    let revoked: SendingCredentialRevoked = api.delete(&its_own).await.read();
    assert_eq!((&*revoked.identity, &revoked.id), ("shop", &created.id));
    api.delete(&its_own).await.refused(NOT_FOUND, none);
    api.delete(&format!("{path}/not-an-id"))
        .await
        .refused(UNPROCESSABLE, "the id of the credential is refused");

    let nobody = below("nobody", SENDING_SECRETS_SEGMENT);
    for (method, path, body) in [
        (Method::GET, nobody.clone(), json!({})),
        (Method::POST, nobody.clone(), body),
        (
            Method::DELETE,
            format!("{nobody}/{}", created.id),
            json!({}),
        ),
    ] {
        let answer = api.send(method, &path, &body).await;
        answer.refused(NOT_FOUND, "there is no Sending identity `nobody`");
    }
}

#[tokio::test]
async fn every_type_has_a_name_the_api_takes() {
    let api = Api::new("sending-types").await;
    for kind in SendingIdentityType::ALL {
        let mut body = shop(kind.name());
        body["type"] = json!(kind.name());
        let created: SendingIdentityView = api.create(&body).await.read();
        assert_eq!(created.kind, kind.name());
    }
}

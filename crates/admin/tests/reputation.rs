//! The keys of the providers of reputation services, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{FAILING, Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    Admin, KeyOutcome, REPUTATION_KEYS_PATH, REPUTATION_SERVICES_PATH, REPUTATION_TESTS_PATH,
    ReputationKeyChanged, ServiceStanding, ServiceView, StandingView, UseView, for_local_peer,
    router,
};
use tabellarius_config::{SecretHandle, SecretSetting, SettingsBuilder};
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::egress::reputation::{Allowed, InstallType, Provider, Service, Switch};

const AT: i64 = 1_796_515_200_000;
const PROVIDER: Provider = Provider::Spamhaus;
const KEY: &str = "testkey0123456789";

async fn api(scratch: &Scratch) -> (Router, Arc<Store>, SecretHandle) {
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(scratch, Arc::clone(&clock)).await;
    let mut builder = SettingsBuilder::default();
    let handle = builder.register_secret(SecretSetting {
        key: PROVIDER.secret(),
        reason: "the tests need one",
        allows: Provider::allows_key,
        allowed: Provider::describe_key,
    });
    let read = handle.clone();
    let api = router(Admin {
        reputation_services: Box::new(move |provider| {
            assert_eq!(provider, PROVIDER);
            let has_key = read.get().is_some();
            let zen = Service::named("spamhaus-zen").expect("in the catalog");
            let standing = zen.standing(InstallType::Organization, Switch::Auto, has_key);
            vec![(zen, standing)]
        }),
        ..admin(builder, &store, clock).await
    });
    (for_local_peer(api, 1000), store, handle)
}

async fn change(
    api: &Router,
    method: Method,
    provider: &str,
    body: String,
) -> (StatusCode, String) {
    let request = Request::builder()
        .method(method)
        .uri(uri(&format!("{REPUTATION_KEYS_PATH}/{provider}")))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("valid");
    let (status, _, answer) = call(api.clone(), request).await;
    (status, String::from_utf8(answer).expect("text"))
}

async fn audited(store: &Store) -> Vec<(String, String, Option<String>)> {
    store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT action, target, reason FROM audit_entries
                     WHERE action LIKE 'secret.%' ORDER BY position",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .await
        .expect("read")
}

fn changed(text: &str) -> ReputationKeyChanged {
    serde_json::from_str(text).expect("a change")
}

#[tokio::test]
async fn a_key_is_set_replaced_and_removed_and_never_told() {
    let scratch = Scratch::new("reputation-key");
    let (api, store, handle) = api(&scratch).await;
    let name = PROVIDER.as_str();
    let key = |key: &str| json!({"key": key, "reason": "a contract"}).to_string();
    let zen = |standing| {
        let service = Service::named("spamhaus-zen").expect("in the catalog");
        vec![ServiceStanding {
            name: service.name().to_owned(),
            setting: service.setting.to_owned(),
            standing,
        }]
    };
    let expected = |outcome, standing| ReputationKeyChanged {
        provider: name.to_owned(),
        outcome,
        services: zen(standing),
    };

    let mut answers = Vec::new();
    for (method, body, outcome, standing) in [
        (Method::PUT, key(KEY), KeyOutcome::Set, StandingView::On),
        (
            Method::PUT,
            key("anothertestkey0123"),
            KeyOutcome::Replaced,
            StandingView::On,
        ),
        (
            Method::DELETE,
            "{}".to_owned(),
            KeyOutcome::Removed,
            StandingView::Off,
        ),
        (
            Method::DELETE,
            "{}".to_owned(),
            KeyOutcome::NoneToRemove,
            StandingView::Off,
        ),
    ] {
        let (status, answer) = change(&api, method, name, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(changed(&answer), expected(outcome, standing));
        answers.push(answer);
    }
    assert!(handle.get().is_none());
    let entry = |action: &str, reason: Option<&str>| {
        let target = PROVIDER.secret().to_owned();
        (action.to_owned(), target, reason.map(str::to_owned))
    };
    assert_eq!(
        audited(&store).await,
        [
            entry("secret.set", Some("a contract")),
            entry("secret.set", Some("a contract")),
            entry("secret.remove", None),
        ]
    );
    assert!(answers.iter().all(|answer| !answer.contains(KEY)));
}

#[tokio::test]
async fn what_is_no_key_is_refused_without_being_quoted() {
    let scratch = Scratch::new("reputation-refused");
    let (api, store, handle) = api(&scratch).await;
    let name = PROVIDER.as_str();
    let spaced = format!("{KEY} {KEY}");
    for (provider, body, expected) in [
        (
            name,
            json!({ "key": spaced }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // Each is a mistake whose usual report quotes the text.
        // One cut short.
        (
            name,
            json!({ "key": KEY[..Provider::KEY_MIN_CHARS - 1] }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (name, Value::from(KEY), StatusCode::UNPROCESSABLE_ENTITY),
        (name, json!({ KEY: 1 }), StatusCode::UNPROCESSABLE_ENTITY),
        (
            name,
            json!({"key": KEY, "reason": {}}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("nobody", json!({ "key": KEY }), StatusCode::NOT_FOUND),
    ] {
        let (status, answer) = change(&api, Method::PUT, provider, body.to_string()).await;
        assert_eq!(status, expected, "{answer}");
        assert!(!answer.contains(&KEY[..8]), "{answer}");
    }
    let (_, answer) = change(&api, Method::DELETE, "nobody", "{}".to_owned()).await;
    for provider in Provider::ALL {
        assert!(answer.contains(provider.as_str()), "{answer}");
    }
    assert!(handle.get().is_none());
    assert_eq!(audited(&store).await, []);
}

#[tokio::test]
async fn the_services_are_shown_with_their_terms_and_tested_on_demand() {
    let scratch = Scratch::new("reputation-services");
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let admin = admin(SettingsBuilder::default(), &store, clock).await;
    let running = tokio::spawn(Arc::clone(&admin.reputation).run());
    let api = for_local_peer(router(admin), 1000);
    let asked = async |method: Method, path: &str, body: &str| {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("valid");
        let (status, _, answer) = call(api.clone(), request).await;
        (status, String::from_utf8(answer).expect("text"))
    };
    let views = |text: &str| -> Vec<ServiceView> { serde_json::from_str(text).expect("views") };

    let (status, answer) = asked(Method::POST, REPUTATION_TESTS_PATH, "{}").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let tested = views(&answer);
    let (_, answer) = asked(Method::GET, REPUTATION_SERVICES_PATH, "").await;
    assert_eq!(views(&answer), tested);
    assert_eq!(tested.len(), Service::CATALOG.len());
    for (view, service) in tested.iter().zip(Service::CATALOG) {
        assert_eq!(view.name, service.name());
        assert_eq!(view.setting, service.setting);
        assert_eq!(view.discloses, service.egress.discloses);
        assert_eq!(view.terms, service.terms);
        assert_eq!(view.terms_url, service.terms_url);
        assert_eq!(view.terms_read_on, service.read_on);
        let is_on = service.personal == Allowed::Free;
        assert_eq!(view.standing == StandingView::On, is_on);
        assert_eq!(view.off_because.is_none(), is_on);
        assert_eq!(view.tested_at_unix_ms.is_some(), is_on);
        for kind in &view.kinds {
            match &kind.state {
                UseView::InUse => assert!(is_on && view.name != FAILING),
                UseView::TestFailed { reason } => {
                    assert_eq!(view.name, FAILING);
                    assert!(reason.contains("lists everything"), "{reason}");
                }
                UseView::NotTested => assert!(!is_on),
            }
        }
    }

    let one = json!({ "service": FAILING }).to_string();
    let (_, answer) = asked(Method::POST, REPUTATION_TESTS_PATH, &one).await;
    let names: Vec<_> = views(&answer).into_iter().map(|view| view.name).collect();
    assert_eq!(names, [FAILING]);
    let nobody = json!({ "service": "nobody" }).to_string();
    let (status, answer) = asked(Method::POST, REPUTATION_TESTS_PATH, &nobody).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    running.abort();
}

//! The settings and audit routes over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, call, load, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    AUDIT_VERIFY_PATH, Admin, AuditVerification, SETTINGS_PATH, SettingChanged, SettingSource,
    SettingView, for_local_peer, router,
};
use tabellarius_config::{Handle, MaxBytes, Range, Setting, SettingsBuilder};
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES;

const GLOBAL: DatabaseName = DatabaseName::Global;
const AT: i64 = 1_796_515_200_000;

const SIZE: Setting<i64> = Setting {
    key: "test.size",
    reason: "the tests need one",
    default: 10,
    bounds: Range { min: 1, max: 100 },
    needs_restart: false,
    weakens_security: true,
    public: false,
};

/// Its flags are the opposite of those of [`SIZE`].
const NAME: Setting<String> = Setting {
    key: "test.name",
    reason: "the tests need another",
    default: "Example",
    bounds: MaxBytes(12),
    needs_restart: true,
    weakens_security: false,
    public: true,
};

/// The API over the store of `scratch`, whose settings are [`NAME`] and
/// [`SIZE`].
async fn api(scratch: &Scratch) -> (Router, Arc<Store>, Handle<i64>) {
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(scratch, Arc::clone(&clock)).await;
    let mut builder = SettingsBuilder::default();
    let size = builder.register(SIZE);
    builder.register(NAME);
    let api = router(Admin {
        store: Arc::clone(&store),
        settings: load(builder, &store).await,
        clock,
        started: Duration::ZERO,
        version: "1.2.3",
        internal_failures: Box::new(|| 0),
    });
    (api, store, size)
}

fn get(path: &str) -> Request<Body> {
    Request::get(uri(path)).body(Body::empty()).expect("valid")
}

fn put(key: &str, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method(Method::PUT)
        .uri(uri(&format!("{SETTINGS_PATH}/{key}")))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "tests/1")
        .body(body.into())
        .expect("valid")
}

async fn ok<T: serde::de::DeserializeOwned>(router: Router, request: Request<Body>) -> T {
    let (code, _, body) = call(router, request).await;
    assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).expect("the document")
}

#[tokio::test]
async fn a_setting_is_listed_changed_and_audited() {
    let scratch = Scratch::new("settings");
    let (api, store, size) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);

    let name = SettingView {
        key: NAME.key.to_owned(),
        reason: NAME.reason.to_owned(),
        kind: "text".to_owned(),
        value: "Example".to_owned(),
        default: "Example".to_owned(),
        bounds: "at most 12 bytes".to_owned(),
        source: SettingSource::Default,
        refused: None,
        at_next_start: None,
        needs_restart: true,
        weakens_security: false,
        public: true,
    };
    let view = SettingView {
        key: SIZE.key.to_owned(),
        reason: SIZE.reason.to_owned(),
        kind: "integer".to_owned(),
        value: "10".to_owned(),
        default: "10".to_owned(),
        bounds: "from 1 to 100".to_owned(),
        needs_restart: false,
        weakens_security: true,
        public: false,
        ..name.clone()
    };
    let listed: Vec<SettingView> = ok(peer.clone(), get(SETTINGS_PATH)).await;
    assert_eq!(listed, [name.clone(), view.clone()]);

    let body = json!({"value": "20", "reason": "why"}).to_string();
    let changed: SettingChanged = ok(peer.clone(), put(SIZE.key, body.clone())).await;
    let expected = SettingChanged::Changed {
        old: "10".to_owned(),
        new: "20".to_owned(),
        at_next_start: false,
    };
    assert_eq!(changed, expected);
    assert_eq!(size.get(), 20);
    let again: SettingChanged = ok(peer.clone(), put(SIZE.key, body)).await;
    let unchanged = |value: &str, at_next_start| SettingChanged::Unchanged {
        value: value.to_owned(),
        at_next_start,
    };
    assert_eq!(again, unchanged("20", false));
    let listed: Vec<SettingView> = ok(peer.clone(), get(SETTINGS_PATH)).await;
    let view = SettingView {
        value: "20".to_owned(),
        source: SettingSource::Stored,
        ..view
    };
    assert_eq!(listed, [name.clone(), view.clone()]);

    let entry: (i64, String, String, String, bool) = store
        .read(GLOBAL, |connection| {
            connection.query_row(
                "SELECT at_unix_ms, actor, reason, client, weakens_security FROM audit_entries",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
        })
        .await
        .expect("one entry");
    let expected = (
        AT,
        "1000".to_owned(),
        "why".to_owned(),
        "tests/1".to_owned(),
        true,
    );
    assert_eq!(entry, expected);
    let found: AuditVerification = ok(peer.clone(), get(AUDIT_VERIFY_PATH)).await;
    assert_eq!(found, AuditVerification::Intact { entries: 1 });

    let body = json!({"value": "Other"}).to_string();
    let _: SettingChanged = ok(peer.clone(), put(NAME.key, body.clone())).await;
    let again: SettingChanged = ok(peer.clone(), put(NAME.key, body)).await;
    assert_eq!(again, unchanged("Other", true));
    let listed: Vec<SettingView> = ok(peer.clone(), get(SETTINGS_PATH)).await;
    let name = SettingView {
        at_next_start: Some("Other".to_owned()),
        ..name
    };
    assert_eq!(listed, [name, view]);

    store
        .tamper(GLOBAL, "UPDATE audit_entries SET reason = 'other'")
        .await
        .expect("tampered");
    let found: AuditVerification = ok(peer, get(AUDIT_VERIFY_PATH)).await;
    let AuditVerification::Broken { failure } = found else {
        panic!("{found:?}")
    };
    assert!(failure.contains("entry 1"), "{failure}");
}

#[tokio::test]
async fn a_change_that_is_refused_says_why_and_changes_nothing() {
    let scratch = Scratch::new("refusals");
    let (api, store, size) = api(&scratch).await;
    let peer = for_local_peer(api.clone(), 1000);
    let value = |value: &str| json!({ "value": value }).to_string();
    let reason = |reason: &str| json!({"value": "20", "reason": reason}).to_string();
    let too_long = "x".repeat(ACTOR_TEXT_MAX_BYTES + 1);
    for (router, key, body, expected, named) in [
        (&api, SIZE.key, value("20"), StatusCode::FORBIDDEN, ""),
        (&peer, "nope", value("20"), StatusCode::NOT_FOUND, "nope"),
        (
            &peer,
            SIZE.key,
            value("many"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "integer",
        ),
        (
            &peer,
            SIZE.key,
            value("101"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "from 1 to 100",
        ),
        (
            &peer,
            SIZE.key,
            reason(&too_long),
            StatusCode::UNPROCESSABLE_ENTITY,
            "reason",
        ),
        (
            &peer,
            SIZE.key,
            reason("two\nlines"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "reason",
        ),
        (
            &peer,
            SIZE.key,
            reason("\u{202e}desrever"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "reason",
        ),
        (
            &peer,
            SIZE.key,
            reason(""),
            StatusCode::UNPROCESSABLE_ENTITY,
            "blank",
        ),
        (
            &peer,
            SIZE.key,
            reason(" \u{a0} "),
            StatusCode::UNPROCESSABLE_ENTITY,
            "blank",
        ),
        // A path segment that is not UTF-8 once decoded.
        (&peer, "%FF", value("20"), StatusCode::BAD_REQUEST, "UTF-8"),
        (
            &peer,
            SIZE.key,
            "{".to_owned(),
            StatusCode::BAD_REQUEST,
            "JSON",
        ),
        (
            &peer,
            SIZE.key,
            json!({"value": "20", "because": "why"}).to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "because",
        ),
    ] {
        let (code, content_type, body) = call(router.clone(), put(key, body)).await;
        let problem: Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(code, expected, "{problem}");
        assert_eq!(content_type, "application/problem+json");
        assert!(problem.to_string().contains(named), "{named}: {problem}");
    }
    for path in [SETTINGS_PATH, AUDIT_VERIFY_PATH] {
        let (code, _, _) = call(api.clone(), get(path)).await;
        assert_eq!(code, StatusCode::FORBIDDEN);
    }

    store.stop_writer(GLOBAL, "a test").expect("stopped");
    let (code, _, body) = call(peer.clone(), put(SIZE.key, value("20"))).await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    let body = String::from_utf8(body).expect("text");
    assert!(body.contains("not changed"), "{body}");
    assert_eq!(size.get(), SIZE.default);
    let found: AuditVerification = ok(peer, get(AUDIT_VERIFY_PATH)).await;
    assert_eq!(found, AuditVerification::Intact { entries: 0 });
}

/// Nothing but a verification tells what is wrong, so the caller is sent
/// there.
#[tokio::test]
async fn a_change_refused_for_an_altered_audit_log_says_what_to_run() {
    let scratch = Scratch::new("altered-end");
    let (api, store, size) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let change = |value: &str| put(SIZE.key, json!({ "value": value }).to_string());
    let _: SettingChanged = ok(peer.clone(), change("20")).await;
    store
        .tamper(GLOBAL, "DELETE FROM audit_end")
        .await
        .expect("tampered");
    let (code, content_type, body) = call(peer, change("30")).await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(content_type, "application/problem+json");
    let problem: Value = serde_json::from_slice(&body).expect("JSON");
    let detail = problem["detail"].as_str().expect("a detail");
    for part in ["not changed", "`tabellarius admin audit verify`"] {
        assert!(detail.contains(part), "{part}: {detail}");
    }
    assert_eq!(size.get(), 20);
}

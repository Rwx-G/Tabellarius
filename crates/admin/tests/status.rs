//! The status route over a real store, and who may call it.

#![forbid(unsafe_code)]

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use tabellarius_admin::{
    API_PREFIX, Admin, STATUS_PATH, Status, WriterState, for_local_peer, router,
};
use tabellarius_store::test_families::{
    Alpha, AlphaOp, Beta, CreateWidget, GlobalNotes, NoteFanOut, create_test_account,
    test_master_keys,
};
use tabellarius_store::{
    Batch, DatabaseName, IntentId, IntentRegistry, KeyringFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tower::ServiceExt;

const UPTIME: Duration = Duration::from_millis(42_900);

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("tabellarius-admin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(path.join("data")).expect("scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn open_store(scratch: &Path, clock: Arc<ManualClock>) -> Store {
    let keys = test_master_keys(&scratch.join("credentials")).expect("KEK");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<Alpha>()
        .family::<Beta>()
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(GlobalNotes)
        .build()
        .expect("intents");
    Store::open_with_intents(
        scratch.join("data"),
        keys,
        Arc::new(registry),
        Arc::new(intents),
        clock,
    )
    .await
    .expect("opened")
}

async fn call(router: Router, method: Method, path: &str) -> (StatusCode, String, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(format!("{API_PREFIX}{path}"))
        .body(Body::empty())
        .expect("request");
    let response = router.oneshot(request).await.expect("infallible");
    let content_type = response
        .headers()
        .get("content-type")
        .map(|value| value.to_str().expect("text").to_owned())
        .unwrap_or_default();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    (status, content_type, body.to_vec())
}

#[tokio::test]
async fn the_status_names_what_runs() {
    let scratch = Scratch::new("status");
    let clock = Arc::new(ManualClock::new(1_796_515_200_000));
    let store = Arc::new(open_store(&scratch.0, Arc::clone(&clock)).await);
    let started = Duration::ZERO;
    let api = router(Admin {
        store: Arc::clone(&store),
        clock: Arc::clone(&clock) as _,
        started,
        version: "1.2.3",
        internal_failures: Box::new(|| 7),
    });
    clock.elapse(UPTIME);

    let (code, _, body) = call(for_local_peer(api.clone(), 1000), Method::GET, STATUS_PATH).await;
    assert_eq!(code, StatusCode::OK);
    let status: Status = serde_json::from_slice(&body).expect("a status");
    assert_eq!(status.version, "1.2.3");
    assert_eq!(status.uptime_seconds, UPTIME.as_secs());
    assert_eq!(status.open_account_databases, 0);
    assert_eq!(status.open_intents, 0);
    assert_eq!(status.internal_failures, 7);
    let names: Vec<&str> = status.databases.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, DatabaseName::SERVER.map(|name| name.to_string()));
    assert!(
        status
            .databases
            .iter()
            .all(|database| database.writer == WriterState::Serving)
    );

    // Without a principal no handler runs; what does not exist is a problem.
    for (router, method, path, expected) in [
        (api.clone(), Method::GET, STATUS_PATH, StatusCode::FORBIDDEN),
        (
            for_local_peer(api.clone(), 1000),
            Method::GET,
            "/nothing",
            StatusCode::NOT_FOUND,
        ),
        (
            for_local_peer(api.clone(), 1000),
            Method::POST,
            STATUS_PATH,
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let (code, content_type, body) = call(router, method, path).await;
        assert_eq!(code, expected);
        assert_eq!(content_type, "application/problem+json");
        let problem: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(problem["status"], expected.as_u16());
    }

    drop(api);
    let store = Arc::into_inner(store).expect("the router let the store go");
    store.close().await.expect("closed");
}

#[tokio::test]
async fn the_status_counts_what_is_open_and_shows_a_stopped_writer() {
    let scratch = Scratch::new("counts");
    let clock = Arc::new(ManualClock::new(0));
    let store = Arc::new(open_store(&scratch.0, Arc::clone(&clock)).await);
    let account = AccountId::from_allocated(NonZeroU64::MIN);
    create_test_account(&store, account).await.expect("created");
    let actor = Actor {
        principal: Principal::System,
        reason: None,
        client: None,
    };
    let mut batch = Batch::new(actor, Origin::System, 0);
    batch.push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
        id: None,
        label: "starts the flow".to_owned(),
    }));
    let fan_out = NoteFanOut {
        text: "a note".to_owned(),
        accounts: vec![account],
        server: false,
        home: false,
    };
    let id = IntentId::new("flow").expect("an id");
    store
        .start_intent::<GlobalNotes>(id, &fan_out, batch)
        .await
        .expect("started");
    store
        .stop_writer(DatabaseName::Queue, "the test stops it")
        .expect("stopped");

    let api = router(Admin {
        store: Arc::clone(&store),
        clock,
        started: Duration::ZERO,
        version: "1.2.3",
        internal_failures: Box::new(|| 0),
    });
    let (code, _, body) = call(for_local_peer(api, 0), Method::GET, STATUS_PATH).await;
    assert_eq!(code, StatusCode::OK);
    let status: Status = serde_json::from_slice(&body).expect("a status");
    assert_eq!(status.open_account_databases, 1);
    assert_eq!(status.open_intents, 1);
    for database in &status.databases {
        let expected = if database.name == DatabaseName::Queue.to_string() {
            WriterState::Stopped
        } else {
            WriterState::Serving
        };
        assert_eq!(database.writer, expected, "{}", database.name);
    }
}

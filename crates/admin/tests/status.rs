//! The routes over a real store, and who may call them.

#![forbid(unsafe_code)]

mod common;

use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{Scratch, load, open_store, uri};
use tabellarius_admin::{
    ALERTS_PATH, Admin, AlertList, STATUS_PATH, Status, WriterState, for_local_peer, router,
};
use tabellarius_alert::{AlertFamily, AlertOp, ClearAlert, RaiseAlert};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::test_families::{
    Alpha, AlphaOp, CreateWidget, GlobalNotes, NoteFanOut, create_test_account,
};
use tabellarius_store::{Batch, DatabaseName, IntentId};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};

const UPTIME: Duration = Duration::from_millis(42_900);

/// `method` on `path` of the API.
async fn call(router: Router, method: Method, path: &str) -> (StatusCode, String, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri(path))
        .body(Body::empty())
        .expect("request");
    common::call(router, request).await
}

#[tokio::test]
async fn the_status_names_what_runs() {
    let scratch = Scratch::new("status");
    let clock = Arc::new(ManualClock::new(1_796_515_200_000));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let started = Duration::ZERO;
    let api = router(Admin {
        store: Arc::clone(&store),
        settings: load(SettingsBuilder::default(), &store).await,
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
        (api.clone(), Method::GET, ALERTS_PATH, StatusCode::FORBIDDEN),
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
async fn the_alerts_come_open_ones_first_with_their_times() {
    let scratch = Scratch::new("alerts");
    let clock = Arc::new(ManualClock::new(0));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, 0);
    for (subject, at_unix_ms) in [("ended", 10), ("lasts", 5)] {
        batch.push::<AlertFamily>(AlertOp::RaiseAlert(RaiseAlert {
            id: None,
            kind: "op-log-growth".to_owned(),
            subject: subject.to_owned(),
            text: format!("it {subject}"),
            at_unix_ms,
        }));
    }
    batch.push::<AlertFamily>(AlertOp::ClearAlert(ClearAlert {
        kind: "op-log-growth".to_owned(),
        subject: "ended".to_owned(),
        at_unix_ms: 20,
    }));
    store
        .submit(DatabaseName::Global, batch)
        .await
        .expect("committed");

    let api = router(Admin {
        settings: load(SettingsBuilder::default(), &store).await,
        store,
        clock,
        started: Duration::ZERO,
        version: "1.2.3",
        internal_failures: Box::new(|| 0),
    });
    let (code, _, body) = call(for_local_peer(api, 0), Method::GET, ALERTS_PATH).await;
    assert_eq!(code, StatusCode::OK);
    let list: AlertList = serde_json::from_slice(&body).expect("the alerts");
    let shown: Vec<_> = list
        .alerts
        .iter()
        .map(|alert| {
            (
                alert.kind.as_str(),
                alert.subject.as_str(),
                alert.text.as_str(),
                alert.raised_at_unix_ms,
                alert.cleared_at_unix_ms,
            )
        })
        .collect();
    let kind = "op-log-growth";
    assert_eq!(
        shown,
        [
            (kind, "lasts", "it lasts", 5, None),
            (kind, "ended", "it ended", 10, Some(20))
        ]
    );
    assert_eq!(list.omitted, 0);
}

#[tokio::test]
async fn the_status_counts_what_is_open_and_shows_a_stopped_writer() {
    let scratch = Scratch::new("counts");
    let clock = Arc::new(ManualClock::new(0));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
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
        settings: load(SettingsBuilder::default(), &store).await,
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

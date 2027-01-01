//! The routes of the DKIM keys, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    AFTER_PARAMETER, DKIM_CONFIRM_SEGMENT, DKIM_DISCARD_SEGMENT, DKIM_PATH, DKIM_ROTATE_SEGMENT,
    DKIM_SEGMENT, DOMAINS_PATH, DkimKeyList, DkimKeyPage, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_dnscheck::{DkimRecordFound, PublishedText, ServerSays, ServerText};
use tabellarius_store::{DatabaseName, Store, WalSync};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{DKIM_DOMAINS_PER_PAGE_MAX, DKIM_RETIRED_RECORD_KEPT};

const AT: i64 = 1_796_515_200_000;
const DOMAIN: &str = "example.org";
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;

/// What the second of two nameservers has at a name, when it is not right.
type Wrong = Arc<Mutex<BTreeMap<String, ServerSays<DkimRecordFound>>>>;

struct Api {
    peer: Router,
    store: Arc<Store>,
    wrong: Wrong,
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
    fn refused(&self, status: StatusCode, why: &[&str]) {
        assert_eq!(self.status, status, "{}", self.text);
        for why in why {
            assert!(self.text.contains(why), "{why}: {}", self.text);
        }
    }
}

impl Api {
    /// The API as a local peer has it, with the Hosted domain [`DOMAIN`].
    async fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let mut admin = admin(SettingsBuilder::default(), &store, clock).await;
        let wrong = Wrong::default();
        let published = Arc::clone(&wrong);
        admin.published_dkim = Arc::new(move |name, _| {
            let wrong = published.lock().expect("held").get(&name).cloned();
            let right = ServerSays::Values(DkimRecordFound::Right);
            let says = [right.clone(), wrong.unwrap_or(right)];
            let servers = says.into_iter().zip(["ns1", "ns2"]);
            let servers = servers.map(|(says, server)| ServerText {
                server: format!("{server}.{DOMAIN}"),
                says,
            });
            let found = PublishedText {
                name,
                servers: servers.collect(),
            };
            Box::pin(async move { Ok(found) })
        });
        let api = Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            wrong,
            _scratch: scratch,
        };
        api.host(DOMAIN).await;
        api
    }

    async fn host(&self, domain: &str) {
        let body = json!({ "name": domain });
        let added = self.send(Method::POST, DOMAINS_PATH, &body).await;
        assert_eq!(added.status, StatusCode::OK, "{}", added.text);
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        let text = String::from_utf8(body).expect("text");
        Answer { status, text }
    }

    async fn create(&self) -> Answer {
        self.send(Method::POST, &of(DOMAIN), &json!({})).await
    }

    async fn post(&self, segment: &str, body: Value) -> Answer {
        let path = format!("{}/{segment}", of(DOMAIN));
        self.send(Method::POST, &path, &body).await
    }

    async fn show(&self, domain: &str) -> Answer {
        self.send(Method::GET, &of(domain), &json!({})).await
    }

    async fn states(&self) -> Vec<String> {
        let shown: DkimKeyList = self.show(DOMAIN).await.read();
        shown.keys.into_iter().map(|key| key.state).collect()
    }

    /// The last entry of the audit log: its action, its reason and its new value.
    async fn audited(&self) -> String {
        let sql = "SELECT concat_ws(' ', action, target, reason, new_value)
                   FROM audit_entries ORDER BY position DESC LIMIT 1";
        let read = self.store.read(DatabaseName::Global, move |connection| {
            connection.query_row(sql, [], |row| row.get(0))
        });
        read.await.expect("an entry")
    }
}

/// The path of the keys of `domain`.
fn of(domain: &str) -> String {
    format!("{DOMAINS_PATH}/{domain}/{DKIM_SEGMENT}")
}

#[tokio::test]
async fn keys_are_made_confirmed_rotated_and_shown_with_their_records() {
    let api = Api::new("dkim").await;
    let none: DkimKeyList = api.show(DOMAIN).await.read();
    assert!(none.keys.is_empty());
    let made: DkimKeyList = api.create().await.read();
    assert_eq!(made.domain.name, DOMAIN);
    assert_eq!(made.keys.len(), 2);
    for key in &made.keys {
        assert_eq!((&*key.state, key.usable), ("waiting", true));
        assert_eq!(key.record.strings.concat(), key.record.value);
        assert_eq!(
            key.record.name,
            format!("{}._domainkey.{DOMAIN}", key.selector)
        );
        assert!(key.record.line.starts_with(&key.record.name));
    }
    assert_eq!(api.show(DOMAIN).await.read::<DkimKeyList>(), made);
    let again: DkimKeyList = api.create().await.read();
    assert!(again.keys.is_empty());

    let waits = ["confirm", "discard"];
    let rotated = api.post(DKIM_ROTATE_SEGMENT, json!({})).await;
    rotated.refused(CONFLICT, &waits);
    let confirmed = api.post(DKIM_CONFIRM_SEGMENT, json!({ "reason": "ready" }));
    let confirmed: DkimKeyList = confirmed.await.read();
    assert!(confirmed.keys.iter().all(|key| key.state == "signing"));
    let audited = api.audited().await;
    assert!(audited.contains("ready"), "{audited}");
    assert!(!audited.contains("not checked"), "{audited}");

    let new = api.post(DKIM_ROTATE_SEGMENT, json!({})).await;
    assert_eq!(new.read::<DkimKeyList>().keys.len(), 2);
    let discarded = api.post(DKIM_DISCARD_SEGMENT, json!({})).await;
    assert_eq!(discarded.read::<DkimKeyList>().keys.len(), 2);
    let nothing = api.post(DKIM_DISCARD_SEGMENT, json!({})).await;
    nothing.refused(CONFLICT, &["no DKIM key that waits"]);
    assert_eq!(api.states().await, ["signing", "signing"]);
    api.post(DKIM_ROTATE_SEGMENT, json!({})).await;
    let confirmed = api.post(DKIM_CONFIRM_SEGMENT, json!({})).await;
    let confirmed: DkimKeyList = confirmed.read();
    let kept = i64::try_from(DKIM_RETIRED_RECORD_KEPT.as_millis()).expect("days");
    let until: Vec<_> = confirmed
        .keys
        .iter()
        .map(|key| (&*key.state, key.record_until_unix_ms))
        .collect();
    let (signs, retired) = (("signing", None), ("retired", Some(AT + kept)));
    assert_eq!(until, [signs, signs, retired, retired]);
}

#[tokio::test]
async fn no_key_signs_until_every_nameserver_has_every_record() {
    let api = Api::new("dkim-confirm").await;
    let made: DkimKeyList = api.create().await.read();
    let name = &made.keys[1].record.name;
    let wrong = DkimRecordFound::Wrong {
        problem: "it holds another key",
        text: "v=DKIM1; p=AAAA".to_owned(),
    };
    for (says, why) in [
        (
            ServerSays::Values(DkimRecordFound::Missing),
            "has no such record",
        ),
        (
            ServerSays::Values(DkimRecordFound::Several(2)),
            "has 2 TXT records",
        ),
        (ServerSays::Values(wrong), "it holds another key"),
        (ServerSays::Silent("a timeout".to_owned()), "a timeout"),
    ] {
        api.wrong.lock().expect("held").insert(name.clone(), says);
        let refused = api.post(DKIM_CONFIRM_SEGMENT, json!({})).await;
        let server = format!("{name}: ns2.{DOMAIN}");
        refused.refused(CONFLICT, &["were not changed", &server, why]);
        assert!(!refused.text.contains("ns1."), "{}", refused.text);
        assert!(!refused.text.contains(&made.keys[0].record.name));
        assert_eq!(api.states().await, ["waiting", "waiting"]);
    }
    let unchecked = api.post(DKIM_CONFIRM_SEGMENT, json!({ "unchecked": true }));
    unchecked.await.read::<DkimKeyList>();
    assert_eq!(api.states().await, ["signing", "signing"]);
    let audited = api.audited().await;
    assert!(audited.contains("records not checked"), "{audited}");
}

#[tokio::test]
async fn a_domain_that_is_not_hosted_has_no_keys_and_a_removed_one_loses_them() {
    let api = Api::new("dkim-hosted").await;
    let refused = ["example.net is not a Hosted domain"];
    api.show("example.net").await.refused(NOT_FOUND, &refused);
    let created = api.send(Method::POST, &of("example.net"), &json!({})).await;
    created.refused(NOT_FOUND, &refused);
    api.create().await.read::<DkimKeyList>();
    let path = format!("{DOMAINS_PATH}/{DOMAIN}");
    let removed = api.send(Method::DELETE, &path, &json!({})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.text);
    let rows = api.store.read(DatabaseName::Global, |connection| {
        connection.query_row("SELECT count(*) FROM dkim_keys", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    assert_eq!(rows.await.expect("read"), 0);
    api.host(DOMAIN).await;
    assert!(api.states().await.is_empty());
}

#[tokio::test]
async fn the_keys_of_every_domain_are_listed_by_pages() {
    let api = Api::new("dkim-pages").await;
    api.create().await.read::<DkimKeyList>();
    let mut expected = vec![DOMAIN.to_owned()];
    for number in 0..DKIM_DOMAINS_PER_PAGE_MAX {
        let domain = format!("d{number:02}.example");
        api.host(&domain).await;
        expected.push(domain);
    }
    expected.sort();
    let first: DkimKeyPage = api.send(Method::GET, DKIM_PATH, &json!({})).await.read();
    assert_eq!(first.domains.len(), DKIM_DOMAINS_PER_PAGE_MAX);
    let next = first.next.expect("one is left");
    let path = format!("{DKIM_PATH}?{AFTER_PARAMETER}={next}");
    let second: DkimKeyPage = api.send(Method::GET, &path, &json!({})).await.read();
    assert_eq!(second.next, None);
    let all: Vec<_> = first.domains.into_iter().chain(second.domains).collect();
    let names: Vec<_> = all.iter().map(|list| list.domain.name.clone()).collect();
    assert_eq!(names, expected);
    for list in all {
        let count = if list.domain.name == DOMAIN { 2 } else { 0 };
        assert_eq!(list.keys.len(), count, "{}", list.domain.name);
    }
}

/// The commit fails at its last sync, so nobody knows.
#[tokio::test]
async fn what_may_be_stored_is_not_denied() {
    let api = Api::new("dkim-unknown").await;
    let failing = api.store.fail_wal_sync(DatabaseName::Global, WalSync::File);
    failing.expect("open");
    let made = api.create().await;
    made.refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        &["it is not known whether"],
    );
    assert!(!made.text.contains("were not changed"), "{}", made.text);
}

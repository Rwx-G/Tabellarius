//! The routes of the Shadow mode, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    SHADOW_PATH, ShadowEnd, ShadowSample, ShadowSource, ShadowStatus, for_local_peer, router,
};
use tabellarius_config::{Handle, Setting, SettingsBuilder, TextBounds};
use tabellarius_spam::ServerFindings;
use tabellarius_spam::shadow::{
    self, Judged, Kept, Label, Missed, MissedCopies, Relabel, Unlabeled, keep, label_all,
};
use tabellarius_store::{DatabaseName, MessageFields, MessageMetadata, Store};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::limits::{SHADOW_LIFE, SHADOW_SILENCE_ALERT};
use tabellarius_types::{Clock, ManualClock};

const AT: i64 = 1_796_515_200_000;
const LIVE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25));
const TEXT: &[u8] = b"Subject: a private matter\r\n\r\nBetween us.\r\n";
const SOURCE: Setting<String> = Setting {
    key: "test.shadow",
    reason: "the tests need one",
    default: "",
    bounds: TextBounds::max_bytes(39),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

struct Api {
    peer: Router,
    store: Arc<Store>,
    clock: Arc<ManualClock>,
    source: Handle<String>,
    settings: Arc<tabellarius_config::Settings>,
    /// What the server says of the source.
    read: Arc<Mutex<Option<(IpAddr, bool)>>>,
    missed: Arc<MissedCopies>,
    _scratch: Scratch,
}

impl Api {
    async fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let mut builder = SettingsBuilder::default();
        let source = builder.register(SOURCE);
        let mut admin = admin(builder, &store, Arc::clone(&clock)).await;
        let read = Arc::new(Mutex::new(None));
        let told = Arc::clone(&read);
        admin.shadow = ShadowSource {
            key: SOURCE.key,
            read: Box::new(move || *told.lock().expect("held")),
            missed: Arc::default(),
        };
        let missed = Arc::clone(&admin.shadow.missed);
        let settings = Arc::clone(&admin.settings);
        Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            clock,
            source,
            settings,
            read,
            missed,
            _scratch: scratch,
        }
    }

    fn system() -> Actor {
        Actor::new(Principal::System)
    }

    /// Turns the mode on, with a sample that has no copy.
    async fn begin(&self) {
        self.turn_on().await;
        let begun = shadow::begin(&self.store, Self::system(), Origin::System, AT);
        begun.await.expect("begun");
        self.evaluated("evaluated", "words", 1).await;
    }

    /// Counts what no copy of these tests has, which no layer judges.
    async fn evaluated(&self, what: &str, name: &str, count: u64) {
        let row = format!("INSERT INTO spam_shadow_counts VALUES (0, '{what}', '{name}', {count})");
        let counted = self.store.tamper(DatabaseName::Shadow, row);
        counted.await.expect("counted");
    }

    async fn turn_on(&self) {
        let live = LIVE.to_string();
        let set = self
            .settings
            .set(&self.store, Self::system(), AT, SOURCE.key, &live);
        set.await.expect("set");
        self.reads(Some((LIVE, true)));
    }

    fn reads(&self, source: Option<(IpAddr, bool)>) {
        *self.read.lock().expect("held") = source;
    }

    /// Gives its id in the sample.
    async fn keep(&self, client: Option<IpAddr>) -> i64 {
        let copy = Judged {
            at_unix_ms: self.clock.now_unix_ms(),
            size: TEXT.len() as u64,
            server_version: "1.2.3",
            sender: Some("sender@example.net"),
            client,
            findings: &ServerFindings::default(),
            refusal: None,
            withheld: Vec::new(),
            verdicts: Vec::new(),
            said: &MessageMetadata::fit(MessageFields::default()),
        };
        let kept = keep(&self.store, copy, Cursor::new(TEXT)).await;
        match kept.expect("counted") {
            Kept::InTheSample(id) => id,
            Kept::Not(why) => panic!("{why:?}"),
        }
    }

    async fn ask(&self, method: Method, body: &Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri(SHADOW_PATH))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn status(&self) -> ShadowStatus {
        let (status, text) = self.ask(Method::GET, &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(
            !text.contains("example") && !text.contains("private"),
            "{text}"
        );
        serde_json::from_str(&text).expect("a status")
    }

    /// The one problem the status has.
    async fn problem(&self) -> String {
        let mut problems = self.status().await.problems;
        assert_eq!(problems.len(), 1, "{problems:?}");
        problems.remove(0)
    }

    /// The audit entries of the end and of the setting, with their reasons.
    async fn audited(&self) -> Vec<(String, String, Option<String>)> {
        let read = self.store.read(DatabaseName::Global, |connection| {
            let mut entries = connection.prepare(
                "SELECT action, target, reason FROM audit_entries
                 WHERE actor_kind = 'local_peer' ORDER BY position",
            )?;
            let rows = entries.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect()
        });
        read.await.expect("read")
    }
}

#[tokio::test]
async fn the_status_says_what_is_wrong() {
    let api = Api::new("shadow-status").await;
    let off = api.status().await;
    assert_eq!((off.source, &off.sample), (None, &ShadowSample::None));
    assert!(off.problems.is_empty() && off.ended.is_empty());

    api.begin().await;
    api.keep(Some(LIVE)).await;
    let status = api.status().await;
    assert_eq!(status.source, Some(LIVE));
    assert_eq!(status.problems, Vec::<String>::new());
    let ShadowSample::There {
        ends_at_unix_ms,
        found,
    } = status.sample
    else {
        panic!("a sample");
    };
    let life = i64::try_from(SHADOW_LIFE.as_millis()).expect("days");
    assert_eq!(ends_at_unix_ms, Some(AT + life));
    assert_eq!(found.first_at_unix_ms, Some(AT));
    assert_eq!(found.sample.iter().map(|one| one.messages).sum::<u64>(), 1);

    api.reads(Some((LIVE, false)));
    assert!(api.problem().await.contains("Trusted relays"));
    api.reads(Some((LIVE, true)));
    api.clock.elapse(SHADOW_SILENCE_ALERT);
    assert!(api.problem().await.contains("no copy came"));
    // Nobody waits for one once it is off.
    api.reads(None);
    assert_eq!(api.status().await.problems, Vec::<String>::new());
    api.keep(None).await;
    assert!(api.problem().await.contains("1 of 2 copies"));
}

#[tokio::test]
async fn the_end_empties_the_setting_and_is_audited_with_it() {
    let api = Api::new("shadow-end").await;
    let (status, text) = api.ask(Method::DELETE, &json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert_eq!(api.audited().await, []);

    api.begin().await;
    let first = api.keep(Some(LIVE)).await;
    let labels = vec![Relabel {
        id: first,
        before: None,
        label: Some(Label::Spam),
    }];
    let not = label_all(&api.store, labels).await.expect("labeled");
    assert_eq!(not, Unlabeled::default());
    let (status, text) = api.ask(Method::DELETE, &json!({ "reason": "done" })).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let ended: ShadowEnd = serde_json::from_str(&text).expect("an end");
    assert!(!ended.files_left && !ended.found.is_lost);
    assert_eq!(ended.found.labeled, 1);
    assert_eq!(api.source.get(), "");
    let why = Some("done".to_owned());
    let mut audited = api.audited().await;
    audited.sort_unstable();
    let entry = |action: &str, target: &str| (action.to_owned(), target.to_owned(), why.clone());
    let expected = [
        entry("setting.change", SOURCE.key),
        entry("shadow.end", "shadow"),
    ];
    assert_eq!(audited, expected);
    let after = api.status().await;
    assert_eq!(after.sample, ShadowSample::None);
    assert_eq!(after.ended.len(), 1);
    assert_eq!(after.ended[0].found, Some(ended.found));
}

/// The labels are the work of somebody: they go when it is said, not for a read
/// that fails.
#[tokio::test]
async fn a_sample_that_cannot_be_read_is_ended_by_who_says_so() {
    let api = Api::new("shadow-lost").await;
    api.begin().await;
    api.keep(Some(LIVE)).await;
    let broken = api
        .store
        .tamper(DatabaseName::Shadow, "DROP TABLE spam_shadow_counts");
    broken.await.expect("altered");
    let status = api.status().await;
    assert_eq!(status.sample, ShadowSample::Unreadable);
    assert!(status.problems[0].contains("cannot be read"));

    let (status, _) = api.ask(Method::DELETE, &json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(api.source.get(), LIVE.to_string());
    assert_eq!(api.audited().await, []);
    let (status, text) = api
        .ask(Method::DELETE, &json!({ "may_be_lost": true }))
        .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let ended: ShadowEnd = serde_json::from_str(&text).expect("an end");
    assert!(ended.found.is_lost);
    assert_eq!(api.source.get(), "");
    assert_eq!(api.status().await.sample, ShadowSample::None);
}

/// A copy that comes after the restore does not hide it.
#[tokio::test]
async fn a_restored_sample_is_told_until_the_end() {
    let api = Api::new("shadow-restored").await;
    api.turn_on().await;
    // The key alone is in the backup.
    let begun = api.store.begin_shadow(Api::system(), Origin::System, AT);
    begun.await.expect("begun");
    assert!(api.problem().await.contains("restored"));
    api.evaluated("evaluated", "words", 1).await;
    for _ in 0..2 {
        api.keep(Some(LIVE)).await;
        assert!(api.problem().await.contains("restored"));
    }
}

#[tokio::test]
async fn layers_that_fail_are_told() {
    let api = Api::new("shadow-layers").await;
    api.turn_on().await;
    let begun = shadow::begin(&api.store, Api::system(), Origin::System, AT);
    begun.await.expect("begun");
    // Without an account, and with a filter that has no layer that works.
    api.evaluated("not-evaluated", "of-accounts no-account", 90)
        .await;
    assert_eq!(api.status().await.problems, Vec::<String>::new());
    api.keep(Some(LIVE)).await;
    assert!(api.problem().await.contains("judged nothing"));

    api.evaluated("evaluated", "lists", 90).await;
    api.evaluated("not-evaluated", "lists late", 9).await;
    assert_eq!(api.status().await.problems, Vec::<String>::new());
    api.evaluated("not-evaluated", "lists unavailable", 1).await;
    let problem = api.problem().await;
    let expected = "the layer lists was not evaluated 10 times of 100: late 9, unavailable 1";
    assert_eq!(problem, expected);
    // The one that judged nothing comes before all else.
    api.reads(Some((LIVE, false)));
    let none = "DELETE FROM spam_shadow_counts WHERE what = 'evaluated'";
    let none = api.store.tamper(DatabaseName::Shadow, none);
    none.await.expect("altered");
    let problems = api.status().await.problems;
    assert!(problems[0].contains("judged nothing"), "{problems:?}");
}

/// Those that are missed are in the status without a sample too, and in the report.
#[tokio::test]
async fn the_copies_that_are_missed_are_told() {
    let api = Api::new("shadow-missed").await;
    let other = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    // Anybody can name a marked address.
    api.missed.count(Missed::RefusedToStranger);
    assert_eq!(api.status().await.problems, Vec::<String>::new());
    api.missed.refused_from(other);
    let problem = api.problem().await;
    assert!(problem.contains("1 copies") && problem.contains(&other.to_string()));
    assert!(problem.contains("the mode is off"), "{problem}");

    api.begin().await;
    api.missed.begin();
    assert_eq!(api.status().await.problems, Vec::<String>::new());
    for missed in Missed::ALL {
        api.missed.count(missed);
    }
    // Written by the first, and told by the second as before.
    let told = api.status().await.problems;
    assert_eq!(told.len(), Missed::ALL.len() - 1, "{told:?}");
    assert!(told[0].contains(&format!("only {LIVE}")), "{told:?}");
    assert_eq!(api.status().await.problems, told);

    api.missed.count(Missed::NotJudged);
    let (status, text) = api.ask(Method::DELETE, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let ended: ShadowEnd = serde_json::from_str(&text).expect("an end");
    let missed = ended.found.counts.iter().filter(|one| one.what == "missed");
    let expected = Missed::ALL.len() as u64 + 1;
    assert_eq!(missed.map(|one| one.count).sum::<u64>(), expected);
}

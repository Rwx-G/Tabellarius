//! The view in which the sample is labeled, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    DetailsView, DifferencesView, LABELING_LINK_PATH, LABELING_PATH, LabelNow, Labeled, Labeling,
    LabelingLinkMade, MESSAGE_GONE, MODE_ENDED, MessageView, NOT_LABELED, NextView, PROBLEM_CODE,
    SHADOW_PATH, SHADOW_REPORT_PATH, SampleId, SessionView, ShadowFound, Tunnel, ViewAddress,
    WeekView, WeeksView, any_user_can_take, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_http::{
    ConnectionLimits, GuardedRouter, PageFile, Pages, REQUEST_HEADER, REQUEST_HEADER_VALUE,
    RouteClass, serve_connection,
};
use tabellarius_spam::shadow::{
    self, Judged, Kept, Label, Outcome, Relabel, Report, SampledMessage, Verdict, Waits, keep,
    next_to_label,
};
use tabellarius_spam::{
    AuthorProof, Decision, Facts, Score, ServerFindings, Signal, Thresholds, VerdictRecord,
};
use tabellarius_store::{
    AddressGroup, Batch, Correspondent, DatabaseName, MessageFields, MessageMetadata, Store,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::DAY_MS;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    LABELING_IDLE_TIMEOUT, LABELING_LINK_LIFE, SHADOW_READS_PER_ENTRY, SHADOW_SAMPLE_PER_PAGE,
};
use tabellarius_types::origin::WebOrigin;
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tower::ServiceExt;

const AT: i64 = 1_796_515_200_000;
/// The Monday before.
const WEEK: i64 = AT - 6 * DAY_MS;
/// From [`AT`] to a time when its week is over.
const TO_THE_NEXT_WEEK: Duration = Duration::from_secs(8 * 24 * 60 * 60);
const PORT: u16 = 325;
/// That of a browser on another computer.
const TUNNEL_PORT: u16 = 8725;
const CONTENT_HOST: &str = "content.mail.example.com";
const TEXT: &[u8] = b"Subject: a private matter\r\n\r\nBetween us.\r\n";
const INBOX: Outcome = Outcome::Filed(Decision::Inbox);
const JUNK: Outcome = Outcome::Filed(Decision::Junk);

static PAGES: Pages = Pages {
    shell: "<!doctype html><script nonce=\"TABELLARIUS-CSP-NONCE\" src=\"/assets/a.js\"></script>",
    files: &[PageFile {
        name: "a.js",
        media_type: "text/javascript",
        plain: b"plain",
        gzip: b"gzip",
        brotli: b"brotli",
    }],
};

struct Site {
    socket: Router,
    view: GuardedRouter,
    is_open: Arc<AtomicBool>,
    labeling: Arc<Labeling>,
    store: Arc<Store>,
    clock: Arc<ManualClock>,
    _scratch: Scratch,
}

fn origin() -> WebOrigin {
    WebOrigin::loopback(PORT)
}

fn system() -> Actor {
    Actor::new(Principal::System)
}

impl Site {
    async fn new(name: &str) -> Self {
        Self::with(name, Some((PORT, None)), Some(&PAGES)).await
    }

    /// A site whose listener has a port, behind the proxy of an origin or not.
    async fn with(
        name: &str,
        listener: Option<(u16, Option<WebOrigin>)>,
        pages: Option<&'static Pages>,
    ) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let mut admin = admin(SettingsBuilder::default(), &store, Arc::clone(&clock)).await;
        let host = DomainName::parse(CONTENT_HOST).expect("a name");
        let is_open = Arc::new(AtomicBool::new(true));
        let address = listener.map(|(port, behind)| ViewAddress {
            port,
            behind,
            is_open: Arc::clone(&is_open),
        });
        let origins = address
            .as_ref()
            .map_or_else(|| vec![origin()], ViewAddress::origins);
        let labeling = Labeling::new(store.clone(), clock.clone(), host, address, pages);
        let labeling = Arc::new(labeling.expect("a key"));
        admin.labeling = Arc::clone(&labeling);
        Self {
            socket: for_local_peer(router(admin), 1000),
            view: labeling.routes(origins).router(Arc::clone(&labeling)),
            labeling,
            is_open,
            store,
            clock,
            _scratch: scratch,
        }
    }

    async fn begun(name: &str) -> Self {
        let site = Self::new(name).await;
        site.begin().await;
        site
    }

    async fn begin(&self) {
        let begun = shadow::begin(&self.store, system(), Origin::System, AT);
        begun.await.expect("begun");
    }

    async fn end(&self) {
        let batch = Batch::new(system(), Origin::System, AT);
        let ended = shadow::end(&self.store, batch, AT, false).await;
        ended.expect("ended");
    }

    /// Gives the message `id` a number that is the same in every sample.
    async fn renumber(&self, id: i64, number: i64) -> i64 {
        let sql = format!("UPDATE spam_shadow_messages SET id = {number} WHERE id = {id}");
        let altered = self.store.tamper(DatabaseName::Shadow, sql);
        altered.await.expect("altered");
        number
    }

    /// Has every message of the sample in the queue, in the order of their ids.
    async fn queue_all(&self) {
        let draw = "UPDATE spam_shadow_messages SET draw = id";
        let altered = self.store.tamper(DatabaseName::Shadow, draw);
        altered.await.expect("altered");
    }

    /// Has the message `id`, which has no label, labeled as wanted.
    async fn wanted(&self, id: i64) {
        let labels = vec![Relabel {
            id,
            before: None,
            label: Some(Label::Wanted),
        }];
        let not = shadow::label_all(&self.store, labels).await;
        assert_eq!(not.expect("wrote"), shadow::Unlabeled::default());
    }

    /// Keeps a message from `sender`, with a verdict for each of `outcomes`.
    async fn keep(&self, sender: &str, outcomes: &[Outcome]) -> i64 {
        let verdicts = outcomes.iter().enumerate().map(|(index, outcome)| Verdict {
            // The other way round than their addresses are sorted.
            recipients: vec![format!("user{:02}@example.org", 99 - index)],
            outcome: *outcome,
            record: record(*outcome),
        });
        let mut fields = MessageFields::default();
        fields.details.subject = "a private matter".to_owned();
        fields.details.preview = "Between us.".to_owned();
        fields.details.from = vec![AddressGroup {
            name: None,
            members: vec![Correspondent {
                name: Some("Somebody".to_owned()),
                address: Some(sender.to_owned()),
            }],
        }];
        let copy = Judged {
            at_unix_ms: self.clock.now_unix_ms(),
            size: TEXT.len() as u64,
            server_version: "1.2.3",
            sender: Some(sender),
            client: None,
            findings: &ServerFindings::default(),
            refusal: None,
            withheld: Vec::new(),
            verdicts: verdicts.collect(),
            said: &MessageMetadata::fit(fields),
        };
        match keep(&self.store, copy, Cursor::new(TEXT)).await {
            Ok(Kept::InTheSample(id)) => id,
            other => panic!("{other:?}"),
        }
    }

    /// Has the week of the messages be over.
    fn next_week(&self) {
        self.clock.elapse(TO_THE_NEXT_WEEK);
    }

    /// Draws what would have reached the Inbox alone so that the queue has none.
    async fn past_the_queue(&self) {
        let altered = self.store.tamper(
            DatabaseName::Shadow,
            "UPDATE spam_shadow_messages SET draw = 4611686018427387904 + id",
        );
        altered.await.expect("altered");
    }

    async fn sampled(&self, id: i64) -> SampledMessage {
        let found = shadow::message(&self.store, id).await;
        found.expect("read").expect("kept")
    }

    async fn report(&self) -> Report {
        shadow::report(&self.store).await.expect("read")
    }

    /// What the command asks for a link.
    async fn ask_link(&self) -> (StatusCode, String) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri(LABELING_LINK_PATH))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .expect("valid");
        let (status, _, body) = call(self.socket.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn link(&self) -> LabelingLinkMade {
        let (status, text) = self.ask_link().await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("a link")
    }

    /// Asks the view as its page does, with `cookie` when there is one.
    async fn ask(
        &self,
        method: &Method,
        path: &str,
        cookie: Option<&str>,
        body: &Value,
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, format!("127.0.0.1:{PORT}"))
            .header(header::USER_AGENT, "a browser");
        if *method != Method::GET {
            request = request
                .header(header::ORIGIN, origin().as_str())
                .header("tabellarius-request", "1")
                .header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, format!("other=1; {cookie}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("valid");
        let response = self.view.clone().oneshot(request).await.expect("answered");
        let (head, body) = response.into_parts();
        let body = to_bytes(body, 1 << 20).await.expect("read");
        let text = String::from_utf8(body.to_vec()).expect("text");
        (head.status, head.headers, text)
    }

    async fn redeem(&self, token: &str) -> (StatusCode, HeaderMap, String) {
        let body = json!({ "token": token });
        self.ask(&Method::POST, "/shadow/session", None, &body)
            .await
    }

    /// Opens a session, and gives its cookie.
    async fn open(&self) -> String {
        let link = self.link().await;
        let (status, headers, text) = self.redeem(token(&link)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
        let cookie = headers[header::SET_COOKIE].to_str().expect("text");
        cookie.split(';').next().expect("a cookie").to_owned()
    }

    async fn post(&self, cookie: &str, path: &str, body: &Value) -> (StatusCode, String) {
        let (status, _, text) = self.ask(&Method::POST, path, Some(cookie), body).await;
        (status, text)
    }

    async fn get(&self, cookie: &str, path: &str) -> (StatusCode, String) {
        let asked = self.ask(&Method::GET, path, Some(cookie), &Value::Null);
        let (status, _, text) = asked.await;
        (status, text)
    }

    async fn done<T: serde::de::DeserializeOwned>(
        &self,
        cookie: &str,
        path: &str,
        body: &Value,
    ) -> T {
        let (status, text) = self.post(cookie, path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        serde_json::from_str(&text).expect(path)
    }

    /// The entries of the audit log about the sample, by action: who, with what,
    /// and what of it.
    async fn audited(&self, action: &'static str) -> Vec<(String, String, Option<String>)> {
        let read = self.store.read(DatabaseName::Global, move |connection| {
            let mut entries = connection.prepare(
                "SELECT actor, client, new_value FROM audit_entries
                 WHERE action = ?1 AND target = 'shadow' ORDER BY position",
            )?;
            let rows =
                entries.query_map([action], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect()
        });
        read.await.expect("read")
    }
}

fn record(outcome: Outcome) -> VerdictRecord {
    VerdictRecord {
        score: Score::points(3),
        thresholds: Thresholds::default(),
        decision: match outcome {
            Outcome::Filed(decision) => decision,
            Outcome::Refused => Decision::Junk,
        },
        withheld: None,
        is_protected: false,
        layers: Vec::new(),
        signals: vec![Signal {
            layer: "words".to_owned(),
            name: "telltale".to_owned(),
            score: Score::points(3),
            detail: None,
            is_decisive: false,
        }],
        author_proof: AuthorProof::Undetermined,
        facts: Facts::new(),
        signals_left_out: 0,
        withheld_deferral: false,
        authentication: Vec::new(),
        standing: None,
    }
}

fn token(link: &LabelingLinkMade) -> &str {
    let (page, token) = link.url.expose().split_once('#').expect("a fragment");
    assert_eq!(page, format!("{}{LABELING_PATH}", origin()));
    token
}

fn code(text: &str) -> String {
    let problem: Value = serde_json::from_str(text).expect("a problem");
    problem[PROBLEM_CODE].as_str().unwrap_or("none").to_owned()
}

/// The routes are those the builder lists: one that is added is asked here.
#[tokio::test]
async fn no_route_answers_whom_it_is_not_for() {
    let site = Site::begun("routes").await;
    let cookie = site.open().await;
    let routes = site.labeling.routes(vec![origin()]);
    let classes = routes.routes().iter().map(|route| route.class);
    let with_a_session = classes.filter(|class| *class == RouteClass::Session);
    assert!(with_a_session.count() > 5);
    for route in routes.routes() {
        let path = route.path.replace("{name}", "a.js");
        let body = json!({});
        let (status, _, _) = site.ask(&route.method, &path, None, &body).await;
        let is_refused = status == StatusCode::UNAUTHORIZED;
        assert_eq!(is_refused, route.class == RouteClass::Session, "{path}");
        let made_up = Some("__Host-tabellarius-labeling=made-up");
        let (status, _, _) = site.ask(&route.method, &path, made_up, &body).await;
        assert_eq!(status == StatusCode::UNAUTHORIZED, is_refused, "{path}");
        if route.method == Method::GET {
            continue;
        }
        // A page of anybody could ask for one: the links to unsubscribe alone may.
        assert_ne!(route.class, RouteClass::SignedUrl, "{path}");
        for (name, value) in [
            ("tabellarius-request", "1"),
            ("origin", origin().as_str()),
            ("origin", "https://attacker.example"),
        ] {
            let request = Request::builder()
                .method(&route.method)
                .uri(&path)
                .header(header::HOST, format!("127.0.0.1:{PORT}"))
                .header(header::COOKIE, &cookie)
                .header(name, value)
                .body(Body::empty())
                .expect("valid");
            let response = site.view.clone().oneshot(request).await.expect("answered");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path} {name}");
        }
    }
}

#[tokio::test]
async fn the_command_says_what_would_fail() {
    let site = Site::new("nothing").await;
    let (status, text) = site.ask_link().await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(text.contains("no sample"), "{text}");
    site.begin().await;
    let link = site.link().await;
    let there = |port| format!("http://127.0.0.1:{port}{LABELING_PATH}#{}", token(&link));
    let tunnel = Tunnel {
        port: PORT,
        local_port: TUNNEL_PORT,
        mail_host: "mail.example.com".to_owned(),
        url: there(TUNNEL_PORT).into(),
    };
    assert_eq!(link.tunnel, Some(tunnel));
    assert_eq!(link.url, there(PORT).into());
    assert_eq!(link.warnings.len(), 1, "{:?}", link.warnings);
    assert!(link.warnings[0].contains(CONTENT_HOST), "no certificate");

    for (name, listener, pages, said) in [
        ("no-listener", None, Some(&PAGES), "127.0.0.1"),
        ("no-pages", Some((PORT, None)), None, "no pages"),
    ] {
        let site = Site::with(name, listener, pages).await;
        site.begin().await;
        let (status, text) = site.ask_link().await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(text.contains(said), "{text}");
    }
    // Something else may have the port, and would be sent the token.
    site.is_open.store(false, Ordering::Release);
    let (status, text) = site.ask_link().await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains("is not open"), "{text}");
    let behind = WebOrigin::parse("https://admin.example.org").expect("an origin");
    let site = Site::with("behind", Some((PORT, Some(behind))), Some(&PAGES)).await;
    site.begin().await;
    let link = site.link().await;
    assert_eq!(link.tunnel, None);
    let url = link.url.expose();
    assert!(url.starts_with("https://admin.example.org/shadow#"));
}

/// Such a port is still served, and has the same number on both sides.
#[tokio::test]
async fn a_port_that_any_user_can_take_is_said() {
    let first = 1024;
    assert!(!any_user_can_take(first - 1) && any_user_can_take(first));
    let site = Site::with("high-port", Some((first, None)), Some(&PAGES)).await;
    site.begin().await;
    let link = site.link().await;
    let said = &link.warnings[1];
    assert!(
        said.contains("port 1024 while the server is down"),
        "{said}"
    );
    let tunnel = link.tunnel.expect("a tunnel");
    assert_eq!((tunnel.port, tunnel.local_port), (first, first));
    assert_eq!(tunnel.url, link.url);
}

/// A browser names the port of its own computer, and is answered as one of the host.
#[tokio::test]
async fn the_view_is_opened_through_the_tunnel() {
    let site = Site::begun("tunnel").await;
    let link = site.link().await;
    let there = format!("127.0.0.1:{TUNNEL_PORT}");
    let ask = async |host: &str| {
        let request = Request::post("/shadow/session")
            .header(header::HOST, host)
            .header(header::ORIGIN, format!("http://{there}"))
            .header(REQUEST_HEADER, REQUEST_HEADER_VALUE)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "token": token(&link) }).to_string()))
            .expect("valid");
        let response = site.view.clone().oneshot(request).await.expect("answered");
        response.status()
    };
    // A page that somebody serves on that port of the host is not of this server.
    assert_eq!(
        ask(&format!("127.0.0.1:{PORT}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(ask(&there).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_link_opens_the_view_once() {
    let site = Site::begun("link").await;
    let late = site.link().await;
    site.clock.elapse(LABELING_LINK_LIFE);
    let late = site.redeem(token(&late)).await;
    let before = site.link().await;
    let link = site.link().await;
    let replaced = site.redeem(token(&before)).await;
    let unknown = site.redeem("unknown").await;
    let (status, headers, _) = site.redeem(token(&link)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let used = site.redeem(token(&link)).await;
    for (status, headers, text) in [&late, &replaced, &unknown, &used] {
        assert_eq!(*status, StatusCode::FORBIDDEN);
        assert!(!headers.contains_key(header::SET_COOKIE));
        // Nothing tells which it was.
        assert_eq!(text, &late.2);
        assert!(text.contains("tabellarius admin shadow label"));
    }
    let cookie = headers[header::SET_COOKIE].to_str().expect("text");
    let (pair, attributes) = cookie.split_once("; ").expect("attributes");
    assert!(pair.starts_with("__Host-"));
    assert_eq!(attributes, "Secure; HttpOnly; SameSite=Strict; Path=/");
    // Never the cookies, or this one would go.
    assert_eq!(headers["clear-site-data"], "\"cache\", \"storage\"");
    let opened = site.audited("shadow.labeling.open").await;
    let who = ("1000".to_owned(), "a browser".to_owned(), None);
    assert_eq!(opened, [who]);

    // The next one ends this session.
    assert_eq!(site.get(pair, "/shadow/session").await.0, StatusCode::OK);
    let next = site.open().await;
    let (status, text) = site.get(pair, "/shadow/session").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(text.contains("tabellarius admin shadow label"));
    assert_eq!(site.get(&next, "/shadow/session").await.0, StatusCode::OK);
}

/// Asking for something does not have the session go on: a page that is left open
/// asks by itself.
#[tokio::test]
async fn a_session_lasts_by_what_is_done() {
    let site = Site::begun("idle").await;
    let cookie = site.open().await;
    let half = LABELING_IDLE_TIMEOUT / 2;
    site.clock.elapse(half);
    let session = async || {
        let (status, text) = site.get(&cookie, "/shadow/session").await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let view: SessionView = serde_json::from_str(&text).expect("a session");
        Duration::from_millis(view.idle_left_ms)
    };
    assert_eq!(session().await, half);
    assert_eq!(site.get(&cookie, "/shadow/weeks").await.0, StatusCode::OK);
    assert_eq!(session().await, half);
    let empty = json!({});
    let renewed: SessionView = site.done(&cookie, "/shadow/activity", &empty).await;
    let idle = Duration::from_millis(renewed.idle_left_ms);
    assert_eq!(idle, LABELING_IDLE_TIMEOUT);
    site.clock.elapse(LABELING_IDLE_TIMEOUT);
    let (status, _) = site.post(&cookie, "/shadow/activity", &empty).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nothing_tells_the_decision_before_the_label() {
    let site = Site::begun("blind").await;
    let id = site
        .keep("a@example.net", &[JUNK, INBOX, Outcome::Refused])
        .await;
    let cookie = site.open().await;
    let which = json!({ "message": SampleId(id) });
    let mut answers = Vec::new();
    for (path, body) in [
        ("/shadow/next", json!({})),
        ("/shadow/message", which.clone()),
        ("/shadow/week", json!({ "week_unix_ms": WEEK })),
        ("/shadow/differences", json!({})),
    ] {
        let (status, text) = site.post(&cookie, path, &body).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        answers.push(text);
    }
    let (status, text) = site.post(&cookie, "/shadow/details", &which).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(code(&text), NOT_LABELED);
    answers.push(text);
    for telling in [
        "junk", "inbox", "refused", "caught", "draw", "score", "telltale", "words", "outcome",
    ] {
        for answer in &answers {
            let answer = answer.to_lowercase();
            assert!(!answer.contains(telling), "{telling} in {answer}");
        }
    }
    let shown: MessageView = serde_json::from_str(&answers[1]).expect("a message");
    let recipients = [
        "user97@example.org",
        "user98@example.org",
        "user99@example.org",
    ];
    assert_eq!(shown.recipients, recipients, "the order tells nothing");
    assert_eq!(shown.subject, "a private matter");
    assert_eq!(shown.from[0].address.as_deref(), Some("a@example.net"));
    let content = format!("https://{CONTENT_HOST}/");
    assert!(shown.frame.starts_with(&content) && shown.label.is_none());

    let label = json!({ "labels": [{ "message": SampleId(id), "label": "spam" }] });
    let labeled: Labeled = site.done(&cookie, "/shadow/labels", &label).await;
    assert_eq!((labeled.progress.labeled, labeled.progress.spam), (1, 1));
    let details: DetailsView = site.done(&cookie, "/shadow/details", &which).await;
    let outcomes: Vec<_> = details
        .verdicts
        .iter()
        .map(|one| &one.outcome[..])
        .collect();
    assert_eq!(outcomes, ["junk", "inbox", "refused"]);
    // It was told, so that another label is another thing.
    let label = json!({
        "labels": [{ "message": SampleId(id), "before": "spam", "label": "wanted" }]
    });
    let _: Labeled = site.done(&cookie, "/shadow/labels", &label).await;
    assert_eq!(site.report().await.weeks[0].revised, 1);
}

/// Every answer of the view and of the command, but those that name one message.
async fn all_answers(site: &Site, cookie: &str) -> Vec<String> {
    let mut answers = Vec::new();
    for (path, body) in [
        ("/shadow/next", json!({})),
        ("/shadow/week", json!({ "week_unix_ms": WEEK })),
        ("/shadow/differences", json!({})),
        ("/shadow/report", json!({})),
    ] {
        let (status, text) = site.post(cookie, path, &body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        answers.push(text);
    }
    answers.push(site.get(cookie, "/shadow/weeks").await.1);
    for (method, path) in [
        (Method::GET, SHADOW_PATH),
        (Method::POST, SHADOW_REPORT_PATH),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .expect("valid");
        let (status, _, body) = call(site.socket.clone(), request).await;
        let text = String::from_utf8(body).expect("text");
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        answers.push(text);
    }
    answers
}

/// `answer` with an `x` for each character of its secrets, which no two answers
/// share: how long they are could tell something.
fn without_secrets(answer: &str) -> String {
    let content = format!("https://{CONTENT_HOST}/");
    let mut masked = String::new();
    let mut rest = answer;
    let starts = [&content[..], "/shadow#"];
    while let Some(at) = starts
        .iter()
        .filter_map(|start| Some(rest.find(start)? + start.len()))
        .min()
    {
        let (before, after) = rest.split_at(at);
        let end = after.find('"').expect("the end of the address");
        masked.push_str(before);
        masked.extend(after[..end].chars().map(|_| 'x'));
        rest = &after[end..];
    }
    masked + rest
}

/// Every answer that is about the message `id`, which has no label, and the link.
async fn answers_of(site: &Site, cookie: &str, id: i64) -> Vec<String> {
    let which = json!({ "message": SampleId(id) });
    // Somebody who takes it for wanted already.
    let labels = json!({
        "labels": [{ "message": SampleId(id), "before": "wanted", "label": "spam" }]
    });
    let mut answers = Vec::new();
    for (path, body, expected) in [
        ("/shadow/message", &which, StatusCode::OK),
        ("/shadow/details", &which, StatusCode::CONFLICT),
        ("/shadow/labels", &labels, StatusCode::OK),
    ] {
        let (status, text) = site.post(cookie, path, body).await;
        assert_eq!(status, expected, "{path}: {text}");
        answers.push(without_secrets(&text));
    }
    let (status, text) = site.ask_link().await;
    assert_eq!(status, StatusCode::OK, "{text}");
    answers.push(without_secrets(&text));
    answers
}

/// Two samples that differ by what was decided of one message without a label have
/// the same answers, to the byte: before the message is opened and after, in its
/// week and in the next one. So has the label that it gets.
#[tokio::test]
async fn no_answer_tells_what_was_decided_of_a_message_without_a_label() {
    let mut told = Vec::new();
    for outcomes in [&[INBOX][..], &[JUNK], &[Outcome::Refused], &[INBOX, JUNK]] {
        let site = Site::begun("byte-for-byte").await;
        for (number, outcome) in [(1, INBOX), (2, JUNK)] {
            let id = site.keep("a@example.net", &[outcome, outcome]).await;
            let id = site.renumber(id, number).await;
            site.wanted(id).await;
        }
        // It is for two people in each of the samples.
        let both = [outcomes[0], *outcomes.last().expect("one")];
        let id = site.keep("b@example.net", &both).await;
        let id = site.renumber(id, 3).await;
        site.queue_all().await;
        let mut answers = all_answers(&site, &site.open().await).await;
        site.next_week();
        answers.extend(all_answers(&site, &site.open().await).await);
        let cookie = site.open().await;
        answers.extend(answers_of(&site, &cookie, id).await);
        answers.extend(all_answers(&site, &cookie).await);
        let labels = json!({ "labels": [{ "message": SampleId(id), "label": "spam" }] });
        let (status, text) = site.post(&cookie, "/shadow/labels", &labels).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        answers.push(text);
        told.push(answers);

        let after = all_answers(&site, &cookie).await;
        assert!(after[3].contains("\"weeks\":[{"), "{}", after[3]);
    }
    for other in &told[1..] {
        for (one, other) in told[0].iter().zip(other) {
            assert_eq!(one, other);
        }
    }
}

/// The numbers of a week would tell it of the messages of the queue.
#[tokio::test]
async fn the_report_waits_for_the_week_and_the_queue() {
    let site = Site::begun("withheld").await;
    let id = site.keep("a@example.net", &[INBOX]).await;
    site.queue_all().await;
    let first = site.open().await;
    let report: ShadowFound = site.done(&first, "/shadow/report", &json!({})).await;
    let under_way = shadow::WithheldWeek {
        week_unix_ms: WEEK,
        waits: Waits::UnderWay,
    };
    assert_eq!(report.withheld, [under_way]);
    site.next_week();
    let cookie = site.open().await;
    let empty = json!({});
    let which = json!({ "message": SampleId(id) });
    let shown: MessageView = site.done(&cookie, "/shadow/message", &which).await;
    assert_eq!(shown.label, None);
    let report: ShadowFound = site.done(&cookie, "/shadow/report", &empty).await;
    assert!(report.weeks.is_empty());
    let waits = shadow::WithheldWeek {
        week_unix_ms: WEEK,
        waits: Waits::Queue,
    };
    assert_eq!(report.withheld, [waits]);
    assert_eq!(report.sample[0].messages, 1);
    let (status, text) = site.get(&cookie, "/shadow/weeks").await;
    assert_eq!(status, StatusCode::OK);
    let left: WeeksView = serde_json::from_str(&text).expect("weeks");
    assert_eq!(
        (left.weeks[0].week_unix_ms, left.weeks[0].messages),
        (WEEK, 1)
    );

    let label = async |before: Value, label: &str| {
        let change = json!({ "message": SampleId(id), "before": before, "label": label });
        let body = json!({ "labels": [change] });
        let labeled: Labeled = site.done(&cookie, "/shadow/labels", &body).await;
        assert!(labeled.gone.is_empty() && labeled.changed.is_empty());
    };
    label(Value::Null, "spam").await;
    label(json!("spam"), "wanted").await;
    let report: ShadowFound = site.done(&cookie, "/shadow/report", &empty).await;
    assert!(report.withheld.is_empty());
    assert_eq!(
        (report.weeks[0].inbox_labeled, report.weeks[0].revised),
        (1, 0)
    );
    label(json!("wanted"), "spam").await;
    assert_eq!(site.report().await.weeks[0].revised, 1);
}

/// A message may leave the sample while it is read: it is not shown, since nothing
/// would tell that it was opened.
#[tokio::test]
async fn a_message_that_leaves_while_it_is_read_is_gone() {
    let site = Site::begun("leaves").await;
    let id = site.keep("a@example.net", &[INBOX]).await;
    let cookie = site.open().await;
    let leaves = "CREATE TRIGGER leaves BEFORE UPDATE OF is_opened ON spam_shadow_messages
                  BEGIN SELECT RAISE(IGNORE); END";
    let altered = site.store.tamper(DatabaseName::Shadow, leaves);
    altered.await.expect("altered");
    let body = json!({ "message": SampleId(id) });
    let (status, text) = site.post(&cookie, "/shadow/message", &body).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert!(text.contains(MESSAGE_GONE), "{text}");
}

/// What takes long to come may come after the end of the session, or of the mode.
#[tokio::test]
async fn a_body_that_comes_late_finds_the_session_over() {
    let site = Site::begun("late-body").await;
    let id = site.keep("a@example.net", &[INBOX]).await;
    let cookie = site.open().await;
    let body = json!({ "message": SampleId(id) }).to_string();
    let limits = ConnectionLimits {
        header_bytes: 8 * 1024,
        headers: 16,
        body_bytes: 1024,
        header_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        write_stall: Duration::from_secs(5),
    };
    let (mut client, server) = duplex(16 * 1024);
    let view = site.view.clone();
    let served = tokio::spawn(serve_connection(server, view, limits, Default::default()));
    let head = format!(
        "POST /shadow/message HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: {}\r\n\
         Tabellarius-Request: 1\r\nContent-Type: application/json\r\nCookie: {cookie}\r\n\
         Expect: 100-continue\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        origin().as_str(),
        body.len()
    );
    client.write_all(head.as_bytes()).await.expect("sent");
    // The server asks for the body once the session was found.
    let mut asked = [0; 25];
    client.read_exact(&mut asked).await.expect("read");
    assert_eq!(&asked, b"HTTP/1.1 100 Continue\r\n\r\n");
    site.open().await;
    client.write_all(body.as_bytes()).await.expect("sent");
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.expect("read");
    let _ = served.await.expect("no panic");
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    assert_eq!(
        site.report().await.weeks[0].undecided,
        0,
        "it was not opened"
    );
}

/// One entry for each would hide the rest of the log.
#[tokio::test]
async fn the_audit_log_has_who_reads_in_blocks() {
    let site = Site::begun("blocks").await;
    let mut ids = Vec::new();
    for _ in 0..300 {
        ids.push(site.keep("a@example.net", &[INBOX]).await);
    }
    let cookie = site.open().await;
    // What is not there was read by nobody.
    let gone = json!({ "message": SampleId(999) });
    let (status, _) = site.post(&cookie, "/shadow/message", &gone).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(site.audited("shadow.sample.read").await.is_empty());
    for (index, id) in ids.iter().enumerate() {
        if index % SHADOW_READS_PER_ENTRY < 2 {
            let entries = site.audited("shadow.sample.read").await.len();
            assert_eq!(entries, index.div_ceil(SHADOW_READS_PER_ENTRY), "{index}");
        }
        let which = json!({ "message": SampleId(*id) });
        let _: MessageView = site.done(&cookie, "/shadow/message", &which).await;
        // Once more is not one more.
        let _: MessageView = site.done(&cookie, "/shadow/message", &which).await;
    }
    let read = site.audited("shadow.sample.read").await;
    assert_eq!(read.len(), ids.len() / SHADOW_READS_PER_ENTRY);
    let messages = format!("up to {SHADOW_READS_PER_ENTRY} messages");
    let entry = ("1000".to_owned(), "a browser".to_owned(), Some(messages));
    assert!(read.iter().all(|one| *one == entry), "{read:?}");
    assert_eq!(site.audited("shadow.labeling.open").await.len(), 1);

    site.past_the_queue().await;
    site.next_week();
    // The session was shown each of the list before.
    let week = json!({ "week_unix_ms": WEEK });
    let cookie = site.open().await;
    for id in &ids {
        let which = json!({ "message": SampleId(*id) });
        let _: MessageView = site.done(&cookie, "/shadow/message", &which).await;
    }
    let read = site.audited("shadow.sample.read").await;
    let list: WeekView = site.done(&cookie, "/shadow/week", &week).await;
    assert_eq!(list.messages.len(), SHADOW_SAMPLE_PER_PAGE);
    let entries = site.audited("shadow.sample.read").await.len();
    assert_eq!(entries, read.len());
    // Another session is another reader, and a list is as many readings as it has
    // messages.
    let cookie = site.open().await;
    let list: WeekView = site.done(&cookie, "/shadow/week", &week).await;
    let of_the_list = list.messages.len().div_ceil(SHADOW_READS_PER_ENTRY);
    assert!(of_the_list > 1);
    let now = site.audited("shadow.sample.read").await.len();
    assert_eq!(now, entries + of_the_list);
    let is_listed = |id: &&i64| list.messages.iter().any(|row| row.message.0 == **id);
    let other = ids.iter().find(|id| !is_listed(id)).expect("one more");
    let which = json!({ "message": SampleId(*other) });
    let _: MessageView = site.done(&cookie, "/shadow/message", &which).await;
    assert_eq!(site.audited("shadow.sample.read").await.len(), now + 1);
}

#[tokio::test]
async fn nothing_is_shown_that_the_audit_log_does_not_have() {
    let site = Site::begun("unaudited").await;
    let id = site.keep("a@example.net", &[JUNK]).await;
    let listed = site.keep("b@example.net", &[INBOX]).await;
    site.past_the_queue().await;
    site.next_week();
    let cookie = site.open().await;
    let link = site.link().await;
    let altered = site
        .store
        .tamper(DatabaseName::Global, "DELETE FROM audit_end");
    altered.await.expect("altered");
    for (path, body) in [
        ("/shadow/message", json!({ "message": SampleId(id) })),
        ("/shadow/details", json!({ "message": SampleId(id) })),
        ("/shadow/week", json!({ "week_unix_ms": WEEK })),
    ] {
        // A list has what would have reached the Inbox, once the queue is empty.
        if path == "/shadow/week" {
            site.wanted(id).await;
        }
        let (status, text) = site.post(&cookie, path, &body).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        assert!(text.contains("tabellarius admin audit verify"), "{text}");
        assert!(!text.contains("private") && !text.contains("example"));
    }
    assert_eq!(site.report().await.weeks[0].undecided, 0, "it was opened");
    assert!(site.sampled(listed).await.sampled.label.is_none());
    let (status, headers, _) = site.redeem(token(&link)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn labels_are_given_at_once_and_taken_back() {
    let site = Site::begun("labels").await;
    let mut ids = Vec::new();
    for sender in ["c@example.net", "A@example.net", "b@example.net"] {
        ids.push(site.keep(sender, &[INBOX]).await);
    }
    site.past_the_queue().await;
    let early = site.open().await;
    let week = json!({ "week_unix_ms": WEEK });
    let list: WeekView = site.done(&early, "/shadow/week", &week).await;
    assert_eq!(
        (list.messages.len(), list.waits),
        (0, Some(Waits::UnderWay))
    );
    site.next_week();
    let cookie = site.open().await;
    let list: WeekView = site.done(&cookie, "/shadow/week", &week).await;
    let listed: Vec<_> = list.messages.iter().map(|row| row.message.0).collect();
    assert_eq!(listed, [ids[1], ids[2], ids[0]], "by sender");

    let labels = |before: Option<&str>, label: Option<&str>, ids: &[i64]| {
        let labels = ids
            .iter()
            .map(|id| json!({ "message": SampleId(*id), "before": before, "label": label }));
        json!({ "labels": labels.collect::<Vec<_>>() })
    };
    let with_one_gone = [&ids[..], &[999]].concat();
    let wanted = labels(None, Some("wanted"), &with_one_gone);
    let labeled: Labeled = site.done(&cookie, "/shadow/labels", &wanted).await;
    assert_eq!(
        (labeled.gone, labeled.progress.labeled),
        (vec![SampleId(999)], 3)
    );
    assert_eq!(site.report().await.weeks[0].from_list, 3);
    let list: WeekView = site.done(&cookie, "/shadow/week", &week).await;
    assert!(list.messages.is_empty());
    // Another window gave one of them another label, which nobody takes back here.
    let other = labels(Some("wanted"), Some("spam"), &ids[..1]);
    let _: Labeled = site.done(&cookie, "/shadow/labels", &other).await;
    let undo = labels(Some("wanted"), None, &ids);
    let undone: Labeled = site.done(&cookie, "/shadow/labels", &undo).await;
    let stays = LabelNow {
        message: SampleId(ids[0]),
        label: Some("spam".to_owned()),
    };
    assert_eq!((undone.changed, undone.progress.labeled), (vec![stays], 1));
    let undo = labels(Some("spam"), None, &ids[..1]);
    let undone: Labeled = site.done(&cookie, "/shadow/labels", &undo).await;
    assert_eq!(undone.progress.labeled, 0);

    let many: Vec<i64> = (0..=SHADOW_SAMPLE_PER_PAGE as i64).collect();
    for refused in [
        labels(None, Some("spam"), &many),
        labels(None, Some("ham"), &ids),
        labels(Some("ham"), Some("spam"), &ids),
    ] {
        let (status, _) = site.post(&cookie, "/shadow/labels", &refused).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(site.report().await.progress().labeled, 0);
}

#[tokio::test]
async fn the_view_goes_from_message_to_message() {
    let site = Site::begun("next").await;
    let caught = site.keep("a@example.net", &[JUNK]).await;
    let other = site.keep("a@example.net", &[Outcome::Refused]).await;
    site.next_week();
    let cookie = site.open().await;
    let week = json!({ "week_unix_ms": WEEK });
    let list: WeekView = site.done(&cookie, "/shadow/week", &week).await;
    assert_eq!((list.messages.len(), list.waits), (0, Some(Waits::Queue)));
    let first: NextView = site.done(&cookie, "/shadow/next", &json!({})).await;
    let first = first.message.expect("one");
    let after = json!({ "after": first });
    let second: NextView = site.done(&cookie, "/shadow/next", &after).await;
    let second = second.message.expect("another");
    let both = BTreeSet::from([first.0, second.0]);
    assert_eq!(both, BTreeSet::from([caught, other]));
    for id in [caught, other] {
        site.wanted(id).await;
    }
    let end: NextView = site.done(&cookie, "/shadow/next", &after).await;
    assert_eq!((end.message, end.progress.labeled), (None, 2));
    assert_eq!(next_to_label(&site.store, None).await.expect("read"), None);
}

#[tokio::test]
async fn where_the_filter_was_wrong_is_shown_with_its_reasons() {
    let site = Site::begun("differences").await;
    let mut ids = Vec::new();
    for _ in 0..25 {
        site.clock.elapse(Duration::from_millis(1));
        ids.push(site.keep("a@example.net", &[JUNK]).await);
    }
    let labels = ids.iter().map(|id| Relabel {
        id: *id,
        before: None,
        label: Some(Label::Wanted),
    });
    let labeled = shadow::label_all(&site.store, labels.collect()).await;
    labeled.expect("wrote");
    let early = site.open().await;
    let none: DifferencesView = site.done(&early, "/shadow/differences", &json!({})).await;
    assert_eq!(
        (none.messages.len(), none.labeled),
        (0, 0),
        "it is not over"
    );
    site.next_week();
    let cookie = site.open().await;
    let mut shown = Vec::new();
    let mut after = Value::Null;
    loop {
        let body = json!({ "after": after });
        let page: DifferencesView = site.done(&cookie, "/shadow/differences", &body).await;
        assert_eq!(page.labeled, ids.len() as u64);
        for one in &page.messages {
            assert_eq!(one.details.label.as_deref(), Some("wanted"));
            assert_eq!(one.details.verdicts[0].outcome, "junk");
            shown.push(one.row.message.0);
        }
        match page.next {
            Some(next) => after = json!(next),
            None => break,
        }
    }
    assert_eq!(shown, ids);
    let label = json!({
        "labels": [{ "message": SampleId(ids[0]), "before": "wanted", "label": "spam" }]
    });
    let _: Labeled = site.done(&cookie, "/shadow/labels", &label).await;
    assert_eq!(site.report().await.weeks[0].revised, 1);
}

/// The view knows the codes and the header by the names they have here.
#[test]
fn the_view_types_the_codes_and_the_header_as_the_server_does() {
    const VIEW: &str = include_str!("../../../frontend/admin/src/api.ts");
    for code in [MODE_ENDED, MESSAGE_GONE] {
        assert!(VIEW.contains(&format!("code === \"{code}\"")), "{code}");
    }
    let value = REQUEST_HEADER_VALUE;
    let value = value.to_str().expect("a text");
    let header = format!("\"{REQUEST_HEADER}\": \"{value}\"");
    let sent = VIEW.to_ascii_lowercase();
    assert!(sent.contains(&header), "{header}");
    assert!(VIEW.contains(&format!("{PROBLEM_CODE}?: string")));
}

/// Whoever asks learns why, a page that is loaded again too, until they stop: another
/// mode is not opened by the session, whatever the ids of its messages are.
#[tokio::test]
async fn the_end_of_the_mode_ends_the_session() {
    let site = Site::begun("ended").await;
    site.keep("a@example.net", &[JUNK]).await;
    let cookie = site.open().await;
    let link = site.link().await;
    let missing = json!({ "message": SampleId(999) });
    let (status, text) = site.post(&cookie, "/shadow/message", &missing).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(code(&text), MESSAGE_GONE);

    site.end().await;
    site.begin().await;
    let id = site.keep("b@example.net", &[JUNK]).await;
    let which = json!({ "message": SampleId(id) });
    let (status, text) = site.post(&cookie, "/shadow/message", &which).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(code(&text), MODE_ENDED);
    for _ in 0..2 {
        let (status, text) = site.get(&cookie, "/shadow/session").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(code(&text), MODE_ENDED);
    }
    let (status, _, _) = site.redeem(token(&link)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "it was for the other sample");
    assert!(!site.sampled(id).await.sampled.is_inboxed);
    site.clock.elapse(LABELING_IDLE_TIMEOUT);
    let (status, _) = site.get(&cookie, "/shadow/session").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_pages_are_there_for_anybody_and_name_the_content_host() {
    let site = Site::new("pages").await;
    let ask = async |path: &str| site.ask(&Method::GET, path, None, &Value::Null).await;
    let (status, headers, shell) = ask(LABELING_PATH).await;
    assert_eq!(status, StatusCode::OK);
    let policy = headers["content-security-policy"].to_str().expect("text");
    assert!(policy.contains(&format!("frame-src https://{CONTENT_HOST};")));
    assert_eq!(headers["cache-control"], "no-store");
    let nonce = shell.split('"').nth(1).expect("a nonce");
    assert!(policy.contains(&format!("'nonce-{nonce}'")));
    assert!(!ask(LABELING_PATH).await.2.contains(nonce), "drawn once");
    assert_eq!(ask("/assets/a.js").await.2, "plain");
    assert_eq!(ask("/assets/b.js").await.0, StatusCode::NOT_FOUND);

    let without = Site::with("no-pages-at-all", Some((PORT, None)), None).await;
    for path in [LABELING_PATH, "/assets/a.js"] {
        let asked = without.ask(&Method::GET, path, None, &Value::Null).await;
        assert_eq!(asked.0, StatusCode::NOT_FOUND);
    }
}

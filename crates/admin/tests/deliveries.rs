//! The routes of the Delivery history, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    AFTER_PARAMETER, CauseView, DELIVERY_RECORDS_PATH, DOMAINS_PATH, DeliveryAttemptView,
    DeliveryEventView, DeliveryList, DeliveryPolicyView, DeliveryRecordView, DeliveryStepView,
    PlaintextReason, ProtectionView, SENDING_IDENTITIES_PATH, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_identity::{
    Failure, Identities, SuppressionCause, SuppressionPeriod, UnsubscribeKeys,
};
use tabellarius_queue::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt, AttemptDetail, AttemptResult, BounceReport,
    DeliveryStatus, Downgrade, EnhancedCode, Envelope, FallbackCause, Findings, Outbound,
    OutboundMessage, OutboundRecipient, OwnCause, PolicyMode, Protection, Recipient, Reply, Route,
    Source, SuppressedBy, SuppressedRecipient, TlsFailure, TlsFailureKind, TlsRequirement, TlsWay,
    UnsubscribeWay, Unsubscribes, record_attempts, record_suppressed, submit,
};
use tabellarius_store::{Batch, DatabaseName, JOURNAL_COMMIT_INTERVAL, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, DANE_RECORD_TEXT_MAX_CHARS, DANE_RECORDS_RECORDED_MAX,
    DELIVERIES_PER_PAGE, DELIVERIES_READ_PER_PAGE, DELIVERY_STEPS_PER_PAGE, DOMAIN_NAME_MAX_BYTES,
    INBOUND_ADDRESS_MAX_BYTES, MTA_STS_FAILURE_MAX_CHARS, OUTBOUND_ANSWER_TEXT_MAX_BYTES,
    OUTBOUND_HOST_MAX_BYTES, OUTBOUND_REMOTE_ID_MAX_BYTES, SUPPRESSION_LIST_RETENTION,
};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, Unsubscriber};

const AT: i64 = 1_796_515_200_000;
const UNPROCESSABLE: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const GMAIL: &str = "gmail-smtp-in.l.google.com";

struct Api {
    peer: Router,
    store: Arc<Store>,
    clock: Arc<ManualClock>,
    _scratch: Scratch,
}

fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("from 1"))
}

fn identity(number: u64) -> SendingIdentityId {
    SendingIdentityId::from_allocated(NonZeroU64::new(number).expect("from 1"))
}

impl Api {
    /// The API as a local peer has it, with the Sending identities `shop` and
    /// `news`.
    async fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(&scratch, Arc::clone(&clock)).await;
        let admin = admin(SettingsBuilder::default(), &store, Arc::clone(&clock)).await;
        let api = Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            clock,
            _scratch: scratch,
        };
        let domain = json!({ "name": "example.org" });
        let (status, text) = api.send(Method::POST, DOMAINS_PATH, &domain).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        for name in ["shop", "news"] {
            let sender = format!("{name}@example.org");
            let body = json!({ "name": name, "type": "transactional", "senders": [sender] });
            let (status, text) = api.send(Method::POST, SENDING_IDENTITIES_PATH, &body).await;
            assert_eq!(status, StatusCode::OK, "{text}");
        }
        api
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn search(&self, search: &Value) -> DeliveryList {
        let (status, text) = self.send(Method::POST, DELIVERY_RECORDS_PATH, search).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.len() <= ADMIN_REPLY_MAX_BYTES);
        serde_json::from_str(&text).expect("a page")
    }

    async fn show(&self, below: &str) -> (StatusCode, String) {
        let path = format!("{DELIVERY_RECORDS_PATH}/{below}");
        self.send(Method::GET, &path, &Value::Null).await
    }

    async fn record(&self, number: u64) -> DeliveryRecordView {
        let (status, text) = self.show(&delivery(number).to_string()).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("a record")
    }

    /// Queues a message of the identity `from` to `recipient`.
    async fn queue(&self, from: u64, recipient: &str) {
        let kind = SendingIdentityType::Transactional;
        self.queue_of(from, kind, recipient).await;
    }

    /// The same of what an identity of `kind` sends.
    async fn queue_of(&self, from: u64, kind: SendingIdentityType, recipient: &str) {
        let message = OutboundMessage {
            source: Source::Identity(identity(from)),
            kind,
            envelope: Envelope {
                peer: Ipv4Addr::new(192, 0, 2, 10).into(),
                hello: String::new(),
                client: OriginalClient::default(),
                received_id: "received-1".to_owned(),
                received: Vec::new(),
                size: 1_234,
                sender: Some("shop@example.org".to_owned()),
                smtputf8: false,
                returned: None,
                id: None,
                recipients: Vec::new(),
            },
            recipients: vec![OutboundRecipient {
                recipient: Recipient {
                    address: recipient.to_owned(),
                    notify: None,
                    original: None,
                },
                route: Route::External,
            }],
            findings: Findings::default(),
            tls: TlsRequirement::Opportunistic,
            submitted_at_unix_ms: AT,
            expires_at_unix_ms: AT + 1_000_000,
            body: || Cursor::new(b"x".to_vec()),
        };
        let system = Actor::new(Principal::System);
        let queued = submit(&self.store, system, message, |_, batch| {
            self.store.submit(DatabaseName::Queue, batch)
        });
        queued.await.expect("queued");
    }

    /// Ends the first attempt for the message that is due first with `result`.
    async fn attempt(&self, result: AttemptResult) {
        let outbound = Outbound::new(Arc::clone(&self.clock) as _);
        let claim = outbound.claim(&self.store, AT, &BTreeSet::new()).await;
        let claim = claim.expect("read").expect("due");
        let results = claim.recipients.iter();
        let results = results.map(|one| (one.delivery, result.clone())).collect();
        let finished = outbound.finish(&self.store, &claim, AT, results).await;
        finished.expect("recorded");
    }

    /// Notes where the first try for the record `number` went.
    async fn note(&self, number: u64, details: Vec<AttemptDetail>) {
        let attempts = details.into_iter().map(move |detail| Attempt {
            delivery: delivery(number),
            tried: 1,
            at_unix_ms: AT,
            detail,
        });
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        let noted = record_attempts(&self.store, attempts.collect::<Vec<_>>()).await;
        noted.expect("noted");
    }

    /// The action, the kind of the target and the target of each entry of the
    /// audit log about the history.
    async fn readings(&self) -> Vec<[String; 3]> {
        let read = self.store.read(DatabaseName::Global, |connection| {
            let sql = "SELECT action, target_kind, target FROM audit_entries
                       WHERE action LIKE 'delivery%' ORDER BY rowid";
            let mut select = connection.prepare(sql)?;
            let rows = select.query_map([], |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?]))?;
            rows.collect()
        });
        read.await.expect("read")
    }

    async fn tamper(&self, database: DatabaseName, sql: impl Into<String>) {
        let changed = self.store.tamper(database, sql.into()).await;
        changed.expect("changed");
    }
}

fn reply(host: &str, code: u16, enhanced: (u8, u16, u16), text: &str) -> Answer {
    let (class, subject, detail) = enhanced;
    Answer::from(Reply {
        host: host.into(),
        command: AnsweredCommand::RcptTo,
        code,
        enhanced: Some(EnhancedCode {
            class,
            subject,
            detail,
        }),
        text: text.to_owned(),
        remote_id: None,
    })
}

fn detail(mx: &str, answer: Option<Answer>) -> AttemptDetail {
    AttemptDetail {
        mx: mx.to_owned(),
        address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        source: None,
        way: TlsWay::Offered,
        protection: Protection::Tls {
            version: "TLSv1.3".to_owned(),
            group: Some("X25519".to_owned()),
        },
        policy: AppliedPolicy::None,
        failure: None,
        policy_failure: None,
        answer,
    }
}

fn recipients(page: &DeliveryList) -> Vec<&str> {
    let rows = page.deliveries.iter();
    rows.map(|row| row.recipient.as_str()).collect()
}

#[tokio::test]
async fn records_are_found_by_what_is_asked_and_each_search_is_audited() {
    let api = Api::new("search").await;
    api.queue(1, "User01@example.net").await;
    api.queue(2, "user01+a@example.net").await;
    api.queue(1, "other@example.com").await;
    api.attempt(AttemptResult::Delivered(reply("mx", 250, (2, 0, 0), "ok")))
        .await;
    let all = [
        "other@example.com",
        "user01+a@example.net",
        "User01@example.net",
    ];
    let (news, nobody) = (identity(2).to_string(), identity(9).to_string());
    for (search, found, target) in [
        (json!({}), &all[..], "all"),
        (json!({ "identity": news }), &all[1..2], &news),
        (json!({ "identity": nobody }), &[], &nobody),
        (
            json!({ "recipient": "\"User01\"@EXAMPLE.net" }),
            &all[2..],
            "all",
        ),
        (
            json!({ "recipient": "user01+a@example.net" }),
            &all[1..2],
            "all",
        ),
        (
            json!({ "recipient": "user01@example.net", "identity": news }),
            &[],
            &news,
        ),
        (json!({ "since_unix_ms": AT }), &all, "all"),
        (json!({ "since_unix_ms": AT + 1 }), &[], "all"),
        (json!({ "until_unix_ms": AT }), &[], "all"),
        (
            json!({ "since_unix_ms": AT, "until_unix_ms": AT + 1 }),
            &all,
            "all",
        ),
    ] {
        let before = api.readings().await.len();
        let page = api.search(&search).await;
        assert_eq!(recipients(&page), found, "{search}");
        assert_eq!(page.next, None);
        let readings = api.readings().await;
        let expected = ["delivery_history.search", "delivery_history", target];
        assert_eq!(
            readings[before..],
            [expected.map(str::to_owned)],
            "{search}"
        );
    }
    let page = api.search(&json!({ "status": "delivered" })).await;
    let [row] = &page.deliveries[..] else {
        panic!("one was delivered");
    };
    assert_eq!(row.status, DeliveryStatus::Delivered.name());
    let queued = api.search(&json!({ "status": "queued" })).await;
    assert_eq!(queued.deliveries.len(), 2);

    // The records of an identity stay when it is deleted, without its name.
    let names = |page: &DeliveryList| {
        let rows = page.deliveries.iter();
        let names = rows.map(|row| (row.identity.clone(), row.identity_name.clone()));
        names.collect::<Vec<_>>()
    };
    let of_news = json!({ "identity": news });
    let there = names(&api.search(&of_news).await);
    assert_eq!(there, [(news.clone(), Some("news".to_owned()))]);
    let path = format!("{SENDING_IDENTITIES_PATH}/news");
    let (status, text) = api.send(Method::DELETE, &path, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let gone = names(&api.search(&of_news).await);
    assert_eq!(gone, [(news, None)]);
    assert_eq!(api.record(2).await.delivery.identity_name, None);
}

#[tokio::test]
async fn a_filter_that_is_none_is_refused_before_anything_is_read() {
    let api = Api::new("refused").await;
    api.queue(1, "user01@example.net").await;
    for (search, why) in [
        (
            json!({ "recipient": "somebody-private" }),
            "no whole address",
        ),
        (
            json!({ "recipient": "@somebody-private" }),
            "no whole address",
        ),
        (json!({ "recipient": "" }), "no whole address"),
        (json!({ "status": "lost" }), "bounced-async"),
        (json!({ "status": "submitted" }), "no status is"),
        (
            json!({ "since_unix_ms": AT + 1, "until_unix_ms": AT }),
            "`since` is after `until`",
        ),
        (
            json!({ "identity": "shop" }),
            "the id of a Sending identity",
        ),
        (json!({ "after": "there" }), "`after`"),
        (json!({ "subject": "a" }), "subject"),
    ] {
        let (status, text) = api.send(Method::POST, DELIVERY_RECORDS_PATH, &search).await;
        assert_eq!(status, UNPROCESSABLE, "{text}");
        assert!(text.contains(why), "{text}");
        assert!(!text.contains("somebody-private"), "{text}");
    }
    let one = delivery(1);
    for below in [
        "0".to_owned(),
        "user01@example.net".to_owned(),
        format!("{one}?after=there"),
        format!("{one}?before=1.2.3"),
    ] {
        let (status, text) = api.show(&below).await;
        assert!(status.is_client_error(), "{below}: {text}");
        assert!(!text.contains("example.net"), "{text}");
    }
    assert!(api.readings().await.is_empty());
}

#[tokio::test]
async fn nothing_is_shown_that_the_audit_log_did_not_record() {
    let api = Api::new("unrecorded").await;
    api.queue(1, "user01@example.net").await;
    let rename = "ALTER TABLE audit_entries RENAME TO hidden";
    api.tamper(DatabaseName::Global, rename).await;
    for (status, text) in [
        api.send(Method::POST, DELIVERY_RECORDS_PATH, &json!({}))
            .await,
        api.show(&delivery(1).to_string()).await,
    ] {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
        assert!(text.contains("nothing is shown"), "{text}");
        assert!(!text.contains("user01"), "{text}");
    }
}

/// A search that finds nothing for long is told when it begins and when it ends.
/// One that finds something is told each time.
#[tokio::test]
async fn each_page_that_says_something_is_audited() {
    let api = Api::new("audited-pages").await;
    let rows = format!(
        "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {})
         INSERT INTO delivery_records (id, origin, submitter, recipient, recipient_key,
                submitted_at, status, status_at)
         SELECT i, 1, 1, 'user01@example.net', 'user01@example.net', {AT}, 4, {AT} FROM n",
        2 * DELIVERIES_READ_PER_PAGE + 1
    );
    api.tamper(DatabaseName::Queue, rows).await;
    api.clock.elapse(Duration::from_millis(1));
    let mut after = None;
    for (place, readings) in [1, 1, 2].into_iter().enumerate() {
        let search = json!({ "status": "expired", "after": after });
        let page = api.search(&search).await;
        assert!(page.deliveries.is_empty());
        assert_eq!(page.next.is_none(), place == 2, "{place}");
        assert_eq!(api.readings().await.len(), readings, "{place}");
        after = page.next;
    }
    let mut after = None;
    for readings in 3..6 {
        let page = api.search(&json!({ "after": after })).await;
        assert_eq!(page.deliveries.len(), DELIVERIES_PER_PAGE);
        assert_eq!(api.readings().await.len(), readings);
        after = Some(page.next.expect("others follow"));
    }
    // A place nothing can be after is the beginning.
    for (at, readings) in [(AT + 1, 6), (AT + 2, 7), (i64::MAX, 8)] {
        let search = json!({ "status": "expired", "after": format!("{at}.{}", i64::MAX) });
        let page = api.search(&search).await;
        assert!(page.deliveries.is_empty() && page.next.is_some());
        assert_eq!(api.readings().await.len(), readings, "{at}");
    }
}

fn steps(record: &DeliveryRecordView) -> (Vec<&DeliveryEventView>, Vec<&DeliveryAttemptView>) {
    let (mut events, mut attempts) = (Vec::new(), Vec::new());
    for step in &record.steps {
        match step {
            DeliveryStepView::Event(event) => events.push(&**event),
            DeliveryStepView::Attempt(attempt) => attempts.push(&**attempt),
        }
    }
    (events, attempts)
}

fn code(cause: &Option<CauseView>) -> Option<&str> {
    cause.as_ref().map(|cause| cause.code.as_str())
}

#[tokio::test]
async fn a_record_is_opened_by_its_id_with_what_its_answers_mean() {
    let api = Api::new("record").await;
    api.queue(1, "user01@example.net").await;
    let text = "Later\u{1b}[2J";
    let answer = reply(GMAIL, 421, (4, 7, 28), text);
    api.attempt(AttemptResult::Deferred(answer.clone())).await;
    let unknown = reply("mx.example.net", 421, (4, 7, 28), text);
    let lost = Answer::Own(OwnCause::ConnectionLost);
    api.note(
        1,
        vec![
            detail("mx.example.net", Some(unknown)),
            detail("mx.example.net", Some(lost)),
            detail(GMAIL, Some(answer)),
        ],
    )
    .await;
    let record = api.record(1).await;
    assert_eq!(record.delivery.recipient, "user01@example.net");
    assert_eq!(record.delivery.identity_name.as_deref(), Some("shop"));
    let message = record.message.as_ref().expect("a message");
    assert_eq!(message.sender.as_deref(), Some("shop@example.org"));
    assert_eq!((message.size, &*message.received_id), (1_234, "received-1"));
    assert!(record.suppression.is_none() && record.next.is_none());

    let (events, attempts) = steps(&record);
    let statuses: Vec<_> = events.iter().map(|event| event.status.as_str()).collect();
    assert_eq!(statuses, ["submitted", "queued", "deferred"]);
    let causes: Vec<_> = attempts.iter().map(|it| code(&it.cause)).collect();
    let rate = Some("delivery.cause.sending-rate");
    // Who is not known speaks for itself.
    assert_eq!(causes, [None, Some("delivery.own.connection-lost"), rate]);
    let given = attempts[0].answer.as_ref().expect("an answer");
    assert_eq!((given.code, &*given.text), (421, text));
    assert!(attempts[1].answer.is_none());
    let deferred = events[2];
    assert_eq!((deferred.attempt, code(&deferred.cause)), (Some(1), rate));
    assert!(deferred.next_attempt_at_unix_ms.is_some() && !deferred.misses_details);
    let cause = deferred.cause.as_ref().expect("a cause");
    assert_eq!(cause.params.get("host").map(String::as_str), Some(GMAIL));
    assert!(!cause.is_reported);

    let id = delivery(1).to_string();
    let read = ["delivery_record.read", "delivery_record", &id].map(str::to_owned);
    assert_eq!(api.readings().await, std::slice::from_ref(&read));

    // It is pruned between the list and this.
    let pruned = "DELETE FROM delivery_events; DELETE FROM delivery_records";
    api.tamper(DatabaseName::Queue, pruned).await;
    let (status, text) = api.show(&id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(text.contains("no such Delivery record"), "{text}");
    assert_eq!(api.readings().await, [read.clone(), read]);
}

#[tokio::test]
async fn what_came_later_is_said_to_be_what_the_report_says() {
    let api = Api::new("bounced").await;
    api.queue(1, "user01@example.net").await;
    api.attempt(AttemptResult::Delivered(reply(
        "mx.example.net",
        250,
        (2, 0, 0),
        "ok",
    )))
    .await;
    let report = BounceReport {
        reporting_host: Some("mx.example.net".to_owned()),
        remote_host: Some("example.mail.protection.outlook.com".to_owned()),
        status: Some(EnhancedCode {
            class: 5,
            subject: 7,
            detail: 606,
        }),
        code: Some(550),
        text: Some("Access denied, banned sending IP".to_owned()),
        ..BounceReport::default()
    };
    let outbound = Outbound::new(Arc::clone(&api.clock) as _);
    let bounced = outbound
        .record_bounce(&api.store, delivery(1), AT + 1, report)
        .await;
    bounced.expect("recorded");
    let record = api.record(1).await;
    assert_eq!(record.delivery.status, "bounced-async");
    let (events, _) = steps(&record);
    let [.., delivered, bounced] = &events[..] else {
        panic!("both are there");
    };
    // Nothing was noted of the attempt.
    assert_eq!(
        (&*delivered.status, delivered.misses_details),
        ("delivered", true)
    );
    assert_eq!(&*bounced.status, "bounced-async");
    let cause = bounced.cause.as_ref().expect("a cause");
    assert_eq!(cause.code, "delivery.cause.address-blocked");
    assert!(cause.is_reported);
    let report = bounced.report.as_ref().expect("a report");
    assert_eq!(
        report.text.as_deref(),
        Some("Access denied, banned sending IP")
    );
}

#[tokio::test]
async fn an_expiry_is_our_own_cause() {
    let api = Api::new("expired").await;
    api.queue(1, "user01@example.net").await;
    let later = AT + 2_000_000;
    let outbound = Outbound::new(Arc::clone(&api.clock) as _);
    outbound.expire(&api.store, later).await.expect("expired");
    let record = api.record(1).await;
    let (events, _) = steps(&record);
    let last = events.last().expect("an event");
    assert_eq!(last.status, "expired");
    assert_eq!(code(&last.cause), Some("delivery.expired"));
    assert!(last.last_cause.is_none() && !last.misses_details);
}

#[tokio::test]
async fn an_expiry_says_why_the_last_attempt_failed() {
    let api = Api::new("expired-after").await;
    let outbound = Outbound::new(Arc::clone(&api.clock) as _);
    let later = AT + 2_000_000;
    let own = Answer::Own(OwnCause::NoDnsAnswer);
    let theirs = reply(GMAIL, 421, (4, 7, 28), "Later");
    for (number, answer, expected) in [
        (1, own, "delivery.own.no-dns-answer"),
        (2, theirs, "delivery.cause.sending-rate"),
    ] {
        api.queue(1, "user01@example.net").await;
        api.attempt(AttemptResult::Deferred(answer)).await;
        outbound.expire(&api.store, later).await.expect("expired");
        let record = api.record(number).await;
        let (events, _) = steps(&record);
        let last = events.last().expect("an event");
        assert_eq!(code(&last.cause), Some("delivery.expired"));
        assert_eq!(code(&last.last_cause), Some(expected));
    }
}

/// Each policy and each way a connection is protected is told.
#[tokio::test]
async fn an_attempt_says_which_policy_held_and_how_it_was_protected() {
    let api = Api::new("policies").await;
    api.queue(1, "user01@example.net").await;
    let taken = reply("mx.example.net", 250, (2, 0, 0), "ok");
    api.attempt(AttemptResult::Delivered(taken)).await;
    let of_mta_sts = |mode| AppliedPolicy::MtaSts {
        domain: "example.net".to_owned(),
        id: "1".to_owned(),
        mode,
    };
    let records = ["3 1 1 0a".to_owned()];
    let cases = [
        (
            Protection::Plaintext(Downgrade::NotOffered),
            AppliedPolicy::None,
        ),
        (
            Protection::Plaintext(Downgrade::NoExtensions),
            of_mta_sts(PolicyMode::Testing),
        ),
        (
            Protection::Failed {
                offered: vec!["TLSv1.3".to_owned()],
            },
            of_mta_sts(PolicyMode::Enforce),
        ),
        (
            Protection::Undecided,
            AppliedPolicy::dane("mx.example.net", records.into_iter()),
        ),
    ];
    let details = cases.map(|(protection, policy)| AttemptDetail {
        protection,
        policy,
        source: Some(Ipv4Addr::new(192, 0, 2, 200).into()),
        failure: Some(TlsFailure::new(TlsFailureKind::CertificateExpired, "over")),
        policy_failure: Some(TlsFailure::new(TlsFailureKind::Local, "no time")),
        ..detail("mx.example.net", None)
    });
    api.note(1, details.into()).await;
    let record = api.record(1).await;
    let (_, attempts) = steps(&record);
    let protections: Vec<_> = attempts.iter().map(|it| it.protection.clone()).collect();
    let plaintext = |reason| ProtectionView::Plaintext { reason };
    let offered = vec!["TLSv1.3".to_owned()];
    assert_eq!(
        protections,
        [
            plaintext(PlaintextReason::NotOffered),
            plaintext(PlaintextReason::NoExtensions),
            ProtectionView::Failed { offered },
            ProtectionView::Undecided,
        ]
    );
    let policies: Vec<_> = attempts
        .iter()
        .map(|it| match &it.policy {
            DeliveryPolicyView::None => "none".to_owned(),
            DeliveryPolicyView::MtaSts {
                domain,
                id,
                is_enforced,
            } => format!("{domain} {id} {is_enforced}"),
            DeliveryPolicyView::Dane { base, records } => format!("{base} {records:?}"),
        })
        .collect();
    assert_eq!(
        policies,
        [
            "none",
            "example.net 1 false",
            "example.net 1 true",
            "mx.example.net [\"3 1 1 0a\"]",
        ]
    );
    for attempt in attempts {
        assert_eq!(attempt.address.as_deref(), Some("192.0.2.1"));
        assert_eq!(attempt.source.as_deref(), Some("192.0.2.200"));
        let failure = attempt.failure.as_ref().expect("a failure");
        let kind = failure.kind.as_deref();
        assert_eq!(
            (kind, &*failure.reason),
            (Some("certificate-expired"), "over")
        );
        let failure = attempt.policy_failure.as_ref().expect("a failure");
        assert_eq!(
            (failure.kind.as_deref(), &*failure.reason),
            (None, "no time")
        );
    }
}

/// A server that needs less than what is offered first: each connection to it says
/// what it was made with and why.
#[tokio::test]
async fn an_attempt_says_why_it_was_made_with_less() {
    use FallbackCause::{Failure, Memory};

    let api = Api::new("fallbacks").await;
    api.queue(1, "user01@example.net").await;
    let host = "mx.example.net";
    let taken = AttemptResult::Delivered(reply(host, 250, (2, 0, 0), "ok"));
    api.attempt(taken).await;
    let over_tls = detail(host, None).protection;
    let in_plaintext = Protection::Plaintext(Downgrade::Fallback);
    let cases = [
        (TlsWay::Offered, &over_tls, None),
        (
            TlsWay::Classical(Failure),
            &over_tls,
            Some("delivery.tls.classical-after-failure"),
        ),
        (
            TlsWay::Classical(Memory),
            &over_tls,
            Some("delivery.tls.classical-remembered"),
        ),
        (
            TlsWay::Plaintext(Failure),
            &in_plaintext,
            Some("delivery.tls.plaintext-after-failure"),
        ),
        (
            TlsWay::Plaintext(Memory),
            &in_plaintext,
            Some("delivery.tls.plaintext-remembered"),
        ),
    ];
    let details = cases.iter().map(|&(way, protection, _)| AttemptDetail {
        way,
        protection: protection.clone(),
        ..detail(host, None)
    });
    api.note(1, details.collect()).await;
    let record = api.record(1).await;
    let (_, attempts) = steps(&record);
    assert_eq!(attempts.len(), cases.len());
    for (attempt, (way, protection, expected)) in attempts.iter().zip(cases) {
        assert_eq!(code(&attempt.fallback), expected, "{way:?}");
        if let Some(fallback) = &attempt.fallback {
            assert_eq!(fallback.params["host"], host);
            assert!(!fallback.is_reported);
        }
        let without_tls = ProtectionView::Plaintext {
            reason: PlaintextReason::Fallback,
        };
        let is_without = attempt.protection == without_tls;
        assert_eq!(is_without, *protection == in_plaintext, "{way:?}");
    }
}

/// The list as it is now, and that of this identity alone.
#[tokio::test]
async fn a_record_says_whether_its_recipient_is_suppressed_now() {
    let api = Api::new("suppressed").await;
    for from in [1, 2] {
        api.queue(from, "User01@example.net").await;
    }
    assert!(api.record(1).await.suppression.is_none());
    let identities = Identities::load(&api.store).await.expect("loaded");
    let failure = Failure {
        identity: identity(1),
        recipient: "user01@example.net",
        cause: SuppressionCause::InvalidAddress,
        delivery: delivery(7),
        code: Some(550),
        enhanced: Some("5.1.1".to_owned()),
        answer: Some("No such user"),
    };
    let period = SuppressionPeriod {
        now_unix_ms: AT,
        lasts: SUPPRESSION_LIST_RETENTION,
    };
    let batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    let failures = [failure];
    let submitted = identities.submit_failures(&api.store, batch, &failures, period);
    submitted.await.expect("committed");

    let found = api.record(1).await.suppression.expect("on the list");
    assert_eq!(found.cause, SuppressionCause::InvalidAddress.name());
    assert_eq!(
        (found.code, found.delivery),
        (Some(550), delivery(7).to_string())
    );
    assert_eq!(found.answer.as_deref(), Some("No such user"));
    let lasts = i64::try_from(SUPPRESSION_LIST_RETENTION.as_millis()).expect("small");
    assert_eq!(found.expires_at_unix_ms, Some(AT + lasts));
    assert!(api.record(2).await.suppression.is_none());

    // One refused at `RCPT`, which never got into a message.
    let by = SuppressedBy {
        cause: SuppressionCause::InvalidAddress,
        failure: delivery(7),
        expires_at_unix_ms: Some(AT + lasts),
    };
    let refused = SuppressedRecipient {
        address: "USER01@example.net".to_owned(),
        by,
    };
    let source = Source::Identity(identity(1));
    let later = AT + lasts / 2;
    let recorded = record_suppressed(&api.store, source, later, vec![refused]);
    recorded.await.expect("recorded");
    let found = api.search(&json!({ "status": "suppressed" })).await;
    assert_eq!(recipients(&found), ["USER01@example.net"]);
    let record = api.record(3).await;
    assert_eq!(record.delivery.id, found.deliveries[0].id);
    assert!(record.message.is_none() && record.suppression.is_some());
    let (events, attempts) = steps(&record);
    let [event] = events[..] else {
        panic!("one thing happened");
    };
    assert!(attempts.is_empty() && !event.misses_details);
    assert_eq!(event.status, "suppressed");
    assert_eq!(
        code(&event.cause),
        Some("delivery.suppressed.invalid-address")
    );
    let shown = event.suppressed_by.as_ref().expect("the entry");
    assert_eq!(shown.cause, SuppressionCause::InvalidAddress.name());
    assert_eq!(shown.delivery, delivery(7).to_string());
    assert_eq!(shown.expires_at_unix_ms, by.expires_at_unix_ms);
}

/// How they asked, that the list has them for it, and where the message stands.
#[tokio::test]
async fn a_record_says_that_its_recipient_unsubscribed_and_how() {
    let api = Api::new("unsubscribed").await;
    let identities = Arc::new(Identities::load(&api.store).await.expect("loaded"));
    let keys = UnsubscribeKeys::load(&api.store, AT).await.expect("loaded");
    let outbound = Arc::new(Outbound::new(Arc::clone(&api.clock) as _));
    let unsubscribes = Arc::new(Unsubscribes::new(identities, Arc::new(keys), outbound));
    for (number, way, expected) in [
        (1, UnsubscribeWay::Link, "delivery.unsubscribed.link"),
        (2, UnsubscribeWay::Mail, "delivery.unsubscribed.mail"),
    ] {
        let address = format!("user0{number}@example.net");
        let list = SendingIdentityType::List;
        api.queue_of(1, list, &address).await;
        let accepted = reply("mx.example.net", 250, (2, 0, 0), "ok");
        api.attempt(AttemptResult::Delivered(accepted)).await;
        let recipient = NonZeroU64::new(number).expect("from 1");
        let of = Unsubscriber {
            recipient: SendingRecipientId::from_allocated(recipient),
            delivery: delivery(number),
        };
        let outcome = unsubscribes.unsubscribe(&api.store, of, way, AT, |_| ());
        let outcome = outcome.await;
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);

        let record = api.record(number).await;
        assert_eq!(record.delivery.status, "delivered");
        let (events, _) = steps(&record);
        let last = events.last().expect("one");
        assert_eq!(last.status, "unsubscribed");
        assert_eq!(code(&last.cause), Some(expected));
        let found = record.suppression.expect("on the list");
        assert_eq!(found.cause, SuppressionCause::Unsubscribed.name());
        assert_eq!(found.delivery, delivery(number).to_string());
        assert_eq!((found.code, found.expires_at_unix_ms), (None, None));
    }
    let search = json!({ "status": "unsubscribed" });
    let (status, text) = api.send(Method::POST, DELIVERY_RECORDS_PATH, &search).await;
    assert_eq!(status, UNPROCESSABLE, "no record stands there: {text}");
}

/// The longest texts there can be, each character of them the worst for JSON.
#[tokio::test]
async fn the_longest_page_and_the_longest_record_fit_an_answer() {
    let api = Api::new("longest").await;
    let filler = "\u{1}".repeat(INBOUND_ADDRESS_MAX_BYTES - "@example.net".len());
    let hexadecimal: String = filler.bytes().map(|byte| format!("{byte:02x}")).collect();
    let rows = format!(
        "WITH RECURSIVE n (i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM n WHERE i < 60)
         INSERT INTO delivery_records (id, origin, submitter, recipient, recipient_key,
                submitted_at, status, status_at)
         SELECT i, 1, 1, CAST(x'{hexadecimal}' AS TEXT) || '@example.net', 'a@example.net',
                {AT}, 4, {AT} FROM n"
    );
    api.queue(1, "user01@example.net").await;
    api.tamper(DatabaseName::Queue, rows).await;
    let page = api.search(&json!({})).await;
    assert_eq!(page.deliveries.len(), DELIVERIES_PER_PAGE);

    let host = "\u{1}".repeat(OUTBOUND_HOST_MAX_BYTES);
    let mut long = reply(
        &host,
        450,
        (4, 7, 28),
        &"\u{1}".repeat(OUTBOUND_ANSWER_TEXT_MAX_BYTES),
    );
    if let Answer::Reply(reply) = &mut long {
        let id = "\u{1}".repeat(OUTBOUND_REMOTE_ID_MAX_BYTES);
        Arc::make_mut(reply).remote_id = Some(id);
    }
    api.attempt(AttemptResult::Deferred(long.clone())).await;
    let record = "\u{1}".repeat(DANE_RECORD_TEXT_MAX_CHARS);
    let records = std::iter::repeat_n(record, DANE_RECORDS_RECORDED_MAX);
    let reason = "x".repeat(MTA_STS_FAILURE_MAX_CHARS);
    let failure = Some(TlsFailure::new(TlsFailureKind::Local, &reason));
    let name = "\u{1}".repeat(DOMAIN_NAME_MAX_BYTES);
    let worst = AttemptDetail {
        way: TlsWay::Classical(FallbackCause::Memory),
        policy: AppliedPolicy::dane(&name, records),
        failure: failure.clone(),
        policy_failure: failure,
        ..detail(&name, Some(long))
    };
    // Those of every try of a week, and many that are short.
    let short = detail("mx", None);
    let details = std::iter::repeat_n(worst, 1_300).chain(std::iter::repeat_n(short, 500));
    api.note(1, details.collect()).await;
    let id = delivery(1);
    let (mut below, mut steps, mut longest) = (id.to_string(), 0, 0);
    loop {
        let (status, text) = api.show(&below).await;
        assert_eq!(status, StatusCode::OK);
        longest = longest.max(text.len());
        let page: DeliveryRecordView = serde_json::from_str(&text).expect("a record");
        assert!(page.steps.len() <= DELIVERY_STEPS_PER_PAGE);
        steps += page.steps.len();
        let Some(next) = page.next else { break };
        below = format!("{id}?{AFTER_PARAMETER}={next}");
    }
    assert_eq!(steps, 3 + 1_800);
    assert!(longest <= ADMIN_REPLY_MAX_BYTES, "{longest}");
    assert!(longest > ADMIN_REPLY_MAX_BYTES / 8, "{longest}: it is long");
}

//! The routes that show what the spam filter did, over a real store.

#![forbid(unsafe_code)]

mod common;

use std::num::NonZeroU64;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    ACCOUNTS_PATH, DOMAINS_PATH, LearningForgotten, RejectionList, RejectionWhat,
    SPAM_LEARNING_SEGMENT, SPAM_REJECTIONS_PATH, SPAM_TEXTS_PATH, SPAM_VERDICTS_SEGMENT,
    SpamTextList, SpamTextView, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_spam::statistics::{Example, Label, Source, Tokens, train};
use tabellarius_spam::{RefusalReason, Rejection, ServerFindings, log_rejection};
use tabellarius_store::{Batch, DatabaseName, JOURNAL_COMMIT_INTERVAL, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::REJECTIONS_READ_PER_PAGE;

const AT: i64 = 1_796_515_200_000;

struct Api {
    peer: Router,
    store: Arc<Store>,
    clock: Arc<ManualClock>,
    _scratch: Scratch,
}

impl Api {
    /// The API as a local peer has it, with the account `user01@example.org`.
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
        for (path, body) in [
            (DOMAINS_PATH, json!({ "name": "example.org" })),
            (ACCOUNTS_PATH, json!({ "address": "user01@example.org" })),
        ] {
            let (status, text) = api.post(path, &body).await;
            assert_eq!(status, StatusCode::OK, "{text}");
        }
        api
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, String) {
        self.request(Method::POST, path, &body.to_string()).await
    }

    async fn request(&self, method: Method, path: &str, body: &str) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn explain(&self, body: &Value) -> (StatusCode, String) {
        let path = format!("{ACCOUNTS_PATH}/user01%40example.org/{SPAM_VERDICTS_SEGMENT}");
        self.post(&path, body).await
    }

    async fn forget(&self, address: &str, body: &Value) -> (StatusCode, String) {
        let path = format!("{ACCOUNTS_PATH}/{address}/{SPAM_LEARNING_SEGMENT}");
        let request = Request::builder()
            .method(Method::DELETE)
            .uri(uri(&path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    /// Has the one account learn from a message its User moved and from an obvious
    /// one, and say something of a sender.
    async fn learned(&self) -> AccountId {
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        let examples = [(1, Source::User), (2, Source::Obvious)].map(|(id, source)| {
            let id = MessageId::from_allocated(NonZeroU64::new(id).expect("not zero"));
            Example::new(id, Label::Spam, source, AT, &Tokens::default())
        });
        let training = train(&self.store, account, examples.to_vec(), AT).await;
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
        training.expect("planned").add_to(&mut batch);
        let learned = self.store.submit(DatabaseName::Account(account), batch);
        learned.await.expect("committed");
        let vote = self.store.tamper(
            DatabaseName::Global,
            "INSERT INTO spam_votes
                 (account_id, message_id, kind, key, label, voted_at, by_move, said_seq)
             VALUES (1, 1, 'address', zeroblob(16), 'spam', 1796515200000, 1, 1)",
        );
        vote.await.expect("written");
        account
    }

    /// The examples and the votes of `account`.
    async fn counted(&self, account: AccountId) -> (i64, i64) {
        let count = async |name, sql: &'static str| {
            let count = self
                .store
                .read(name, move |of| of.query_row(sql, [], |row| row.get(0)));
            count.await.expect("read")
        };
        let examples = "SELECT count(*) FROM spam_examples";
        (
            count(DatabaseName::Account(account), examples).await,
            count(DatabaseName::Global, "SELECT count(*) FROM spam_votes").await,
        )
    }

    /// Logs a refusal from `sender` to `recipient`.
    async fn refuse(&self, sender: &str, recipient: &str) {
        let rejection = Rejection {
            at_unix_ms: AT,
            reason: RefusalReason::ScoreTooHigh,
            client: None,
            network: Some(sender.to_owned()),
            sender: Some(sender),
            recipients: vec![recipient],
            findings: &ServerFindings::default(),
        };
        let logged = log_rejection(&self.store, rejection).await;
        logged.expect("handed over");
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        self.store.commit_due_journals().await.expect("committed");
    }

    /// What was audited, each with its target and its reason.
    async fn readings(&self) -> Vec<(String, String, Option<String>)> {
        let readings = self.store.read(DatabaseName::Global, |connection| {
            let mut entries = connection.prepare(
                "SELECT action, target_kind, reason FROM audit_entries
                 WHERE action LIKE 'spam.%' ORDER BY position",
            )?;
            let rows = entries.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect()
        });
        readings.await.expect("read")
    }

    /// Has every later entry of the audit log refused, as it is once its end
    /// was altered.
    async fn alter_the_audit_log(&self) {
        let altered = self
            .store
            .tamper(DatabaseName::Global, "DELETE FROM audit_end");
        altered.await.expect("altered");
    }
}

#[tokio::test]
async fn the_refusals_are_found_by_what_is_asked_and_the_reading_is_audited() {
    let api = Api::new("rejections").await;
    api.refuse("a@example.net", "user01@example.org").await;
    api.refuse("b@caf\u{e9}.example", "user02@example.org")
        .await;
    for (search, senders) in [
        (json!({}), &["b@caf\u{e9}.example", "a@example.net"][..]),
        (
            json!({ "sender_domain": "EXAMPLE.net" }),
            &["a@example.net"],
        ),
        (
            json!({ "sender_domain": "xn--caf-dma.example" }),
            &["b@caf\u{e9}.example"],
        ),
        (
            json!({ "recipient": "user01@example.org", "reason": "score-too-high" }),
            &["a@example.net"],
        ),
        (json!({ "until_unix_ms": AT }), &[]),
        (json!({ "since_unix_ms": AT + 1 }), &[]),
        (json!({ "reason": "dmarc-reject" }), &[]),
    ] {
        let before = api.readings().await.len();
        let (status, text) = api.post(SPAM_REJECTIONS_PATH, &search).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let page: RejectionList = serde_json::from_str(&text).expect("a page");
        let found: Vec<_> = page
            .rejections
            .iter()
            .map(|row| match &row.what {
                RejectionWhat::One { sender, .. } => sender.as_deref().expect("a sender"),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(found, senders, "{search}");
        assert_eq!(page.next, None);
        assert_eq!(api.readings().await.len(), before + 1, "{search}");
    }
    let read = ("spam.rejection_log.read".to_owned(), "log".to_owned(), None);
    assert!(api.readings().await.iter().all(|reading| *reading == read));

    for (search, why) in [
        (json!({ "reason": "because" }), "score-too-high"),
        (json!({ "after": "there" }), "`after`"),
        (json!({ "sender": "a" }), "sender"),
    ] {
        let (status, text) = api.post(SPAM_REJECTIONS_PATH, &search).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
        assert!(text.contains(why), "{text}");
    }
}

#[tokio::test]
async fn an_unknown_message_is_said_to_be_so_and_the_reading_is_audited() {
    let api = Api::new("explain").await;
    let asked = json!({ "message": { "message_id": "<a@example.net>" }, "reason": "a ticket" });
    let (status, text) = api.explain(&asked).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert!(text.contains("no such message"), "{text}");
    let reason = Some("a ticket".to_owned());
    let read = ("spam.verdict.read".to_owned(), "account".to_owned(), reason);
    assert_eq!(api.readings().await, [read]);

    let place = json!({ "message": { "place": { "mailbox": "a//b", "uid": 1 } } });
    let (status, text) = api.explain(&place).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert_eq!(api.readings().await.len(), 1, "nothing was looked for");
}

#[tokio::test]
async fn nothing_is_shown_that_the_audit_log_did_not_record() {
    let api = Api::new("not-audited").await;
    api.refuse("a@example.net", "user01@example.org").await;
    api.alter_the_audit_log().await;
    let message = json!({ "message": { "message_id": "a@example.net" } });
    for (status, text) in [
        api.post(SPAM_REJECTIONS_PATH, &json!({})).await,
        api.explain(&message).await,
    ] {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
        assert!(text.contains("nothing is shown"), "{text}");
        assert!(!text.contains("example"), "{text}");
    }
    assert_eq!(api.readings().await, []);
}

/// Given examples and votes of an account, when it is to forget the obvious ones or
/// all of them, then these go, and the audit log says which.
#[tokio::test]
async fn an_account_forgets_what_the_filter_learned() {
    let api = Api::new("forget").await;
    let account = api.learned().await;
    assert_eq!(api.counted(account).await, (2, 1));
    for (asked, forgotten, left) in [
        (
            json!({ "only_obvious": true, "reason": "a ticket" }),
            1,
            (1, 1),
        ),
        (json!({}), 1, (0, 0)),
        (json!({}), 0, (0, 0)),
    ] {
        let (status, text) = api.forget("user01%40example.org", &asked).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let done: LearningForgotten = serde_json::from_str(&text).expect("an answer");
        assert_eq!(done.messages, forgotten);
        assert_eq!(done.address.address, "user01@example.org");
        assert_eq!(api.counted(account).await, left);
    }
    let read = |reason: Option<&str>| {
        let (action, target) = ("spam.learning.forget", "account");
        (
            action.to_owned(),
            target.to_owned(),
            reason.map(str::to_owned),
        )
    };
    let expected = [read(Some("a ticket")), read(None), read(None)];
    assert_eq!(api.readings().await, expected);

    let (status, _) = api.forget("nobody%40example.org", &json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(api.readings().await.len(), expected.len());
}

#[tokio::test]
async fn nothing_is_forgotten_that_the_audit_log_did_not_record() {
    let api = Api::new("forget-not-audited").await;
    let account = api.learned().await;
    api.alter_the_audit_log().await;
    let (status, text) = api.forget("user01%40example.org", &json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert!(text.contains("nothing is forgotten"), "{text}");
    assert_eq!(api.counted(account).await, (2, 1));
}

/// A search that finds nothing for long is one reading, told when it begins and
/// when it ends. One that finds something is told each time.
#[tokio::test]
async fn each_page_that_says_something_is_audited() {
    let api = Api::new("pages").await;
    let read = i64::from(REJECTIONS_READ_PER_PAGE);
    let rows = format!(
        "WITH RECURSIVE n (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM n WHERE n < {})
         INSERT INTO spam_rejections (at, reason, count)
         SELECT {AT} + n, 'score-too-high', 1 FROM n",
        2 * read + 1
    );
    let inserted = api.store.tamper(DatabaseName::Global, rows).await;
    inserted.expect("inserted");
    // The first has the next page, the second is empty and others follow, the
    // third is the last one.
    let mut after = None;
    for (place, readings) in [1, 1, 2].into_iter().enumerate() {
        let search = json!({ "sender_domain": "example.net", "after": after });
        let (status, text) = api.post(SPAM_REJECTIONS_PATH, &search).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let page: RejectionList = serde_json::from_str(&text).expect("a page");
        assert_eq!(page.rejections, []);
        assert_eq!(page.next.is_none(), place == 2, "{place}");
        assert_eq!(api.readings().await.len(), readings, "{place}");
        after = page.next;
    }
    // With something in it, a page in the middle is told too.
    let mut after = None;
    for readings in 3..6 {
        let (_, text) = api
            .post(SPAM_REJECTIONS_PATH, &json!({ "after": after }))
            .await;
        let page: RejectionList = serde_json::from_str(&text).expect("a page");
        assert!(!page.rejections.is_empty());
        assert_eq!(api.readings().await.len(), readings);
        after = Some(page.next.expect("others follow"));
    }
}

/// The list is what the filter looks in, and each change of it is audited.
#[tokio::test]
async fn a_text_is_listed_and_taken_off_with_an_entry_in_the_audit_log() {
    let api = Api::new("texts").await;
    let hash = format!("T1{}", "2D".repeat(35));
    let path = format!("{SPAM_TEXTS_PATH}/{hash}");
    let listed = async || {
        let (status, text) = api.request(Method::GET, SPAM_TEXTS_PATH, "").await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let list: SpamTextList = serde_json::from_str(&text).expect("a list");
        list.texts
    };
    assert_eq!(listed().await, []);
    let (status, _) = api.request(Method::DELETE, &path, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let addition = json!({ "hash": hash.to_lowercase().replace('t', "T"), "reason": "a test" });
    let (status, text) = api.post(SPAM_TEXTS_PATH, &addition).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let view = SpamTextView {
        hash: hash.clone(),
        added_at_unix_ms: AT,
        is_by_users: false,
    };
    assert_eq!(
        serde_json::from_str::<SpamTextView>(&text).ok(),
        Some(view.clone())
    );
    assert_eq!(listed().await, [view]);
    let (status, text) = api.post(SPAM_TEXTS_PATH, &json!({ "hash": "Hello" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text.contains("hexadecimal"), "{text}");
    let (status, _) = api.request(Method::DELETE, &path, "{}").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed().await, []);
    let entry = |action: &str, reason: Option<&str>| {
        let target = "spam_text".to_owned();
        (action.to_owned(), target, reason.map(str::to_owned))
    };
    let entries = [
        entry("spam.text.add", Some("a test")),
        entry("spam.text.remove", None),
    ];
    assert_eq!(api.readings().await, entries);

    // Without an entry, nothing changes.
    api.alter_the_audit_log().await;
    let (status, _) = api.post(SPAM_TEXTS_PATH, &json!({ "hash": hash })).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(listed().await, []);
}

//! The routes of the Hosted domains over a real store.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, directory, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    AFTER_PARAMETER, Admin, CERTIFICATES_PATH, CheckOutcome, DOMAINS_PATH, DnssecState, DomainPage,
    DomainVerification, DomainView, HOST_NAMES_SEGMENT, MTA_STS_MODE_SEGMENT, MtaStsModeSet,
    NameView, VERIFICATION_SEGMENT, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_directory::Uses;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{ACTOR_TEXT_MAX_BYTES, DOMAINS_PER_PAGE_MAX};

const AT: i64 = 1_796_515_200_000;

const DOMAIN: &str = "example.org";
const UNICODE: &str = "b\u{fc}cher.example";
const A_LABELS: &str = "xn--bcher-kva.example";
/// [`UNICODE`] as a path segment.
const UNICODE_SEGMENT: &str = "b%C3%BCcher.example";

async fn api(scratch: &Scratch) -> (Router, Arc<Store>) {
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(scratch, Arc::clone(&clock)).await;
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    (api, store)
}

fn request(method: Method, path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri(path))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "tests/1")
        .body(body.to_string().into())
        .expect("valid")
}

async fn ok<T: serde::de::DeserializeOwned>(
    router: &Router,
    method: Method,
    path: &str,
    body: &Value,
) -> T {
    let (code, _, answer) = call(router.clone(), request(method, path, body)).await;
    let text = String::from_utf8_lossy(&answer);
    assert_eq!(code, StatusCode::OK, "{path}: {text}");
    serde_json::from_slice(&answer).expect("the document")
}

fn below(domain: &str, rest: &str) -> String {
    format!("{DOMAINS_PATH}/{domain}{rest}")
}

fn host_names(domain: &str) -> String {
    below(domain, &format!("/{HOST_NAMES_SEGMENT}"))
}

fn mta_sts_mode(domain: &str) -> String {
    below(domain, &format!("/{MTA_STS_MODE_SEGMENT}"))
}

fn verification(domain: &str) -> String {
    below(domain, &format!("/{VERIFICATION_SEGMENT}"))
}

fn view(name: &str, unicode: Option<&str>) -> NameView {
    NameView {
        name: name.to_owned(),
        unicode: unicode.map(str::to_owned),
    }
}

async fn page(peer: &Router, after: Option<&str>) -> DomainPage {
    let query = after.map(|name| format!("?{AFTER_PARAMETER}={name}"));
    let path = format!("{DOMAINS_PATH}{}", query.unwrap_or_default());
    ok(peer, Method::GET, &path, &json!({})).await
}

/// The Hosted domains, when they fit in one page.
async fn first_page(peer: &Router) -> Vec<DomainView> {
    let page = page(peer, None).await;
    assert_eq!(page.next, None);
    page.domains
}

#[tokio::test]
async fn domains_and_their_host_names_are_added_listed_removed_and_audited() {
    let scratch = Scratch::new("domains");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let none = json!({});

    let added: NameView = ok(
        &peer,
        Method::POST,
        DOMAINS_PATH,
        &json!({"name": UNICODE, "reason": "why"}),
    )
    .await;
    assert_eq!(added, view(A_LABELS, Some(UNICODE)));
    let _: NameView = ok(
        &peer,
        Method::POST,
        DOMAINS_PATH,
        &json!({"name": "Example.ORG."}),
    )
    .await;
    let host_name = format!("imap.{UNICODE}");
    let stored = view(&format!("imap.{A_LABELS}"), Some(&host_name));
    let added: NameView = ok(
        &peer,
        Method::POST,
        &host_names(UNICODE_SEGMENT),
        &json!({"name": host_name}),
    )
    .await;
    assert_eq!(added, stored);

    let enforced = json!({"mode": "enforce", "reason": "it is ready"});
    for changed in [true, false] {
        let path = mta_sts_mode(UNICODE_SEGMENT);
        let set: MtaStsModeSet = ok(&peer, Method::PUT, &path, &enforced).await;
        let expected = MtaStsModeSet {
            domain: view(A_LABELS, Some(UNICODE)),
            mode: "enforce".to_owned(),
            changed,
        };
        assert_eq!(set, expected);
    }

    let listed = first_page(&peer).await;
    let plain = DomainView {
        domain: view(DOMAIN, None),
        host_names: Vec::new(),
        postmaster_account: None,
        mta_sts_mode: "testing".to_owned(),
        catch_all: None,
    };
    let expected = [
        plain.clone(),
        DomainView {
            domain: view(A_LABELS, Some(UNICODE)),
            host_names: vec![stored.clone()],
            postmaster_account: None,
            mta_sts_mode: "enforce".to_owned(),
            catch_all: None,
        },
    ];
    assert_eq!(listed, expected);

    let path = format!("{}/{}", host_names(A_LABELS), stored.name);
    let removed: NameView = ok(&peer, Method::DELETE, &path, &json!({"reason": "gone"})).await;
    assert_eq!(removed, stored);
    let removed: NameView = ok(&peer, Method::DELETE, &below(UNICODE_SEGMENT, ""), &none).await;
    assert_eq!(removed, view(A_LABELS, Some(UNICODE)));
    let listed = first_page(&peer).await;
    assert_eq!(listed, [plain]);

    let audited: Vec<(String, String, String, String, i64)> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT target, actor, coalesce(reason, ''), client, at_unix_ms
                     FROM audit_entries ORDER BY position",
                )?
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect()
        })
        .await
        .expect("read");
    let entry = |target: &str, reason: &str| {
        (
            target.to_owned(),
            "1000".to_owned(),
            reason.to_owned(),
            "tests/1".to_owned(),
            AT,
        )
    };
    let expected = [
        entry(A_LABELS, "why"),
        entry(DOMAIN, ""),
        entry(A_LABELS, ""),
        entry(A_LABELS, "it is ready"),
        entry(A_LABELS, "gone"),
        entry(A_LABELS, ""),
    ];
    assert_eq!(audited, expected);
}

#[tokio::test]
async fn a_request_that_is_refused_says_why_and_changes_nothing() {
    let scratch = Scratch::new("domain-refusals");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api.clone(), 1000);
    let named = |name: &str| json!({ "name": name });
    let none = json!({});
    let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &named(DOMAIN)).await;

    let (domain, host_names, verification) =
        (below(DOMAIN, ""), host_names(DOMAIN), verification(DOMAIN));
    let host_name = format!("{host_names}/imap.{DOMAIN}");
    let too_long = json!({"reason": "x".repeat(ACTOR_TEXT_MAX_BYTES + 1)});
    let other = named("example.net");
    let mode = mta_sts_mode(DOMAIN);
    let enforce = json!({"mode": "enforce"});
    for (method, path, body, status, says) in [
        (
            Method::POST,
            DOMAINS_PATH,
            &named("EXAMPLE.org"),
            StatusCode::CONFLICT,
            "already",
        ),
        (
            Method::POST,
            DOMAINS_PATH,
            &named("192.0.2.1"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the domain is refused: the last label",
        ),
        (
            Method::POST,
            DOMAINS_PATH,
            &named("xn--a.example"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "internationalized",
        ),
        (
            Method::POST,
            DOMAINS_PATH,
            &json!({"name": "example.net", "reason": " "}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "blank",
        ),
        (
            Method::POST,
            DOMAINS_PATH,
            &json!({"name": "example.net", "because": "why"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "because",
        ),
        (
            Method::POST,
            &host_names,
            &other,
            StatusCode::UNPROCESSABLE_ENTITY,
            "inside",
        ),
        (
            Method::POST,
            &host_names,
            &named("imap_.example.org"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the host name is refused",
        ),
        (
            Method::DELETE,
            &below("example.net", ""),
            &none,
            StatusCode::NOT_FOUND,
            "example.net is not a Hosted domain",
        ),
        (
            Method::DELETE,
            &below("%FF", ""),
            &none,
            StatusCode::BAD_REQUEST,
            "UTF-8",
        ),
        (
            Method::DELETE,
            &domain,
            &too_long,
            StatusCode::UNPROCESSABLE_ENTITY,
            "reason",
        ),
        (
            Method::DELETE,
            &host_name,
            &none,
            StatusCode::NOT_FOUND,
            "not a client host name",
        ),
        (
            Method::PUT,
            &mode,
            &json!({"mode": "Enforce"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "is one of none, testing, enforce",
        ),
        (
            Method::PUT,
            &mode,
            &json!({"mode": "none", "reason": " "}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "blank",
        ),
        (
            Method::PUT,
            &mta_sts_mode("example.net"),
            &enforce,
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
        (
            Method::GET,
            &format!("{DOMAINS_PATH}?{AFTER_PARAMETER}=a_b.example"),
            &none,
            StatusCode::UNPROCESSABLE_ENTITY,
            "the name to list after is refused",
        ),
        (
            Method::GET,
            &format!("{DOMAINS_PATH}?before=example.org"),
            &none,
            StatusCode::BAD_REQUEST,
            AFTER_PARAMETER,
        ),
        (
            Method::GET,
            &format!("{CERTIFICATES_PATH}?{AFTER_PARAMETER}=example.org"),
            &none,
            StatusCode::UNPROCESSABLE_ENTITY,
            "no place in the list",
        ),
        (
            Method::GET,
            &format!("{CERTIFICATES_PATH}?before=/0"),
            &none,
            StatusCode::BAD_REQUEST,
            AFTER_PARAMETER,
        ),
        (
            Method::GET,
            &self::verification("example.net"),
            &none,
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
    ] {
        let sent = request(method.clone(), path, body);
        let (code, content_type, answer) = call(peer.clone(), sent).await;
        let problem: Value = serde_json::from_slice(&answer).expect("JSON");
        assert_eq!(code, status, "{method} {path}: {problem}");
        assert_eq!(content_type, "application/problem+json");
        assert!(problem.to_string().contains(says), "{says}: {problem}");
    }

    // Without a principal no handler runs.
    for (method, path, body) in [
        (Method::GET, DOMAINS_PATH, &none),
        (Method::POST, DOMAINS_PATH, &other),
        (Method::DELETE, &domain, &none),
        (Method::GET, &verification, &none),
        (Method::POST, &host_names, &named("imap.example.org")),
        (Method::DELETE, &host_name, &none),
        (Method::PUT, &mode, &enforce),
    ] {
        let (code, _, _) = call(api.clone(), request(method.clone(), path, body)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{method} {path}");
    }

    store
        .stop_writer(DatabaseName::Global, "a test")
        .expect("stopped");
    let (code, _, answer) = call(peer.clone(), request(Method::POST, DOMAINS_PATH, &other)).await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    let answer = String::from_utf8(answer).expect("text");
    assert!(answer.contains("not known whether"), "{answer}");
    let listed = first_page(&peer).await;
    let expected = DomainView {
        domain: view(DOMAIN, None),
        host_names: Vec::new(),
        postmaster_account: None,
        mta_sts_mode: "testing".to_owned(),
        catch_all: None,
    };
    assert_eq!(listed, [expected]);
}

#[tokio::test]
async fn a_long_list_is_answered_in_pages() {
    let scratch = Scratch::new("domain-pages");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let domain = |number: usize| format!("d{number:03}.example.org");
    let add = async |number| {
        let body = json!({ "name": domain(number) });
        let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &body).await;
    };
    let names = |page: &DomainPage| -> Vec<String> {
        let views = page.domains.iter();
        views.map(|view| view.domain.name.clone()).collect()
    };
    let numbered = |numbers: std::ops::Range<usize>| numbers.map(domain).collect::<Vec<_>>();
    for number in 0..DOMAINS_PER_PAGE_MAX {
        add(number).await;
    }
    let full = page(&peer, None).await;
    assert_eq!(names(&full), numbered(0..DOMAINS_PER_PAGE_MAX));
    assert_eq!(full.next, None, "a full page can be the last");

    add(DOMAINS_PER_PAGE_MAX).await;
    let first = page(&peer, None).await;
    assert_eq!(names(&first), names(&full));
    let next = domain(DOMAINS_PER_PAGE_MAX - 1);
    assert_eq!(first.next.as_deref(), Some(next.as_str()));
    let second = page(&peer, first.next.as_deref()).await;
    assert_eq!(names(&second), [domain(DOMAINS_PER_PAGE_MAX)]);
    assert_eq!(second.next, None);

    // Between two pages the domain to list after is removed, and another
    // one is added to the pages read already.
    let _: NameView = ok(&peer, Method::DELETE, &below(&next, ""), &json!({})).await;
    let _: NameView = ok(
        &peer,
        Method::POST,
        DOMAINS_PATH,
        &json!({"name": "a.example.org"}),
    )
    .await;
    assert_eq!(page(&peer, Some(&next)).await, second);
    let after_all = page(&peer, Some("z.example.org")).await;
    assert_eq!((after_all.domains, after_all.next), (Vec::new(), None));
}

#[tokio::test]
async fn a_used_domain_is_kept_and_its_uses_are_listed() {
    let scratch = Scratch::new("domain-uses");
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(&scratch, Arc::clone(&clock)).await;
    let used = directory(
        vec![|_, _, domain| Ok(Uses::new(1, [format!("the account user01@{domain}")]))],
        &store,
    )
    .await;
    let api = router(Admin {
        directory: used,
        ..admin(SettingsBuilder::default(), &store, clock).await
    });
    let peer = for_local_peer(api, 1000);
    let _: NameView = ok(
        &peer,
        Method::POST,
        DOMAINS_PATH,
        &json!({ "name": DOMAIN }),
    )
    .await;
    let removal = request(Method::DELETE, &below(DOMAIN, ""), &json!({}));
    let (code, _, answer) = call(peer.clone(), removal).await;
    assert_eq!(code, StatusCode::CONFLICT);
    let answer = String::from_utf8(answer).expect("text");
    assert!(
        answer.contains("the account user01@example.org"),
        "{answer}"
    );
    let listed = first_page(&peer).await;
    assert_eq!(listed.len(), 1);
}

#[tokio::test]
async fn a_verification_without_dns_answers_is_not_known() {
    let scratch = Scratch::new("domain-verification");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let _: NameView = ok(
        &peer,
        Method::POST,
        DOMAINS_PATH,
        &json!({ "name": DOMAIN }),
    )
    .await;
    let found: DomainVerification = ok(&peer, Method::GET, &verification(DOMAIN), &json!({})).await;
    assert_eq!(found.domain, view(DOMAIN, None));
    assert!(!found.passed);
    assert!(!found.checks.is_empty());
    for check in &found.checks {
        assert_eq!(check.dnssec, DnssecState::NotKnown, "{check:?}");
        let CheckOutcome::NotKnown { reason } = &check.outcome else {
            panic!("{check:?}")
        };
        assert!(reason.contains("no nameserver answers"), "{reason}");
    }
    assert!(!found.not_verified.is_empty());
}

//! The routes of the accounts over a real store.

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
    ACCOUNTS_PATH, AFTER_PARAMETER, AccountChanged, AccountCreated, AccountPage, AccountState,
    AccountSummary, AccountView, AddressView, CHANGES_SEGMENT, DOMAINS_PATH, DomainPage, NameView,
    POSTMASTER_SEGMENT, PostmasterChosen, for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{ACCOUNT_QUOTA_MAX_BYTES, ACCOUNTS_PER_PAGE_MAX};

const AT: i64 = 1_796_515_200_000;

const DOMAIN: &str = "example.org";
const USER: &str = "user01@example.org";

/// The API with the Hosted domain [`DOMAIN`].
async fn api(scratch: &Scratch) -> (Router, Arc<Store>) {
    let clock = Arc::new(ManualClock::new(AT));
    let store = open_store(scratch, Arc::clone(&clock)).await;
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let peer = for_local_peer(api.clone(), 1000);
    let body = json!({ "name": DOMAIN });
    let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &body).await;
    (api, store)
}

fn request(method: Method, path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri(path))
        .header(header::CONTENT_TYPE, "application/json")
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

async fn create(peer: &Router, address: &str) -> AccountCreated {
    let body = json!({ "address": address });
    ok(peer, Method::POST, ACCOUNTS_PATH, &body).await
}

/// The path of the account at `address`, whose `@` a command escapes.
fn account(address: &str) -> String {
    format!("{ACCOUNTS_PATH}/{}", address.replace('@', "%40"))
}

fn changes(address: &str) -> String {
    format!("{}/{CHANGES_SEGMENT}", account(address))
}

fn postmaster_of(domain: &str) -> String {
    format!("{DOMAINS_PATH}/{domain}/{POSTMASTER_SEGMENT}")
}

async fn change(peer: &Router, address: &str, change: Value) -> AccountChanged {
    let body = json!({ "change": change });
    ok(peer, Method::POST, &changes(address), &body).await
}

fn view(address: &str) -> AddressView {
    AddressView {
        address: address.to_owned(),
        unicode: None,
    }
}

#[tokio::test]
async fn an_account_is_created_shown_and_changed() {
    let scratch = Scratch::new("accounts");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let created = create(&peer, "User01@Example.org").await;
    assert_eq!(created.address, view(USER));
    assert!(created.store_ready);
    let summary = |address: &str, state| AccountSummary {
        id: created.id.clone(),
        address: view(address),
        state,
        store_ready: true,
    };
    let shown: AccountView = ok(&peer, Method::GET, &account(USER), &json!({})).await;
    let new = AccountView {
        account: summary(USER, AccountState::Active),
        closed_at_unix_ms: None,
        quota_bytes: None,
        send_as: Vec::new(),
    };
    assert_eq!(shown, new);

    let quota = json!({"set_quota": {"bytes": 5}});
    assert!(change(&peer, USER, quota.clone()).await.changed);
    assert!(!change(&peer, USER, quota).await.changed);
    let grant = json!({"grant_send_as": {"address": "Sales@example.org"}});
    assert_eq!(change(&peer, USER, grant).await.address, view(USER));
    let moved = "a/b?c=d&e%@example.org";
    let segment = "a%2Fb%3Fc%3Dd%26e%25@example.org";
    let renamed = change(&peer, USER, json!({"rename": {"address": moved}})).await;
    assert_eq!((renamed.address, renamed.changed), (view(moved), true));
    change(&peer, segment, json!("suspend")).await;
    change(&peer, segment, json!("delete")).await;
    let shown: AccountView = ok(&peer, Method::GET, &account(segment), &json!({})).await;
    assert_eq!(
        shown,
        AccountView {
            account: summary(moved, AccountState::Closed),
            closed_at_unix_ms: Some(AT),
            quota_bytes: Some(5),
            send_as: vec![view("sales@example.org")],
        }
    );
    change(&peer, segment, json!("undelete")).await;
    let revoke = json!({"revoke_send_as": {"address": "sales@example.org"}});
    change(&peer, segment, revoke).await;
    let listed: AccountPage = ok(&peer, Method::GET, ACCOUNTS_PATH, &json!({})).await;
    assert_eq!(
        listed.accounts,
        [summary(moved, AccountState::Suspended)],
        "what it was when it was closed"
    );
    change(&peer, segment, json!("resume")).await;

    // The entries name the actor and the reason, and no address.
    let body = json!({"address": "user02@example.org", "reason": "why"});
    let _: AccountCreated = ok(&peer, Method::POST, ACCOUNTS_PATH, &body).await;
    let entries: Vec<String> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT concat_ws(' ', action, actor, reason, target, old_value, new_value)
                     FROM audit_entries ORDER BY position",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let last = entries.last().expect("an entry");
    assert!(last.starts_with("account.create 1000 why "), "{last}");
    assert!(!entries.concat().contains('@'), "{entries:?}");
}

#[tokio::test]
async fn an_account_of_an_internationalized_domain_is_shown_in_both_forms() {
    const UNICODE: &str = "b\u{fc}cher.example";
    const A_LABELS: &str = "xn--bcher-kva.example";
    let scratch = Scratch::new("account-idn");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let body = json!({ "name": UNICODE });
    let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &body).await;
    let both = |local_part: &str| AddressView {
        address: format!("{local_part}@{A_LABELS}"),
        unicode: Some(format!("{local_part}@{UNICODE}")),
    };
    let created = create(&peer, &format!("User01@{UNICODE}")).await;
    assert_eq!(
        created,
        AccountCreated {
            id: created.id.clone(),
            address: both("user01"),
            store_ready: true,
        }
    );
    let path = account(&format!("user01@{A_LABELS}"));
    let sales = json!({"change": {"grant_send_as": {"address": format!("sales@{UNICODE}")}}});
    let changes = format!("{path}/{CHANGES_SEGMENT}");
    let _: AccountChanged = ok(&peer, Method::POST, &changes, &sales).await;
    let shown: AccountView = ok(&peer, Method::GET, &path, &json!({})).await;
    let summary = AccountSummary {
        id: created.id,
        address: both("user01"),
        state: AccountState::Active,
        store_ready: true,
    };
    assert_eq!(
        shown,
        AccountView {
            account: summary.clone(),
            closed_at_unix_ms: None,
            quota_bytes: None,
            send_as: vec![both("sales")],
        }
    );
    let encoded = "user01%40b%C3%BCcher.example";
    let path = format!("{ACCOUNTS_PATH}/{encoded}");
    let same: AccountView = ok(&peer, Method::GET, &path, &json!({})).await;
    assert_eq!(same, shown);
    let listed: AccountPage = ok(&peer, Method::GET, ACCOUNTS_PATH, &json!({})).await;
    assert_eq!(listed.accounts, [summary]);
}

#[tokio::test]
async fn an_account_whose_store_is_missing_is_shown_so_until_it_is_there() {
    let scratch = Scratch::new("account-no-store");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let accounts = scratch.0.join("data").join("accounts");
    std::fs::create_dir_all(&accounts).expect("created");
    let first = AccountId::from_allocated(NonZeroU64::MIN);
    let in_the_way = accounts.join(first.to_string());
    std::fs::write(&in_the_way, "in the way").expect("written");
    let blocked = create(&peer, USER).await;
    assert_eq!(blocked.id, first.to_string());
    assert!(!blocked.store_ready);
    create(&peer, "user02@example.org").await;
    // By the list, on its own and as the postmaster account of its domain.
    let ready = async || {
        let listed: AccountPage = ok(&peer, Method::GET, ACCOUNTS_PATH, &json!({})).await;
        let [first, second] = &listed.accounts[..] else {
            panic!("{listed:?}")
        };
        assert!(second.store_ready);
        let shown: AccountView = ok(&peer, Method::GET, &account(USER), &json!({})).await;
        let domains: DomainPage = ok(&peer, Method::GET, DOMAINS_PATH, &json!({})).await;
        let serves = domains.domains[0].postmaster_account.clone();
        let ready = [
            first.store_ready,
            shown.account.store_ready,
            serves.expect("the first").store_ready,
        ];
        assert!(ready.windows(2).all(|two| two[0] == two[1]), "{ready:?}");
        ready[0]
    };
    assert!(!ready().await);
    std::fs::remove_file(&in_the_way).expect("removed");
    let alerts = RecordingAlerts::default();
    store.maintain(&alerts).await.expect("maintained");
    assert!(ready().await);
}

#[tokio::test]
async fn the_postmaster_account_of_a_domain_is_chosen_and_listed() {
    let scratch = Scratch::new("account-postmaster");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let first = create(&peer, USER).await;
    let second = create(&peer, "user02@example.org").await;
    let body = json!({"name": "example.net", "postmaster_account": "User02@example.org"});
    let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &body).await;
    let postmasters = async || -> Vec<Option<String>> {
        let page: DomainPage = ok(&peer, Method::GET, DOMAINS_PATH, &json!({})).await;
        let accounts = page.domains.into_iter().map(|view| view.postmaster_account);
        accounts.map(|account| Some(account?.id)).collect()
    };
    assert_eq!(
        postmasters().await,
        [Some(second.id.clone()), Some(first.id)],
        "of example.net, then of example.org"
    );
    let body = json!({ "account": "user02@example.org" });
    for changed in [true, false] {
        let chosen: PostmasterChosen = ok(&peer, Method::PUT, &postmaster_of(DOMAIN), &body).await;
        assert_eq!(chosen.domain.name, DOMAIN);
        assert_eq!(chosen.account, view("user02@example.org"));
        assert_eq!(chosen.changed, changed);
    }
    assert_eq!(
        postmasters().await,
        [Some(second.id.clone()), Some(second.id)]
    );
}

#[tokio::test]
async fn a_request_that_is_refused_says_why_and_changes_nothing() {
    let scratch = Scratch::new("account-refusals");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api.clone(), 1000);
    create(&peer, USER).await;
    create(&peer, "user02@example.org").await;
    let grant = json!({"grant_send_as": {"address": "info@example.org"}});
    change(&peer, USER, grant).await;
    let address = |text: &str| json!({ "address": text });
    let asked = |change: Value| json!({ "change": change });
    let none = json!({});
    let nobody = "user09@example.org";
    let log = async || {
        store
            .recorded_oplog(DatabaseName::Global)
            .await
            .expect("read")
            .len()
    };
    let before = log().await;
    for (method, path, body, status, says) in [
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address("USER01@example.org"),
            StatusCode::CONFLICT,
            "an account already",
        ),
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address("user01@example.net"),
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address("postmaster@example.org"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "reserved",
        ),
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address("user01+tag@example.org"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "plus-address",
        ),
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            json!({"address": nobody, "password": "x"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "password",
        ),
        (
            Method::GET,
            account(nobody),
            none.clone(),
            StatusCode::NOT_FOUND,
            "no account has the address",
        ),
        (
            Method::GET,
            account("nobody"),
            none.clone(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the address is refused",
        ),
        (
            Method::POST,
            changes(nobody),
            asked(json!("suspend")),
            StatusCode::NOT_FOUND,
            "no account has the address",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!("resume")),
            StatusCode::CONFLICT,
            "is active",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!("delete")),
            StatusCode::CONFLICT,
            "postmaster account",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!("destroy")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "destroy",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"rename": {"address": "a b@example.org"}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the new address is refused",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"set_quota": {"bytes": ACCOUNT_QUOTA_MAX_BYTES + 1}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "at most",
        ),
        (
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address("info@example.org"),
            StatusCode::CONFLICT,
            "granted to user01@example.org",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"grant_send_as": {"address": USER}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the address of the account itself",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"set_quota": {}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing field `bytes`",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"set_quota": {"bytes": -1}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "-1",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"grant_send_as": {"address": "sales"}})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the address to send as is refused",
        ),
        (
            Method::POST,
            changes(USER),
            asked(json!({"revoke_send_as": {"address": "sales@example.org"}})),
            StatusCode::NOT_FOUND,
            "no Send-as grant",
        ),
        (
            Method::PUT,
            postmaster_of(DOMAIN),
            json!({ "account": nobody }),
            StatusCode::NOT_FOUND,
            "no account has the address",
        ),
        (
            Method::PUT,
            postmaster_of("example.net"),
            json!({ "account": USER }),
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
        (
            Method::POST,
            DOMAINS_PATH.to_owned(),
            json!({"name": "example.net", "postmaster_account": "nobody"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the postmaster account is refused",
        ),
        (
            Method::DELETE,
            format!("{DOMAINS_PATH}/{DOMAIN}"),
            none.clone(),
            StatusCode::CONFLICT,
            "the account user02@example.org",
        ),
        (
            Method::GET,
            format!("{ACCOUNTS_PATH}?{AFTER_PARAMETER}=1"),
            none.clone(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the account id to list after is refused",
        ),
        (
            Method::GET,
            format!("{ACCOUNTS_PATH}?before=1"),
            none.clone(),
            StatusCode::BAD_REQUEST,
            AFTER_PARAMETER,
        ),
    ] {
        let sent = request(method.clone(), &path, &body);
        let (code, content_type, answer) = call(peer.clone(), sent).await;
        let problem: Value = serde_json::from_slice(&answer).expect("JSON");
        assert_eq!(code, status, "{method} {path}: {problem}");
        assert_eq!(content_type, "application/problem+json");
        assert!(problem.to_string().contains(says), "{says}: {problem}");
    }
    assert_eq!(log().await, before);

    // Without a principal no handler runs.
    for (method, path, body) in [
        (Method::GET, ACCOUNTS_PATH.to_owned(), none.clone()),
        (Method::POST, ACCOUNTS_PATH.to_owned(), address(nobody)),
        (Method::GET, account(USER), none.clone()),
        (Method::POST, changes(USER), asked(json!("suspend"))),
        (Method::PUT, postmaster_of(DOMAIN), json!({"account": USER})),
    ] {
        let (code, _, _) = call(api.clone(), request(method.clone(), &path, &body)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{method} {path}");
    }

    store
        .stop_writer(DatabaseName::Global, "a test")
        .expect("stopped");
    let sent = request(Method::POST, ACCOUNTS_PATH, &address(nobody));
    let (code, _, answer) = call(peer.clone(), sent).await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    let answer = String::from_utf8(answer).expect("text");
    assert!(answer.contains("not changed"), "{answer}");
}

#[tokio::test]
async fn a_long_list_is_answered_in_pages() {
    let scratch = Scratch::new("account-pages");
    let (api, store) = api(&scratch).await;
    // The rows are written by hand: an account takes a store of its own.
    drop(api);
    store
        .tamper(
            DatabaseName::Global,
            format!(
                "WITH RECURSIVE more(n) AS
                     (SELECT 1 UNION ALL SELECT n + 1 FROM more WHERE n < {ACCOUNTS_PER_PAGE_MAX})
                 INSERT INTO accounts (id, domain, local_part, suspended)
                 SELECT n, 1, 'u' || (1000 - n), 0 FROM more"
            ),
        )
        .await
        .expect("written");
    let clock = Arc::new(ManualClock::new(AT));
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let peer = for_local_peer(api, 1000);
    let page = async |after: Option<&str>| -> AccountPage {
        let query = after.map(|id| format!("?{AFTER_PARAMETER}={id}"));
        let path = format!("{ACCOUNTS_PATH}{}", query.unwrap_or_default());
        ok(&peer, Method::GET, &path, &json!({})).await
    };
    let full = page(None).await;
    assert_eq!(full.accounts.len(), ACCOUNTS_PER_PAGE_MAX);
    assert_eq!(full.accounts[0].address, view("u999@example.org"));
    assert_eq!(full.next, None, "a full page can be the last");

    let last = create(&peer, "a@example.org").await;
    let first = page(None).await;
    assert_eq!(first.accounts, full.accounts);
    assert_eq!(
        first.next.as_deref(),
        full.accounts.last().map(|last| &*last.id)
    );
    let second = page(first.next.as_deref()).await;
    let ids: Vec<&str> = second.accounts.iter().map(|account| &*account.id).collect();
    assert_eq!(ids, [&last.id]);
    assert_eq!(second.next, None);
    assert_eq!(page(Some(&last.id)).await.accounts, []);
}

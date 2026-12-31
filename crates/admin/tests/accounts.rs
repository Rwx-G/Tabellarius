//! The routes of the accounts, of the Aliases and of the Catch-all over a
//! real store.

#![forbid(unsafe_code)]

mod common;

use std::num::NonZeroU64;
use std::sync::Arc;
use std::task::Poll;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    ACCOUNTS_PATH, AFTER_PARAMETER, ALIASES_PATH, AccountChanged, AccountCreated, AccountPage,
    AccountState, AccountSummary, AccountView, AddressView, AliasChanged, AliasPage, AliasView,
    CATCH_ALL_SEGMENT, CHANGES_SEGMENT, CatchAllChosen, DOMAINS_PATH, DomainPage, Leading,
    LeadingAlias, Listed, NameView, POSTMASTER_SEGMENT, PostmasterChosen, TARGETS_SEGMENT,
    for_local_peer, router,
};
use tabellarius_config::SettingsBuilder;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ACCOUNT_QUOTA_MAX_BYTES, ACCOUNTS_PER_PAGE_MAX, ALIAS_TARGETS_MAX, ALIASES_PER_PAGE_MAX,
    LEADING_LISTED_MAX,
};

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

/// The path of the Alias at `address`.
fn alias(address: &str) -> String {
    format!("{ALIASES_PATH}/{}", address.replace('@', "%40"))
}

fn targets(address: &str) -> String {
    format!("{}/{TARGETS_SEGMENT}", alias(address))
}

/// The path of `target` of the Alias at `address`.
fn target(address: &str, target: &str) -> String {
    format!("{}/{}", targets(address), target.replace('@', "%40"))
}

fn catch_all_of(domain: &str) -> String {
    format!("{DOMAINS_PATH}/{domain}/{CATCH_ALL_SEGMENT}")
}

async fn create_alias(peer: &Router, address: &str, targets: &[&str]) -> AliasChanged {
    let body = json!({ "address": address, "targets": targets });
    ok(peer, Method::POST, ALIASES_PATH, &body).await
}

fn view(address: &str) -> AddressView {
    AddressView {
        address: address.to_owned(),
        unicode: None,
    }
}

fn name(name: &str) -> NameView {
    NameView {
        name: name.to_owned(),
        unicode: None,
    }
}

fn leading_alias(address: &str, mail_refused: bool) -> LeadingAlias {
    LeadingAlias {
        address: view(address),
        mail_refused,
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
        activation_link_expires_at_unix_ms: Some(created.activation_link.expires_at_unix_ms),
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
            activation_link_expires_at_unix_ms: Some(created.activation_link.expires_at_unix_ms),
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
    let [.., created, linked] = &entries[..] else {
        panic!("{entries:?}")
    };
    assert!(created.starts_with("account.create 1000 why "));
    assert!(linked.starts_with("account.activation_link.issue 1000 why "));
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
            activation_link: created.activation_link.clone(),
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
            activation_link_expires_at_unix_ms: Some(created.activation_link.expires_at_unix_ms),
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
    let team = "team@example.org";
    create_alias(&peer, team, &[USER, "user02@example.org"]).await;
    let body = json!({ "account": USER });
    let _: CatchAllChosen = ok(&peer, Method::PUT, &catch_all_of(DOMAIN), &body).await;
    // By the list, on its own, as the postmaster account and the Catch-all of
    // its domain, and as a target of an Alias.
    let ready = async || {
        let listed: AccountPage = ok(&peer, Method::GET, ACCOUNTS_PATH, &json!({})).await;
        let [first, second] = &listed.accounts[..] else {
            panic!("{listed:?}")
        };
        assert!(second.store_ready);
        let shown: AccountView = ok(&peer, Method::GET, &account(USER), &json!({})).await;
        let domains: DomainPage = ok(&peer, Method::GET, DOMAINS_PATH, &json!({})).await;
        let serves = domains.domains[0].postmaster_account.clone();
        let catch_all = domains.domains[0].catch_all.clone();
        let alias: AliasView = ok(&peer, Method::GET, &alias(team), &json!({})).await;
        assert!(alias.targets[1].store_ready);
        let ready = [
            first.store_ready,
            shown.account.store_ready,
            serves.expect("the first").store_ready,
            catch_all.expect("the first").store_ready,
            alias.targets[0].store_ready,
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
async fn an_alias_is_created_shown_changed_and_deleted() {
    let scratch = Scratch::new("aliases");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let other = "user02@example.org";
    let (first, second) = (create(&peer, USER).await, create(&peer, other).await);
    let team = "a/b?c=d&e%@example.org";
    let segment = "a%2Fb%3Fc%3Dd%26e%25@example.org";
    let created = create_alias(&peer, "A/b?c=d&e%@Example.org", &[USER]).await;
    assert_eq!(created.address, view(team));
    let body = json!({ "account": "User02@example.org" });
    let added: AliasChanged = ok(&peer, Method::POST, &targets(segment), &body).await;
    assert_eq!(added.address, view(team));
    change(&peer, other, json!("delete")).await;

    let shown: AliasView = ok(&peer, Method::GET, &alias(segment), &json!({})).await;
    let summary = |created: AccountCreated, state| AccountSummary {
        id: created.id,
        address: created.address,
        state,
        store_ready: true,
    };
    assert_eq!(
        shown,
        AliasView {
            address: view(team),
            targets: vec![
                summary(first, AccountState::Active),
                summary(second, AccountState::Closed)
            ],
        }
    );
    let listed: AliasPage = ok(&peer, Method::GET, ALIASES_PATH, &json!({})).await;
    let [listed] = &listed.aliases[..] else {
        panic!("{listed:?}")
    };
    assert_eq!(listed.address, view(team));
    assert_eq!((listed.targets, listed.closed_targets), (2, 1));

    let path = target(segment, other);
    let removed: AliasChanged = ok(&peer, Method::DELETE, &path, &json!({})).await;
    assert_eq!(removed.address, view(team));
    let shown: AliasView = ok(&peer, Method::GET, &alias(segment), &json!({})).await;
    assert_eq!(shown.targets.len(), 1);
    let reason = json!({ "reason": "why" });
    let deleted: AliasChanged = ok(&peer, Method::DELETE, &alias(segment), &reason).await;
    assert_eq!(deleted.address, view(team));
    let listed: AliasPage = ok(&peer, Method::GET, ALIASES_PATH, &json!({})).await;
    assert_eq!(listed.aliases, []);

    // The entries name the actor and the reason, and no address.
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
    assert!(last.starts_with("alias.delete 1000 why "), "{last}");
    assert!(!entries.concat().contains('@'), "{entries:?}");
}

#[tokio::test]
async fn the_catch_all_of_a_domain_is_chosen_listed_and_cleared() {
    let scratch = Scratch::new("catch-all");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    create(&peer, USER).await;
    let second = create(&peer, "user02@example.org").await;
    let listed = async || {
        let page: DomainPage = ok(&peer, Method::GET, DOMAINS_PATH, &json!({})).await;
        let account = page.domains[0].catch_all.clone();
        account.map(|account| (account.id, account.state))
    };
    assert_eq!(listed().await, None);
    let path = catch_all_of(DOMAIN);
    let body = json!({ "account": "User02@example.org" });
    for changed in [true, false] {
        let chosen: CatchAllChosen = ok(&peer, Method::PUT, &path, &body).await;
        assert_eq!(chosen.domain.name, DOMAIN);
        assert_eq!(chosen.account, Some(view("user02@example.org")));
        assert_eq!(chosen.changed, changed);
    }
    let of_second = |state| Some((second.id.clone(), state));
    assert_eq!(listed().await, of_second(AccountState::Active));
    change(&peer, "user02@example.org", json!("delete")).await;
    assert_eq!(listed().await, of_second(AccountState::Closed));
    for changed in [true, false] {
        let cleared: CatchAllChosen = ok(&peer, Method::DELETE, &path, &json!({})).await;
        assert_eq!(cleared.domain.name, DOMAIN);
        assert_eq!((cleared.account, cleared.changed), (None, changed));
    }
    assert_eq!(listed().await, None);
}

/// The Alias goes after the account is closed and before the answer to that
/// is written, which still names it.
#[tokio::test]
async fn what_is_told_of_a_closed_account_is_of_the_change_that_closed_it() {
    let scratch = Scratch::new("account-leading-then");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let other = "user02@example.org";
    create(&peer, USER).await;
    create(&peer, other).await;
    create_alias(&peer, "team@example.org", &[USER, other]).await;
    let body = json!({ "change": "delete" });
    let closing = call(peer.clone(), request(Method::POST, &changes(other), &body));
    let mut closing = std::pin::pin!(closing);
    // Once, which starts the change and leaves its answer unread.
    let polled = std::future::poll_fn(|context| Poll::Ready(closing.as_mut().poll(context))).await;
    assert!(polled.is_pending());
    let mut asked = 0;
    loop {
        let shown: AccountView = ok(&peer, Method::GET, &account(other), &json!({})).await;
        if shown.account.state == AccountState::Closed {
            break;
        }
        asked += 1;
        assert!(asked < 10_000, "the change was not started");
    }
    let _: AliasChanged = ok(
        &peer,
        Method::DELETE,
        &alias("team@example.org"),
        &json!({}),
    )
    .await;
    let (code, _, answer) = closing.await;
    assert_eq!(code, StatusCode::OK);
    let answer: AccountChanged = serde_json::from_slice(&answer).expect("the document");
    let told = [leading_alias("team@example.org", false)];
    assert_eq!(answer.leading.aliases.listed, told);
}

#[tokio::test]
async fn closing_an_account_and_opening_it_tell_what_leads_to_it() {
    let scratch = Scratch::new("account-leading");
    let (api, store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let other = "user02@example.org";
    create(&peer, USER).await;
    create(&peer, other).await;
    create_alias(&peer, "team@example.org", &[USER, other]).await;
    create_alias(&peer, "info@example.org", &[USER]).await;
    let body = json!({ "account": other });
    let _: CatchAllChosen = ok(&peer, Method::PUT, &catch_all_of(DOMAIN), &body).await;
    let all = |listed: &[NameView]| Listed {
        listed: listed.to_vec(),
        more: 0,
    };
    let of_other = |mail_refused| Leading {
        postmaster_of: Listed::default(),
        aliases: Listed {
            listed: vec![leading_alias("team@example.org", mail_refused)],
            more: 0,
        },
        aliases_refusing: usize::from(mail_refused),
        catch_all_of: all(&[name(DOMAIN)]),
    };
    for (asked, told) in [
        ("suspend", Leading::default()),
        ("resume", Leading::default()),
        ("delete", of_other(false)),
        ("undelete", of_other(false)),
    ] {
        assert_eq!(change(&peer, other, json!(asked)).await.leading, told);
    }

    // The last account of its domain, which is the postmaster account of it.
    let body = json!({ "name": "example.net" });
    let _: NameView = ok(&peer, Method::POST, DOMAINS_PATH, &body).await;
    let last = "user03@example.net";
    create(&peer, last).await;
    create_alias(&peer, "alone@example.net", &[last]).await;
    let body = json!({ "account": last });
    let team = targets("team@example.org");
    let added: AliasChanged = ok(&peer, Method::POST, &team, &body).await;
    assert!(!added.mail_refused);
    for (asked, aliases_refusing) in [("delete", 1), ("undelete", 0)] {
        let told = change(&peer, last, json!(asked)).await.leading;
        let mut aliases = vec![
            leading_alias("team@example.org", false),
            leading_alias("alone@example.net", aliases_refusing > 0),
        ];
        aliases.sort_by_key(|alias| !alias.mail_refused);
        let expected = Leading {
            postmaster_of: all(&[name("example.net")]),
            aliases: Listed {
                listed: aliases,
                more: 0,
            },
            aliases_refusing,
            catch_all_of: Listed::default(),
        };
        assert_eq!(told, expected, "{asked}");
    }

    // The domain got another postmaster account while this one was closed,
    // which goes on; then none was left, and this one becomes it.
    let choose = async |domain: &str, account: &str| {
        let body = json!({ "account": account });
        let _: PostmasterChosen = ok(&peer, Method::PUT, &postmaster_of(domain), &body).await;
    };
    change(&peer, last, json!("delete")).await;
    choose("example.net", USER).await;
    let told = change(&peer, last, json!("undelete")).await.leading;
    assert_eq!(told.postmaster_of, Listed::default());
    choose("example.net", last).await;
    change(&peer, other, json!("delete")).await;
    change(&peer, USER, json!("delete")).await;
    let told = change(&peer, other, json!("undelete")).await.leading;
    assert_eq!(told.postmaster_of, all(&[name(DOMAIN)]));
    change(&peer, USER, json!("undelete")).await;
    choose(DOMAIN, USER).await;

    // As many Aliases as are listed, written by hand.
    store
        .tamper(
            DatabaseName::Global,
            format!(
                "WITH RECURSIVE more(n) AS
                     (SELECT 11 UNION ALL SELECT n + 1 FROM more WHERE n < 10 + {LEADING_LISTED_MAX})
                 INSERT INTO aliases (id, domain, local_part) SELECT n, 1, 'n' || n FROM more"
            ),
        )
        .await
        .expect("written");
    store
        .tamper(
            DatabaseName::Global,
            "INSERT INTO alias_targets (alias, account) SELECT id, 2 FROM aliases WHERE id > 10",
        )
        .await
        .expect("written");
    let clock = Arc::new(ManualClock::new(AT));
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let told = change(&for_local_peer(api, 1000), other, json!("delete")).await;
    let Leading {
        aliases,
        aliases_refusing,
        catch_all_of,
        ..
    } = told.leading;
    // The older one that still leads to another account comes after them.
    assert!(aliases.listed.iter().all(|alias| alias.mail_refused));
    assert_eq!(aliases.listed.len(), LEADING_LISTED_MAX);
    assert_eq!(aliases.more, 1);
    assert_eq!(aliases_refusing, LEADING_LISTED_MAX);
    assert_eq!(catch_all_of, all(&[name(DOMAIN)]));
}

/// The change that leaves an Alias without an open account is made, and says
/// what it did.
#[tokio::test]
async fn an_alias_left_with_closed_accounts_is_said_to_refuse_mail() {
    let scratch = Scratch::new("alias-refusing");
    let (api, _store) = api(&scratch).await;
    let peer = for_local_peer(api, 1000);
    let (closed, open) = ("user02@example.org", "user03@example.org");
    for address in [USER, closed, open] {
        create(&peer, address).await;
    }
    let team = "team@example.org";
    let created = create_alias(&peer, team, &[USER, closed, open]).await;
    assert!(!created.mail_refused);
    change(&peer, closed, json!("delete")).await;
    for (removed, mail_refused) in [(open, false), (USER, true)] {
        let path = target(team, removed);
        let told: AliasChanged = ok(&peer, Method::DELETE, &path, &json!({})).await;
        assert_eq!(told.mail_refused, mail_refused, "{removed}");
        assert_eq!(told.granted_to, Listed::default());
    }
    let body = json!({ "account": USER });
    let told: AliasChanged = ok(&peer, Method::POST, &targets(team), &body).await;
    assert!(!told.mail_refused);
}

#[tokio::test]
async fn deleting_an_alias_tells_who_may_still_send_as_its_address() {
    let scratch = Scratch::new("alias-granted");
    let (first_api, store) = api(&scratch).await;
    let peer = for_local_peer(first_api, 1000);
    let other = "user02@example.org";
    create(&peer, USER).await;
    create(&peer, other).await;
    let (team, info) = ("team@example.org", "info@example.org");
    create_alias(&peer, team, &[USER]).await;
    create_alias(&peer, info, &[USER]).await;
    for holder in [other, USER] {
        let grant = json!({"grant_send_as": {"address": team}});
        change(&peer, holder, grant).await;
    }
    let deleted: AliasChanged = ok(&peer, Method::DELETE, &alias(team), &json!({})).await;
    let both = Listed {
        listed: vec![view(USER), view(other)],
        more: 0,
    };
    assert_eq!((deleted.mail_refused, deleted.granted_to), (false, both));
    let again = json!({ "address": team, "targets": [USER] });
    let sent = request(Method::POST, ALIASES_PATH, &again);
    let (code, _, _) = call(peer.clone(), sent).await;
    assert_eq!(code, StatusCode::CONFLICT, "nobody gets it yet");
    let deleted: AliasChanged = ok(&peer, Method::DELETE, &alias(info), &json!({})).await;
    assert_eq!(deleted.granted_to, Listed::default());

    // One more than are listed, written by hand.
    for sql in [
        format!(
            "WITH RECURSIVE more(n) AS
                 (SELECT 11 UNION ALL SELECT n + 1 FROM more WHERE n < 9 + {LEADING_LISTED_MAX})
             INSERT INTO accounts (id, domain, local_part, suspended)
             SELECT n, 1, 'n' || n, 0 FROM more"
        ),
        "INSERT INTO account_send_as SELECT id, 1, 'team' FROM accounts WHERE id > 10".to_owned(),
        "INSERT INTO aliases (id, domain, local_part) VALUES (99, 1, 'team')".to_owned(),
        "INSERT INTO alias_targets (alias, account) VALUES (99, 1)".to_owned(),
    ] {
        store
            .tamper(DatabaseName::Global, sql)
            .await
            .expect("written");
    }
    let clock = Arc::new(ManualClock::new(AT));
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let peer = for_local_peer(api, 1000);
    let deleted: AliasChanged = ok(&peer, Method::DELETE, &alias(team), &json!({})).await;
    assert_eq!(deleted.granted_to.listed.len(), LEADING_LISTED_MAX);
    assert_eq!(deleted.granted_to.more, 1);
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
    let team = "team@example.org";
    create_alias(&peer, team, &[USER]).await;
    let of = |address: &str, targets: &[&str]| json!({ "address": address, "targets": targets });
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
            Method::POST,
            ACCOUNTS_PATH.to_owned(),
            address(team),
            StatusCode::CONFLICT,
            "the address of an Alias already",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of(USER, &[USER]),
            StatusCode::CONFLICT,
            "an account already",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.net", &[USER]),
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &["x@example.net"]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Forwarding and SRS",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &[team]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "mail is led to accounts only",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &[USER, USER]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "named twice",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &[]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "at least one target",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &vec![USER; ALIAS_TARGETS_MAX + 1]),
            StatusCode::CONFLICT,
            &format!("at most {ALIAS_TARGETS_MAX} targets"),
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales+x@example.org", &[USER]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the address of the Alias is refused",
        ),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &["user01"]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the target is refused",
        ),
        (
            Method::GET,
            alias(nobody),
            none.clone(),
            StatusCode::NOT_FOUND,
            "no Alias has the address",
        ),
        (
            Method::DELETE,
            alias(USER),
            none.clone(),
            StatusCode::NOT_FOUND,
            "no Alias has the address",
        ),
        (
            Method::POST,
            targets(team),
            json!({ "account": USER }),
            StatusCode::CONFLICT,
            "is a target of the Alias",
        ),
        (
            Method::DELETE,
            target(team, "user02@example.org"),
            none.clone(),
            StatusCode::NOT_FOUND,
            "is not a target of the Alias",
        ),
        (
            Method::DELETE,
            target(team, USER),
            none.clone(),
            StatusCode::CONFLICT,
            "the only target",
        ),
        (
            Method::PUT,
            catch_all_of(DOMAIN),
            json!({ "account": team }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "mail is led to accounts only",
        ),
        (
            Method::PUT,
            catch_all_of(DOMAIN),
            json!({ "account": "user01" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the Catch-all is refused",
        ),
        (
            Method::DELETE,
            catch_all_of("example.net"),
            none.clone(),
            StatusCode::NOT_FOUND,
            "not a Hosted domain",
        ),
        (
            Method::GET,
            format!("{ALIASES_PATH}?{AFTER_PARAMETER}=1"),
            none.clone(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "the Alias id to list after is refused",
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
        (Method::GET, ALIASES_PATH.to_owned(), none.clone()),
        (
            Method::POST,
            ALIASES_PATH.to_owned(),
            of("sales@example.org", &[USER]),
        ),
        (Method::GET, alias(team), none.clone()),
        (Method::DELETE, alias(team), none.clone()),
        (Method::POST, targets(team), json!({"account": USER})),
        (Method::DELETE, target(team, USER), none.clone()),
        (Method::PUT, catch_all_of(DOMAIN), json!({"account": USER})),
        (Method::DELETE, catch_all_of(DOMAIN), none.clone()),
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
    assert!(answer.contains("not known whether"), "{answer}");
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

#[tokio::test]
async fn a_long_list_of_aliases_is_answered_in_pages() {
    let scratch = Scratch::new("alias-pages");
    let (first_api, store) = api(&scratch).await;
    create(&for_local_peer(first_api, 1000), USER).await;
    for sql in [
        format!(
            "WITH RECURSIVE more(n) AS
                 (SELECT 1 UNION ALL SELECT n + 1 FROM more WHERE n < {ALIASES_PER_PAGE_MAX})
             INSERT INTO aliases (id, domain, local_part) SELECT n, 1, 'n' || n FROM more"
        ),
        "INSERT INTO alias_targets (alias, account) SELECT id, 1 FROM aliases".to_owned(),
    ] {
        store
            .tamper(DatabaseName::Global, sql)
            .await
            .expect("written");
    }
    let clock = Arc::new(ManualClock::new(AT));
    let api = router(admin(SettingsBuilder::default(), &store, clock).await);
    let peer = for_local_peer(api, 1000);
    let page = async |after: Option<&str>| -> AliasPage {
        let query = after.map(|id| format!("?{AFTER_PARAMETER}={id}"));
        let path = format!("{ALIASES_PATH}{}", query.unwrap_or_default());
        ok(&peer, Method::GET, &path, &json!({})).await
    };
    let full = page(None).await;
    assert_eq!(full.aliases.len(), ALIASES_PER_PAGE_MAX);
    assert_eq!(full.next, None, "a full page can be the last");
    create_alias(&peer, "a@example.org", &[USER]).await;
    let first = page(None).await;
    assert_eq!(first.aliases, full.aliases);
    let second = page(first.next.as_deref()).await;
    let [last] = &second.aliases[..] else {
        panic!("{second:?}")
    };
    assert_eq!(last.address, view("a@example.org"));
    assert_eq!(second.next, None);
}

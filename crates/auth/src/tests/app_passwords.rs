//! App passwords, and what ends a session.

use std::num::NonZeroU64;

use tabellarius_crypto::AppPasswordSecret;
use tabellarius_types::id::AppPasswordId;
use tabellarius_types::limits::{APP_PASSWORD_USE_WRITTEN_EVERY, APP_PASSWORDS_PER_ACCOUNT_MAX};

use super::*;

const POINT: PausePoint = PausePoint::WriterCommit;

async fn created(
    auth: &Auth,
    store: &Arc<Store>,
    account: AccountId,
    scopes: Scopes,
) -> Result<NewAppPassword, CreateAppPasswordError> {
    let origin = Origin::Administrator;
    auth.create_app_password(store, account, "a phone", scopes, actor(), origin)
        .await
}

/// A new App password of the User that opens `protocol`, with its secret.
async fn create(auth: &Auth, store: &Arc<Store>, protocol: Protocol) -> (AppPasswordId, String) {
    let new = created(auth, store, id(1), Scopes::of(protocol))
        .await
        .expect("created");
    (new.id, new.secret().to_string())
}

async fn revoke(
    auth: &Auth,
    store: &Arc<Store>,
    account: AccountId,
    app_password: AppPasswordId,
) -> Result<(), RevokeAppPasswordError> {
    auth.revoke_app_password(store, account, app_password, actor(), Origin::Administrator)
        .await
}

async fn session(site: &Site, auth: &Auth, store: &Store, password: &str) -> Grant {
    site.sign_in(auth, store, USER, password, Protocol::Imap)
        .await
        .expect("signed in")
        .grant
}

async fn left(auth: &Auth, store: &Store) -> Vec<AppPasswordId> {
    let listed = auth.app_passwords(store, id(1)).await.expect("read");
    listed.iter().map(|app_password| app_password.id).collect()
}

/// The frozen matrix and its flood: every place to hash is taken, those to
/// wait in too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_password_signs_in_with_every_turn_taken() {
    let site = Arc::new(Site::new("app-flood").await);
    let (store, auth) = (site.open().await, site.auth());
    let mut secrets = Vec::new();
    for protocol in Protocol::ALL.into_iter().filter(|of| of.serves_accounts()) {
        secrets.push((protocol, create(&auth, &store, protocol).await.1));
    }
    let probe = Arc::clone(&auth.hashing.probe);
    probe.hold();
    let flood: Vec<_> = (0..CONCURRENT_PASSWORD_HASHES + PASSWORD_HASHES_WAITING_MAX)
        .map(|_| {
            let (site, store, auth) = (site.clone(), store.clone(), auth.clone());
            tokio::spawn(async move { site.imap(&auth, &store, NEW).await })
        })
        .collect();
    until("every place is taken", || {
        probe.running() == CONCURRENT_PASSWORD_HASHES && auth.hashing.free_places() == 0
    })
    .await;
    for (protocol, secret) in &secrets {
        for typed in [
            secret.clone(),
            secret.replace('-', ""),
            secret.replace('-', " ").to_uppercase(),
        ] {
            let signed_in = site.sign_in(&auth, &store, USER, &typed, *protocol).await;
            let signed_in = signed_in.expect("no hash is waited for");
            assert_eq!(signed_in.holder, the_user());
            assert!(!signed_in.grant.is_ended());
        }
    }
    assert_eq!(
        probe.run(),
        CONCURRENT_PASSWORD_HASHES,
        "those of the flood"
    );
    assert_eq!(site.failures.load(Ordering::Relaxed), 0);
    probe.release();
    for waited in flood {
        assert!(!waited.await.expect("ran"));
    }
}

#[tokio::test]
async fn what_an_app_password_does_not_open_is_refused_as_a_wrong_password() {
    let site = Site::new("app-refusals").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    set_password(&auth, &store, id(1), OLD).await;
    set_password(&auth, &store, id(2), OLD).await;
    let mut refused = 0;
    let mut check = async |what: &str, login: &str, secret: &str, protocol| {
        let before = probe.run();
        // The same password from the same network would be remembered.
        let peer = IpAddr::V4(Ipv4Addr::new(198, 18, refused, 1));
        let outcome = site
            .sign_in_from(&auth, &store, login, secret, protocol, peer)
            .await;
        assert!(
            matches!(outcome, Err(SignInError::Refused)),
            "{what}: {outcome:?}"
        );
        assert_eq!(probe.run() - before, 1, "{what}");
        refused += 1;
    };
    for scope in Protocol::ALL {
        let (app_password, secret) = create(&auth, &store, scope).await;
        for protocol in Protocol::ALL {
            if protocol != scope {
                check("another scope", USER, &secret, protocol).await;
            }
            check("an Administrator", ADMINISTRATOR, &secret, protocol).await;
            check("no account", "nobody@example.org", &secret, protocol).await;
        }
        for state in [AccountState::Suspended, AccountState::Closed] {
            site.roster.set_state(USER, state);
            check("a state", USER, &secret, scope).await;
        }
        site.roster.set_state(USER, AccountState::Active);
        if scope.serves_accounts() {
            let signed_in = site.sign_in(&auth, &store, USER, &secret, scope).await;
            signed_in.expect("nothing else is wrong");
        } else {
            check("no protocol of accounts", USER, &secret, scope).await;
        }
        revoke(&auth, &store, id(1), app_password)
            .await
            .expect("revoked");
        check("a revoked one", USER, &secret, scope).await;
    }
    let never_stored = AppPasswordSecret::generate().expect("drawn");
    check(
        "an unknown one",
        USER,
        never_stored.expose(),
        Protocol::Imap,
    )
    .await;
    assert_eq!(site.failures.load(Ordering::Relaxed), usize::from(refused));
}

/// Or the journal would have a success nobody had.
#[tokio::test]
async fn an_app_password_that_opens_nothing_is_a_failure_of_the_journal() {
    let site = Site::new("app-journal").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, Protocol::Submission).await;
    let refused = site.sign_in(&auth, &store, USER, &secret, Protocol::Submission);
    assert!(matches!(refused.await, Err(SignInError::Refused)));
    let journal = site.journal(&auth, &store).await;
    let [row] = &journal[..] else {
        panic!("{journal:?}");
    };
    assert!(!row.succeeded && row.count == 1, "{row:?}");
    assert_eq!(row.protocol.as_deref(), Some(Protocol::Submission.name()));
    let listed = auth.app_passwords(&store, id(1)).await.expect("read");
    assert_eq!(listed[0].last_use, None);
}

/// The hash finds nothing for another account even where the row says it is
/// that account's.
#[tokio::test]
async fn the_hash_of_one_account_finds_nothing_for_another() {
    let site = Site::new("app-scope").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, Protocol::Imap).await;
    {
        let mut accounts = site.roster.accounts.lock().expect("sound");
        let user = accounts.get_mut(USER).expect("there");
        user.account = id(9);
    }
    store
        .tamper(GLOBAL, "UPDATE auth_app_passwords SET account = 9")
        .await
        .expect("changed");
    assert!(!site.imap(&auth, &store, &secret).await);
}

#[tokio::test]
async fn a_password_of_the_shape_of_an_app_password_still_works() {
    let site = Site::new("app-shape").await;
    let (store, auth) = (site.open().await, site.auth());
    let chosen = AppPasswordSecret::generate().expect("drawn").grouped();
    set_password(&auth, &store, id(1), &chosen).await;
    assert!(site.imap(&auth, &store, &chosen).await);
    // As a password it is what was typed, to the letter.
    assert!(!site.imap(&auth, &store, &chosen.to_uppercase()).await);
}

#[tokio::test]
async fn a_second_factor_leaves_the_app_passwords_alone() {
    let site = Site::new("app-second-factor").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    submit(&store, [second_factor(id(1), SecondFactorKind::Totp, None)]).await;
    assert!(!site.imap(&auth, &store, OLD).await);
    for protocol in Protocol::ALL.into_iter().filter(|of| of.serves_accounts()) {
        let (_, secret) = create(&auth, &store, protocol).await;
        let signed_in = site.sign_in(&auth, &store, USER, &secret, protocol).await;
        signed_in.expect("signed in");
    }
}

#[tokio::test]
async fn an_app_password_is_for_an_open_account_of_a_user() {
    let site = Site::new("app-create").await;
    let (store, auth) = (site.open().await, site.auth());
    let scopes = Scopes::of(Protocol::Imap);
    let unknown = created(&auth, &store, id(9), scopes).await;
    assert!(matches!(unknown, Err(CreateAppPasswordError::NoAccount)));
    let administrator = created(&auth, &store, id(2), scopes).await;
    assert!(matches!(
        administrator,
        Err(CreateAppPasswordError::NotForAdministrators)
    ));
    site.roster.set_state(USER, AccountState::Closed);
    let closed = created(&auth, &store, id(1), scopes).await;
    assert!(matches!(closed, Err(CreateAppPasswordError::Closed)));
    let origin = Origin::Administrator;
    let unlabeled = auth.create_app_password(&store, id(1), " ", scopes, actor(), origin);
    assert!(matches!(
        unlabeled.await,
        Err(CreateAppPasswordError::Label(LabelRule::Empty))
    ));
    assert_eq!(rows(&store, ops::APP_PASSWORDS).await, Vec::<String>::new());

    site.roster.set_state(USER, AccountState::Suspended);
    let (_, secret) = create(&auth, &store, Protocol::Imap).await;
    assert!(!site.imap(&auth, &store, &secret).await);
    site.roster.set_state(USER, AccountState::Active);
    assert!(site.imap(&auth, &store, &secret).await, "once resumed");
}

#[tokio::test]
async fn an_account_has_so_many_app_passwords_and_no_id_comes_back() {
    let site = Site::new("app-limit").await;
    let (store, auth) = (site.open().await, site.auth());
    let mut last = None;
    for _ in 0..APP_PASSWORDS_PER_ACCOUNT_MAX {
        last = Some(create(&auth, &store, Protocol::Imap).await.0);
    }
    let last = last.expect("one at least");
    let before = rows(&store, ops::APP_PASSWORDS).await;
    let refused = created(&auth, &store, id(1), Scopes::of(Protocol::Imap))
        .await
        .expect_err("too many");
    assert!(matches!(refused, CreateAppPasswordError::TooMany));
    let limit = APP_PASSWORDS_PER_ACCOUNT_MAX.to_string();
    assert!(refused.to_string().contains(&limit), "{refused}");
    assert_eq!(rows(&store, ops::APP_PASSWORDS).await, before);
    revoke(&auth, &store, id(1), last).await.expect("revoked");
    let (next, _) = create(&auth, &store, Protocol::Imap).await;
    assert!(next > last, "the id of a revoked one is given again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_passwords_created_together_are_all_created() {
    let site = Site::new("app-together").await;
    let (store, auth) = (site.open().await, site.auth());
    let create = || create(&auth, &store, Protocol::Imap);
    let (first, second, third) = tokio::join!(create(), create(), create());
    let ids = BTreeSet::from([first.0, second.0, third.0]);
    assert_eq!(ids.len(), 3);
}

#[tokio::test]
async fn a_list_shows_the_last_use_and_the_secret_of_none() {
    let site = Site::new("app-list").await;
    let (store, auth) = (site.open().await, site.auth());
    let every = i64::try_from(APP_PASSWORD_USE_WRITTEN_EVERY.as_millis()).expect("short");
    let all = Scopes::new(Protocol::ALL).expect("some");
    let first = created(&auth, &store, id(1), all).await.expect("created");
    let (second, _) = create(&auth, &store, Protocol::Dav).await;
    let secret = first.secret().to_string();
    let shown = format!("{first:?}");
    assert!(!shown.contains(&secret) && !shown.contains(&secret.replace('-', "")));
    assert!(!shown.contains("a phone"), "{shown}");
    let last_use = async || {
        site.commit_journal(&store).await;
        let listed = auth.app_passwords(&store, id(1)).await.expect("read");
        assert_eq!(listed.len(), 2);
        assert_eq!((listed[0].id, listed[1].id), (first.id, second));
        assert_eq!(
            (listed[0].scopes, listed[0].label.as_str()),
            (all, "a phone")
        );
        assert!(listed[0].created_at_unix_ms >= AT);
        assert_eq!(listed[1].last_use, None, "never used");
        listed[0].last_use.clone()
    };
    let used = |at_unix_ms, protocol: Protocol| {
        Some(LastUse {
            at_unix_ms,
            protocol: protocol.name().to_owned(),
        })
    };
    let sign_in = async |protocol| {
        let signed_in = site.sign_in(&auth, &store, USER, &secret, protocol).await;
        signed_in.expect("signed in");
        site.clock.now_unix_ms()
    };
    assert_eq!(last_use().await, None);
    let at = sign_in(Protocol::Imap).await;
    assert_eq!(last_use().await, used(at, Protocol::Imap));
    site.clock.set(at + every - 1);
    sign_in(Protocol::Dav).await;
    assert_eq!(last_use().await, used(at, Protocol::Imap), "a moment ago");
    site.clock.set(at + every);
    let later = sign_in(Protocol::Dav).await;
    assert_eq!(last_use().await, used(later, Protocol::Dav));
    // Written while the clock was ahead.
    site.clock.set(at);
    let back = sign_in(Protocol::Imap).await;
    assert_eq!(last_use().await, used(back, Protocol::Imap));
    assert_eq!(auth.app_passwords(&store, id(2)).await.expect("read"), []);
}

#[tokio::test]
async fn the_last_use_goes_with_the_app_password() {
    let site = Site::new("app-use-gone").await;
    let (store, auth) = (site.open().await, site.auth());
    let (first, secret) = create(&auth, &store, Protocol::Imap).await;
    let (second, other) = create(&auth, &store, Protocol::Imap).await;
    for secret in [&secret, &other] {
        assert!(site.imap(&auth, &store, secret).await);
    }
    site.commit_journal(&store).await;
    assert_eq!(rows(&store, ops::APP_PASSWORD_USES).await.len(), 2);
    revoke(&auth, &store, id(1), first).await.expect("revoked");
    site.commit_journal(&store).await;
    let kept = rows(&store, ops::APP_PASSWORD_USES).await;
    assert_eq!(kept.len(), 1);

    // One that a sign-in under way writes after the revocation.
    let late = app_password::used(first, Protocol::Imap, AT);
    store.journal(GLOBAL, late).await.expect("handed over");
    site.commit_journal(&store).await;
    assert_eq!(rows(&store, ops::APP_PASSWORD_USES).await.len(), 2);
    auth.prune(&store, AT).await.expect("pruned");
    site.commit_journal(&store).await;
    assert_eq!(rows(&store, ops::APP_PASSWORD_USES).await, kept);
    assert_eq!(left(&auth, &store).await, [second]);
}

#[tokio::test]
async fn an_entry_of_the_audit_log_has_the_id_and_the_scopes_and_not_the_label() {
    let site = Site::new("app-audit").await;
    let (store, auth) = (site.open().await, site.auth());
    let scopes = Scopes::new([Protocol::Dav, Protocol::Imap]).expect("some");
    let new = created(&auth, &store, id(1), scopes)
        .await
        .expect("created");
    revoke(&auth, &store, id(1), new.id).await.expect("revoked");
    let entries: Vec<(String, Option<String>, Option<String>)> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT action, old_value, new_value FROM audit_entries ORDER BY position",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect()
        })
        .await
        .expect("read");
    let named = Some(format!("{} imap, dav", new.id));
    assert_eq!(
        entries,
        [
            (
                "account.app_password.create".to_owned(),
                None,
                named.clone()
            ),
            ("account.app_password.revoke".to_owned(), named, None),
        ]
    );
    for entry in rows(&store, "audit_entries").await {
        assert!(!entry.contains("a phone"), "{entry}");
    }
}

#[tokio::test]
async fn a_revocation_ends_its_sessions_and_no_other() {
    let site = Site::new("app-revoke").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let (first, secret) = create(&auth, &store, Protocol::Imap).await;
    let (second, other) = create(&auth, &store, Protocol::Imap).await;
    let mut sessions = Vec::new();
    for password in [&*secret, &*secret, &*other, OLD] {
        sessions.push(session(&site, &auth, &store, password).await);
    }
    let ended = || sessions.iter().map(Grant::is_ended).collect::<Vec<_>>();

    let before = rows(&store, ops::APP_PASSWORDS).await;
    let logged = store.recorded_oplog(GLOBAL).await.expect("read").len();
    for (account, app_password) in [
        (id(2), first),
        (id(1), AppPasswordId::from_allocated(NonZeroU64::MAX)),
    ] {
        let none = revoke(&auth, &store, account, app_password).await;
        assert!(matches!(none, Err(RevokeAppPasswordError::NoneSuch)));
    }
    assert_eq!(rows(&store, ops::APP_PASSWORDS).await, before);
    let after = store.recorded_oplog(GLOBAL).await.expect("read").len();
    assert_eq!(after, logged, "an entry says what was not done");
    assert_eq!(ended(), [false; 4]);

    revoke(&auth, &store, id(1), first).await.expect("revoked");
    assert_eq!(ended(), [true, true, false, false]);
    assert!(!site.imap(&auth, &store, &secret).await);
    assert!(site.imap(&auth, &store, &other).await);
    assert_eq!(left(&auth, &store).await, [second]);
    let again = revoke(&auth, &store, id(1), first).await;
    assert!(matches!(again, Err(RevokeAppPasswordError::NoneSuch)));
}

/// The writer refuses what was revoked since it was looked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_revocations_of_one_app_password_one_finds_none() {
    let site = Site::new("app-two-revocations").await;
    let (store, auth) = (site.open().await, site.auth());
    let (app_password, _) = create(&auth, &store, Protocol::Imap).await;
    let op = || {
        batch([AuthOp::RevokeAppPassword(RevokeAppPassword {
            id: app_password,
            account: id(1),
        })])
    };
    store.submit(GLOBAL, op()).await.expect("the first");
    let error = store.submit(GLOBAL, op()).await.err().expect("refused");
    assert!(matches!(
        RevokeAppPasswordError::from(error),
        RevokeAppPasswordError::NoneSuch
    ));
}

#[tokio::test]
async fn a_new_password_ends_the_sessions_of_the_old_one_alone() {
    let site = Site::new("sessions-reset").await;
    let (store, auth) = (site.open().await, site.auth());
    // Weak, so that the first sign-in gives the same password another hash.
    set_hash(&store, id(1), &hash_with(OLD, 1024, 1)).await;
    let (_, secret) = create(&auth, &store, Protocol::Imap).await;
    let by_app_password = session(&site, &auth, &store, &secret).await;
    let first = session(&site, &auth, &store, OLD).await;
    let weak = stored_hash(&store, id(1)).await.expect("there");
    submit(
        &store,
        [AuthOp::ReplacePasswordHash(ReplacePasswordHash {
            account: id(1),
            verified: Some(weak),
            password: hash_with(OLD, 1024, 1),
        })],
    )
    .await;
    let second = session(&site, &auth, &store, OLD).await;
    assert!(!first.is_ended(), "it is the same password");

    let link = issue(&auth, &store, id(1)).await;
    assert!(!first.is_ended() && !second.is_ended(), "until it is used");
    activate(&auth, &store, &link, NEW, PrincipalType::User)
        .await
        .expect("set");
    assert!(first.is_ended() && second.is_ended());
    let new = session(&site, &auth, &store, NEW).await;
    assert!(!new.is_ended());

    issue_and_revoke(&auth, &store, id(1)).await;
    assert!(new.is_ended());
    assert!(!by_app_password.is_ended());
    assert!(
        site.imap(&auth, &store, &secret).await,
        "it goes on working"
    );
}

#[tokio::test]
async fn an_account_that_stops_ends_all_its_sessions() {
    let site = Site::new("sessions-stop").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let (_, secret) = create(&auth, &store, Protocol::Imap).await;
    for state in [AccountState::Suspended, AccountState::Closed] {
        let sessions = [
            session(&site, &auth, &store, OLD).await,
            session(&site, &auth, &store, &secret).await,
        ];
        site.roster.set_state(USER, state);
        assert!(sessions.iter().all(Grant::is_ended), "{state:?}");
        site.roster.set_state(USER, AccountState::Active);
        assert!(
            sessions.iter().all(Grant::is_ended),
            "it never begins again"
        );
    }
}

/// What the holder of a session does with its grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_waits_is_woken_by_the_end_of_its_grant() {
    let site = Site::new("sessions-wait").await;
    let (store, auth) = (site.open().await, site.auth());
    let (app_password, secret) = create(&auth, &store, Protocol::Imap).await;
    let grant = session(&site, &auth, &store, &secret).await;
    let waiting = tokio::spawn(async move { grant.ended().await });
    revoke(&auth, &store, id(1), app_password)
        .await
        .expect("revoked");
    tokio::time::timeout(Duration::from_secs(30), waiting)
        .await
        .expect("woken")
        .expect("ran");
    assert_eq!(auth.grants.count(), 0);
}

/// A sign-in found the App password, and its last look comes after the
/// revocation, which the writer held until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_overtaken_by_a_revocation_is_refused() {
    let site = Site::new("app-overtaken").await;
    let (store, auth) = (site.open().await, site.auth());
    let (app_password, secret) = create(&auth, &store, Protocol::Imap).await;
    // So that the sign-in has a hash to store, which waits for the writer.
    store.rotate_server_dek().await.expect("rotated");
    store.arm_pause(POINT).expect("armed");
    let revocation = {
        let (auth, store) = (Arc::clone(&auth), Arc::clone(&store));
        tokio::spawn(async move { revoke(&auth, &store, id(1), app_password).await })
    };
    until("the revocation is at the writer", || {
        store.wait_paused(POINT, Duration::ZERO).expect("open")
    })
    .await;
    let before = submitted(&auth);
    let sign_in = site.imap(&auth, &store, &secret);
    let release = async {
        until("the new hash is handed over", || {
            submitted(&auth) == before + 1
        })
        .await;
        store.release_pause(POINT).expect("released");
    };
    let (signed_in, ()) = tokio::join!(sign_in, release);
    assert!(!signed_in);
    revocation.await.expect("ran").expect("revoked");
    assert_eq!(rows(&store, ops::APP_PASSWORDS).await, Vec::<String>::new());
}

/// The account is suspended while the sign-in, which found it active, stores a
/// new hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_overtaken_by_a_suspension_is_refused() {
    let site = Site::new("app-suspended").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, Protocol::Imap).await;
    store.rotate_server_dek().await.expect("rotated");
    store.arm_pause(POINT).expect("armed");
    let suspend = async {
        until("the new hash is at the writer", || {
            store.wait_paused(POINT, Duration::ZERO).expect("open")
        })
        .await;
        site.roster.set_state(USER, AccountState::Suspended);
        store.release_pause(POINT).expect("released");
    };
    let (signed_in, ()) = tokio::join!(site.imap(&auth, &store, &secret), suspend);
    assert!(!signed_in);
}

/// What is taken back right after the last look of a sign-in ends its grant:
/// the grant is there before that look.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_taken_back_after_the_last_look_ends_the_session() {
    let site = Site::new("sessions-last-look").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let (app_password, secret) = create(&auth, &store, Protocol::Imap).await;
    let link = issue(&auth, &store, id(1)).await;
    let overtaken = async |password: &str, change: Box<dyn FnOnce() + Send>| {
        let next = &site.roster.after_the_next_look;
        *next.lock().expect("sound") = Some(change);
        let grant = session(&site, &auth, &store, password).await;
        assert!(next.lock().expect("sound").is_none(), "it ran");
        grant.is_ended()
    };
    let here = tokio::runtime::Handle::current();

    let roster = Arc::clone(&site.roster);
    let suspend = move || roster.set_state(USER, AccountState::Suspended);
    for password in [OLD, &secret] {
        assert!(overtaken(password, Box::new(suspend.clone())).await);
        site.roster.set_state(USER, AccountState::Active);
    }

    let (its_auth, its_store, its_here) = (auth.clone(), store.clone(), here.clone());
    let change = move || {
        tokio::task::block_in_place(|| {
            its_here.block_on(async {
                revoke(&its_auth, &its_store, id(1), app_password)
                    .await
                    .expect("revoked");
            });
        });
    };
    assert!(overtaken(&secret, Box::new(change)).await);

    let (its_auth, its_store) = (auth.clone(), store.clone());
    let change = move || {
        tokio::task::block_in_place(|| {
            here.block_on(async {
                activate(&its_auth, &its_store, &link, NEW, PrincipalType::User)
                    .await
                    .expect("set");
            });
        });
    };
    assert!(overtaken(OLD, Box::new(change)).await);
}

/// The caller of a revocation and of a new password leaves while the writer
/// has it: it commits, and the sessions end all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_leaves_leaves_no_session_open() {
    let site = Site::new("sessions-leaving").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let (app_password, secret) = create(&auth, &store, Protocol::Imap).await;
    let by_app_password = session(&site, &auth, &store, &secret).await;
    let by_password = session(&site, &auth, &store, OLD).await;
    let link = issue(&auth, &store, id(1)).await;
    let leaves = async |change: tokio::task::JoinHandle<()>| {
        until("the writer has it", || {
            store.wait_paused(POINT, Duration::ZERO).expect("open")
        })
        .await;
        change.abort();
        assert!(change.await.expect_err("left").is_cancelled());
        store.release_pause(POINT).expect("released");
        auth.finish().await;
    };

    store.arm_pause(POINT).expect("armed");
    let (its_auth, its_store) = (auth.clone(), store.clone());
    leaves(tokio::spawn(async move {
        let _ = revoke(&its_auth, &its_store, id(1), app_password).await;
    }))
    .await;
    assert!(by_app_password.is_ended() && !by_password.is_ended());

    store.arm_pause(POINT).expect("armed");
    let (its_auth, its_store) = (auth.clone(), store.clone());
    leaves(tokio::spawn(async move {
        let _ = activate(&its_auth, &its_store, &link, NEW, PrincipalType::User).await;
    }))
    .await;
    assert!(by_password.is_ended());
    // Nothing holds the store any more.
    close(store).await;
}

/// The [`KeyedLookupCase`] of the App passwords, which do not expire.
struct Devices;

impl KeyedLookupCase for Devices {
    const DATABASE: DatabaseName = GLOBAL;
    const LABEL: CredentialLabel = CredentialLabel::AppPassword;
    const SCOPE: &'static [u8] = &secret::hash_scope(1);
    const FIND_BOUNDED: &'static str =
        "SELECT count(*) FROM auth_app_passwords WHERE key_generation = ?1 AND hash = ?2";
    const FIND_PERMANENT: &'static str = GammaTokens::FIND_PERMANENT;

    fn record_bounded(&self, generation: KeyGeneration, hash: &[u8], _: i64) -> Batch {
        batch([AuthOp::CreateAppPassword(CreateAppPassword {
            id: AppPasswordId::from_allocated(NonZeroU64::MIN),
            account: id(1),
            scopes: Scopes::of(Protocol::Imap),
            generation: generation.get(),
            hash: hash.try_into().expect("a hash"),
            label: "a phone".to_owned(),
            created_at_unix_ms: AT,
        })])
    }

    fn rehash_bounded(&self, _: &[u8], generation: KeyGeneration, hash: &[u8]) -> Batch {
        batch([AuthOp::RehashAppPassword(RehashAppPassword {
            id: AppPasswordId::from_allocated(NonZeroU64::MIN),
            account: id(1),
            generation: generation.get(),
            hash: hash.try_into().expect("a hash"),
        })])
    }

    fn record_permanent(&self, hash: &[u8]) -> Batch {
        Links.record_permanent(hash)
    }
}

#[tokio::test]
async fn the_keyed_hashes_of_app_passwords_survive_a_rotation() {
    let site = Site::new("app-keyed-lookups").await;
    let store = site.open().await;
    keyed_lookups_survive_rotation(&store, &Devices, AT)
        .await
        .expect("AD-9 keyed lookups hold");
}

/// So the old generation is free to retire once the last device signed in.
#[tokio::test]
async fn a_sign_in_stores_the_hash_under_the_newest_key_once() {
    let site = Site::new("app-rotation").await;
    let (store, auth) = (site.open().await, site.auth());
    let mut secrets = Vec::new();
    for _ in 0..2 {
        secrets.push(create(&auth, &store, Protocol::Imap).await.1);
    }
    let newest = store.rotate_server_dek().await.expect("rotated").get();
    let under_an_older = async || -> i64 {
        store
            .read(GLOBAL, move |connection| {
                let count = "SELECT count(*) FROM auth_app_passwords WHERE key_generation < ?1";
                connection.query_row(count, [newest], |row| row.get(0))
            })
            .await
            .expect("read")
    };
    for (secret, left) in secrets.iter().zip([2, 1]) {
        assert_eq!(under_an_older().await, left);
        assert!(site.imap(&auth, &store, secret).await);
    }
    assert_eq!(under_an_older().await, 0);
    for secret in &secrets {
        let before = submitted(&auth);
        assert!(site.imap(&auth, &store, secret).await);
        assert_eq!(submitted(&auth), before, "it is there already");
    }
}

#[tokio::test]
async fn a_suspension_in_the_directory_ends_the_sessions() {
    let site = Site::new("sessions-directory").await;
    let store = site.open().await;
    let server = HostSet::new(DomainName::parse_typed(MAIL_HOST).expect("a name"));
    let directory = Directory::load(server.expect("short"), Vec::new(), &store)
        .await
        .expect("loaded");
    let directory = Arc::new(directory);
    let domain = DomainName::parse_typed("example.org").expect("a name");
    directory
        .create_domain(&store, actor(), AT, domain, None)
        .await
        .expect("added");
    let auth = site.auth_of(directory.clone());
    let address = Address::parse_typed(USER).expect("an address");
    let neighbour = Address::parse_typed("user02@example.org").expect("an address");
    let mut sessions = Vec::new();
    for address in [&address, &neighbour] {
        let new = directory
            .create_account(&store, actor(), AT, address.clone(), |_, _| Ok(()))
            .await
            .expect("created");
        let app_password = created(&auth, &store, new.id, Scopes::of(Protocol::Imap)).await;
        let secret = app_password.expect("created").secret().to_string();
        let login = address.to_string();
        let sign_in = async || {
            let signed_in = site.sign_in(&auth, &store, &login, &secret, Protocol::Imap);
            signed_in.await.expect("signed in").grant
        };
        sessions.push([sign_in().await, sign_in().await]);
    }
    let change = async |change| {
        directory
            .change_account(&store, actor(), AT, address.clone(), change)
            .await
            .expect("changed");
    };
    change(AccountChange::SetQuota(Some(1 << 30))).await;
    assert!(sessions.iter().flatten().all(|grant| !grant.is_ended()));
    change(AccountChange::Suspend).await;
    assert!(sessions[0].iter().all(Grant::is_ended));
    assert!(sessions[1].iter().all(|grant| !grant.is_ended()));
}

//! Sending identities, their credentials and what ends their sessions.

use tabellarius_crypto::AppPasswordSecret;
use tabellarius_types::id::SendingCredentialId;
use tabellarius_types::limits::{
    SENDING_CREDENTIALS_PER_IDENTITY_MAX, SENDING_REFUSALS_PER_INTERVAL,
    SENDING_SIGN_IN_ROWS_PER_HOUR, SIGN_IN_ACCOUNT_SUCCESSES_BURST, SIGN_IN_SUCCESSES_BURST,
};
use tabellarius_types::sending::SendingIdentityName;

use super::*;
use crate::ops::{SENDING_CREDENTIALS, SENDING_SIGN_INS};
use crate::sending::{Credentials, Outcome, Trace, rows_of};

const POINT: PausePoint = PausePoint::WriterCommit;

/// The two Sending identities of a test. The first one has the number of the
/// User as its id.
const SHOP: &str = "shop";
const NEWS: &str = "news";

/// What a test asks of an identity; it signs in from `source`, or from
/// everywhere without one.
#[derive(Clone, Copy)]
struct Application {
    id: SendingIdentityId,
    is_suspended: bool,
    source: Option<IpAddr>,
}

type AfterALook = Box<dyn FnOnce() + Send>;

/// The Sending identities of a test, by name.
pub(super) struct Applications {
    applications: Mutex<BTreeMap<&'static str, Application>>,
    on_stop: Mutex<Vec<OnIdentityStop>>,
    /// Runs once an identity was looked at, before the answer, after as many
    /// looks as it says.
    after_a_look: Mutex<Option<(usize, AfterALook)>>,
}

impl Default for Applications {
    fn default() -> Self {
        let applications = [(SHOP, 1), (NEWS, 2)].map(|(name, number)| {
            let application = Application {
                id: identity(number),
                is_suspended: false,
                source: None,
            };
            (name, application)
        });
        Self {
            applications: Mutex::new(applications.into()),
            on_stop: Mutex::default(),
            after_a_look: Mutex::default(),
        }
    }
}

impl Applications {
    /// Changes `name`, and tells of it as `identity` does.
    fn change(&self, name: &str, change: impl FnOnce(&mut Application), is_stop: bool) {
        let mut applications = self.applications.lock().expect("sound");
        let application = applications.get_mut(name).expect("there");
        change(application);
        let id = application.id;
        drop(applications);
        if is_stop {
            for told in self.on_stop.lock().expect("sound").iter() {
                told(id);
            }
        }
    }

    fn suspend(&self, name: &str) {
        self.change(name, |application| application.is_suspended = true, true);
    }

    fn resume(&self, name: &str) {
        self.change(name, |application| application.is_suspended = false, false);
    }

    fn allow(&self, name: &str, source: Option<IpAddr>) {
        self.change(name, |application| application.source = source, true);
    }
}

impl SendingIdentities for Applications {
    fn named(&self, login: &str) -> Option<SendingIdentityId> {
        let applications = self.applications.lock().expect("sound");
        applications
            .get(&*login.to_lowercase())
            .map(|found| found.id)
    }

    fn admits(&self, id: SendingIdentityId, client: IpAddr) -> Option<Admission> {
        let applications = self.applications.lock().expect("sound");
        let found = applications.values().find(|found| found.id == id).copied();
        drop(applications);
        let mut after = self.after_a_look.lock().expect("sound");
        let now = match after.take() {
            Some((0, run)) => Some(run),
            Some((looks, run)) => {
                *after = Some((looks - 1, run));
                None
            }
            None => None,
        };
        drop(after);
        if let Some(run) = now {
            run();
        }
        let found = found?;
        Some(if found.is_suspended {
            Admission::Suspended
        } else if found.source.is_some_and(|source| source != client) {
            Admission::OtherSource
        } else {
            Admission::Admitted
        })
    }

    fn on_stop(&self, told: OnIdentityStop) {
        self.on_stop.lock().expect("sound").push(told);
    }
}

fn identity(number: u64) -> SendingIdentityId {
    SendingIdentityId::from_allocated(number.try_into().expect("not 0"))
}

fn credential(number: u64) -> SendingCredentialId {
    SendingCredentialId::from_allocated(number.try_into().expect("not 0"))
}

async fn created(
    auth: &Auth,
    store: &Arc<Store>,
    name: &str,
    label: &str,
) -> Result<NewSecret<SendingCredentialId>, CreateSendingCredentialError> {
    let id = auth.identities.named(name).expect("there");
    let name = SendingIdentityName::parse_typed(name).expect("a name");
    let origin = Origin::Administrator;
    auth.create_sending_credential(store, id, name, label, actor(), origin)
        .await
}

/// A new credential of the identity `name`, with its secret.
async fn create(auth: &Auth, store: &Arc<Store>, name: &str) -> (SendingCredentialId, String) {
    let new = created(auth, store, name, "a server").await;
    let new = new.expect("created");
    (new.id, new.secret().to_string())
}

async fn revoke(
    auth: &Auth,
    store: &Arc<Store>,
    name: &str,
    id: SendingCredentialId,
) -> Result<(), RevokeSendingCredentialError> {
    let identity = auth.identities.named(name).expect("there");
    let name = SendingIdentityName::parse_typed(name).expect("a name");
    let origin = Origin::Administrator;
    auth.revoke_sending_credential(store, identity, name, id, actor(), origin)
        .await
}

async fn submission(site: &Site, auth: &Auth, store: &Store, name: &str, secret: &str) -> bool {
    match site
        .sign_in(auth, store, name, secret, Protocol::Submission)
        .await
    {
        Ok(signed_in) => {
            let id = auth.identities.named(name).expect("there");
            assert_eq!(signed_in.holder, Holder::SendingIdentity(id));
            true
        }
        Err(SignInError::Refused) => false,
        Err(error) => panic!("{error}"),
    }
}

async fn session(site: &Site, auth: &Auth, store: &Store, name: &str, secret: &str) -> Grant {
    let signed_in = site.sign_in(auth, store, name, secret, Protocol::Submission);
    signed_in.await.expect("signed in").grant
}

/// The outcome, the protocol, the peer, its pseudonym and the count of each
/// row of the journal.
type Traced = (String, String, Option<String>, Option<String>, i64);

async fn traced(site: &Site, auth: &Auth, store: &Store) -> Vec<Traced> {
    auth.flush(store).await.expect("handed over");
    site.commit_journal(store).await;
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT outcome, protocol, peer, peer_pseudonym, count
                     FROM auth_sending_sign_ins ORDER BY id",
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
        .expect("read")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_signs_in_to_submission_with_every_turn_taken() {
    let site = Arc::new(Site::new("sending-flood").await);
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, SHOP).await;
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
    for (login, typed) in [
        (SHOP, secret.clone()),
        ("Shop", secret.replace('-', "")),
        ("SHOP", secret.replace('-', " ").to_uppercase()),
    ] {
        assert!(submission(&site, &auth, &store, login, &typed).await);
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

/// The frozen matrix: whatever is wrong costs one hash and is told as a wrong
/// password is. What only the holder of a right secret can meet is recorded.
#[tokio::test]
async fn what_a_credential_does_not_open_is_refused_as_a_wrong_password() {
    let site = Site::new("sending-refusals").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    let (id, secret) = create(&auth, &store, SHOP).await;
    let app_password = auth
        .create_app_password(
            &store,
            super::id(1),
            "a phone",
            Scopes::new(Protocol::ALL).expect("some"),
            actor(),
            Origin::Administrator,
        )
        .await
        .expect("created")
        .secret()
        .to_string();
    let mut refused = 0;
    let mut expected: Vec<(&str, &str)> = Vec::new();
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
    let wrong = AppPasswordSecret::generate().expect("drawn");
    for protocol in Protocol::ALL {
        check("a wrong secret", SHOP, wrong.expose(), protocol).await;
        check("no secret", SHOP, OLD, protocol).await;
        check("another identity", NEWS, &secret, protocol).await;
        check("an account", USER, &secret, protocol).await;
        check("the secret of an account", SHOP, &app_password, protocol).await;
        check("no identity", "nobody", &secret, protocol).await;
        if protocol != Protocol::Submission {
            check("another protocol", SHOP, &secret, protocol).await;
            expected.push(("other_protocol", protocol.name()));
        }
    }
    let applications = &site.applications;
    applications.suspend(SHOP);
    check("suspended", SHOP, &secret, Protocol::Submission).await;
    expected.push(("suspended", "submission"));
    applications.resume(SHOP);
    applications.allow(SHOP, Some(peer(1)));
    check("another source", SHOP, &secret, Protocol::Submission).await;
    expected.push(("other_source", "submission"));

    let told = traced(&site, &auth, &store).await;
    let recorded: Vec<_> = told
        .iter()
        .map(|(outcome, protocol, ..)| (&**outcome, &**protocol))
        .collect();
    assert_eq!(recorded, expected);
    assert!(submission(&site, &auth, &store, SHOP, &secret).await);
    revoke(&auth, &store, SHOP, id).await.expect("revoked");
    check("revoked", SHOP, &secret, Protocol::Submission).await;
    assert_eq!(site.failures.load(Ordering::Relaxed), usize::from(refused));
}

/// What is typed in a login without `@` is no address, whatever an account of
/// that name would be.
#[tokio::test]
async fn an_account_and_an_identity_of_one_number_do_not_touch_each_other() {
    let site = Site::new("sending-one-number").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let (_, secret) = create(&auth, &store, SHOP).await;
    let of_account = async || {
        let signed_in = site.sign_in(&auth, &store, USER, OLD, Protocol::Imap);
        signed_in.await.expect("signed in").grant
    };
    let account = of_account().await;
    let application = session(&site, &auth, &store, SHOP, &secret).await;
    site.roster.set_state(USER, AccountState::Suspended);
    assert!(account.is_ended() && !application.is_ended());
    site.roster.set_state(USER, AccountState::Active);
    let account = of_account().await;
    site.applications.suspend(SHOP);
    assert!(application.is_ended() && !account.is_ended());
    site.applications.resume(SHOP);

    // The identity signs in as often as anybody may, from everywhere.
    let mut limited = false;
    for number in 0..=SIGN_IN_ACCOUNT_SUCCESSES_BURST {
        let [_, _, third, fourth] = number.to_be_bytes();
        let peer = IpAddr::V4(Ipv4Addr::new(198, 18 + third, fourth, 1));
        let outcome = site
            .sign_in_from(&auth, &store, SHOP, &secret, Protocol::Submission, peer)
            .await;
        limited |= matches!(outcome, Err(SignInError::Limited { .. }));
    }
    assert!(limited);
    of_account().await;
    let journal = site.journal(&auth, &store).await;
    assert!(
        journal
            .iter()
            .filter(|row| row.succeeded)
            .all(|row| row.protocol.as_deref() == Some("imap")),
        "a sign-in of the identity is one of the account"
    );
}

#[tokio::test]
async fn a_credential_has_a_label_and_an_identity_so_many_of_them() {
    let site = Site::new("sending-limit").await;
    let (store, auth) = (site.open().await, site.auth());
    let unlabeled = created(&auth, &store, SHOP, " ").await;
    assert!(matches!(
        unlabeled,
        Err(CreateSendingCredentialError::Label(LabelRule::Empty))
    ));
    // A suspended one gets them too, for when it is resumed.
    site.applications.suspend(SHOP);
    let create = || create(&auth, &store, SHOP);
    let (first, second) = tokio::join!(create(), create());
    assert_ne!(first.0, second.0);
    let mut last = first.0.max(second.0);
    for _ in 2..SENDING_CREDENTIALS_PER_IDENTITY_MAX {
        last = create().await.0;
    }
    let before = rows(&store, SENDING_CREDENTIALS).await;
    let refused = created(&auth, &store, SHOP, "a server").await;
    let refused = refused.expect_err("too many");
    assert!(matches!(refused, CreateSendingCredentialError::TooMany));
    let limit = SENDING_CREDENTIALS_PER_IDENTITY_MAX.to_string();
    assert!(refused.to_string().contains(&limit), "{refused}");
    assert_eq!(rows(&store, SENDING_CREDENTIALS).await, before);
    super::sending::create(&auth, &store, NEWS).await;
    site.applications.resume(SHOP);
    assert!(submission(&site, &auth, &store, SHOP, &first.1).await);
    revoke(&auth, &store, SHOP, last).await.expect("revoked");
    assert!(
        create().await.0 > last,
        "the id of a revoked one comes back"
    );
}

#[tokio::test]
async fn a_list_shows_the_last_use_and_the_secret_of_none() {
    let site = Site::new("sending-list").await;
    let (store, auth) = (site.open().await, site.auth());
    let first = created(&auth, &store, SHOP, " the shop ").await;
    let first = first.expect("created");
    let secret = first.secret().to_string();
    assert!(!format!("{first:?}").contains(&secret));
    let (second, unused) = create(&auth, &store, SHOP).await;
    let (_, other) = create(&auth, &store, NEWS).await;
    assert!(submission(&site, &auth, &store, SHOP, &secret).await);
    let at = site.clock.now_unix_ms();
    // A refusal is no use.
    let imap = site.sign_in(&auth, &store, SHOP, &unused, Protocol::Imap);
    imap.await.expect_err("submission alone");
    assert!(submission(&site, &auth, &store, NEWS, &other).await);
    site.commit_journal(&store).await;
    let listed = auth.sending_credentials(&store, identity(1)).await;
    let listed = listed.expect("read");
    let shown: Vec<_> = listed
        .iter()
        .map(|one| (one.id, &*one.label, one.last_use_unix_ms))
        .collect();
    assert_eq!(
        shown,
        [(first.id, "the shop", Some(at)), (second, "a server", None)]
    );
    assert!(listed[0].created_at_unix_ms >= AT);
}

#[tokio::test]
async fn an_entry_of_the_audit_log_has_the_id_and_the_name_and_not_the_label() {
    let site = Site::new("sending-audit").await;
    let (store, auth) = (site.open().await, site.auth());
    let (id, _) = create(&auth, &store, SHOP).await;
    revoke(&auth, &store, SHOP, id).await.expect("revoked");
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
    let named = Some(id.to_string());
    let [create, revoke] =
        ["create", "revoke"].map(|what| format!("sending_identity.credential.{what}"));
    assert_eq!(
        entries,
        [(create, None, named.clone()), (revoke, named, None)]
    );
    let texts: Vec<String> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT concat_ws(' ', action, target, reason, client, old_value, new_value)
                     FROM audit_entries",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    for text in texts {
        assert!(!text.contains("a server"), "{text}");
        assert!(text.contains(SHOP), "{text}");
    }
}

#[tokio::test]
async fn what_is_taken_back_ends_its_sessions_and_no_other() {
    let site = Site::new("sending-ends").await;
    let (store, auth) = (site.open().await, site.auth());
    let (first, secret) = create(&auth, &store, SHOP).await;
    let (_, second) = create(&auth, &store, SHOP).await;
    let (_, other) = create(&auth, &store, NEWS).await;
    let sessions = async || {
        [
            session(&site, &auth, &store, SHOP, &second).await,
            session(&site, &auth, &store, NEWS, &other).await,
        ]
    };
    let ended = |open: &[Grant; 2]| open.each_ref().map(Grant::is_ended);

    let open = sessions().await;
    let revoked = session(&site, &auth, &store, SHOP, &secret).await;
    for (name, id) in [(NEWS, first), (SHOP, credential(99))] {
        let none = revoke(&auth, &store, name, id).await;
        assert!(matches!(none, Err(RevokeSendingCredentialError::NoneSuch)));
    }
    assert!(!revoked.is_ended());
    revoke(&auth, &store, SHOP, first).await.expect("revoked");
    assert!(revoked.is_ended());
    assert_eq!(ended(&open), [false; 2]);
    assert!(!submission(&site, &auth, &store, SHOP, &secret).await);

    site.applications.suspend(SHOP);
    assert_eq!(ended(&open), [true, false]);
    site.applications.resume(SHOP);
    let open = sessions().await;
    site.applications.allow(SHOP, Some(peer(1)));
    assert_eq!(ended(&open), [true, false]);
    let open = sessions().await;
    assert_eq!(ended(&open), [false; 2]);
}

#[tokio::test]
async fn the_credentials_of_a_deleted_identity_go_together() {
    let site = Site::new("sending-delete").await;
    let (store, auth) = (site.open().await, site.auth());
    let (id, secret) = create(&auth, &store, SHOP).await;
    create(&auth, &store, SHOP).await;
    let (_, other) = create(&auth, &store, NEWS).await;
    submit(
        &store,
        [AuthOp::RevokeSendingCredentials(RevokeSendingCredentials {
            identity: identity(1),
        })],
    )
    .await;
    assert_eq!(rows(&store, SENDING_CREDENTIALS).await.len(), 1);
    assert!(!submission(&site, &auth, &store, SHOP, &secret).await);
    assert!(submission(&site, &auth, &store, NEWS, &other).await);
    let gone = revoke(&auth, &store, SHOP, id).await;
    assert!(matches!(gone, Err(RevokeSendingCredentialError::NoneSuch)));
}

/// A sign-in found the credential, and its last look comes after the
/// revocation, which the writer held until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_overtaken_by_a_revocation_is_refused() {
    let site = Site::new("sending-overtaken").await;
    let (store, auth) = (site.open().await, site.auth());
    let (id, secret) = create(&auth, &store, SHOP).await;
    // So that the sign-in has a hash to store, which waits for the writer.
    store.rotate_server_dek().await.expect("rotated");
    store.arm_pause(POINT).expect("armed");
    let revocation = {
        let (auth, store) = (Arc::clone(&auth), Arc::clone(&store));
        tokio::spawn(async move { revoke(&auth, &store, SHOP, id).await })
    };
    until("the revocation is at the writer", || {
        store.wait_paused(POINT, Duration::ZERO).expect("open")
    })
    .await;
    let before = submitted(&auth);
    let sign_in = submission(&site, &auth, &store, SHOP, &secret);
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
    assert_eq!(
        rows(&store, SENDING_CREDENTIALS).await,
        Vec::<String>::new()
    );
}

/// The identity changes between the two looks a sign-in takes, which refuses
/// it, and right after the second, which ends its grant.
#[tokio::test]
async fn an_identity_that_changes_during_a_sign_in_has_no_session() {
    let site = Site::new("sending-looks").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, SHOP).await;
    let applications = Arc::clone(&site.applications);
    let suspend = move || applications.suspend(SHOP);
    let applications = Arc::clone(&site.applications);
    let restrict = move || applications.allow(SHOP, Some(peer(9)));
    let changes: [Arc<dyn Fn() + Send + Sync>; 2] = [Arc::new(suspend), Arc::new(restrict)];
    for change in changes {
        for looks in [0, 1] {
            let change = Arc::clone(&change);
            *site.applications.after_a_look.lock().expect("sound") =
                Some((looks, Box::new(move || change())));
            let outcome = site
                .sign_in(&auth, &store, SHOP, &secret, Protocol::Submission)
                .await;
            match outcome {
                Ok(signed_in) => assert!(looks == 1 && signed_in.grant.is_ended()),
                Err(error) => {
                    assert!(looks == 0 && matches!(error, SignInError::Refused));
                }
            }
            site.applications.resume(SHOP);
            site.applications.allow(SHOP, None);
        }
    }
}

/// The caller of a revocation leaves while the writer has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_leaves_leaves_no_session_open() {
    let site = Site::new("sending-leaving").await;
    let (store, auth) = (site.open().await, site.auth());
    let (id, secret) = create(&auth, &store, SHOP).await;
    let open = session(&site, &auth, &store, SHOP, &secret).await;
    store.arm_pause(POINT).expect("armed");
    let (its_auth, its_store) = (auth.clone(), store.clone());
    let caller = tokio::spawn(async move { revoke(&its_auth, &its_store, SHOP, id).await });
    until("the writer has it", || {
        store.wait_paused(POINT, Duration::ZERO).expect("open")
    })
    .await;
    caller.abort();
    assert!(caller.await.expect_err("left").is_cancelled());
    store.release_pause(POINT).expect("released");
    auth.finish().await;
    assert!(open.is_ended());
    // Nothing holds the store any more.
    close(store).await;
}

/// The [`KeyedLookupCase`] of the credentials, which do not expire.
struct Servers;

impl KeyedLookupCase for Servers {
    const DATABASE: DatabaseName = GLOBAL;
    const LABEL: CredentialLabel = CredentialLabel::SendingCredential;
    const SCOPE: &'static [u8] = &secret::hash_scope(1);
    const FIND_BOUNDED: &'static str =
        "SELECT count(*) FROM auth_sending_credentials WHERE key_generation = ?1 AND hash = ?2";
    const FIND_PERMANENT: &'static str = GammaTokens::FIND_PERMANENT;

    fn record_bounded(&self, generation: KeyGeneration, hash: &[u8], _: i64) -> Batch {
        batch([AuthOp::CreateSendingCredential(CreateSendingCredential {
            id: credential(1),
            identity: identity(1),
            generation: generation.get(),
            hash: hash.try_into().expect("a hash"),
            label: "a server".to_owned(),
            created_at_unix_ms: AT,
        })])
    }

    fn rehash_bounded(&self, _: &[u8], generation: KeyGeneration, hash: &[u8]) -> Batch {
        batch([<Credentials as secret::Kind>::rehash(
            credential(1),
            identity(1),
            generation.get(),
            hash.try_into().expect("a hash"),
        )])
    }

    fn record_permanent(&self, hash: &[u8]) -> Batch {
        Links.record_permanent(hash)
    }
}

#[tokio::test]
async fn the_keyed_hashes_of_credentials_survive_a_rotation() {
    let site = Site::new("sending-keyed-lookups").await;
    let store = site.open().await;
    keyed_lookups_survive_rotation(&store, &Servers, AT)
        .await
        .expect("AD-9 keyed lookups hold");
}

/// So the old generation is free to retire once the last server signed in.
#[tokio::test]
async fn a_sign_in_stores_the_hash_under_the_newest_key_once() {
    let site = Site::new("sending-rotation").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, SHOP).await;
    let old = rows(&store, SENDING_CREDENTIALS).await;
    store.rotate_server_dek().await.expect("rotated");
    let before = submitted(&auth);
    // One that opens nothing renews nothing.
    let imap = site.sign_in(&auth, &store, SHOP, &secret, Protocol::Imap);
    imap.await.expect_err("submission alone");
    assert_eq!(rows(&store, SENDING_CREDENTIALS).await, old);
    for _ in 0..2 {
        assert!(submission(&site, &auth, &store, SHOP, &secret).await);
        assert_ne!(rows(&store, SENDING_CREDENTIALS).await, old);
        assert_eq!(submitted(&auth), before + 1, "it is there already");
    }
}

/// The commit of the journal is due, and a sign-in that waited for it would
/// tell that the secret is right.
#[tokio::test]
async fn a_right_secret_that_is_refused_commits_nothing_itself() {
    let site = Site::new("sending-refused-time").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, SHOP).await;
    site.clock.elapse(JOURNAL_COMMIT_INTERVAL);
    let imap = site.sign_in(&auth, &store, SHOP, &secret, Protocol::Imap);
    imap.await.expect_err("submission alone");
    site.applications.suspend(SHOP);
    assert!(!submission(&site, &auth, &store, SHOP, &secret).await);
    assert_eq!(rows(&store, SENDING_SIGN_INS).await, Vec::<String>::new());
    let refused = traced(&site, &auth, &store).await;
    let refused: Vec<_> = refused.iter().map(|row| (&*row.0, row.4)).collect();
    assert_eq!(refused, [("other_protocol", 1), ("suspended", 1)]);
}

/// Past their bound, those of another network share a row, and a credential
/// that has none is not recorded.
#[tokio::test]
async fn so_many_refusals_wait_for_the_journal() {
    let site = Site::new("sending-refusals-bound").await;
    let (store, auth) = (site.open().await, site.auth());
    let refuse = |id, network: usize| {
        let network = u8::try_from(network).expect("few");
        auth.refusals.count(Trace {
            identity: identity(1),
            credential: credential(id),
            outcome: Outcome::OtherSource,
            protocol: Protocol::Submission,
            peer: Ipv4Addr::new(198, 18, network, 1).into(),
            at_unix_ms: AT,
            count: 1,
        });
    };
    for network in 0..=SENDING_REFUSALS_PER_INTERVAL {
        refuse(1, network);
    }
    refuse(2, 0);
    let refused = traced(&site, &auth, &store).await;
    assert_eq!(refused.len(), SENDING_REFUSALS_PER_INTERVAL);
    let count: i64 = refused.iter().map(|row| row.4).sum();
    assert_eq!(count, SENDING_REFUSALS_PER_INTERVAL as i64 + 1);
    assert_eq!(traced(&site, &auth, &store).await, refused, "written once");
}

/// A client that goes on with a right secret that opens nothing has one row,
/// and takes nothing from the one that signs in.
#[tokio::test]
async fn refusals_of_a_right_secret_are_counted_in_one_row() {
    let site = Site::new("sending-refused-often").await;
    let (store, auth) = (site.open().await, site.auth());
    let (_, secret) = create(&auth, &store, SHOP).await;
    for _ in 0..SIGN_IN_SUCCESSES_BURST + 20 {
        let imap = site.sign_in(&auth, &store, SHOP, &secret, Protocol::Imap);
        imap.await.expect_err("submission alone");
    }
    let refused = traced(&site, &auth, &store).await;
    let counts: Vec<_> = refused.iter().map(|row| row.4).collect();
    assert_eq!(counts, [i64::from(SIGN_IN_SUCCESSES_BURST) + 20]);
    assert!(submission(&site, &auth, &store, SHOP, &secret).await);
}

#[tokio::test]
async fn an_hour_has_a_row_for_each_network_until_the_identity_has_too_many() {
    let site = Site::new("sending-rows").await;
    let (store, auth) = (site.open().await, site.auth());
    let note = async |identity, id, outcome, network: usize, host, at| {
        let peer = Ipv4Addr::new(198, 18, u8::try_from(network).expect("few"), host);
        let trace = Trace {
            identity,
            credential: credential(id),
            outcome,
            protocol: Protocol::Submission,
            peer: peer.into(),
            at_unix_ms: at,
            count: 1,
        };
        let row = rows_of(vec![trace]);
        store.journal(GLOBAL, row).await.expect("handed over");
    };
    let signed_in = Outcome::SignedIn;
    for network in 0..SENDING_SIGN_IN_ROWS_PER_HOUR {
        for host in [1, 1] {
            note(identity(1), 1, signed_in, network, host, AT).await;
        }
    }
    let count = SENDING_SIGN_IN_ROWS_PER_HOUR;
    let told = traced(&site, &auth, &store).await;
    assert_eq!(told.len(), count);
    assert!(told.iter().all(|row| row.4 == 2), "{told:?}");
    // It has no other row, but for what none of them tells.
    note(identity(1), 1, signed_in, count, 1, AT).await;
    let told = traced(&site, &auth, &store).await;
    assert_eq!((told.len(), told[count - 1].4), (count, 3));
    note(identity(1), 2, signed_in, 1, 1, AT).await;
    note(identity(1), 1, Outcome::OtherSource, 1, 1, AT).await;
    assert_eq!(traced(&site, &auth, &store).await.len(), count + 2);
    // Another identity and another hour have theirs.
    note(identity(2), 3, signed_in, 1, 1, AT).await;
    note(identity(1), 1, signed_in, 1, 1, AT + HOUR_MS).await;
    assert_eq!(traced(&site, &auth, &store).await.len(), count + 4);
}

#[tokio::test]
async fn an_address_becomes_a_pseudonym_and_then_goes() {
    let site = Site::new("sending-retention").await;
    let (store, auth) = (site.open().await, site.auth());
    let (id, secret) = create(&auth, &store, SHOP).await;
    assert!(submission(&site, &auth, &store, SHOP, &secret).await);
    let ms = |age: Duration| i64::try_from(age.as_millis()).expect("short");
    let at = site.clock.now_unix_ms();
    let pruned = async |now| {
        auth.prune(&store, now).await.expect("pruned");
        traced(&site, &auth, &store).await
    };
    let pseudonymized = ms(SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER);
    let before = pruned(at + pseudonymized - 1).await;
    assert!(before[0].2.is_some() && before[0].3.is_none());
    let after = pruned(at + pseudonymized).await;
    assert!(after[0].2.is_none() && after[0].3.is_some());
    // The last use is told as long as the row is there.
    let last_use = async || {
        let listed = auth.sending_credentials(&store, identity(1)).await;
        let listed = listed.expect("read");
        assert_eq!(listed[0].id, id);
        listed[0].last_use_unix_ms
    };
    assert_eq!(last_use().await, Some(at));
    assert_eq!(pruned(at + ms(SECURITY_EVENTS_RETENTION)).await, []);
    assert_eq!(last_use().await, None);
    assert_eq!(rows(&store, SENDING_SIGN_INS).await, Vec::<String>::new());
}

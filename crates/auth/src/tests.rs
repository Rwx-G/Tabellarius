//! Tests of the service on a store.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_crypto::{CredentialLabel, KeyGeneration, MAC_TAG_LEN};
use tabellarius_directory::{
    AccountChange, AccountState, CreateAccountStore, Directory, DirectoryFamily,
};
use tabellarius_store::test_families::{
    Gamma, GammaOp, GammaTokens, KeyedLookupCase, RecordRefusal, keyed_lookups_survive_rotation,
    test_master_keys,
};
use tabellarius_store::{
    Batch, DatabaseName, IntentRegistry, JOURNAL_COMMIT_INTERVAL, KeyringFamily, MailboxFamily,
    PausePoint, Registry, SequenceFamily, Store,
};
use tabellarius_tls::{Accepted, Certificates, PolicyText, ServerTls, Serves, TlsProof, verifier};
use tabellarius_types::actor::{Actor, Origin, Principal as ActingPrincipal};
use tabellarius_types::address::Address;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ACTIVATION_LINK_ISSUED_AHEAD_MAX, ACTIVATION_LINK_LIFETIME, CONCURRENT_PASSWORD_HASHES,
    PASSWORD_HASH_MEMORY_BYTES, PASSWORD_HASHES_WAITING_MAX,
    SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER, SECURITY_EVENTS_RETENTION, SIGN_IN_BURST_MAX,
    SIGN_IN_EVENTS_PER_PRUNE, SIGN_IN_FAILURE_ROWS_PER_HOUR, SIGN_IN_FAILURE_ROWS_PER_INTERVAL,
    SIGN_IN_INTERVAL_MIN, SIGN_IN_ROW_BYTES,
};
use tabellarius_types::peer::Peer;
use tabellarius_types::{Clock, ManualClock};

use crate::hashing::hash_with;
use crate::*;

#[path = "../../smtp/tests/support/certificate.rs"]
mod certificate;

mod app_passwords;
mod limits;
mod sending;

const GLOBAL: DatabaseName = DatabaseName::Global;
const AT: i64 = 1_796_515_200_000;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const HOUR_MS: i64 = 60 * 60 * 1_000;
const MAIL_HOST: &str = "mail.example.org";
const USER: &str = "user01@example.org";
const ADMINISTRATOR: &str = "admin@example.org";
const OLD: &str = "the old password of an account";
const NEW: &str = "the new password of an account";

/// The accounts of a test, by address.
#[derive(Default)]
struct Roster {
    accounts: Mutex<BTreeMap<String, Principal>>,
    on_stop: Mutex<Vec<OnStop>>,
    /// Runs once an account was looked up by its id, before the answer: what
    /// comes after the last look of a sign-in.
    after_the_next_look: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Roster {
    fn set_state(&self, address: &str, state: AccountState) {
        let mut roster = self.accounts.lock().expect("sound");
        let changed = roster.get_mut(address).expect("there");
        let before = std::mem::replace(&mut changed.state, state);
        let account = changed.account;
        drop(roster);
        if before == AccountState::Active && state != AccountState::Active {
            for told in self.on_stop.lock().expect("sound").iter() {
                told(account);
            }
        }
    }

    fn rename(&self, from: &str, to: &str) {
        let mut roster = self.accounts.lock().expect("sound");
        let principal = roster.remove(from).expect("there");
        roster.insert(to.to_owned(), principal);
    }
}

impl Accounts for Roster {
    fn at(&self, address: &Address) -> Option<Principal> {
        let roster = self.accounts.lock().expect("sound");
        roster.get(&address.to_string()).copied()
    }

    fn of(&self, id: AccountId) -> Option<Principal> {
        let roster = self.accounts.lock().expect("sound");
        let found = roster.values().find(|found| found.account == id).copied();
        drop(roster);
        let after = self.after_the_next_look.lock().expect("sound").take();
        if let Some(after) = after {
            after();
        }
        found
    }

    fn on_stop(&self, told: OnStop) {
        self.on_stop.lock().expect("sound").push(told);
    }

    fn address_of(&self, id: AccountId) -> Option<Address> {
        let roster = self.accounts.lock().expect("sound");
        let (address, _) = roster.iter().find(|(_, found)| found.account == id)?;
        Some(Address::parse_typed(address).expect("an address"))
    }
}

/// The list made of the invented passwords of the fixture.
pub(crate) fn breached() -> BreachedPasswords<'static> {
    let list = include_bytes!("../../../tests/fixtures/password-list/list.bin");
    BreachedPasswords::from_bytes(list).expect("a list")
}

/// Who signs in at [`USER`].
fn the_user() -> Holder {
    Holder::Account {
        account: id(1),
        principal: PrincipalType::User,
    }
}

fn id(number: u64) -> AccountId {
    AccountId::from_allocated(number.try_into().expect("not 0"))
}

pub(crate) struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    roster: Arc<Roster>,
    applications: Arc<sending::Applications>,
    failures: Arc<AtomicUsize>,
    /// What limited the sign-ins that were, one after the other.
    limited: Arc<Mutex<Vec<LimitedBy>>>,
    limits: Arc<Mutex<Limits>>,
    proof: TlsProof,
}

/// Limits that only the tests of the limits meet.
fn hardly_any() -> Limits {
    let hardly = Rate {
        burst: SIGN_IN_BURST_MAX,
        interval: SIGN_IN_INTERVAL_MIN,
    };
    Limits {
        source: hardly,
        account: hardly,
        ..Limits::default()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    /// A User and an Administrator, neither with a password.
    pub(crate) async fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("tabellarius-auth-{}-{name}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).expect("created");
        let roster = Roster::default();
        for (number, address, principal) in [
            (1, USER, PrincipalType::User),
            (2, ADMINISTRATOR, PrincipalType::Administrator),
        ] {
            let principal = Principal {
                account: id(number),
                principal,
                state: AccountState::Active,
            };
            let mut accounts = roster.accounts.lock().expect("sound");
            accounts.insert(address.to_owned(), principal);
        }
        Self {
            root,
            clock: Arc::new(ManualClock::new(AT)),
            roster: Arc::new(roster),
            applications: Arc::default(),
            failures: Arc::default(),
            limited: Arc::default(),
            limits: Arc::new(Mutex::new(hardly_any())),
            proof: over_tls().await,
        }
    }

    pub(crate) async fn open(&self) -> Arc<Store> {
        self.open_with(true).await
    }

    /// The store of a build that has no credentials, which cannot tell
    /// anything of one.
    async fn open_without_credentials(&self) -> Arc<Store> {
        self.open_with(false).await
    }

    async fn open_with(&self, credentials: bool) -> Arc<Store> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .family::<Gamma>();
        let registry = if credentials {
            registry.family::<AuthFamily>()
        } else {
            registry
        };
        let registry = registry.build().expect("registry");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .build()
            .expect("handlers");
        let store = Store::open_with_intents(
            self.root.join("data"),
            test_master_keys(&self.root.join("credentials")).expect("KEK"),
            Arc::new(registry),
            Arc::new(intents),
            self.clock.clone(),
        );
        Arc::new(store.await.expect("opened"))
    }

    fn auth(&self) -> Arc<Auth> {
        self.auth_of(self.roster.clone())
    }

    fn auth_of(&self, accounts: Arc<dyn Accounts>) -> Arc<Auth> {
        let (failures, limited) = (Arc::clone(&self.failures), Arc::clone(&self.limited));
        let limits = Arc::clone(&self.limits);
        let auth = Auth::new(
            accounts,
            self.applications.clone(),
            breached(),
            self.clock.clone(),
            move || *limits.lock().expect("sound"),
            move |_, by| {
                failures.fetch_add(1, Ordering::Relaxed);
                limited.lock().expect("sound").extend(by);
            },
        );
        Arc::new(auth.expect("a key"))
    }

    async fn sign_in(
        &self,
        auth: &Auth,
        store: &Store,
        login: &str,
        password: &str,
        protocol: Protocol,
    ) -> Result<Authenticated, SignInError> {
        self.sign_in_from(auth, store, login, password, protocol, peer(1))
            .await
    }

    async fn sign_in_from(
        &self,
        auth: &Auth,
        store: &Store,
        login: &str,
        password: &str,
        protocol: Protocol,
        peer: IpAddr,
    ) -> Result<Authenticated, SignInError> {
        let password = Password::new(password.to_owned());
        let credential = Credential { login, password };
        auth.authenticate(
            store,
            credential,
            protocol,
            &Peer::direct(peer),
            &self.proof,
        )
        .await
    }

    async fn imap(&self, auth: &Auth, store: &Store, password: &str) -> bool {
        match self
            .sign_in(auth, store, USER, password, Protocol::Imap)
            .await
        {
            Ok(signed_in) => {
                assert_eq!(signed_in.holder, the_user());
                true
            }
            Err(SignInError::Refused) => false,
            Err(error) => panic!("{error}"),
        }
    }

    /// What the journal holds, once everything counted is written.
    async fn journal(&self, auth: &Auth, store: &Store) -> Vec<SignIn> {
        auth.flush(store).await.expect("handed over");
        self.commit_journal(store).await;
        store
            .read(GLOBAL, |connection| {
                connection
                    .prepare(
                        "SELECT succeeded, account, protocol, peer, peer_pseudonym, count
                         FROM auth_sign_ins ORDER BY id",
                    )?
                    .query_map([], |row| {
                        Ok(SignIn {
                            succeeded: row.get(0)?,
                            account: row.get(1)?,
                            protocol: row.get(2)?,
                            peer: row.get(3)?,
                            pseudonym: row.get(4)?,
                            count: row.get(5)?,
                        })
                    })?
                    .collect()
            })
            .await
            .expect("read")
    }

    async fn commit_journal(&self, store: &Store) {
        self.clock.elapse(JOURNAL_COMMIT_INTERVAL);
        store.commit_due_journals().await.expect("committed");
        let failures = store.journal_failures(GLOBAL).expect("open");
        assert_eq!(failures, Default::default());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SignIn {
    succeeded: bool,
    account: Option<i64>,
    protocol: Option<String>,
    peer: Option<String>,
    pseudonym: Option<String>,
    count: i64,
}

/// The proof of a connection whose handshake was made.
async fn over_tls() -> TlsProof {
    let name = DomainName::parse_typed(MAIL_HOST).expect("a name");
    let (issued, _) = certificate::issue(&name);
    let certificates = Arc::new(Certificates::default());
    certificates.replace([(name, issued)]);
    let server = ServerTls::new(
        Arc::new(PolicyText::default),
        Arc::new(ManualClock::new(AT)),
        certificates,
    );
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (accepted, connected) = tokio::join!(
        server.accept(far, Serves::Https),
        verifier::connect_to_go_on_with_handshakes(MAIL_HOST, near)
    );
    connected.expect("connected");
    let Ok(Accepted::Stream(stream)) = accepted else {
        panic!("no connection")
    };
    TlsProof::of(&stream).expect("the handshake is over")
}

/// An address of a documentation range (RFC 5737).
fn peer(number: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, number))
}

fn actor() -> Actor {
    Actor::new(ActingPrincipal::LocalPeer { uid: 1000 })
}

fn batch(ops: impl IntoIterator<Item = AuthOp>) -> Batch {
    let mut batch = Batch::new(actor(), Origin::Administrator, AT);
    for op in ops {
        batch.push::<AuthFamily>(op);
    }
    batch
}

async fn submit(store: &Store, ops: impl IntoIterator<Item = AuthOp>) {
    store.submit(GLOBAL, batch(ops)).await.expect("committed");
}

/// The text of a new link of `account`.
async fn issue(auth: &Auth, store: &Arc<Store>, account: AccountId) -> String {
    let link = auth
        .issue_link(
            store,
            account,
            CurrentPassword::Kept,
            actor(),
            Origin::Administrator,
        )
        .await
        .expect("issued");
    typed(&link)
}

/// A link that takes the password of `account` away at once.
async fn issue_and_revoke(auth: &Auth, store: &Arc<Store>, account: AccountId) -> String {
    let revoked = CurrentPassword::Revoked;
    let link = auth
        .issue_link(store, account, revoked, actor(), Origin::Administrator)
        .await
        .expect("issued");
    typed(&link)
}

fn typed(link: &ActivationLink) -> String {
    let host = DomainName::parse_typed(MAIL_HOST).expect("a name");
    link.url(&host).as_str().to_owned()
}

async fn activate(
    auth: &Auth,
    store: &Arc<Store>,
    link: &str,
    password: &str,
    surface: PrincipalType,
) -> Result<AccountId, ActivationError> {
    let password = Password::new(password.to_owned());
    auth.activate(store, link, &password, surface, actor(), Origin::User)
        .await
}

/// Gives `account` the password whose hash is `hash`.
async fn set_hash(store: &Store, account: AccountId, hash: &str) {
    let (principal, generation) = (PrincipalType::User, 1);
    let tag = [0x77; MAC_TAG_LEN];
    submit(
        store,
        [
            AuthOp::IssueActivationLink(IssueActivationLink {
                account,
                principal,
                generation,
                hash: tag,
                issued_at_unix_ms: AT,
                expires_at_unix_ms: i64::MAX,
            }),
            AuthOp::RedeemActivationLink(RedeemActivationLink {
                account,
                principal,
                generation,
                hash: tag,
                password: hash.to_owned(),
            }),
        ],
    )
    .await;
}

async fn set_password(auth: &Auth, store: &Arc<Store>, account: AccountId, password: &str) {
    let surface = auth.accounts.of(account).expect("there").principal;
    let link = issue(auth, store, account).await;
    activate(auth, store, &link, password, surface)
        .await
        .expect("set");
}

fn second_factor(account: AccountId, kind: SecondFactorKind, generation: Option<u32>) -> AuthOp {
    AuthOp::StoreSecondFactor(StoreSecondFactor {
        account,
        kind,
        slot: 0,
        generation,
        secret: vec![0x5a; 20],
    })
}

async fn stored_hash(store: &Store, account: AccountId) -> Option<String> {
    let stored = stored_credentials(store, number(account));
    stored.await.expect("read").0
}

/// Every row of `table`, as text.
async fn rows(store: &Store, table: &'static str) -> Vec<String> {
    store
        .read(GLOBAL, move |connection| {
            let mut select = connection.prepare(&format!("SELECT * FROM {table}"))?;
            let columns = select.column_count();
            select
                .query_map([], |row| {
                    (0..columns)
                        .map(|column| Ok(format!("{:?}", row.get_ref(column)?)))
                        .collect()
                })?
                .collect()
        })
        .await
        .expect("read")
}

async fn until(what: &str, mut met: impl FnMut() -> bool) {
    for _ in 0..2_000 {
        if met() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never: {what}");
}

#[tokio::test]
async fn a_password_signs_in_in_either_form_of_its_accents() {
    let site = Site::new("sign-in").await;
    let (store, auth) = (site.open().await, site.auth());
    let composed = "un long texte \u{e0} retenir";
    set_password(&auth, &store, id(1), composed).await;
    let stored = stored_hash(&store, id(1)).await.expect("set");
    assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    for form in [composed, "un long texte a\u{300} retenir"] {
        assert!(site.imap(&auth, &store, form).await, "{form}");
    }
    assert!(!site.imap(&auth, &store, "un long texte a retenir").await);
    // A domain is typed in any case.
    let shouted = "user01@EXAMPLE.org";
    let signed_in = site.sign_in(&auth, &store, shouted, composed, Protocol::Imap);
    assert_eq!(signed_in.await.expect("signed in").holder, the_user());
}

#[tokio::test]
async fn each_refusal_is_the_same_and_costs_one_hash() {
    let site = Site::new("refusals").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    set_password(&auth, &store, id(2), OLD).await;
    let long = "x".repeat(10_000);
    let mut refused = 0;
    let mut check = async |what: &str, login: &str, password: &str, protocol| {
        let before = probe.run();
        // The same password from the same network would be remembered.
        let peer = IpAddr::V4(Ipv4Addr::new(198, 18, refused, 1));
        let outcome = site
            .sign_in_from(&auth, &store, login, password, protocol, peer)
            .await;
        assert!(
            matches!(outcome, Err(SignInError::Refused)),
            "{what}: {outcome:?}"
        );
        assert_eq!(probe.run() - before, 1, "{what}");
        refused += 1;
    };
    check("no password", USER, OLD, Protocol::Imap).await;
    let link = issue(&auth, &store, id(1)).await;
    check("a pending link", USER, OLD, Protocol::Imap).await;
    activate(&auth, &store, &link, OLD, PrincipalType::User)
        .await
        .expect("set");
    check("unknown", "nobody@example.org", OLD, Protocol::Imap).await;
    check("no address", "user01", OLD, Protocol::Imap).await;
    check("empty", "", "", Protocol::Imap).await;
    check("another password", USER, NEW, Protocol::Imap).await;
    check("too long", USER, &long, Protocol::Imap).await;
    for login in [USER, ADMINISTRATOR] {
        for protocol in Protocol::ALL {
            if (login, protocol) != (USER, Protocol::Imap) {
                check(protocol.name(), login, OLD, protocol).await;
            }
        }
    }
    for state in [AccountState::Suspended, AccountState::Closed] {
        site.roster.set_state(USER, state);
        check("a state", USER, OLD, Protocol::Imap).await;
    }
    site.roster.set_state(USER, AccountState::Active);
    let before = probe.run();
    assert!(site.imap(&auth, &store, OLD).await, "nothing else is wrong");
    assert_eq!(probe.run() - before, 1, "as much as a refusal");
    submit(&store, [second_factor(id(1), SecondFactorKind::Totp, None)]).await;
    check("a second factor", USER, OLD, Protocol::Imap).await;
    issue_and_revoke(&auth, &store, id(1)).await;
    check("a revoked password", USER, OLD, Protocol::Imap).await;
    // A hash nobody can read counts as none.
    set_hash(&store, id(1), "$argon2id$broken").await;
    check("a broken hash", USER, OLD, Protocol::Imap).await;
    // Nor does one that would take more memory than a hash may.
    let budget = u32::try_from(PASSWORD_HASH_MEMORY_BYTES / 1024).expect("small");
    set_hash(&store, id(1), &hash_with(OLD, budget + 1, 1)).await;
    check("a greedy hash", USER, OLD, Protocol::Imap).await;
    assert_eq!(site.failures.load(Ordering::Relaxed), usize::from(refused));
}

#[tokio::test]
async fn a_weak_hash_is_replaced_by_the_sign_in_it_lets_in_and_by_no_other() {
    let site = Site::new("rehash").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    let weak = hash_with(OLD, 1024, 1);
    set_hash(&store, id(1), &weak).await;
    for (password, protocol) in [(NEW, Protocol::Imap), (OLD, Protocol::Submission)] {
        let before = probe.run();
        site.sign_in(&auth, &store, USER, password, protocol)
            .await
            .expect_err("refused");
        assert_eq!(probe.run() - before, 1);
        assert_eq!(stored_hash(&store, id(1)).await.as_ref(), Some(&weak));
    }
    assert!(site.imap(&auth, &store, OLD).await);
    let replaced = stored_hash(&store, id(1)).await.expect("there");
    assert!(replaced.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    let before = probe.run();
    assert!(site.imap(&auth, &store, OLD).await);
    assert_eq!(probe.run() - before, 1, "a hash of today stays");
    assert_eq!(stored_hash(&store, id(1)).await, Some(replaced));
}

#[tokio::test]
async fn a_sign_in_succeeds_when_its_new_hash_cannot_be_stored() {
    let site = Site::new("rehash-not-stored").await;
    let (store, auth) = (site.open().await, site.auth());
    set_hash(&store, id(1), &hash_with(OLD, 1024, 1)).await;
    store.stop_writer(GLOBAL, "a test").expect("stopped");
    assert!(site.imap(&auth, &store, OLD).await);
}

fn submitted(auth: &Auth) -> usize {
    auth.submitted.load(Ordering::Relaxed)
}

/// The writer holds the redemption while the sign-in verifies the old
/// password and asks for its hash to be replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rehash_never_undoes_a_reset_nor_signs_in_after_it() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("rehash-against-reset").await;
    let (store, auth) = (site.open().await, site.auth());
    set_hash(&store, id(1), &hash_with(OLD, 1024, 1)).await;
    let link = issue(&auth, &store, id(1)).await;
    store.arm_pause(POINT).expect("armed");
    let reset = {
        let (auth, store) = (Arc::clone(&auth), Arc::clone(&store));
        tokio::spawn(async move { activate(&auth, &store, &link, NEW, PrincipalType::User).await })
    };
    until("the redemption is at the writer", || {
        store.wait_paused(POINT, Duration::ZERO).expect("open")
    })
    .await;
    let before = submitted(&auth);
    let sign_in = site.imap(&auth, &store, OLD);
    let release = async {
        until("the new hash is handed over", || {
            submitted(&auth) == before + 1
        })
        .await;
        store.release_pause(POINT).expect("released");
    };
    let (signed_in, ()) = tokio::join!(sign_in, release);
    assert!(!signed_in, "the password was replaced before the answer");
    reset.await.expect("ran").expect("set");
    assert!(site.imap(&auth, &store, NEW).await);
    assert!(!site.imap(&auth, &store, OLD).await);
}

/// The same with a password that is revoked, which nothing brings back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rehash_never_undoes_a_revocation_nor_signs_in_after_it() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("rehash-against-revocation").await;
    let (store, auth) = (site.open().await, site.auth());
    set_hash(&store, id(1), &hash_with(OLD, 1024, 1)).await;
    store.arm_pause(POINT).expect("armed");
    let revocation = {
        let (auth, store) = (Arc::clone(&auth), Arc::clone(&store));
        tokio::spawn(async move { issue_and_revoke(&auth, &store, id(1)).await })
    };
    until("the revocation is at the writer", || {
        store.wait_paused(POINT, Duration::ZERO).expect("open")
    })
    .await;
    let before = submitted(&auth);
    let sign_in = site.imap(&auth, &store, OLD);
    let release = async {
        until("the new hash is handed over", || {
            submitted(&auth) == before + 1
        })
        .await;
        store.release_pause(POINT).expect("released");
    };
    let (signed_in, ()) = tokio::join!(sign_in, release);
    assert!(!signed_in, "the password was revoked before the answer");
    revocation.await.expect("ran");
    assert_eq!(stored_hash(&store, id(1)).await, None);
    assert!(!site.imap(&auth, &store, OLD).await);
}

/// Somebody else has the password: from the suspension on it never works
/// again, and the holder sets another.
#[tokio::test]
async fn a_suspended_account_has_its_password_revoked_before_it_is_resumed() {
    let site = Site::new("revoked-while-suspended").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    submit(&store, [second_factor(id(1), SecondFactorKind::Totp, None)]).await;
    let factors = rows(&store, ops::SECOND_FACTORS).await;
    site.roster.set_state(USER, AccountState::Suspended);
    let earlier = issue(&auth, &store, id(1)).await;
    assert!(stored_hash(&store, id(1)).await.is_some(), "it is kept");
    let link = issue_and_revoke(&auth, &store, id(1)).await;
    assert_eq!(stored_hash(&store, id(1)).await, None);
    assert_eq!(rows(&store, ops::SECOND_FACTORS).await, factors);
    let early = activate(&auth, &store, &link, NEW, PrincipalType::User).await;
    assert!(matches!(early, Err(ActivationError::LinkRefused)));

    site.roster.set_state(USER, AccountState::Active);
    assert!(!site.imap(&auth, &store, OLD).await);
    let replaced = activate(&auth, &store, &earlier, OLD, PrincipalType::User).await;
    assert!(matches!(replaced, Err(ActivationError::LinkRefused)));
    activate(&auth, &store, &link, NEW, PrincipalType::User)
        .await
        .expect("set");
    assert!(stored_hash(&store, id(1)).await.is_some());
    assert_eq!(rows(&store, ops::SECOND_FACTORS).await, factors);
}

/// What changes while the password is verified counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_is_judged_by_what_is_stored_at_its_end() {
    let site = Arc::new(Site::new("changed-meanwhile").await);
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    let [old, new] = [OLD, NEW].map(|password| hash_with(password, 19 * 1024, 2));
    set_hash(&store, id(1), &old).await;
    let during = async |change: Batch| {
        let before = probe.run();
        probe.hold();
        let signing_in = {
            let (site, store, auth) = (site.clone(), store.clone(), auth.clone());
            tokio::spawn(async move { site.imap(&auth, &store, OLD).await })
        };
        until("it hashes", || probe.running() == 1).await;
        store.submit(GLOBAL, change).await.expect("committed");
        probe.release();
        (signing_in.await.expect("ran"), probe.run() - before)
    };
    let replace = |from: &String, to: &String| {
        batch([AuthOp::ReplacePasswordHash(ReplacePasswordHash {
            account: id(1),
            verified: Some(from.clone()),
            password: to.clone(),
        })])
    };
    // Another hash of the same password, as a sign-in beside it stores.
    let same = hash_with(OLD, 19 * 1024, 3);
    assert_eq!(during(replace(&old, &same)).await, (true, 2));
    assert_eq!(during(replace(&same, &new)).await, (false, 2));
    set_hash(&store, id(1), &old).await;
    let revoke = AuthOp::RevokePassword(RevokePassword { account: id(1) });
    assert_eq!(during(batch([revoke])).await, (false, 2));
    set_hash(&store, id(1), &old).await;
    let factor = second_factor(id(1), SecondFactorKind::Totp, None);
    assert_eq!(during(batch([factor])).await, (false, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_ins_that_renew_one_hash_together_all_succeed() {
    let site = Site::new("rehash-together").await;
    let (store, auth) = (site.open().await, site.auth());
    set_hash(&store, id(1), &hash_with(OLD, 1024, 1)).await;
    let sign_in = || site.imap(&auth, &store, OLD);
    let signed_in = tokio::join!(sign_in(), sign_in(), sign_in());
    assert_eq!(signed_in, (true, true, true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_redemptions_of_one_link_one_wins() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("two-redemptions").await;
    let (store, auth) = (site.open().await, site.auth());
    let link = issue(&auth, &store, id(1)).await;
    store.arm_pause(POINT).expect("armed");
    let release = async {
        // Nothing is committed yet, so both found the link and what refuses
        // one of them is `prepare`.
        until("both are handed to the writer", || submitted(&auth) == 2).await;
        until("the writer holds one", || {
            store.wait_paused(POINT, Duration::ZERO).expect("open")
        })
        .await;
        store.release_pause(POINT).expect("released");
    };
    let (first, second, ()) = tokio::join!(
        activate(&auth, &store, &link, OLD, PrincipalType::User),
        activate(&auth, &store, &link, NEW, PrincipalType::User),
        release
    );
    let (winner, lost) = match (first, second) {
        (Ok(_), Err(lost)) => (OLD, lost),
        (Err(lost), Ok(_)) => (NEW, lost),
        both => panic!("{both:?}"),
    };
    assert!(matches!(lost, ActivationError::LinkRefused), "{lost:?}");
    for password in [OLD, NEW] {
        let signs_in = site.imap(&auth, &store, password).await;
        assert_eq!(signs_in, password == winner);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_runs_no_more_hashes_than_allowed_and_the_store_goes_on() {
    let site = Arc::new(Site::new("flood").await);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let probe = Arc::clone(&auth.hashing.probe);
    let before = probe.run();
    probe.hold();
    let admitted = CONCURRENT_PASSWORD_HASHES + PASSWORD_HASHES_WAITING_MAX;
    let waiting: Vec<_> = (0..admitted)
        .map(|_| {
            let (site, store, auth) = (site.clone(), store.clone(), auth.clone());
            tokio::spawn(async move { site.imap(&auth, &store, OLD).await })
        })
        .collect();
    until("every place is taken", || {
        probe.running() == CONCURRENT_PASSWORD_HASHES && auth.hashing.free_places() == 0
    })
    .await;
    // One more is refused while the others wait, though its password is right.
    assert!(!site.imap(&auth, &store, OLD).await);
    let link = issue(&auth, &store, id(1)).await;
    let busy = activate(&auth, &store, &link, NEW, PrincipalType::User).await;
    assert!(matches!(busy, Err(ActivationError::Busy)), "{busy:?}");
    // A password nobody can choose is told so all the same.
    let short = activate(&auth, &store, &link, "short", PrincipalType::User).await;
    assert!(
        matches!(short, Err(ActivationError::Password(_))),
        "{short:?}"
    );
    assert_eq!(probe.run() - before, CONCURRENT_PASSWORD_HASHES);
    probe.release();
    for waited in waiting {
        assert!(waited.await.expect("ran"), "who waits gets an answer");
    }
    assert_eq!(probe.most_at_once(), CONCURRENT_PASSWORD_HASHES);
    assert_eq!(probe.run() - before, admitted);
    let memory = auth.hashing.memory_bytes() as u64;
    let of_the_budget = CONCURRENT_PASSWORD_HASHES as u64 * PASSWORD_HASH_MEMORY_BYTES;
    assert!((1..=of_the_budget).contains(&memory), "{memory} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_leaves_does_not_free_the_place_of_a_hash_that_runs_and_is_counted() {
    let site = Arc::new(Site::new("leaving").await);
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let probe = Arc::clone(&auth.hashing.probe);
    let before = probe.run();
    probe.hold();
    let start = || {
        let (site, store, auth) = (site.clone(), store.clone(), auth.clone());
        tokio::spawn(async move { site.imap(&auth, &store, OLD).await })
    };
    let leaving: Vec<_> = (0..CONCURRENT_PASSWORD_HASHES).map(|_| start()).collect();
    until("they hash", || {
        probe.running() == CONCURRENT_PASSWORD_HASHES
    })
    .await;
    for caller in leaving {
        caller.abort();
        assert!(caller.await.expect_err("left").is_cancelled());
    }
    assert_eq!(
        site.failures.load(Ordering::Relaxed),
        CONCURRENT_PASSWORD_HASHES
    );
    let next = start();
    until("the next one waits", || {
        auth.hashing.free_places() + 1 == PASSWORD_HASHES_WAITING_MAX
    })
    .await;
    assert_eq!(probe.run() - before, CONCURRENT_PASSWORD_HASHES);
    probe.release();
    assert!(next.await.expect("ran"));
    let journal = site.journal(&auth, &store).await;
    let failed = journal.iter().find(|row| !row.succeeded).expect("a row");
    assert_eq!(failed.account, Some(1));
    assert_eq!(failed.count, CONCURRENT_PASSWORD_HASHES as i64);
    assert_eq!(probe.most_at_once(), CONCURRENT_PASSWORD_HASHES);
}

#[tokio::test]
async fn a_link_works_once_for_its_type_and_its_time() {
    let site = Site::new("links").await;
    let (store, auth) = (site.open().await, site.auth());
    let user = PrincipalType::User;
    let mut reasons = BTreeSet::new();
    let mut check = async |what: &str, link: &str, surface| {
        let before = auth.hashing.probe.run();
        let refused = activate(&auth, &store, link, NEW, surface)
            .await
            .expect_err(what);
        assert!(
            matches!(refused, ActivationError::LinkRefused),
            "{what}: {refused:?}"
        );
        assert_eq!(auth.hashing.probe.run() - before, 1, "{what}");
        reasons.insert(refused.to_string());
    };
    let first = issue(&auth, &store, id(1)).await;
    assert!(first.starts_with("https://mail.example.org/activate#"));
    for garbage in ["", "#", "https://mail.example.org/activate#", "a link"] {
        check("garbage", garbage, user).await;
    }
    check("another type", &first, PrincipalType::Administrator).await;
    let second = issue(&auth, &store, id(1)).await;
    check("replaced", &first, user).await;
    for state in [AccountState::Suspended, AccountState::Closed] {
        site.roster.set_state(USER, state);
        check("a state", &second, user).await;
    }
    site.roster.set_state(USER, AccountState::Active);

    // A password nobody can choose says why, and leaves the link.
    for (password, rule) in [
        ("short", PasswordRule::TooShort),
        (&*"x".repeat(1_000), PasswordRule::TooLong),
    ] {
        match activate(&auth, &store, &second, password, user).await {
            Err(ActivationError::Password(told)) => assert_eq!(told.rules(), [rule]),
            other => panic!("{other:?}"),
        }
    }
    let token = second.rsplit_once('#').expect("a token").1;
    let account = activate(&auth, &store, &format!(" {token}\n"), OLD, user).await;
    assert_eq!(account.expect("the token alone will do"), id(1));
    check("used", &second, user).await;
    assert!(site.imap(&auth, &store, OLD).await);

    // Its time, to the millisecond.
    let lifetime = i64::try_from(ACTIVATION_LINK_LIFETIME.as_millis()).expect("short");
    let third = issue(&auth, &store, id(1)).await;
    let expiry = auth.pending_link(&store, id(1)).await.expect("read");
    assert_eq!(expiry, Some(site.clock.now_unix_ms() + lifetime));
    site.clock.advance(lifetime);
    check("expired", &third, user).await;
    assert_eq!(auth.pending_link(&store, id(1)).await.expect("read"), None);
    let fourth = issue(&auth, &store, id(1)).await;
    site.clock.advance(lifetime - 1);
    activate(&auth, &store, &fourth, NEW, user)
        .await
        .expect("a millisecond is left");
    assert_eq!(reasons.len(), 1, "{reasons:?}");
}

#[tokio::test]
async fn a_password_is_refused_for_every_reason_at_once_whoever_chooses_it() {
    use PasswordRule::{AccountWord, Breached, TooLong, TooShort};

    let site = Site::new("rules").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    let submitted = || auth.submitted.load(Ordering::Relaxed);
    for (account, address, surface) in [
        (id(1), USER, PrincipalType::User),
        (id(2), ADMINISTRATOR, PrincipalType::Administrator),
    ] {
        let link = issue(&auth, &store, account).await;
        let state = async || {
            let mut state = rows(&store, "auth_activation_links").await;
            state.extend(rows(&store, "auth_passwords").await);
            state.extend(rows(&store, "audit_entries").await);
            (state, probe.run(), submitted())
        };
        let before = state().await;
        let name = address.split('@').next().expect("a name");
        let named = format!("the words of {} here", name.to_uppercase());
        let long = format!("{address} ").repeat(10);
        for (password, rules) in [
            ("copper kettles sing at dawn", &[Breached][..]),
            ("Copper Kettles Sing At Dawn", &[Breached]),
            // As a keyboard that composes no accents types it.
            ("e\u{301}te\u{301} a\u{300} la plage bleue", &[Breached]),
            ("short-one", &[TooShort, Breached]),
            (address, &[AccountWord]),
            (&named, &[AccountWord]),
            ("all of EXAMPLE.org is mine", &[AccountWord]),
            ("ask Tabellarius for it", &[AccountWord]),
            ("Tabellarius", &[TooShort, AccountWord]),
            (&long, &[TooLong, AccountWord]),
        ] {
            let refused = activate(&auth, &store, &link, password, surface).await;
            let error = refused.expect_err(password);
            let told = format!("{error} {error:?}");
            assert!(
                !told.contains(password) || password == "Tabellarius",
                "{told}"
            );
            match error {
                ActivationError::Password(broken) => {
                    assert_eq!(broken.rules(), rules, "{password}");
                }
                other => panic!("{password}: {other:?}"),
            }
        }
        assert_eq!(state().await, before, "nothing is hashed nor written");

        // One character away from a listed one, with the same link.
        let neighbour = "copper kettles sing at dusk";
        let set = activate(&auth, &store, &link, neighbour, surface).await;
        assert_eq!(set.expect("allowed"), account);
        assert_eq!(probe.run() - before.1, 1);
    }
}

/// Who has no link that works learns no word of an account.
#[tokio::test]
async fn a_link_that_does_not_work_tells_nothing_of_the_account() {
    let site = Site::new("rules-link").await;
    let (store, auth) = (site.open().await, site.auth());
    let user = PrincipalType::User;
    let used = issue(&auth, &store, id(1)).await;
    activate(&auth, &store, &used, NEW, user)
        .await
        .expect("set");
    let suspended = issue(&auth, &store, id(1)).await;
    site.roster.set_state(USER, AccountState::Suspended);
    for link in ["a link", &used, &suspended] {
        let before = auth.hashing.probe.run();
        let worded = activate(&auth, &store, link, "the words of user01 here", user).await;
        assert!(
            matches!(worded, Err(ActivationError::LinkRefused)),
            "{worded:?}"
        );
        assert_eq!(auth.hashing.probe.run() - before, 1, "as for any other");
        let listed = activate(&auth, &store, link, "copper kettles sing at dawn", user).await;
        assert!(
            matches!(listed, Err(ActivationError::Password(_))),
            "{listed:?}"
        );
    }
}

/// The link is looked up before the hash for the rules, and again after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_or_account_that_changes_during_the_hash_sets_nothing() {
    let site = Site::new("rules-during").await;
    let (store, auth) = (site.open().await, site.auth());
    let probe = Arc::clone(&auth.hashing.probe);
    let lifetime = i64::try_from(ACTIVATION_LINK_LIFETIME.as_millis()).expect("short");
    let renamed = "moved@example.net";
    let set_state = |state| site.roster.set_state(USER, state);
    let suspend = || set_state(AccountState::Suspended);
    let resume = || set_state(AccountState::Active);
    let expire = || site.clock.advance(lifetime);
    let rename = || site.roster.rename(USER, renamed);
    for (what, before, password, change) in [
        (
            "suspended",
            AccountState::Active,
            NEW,
            &suspend as &dyn Fn(),
        ),
        // No word of the account was looked for, since no link was found.
        (
            "resumed",
            AccountState::Suspended,
            "the words of user01 here",
            &resume,
        ),
        ("expired", AccountState::Active, NEW, &expire),
        // Those of the other address were.
        (
            "renamed",
            AccountState::Active,
            "the words of moved here",
            &rename,
        ),
    ] {
        set_state(before);
        let link = issue(&auth, &store, id(1)).await;
        probe.hold();
        let activating = {
            let (auth, store) = (auth.clone(), store.clone());
            tokio::spawn(async move {
                activate(&auth, &store, &link, password, PrincipalType::User).await
            })
        };
        until("it hashes", || probe.running() == 1).await;
        change();
        probe.release();
        let refused = activating.await.expect("ran");
        assert!(
            matches!(refused, Err(ActivationError::LinkRefused)),
            "{what}: {refused:?}"
        );
        assert_eq!(stored_hash(&store, id(1)).await, None, "{what}");
    }
}

/// The rules are for choosing: a password set before they were stays good.
#[tokio::test]
async fn a_listed_password_that_was_set_earlier_signs_in() {
    let site = Site::new("rules-earlier").await;
    let (store, auth) = (site.open().await, site.auth());
    for password in ["copper kettles sing at dawn", "short-one", USER] {
        set_hash(&store, id(1), &hash_with(password, 19 * 1024, 2)).await;
        assert!(site.imap(&auth, &store, password).await, "{password}");
    }
}

/// The frozen matrix: a link that expired stays so when the clock is set back.
#[tokio::test]
async fn a_clock_set_back_gives_a_link_no_more_time() {
    let site = Site::new("clock-back").await;
    let (store, auth) = (site.open().await, site.auth());
    let lifetime = i64::try_from(ACTIVATION_LINK_LIFETIME.as_millis()).expect("short");
    store.maintain(&NoAlerts).await.expect("ran");
    let link = issue(&auth, &store, id(1)).await;
    site.clock.elapse(ACTIVATION_LINK_LIFETIME);
    let raised = store.maintain(&NoAlerts).await.expect("ran");
    assert_eq!(raised.wall_clock_high_water_unix_ms, Some(AT + lifetime));
    site.clock.set(AT);
    let late = activate(&auth, &store, &link, NEW, PrincipalType::User).await;
    assert!(
        matches!(late, Err(ActivationError::LinkRefused)),
        "{late:?}"
    );
    assert_eq!(auth.pending_link(&store, id(1)).await.expect("read"), None);
}

/// A clock a year ahead issues a link, which would otherwise work for that
/// year.
#[tokio::test]
async fn a_link_issued_ahead_of_the_clock_does_not_work_and_goes() {
    let site = Site::new("clock-ahead").await;
    let (store, auth) = (site.open().await, site.auth());
    store.maintain(&NoAlerts).await.expect("ran");
    let year = AT + 365 * i64::try_from(DAY.as_millis()).expect("short");
    site.clock.set(year);
    let link = issue(&auth, &store, id(1)).await;
    let mark = store.maintain(&NoAlerts).await.expect("ran");
    assert_eq!(mark.wall_clock_high_water_unix_ms, Some(AT));
    // While the clock says so the link is a good one, whatever the store
    // thinks of that clock.
    auth.prune(&store, AT).await.expect("pruned");
    assert!(
        auth.pending_link(&store, id(1))
            .await
            .expect("read")
            .is_some()
    );

    let ahead = i64::try_from(ACTIVATION_LINK_ISSUED_AHEAD_MAX.as_millis()).expect("short");
    site.clock.set(year - ahead - 1);
    assert_eq!(auth.pending_link(&store, id(1)).await.expect("read"), None);
    let refused = activate(&auth, &store, &link, NEW, PrincipalType::User).await;
    assert!(matches!(refused, Err(ActivationError::LinkRefused)));
    // Nor does the writer take it, whoever looked first.
    let (hash, generation): (Vec<u8>, u32) = store
        .read(GLOBAL, |connection| {
            let link = "SELECT hash, key_generation FROM auth_activation_links";
            connection.query_row(link, [], |row| Ok((row.get(0)?, row.get(1)?)))
        })
        .await
        .expect("there");
    let redeem = |at_unix_ms| {
        let mut batch = Batch::new(actor(), Origin::User, at_unix_ms);
        batch.push::<AuthFamily>(AuthOp::RedeemActivationLink(RedeemActivationLink {
            account: id(1),
            principal: PrincipalType::User,
            generation,
            hash: hash.clone().try_into().expect("a hash"),
            password: OLD.to_owned(),
        }));
        store.submit(GLOBAL, batch)
    };
    let error = redeem(year - ahead - 1).await.err().expect("refused");
    assert!(matches!(refusal(&error), Some(AuthError::LinkGone)));
    auth.prune(&store, AT).await.expect("pruned");
    assert_eq!(
        rows(&store, ops::ACTIVATION_LINKS).await,
        Vec::<String>::new()
    );

    // A step of a time synchronisation costs no link.
    let link = issue(&auth, &store, id(1)).await;
    site.clock.advance(-ahead);
    auth.prune(&store, AT).await.expect("pruned");
    activate(&auth, &store, &link, NEW, PrincipalType::User)
        .await
        .expect("still good");
}

#[tokio::test]
async fn an_expired_link_is_pruned_and_a_live_one_is_not() {
    let site = Site::new("prune-links").await;
    let (store, auth) = (site.open().await, site.auth());
    issue(&auth, &store, id(1)).await;
    site.clock.advance(1_000);
    issue(&auth, &store, id(2)).await;
    let first_expires = AT + i64::try_from(ACTIVATION_LINK_LIFETIME.as_millis()).expect("short");
    for (now, left) in [(first_expires - 1, 2), (first_expires, 1)] {
        let before = store.recorded_oplog(GLOBAL).await.expect("read").len();
        auth.prune(&store, now).await.expect("pruned");
        assert_eq!(rows(&store, ops::ACTIVATION_LINKS).await.len(), left);
        let logged = store.recorded_oplog(GLOBAL).await.expect("read").len() - before;
        assert_eq!(logged, 2 - left, "nothing is committed for nothing");
    }
}

#[tokio::test]
async fn a_link_is_for_an_account_that_is_there() {
    let site = Site::new("issue").await;
    let (store, auth) = (site.open().await, site.auth());
    let issue_for = async |account| {
        auth.issue_link(
            &store,
            account,
            CurrentPassword::Kept,
            actor(),
            Origin::Administrator,
        )
        .await
    };
    assert!(matches!(issue_for(id(9)).await, Err(IssueError::NoAccount)));
    site.roster.set_state(USER, AccountState::Closed);
    assert!(matches!(issue_for(id(1)).await, Err(IssueError::Closed)));
    // The link works once the account is resumed.
    site.roster.set_state(USER, AccountState::Suspended);
    assert!(issue_for(id(1)).await.is_ok());
}

#[tokio::test]
async fn a_reset_changes_the_password_alone_and_once_it_is_used() {
    let site = Site::new("reset").await;
    let (store, auth) = (site.open().await, site.auth());
    for (account, surface) in [
        (id(1), PrincipalType::User),
        (id(2), PrincipalType::Administrator),
    ] {
        set_password(&auth, &store, account, OLD).await;
        if surface == PrincipalType::User {
            issue(&auth, &store, account).await;
            assert!(site.imap(&auth, &store, OLD).await, "until it is used");
        }
        let link = issue(&auth, &store, account).await;
        submit(
            &store,
            SecondFactorKind::ALL.map(|kind| second_factor(account, kind, Some(1))),
        )
        .await;
        let factors = rows(&store, ops::SECOND_FACTORS).await;
        assert!(factors.len() >= SecondFactorKind::ALL.len());
        let old = stored_hash(&store, account).await;
        let logged = store.recorded_oplog(GLOBAL).await.expect("read").len();
        activate(&auth, &store, &link, NEW, surface)
            .await
            .expect("set");
        assert_eq!(rows(&store, ops::SECOND_FACTORS).await, factors);
        assert_ne!(stored_hash(&store, account).await, old);
        // The op and its audit entry: nothing else came with it.
        let after = store.recorded_oplog(GLOBAL).await.expect("read").len();
        assert_eq!(after - logged, 2);
    }
    let audited: Vec<String> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT DISTINCT action FROM audit_entries ORDER BY action")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    assert_eq!(
        audited,
        ["account.activation_link.issue", "account.password.set"]
    );
}

#[tokio::test]
async fn a_link_signs_in_nowhere() {
    let site = Site::new("no-credential").await;
    let (store, auth) = (site.open().await, site.auth());
    let user = issue(&auth, &store, id(1)).await;
    let administrator = issue(&auth, &store, id(2)).await;
    for (login, link) in [(USER, user), (ADMINISTRATOR, administrator)] {
        let token = link.rsplit_once('#').expect("a token").1;
        for protocol in Protocol::ALL {
            for text in [&*link, token] {
                let outcome = site.sign_in(&auth, &store, login, text, protocol).await;
                assert!(matches!(outcome, Err(SignInError::Refused)), "{protocol:?}");
            }
        }
    }
}

struct Links;

impl KeyedLookupCase for Links {
    const DATABASE: DatabaseName = GLOBAL;
    const LABEL: CredentialLabel = CredentialLabel::ActivationLink;
    const SCOPE: &'static [u8] = PrincipalType::User.link_scope();
    const FIND_BOUNDED: &'static str =
        "SELECT count(*) FROM auth_activation_links WHERE key_generation = ?1 AND hash = ?2";
    const FIND_PERMANENT: &'static str = GammaTokens::FIND_PERMANENT;

    fn record_bounded(&self, generation: KeyGeneration, hash: &[u8], expires_at: i64) -> Batch {
        batch([AuthOp::IssueActivationLink(IssueActivationLink {
            account: id(1),
            principal: PrincipalType::User,
            generation: generation.get(),
            hash: hash.try_into().expect("a hash"),
            issued_at_unix_ms: AT,
            expires_at_unix_ms: expires_at,
        })])
    }

    fn rehash_bounded(&self, _: &[u8], generation: KeyGeneration, hash: &[u8]) -> Batch {
        self.record_bounded(generation, hash, i64::MAX)
    }

    fn record_permanent(&self, hash: &[u8]) -> Batch {
        let mut batch = batch([]);
        batch.push::<Gamma>(GammaOp::RecordRefusal(RecordRefusal {
            hash: hash.to_vec(),
        }));
        batch
    }
}

#[tokio::test]
async fn a_link_outlives_the_rotation_of_the_server_key() {
    let site = Site::new("rotation").await;
    let (store, auth) = (site.open().await, site.auth());
    keyed_lookups_survive_rotation(&store, &Links, AT)
        .await
        .expect("AD-9 keyed lookups hold");
    let link = issue(&auth, &store, id(1)).await;
    store.rotate_server_dek().await.expect("rotated");
    activate(&auth, &store, &link, NEW, PrincipalType::User)
        .await
        .expect("found under the older generation");
}

#[tokio::test]
async fn the_journal_counts_failures_and_successes() {
    let site = Site::new("journal").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let row = |succeeded, account, protocol: Protocol, number, count| SignIn {
        succeeded,
        account,
        protocol: Some(protocol.name().to_owned()),
        peer: Some(peer(number).to_string()),
        pseudonym: None,
        count,
    };
    let (imap, submission) = (Protocol::Imap, Protocol::Submission);
    for (login, protocol, number) in [
        (USER, imap, 1),
        (USER, imap, 1),
        (USER, imap, 2),
        (USER, submission, 1),
        ("nobody@example.org", imap, 1),
        ("somebody@example.org", imap, 1),
    ] {
        site.sign_in_from(&auth, &store, login, NEW, protocol, peer(number))
            .await
            .expect_err("refused");
    }
    for _ in 0..2 {
        assert!(site.imap(&auth, &store, OLD).await);
    }
    let mut journal = site.journal(&auth, &store).await;
    journal.sort_by_key(|row| (row.succeeded, row.account, row.peer.clone(), row.count));
    assert_eq!(
        journal,
        [
            row(false, None, imap, 1, 2),
            row(false, Some(1), submission, 1, 1),
            row(false, Some(1), imap, 1, 2),
            row(false, Some(1), imap, 2, 1),
            row(true, Some(1), imap, 1, 2),
        ]
    );
    // What was written is not written again.
    assert_eq!(site.journal(&auth, &store).await.len(), journal.len());
}

#[tokio::test]
async fn failures_past_the_bound_share_a_row_that_names_nobody() {
    let site = Site::new("journal-bound").await;
    let (store, auth) = (site.open().await, site.auth());
    let peers = u8::try_from(SIGN_IN_FAILURE_ROWS_PER_INTERVAL).expect("few") + 5;
    for number in 0..peers {
        auth.failures
            .count(Some(id(1)), Protocol::Imap, peer(number), AT);
    }
    // One that has a row still counts there.
    auth.failures
        .count(Some(id(1)), Protocol::Imap, peer(0), AT);
    let journal = site.journal(&auth, &store).await;
    assert_eq!(journal.len(), SIGN_IN_FAILURE_ROWS_PER_INTERVAL + 1);
    let shared: Vec<_> = journal.iter().filter(|row| row.peer.is_none()).collect();
    let nobody = SignIn {
        succeeded: false,
        account: None,
        protocol: None,
        peer: None,
        pseudonym: None,
        count: 5,
    };
    assert_eq!(shared, [&nobody]);
    let total: i64 = journal.iter().map(|row| row.count).sum();
    assert_eq!(total, i64::from(peers) + 1);
}

/// Failures of a flood, from peers of networks of their own, over `intervals`
/// intervals of the journal from `from` on.
async fn flood(site: &Site, auth: &Auth, store: &Store, from: i64, intervals: u32) {
    for interval in 0..intervals {
        for number in 0..=SIGN_IN_FAILURE_ROWS_PER_INTERVAL as u32 {
            let network = Ipv6Addr::from(
                (0x2001_0db8 << 96) | (u128::from(interval) << 80) | (u128::from(number) << 64) | 1,
            );
            let at = from + i64::from(interval) * 1_000;
            auth.failures
                .count(Some(id(1)), Protocol::Submission, network.into(), at);
        }
        auth.flush(store).await.expect("handed over");
        site.commit_journal(store).await;
    }
}

/// The rows of failures that name a peer, those that name none, and what they
/// count together.
fn told_apart(journal: &[SignIn]) -> (usize, usize, i64) {
    let named = journal.iter().filter(|row| row.peer.is_some()).count();
    let total = journal.iter().map(|row| row.count).sum();
    (named, journal.len() - named, total)
}

#[tokio::test]
async fn a_flood_has_the_rows_of_an_hour_however_often_the_server_starts() {
    let site = Site::new("journal-budget").await;
    let budget = SIGN_IN_FAILURE_ROWS_PER_HOUR as usize;
    let per_interval = SIGN_IN_FAILURE_ROWS_PER_INTERVAL as u32;
    let intervals = SIGN_IN_FAILURE_ROWS_PER_HOUR / per_interval / 2 + 1;
    let mut counted = 0;
    for start in 0..4 {
        let (store, auth) = (site.open().await, site.auth());
        flood(&site, &auth, &store, AT + start * 60_000, intervals).await;
        counted += i64::from(intervals * (per_interval + 1));
        let (named, others, total) = told_apart(&site.journal(&auth, &store).await);
        assert_eq!((others, total), (1, counted), "one row for the hour");
        assert!(named <= budget, "{named}");
        assert_eq!(named == budget, start > 0);
        drop(auth);
        close(store).await;
    }
    // The next hour has its own, and those of an hour that is over stay.
    let (store, auth) = (site.open().await, site.auth());
    flood(&site, &auth, &store, AT + HOUR_MS, 1).await;
    let (named, others, _) = told_apart(&site.journal(&auth, &store).await);
    let more = SIGN_IN_FAILURE_ROWS_PER_INTERVAL;
    assert_eq!((named, others), (budget + more, 2));
}

#[tokio::test]
async fn a_row_of_a_failure_takes_no_more_than_its_estimate() {
    let site = Site::new("journal-size").await;
    let (store, auth) = (site.open().await, site.auth());
    let size = async || -> i64 {
        store
            .read(GLOBAL, |connection| {
                let size = "SELECT page_count * page_size
                            FROM pragma_page_count(), pragma_page_size()";
                connection.query_row(size, [], |row| row.get(0))
            })
            .await
            .expect("read")
    };
    let before = size().await;
    let intervals = SIGN_IN_FAILURE_ROWS_PER_HOUR / SIGN_IN_FAILURE_ROWS_PER_INTERVAL as u32;
    for hour in 0..8 {
        flood(&site, &auth, &store, AT + hour * HOUR_MS, intervals).await;
    }
    let rows = rows(&store, ops::SIGN_INS).await.len() as u64;
    assert!(rows > 8 * u64::from(SIGN_IN_FAILURE_ROWS_PER_HOUR));
    let taken = u64::try_from(size().await - before).expect("it grows");
    assert!(
        taken <= rows * SIGN_IN_ROW_BYTES,
        "{taken} bytes for {rows} rows"
    );
}

#[tokio::test]
async fn the_peers_of_one_ipv6_network_count_as_one() {
    let site = Site::new("journal-network").await;
    let (store, auth) = (site.open().await, site.auth());
    for host in 1..=40u128 {
        let peer = Ipv6Addr::from((0x2001_0db8_0001_0002 << 64) | host);
        auth.failures
            .count(Some(id(1)), Protocol::Imap, peer.into(), AT);
    }
    let journal = site.journal(&auth, &store).await;
    assert_eq!(journal.len(), 1, "{journal:?}");
    assert_eq!(journal[0].peer.as_deref(), Some("2001:db8:1:2::/64"));
    assert_eq!(journal[0].count, 40);
}

/// A prune does so much, and the next one goes on.
#[tokio::test]
async fn a_prune_deletes_a_bounded_number_of_sign_ins() {
    let site = Site::new("journal-prune-bound").await;
    let (store, auth) = (site.open().await, site.auth());
    let more = 10;
    for half in 0..2 {
        for number in 0..(SIGN_IN_EVENTS_PER_PRUNE + more) / 2 {
            let at = AT - i64::from(2 * number + half) * HOUR_MS;
            let row = journal::success(id(1), Protocol::Imap, peer(1), at);
            store.journal(GLOBAL, row).await.expect("handed over");
        }
        site.commit_journal(&store).await;
    }
    let retention = i64::try_from(SECURITY_EVENTS_RETENTION.as_millis()).expect("short");
    for left in [more as usize, 0] {
        auth.prune(&store, AT + retention).await.expect("pruned");
        assert_eq!(site.journal(&auth, &store).await.len(), left);
    }
}

#[tokio::test]
async fn failures_reach_the_journal_by_themselves() {
    let site = Site::new("journal-run").await;
    let (store, auth) = (site.open().await, site.auth());
    let failed = async {
        assert!(!site.imap(&auth, &store, NEW).await);
        loop {
            site.commit_journal(&store).await;
            if !rows(&store, ops::SIGN_INS).await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        () = auth.run(&store) => panic!("the store is open"),
        outcome = tokio::time::timeout(Duration::from_secs(30), failed) => {
            outcome.expect("written");
        }
    }
}

#[tokio::test]
async fn an_address_becomes_a_pseudonym_of_its_day_and_then_goes() {
    let site = Site::new("journal-retention").await;
    let (store, auth) = (site.open().await, site.auth());
    // Two peers on one day, each hour of which has a row, and the first of
    // them on the next.
    for (number, at) in [
        (1, AT),
        (1, AT + HOUR_MS),
        (2, AT + 2 * HOUR_MS),
        (1, AT + DAY.as_millis() as i64),
    ] {
        let row = journal::success(id(1), Protocol::Imap, peer(number), at);
        store.journal(GLOBAL, row).await.expect("handed over");
    }
    let ms = |age: Duration| i64::try_from(age.as_millis()).expect("short");
    let last = AT + ms(DAY);
    let pruned = async |now| {
        auth.prune(&store, now).await.expect("pruned");
        site.journal(&auth, &store).await
    };

    let due = AT + ms(SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER);
    let before = pruned(due - 1).await;
    assert_eq!(before.iter().filter(|row| row.peer.is_some()).count(), 4);
    let first = pruned(due).await;
    assert_eq!(first.iter().filter(|row| row.peer.is_some()).count(), 3);

    let after = pruned(last + ms(SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER)).await;
    assert!(after.iter().all(|row| row.peer.is_none()), "{after:?}");
    let pseudonyms: Vec<&str> = after
        .iter()
        .map(|row| row.pseudonym.as_deref().expect("given"))
        .collect();
    assert_eq!(pseudonyms[0], pseudonyms[1], "one peer of one day");
    assert_ne!(pseudonyms[0], pseudonyms[2], "another peer");
    assert_ne!(pseudonyms[0], pseudonyms[3], "another day");
    // No key of the server gives the pseudonym of an address again.
    let day = AT / ms(DAY);
    let address = peer(1).to_string();
    for key in [
        &store.log_pseudonym_key(day).expect("a key"),
        store.lookup_key(),
    ] {
        let tag = key.sign(address.as_bytes());
        let hex: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
        let shown = pseudonyms[0].strip_prefix("peer-").expect("a pseudonym");
        assert!(!hex.starts_with(shown));
    }

    let gone = AT + 2 * HOUR_MS + ms(SECURITY_EVENTS_RETENTION);
    assert_eq!(
        pruned(AT - 1 + ms(SECURITY_EVENTS_RETENTION)).await.len(),
        4
    );
    assert_eq!(pruned(gone).await.len(), 1);
    assert_eq!(pruned(last + ms(SECURITY_EVENTS_RETENTION)).await, []);
}

/// The caller of a redemption leaves while it hashes; then a redemption is
/// committed. The server starts again after each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_leaves_the_link_and_the_old_password_or_the_new_one() {
    let site = Site::new("stop").await;
    let (store, auth) = (site.open().await, site.auth());
    set_password(&auth, &store, id(1), OLD).await;
    let link = issue(&auth, &store, id(1)).await;
    let probe = Arc::clone(&auth.hashing.probe);
    probe.hold();
    let leaving = {
        let (auth, store, link) = (auth.clone(), store.clone(), link.clone());
        tokio::spawn(async move { activate(&auth, &store, &link, NEW, PrincipalType::User).await })
    };
    until("it hashes", || probe.running() == 1).await;
    leaving.abort();
    assert!(leaving.await.expect_err("left").is_cancelled());
    probe.release();
    until("the hash is over", || probe.running() == 0).await;
    close(store).await;

    let (store, auth) = (site.open().await, site.auth());
    assert!(site.imap(&auth, &store, OLD).await);
    activate(&auth, &store, &link, NEW, PrincipalType::User)
        .await
        .expect("the link is unused");
    close(store).await;

    let (store, auth) = (site.open().await, site.auth());
    assert!(site.imap(&auth, &store, NEW).await);
    assert!(!site.imap(&auth, &store, OLD).await);
    let again = activate(&auth, &store, &link, OLD, PrincipalType::User).await;
    assert!(matches!(again, Err(ActivationError::LinkRefused)));
}

async fn close(store: Arc<Store>) {
    let store = Arc::into_inner(store).expect("nobody holds it");
    store.close().await.expect("closed");
}

#[tokio::test]
async fn an_account_of_the_directory_is_a_user_in_its_state() {
    let site = Site::new("directory").await;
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
    let (link, record) = auth.new_link(&store, PrincipalType::User).expect("drawn");
    let address = Address::parse_typed(USER).expect("an address");
    let created = directory
        .create_account(&store, actor(), AT, address.clone(), |account, batch| {
            record.add_to(account, batch);
            Ok(())
        })
        .await
        .expect("created");
    let host = DomainName::parse_typed(MAIL_HOST).expect("a name");
    let account = activate(&auth, &store, &link.url(&host), OLD, PrincipalType::User).await;
    assert_eq!(account.expect("set"), created.id);
    let signs_in = async || {
        site.sign_in(&auth, &store, USER, OLD, Protocol::Imap)
            .await
            .is_ok()
    };
    assert!(signs_in().await);
    for (change, expected) in [
        (AccountChange::Suspend, false),
        (AccountChange::Resume, true),
        (AccountChange::Delete, false),
    ] {
        directory
            .change_account(&store, actor(), AT, address.clone(), change)
            .await
            .expect("changed");
        assert_eq!(signs_in().await, expected);
    }
}

#[test]
fn an_op_shows_nothing_of_a_credential() {
    use tabellarius_store::OpFamily;

    for op in AuthFamily::golden_samples() {
        let shown = format!("{op:?}");
        // Neither a PHC string nor the bytes of a keyed hash.
        assert!(!shown.contains('$') && !shown.contains('['), "{shown}");
        assert!(!shown.contains("a phone"), "a label: {shown}");
    }
}

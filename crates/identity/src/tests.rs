//! The Sending identities over a real store: what a change commits and
//! publishes, what it is refused for, what a start makes of what is stored.
//! The sign-ins are tested in the binary, which has the TLS they need.

mod bounce;
mod dkim;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_audit::{AuditFamily, Verification};
use tabellarius_auth::{
    Admission, Auth, AuthFamily, BreachedPasswords, Limits, SendingIdentities as _,
};
use tabellarius_directory::{Changed, CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    DatabaseName, IntentRegistry, KeyringFamily, MailboxFamily, PausePoint, Registry,
    SequenceFamily, Store, StoreError, WalSync,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    DOMAIN_USES_LISTED_MAX, SENDING_DOMAIN_MAX_LEN, SENDING_IDENTITIES_MAX,
    SENDING_IDENTITY_SENDERS_MAX, SENDING_IDENTITY_SOURCES_MAX,
};
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SendingLimits, SourceNetwork,
};

use crate::{
    ChangeError, CredentialError, DkimKeys, Identities, IdentityFamily, LimitsAsked, LoadError,
    NewIdentity, Refusal, RemoveSuppressionList, Replacement, SendingIdentity, uses_of_domain,
};

pub(crate) const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;
const DOMAIN: &str = "example.org";
const SENDER: &str = "shop@example.org";
pub(crate) const POINT: PausePoint = PausePoint::WriterCommit;

/// A data directory, removed on drop, with the clock of its stores.
pub(crate) struct Site(PathBuf, pub(crate) Arc<ManualClock>);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The services of a server that hosts [`DOMAIN`].
pub(crate) struct Server {
    pub(crate) store: Arc<Store>,
    directory: Arc<Directory>,
    pub(crate) identities: Arc<Identities>,
    dkim: DkimKeys,
    auth: Arc<Auth>,
    /// How often sessions were to end.
    stops: Arc<AtomicUsize>,
}

impl Site {
    pub(crate) fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tabellarius-identity-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root, Arc::new(ManualClock::new(AT)))
    }

    pub(crate) async fn open(&self) -> Arc<Store> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .family::<AuthFamily>()
            .family::<IdentityFamily>()
            .build()
            .expect("registry");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .owned_flow::<RemoveSuppressionList>()
            .build()
            .expect("handlers");
        let store = Store::open_with_intents(
            self.0.join("data"),
            test_master_keys(&self.0.join("credentials")).expect("KEK"),
            Arc::new(registry),
            Arc::new(intents),
            Arc::clone(&self.1) as _,
        );
        Arc::new(store.await.expect("opened"))
    }

    pub(crate) async fn start(&self) -> Server {
        let store = self.open().await;
        let server = HostSet::new(domain("mail.example.com")).expect("short enough");
        let directory = Directory::load(server, vec![uses_of_domain], &store).await;
        let directory = Arc::new(directory.expect("loaded"));
        let identities = Arc::new(Identities::load(&store).await.expect("loaded"));
        let auth = Auth::new(
            directory.clone(),
            identities.clone(),
            BreachedPasswords::EMBEDDED,
            Arc::new(ManualClock::new(AT)),
            Limits::default,
            |_, _| (),
        );
        let stops = Arc::new(AtomicUsize::new(0));
        let told = Arc::clone(&stops);
        identities.on_stop(Box::new(move |_| {
            told.fetch_add(1, Ordering::Relaxed);
        }));
        Server {
            store,
            directory,
            identities,
            dkim: DkimKeys::default(),
            auth: Arc::new(auth.expect("a key")),
            stops,
        }
    }

    /// A new server that hosts [`DOMAIN`].
    pub(crate) async fn first_start(&self) -> Server {
        let server = self.start().await;
        server.host(DOMAIN).await;
        server
    }
}

impl Server {
    async fn host(&self, name: &str) {
        self.directory
            .create_domain(&self.store, peer(), AT, domain(name), None)
            .await
            .expect("added");
    }

    async fn remove_domain(&self, name: &str) -> Result<(), tabellarius_directory::ChangeError> {
        self.directory
            .remove_domain(&self.store, peer(), AT, domain(name))
            .await
    }

    pub(crate) async fn create(
        &self,
        new: NewIdentity,
    ) -> Result<Arc<SendingIdentity>, ChangeError> {
        self.identities.create(&self.store, peer(), AT, new).await
    }

    async fn change(&self, name: &str, to: Replacement) -> Result<Changed, ChangeError> {
        self.identities
            .change(&self.store, peer(), AT, named(name), to)
            .await
            .map(|(_, changed)| changed)
    }

    pub(crate) async fn suspend(&self, name: &str) -> Result<Changed, ChangeError> {
        self.identities
            .suspend(&self.store, peer(), AT, named(name))
            .await
    }

    async fn resume(&self, name: &str) -> Result<Changed, ChangeError> {
        self.identities
            .resume(&self.store, peer(), AT, named(name))
            .await
    }

    pub(crate) async fn delete(&self, name: &str) -> Result<(), ChangeError> {
        self.identities
            .delete(&self.store, peer(), AT, named(name))
            .await
    }

    /// Creates a credential; whether it did.
    async fn add_credential(&self, name: &str) -> bool {
        let label = "a server".to_owned();
        let created =
            self.identities
                .create_credential(&self.auth, &self.store, peer(), named(name), label);
        match created.await {
            Ok(_) => true,
            Err(CredentialError::Identity(ChangeError::Refused(Refusal::NoneSuch { .. }))) => false,
            Err(error) => panic!("{error}"),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<(SendingIdentityId, SendingIdentity)> {
        let snapshot = self.identities.snapshot();
        let (id, identity) = snapshot.named(&named(name))?;
        Some((id, SendingIdentity::clone(identity)))
    }

    fn stops(&self) -> usize {
        self.stops.load(Ordering::Relaxed)
    }

    pub(crate) async fn count(&self, table: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM {table}");
        self.store
            .read(GLOBAL, move |connection| {
                connection.query_row(&sql, [], |row| row.get(0))
            })
            .await
            .expect("read")
    }

    pub(crate) async fn stop(self) {
        self.identities.finish().await;
        self.dkim.finish().await;
        self.auth.finish().await;
        self.directory.finish().await;
        let audited = tabellarius_audit::verify(&self.store).await.expect("read");
        assert!(matches!(audited, Verification::Intact { .. }));
        let Self {
            store,
            directory,
            identities,
            auth,
            ..
        } = self;
        drop((directory, identities, auth));
        let store = Arc::into_inner(store).expect("the services let the store go");
        store.close().await.expect("closed");
    }
}

fn domain(text: &str) -> DomainName {
    DomainName::parse(text).expect("a domain")
}

pub(crate) fn named(text: &str) -> SendingIdentityName {
    SendingIdentityName::parse_typed(text).expect("a name")
}

pub(crate) fn peer() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

fn sender(text: &str) -> AllowedSender {
    AllowedSender::parse_typed(text).expect("a sender")
}

fn source(text: &str) -> SourceNetwork {
    SourceNetwork::parse_typed(text).expect("a source")
}

/// An identity `name` with one sender, no source and the default limits.
pub(crate) fn new(name: &str) -> NewIdentity {
    NewIdentity {
        name: named(name),
        kind: SendingIdentityType::Transactional,
        senders: [sender(SENDER)].into(),
        sources: [].into(),
        limits: LimitsAsked::default(),
    }
}

#[track_caller]
fn refusal<T: std::fmt::Debug>(outcome: Result<T, ChangeError>) -> Refusal {
    match outcome {
        Err(ChangeError::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_new_identity_is_active_has_the_default_limits_and_is_there_after_a_restart() {
    let site = Site::new("create");
    let server = site.first_start().await;
    let created = server.create(new("Shop")).await.expect("created");
    assert_eq!(created.name.as_str(), "shop");
    assert!(!created.is_suspended);
    assert_eq!(created.attributes.limits, SendingLimits::default());
    for client in ["192.0.2.1", "2001:db8::1"] {
        let client: IpAddr = client.parse().expect("an address");
        assert_eq!(created.admits(client), Admission::Admitted);
    }
    let everything = NewIdentity {
        kind: SendingIdentityType::List,
        senders: ["*@example.org", "news+*@example.org"].map(sender).into(),
        // Two forms of one address.
        sources: ["::ffff:192.0.2.1", "192.0.2.1", "2001:db8::/32"]
            .map(source)
            .into(),
        limits: LimitsAsked {
            per_day: Some(7),
            ..LimitsAsked::default()
        },
        ..new("news")
    };
    let news = server.create(everything).await.expect("created");
    assert_eq!(news.attributes.sources.len(), 2);
    assert_eq!(news.attributes.limits.per_day, 7);
    server.suspend("news").await.expect("suspended");
    let before = server.identities.snapshot();
    server.stop().await;

    let server = site.start().await;
    assert_eq!(server.identities.snapshot(), before);
    server.stop().await;
}

#[tokio::test]
async fn what_no_identity_can_be_is_refused_and_stores_nothing() {
    let site = Site::new("refused");
    let server = site.first_start().await;
    let created = server.create(new("shop")).await.expect("created");
    let before = server.identities.snapshot();
    let entries = server.count("audit_entries").await;

    let taken = refusal(server.create(new("SHOP")).await);
    assert_eq!(
        taken,
        Refusal::NameTaken {
            name: named("shop")
        }
    );

    let many_senders =
        (0..=SENDING_IDENTITY_SENDERS_MAX).map(|n| sender(&format!("a{n}@{DOMAIN}")));
    let many_sources =
        (0..=SENDING_IDENTITY_SOURCES_MAX).map(|n| source(&format!("192.0.2.{}", n + 1)));
    let limits = SendingLimits {
        per_minute: 0,
        ..SendingLimits::default()
    };
    let outside = limits.check().expect_err("0 is none");
    let not_hosted = |name| Refusal::NotHosted {
        domain: domain(name),
    };
    for (asked, expected) in [
        (
            NewIdentity {
                senders: [].into(),
                ..new("other")
            },
            Refusal::NoSender,
        ),
        (
            NewIdentity {
                senders: many_senders.collect(),
                ..new("other")
            },
            Refusal::TooManySenders,
        ),
        (
            NewIdentity {
                sources: many_sources.collect(),
                ..new("other")
            },
            Refusal::TooManySources,
        ),
        (
            NewIdentity {
                limits: LimitsAsked {
                    per_minute: Some(0),
                    ..LimitsAsked::default()
                },
                ..new("other")
            },
            Refusal::Limits(outside),
        ),
        (
            NewIdentity {
                senders: [sender(SENDER), sender("shop@example.net")].into(),
                ..new("other")
            },
            not_hosted("example.net"),
        ),
        (
            NewIdentity {
                senders: [sender("*@sub.example.org")].into(),
                ..new("other")
            },
            not_hosted("sub.example.org"),
        ),
    ] {
        assert_eq!(refusal(server.create(asked.clone()).await), expected);
        let replacement = Replacement {
            senders: Some(asked.senders),
            sources: Some(asked.sources),
            limits: asked.limits,
        };
        assert_eq!(refusal(server.change("shop", replacement).await), expected);
    }
    assert_eq!(server.identities.snapshot(), before);
    assert_eq!(server.count("sending_identities").await, 1);
    assert_eq!(server.count("sending_identity_senders").await, 1);
    assert_eq!(server.count("audit_entries").await, entries);
    let (_, stays) = server.get("shop").expect("there");
    assert_eq!(stays, *created);
    server.stop().await;
}

/// The mail of an identity comes back to an address the server makes there.
#[tokio::test]
async fn a_sender_domain_leaves_room_for_the_return_path() {
    let site = Site::new("long-domain");
    let server = site.first_start().await;
    let of_length = |length: usize| {
        let labels = format!("{}.{}.", "a".repeat(63), "b".repeat(63));
        let rest = "c".repeat(length - labels.len() - ".example.org".len());
        // A label has 63 characters at most.
        let (first, second) = rest.split_at(rest.len() / 2);
        format!("{labels}{first}.{}.example.org", &second[1..])
    };
    let [longest, too_long] = [0, 1].map(|more| of_length(SENDING_DOMAIN_MAX_LEN + more));
    assert_eq!(longest.len(), SENDING_DOMAIN_MAX_LEN);
    let to = |domain: &str| Replacement {
        senders: Some([sender(&format!("*@{domain}"))].into()),
        ..Replacement::default()
    };
    for name in [&longest, &too_long] {
        server.host(name).await;
    }
    server.create(new("shop")).await.expect("created");
    server.change("shop", to(&longest)).await.expect("changed");
    let expected = Refusal::DomainTooLong {
        domain: domain(&too_long),
    };
    let refused = refusal(server.change("shop", to(&too_long)).await);
    assert_eq!(refused, expected);
    let another = NewIdentity {
        senders: [sender(&format!("*@{too_long}"))].into(),
        ..new("other")
    };
    assert_eq!(refusal(server.create(another).await), expected);
    server.stop().await;
}

#[tokio::test]
async fn the_server_has_so_many_identities_and_a_deletion_makes_room() {
    let site = Site::new("too-many");
    let server = site.first_start().await;
    for number in 0..SENDING_IDENTITIES_MAX {
        let created = server.create(new(&format!("shop-{number}"))).await;
        created.expect("created");
    }
    let refused = refusal(server.create(new("another")).await);
    assert_eq!(refused, Refusal::TooMany);
    server.delete("shop-3").await.expect("deleted");
    server.create(new("another")).await.expect("created");

    let refused = server.remove_domain(DOMAIN).await.expect_err("used");
    let refused = refused.to_string();
    assert_eq!(
        refused.matches("the Sending identity `").count(),
        DOMAIN_USES_LISTED_MAX,
        "{refused}"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_change_replaces_what_it_has_and_ends_the_sessions_when_the_sources_change() {
    let site = Site::new("change");
    let server = site.first_start().await;
    let created = server.create(new("shop")).await.expect("created");
    let senders = Replacement {
        senders: Some(["*@example.org"].map(sender).into()),
        ..Replacement::default()
    };
    let limits = Replacement {
        limits: LimitsAsked {
            per_hour: Some(9),
            ..LimitsAsked::default()
        },
        ..Replacement::default()
    };
    let sources = Replacement {
        sources: Some(["192.0.2.0/24"].map(source).into()),
        ..Replacement::default()
    };
    let everywhere = Replacement {
        sources: Some([].into()),
        ..Replacement::default()
    };
    let mut expected = SendingIdentity::clone(&created);
    for (replacement, ends) in [
        (senders, false),
        (limits, false),
        (sources, true),
        (everywhere, true),
    ] {
        let attributes = &mut expected.attributes;
        if let Some(senders) = &replacement.senders {
            attributes.senders.clone_from(senders);
        }
        if let Some(sources) = &replacement.sources {
            attributes.sources.clone_from(sources);
        }
        attributes.limits.per_hour = replacement
            .limits
            .per_hour
            .unwrap_or(attributes.limits.per_hour);
        for (is_new, changed) in [(true, Changed::Made), (false, Changed::AsItWas)] {
            let stops = server.stops();
            let done = server.change("shop", replacement.clone()).await;
            assert_eq!(done.expect("changed"), changed);
            assert_eq!(server.stops() - stops, usize::from(ends && is_new));
            assert_eq!(server.get("shop").expect("there").1, expected);
        }
    }
    let before = server.identities.snapshot();
    server.stop().await;
    let server = site.start().await;
    assert_eq!(server.identities.snapshot(), before);
    server.stop().await;
}

#[tokio::test]
async fn a_suspended_identity_signs_in_nowhere_until_it_is_resumed() {
    let site = Site::new("suspend");
    let server = site.first_start().await;
    server.create(new("shop")).await.expect("created");
    let (id, _) = server.get("shop").expect("there");
    let client = IpAddr::from([192, 0, 2, 1]);
    let entries = server.count("audit_entries").await;
    for changed in [Changed::Made, Changed::AsItWas] {
        assert_eq!(server.suspend("shop").await.expect("done"), changed);
        assert_eq!(server.stops(), 1);
        let admission = server.identities.admits(id, client);
        assert_eq!(admission, Some(Admission::Suspended));
    }
    assert!(
        server.add_credential("shop").await,
        "for when it is resumed"
    );
    for changed in [Changed::Made, Changed::AsItWas] {
        assert_eq!(server.resume("shop").await.expect("done"), changed);
        assert_eq!(server.stops(), 1);
        let admission = server.identities.admits(id, client);
        assert_eq!(admission, Some(Admission::Admitted));
    }
    // The two that changed something, and the credential.
    assert_eq!(server.count("audit_entries").await, entries + 3);
    server.stop().await;
}

#[tokio::test]
async fn a_deletion_takes_the_credentials_and_frees_the_name_but_not_the_id() {
    let site = Site::new("delete");
    let server = site.first_start().await;
    for name in ["shop", "news"] {
        server.create(new(name)).await.expect("created");
        for _ in 0..2 {
            assert!(server.add_credential(name).await);
        }
    }
    let (id, _) = server.get("shop").expect("there");
    server.delete("shop").await.expect("deleted");
    assert_eq!(server.stops(), 1);
    assert_eq!(server.get("shop"), None);
    assert_eq!(server.identities.named("shop"), None);
    assert_eq!(server.identities.admits(id, [192, 0, 2, 1].into()), None);
    assert_eq!(server.count("auth_sending_credentials").await, 2);
    assert_eq!(server.count("sending_identity_senders").await, 1);

    let none = || Refusal::NoneSuch {
        name: named("shop"),
    };
    assert_eq!(refusal(server.delete("shop").await), none());
    assert_eq!(refusal(server.suspend("shop").await), none());
    assert_eq!(refusal(server.resume("shop").await), none());
    let nothing = Replacement::default();
    assert_eq!(refusal(server.change("shop", nothing).await), none());
    assert!(!server.add_credential("shop").await);

    server.create(new("shop")).await.expect("the name is free");
    let (again, _) = server.get("shop").expect("there");
    assert!(again > id && again != server.get("news").expect("there").0);
    let name = named("shop");
    let credentials = server
        .identities
        .credentials(&server.auth, &server.store, &name)
        .await;
    assert_eq!(credentials.expect("read"), []);
    server.stop().await;
}

#[tokio::test]
async fn a_domain_goes_once_no_identity_sends_as_it() {
    let site = Site::new("domain");
    let server = site.first_start().await;
    server.host("example.net").await;
    let mut both = new("shop");
    both.senders.insert(sender("*@example.net"));
    server.create(both).await.expect("created");
    let refused = server.remove_domain("example.net").await;
    let refused = refused.expect_err("used").to_string();
    assert!(refused.contains("the Sending identity `shop`"), "{refused}");

    let senders = Replacement {
        senders: Some([sender(SENDER)].into()),
        ..Replacement::default()
    };
    server.change("shop", senders).await.expect("changed");
    server.remove_domain("example.net").await.expect("removed");
    server.remove_domain(DOMAIN).await.expect_err("used");
    server.delete("shop").await.expect("deleted");
    server.remove_domain(DOMAIN).await.expect("removed");
    server.stop().await;
}

/// Polls `first` until the writer holds its commit.
pub(crate) async fn held<T: std::fmt::Debug>(
    store: &Store,
    mut first: std::pin::Pin<&mut impl Future<Output = T>>,
) {
    while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
        let early = tokio::time::timeout(Duration::from_millis(1), first.as_mut()).await;
        assert!(early.is_err(), "answered before the commit");
    }
}

/// Each order, forced: the writer holds the first while the second is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_a_domain_removal_and_a_creation_wins() {
    let site = Site::new("race-domain");
    let server = site.first_start().await;
    let store = &server.store;
    for removal_first in [false, true] {
        store.arm_pause(POINT).expect("armed");
        let mut removal = std::pin::pin!(server.remove_domain(DOMAIN));
        let mut creation = std::pin::pin!(server.create(new("shop")));
        if removal_first {
            held(store, removal.as_mut()).await;
        } else {
            held(store, creation.as_mut()).await;
        }
        let release = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            store.release_pause(POINT).expect("released");
        };
        let (removed, created, ()) = tokio::join!(removal, creation, release);
        if removal_first {
            removed.expect("nothing used it yet");
            let gone = Refusal::NotHosted {
                domain: domain(DOMAIN),
            };
            assert_eq!(refusal(created), gone);
        } else {
            created.expect("the domain was there");
            removed.expect_err("it is used");
            server.delete("shop").await.expect("deleted");
        }
    }
    server.stop().await;
}

/// Each order, forced: no credential outlives its identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deletion_leaves_no_credential_created_meanwhile() {
    let site = Site::new("race-credential");
    let server = site.first_start().await;
    let store = &server.store;
    for deletion_first in [false, true] {
        server.create(new("shop")).await.expect("created");
        store.arm_pause(POINT).expect("armed");
        let mut deletion = std::pin::pin!(server.delete("shop"));
        let mut creation = std::pin::pin!(server.add_credential("shop"));
        if deletion_first {
            held(store, deletion.as_mut()).await;
        } else {
            held(store, creation.as_mut()).await;
        }
        let release = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            store.release_pause(POINT).expect("released");
        };
        let (deleted, created, ()) = tokio::join!(deletion, creation, release);
        deleted.expect("deleted");
        assert_eq!(created, !deletion_first);
        assert_eq!(server.count("auth_sending_credentials").await, 0);
        assert_eq!(server.get("shop"), None);
    }
    server.stop().await;
}

/// The caller goes away while the writer holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_caller_left_is_still_published() {
    let site = Site::new("caller-left");
    let server = site.first_start().await;
    server.create(new("shop")).await.expect("created");
    server.store.arm_pause(POINT).expect("armed");
    {
        let change = std::pin::pin!(server.suspend("shop"));
        held(&server.store, change).await;
    }
    assert_eq!(server.stops(), 0, "not committed yet");
    server.store.release_pause(POINT).expect("released");
    server.identities.finish().await;
    assert!(server.get("shop").expect("there").1.is_suspended);
    assert_eq!(server.stops(), 1);
    server.stop().await;
}

/// The commit fails at its last sync, so the next start may find it. Until
/// then nobody signs in as an identity that may be suspended or gone, and
/// nobody goes on from a source that may not be one any more.
#[tokio::test]
async fn what_a_commit_may_have_stopped_is_stopped_until_the_next_start() {
    let client = IpAddr::from([192, 0, 2, 1]);
    let elsewhere = Replacement {
        sources: Some(["198.51.100.0/24"].map(source).into()),
        ..Replacement::default()
    };
    let limits = Replacement {
        limits: LimitsAsked {
            per_hour: Some(9),
            ..LimitsAsked::default()
        },
        ..Replacement::default()
    };
    for (what, admission, stops) in [
        ("suspend", Some(Admission::Suspended), 1),
        ("delete", None, 1),
        ("sources", Some(Admission::Admitted), 1),
        ("limits", Some(Admission::Admitted), 0),
        ("create", Some(Admission::Admitted), 0),
    ] {
        let site = Site::new(&format!("unknown-{what}"));
        let server = site.first_start().await;
        let created = server.create(new("shop")).await.expect("created");
        let (id, _) = server.get("shop").expect("there");
        server
            .store
            .fail_wal_sync(GLOBAL, WalSync::File)
            .expect("open");
        let error = match what {
            "suspend" => server.suspend("shop").await.map(drop),
            "delete" => server.delete("shop").await,
            "sources" => server.change("shop", elsewhere.clone()).await.map(drop),
            "limits" => server.change("shop", limits.clone()).await.map(drop),
            _ => server.create(new("news")).await.map(drop),
        }
        .expect_err("the sync failed");
        assert!(
            matches!(&error, ChangeError::Unknown(error)
                if matches!(**error, StoreError::CommitUnknown { .. })),
            "{what}: {error:?}"
        );
        assert_eq!(server.identities.admits(id, client), admission, "{what}");
        assert_eq!(server.stops(), stops, "{what}");
        assert_eq!(server.get("news"), None);
        if admission == Some(Admission::Admitted) {
            assert_eq!(server.get("shop").expect("there").1, *created, "{what}");
        }
    }
}

#[tokio::test]
async fn a_stored_row_this_build_refuses_stops_the_start_and_is_named() {
    for (index, (sql, what)) in [
        ("UPDATE sending_identities SET name = 'Shop'", "name"),
        ("UPDATE sending_identities SET type = 'bulk'", "type"),
        ("UPDATE sending_identities SET per_day = 0", "row"),
        ("DELETE FROM sending_identity_senders", "row"),
        (
            "UPDATE sending_identity_senders SET local_part = '*a*'",
            "sender",
        ),
        (
            "INSERT INTO sending_identity_sources VALUES (1, '192.0.2.5/24')",
            "source",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let site = Site::new(&format!("refused-row-{index}"));
        let server = site.first_start().await;
        server.create(new("shop")).await.expect("created");
        server.store.tamper(GLOBAL, sql).await.expect("written");
        let refused = Identities::load(&server.store).await.err();
        let refused = refused.expect("refused");
        let LoadError::Row {
            what: named,
            identity,
            ..
        } = refused
        else {
            panic!("{refused:?}")
        };
        assert_eq!((named, identity), (what, 1), "{sql}");
    }
}

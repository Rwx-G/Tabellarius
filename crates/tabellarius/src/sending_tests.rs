//! Sending identities that sign in through the services a server runs, over a
//! real store. The journal and the limits of these sign-ins are tested in
//! `auth`, the changes in `identity`.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_auth::{
    Auth, Authenticated, BreachedPasswords, Credential, Holder, Limits, Password, Protocol, Rate,
    Scopes, SignInError, TlsProof,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_identity::{Identities, LimitsAsked, NewIdentity, Replacement, uses_of_domain};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_tls::{Accepted, Certificates, PolicyText, ServerTls, Serves, verifier};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId, SendingCredentialId};
use tabellarius_types::limits::{SIGN_IN_BURST_MAX, SIGN_IN_INTERVAL_MIN};
use tabellarius_types::peer::Peer;
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SourceNetwork,
};
use tokio::time::timeout;

use crate::inbound::tests::certificate;
use crate::registry::{assemble, intents};

const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;
pub(crate) const MAIL_HOST: &str = "mail.example.com";
pub(crate) const USER: &str = "user01@example.org";
pub(crate) const SHOP: &str = "shop";
const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
const ELSEWHERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));

/// A data directory, removed on drop.
pub(crate) struct Site(pub(crate) PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) struct Server {
    pub(crate) store: Arc<Store>,
    pub(crate) directory: Arc<Directory>,
    pub(crate) identities: Arc<Identities>,
    pub(crate) auth: Arc<Auth>,
    proof: TlsProof,
}

impl Site {
    pub(crate) fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("tabellarius-sending-{}-{name}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root)
    }

    async fn start(&self) -> Server {
        let store = Store::open_with_intents(
            self.0.join("data"),
            test_master_keys(&self.0.join("credentials")).expect("KEK"),
            Arc::new(assemble().expect("registry")),
            Arc::new(intents().expect("handlers")),
            Arc::new(ManualClock::new(AT)),
        );
        let store = Arc::new(store.await.expect("opened"));
        let hosts = HostSet::new(domain(MAIL_HOST)).expect("short enough");
        let directory = Directory::load(hosts, vec![uses_of_domain], &store).await;
        let directory = Arc::new(directory.expect("loaded"));
        let identities = Arc::new(Identities::load(&store).await.expect("loaded"));
        let auth = Auth::new(
            directory.clone(),
            identities.clone(),
            BreachedPasswords::EMBEDDED,
            Arc::new(ManualClock::new(AT)),
            hardly_any,
            |_, _| (),
        );
        Server {
            store,
            directory,
            identities,
            auth: Arc::new(auth.expect("a key")),
            proof: over_tls().await,
        }
    }

    /// A new server with the domain of [`USER`].
    pub(crate) async fn first_start(&self) -> Server {
        let server = self.start().await;
        server
            .directory
            .create_domain(&server.store, peer(), AT, domain("example.org"), None)
            .await
            .expect("added");
        server
    }
}

/// Limits no test here meets.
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

/// The proof of a connection whose handshake was made.
async fn over_tls() -> TlsProof {
    let (issued, _) = certificate::issue(&domain(MAIL_HOST));
    let certificates = Arc::new(Certificates::default());
    certificates.replace([(domain(MAIL_HOST), issued)]);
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

fn domain(text: &str) -> DomainName {
    DomainName::parse(text).expect("a domain")
}

fn shop() -> SendingIdentityName {
    SendingIdentityName::parse_typed(SHOP).expect("a name")
}

fn peer() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

impl Server {
    pub(crate) async fn create_shop(&self) {
        let sender = AllowedSender::parse_typed("shop@example.org").expect("a sender");
        let new = NewIdentity {
            name: shop(),
            kind: SendingIdentityType::Transactional,
            senders: [sender].into(),
            sources: [].into(),
            limits: LimitsAsked::default(),
        };
        let created = self.identities.create(&self.store, peer(), AT, new).await;
        created.expect("created");
    }

    /// A new credential of the shop, with its secret.
    pub(crate) async fn credential(&self) -> (SendingCredentialId, String) {
        let label = "a server".to_owned();
        let created =
            self.identities
                .create_credential(&self.auth, &self.store, peer(), shop(), label);
        let new = created.await.expect("created");
        (new.id, new.secret().to_string())
    }

    async fn allow(&self, sources: &[&str]) {
        let read = |text: &&str| SourceNetwork::parse_typed(text).expect("a source");
        let to = Replacement {
            sources: Some(sources.iter().map(read).collect()),
            ..Replacement::default()
        };
        let changed = self
            .identities
            .change(&self.store, peer(), AT, shop(), to)
            .await;
        changed.expect("changed");
    }

    async fn suspend(&self) {
        let done = self.identities.suspend(&self.store, peer(), AT, shop());
        done.await.expect("suspended");
    }

    async fn resume(&self) {
        let done = self.identities.resume(&self.store, peer(), AT, shop());
        done.await.expect("resumed");
    }

    pub(crate) async fn delete(&self) {
        let done = self.identities.delete(&self.store, peer(), AT, shop());
        done.await.expect("deleted");
    }

    pub(crate) async fn revoke(&self, id: SendingCredentialId) {
        let done = self
            .identities
            .revoke_credential(&self.auth, &self.store, peer(), shop(), id);
        done.await.expect("revoked");
    }

    pub(crate) async fn create_account(&self) -> AccountId {
        let address = Address::parse_typed(USER).expect("an address");
        let created =
            self.directory
                .create_account(&self.store, peer(), AT, address, |_, _| Ok(()));
        created.await.expect("created").id
    }

    pub(crate) async fn app_password(&self, account: AccountId) -> String {
        let scopes = Scopes::new([Protocol::Imap, Protocol::Submission]).expect("some");
        let label = "a phone";
        let origin = Origin::Administrator;
        let created =
            self.auth
                .create_app_password(&self.store, account, label, scopes, peer(), origin);
        created.await.expect("created").secret().to_string()
    }

    async fn sign_in(
        &self,
        login: &str,
        secret: &str,
        protocol: Protocol,
        client: IpAddr,
    ) -> Option<Authenticated> {
        let credential = Credential {
            login,
            password: Password::new(secret.to_owned()),
        };
        let client = Peer::direct(client);
        let asked = self
            .auth
            .authenticate(&self.store, credential, protocol, &client, &self.proof);
        match asked.await {
            Ok(signed_in) => Some(signed_in),
            Err(SignInError::Refused) => None,
            Err(error) => panic!("{error}"),
        }
    }

    /// Whether the shop signs in to send, from [`HERE`].
    async fn session(&self, secret: &str) -> Option<Authenticated> {
        self.sign_in(SHOP, secret, Protocol::Submission, HERE).await
    }

    pub(crate) async fn stop(self) {
        self.identities.finish().await;
        self.auth.finish().await;
        self.directory.finish().await;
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

#[tokio::test]
async fn an_identity_signs_in_to_send_while_it_is_active_and_from_its_sources() {
    let site = Site::new("sign-in");
    let server = site.first_start().await;
    server.create_shop().await;
    let (first, secret) = server.credential().await;
    let (_, second) = server.credential().await;
    for protocol in Protocol::ALL {
        let signed_in = server.sign_in(SHOP, &secret, protocol, HERE).await;
        assert_eq!(
            signed_in.is_some(),
            protocol == Protocol::Submission,
            "{protocol:?}"
        );
    }
    let id = server
        .identities
        .snapshot()
        .named(&shop())
        .expect("there")
        .0;
    let session = server.session(&secret).await.expect("signed in");
    assert_eq!(session.holder, Holder::SendingIdentity(id));

    server.suspend().await;
    assert!(session.grant.is_ended());
    assert!(server.session(&secret).await.is_none());
    server.resume().await;
    let session = server.session(&secret).await.expect("the same secret");

    server.allow(&["192.0.2.0/24"]).await;
    assert!(session.grant.is_ended(), "its sources changed");
    let session = server.session(&secret).await.expect("from its network");
    let elsewhere = server.sign_in(SHOP, &secret, Protocol::Submission, ELSEWHERE);
    assert!(elsewhere.await.is_none());

    let other = server.session(&second).await.expect("signed in");
    server.revoke(first).await;
    assert!(session.grant.is_ended() && !other.grant.is_ended());
    assert!(server.session(&secret).await.is_none());

    server.delete().await;
    assert!(other.grant.is_ended());
    assert!(server.session(&second).await.is_none());
    server.create_shop().await;
    assert!(
        server.session(&second).await.is_none(),
        "the name is of another now"
    );
    drop((session, other));
    server.stop().await;
}

#[tokio::test]
async fn an_account_and_an_identity_of_one_number_are_stopped_each_alone() {
    let site = Site::new("one-number");
    let server = site.first_start().await;
    let account = server.create_account().await;
    let of_account = server.app_password(account).await;
    server.create_shop().await;
    let id = server
        .identities
        .snapshot()
        .named(&shop())
        .expect("there")
        .0;
    assert_eq!(id.allocated(), account.allocated());
    let (_, secret) = server.credential().await;
    let submission = Protocol::Submission;
    for (login, secret) in [(USER, &secret), (SHOP, &of_account)] {
        let crossed = server.sign_in(login, secret, submission, HERE).await;
        assert!(crossed.is_none(), "{login}");
    }

    let user = server.sign_in(USER, &of_account, Protocol::Imap, HERE);
    let user = user.await.expect("signed in");
    assert!(matches!(user.holder, Holder::Account { account: of, .. } if of == account));
    let application = server.session(&secret).await.expect("signed in");
    server.suspend().await;
    assert!(application.grant.is_ended() && !user.grant.is_ended());
    server.resume().await;
    let application = server.session(&secret).await.expect("signed in");
    let address = Address::parse_typed(USER).expect("an address");
    server
        .directory
        .change_account(&server.store, peer(), AT, address, AccountChange::Suspend)
        .await
        .expect("suspended");
    assert!(user.grant.is_ended() && !application.grant.is_ended());
    drop((user, application));
    server.stop().await;
}

/// What stops an identity, in the middle of sign-ins.
#[derive(Clone, Copy, Debug)]
enum Stop {
    Suspension,
    OtherSources,
    Revocation,
    Deletion,
}

/// Whatever the order, no session is left once the stop is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_session_outlives_what_stops_the_identity_beside_its_sign_in() {
    let site = Site::new("race");
    let server = Arc::new(site.first_start().await);
    server.create_shop().await;
    for round in 0..5 {
        for stop in [
            Stop::Suspension,
            Stop::OtherSources,
            Stop::Revocation,
            Stop::Deletion,
        ] {
            let (id, secret) = server.credential().await;
            let sign_ins: Vec<_> = (0..4)
                .map(|_| {
                    let (server, secret) = (Arc::clone(&server), secret.clone());
                    tokio::spawn(async move { server.session(&secret).await })
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(round)).await;
            match stop {
                Stop::Suspension => server.suspend().await,
                Stop::OtherSources => server.allow(&["198.51.100.0/24"]).await,
                Stop::Revocation => server.revoke(id).await,
                Stop::Deletion => server.delete().await,
            }
            for sign_in in sign_ins {
                if let Some(session) = sign_in.await.expect("no panic") {
                    timeout(Duration::from_secs(10), session.grant.ended())
                        .await
                        .unwrap_or_else(|_| panic!("a session outlives the {stop:?}"));
                }
            }
            match stop {
                Stop::Suspension => server.resume().await,
                Stop::OtherSources => server.allow(&[]).await,
                Stop::Revocation => {}
                Stop::Deletion => server.create_shop().await,
            }
            if !matches!(stop, Stop::Deletion | Stop::Revocation) {
                server.revoke(id).await;
            }
        }
    }
    let server = Arc::into_inner(server).expect("the last holder");
    server.stop().await;
}

/// The version before had none of the tables of the Sending identities.
#[tokio::test]
async fn a_store_of_the_version_before_starts_and_gets_identities() {
    let site = Site::new("before");
    let server = site.first_start().await;
    let account = server.create_account().await;
    let of_account = server.app_password(account).await;
    let tables = [
        "sending_identities",
        "sending_identity_senders",
        "sending_identity_sources",
        "auth_sending_credentials",
        "auth_sending_sign_ins",
    ];
    for table in tables {
        let dropped = server
            .store
            .tamper(GLOBAL, format!("DROP TABLE {table}"))
            .await;
        dropped.expect("dropped");
    }
    let dropped = server
        .store
        .tamper(DatabaseName::Queue, "DROP TABLE sending_suppressions");
    dropped.await.expect("dropped");
    server.stop().await;

    let server = site.start().await;
    let user = server.sign_in(USER, &of_account, Protocol::Imap, HERE);
    let user = user.await.expect("the App password works");
    server.create_shop().await;
    let (_, secret) = server.credential().await;
    assert!(server.session(&secret).await.is_some());
    drop(user);
    server.stop().await;
}

//! What the route tests share: a store with the families the API needs and
//! a call without a socket.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use tabellarius_admin::{API_PREFIX, Admin, Labeling, Outbound, ShadowSource};
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_auth::{Auth, AuthFamily, BreachedPasswords};
use tabellarius_config::{Settings, SettingsBuilder, SettingsFamily};
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily, UsageHook};
use tabellarius_dnscheck::outbound::{Ipv6Site, Ipv6Watch, Sending};
use tabellarius_dnscheck::{Answer, Answering, Lookup, RecordType, Verifier};
use tabellarius_identity::{
    BounceKeys, DkimKeys, Identities, IdentityFamily, RemoveSuppressionList, uses_of_domain,
};
use tabellarius_queue::QueueFamily;
use tabellarius_spam::learning::{Learner, Reading};
use tabellarius_spam::metric::SPAM_METRIC;
use tabellarius_spam::reputation::{
    self, Ask, BlocklistAnswer, Pending, Question, Reputation, TestResult, Wanted,
};
use tabellarius_spam::{Lender, SpamFamily};
use tabellarius_store::test_families::{Alpha, Beta, GlobalNotes, test_master_keys};
use tabellarius_store::{
    IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::egress::reputation::{Asked, InstallType, Service, Switch};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::{ADMIN_REPLY_MAX_BYTES, SUPPRESSION_LIST_RETENTION};
use tabellarius_types::{Clock, ManualClock};
use tokio::sync::watch;
use tower::ServiceExt;

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        // Another store of the test may be closing still in the one before.
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("tabellarius-admin-{}-{number}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(path.join("data")).expect("scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub async fn open_store(Scratch(scratch): &Scratch, clock: Arc<ManualClock>) -> Arc<Store> {
    let keys = test_master_keys(&scratch.join("credentials")).expect("KEK");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<SettingsFamily>()
        .family::<AlertFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
        .family::<SpamFamily>()
        .family::<QueueFamily>()
        .family::<Alpha>()
        .family::<Beta>()
        .consumer(SPAM_METRIC)
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(GlobalNotes)
        .handler(CreateAccountStore)
        .owned_flow::<RemoveSuppressionList>()
        .build()
        .expect("intents");
    let data: &Path = &scratch.join("data");
    let store = Store::open_with_intents(data, keys, Arc::new(registry), Arc::new(intents), clock)
        .await
        .expect("opened");
    Arc::new(store)
}

/// A DNS that does not answer.
pub struct Down;

impl Lookup for Down {
    fn lookup<'a>(&'a self, _: &'a str, _: RecordType) -> Answering<'a> {
        Box::pin(async {
            Answer::Unavailable {
                reason: "no nameserver answers".to_owned(),
            }
        })
    }
}

/// The directory of `store`, on the server `mail.example.com`.
pub async fn directory(usage: Vec<UsageHook>, store: &Store) -> Arc<Directory> {
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let directory = Directory::load(server, usage, store).await.expect("loaded");
    Arc::new(directory)
}

/// What the API acts on: `store`, with the settings `settings` registers as
/// it holds them, a DNS that is [`Down`], no certificate and no mail that
/// may leave.
pub async fn admin(
    settings: SettingsBuilder,
    store: &Arc<Store>,
    clock: Arc<ManualClock>,
) -> Admin {
    let registry = settings.build().expect("valid");
    let (settings, _) = Settings::load(registry, store).await.expect("loaded");
    let directory = directory(vec![uses_of_domain], store).await;
    let identities = Arc::new(Identities::load(store).await.expect("loaded"));
    let bounce_keys = BounceKeys::load(store, clock.now_unix_ms()).await;
    let list = include_bytes!("../../../../tests/fixtures/password-list/list.bin");
    let breached = BreachedPasswords::from_bytes(list).expect("a list");
    let limits = tabellarius_auth::Limits::default;
    let auth = Auth::new(
        directory.clone(),
        identities.clone(),
        breached,
        clock.clone(),
        limits,
        |_, _| (),
    );
    let content_host = DomainName::parse("content.mail.example.com").expect("a name");
    let labeling = Labeling::new(store.clone(), clock.clone(), content_host, None, None);
    Admin {
        store: Arc::clone(store),
        settings: Arc::new(settings),
        auth: Arc::new(auth.expect("a key")),
        directory,
        identities,
        bounce_keys: Arc::new(bounce_keys.expect("loaded")),
        dkim: Arc::new(DkimKeys::default()),
        published_dkim: Arc::new(|_, _| {
            Box::pin(async { Err("no nameserver answers".to_owned()) })
        }),
        verifier: Verifier::new(|| Arc::new(Down)),
        clock: clock.clone(),
        started: Duration::ZERO,
        version: "1.2.3",
        certificates: Default::default(),
        internal_failures: Box::new(|| 0),
        reputation_services: Box::new(|_| Vec::new()),
        reputation: reputation(),
        setting_refusal: Box::new(|_, _| None),
        outbound: Outbound {
            key: "test.outbound",
            sending: Box::new(|| Sending::Off),
            sources: Box::new(Default::default),
            source_trouble: Box::new(|| None),
            ipv6: Arc::new(Ipv6Watch::new(Ipv6Site {
                mail_host: DomainName::parse("mail.example.com").expect("a name"),
                set: Box::new(|| None),
                route: Box::new(|| None),
                begin: Box::new(|| Arc::new(Down)),
                clock,
                changed: Box::new(|_| ()),
            })),
        },
        suppression_retention: Box::new(|| SUPPRESSION_LIST_RETENTION),
        shadow: ShadowSource {
            key: "test.shadow",
            read: Box::new(|| None),
            missed: Default::default(),
        },
        labeling: Arc::new(labeling.expect("a key")),
        forget_learning: {
            let learner = Arc::new(Learner::new(Arc::clone(store), Unread, || 1, |_, _| ()));
            Box::new(move |account, what, actor| {
                let learner = Arc::clone(&learner);
                Box::pin(async move { learner.forget(account, what, &actor).await })
            })
        },
    }
}

/// No message is read to be learned.
struct Unread;

impl Reading for Unread {
    type Turn = ();

    async fn turn(&self, _: usize) -> Option<()> {
        None
    }

    fn lender(&self) -> Arc<dyn Lender> {
        unreachable!("no message has its turn")
    }
}

/// Services that answer as they document, but for those named `spamcop`, which
/// refuses, and that list nothing.
pub struct Fixture;

/// The service of [`Fixture`] that fails its test.
pub const FAILING: &str = "spamcop";

impl Ask for Fixture {
    fn ready(&self) -> Pending<'_, ()> {
        Box::pin(async {})
    }

    fn test<'a>(
        &'a self,
        service: &'a Service,
        _: Option<&'a str>,
        _: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        Box::pin(async move {
            Some(match service.name() == FAILING {
                true => TestResult::ListsEverything,
                false => TestResult::Passed,
            })
        })
    }

    fn test_clean<'a>(
        &'a self,
        service: &'a Service,
        key: Option<&'a str>,
        asked: Asked,
    ) -> Pending<'a, Option<TestResult>> {
        self.test(service, key, asked)
    }

    fn ask<'a>(
        &'a self,
        _: &'a Service,
        _: Option<&'a str>,
        _: Question<'a>,
    ) -> Pending<'a, Option<BlocklistAnswer>> {
        Box::pin(async { Some(BlocklistAnswer::NotListed) })
    }
}

/// The services of a Personal server that has no key, asked through
/// [`Fixture`].
fn reputation() -> Arc<Reputation> {
    Arc::new(Reputation::new(reputation::Settings {
        catalog: Service::CATALOG,
        asks: Arc::new(Fixture),
        wanted: Box::new(|_| Wanted {
            install_type: InstallType::Personal,
            switch: Switch::Auto,
            key: None,
        }),
        changes: watch::Sender::new(0).subscribe(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(ManualClock::new(0)),
        is_hosted: Box::new(|_| false),
        counted: Box::new(|_, _| ()),
    }))
}

/// The answer of `router` to a request: its status, content type and body.
pub async fn call(router: Router, request: Request<Body>) -> (StatusCode, String, Vec<u8>) {
    let response: Response = router.oneshot(request).await.expect("infallible");
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().expect("text").to_owned())
        .unwrap_or_default();
    let status = response.status();
    let body = to_bytes(response.into_body(), ADMIN_REPLY_MAX_BYTES)
        .await
        .expect("body");
    (status, content_type, body.to_vec())
}

/// The URI of `path` of the API.
pub fn uri(path: &str) -> String {
    format!("{API_PREFIX}{path}")
}

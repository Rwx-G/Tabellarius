//! The job over a real store and a certification authority of its own.

mod alerts;
mod blame;
mod ca;
mod clocks;
mod dates;
mod in_use;
mod published;
mod replies;
mod restarts;
mod waits;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tabellarius_crypto::SigningKeyType;
use tabellarius_dns::{PublishedText, ServerSays, ServerText};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    Batch, DatabaseName, KeyringFamily, OpFamily, Registry, SequenceFamily, Store, StoreError,
};
use tabellarius_tls::{
    Certificates, ClientTls, PolicySource, PolicyText, ServerTls, Serves, TrustAnchors,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::{Alert, AlertKey, AlertKind, AlertSink};
use tabellarius_types::host::HostSet;
use tabellarius_types::limits::{
    ACME_NAME_LOSS_INTERVAL, ACME_NAME_RETRY_MAX, ACME_RETRY_MAX, ACME_RETRY_MIN,
};
use tabellarius_types::{Clock, ManualClock};
use tokio::io::duplex;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use self::ca::{ALPN, Ca, HTTP, Refusal, Sends, contains, name, refusal};
use crate::groups::GroupId;
use crate::stored::HeldRow;
use crate::{
    AcmeFamily, AcmeOp, Challenge, DEFAULT_KEY_TYPE, Environment, GroupStatus, Issuance,
    LookupError, Settings, State, Status, StoreCertificate, stored,
};

const AT: i64 = 1_796_515_200_000;
const MAIL: &str = "mail.example.com";
const CONTENT: &str = "content.mail.example.com";
const CONTACT: &str = "admin@example.com";
const BOTH: &[Challenge] = &[Challenge::TlsAlpn01, Challenge::Http01];

/// What the DNS has of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dns {
    Address,
    Absent,
    /// No answer can be had.
    Silent,
    /// The lookup panics.
    Panics,
}

/// The alerts of a host, which outlive its server as in the store.
#[derive(Default)]
struct Alerts(Mutex<AlertsOfHost>);

#[derive(Default)]
struct AlertsOfHost {
    open: Vec<Alert>,
    /// How many were raised, but for those that were open.
    raised: usize,
}

impl Alerts {
    fn open(&self, kind: AlertKind) -> Vec<Alert> {
        let alerts = self.0.lock().expect("sound");
        let open = alerts
            .open
            .iter()
            .filter(|alert| alert.key().kind() == kind);
        open.cloned().collect()
    }

    fn raised(&self) -> usize {
        self.0.lock().expect("sound").raised
    }
}

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        let mut alerts = self.0.lock().expect("sound");
        match alerts
            .open
            .iter_mut()
            .find(|open| open.key() == alert.key())
        {
            Some(open) if alert.text_follows() => *open = alert,
            Some(_) => {}
            None => {
                alerts.open.push(alert);
                alerts.raised += 1;
            }
        }
    }

    fn clear(&self, key: &AlertKey) {
        let mut alerts = self.0.lock().expect("sound");
        alerts.open.retain(|open| open.key() != *key);
    }
}

/// A host with its data directory, its DNS and its certification authority.
struct Site {
    root: PathBuf,
    ca: Arc<Ca>,
    clock: Arc<ManualClock>,
    settings: Arc<Mutex<Settings>>,
    changes: watch::Sender<u64>,
    hosts: watch::Sender<Arc<HostSet>>,
    /// What the DNS has of each name, nothing of the others.
    dns: Arc<Mutex<BTreeMap<String, Dns>>>,
    /// The addresses of the certification authority.
    ca_addresses: Arc<Mutex<Vec<IpAddr>>>,
    lookups: Arc<AtomicUsize>,
    /// The looks at the nameservers of a DNS record.
    looks: Arc<AtomicUsize>,
    alerts: Arc<Alerts>,
    /// The nameservers of these names do not answer for now.
    silent: Arc<Mutex<BTreeSet<String>>>,
    /// The last of `changes` before the job last read the settings, and
    /// before it last looked at the alerts, which each pass does once or
    /// twice.
    read: Arc<AtomicU64>,
    told: Arc<AtomicU64>,
    /// The attempts that gave a certificate, and the others.
    issued: Arc<AtomicUsize>,
    failed: Arc<AtomicUsize>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A server of a site.
struct Server {
    store: Arc<Store>,
    tls: Arc<ServerTls>,
    status: Status,
    job: JoinHandle<()>,
}

fn policy() -> PolicySource {
    Arc::new(PolicyText::default)
}

impl Site {
    async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "tabellarius-acme-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("data")).expect("created");
        let clock = Arc::new(ManualClock::new(AT));
        let ca = Ca::start(&root.join("anchors.pem"), &clock).await;
        let hosts = Arc::new(HostSet::new(name(MAIL)).expect("short enough"));
        Self {
            ca_addresses: Arc::new(Mutex::new(vec![ca.address.ip()])),
            settings: Arc::new(Mutex::new(Settings {
                contact: CONTACT.to_owned(),
                directory: ca.directory(),
                key_type: DEFAULT_KEY_TYPE.name().to_owned(),
                dns_names: String::new(),
            })),
            root,
            ca,
            clock,
            changes: watch::Sender::default(),
            hosts: watch::Sender::new(hosts),
            dns: Arc::new(Mutex::new(
                [MAIL, CONTENT, ca::HOST]
                    .map(|name| (name.to_owned(), Dns::Address))
                    .into(),
            )),
            lookups: Arc::default(),
            looks: Arc::default(),
            silent: Arc::default(),
            read: Arc::default(),
            told: Arc::default(),
            alerts: Arc::default(),
            issued: Arc::default(),
            failed: Arc::default(),
        }
    }

    async fn store(&self) -> Arc<Store> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AcmeFamily>()
            .build()
            .expect("registry");
        let keys = test_master_keys(&self.root.join("credentials")).expect("KEK");
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        let store = Store::open(self.root.join("data"), keys, Arc::new(registry), clock).await;
        Arc::new(store.expect("opened"))
    }

    /// Starts a server that can answer `challenges`.
    async fn start(&self, challenges: &[Challenge]) -> Server {
        self.start_on(self.store().await, challenges).await
    }

    async fn start_on(&self, store: Arc<Store>, challenges: &[Challenge]) -> Server {
        let (issuance, tls) = self.issuance(&store, challenges).await;
        Server {
            store,
            tls,
            status: issuance.status(),
            job: tokio::spawn(issuance.run()),
        }
    }

    /// The job of a server on `store`, before it begins.
    async fn issuance(
        &self,
        store: &Arc<Store>,
        challenges: &[Challenge],
    ) -> (Issuance, Arc<ServerTls>) {
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        let certificates = Arc::new(Certificates::default());
        let tls = Arc::new(ServerTls::new(
            policy(),
            Arc::clone(&clock),
            Arc::clone(&certificates),
        ));
        let (dns, lookups) = (Arc::clone(&self.dns), Arc::clone(&self.lookups));
        let ca_addresses = Arc::clone(&self.ca_addresses);
        let settings = Arc::clone(&self.settings);
        let (issued, failed) = (Arc::clone(&self.issued), Arc::clone(&self.failed));
        let (ca, open) = (Arc::clone(&self.ca), Arc::clone(&self.alerts));
        let (looks, silent) = (Arc::clone(&self.looks), Arc::clone(&self.silent));
        let (read, told) = (Arc::clone(&self.read), Arc::clone(&self.told));
        let (at_read, at_told) = (self.changes.subscribe(), self.changes.subscribe());
        let environment = Environment {
            store: Arc::clone(store),
            lookup: Arc::new(move |name| {
                let known = dns.lock().expect("sound").get(name.as_str()).copied();
                let mut addresses = vec![IpAddr::from([192, 0, 2, 1])];
                if name.as_str() == ca::HOST {
                    addresses.clone_from(&ca_addresses.lock().expect("sound"));
                } else {
                    lookups.fetch_add(1, Ordering::Relaxed);
                }
                Box::pin(async move {
                    match known.unwrap_or(Dns::Absent) {
                        Dns::Address => Ok(addresses),
                        Dns::Absent => Err(LookupError::Absent),
                        Dns::Silent => Err(LookupError::NoAnswer("no nameserver".to_owned())),
                        Dns::Panics => panic!("a lookup of the tests"),
                    }
                })
            }),
            server: Arc::clone(&tls),
            client: ClientTls::new(policy(), Arc::clone(&clock)),
            certificates,
            clock,
            settings: Arc::new(move || {
                read.store(*at_read.borrow(), Ordering::Relaxed);
                settings.lock().expect("sound").clone()
            }),
            challenges: challenges.to_vec(),
            trust_anchors: Some(self.root.join("anchors.pem")),
            attempted: Box::new(move |gave| {
                let counted = if gave { &issued } else { &failed };
                counted.fetch_add(1, Ordering::Relaxed);
            }),
            published: Arc::new(move |name, _| {
                looks.fetch_add(1, Ordering::Relaxed);
                let (ca, silent) = (Arc::clone(&ca), Arc::clone(&silent));
                Box::pin(async move {
                    while silent.lock().expect("sound").contains(&name) {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    let known = ca.state().records.get(&name).cloned();
                    let known = known.unwrap_or_else(|| {
                        let nothing = ServerSays::Values(Vec::new());
                        vec![
                            ("ns1.example.net", nothing.clone()),
                            ("ns2.example.net", nothing),
                        ]
                    });
                    let servers = known.into_iter().map(|(server, says)| ServerText {
                        server: server.to_owned(),
                        says,
                    });
                    let servers = servers.collect();
                    Ok(PublishedText { name, servers })
                })
            }),
            alerts: Arc::clone(&self.alerts) as Arc<dyn AlertSink>,
            open_alerts: Box::new(move |kind| {
                told.store(*at_told.borrow(), Ordering::Relaxed);
                open.open(kind).iter().map(Alert::key).collect()
            }),
        };
        let issuance = Issuance::load(
            environment,
            self.hosts.subscribe(),
            self.changes.subscribe(),
        )
        .await
        .expect("loaded");
        self.ca
            .verify_on(issuance.http_challenges(), Arc::clone(&tls));
        (issuance, tls)
    }

    /// Wakes the job, and waits until it has done all there is to do now.
    async fn settled(&self) {
        // A pass looks at the alerts once or twice: of five times in a row, a
        // whole pass is between the first and the last.
        for _ in 0..5 {
            self.seen_by(&self.told).await;
        }
    }

    /// The same in the middle of an attempt, which looks at the settings.
    async fn settings_seen(&self) {
        for _ in 0..2 {
            self.seen_by(&self.read).await;
        }
    }

    async fn seen_by(&self, last: &AtomicU64) {
        self.changes.send_modify(|count| *count += 1);
        let change = *self.changes.borrow();
        until(|| (last.load(Ordering::Relaxed) >= change).then_some(())).await;
    }

    fn set(&self, change: impl FnOnce(&mut Settings)) {
        change(&mut self.settings.lock().expect("sound"));
        self.changes.send_modify(|count| *count += 1);
    }

    /// Lets `time` pass, and wakes the job, whose sleep is on another clock.
    fn elapse(&self, time: Duration) {
        self.clock.elapse(time);
        self.changes.send_modify(|count| *count += 1);
    }

    fn dns(&self, name: &str, has: Dns) {
        let mut dns = self.dns.lock().expect("sound");
        dns.insert(name.to_owned(), has);
    }

    fn has_address(&self, name: &str, has_one: bool) {
        self.dns(name, if has_one { Dns::Address } else { Dns::Absent });
    }

    /// Serves the Hosted domain `domain` with the names `clients`, which all
    /// have an address, and the server itself.
    fn host(&self, domain: &str, clients: &[&str]) {
        self.host_but(domain, clients, &[]);
    }

    /// The same, but for what the DNS has of `others`.
    fn host_but(&self, domain: &str, clients: &[&str], others: &[(&str, Dns)]) {
        self.host_all(&[(domain, clients)], others);
    }

    /// The same with several domains.
    fn host_all(&self, domains: &[(&str, &[&str])], others: &[(&str, Dns)]) {
        let mut hosts = HostSet::new(name(MAIL)).expect("short enough");
        for (domain, clients) in domains {
            for name in ["mta-sts", "autoconfig"] {
                self.has_address(&format!("{name}.{domain}"), true);
            }
            for client in *clients {
                self.has_address(client, true);
            }
            let clients = clients.iter().map(|client| name(client)).collect();
            hosts
                .add_domain(&name(domain), &clients)
                .expect("short enough");
        }
        for (name, has) in others {
            self.dns(name, *has);
        }
        self.hosts.send_replace(Arc::new(hosts));
    }

    fn orders(&self) -> usize {
        self.ca.state().orders.len()
    }

    /// How many requests the certification authority got that start with
    /// `start`.
    fn asked(&self, start: &str) -> usize {
        let state = self.ca.state();
        let asked = state.requests.iter();
        asked.filter(|request| request.starts_with(start)).count()
    }

    /// Once `times` attempts gave nothing.
    async fn failed(&self, times: usize) {
        until(|| (self.failed.load(Ordering::Relaxed) >= times).then_some(())).await;
        assert_eq!(self.failed.load(Ordering::Relaxed), times);
    }

    /// Lets all but the last second of `wait` pass, in which nothing is
    /// ordered, then that second.
    async fn nothing_before(&self, wait: Duration) {
        let ended = || {
            let given = self.issued.load(Ordering::Relaxed);
            given + self.failed.load(Ordering::Relaxed)
        };
        let before = ended();
        self.elapse(wait - Duration::from_secs(1));
        self.settled().await;
        assert_eq!(ended(), before, "too early");
        self.elapse(Duration::from_secs(1));
    }

    /// Whether a client that trusts the certification authority gets a
    /// certificate for `host`, and which.
    async fn served(&self, server: &Server, host: &str) -> Option<Vec<u8>> {
        self.served_at(server, host, self.clock.now_unix_ms()).await
    }

    /// The same for a client whose clock says `now_unix_ms`.
    async fn served_at(&self, server: &Server, host: &str, now_unix_ms: i64) -> Option<Vec<u8>> {
        self.shown_at(server, Serves::Https, host, now_unix_ms)
            .await
    }

    /// The same for what the server `serves`.
    async fn shown_at(
        &self,
        server: &Server,
        serves: Serves<'_>,
        host: &str,
        now_unix_ms: i64,
    ) -> Option<Vec<u8>> {
        let anchors = TrustAnchors::read(&self.root.join("anchors.pem"))
            .await
            .expect("anchors");
        let client = ClientTls::new(policy(), Arc::new(ManualClock::new(now_unix_ms)));
        let (near, far) = duplex(64 * 1024);
        let (_, connected) = tokio::join!(
            server.tls.accept(far, serves),
            client.connect(&anchors, host, near)
        );
        let connected = connected.ok()?;
        let shown = connected.get_ref().1.peer_certificates()?.first()?;
        Some(shown.to_vec())
    }
}

/// How long what has to come may take. The clock of the server is by hand, so
/// nothing of it is late or early by this: it ends a test that would wait for
/// ever, and has to outlast a disk that syncs nothing for a while.
const PATIENCE: Duration = Duration::from_secs(120);

/// What `condition` finds, once it does.
async fn found<T>(mut condition: impl FnMut() -> Option<T>) -> T {
    loop {
        if let Some(found) = condition() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits until `condition` holds.
async fn until<T>(condition: impl FnMut() -> Option<T>) -> T {
    let waiting = tokio::time::timeout(PATIENCE, found(condition));
    waiting.await.expect("it comes to hold")
}

impl Server {
    /// The group `group` once `condition` holds for it.
    async fn once(&self, group: &str, condition: impl Fn(&GroupStatus) -> bool) -> GroupStatus {
        let waiting = found(|| self.group(group).filter(&condition));
        let status = tokio::time::timeout(PATIENCE, waiting).await;
        status.unwrap_or_else(|_| {
            panic!("it does not come to hold: {:#?}", self.status.groups());
        })
    }

    fn group(&self, group: &str) -> Option<GroupStatus> {
        let mut groups = self.status.groups().into_iter();
        groups.find_map(|(_, status)| (status.group == group).then_some(status))
    }

    /// The group of the server, once `condition` holds for it.
    async fn own(&self, condition: impl Fn(&GroupStatus) -> bool) -> GroupStatus {
        self.once("server", condition).await
    }

    async fn issued(&self) -> GroupStatus {
        self.own(|group| group.state == State::Issued).await
    }

    /// Once the job has nothing left to do for now.
    async fn waiting(&self) -> GroupStatus {
        self.own(|group| matches!(group.state, State::Waiting { .. }) && !is_new(group))
            .await
    }

    async fn stop(self) {
        self.job.abort();
        let _ = self.job.await;
        let store = Arc::into_inner(self.store).expect("the job let the store go");
        store.close().await.expect("closed");
    }
}

fn is_new(group: &GroupStatus) -> bool {
    group.last_attempt.is_none() && group.left_out.is_empty()
}

fn error_of(group: &GroupStatus) -> &str {
    let attempt = group.last_attempt.as_ref().expect("an attempt");
    attempt.error.as_deref().expect("it failed")
}

fn has_failed(group: &GroupStatus) -> bool {
    let attempt = group.last_attempt.as_ref();
    attempt.is_some_and(|attempt| attempt.error.is_some())
}

/// Until when the certificate of `group` is valid.
fn expiry(group: &GroupStatus) -> i64 {
    let certificate = group.certificate.as_ref().expect("a certificate");
    certificate.expires_at_unix_ms
}

fn is_issued(group: &GroupStatus) -> bool {
    group.state == State::Issued
}

fn waits_for(group: &GroupStatus) -> &str {
    match &group.state {
        State::Waiting { reason } => reason,
        state => panic!("{state:?}"),
    }
}

fn names_of(group: &GroupStatus) -> Vec<&str> {
    let certificate = group.certificate.as_ref().expect("a certificate");
    certificate.names.iter().map(String::as_str).collect()
}

fn left_out(group: &GroupStatus) -> Vec<&str> {
    group.left_out.iter().map(|out| out.name.as_str()).collect()
}

async fn logged_ops(store: &Store) -> usize {
    let logged = store.recorded_oplog(DatabaseName::Global).await;
    logged.expect("read").len()
}

#[tokio::test]
async fn a_first_certificate_is_ordered_stored_and_served() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let group = server.issued().await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    let certificate = group.certificate.expect("one");
    assert_eq!(certificate.key_type, DEFAULT_KEY_TYPE.name());
    assert_eq!(certificate.issued_at_unix_ms, AT);
    assert_eq!(group.last_attempt.expect("one").error, None);
    let shown = site.served(&server, MAIL).await.expect("served");
    assert_eq!(site.served(&server, CONTENT).await.as_ref(), Some(&shown));
    assert_eq!(site.served(&server, "other.example.com").await, None);
    {
        let state = site.ca.state();
        assert_eq!(state.contacts, [format!("mailto:{CONTACT}")]);
        let methods: BTreeSet<_> = state.verified.iter().map(|(_, kind)| *kind).collect();
        assert_eq!(methods, [ALPN].into());
    }

    // The next start serves it without asking anybody.
    server.stop().await;
    let asked = site.ca.state().requests.len();
    let server = site.start(BOTH).await;
    assert_eq!(site.served(&server, MAIL).await, Some(shown));
    server.issued().await;
    assert_eq!(site.ca.state().requests.len(), asked);
    server.stop().await;
}

#[tokio::test]
async fn nobody_is_contacted_before_a_contact_is_set() {
    let site = Site::new().await;
    site.set(|settings| settings.contact.clear());
    let server = site.start(BOTH).await;
    let group = server
        .own(|group| matches!(group.state, State::Waiting { .. }))
        .await;
    let State::Waiting { reason } = group.state else {
        panic!("waiting")
    };
    assert!(reason.contains("acme.contact"), "{reason}");
    site.elapse(ACME_RETRY_MAX);
    site.settled().await;
    assert_eq!(site.ca.state().requests, [""; 0]);
    assert_eq!(site.lookups.load(Ordering::Relaxed), 0);

    site.set(|settings| settings.contact = CONTACT.to_owned());
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn the_challenge_is_the_one_an_open_listener_answers() {
    for (challenge, kind) in [(Challenge::TlsAlpn01, ALPN), (Challenge::Http01, HTTP)] {
        let site = Site::new().await;
        let server = site.start(&[challenge]).await;
        server.issued().await;
        let verified = site.ca.state().verified.clone();
        assert_eq!(verified.len(), 2);
        assert!(
            verified.iter().all(|(_, used)| *used == kind),
            "{verified:?}"
        );
        server.stop().await;
    }
}

#[tokio::test]
async fn without_a_listener_nothing_is_ordered_and_the_state_says_so() {
    let site = Site::new().await;
    let server = site.start(&[]).await;
    let group = server
        .own(|group| matches!(group.state, State::Waiting { .. }))
        .await;
    let State::Waiting { reason } = group.state else {
        panic!("waiting")
    };
    assert!(reason.contains("https listener"), "{reason}");
    assert_eq!(site.ca.state().requests, [""; 0]);
    server.stop().await;
}

#[tokio::test]
async fn the_other_challenge_is_tried_after_the_first_failed() {
    let site = Site::new().await;
    site.ca.state().unreachable.insert((MAIL.to_owned(), ALPN));
    let server = site.start(BOTH).await;
    let group = server.issued().await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    assert_eq!(
        site.ca.state().verified,
        [(CONTENT.to_owned(), ALPN), (MAIL.to_owned(), HTTP)]
    );
    server.stop().await;
}

#[tokio::test]
async fn a_name_without_an_address_is_left_out_and_asked_again() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    let group = server.own(|group| group.certificate.is_some()).await;
    assert_eq!(names_of(&group), [MAIL]);
    assert_eq!(left_out(&group), [CONTENT]);
    assert!(group.left_out[0].reason.contains("no address"));
    assert!(matches!(group.state, State::Waiting { .. }));
    site.served(&server, MAIL).await.expect("served");
    assert_eq!(site.served(&server, CONTENT).await, None);

    // Still absent: asked again, without an order.
    let asked = site.lookups.load(Ordering::Relaxed);
    site.elapse(ACME_NAME_RETRY_MAX);
    until(|| (site.lookups.load(Ordering::Relaxed) > asked).then_some(())).await;
    assert_eq!(site.orders(), 1);

    site.has_address(CONTENT, true);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.issued().await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    site.served(&server, CONTENT).await.expect("served");
    server.stop().await;
}

#[tokio::test]
async fn a_name_the_authority_refuses_does_not_hold_the_mail_host_back() {
    let site = Site::new().await;
    for kind in [ALPN, HTTP] {
        let mut state = site.ca.state();
        state.unreachable.insert((CONTENT.to_owned(), kind));
    }
    let server = site.start(BOTH).await;
    let group = server.own(|group| group.certificate.is_some()).await;
    assert_eq!(names_of(&group), [MAIL]);
    assert_eq!(left_out(&group), [CONTENT]);
    let reason = &group.left_out[0].reason;
    assert!(reason.contains("HTTP-01 failed"), "{reason}");
    // It repeated the answer it expected.
    assert!(reason.contains("<challenge response>"), "{reason}");
    for response in &site.ca.state().responses {
        assert!(!reason.contains(response), "{reason}");
    }

    // Refused again: the same certificate is not ordered again.
    let chains = |site: &Site| {
        let state = site.ca.state();
        state
            .requests
            .iter()
            .filter(|request| request.contains("/finalize/"))
            .count()
    };
    assert_eq!(chains(&site), 1);
    site.elapse(ACME_RETRY_MIN);
    until(|| (site.failed.load(Ordering::Relaxed) == 1).then_some(())).await;
    assert_eq!(chains(&site), 1);
    let before = site.orders();
    site.elapse(ACME_RETRY_MIN);
    site.settled().await;
    assert_eq!(site.orders(), before, "the wait doubled");

    site.ca.state().unreachable.clear();
    site.elapse(ACME_RETRY_MIN);
    let group = server.issued().await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    server.stop().await;
}

#[tokio::test]
async fn a_new_name_gets_a_certificate_without_a_restart() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let before = site.served(&server, MAIL).await;

    let client = "imap.example.org";
    let domain = name("example.org");
    for name in [client, "mta-sts.example.org", "autoconfig.example.org"] {
        site.has_address(name, true);
    }
    let mut hosts = HostSet::clone(&site.hosts.borrow());
    hosts
        .add_domain(&domain, &[name(client)].into())
        .expect("short enough");
    site.hosts.send_replace(Arc::new(hosts));
    let of_domain = until(|| {
        let group = server.group("example.org")?;
        (group.state == State::Issued).then_some(group)
    })
    .await;
    assert_eq!(names_of(&of_domain).len(), 3);
    site.served(&server, client).await.expect("served");
    assert_eq!(site.served(&server, MAIL).await, before, "left alone");

    // A domain that is gone takes its certificate and its key along.
    let hosts = HostSet::new(name(MAIL)).expect("short enough");
    site.hosts.send_replace(Arc::new(hosts));
    until(|| server.group("example.org").is_none().then_some(())).await;
    until(|| (site.issued.load(Ordering::Relaxed) == 2).then_some(())).await;
    assert_eq!(site.served(&server, client).await, None);
    let stored = stored::certificates(&server.store).await.expect("read");
    assert_eq!(stored.held.len(), 1);
    server.stop().await;
}

#[tokio::test]
async fn a_replacement_that_loses_a_name_waits() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let mut hosts = HostSet::clone(&site.hosts.borrow());
    let domain = name("example.org");
    for name in ["mta-sts.example.org", "autoconfig.example.org"] {
        site.has_address(name, true);
    }
    hosts.add_domain(&domain, &[].into()).expect("short enough");
    site.hosts.send_replace(Arc::new(hosts.clone()));
    until(|| (server.group("example.org")?.state == State::Issued).then_some(())).await;

    site.has_address("autoconfig.example.org", false);
    site.has_address("imap.example.org", true);
    hosts
        .add_domain(&domain, &[name("imap.example.org")].into())
        .expect("short enough");
    let orders = site.orders();
    site.hosts.send_replace(Arc::new(hosts));
    let reason = until(|| match server.group("example.org")?.state {
        State::Waiting { reason } if reason.contains("would lose") => Some(reason),
        _ => None,
    })
    .await;
    assert!(reason.contains("autoconfig.example.org"), "{reason}");
    assert_eq!(site.orders(), orders);

    site.elapse(ACME_NAME_LOSS_INTERVAL);
    let group = until(|| {
        let group = server.group("example.org")?;
        names_of(&group)
            .contains(&"imap.example.org")
            .then_some(group)
    })
    .await;
    assert!(!names_of(&group).contains(&"autoconfig.example.org"));
    server.stop().await;
}

fn problem(detail: &str) -> Refusal {
    refusal(403, "rejectedIdentifier", detail, None)
}

#[tokio::test]
async fn a_refusal_keeps_the_certificate_in_use_and_is_tried_again_later() {
    let html = |status, retry_after| Refusal {
        status,
        retry_after,
        content: "text/html",
        body: "<html>down</html>".to_owned(),
    };
    let limited = refusal(429, "rateLimited", "too many", Some("7200"));
    for (refusal, told, wait) in [
        (html(500, None), "500", ACME_RETRY_MIN),
        (html(503, Some("7200")), "503", Duration::from_secs(7200)),
        (html(302, None), "redirection", ACME_RETRY_MIN),
        (limited, "too many", Duration::from_secs(7200)),
    ] {
        let site = Site::new().await;
        site.has_address(CONTENT, false);
        let server = site.start(BOTH).await;
        server.own(|group| group.certificate.is_some()).await;
        let before = site.served(&server, MAIL).await.expect("served");

        site.ca.state().refuses.insert("order", refusal);
        site.has_address(CONTENT, true);
        site.elapse(ACME_NAME_RETRY_MAX);
        let failed = |times| {
            let failed = Arc::clone(&site.failed);
            until(move || (failed.load(Ordering::Relaxed) == times).then_some(()))
        };
        failed(1).await;
        let group = server.waiting().await;
        assert!(error_of(&group).contains(told), "{group:?}");
        assert_eq!(names_of(&group), [MAIL]);
        assert_eq!(site.served(&server, MAIL).await, Some(before));

        let asked = |site: &Site| {
            let state = site.ca.state();
            let orders = state.requests.iter();
            orders.filter(|request| *request == "POST /order").count()
        };
        let orders = asked(&site);
        site.elapse(wait - Duration::from_secs(1));
        site.settled().await;
        assert_eq!(asked(&site), orders, "{told}: too early");
        site.elapse(Duration::from_secs(1));
        failed(2).await;
        assert_eq!(asked(&site), orders + 1);

        site.ca.state().refuses.clear();
        site.elapse(wait.max(ACME_RETRY_MIN * 2));
        server.issued().await;
        server.stop().await;
    }
}

#[tokio::test]
async fn an_authority_that_is_down_is_one_failure_of_every_group() {
    let site = Site::new().await;
    let mut hosts = HostSet::new(name(MAIL)).expect("short enough");
    let domain = name("example.org");
    hosts.add_domain(&domain, &[].into()).expect("short enough");
    site.has_address("mta-sts.example.org", true);
    site.hosts.send_replace(Arc::new(hosts));
    // A port nobody listens on.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
    let port = closed.local_addr().expect("bound").port();
    drop(closed);
    let right = site.ca.directory();
    site.set(|settings| settings.directory = format!("https://{}:{port}/directory", ca::HOST));
    let server = site.start(BOTH).await;
    let group = server.own(|group| group.last_attempt.is_some()).await;
    assert!(error_of(&group).contains("cannot connect"), "{group:?}");
    let other = until(|| {
        server
            .group("example.org")
            .filter(|group| group.last_attempt.is_some())
    });
    assert_eq!(error_of(&other.await), error_of(&group));
    site.settled().await;
    assert_eq!(site.failed.load(Ordering::Relaxed), 1);

    // Another directory is tried at once, with an account of its own.
    site.set(|settings| settings.directory = right);
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn a_wrong_answer_stores_nothing_and_counts_as_a_failure() {
    for (sends, told) in [
        (Sends::OfAnotherKey, "not for the key"),
        (Sends::WithoutTheNames, "does not have the name"),
        (
            Sends::TooLong,
            "the answer of the certification authority is longer than",
        ),
        (Sends::NotPem, "is empty"),
    ] {
        let site = Site::new().await;
        site.ca.state().sends = sends;
        let server = site.start(BOTH).await;
        let group = server.own(|group| group.last_attempt.is_some()).await;
        assert!(error_of(&group).contains(told), "{sends:?}: {group:?}");
        assert_eq!(group.certificate, None);
        assert_eq!(site.failed.load(Ordering::Relaxed), 1);
        assert_eq!(site.served(&server, MAIL).await, None);
        let stored = stored::certificates(&server.store).await.expect("read");
        assert!(stored.held.is_empty() && stored.unusable.is_empty());

        site.ca.state().sends = Sends::Certificate;
        site.elapse(ACME_RETRY_MIN);
        server.issued().await;
        server.stop().await;
    }
}

#[tokio::test]
async fn another_type_of_key_is_for_the_next_certificate() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    let other = SigningKeyType::EcdsaP384.name();
    site.set(|settings| settings.key_type = other.to_owned());
    site.settled().await;
    let key_type = |group: &GroupStatus| group.certificate.as_ref().expect("one").key_type;
    assert_eq!(
        key_type(&server.group("server").expect("it")),
        DEFAULT_KEY_TYPE.name()
    );
    assert_eq!(site.orders(), 1);

    site.has_address(CONTENT, true);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.issued().await;
    assert_eq!(key_type(&group), other);
    site.served(&server, MAIL).await.expect("served");
    server.stop().await;
}

/// Commits `op` as another build, or a hand on the database, could have.
async fn submit(store: &Store, op: AcmeOp) -> Result<(), StoreError> {
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    batch.push::<AcmeFamily>(op);
    store.submit(DatabaseName::Global, batch).await.map(drop)
}

#[tokio::test]
async fn keys_are_sealed_again_so_a_generation_can_retire() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let store = Arc::clone(&server.store);
    let first = store.newest_server_dek_generation().expect("one");
    store.rotate_server_dek().await.expect("rotated");
    assert!(matches!(
        store.retire_server_dek(first).await,
        Err(StoreError::ServerDekNamed { .. })
    ));
    let before = logged_ops(&store).await;
    site.elapse(ACME_NAME_RETRY_MAX);
    let sealed = async {
        while logged_ops(&store).await < before + 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(PATIENCE, sealed)
        .await
        .expect("the account and the certificate");
    store.retire_server_dek(first).await.expect("retired");

    // An op sealed before the retirement comes too late.
    let late = submit(
        &store,
        AcmeOp::StoreAccount(crate::StoreAccount {
            directory: "https://acme.example.com/".to_owned(),
            key_generation: first.get(),
            sealed_key: vec![1],
        }),
    );
    assert!(late.await.is_err());
    drop(store);
    server.stop().await;

    let orders = site.orders();
    let server = site.start(BOTH).await;
    site.served(&server, MAIL).await.expect("served");
    assert_eq!(site.orders(), orders);
    server.stop().await;
}

#[tokio::test]
async fn a_contact_that_changes_is_told_and_one_refused_is_not_shown() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    site.ca.state().refuses_contacts = true;
    site.has_address(CONTENT, true);
    let other = "postmaster@example.com";
    site.clock.elapse(ACME_NAME_RETRY_MAX);
    site.set(|settings| settings.contact = other.to_owned());
    let group = server
        .own(|group| {
            let attempt = group.last_attempt.as_ref();
            attempt.is_some_and(|attempt| attempt.error.is_some())
        })
        .await;
    let error = error_of(&group);
    assert!(error.contains("invalidContact"), "{error}");
    assert!(!error.contains("postmaster"), "{error}");

    site.ca.state().refuses_contacts = false;
    site.elapse(ACME_RETRY_MIN);
    server.issued().await;
    {
        let state = site.ca.state();
        let told = [CONTACT, other].map(|contact| format!("mailto:{contact}"));
        assert_eq!(state.contacts, told);
        assert_eq!(state.accounts.len(), 1, "the account stays");
    }
    server.stop().await;
}

/// What the events of every test write.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    /// The one of the process: one of a thread alone misses the events whose
    /// place in the code another test reaches first. A test that reads it
    /// looks for what no other one writes.
    fn start() -> &'static Self {
        static LOG: OnceLock<Log> = OnceLock::new();
        LOG.get_or_init(|| {
            let log = Log::default();
            let output = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || output.clone())
                .finish();
            tracing::subscriber::set_global_default(subscriber).expect("the only one");
            log
        })
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("unpoisoned").clone()
    }

    /// The lines with every one of `parts`.
    fn lines(&self, parts: &[&str]) -> usize {
        let bytes = self.bytes();
        let text = String::from_utf8_lossy(&bytes);
        let has_all = |line: &&str| parts.iter().all(|part| line.contains(part));
        text.lines().filter(has_all).count()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("unpoisoned").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn nothing_stored_nor_logged_holds_a_key() {
    let site = Site::new().await;
    let log = Log::start();
    // The log holds what an authority answers to a failed attempt, but the
    // contact it repeats.
    let refusal = "said in this test alone to ";
    let told = problem(&format!("{refusal}{CONTACT}"));
    site.ca.state().refuses.insert("order", told);
    let server = site.start(BOTH).await;
    server.waiting().await;
    let refused = Arc::clone(&site.failed);
    until(move || (refused.load(Ordering::Relaxed) == 1).then_some(())).await;
    site.ca.state().refuses.clear();
    site.elapse(ACME_RETRY_MIN);
    server.issued().await;
    // One that waits for a DNS record, beside a certificate kept for it.
    let (domain, imap) = ("example.org", "imap.example.org");
    site.host(domain, &[imap]);
    server
        .once(domain, |group| group.state == State::Issued)
        .await;
    site.ca.state().forgets_names = true;
    site.set(|settings| settings.dns_names = imap.to_owned());
    site.host(domain, &[imap, "smtp.example.org"]);
    server
        .once(domain, |group| {
            !group.records.is_empty() && !names_of(group).contains(&imap)
        })
        .await;
    server.stop().await;
    let log = log.bytes();
    for told in [refusal, "a certificate was issued"] {
        assert!(contains(&log, told.as_bytes()), "{told}");
    }
    for hidden in [CONTACT, "token-"] {
        assert!(!contains(&log, hidden.as_bytes()), "the log holds {hidden}");
    }
    let store = site.store().await;
    let directory = site.ca.directory();
    let account = stored::account_key(&store, &directory, AT).await;
    let account = account.expect("stored");
    let certificates = stored::certificates(&store).await.expect("read");
    let held = certificates.held.values().chain(certificates.kept.values());
    let held = held.map(|held| &*held.key);
    let keys: Vec<Vec<u8>> = held
        .chain([&account])
        .map(|key| {
            // The scalar, which follows the head of the PKCS#8 form. The head
            // is the same for every key, what comes after it can hold any two
            // bytes.
            let scalar = |pkcs8: &[u8]| {
                let at = pkcs8.windows(2).position(|head| head == [4, 32]);
                let start = at.expect("a P-256 key") + 2;
                pkcs8[start..start + 32].to_vec()
            };
            key.lend_pkcs8(scalar).expect("lent")
        })
        .collect();
    assert_eq!(keys.len(), 4);
    let stored = above_the_page_encryption(&store).await;
    // The value of the record is public, what it is made from is not.
    assert!(!contains(&stored, b"token-"), "the store holds an answer");
    assert!(
        contains(&stored, MAIL.as_bytes()),
        "the certificate is read"
    );
    let store = Arc::into_inner(store).expect("held here alone");
    store.close().await.expect("closed");

    let mut files = 0;
    let mut directories = vec![site.root.join("data")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).expect("listed") {
            let path = entry.expect("listed").path();
            if path.is_dir() {
                directories.push(path);
                continue;
            }
            let content = std::fs::read(&path).expect("read");
            files += 1;
            for key in &keys {
                assert!(!contains(&content, key), "{} holds a key", path.display());
            }
        }
    }
    for key in &keys {
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        let list = format!("{key:?}");
        for form in [
            &key[..],
            hex.as_bytes(),
            list.trim_matches(['[', ']']).as_bytes(),
        ] {
            assert!(!contains(&log, form), "the log holds a key");
            assert!(!contains(&stored, form), "the store holds a key");
        }
    }
    assert!(files >= 3, "{files} files");
}

/// Every value of the tables of the family and of the op log, as SQLite
/// gives it once the pages are decrypted.
async fn above_the_page_encryption(store: &Store) -> Vec<u8> {
    let tables = AcmeFamily::TABLES.iter().map(|table| table.name);
    let mut values = Vec::new();
    for table in tables.chain(["oplog"]) {
        let read = store.read(DatabaseName::Global, move |connection| {
            let columns: Vec<String> = connection
                .prepare("SELECT name FROM pragma_table_info(?1)")?
                .query_map([table], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            let mut values = Vec::new();
            for column in columns {
                let read = format!("SELECT CAST({column} AS BLOB) FROM {table}");
                let read: Vec<Option<Vec<u8>>> = connection
                    .prepare(&read)?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                values.extend(read.into_iter().flatten().flatten());
            }
            Ok(values)
        });
        let read = read.await.expect("read");
        assert!(!read.is_empty(), "{table} holds a row");
        values.extend(read);
    }
    values
}

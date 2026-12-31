//! The issuance job: which group is ordered now, and what is known of each.

mod shown;
mod waiting;

use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tabellarius_crypto::KeyGeneration;
use tabellarius_dns::LookupError;
use tabellarius_store::{Store, StoreError};
use tabellarius_tls::{Certificates, ClientTls, ServerTls};
use tabellarius_types::Clock;
use tabellarius_types::alert::{AlertKey, AlertKind, AlertSink};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::{
    ACME_NAME_LOSS_INTERVAL, ACME_NAME_RETRY_MAX, ACME_RETRY_MIN, CERTIFICATE_BACKDATED_MAX,
};
use tabellarius_types::utc::Utc;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::client::{CaClient, Lookup};
use crate::dns01::Published;
use crate::groups::{GroupId, groups};
use crate::http01::HttpChallenges;
use crate::ops::{AcmeOp, AttemptOutcome, StoreAttempt};
use crate::order::{AttemptError, Challenge, Orders, Outcome, Refusals, Wanted};
use crate::renewal::Renewal;
use crate::retry::{Backoff, LOOKUPS, ORDERS};
use crate::settings::{Settings, SettingsSource};
use crate::status::{Attempt, Status};
use crate::stored::{self, Held, HeldRow};

use self::waiting::{Checked, Waiting};

/// How long the job sleeps with nothing to do: it then looks whether the
/// keys must be sealed again.
const IDLE: Duration = ACME_NAME_RETRY_MAX;

/// What is said of a group that is due while the clock looks ahead.
const CLOCK_AHEAD: &str = "a certificate just issued says that the clock of the server may be ahead, so those that look due follow one by one";

/// What is said of a name whose order waits for somebody.
const RECORD_AWAITED: &str = "its DNS record is not published yet";

/// What the job works with.
pub struct Environment {
    /// Where the certificates are kept.
    pub store: Arc<Store>,
    /// Finds the addresses of a host.
    pub lookup: Lookup,
    /// Answers the TLS-ALPN-01 challenges.
    pub server: Arc<ServerTls>,
    /// Connects to the certification authority.
    pub client: ClientTls,
    /// The certificates in use, which the job alone replaces.
    pub certificates: Arc<Certificates>,
    /// Dates the attempts and measures the waits.
    pub clock: Arc<dyn Clock>,
    /// The settings in use.
    pub settings: SettingsSource,
    /// The challenges the open listeners can answer, the first to try first.
    pub challenges: Vec<Challenge>,
    /// The file of the certification authorities trusted; none for that of
    /// the operating system.
    pub trust_anchors: Option<PathBuf>,
    /// Told of the end of each attempt, whether it gave a certificate.
    pub attempted: Box<dyn Fn(bool) + Send + Sync>,
    /// Finds what the authoritative nameservers have for a DNS-01 challenge.
    pub published: Published,
    /// Where the alerts go.
    pub alerts: Arc<dyn AlertSink>,
    /// The conditions of a kind that are open, those of a server stopped
    /// since included.
    pub open_alerts: OpenAlerts,
}

/// Lists the open conditions of a kind.
pub type OpenAlerts = Box<dyn Fn(AlertKind) -> Vec<AlertKey> + Send + Sync>;

/// What is known of a name without a certificate, or about to be in
/// another one.
#[derive(Default)]
struct NameMemory {
    /// It had an address, and no attempt used that yet.
    found: bool,
    /// Why no address was found, at the last lookup.
    not_found: Option<LookupError>,
    left_out: Option<String>,
    /// The last reason logged.
    logged: Option<String>,
    /// When it is looked up again, on the monotonic clock.
    next: Duration,
    absent: Option<Backoff>,
    refused: Option<Backoff>,
}

impl NameMemory {
    /// Leaves `name` out for `reason`, logged unless it was the last time.
    fn leave_out(&mut self, name: &DomainName, reason: String) {
        if self.logged.as_ref() != Some(&reason) {
            tracing::warn!(%name, "a name is left out of its certificate: {reason}");
            self.logged = Some(reason.clone());
        }
        self.left_out = Some(reason);
    }
}

#[derive(Default)]
struct GroupMemory {
    last_attempt: Option<Attempt>,
    failed: Option<Backoff>,
    /// Until when it waits rather than lose a name, and why.
    held_back: Option<(Duration, String)>,
    /// Until when nothing is ordered whatever the calendar changes: the
    /// certification authority asked to wait, or what just happened to
    /// another group would happen to this one.
    quiet: Duration,
    /// When an attempt was last made or held back, UTC Unix milliseconds.
    tried_at_unix_ms: i64,
}

impl GroupMemory {
    /// When it may be ordered, on the monotonic clock.
    fn next(&self) -> Duration {
        let failed = self.failed.map_or(Duration::ZERO, |failed| failed.next);
        let held_back = self.held_back.as_ref().map(|(until, _)| *until);
        failed.max(held_back.unwrap_or_default())
    }

    /// What `attempt`, made by a server stopped since, leaves at a start:
    /// one that did not end well with the certification authority of
    /// `directory` is not made again at once.
    fn after_a_start(attempt: &StoreAttempt, directory: &str, clock: &dyn Clock) -> Self {
        let failed = match attempt.outcome {
            AttemptOutcome::Obtained => None,
            _ if attempt.directory != directory => None,
            _ => {
                // A clock that was ahead has it in the future.
                let since = clock.now_unix_ms().saturating_sub(attempt.at_unix_ms);
                let since = Duration::from_millis(u64::try_from(since).unwrap_or(0));
                Backoff::resumed(clock.monotonic(), since, ORDERS)
            }
        };
        Self {
            last_attempt: Some(Attempt {
                at_unix_ms: attempt.at_unix_ms,
                error: match &attempt.outcome {
                    AttemptOutcome::Obtained | AttemptOutcome::ObtainedInPart => None,
                    AttemptOutcome::Begun => Some("the server stopped before it ended".to_owned()),
                    AttemptOutcome::Failed(reason) => Some(reason.clone()),
                },
            }),
            failed,
            tried_at_unix_ms: attempt.at_unix_ms,
            ..Self::default()
        }
    }
}

/// What `work` ends with; a panic in it is a failed attempt, not the end of
/// the job. It stays in the task of the job, so that nothing of it outlives
/// a stop, which closes the store.
async fn caught<T>(work: impl Future<Output = Result<T, AttemptError>>) -> Result<T, AttemptError> {
    let mut work = pin!(work);
    poll_fn(|context| {
        catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(context)))
            .unwrap_or(Poll::Ready(Err(AttemptError::Crashed)))
    })
    .await
}

/// The certificates of the server and the job that obtains them.
pub struct Issuance {
    orders: Orders,
    lookup: Lookup,
    certificates: Arc<Certificates>,
    settings: SettingsSource,
    attempted: Box<dyn Fn(bool) + Send + Sync>,
    status: Status,
    hosts: watch::Receiver<Arc<HostSet>>,
    changes: watch::Receiver<u64>,
    stored: stored::Certificates,
    groups: BTreeMap<GroupId, GroupMemory>,
    names: BTreeMap<DomainName, NameMemory>,
    /// What is known of the orders that wait for DNS records, which are
    /// stored.
    waiting: BTreeMap<GroupId, Waiting>,
    /// The looks at the nameservers under way.
    checks: JoinSet<Checked>,
    published: Published,
    alerts: Arc<dyn AlertSink>,
    open_alerts: OpenAlerts,
    /// Until when the certification authority asked to wait, whatever it is
    /// asked for.
    quiet: Duration,
    /// The settings of the last pass.
    followed: Settings,
    /// Its names verified through DNS records.
    dns_names: BTreeSet<DomainName>,
    /// The wait before a certificate in use that could not be stored is
    /// again.
    unstored: Option<Backoff>,
    /// The generation every stored key is sealed under.
    sealed_under: Option<KeyGeneration>,
}

impl Issuance {
    /// Puts the certificates the store holds in use for the names of
    /// `hosts`, before anything is served. `changes` tells of each change of
    /// a setting.
    ///
    /// `hosts` must hold the whole host set before the call, the names of
    /// every Hosted domain included, and at each change after it: what the
    /// store holds for a name that is not in the set is deleted, the key
    /// with the certificate, as soon as [`Issuance::run`] is polled.
    pub async fn load(
        environment: Environment,
        mut hosts: watch::Receiver<Arc<HostSet>>,
        changes: watch::Receiver<u64>,
    ) -> Result<Self, StoreError> {
        let stored = stored::certificates(&environment.store).await?;
        let client = CaClient::new(
            Arc::clone(&environment.lookup),
            environment.client,
            Arc::clone(&environment.clock),
            environment.trust_anchors,
        );
        let set = Arc::clone(&hosts.borrow_and_update());
        let followed = (environment.settings)();
        let memory = stored.attempts.iter().map(|(id, attempt)| {
            let directory = &followed.directory;
            let memory = GroupMemory::after_a_start(attempt, directory, &*environment.clock);
            (id.clone(), memory)
        });
        let groups: BTreeMap<GroupId, GroupMemory> = memory.collect();
        let waiting = stored.orders.keys().map(|id| {
            // Without a wait, a server that stops while it takes it up again
            // and again would ask each time.
            let begun = stored.attempts.get(id);
            let begun = begun.filter(|attempt| attempt.outcome == AttemptOutcome::Begun);
            let failed = begun.and_then(|_| groups.get(id)?.failed);
            (id.clone(), Waiting::after_a_start(failed))
        });
        let waiting = waiting.collect();
        let mut issuance = Self {
            orders: Orders::new(
                environment.store,
                environment.server,
                Arc::default(),
                environment.clock,
                client,
                environment.challenges,
            ),
            lookup: environment.lookup,
            certificates: environment.certificates,
            settings: environment.settings,
            attempted: environment.attempted,
            status: Status::default(),
            hosts,
            changes,
            stored,
            groups,
            names: BTreeMap::new(),
            waiting,
            checks: JoinSet::new(),
            published: environment.published,
            alerts: environment.alerts,
            open_alerts: environment.open_alerts,
            dns_names: followed.dns_names(),
            quiet: Duration::ZERO,
            followed,
            unstored: None,
            sealed_under: None,
        };
        let groups = issuance.groups_of(&set);
        issuance.look_at_clock_after_a_start(&groups);
        issuance.put_in_use();
        issuance.show(&groups, None);
        Ok(issuance)
    }

    /// The state of each group, kept up to date by [`Issuance::run`].
    pub fn status(&self) -> Status {
        self.status.clone()
    }

    /// The answers to the HTTP-01 challenges in progress.
    pub fn http_challenges(&self) -> Arc<HttpChallenges> {
        Arc::clone(&self.orders.http)
    }

    /// Orders what is missing, now and at each change, for as long as it is
    /// polled.
    pub async fn run(mut self) {
        let mut hosts = self.hosts.clone();
        let mut changes = self.changes.clone();
        let mut hosts_changed = true;
        loop {
            changes.borrow_and_update();
            // One that wakes the job below is seen by then.
            hosts_changed |= hosts.has_changed().unwrap_or(false);
            let set = Arc::clone(&hosts.borrow_and_update());
            if std::mem::take(&mut hosts_changed) {
                // What the DNS has of a name may have changed with it.
                for memory in self.names.values_mut() {
                    if memory.refused.is_none() {
                        memory.next = Duration::ZERO;
                    }
                }
            }
            let wait = self.pass(&set).await;
            tokio::select! {
                Ok(()) = hosts.changed() => hosts_changed = true,
                Ok(()) = changes.changed() => {}
                Some(checked) = self.checks.join_next() => self.checked(checked),
                () = sleep(wait) => {}
            }
        }
    }

    /// Waits for the end of a look at the nameservers.
    #[cfg(test)]
    pub(crate) async fn end_look(&mut self) {
        if let Some(checked) = self.checks.join_next().await {
            self.checked(checked);
        }
    }

    /// Makes one order at most, and returns how long to wait before the next
    /// pass.
    pub(crate) async fn pass(&mut self, hosts: &HostSet) -> Duration {
        let settings = (self.settings)();
        let groups = self.groups_of(hosts);
        self.follow(&settings, &groups);
        self.forget(hosts, &groups).await;
        self.commit().await;
        self.seal_again().await;
        self.put_in_use();
        self.show(&groups, None);
        self.tell(&groups);
        let is_blocked = self.blocked().is_some();
        if !is_blocked {
            self.check_records();
            let ordered =
                self.quiet <= self.now() && self.order_one(hosts, &groups, &settings).await;
            self.show(&groups, None);
            self.tell(&groups);
            if ordered {
                return Duration::ZERO;
            }
            if self.quiet <= self.now() {
                self.ask_of_orders(&settings).await;
            }
        }
        let mut next: Vec<Duration> = Vec::new();
        next.extend(self.unstored.map(|unstored| unstored.next));
        next.extend(self.next_moment(&groups));
        if !is_blocked {
            next.extend(self.next_of_orders());
            next.extend(groups.iter().filter_map(|(id, names)| {
                let missing = self.missing_now(id, names);
                let memory = missing.iter().map(|name| self.names.get(name));
                let first = memory.map(|name| name.map_or(Duration::ZERO, |name| name.next));
                let renewal = self.may_renew(id, names).then_some(Duration::ZERO);
                let first = first.min().into_iter().chain(renewal).min()?;
                Some(first.max(self.next_attempt(id)).max(self.quiet))
            }));
        }
        self.wait_until(next.into_iter().min())
    }

    /// Makes the order whose turn it is, and says whether there was one: that
    /// of a certificate somebody published the records for, else that of a
    /// name without a certificate, else the renewal of the certificate that
    /// expires first.
    async fn order_one(
        &mut self,
        hosts: &HostSet,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        settings: &Settings,
    ) -> bool {
        if let Some(id) = self.published_order() {
            self.take_up(groups, &id, settings).await;
            return true;
        }
        for (id, names) in groups {
            if self.next_attempt(id) > self.now() {
                continue;
            }
            let missing = self.missing_now(id, names);
            self.look_up(id, &missing).await;
            let ready: Vec<DomainName> = missing
                .into_iter()
                .filter(|name| self.names.get(name).is_some_and(|memory| memory.found))
                .collect();
            if !ready.is_empty() {
                self.attempt(hosts, groups, id, ready, settings).await;
                return true;
            }
        }
        let due = groups
            .iter()
            .filter(|(id, names)| self.may_renew(id, names) && self.next_attempt(id) <= self.now())
            .min_by_key(|(id, names)| self.due(id, names).map(|renewal| renewal.expiry));
        let Some((id, _)) = due else {
            return false;
        };
        self.attempt(hosts, groups, id, Vec::new(), settings).await;
        true
    }

    /// How long to sleep when nothing is due before `next`.
    fn wait_until(&self, next: Option<Duration>) -> Duration {
        next.map_or(IDLE, |next| next.saturating_sub(self.now()))
            .min(IDLE)
    }

    /// When the calendar next asks for something, on the monotonic clock.
    fn next_moment(&self, groups: &BTreeMap<GroupId, Vec<DomainName>>) -> Option<Duration> {
        let now = self.now_unix_ms();
        let held = groups.keys().filter_map(|id| self.renewal(id)?.next(now));
        let kept = self.stored.kept.values();
        let kept = kept.filter_map(|kept| self.renewal_of(kept).next(now));
        let begins = self.stored.held.values();
        let begins = begins.map(|held| held.certificate.validity().begins_at_unix_ms());
        let moments = held.chain(kept).chain(begins);
        let next = moments.filter(|at| *at > now).min()?;
        let wait = u64::try_from(next.saturating_sub(now)).unwrap_or(0);
        Some(self.now() + Duration::from_millis(wait))
    }

    /// When the group `id` may be ordered, on the monotonic clock. What
    /// changes with the calendar does not wait for the end of a backoff, but
    /// for what concerns every group.
    fn next_attempt(&self, id: &GroupId) -> Duration {
        let Some(memory) = self.groups.get(id) else {
            return Duration::ZERO;
        };
        let renewal = self.renewal(id);
        let changed = renewal.and_then(|renewal| renewal.last_change(self.now_unix_ms()));
        if changed.is_some_and(|changed| memory.tried_at_unix_ms < changed) {
            memory.quiet
        } else {
            memory.next().max(memory.quiet)
        }
    }

    fn now(&self) -> Duration {
        self.orders.clock.monotonic()
    }

    fn now_unix_ms(&self) -> i64 {
        self.orders.clock.now_unix_ms()
    }

    fn groups_of(&self, hosts: &HostSet) -> BTreeMap<GroupId, Vec<DomainName>> {
        let held = self.stored.held.iter();
        groups(hosts, held.map(|(id, held)| (id, &held.names[..])))
    }

    /// The certificate of the group `id`, unless it expired.
    fn valid(&self, id: &GroupId) -> Option<&Held> {
        let held = self.stored.held.get(id);
        held.filter(|held| !held.certificate.validity().is_over(self.now_unix_ms()))
    }

    /// Whether the certificate in use for the group `id` has `name`.
    fn has(&self, id: &GroupId, name: &DomainName) -> bool {
        self.valid(id).is_some_and(|held| held.names.contains(name))
    }

    /// Those of `names` the group `id` has no certificate for, from the
    /// certification authority of the setting.
    fn missing(&self, id: &GroupId, names: &[DomainName]) -> Vec<DomainName> {
        let held = self.valid(id);
        let is_of_another = held.is_some_and(|held| held.directory != self.followed.directory);
        names
            .iter()
            .filter(|name| is_of_another || !self.has(id, name))
            .cloned()
            .collect()
    }

    /// Those of them no order waits for.
    fn missing_now(&self, id: &GroupId, names: &[DomainName]) -> Vec<DomainName> {
        let awaited = self.awaited(id);
        let mut missing = self.missing(id, names);
        missing.retain(|name| !awaited.contains(name));
        missing
    }

    /// When the certificate of the group `id` is renewed, expired or not.
    fn renewal(&self, id: &GroupId) -> Option<Renewal> {
        let held = self.stored.held.get(id)?;
        Some(self.renewal_of(held))
    }

    fn renewal_of(&self, held: &Held) -> Renewal {
        let needs_somebody = held.names.iter().any(|name| self.dns_names.contains(name));
        Renewal::of(
            held.certificate.validity(),
            held.issued_at_unix_ms,
            self.now_unix_ms(),
            needs_somebody,
        )
    }

    /// The renewal of the certificate in use for the group `id`, whose names
    /// are `names`, when it is due.
    fn due(&self, id: &GroupId, names: &[DomainName]) -> Option<Renewal> {
        let held = self.valid(id)?;
        let is_of_use = held.names.iter().any(|name| names.contains(name));
        let renewal = self.renewal_of(held);
        (is_of_use && renewal.due <= self.now_unix_ms()).then_some(renewal)
    }

    /// Whether the certificate of the group `id` is due and may be renewed
    /// now: while an order waits for somebody it is given the time to come to
    /// its end.
    fn may_renew(&self, id: &GroupId, names: &[DomainName]) -> bool {
        self.due(id, names).is_some_and(|renewal| {
            let awaited = self.awaited(id);
            awaited.is_empty()
                || renewal.without_names <= self.now_unix_ms()
                    && names.iter().any(|name| !awaited.contains(name))
        })
    }

    /// Why nothing is ordered at all.
    fn blocked(&self) -> Option<&'static str> {
        if self.followed.contact.is_empty() {
            Some(
                "the setting acme.contact holds no address, so no certification authority is contacted",
            )
        } else if self.orders.challenges.is_empty() && self.dns_names.is_empty() {
            Some("neither an https listener nor an http one is open, so no name can be verified")
        } else {
            None
        }
    }

    /// Another certification authority, or another contact, may accept what
    /// was refused, and so may another way to verify a name.
    fn follow(&mut self, settings: &Settings, groups: &BTreeMap<GroupId, Vec<DomainName>>) {
        if is_another(&self.followed, settings) {
            self.quiet = Duration::ZERO;
            for memory in self.groups.values_mut() {
                memory.failed = None;
                memory.quiet = Duration::ZERO;
            }
            for waiting in self.waiting.values_mut() {
                waiting.try_again();
            }
            for memory in self.names.values_mut() {
                if memory.refused.take().is_some() {
                    memory.next = Duration::ZERO;
                }
            }
        }
        if self.followed.dns_names != settings.dns_names {
            let listed = settings.dns_names();
            for name in listed.symmetric_difference(&self.dns_names) {
                self.names.remove(name);
                for (id, _) in groups.iter().filter(|(_, names)| names.contains(name)) {
                    if let Some(memory) = self.groups.get_mut(id) {
                        memory.failed = None;
                        memory.held_back = None;
                    }
                }
            }
            self.dns_names = listed;
        }
        self.followed = settings.clone();
    }

    /// Drops what is known of names and groups that are no more, their
    /// certificates included.
    async fn forget(&mut self, hosts: &HostSet, groups: &BTreeMap<GroupId, Vec<DomainName>>) {
        self.names.retain(|name, _| hosts.get(name).is_some());
        self.groups.retain(|id, _| groups.contains_key(id));
        // A name that went to another group is served by the certificate of
        // the one it left until that one has its own. No date is looked at: a
        // clock ahead for a moment would cost the certificate and its key.
        let is_needed = |held: &Held| {
            let mut wanted = held.names.iter().filter(|name| hosts.get(name).is_some());
            wanted.any(|name| !groups.keys().any(|id| self.covers(id, name)))
        };
        let certificates: Vec<GroupId> = self
            .stored
            .held
            .iter()
            .filter(|(id, held)| !groups.contains_key(id) && !is_needed(held))
            .map(|(id, _)| id.clone())
            .collect();
        let kept = self.stored.kept.iter();
        let kept: Vec<(GroupId, i64)> = kept
            .filter(|((id, issued_at), kept)| !self.is_kept_for(hosts, id, *issued_at, kept))
            .map(|(key, _)| key.clone())
            .collect();
        let orders = self.stored.orders.iter();
        let orders: Vec<GroupId> = orders
            .filter(|(id, order)| !self.is_wanted(groups, id, order))
            .map(|(id, _)| id.clone())
            .collect();
        let attempts = self.stored.attempts.keys();
        let attempts: Vec<GroupId> = attempts
            .filter(|id| !groups.contains_key(id))
            .cloned()
            .collect();
        let removals = certificates.iter().map(stored::certificate_removal);
        let removals: Vec<AcmeOp> = removals
            .chain(attempts.iter().map(stored::attempt_removal))
            .chain(
                kept.iter()
                    .map(|(id, issued_at)| stored::kept_removal(id, *issued_at)),
            )
            .chain(orders.iter().map(stored::order_removal))
            .chain(self.stored.unusable.iter().cloned())
            .collect();
        if removals.is_empty() {
            return;
        }
        let now = self.orders.clock.now_unix_ms();
        match stored::submit(&self.orders.store, removals, now).await {
            Ok(()) => {
                for id in &certificates {
                    self.stored.held.remove(id);
                }
                for id in &attempts {
                    self.stored.attempts.remove(id);
                }
                for key in &kept {
                    self.stored.kept.remove(key);
                }
                for id in &orders {
                    self.stored.orders.remove(id);
                    self.waiting.remove(id);
                }
                self.stored.unusable.clear();
            }
            Err(error) => {
                tracing::error!("certificates of no more use were not deleted: {error}");
            }
        }
    }

    /// Stores the certificates in use that are not stored yet.
    async fn commit(&mut self) {
        let now = self.now();
        if self.unstored.is_some_and(|unstored| unstored.next > now) {
            return;
        }
        let now_unix_ms = self.orders.clock.now_unix_ms();
        for (id, held) in &mut self.stored.held {
            if !matches!(held.row, HeldRow::Pending(_)) {
                continue;
            }
            let kept = self.stored.kept.iter_mut();
            let kept = kept.filter(|((of, _), _)| of == id).map(|(_, kept)| kept);
            let error = stored::store_certificate(&self.orders.store, id, held, kept, now_unix_ms)
                .await
                .err()
                .map(|error| {
                    format!("the certificate is in use, and lost at a stop: it was not stored, which is tried again: {error}")
                });
            let is_stored = error.is_none();
            if let Some(error) = &error {
                tracing::error!(group = %id, "{error}");
            }
            let memory = self.groups.entry(id.clone()).or_default();
            if let Some(attempt) = &mut memory.last_attempt {
                attempt.error = error;
            }
            if is_stored {
                // It took the place of the row that was to be deleted.
                let removal = stored::certificate_removal(id);
                self.stored.unusable.retain(|unusable| *unusable != removal);
            } else {
                self.unstored = Some(Backoff::after(self.unstored, now, LOOKUPS, None));
                return;
            }
        }
        self.unstored = None;
    }

    /// Seals the stored keys under the newest generation of the server DEK,
    /// once there is another one.
    async fn seal_again(&mut self) {
        let newest = match self.orders.store.newest_server_dek_generation() {
            Ok(newest) if self.sealed_under != Some(newest) => newest,
            Ok(_) => return,
            Err(error) => {
                tracing::error!("the stored keys cannot be sealed again: {error}");
                return;
            }
        };
        let now = self.orders.clock.now_unix_ms();
        let store = &self.orders.store;
        let mut sealed = stored::reseal_accounts(store, newest, now).await;
        for (id, held) in &mut self.stored.held {
            let is_older = matches!(held.row, HeldRow::Stored(under) if under != newest);
            if sealed.is_ok() && is_older {
                let nothing = std::iter::empty();
                sealed = stored::store_certificate(store, id, held, nothing, now).await;
            }
        }
        for ((id, _), kept) in &mut self.stored.kept {
            let is_older = matches!(kept.row, HeldRow::Stored(under) if under != newest);
            if sealed.is_ok() && is_older {
                sealed = stored::seal_kept(store, id, kept, now).await;
            }
        }
        match sealed {
            Ok(()) => self.sealed_under = Some(newest),
            Err(error) => tracing::error!("the stored keys were not sealed again: {error}"),
        }
    }

    /// Looks up those of `names`, of the group `id`, whose time has come.
    ///
    /// One verified through a DNS record needs no address, and one that
    /// nothing here can verify is not looked up.
    async fn look_up(&mut self, id: &GroupId, names: &[DomainName]) {
        let now = self.now();
        let mut asked = BTreeSet::new();
        let mut lookups = JoinSet::new();
        for name in names {
            let is_in_use = self.has(id, name);
            let memory = self.names.entry(name.clone()).or_default();
            if memory.found || memory.next > now {
                continue;
            }
            if self.dns_names.contains(name) {
                memory.found = true;
                memory.not_found = None;
                memory.left_out = None;
            } else if self.orders.challenges.is_empty() {
                let reason = "neither an https listener nor an http one is open to verify it";
                memory.next = now + ACME_NAME_RETRY_MAX;
                memory.not_found = Some(LookupError::NoAnswer(reason.to_owned()));
                if !is_in_use {
                    memory.leave_out(name, reason.to_owned());
                }
            } else {
                asked.insert(name.clone());
                let (name, lookup) = (name.clone(), (self.lookup)(name.clone()));
                lookups.spawn(async move { (name, lookup.await) });
            }
        }
        // As many at once as a group has names, at most.
        let mut answers = Vec::new();
        while let Some(done) = lookups.join_next().await {
            if let Ok((name, addresses)) = done {
                asked.remove(&name);
                answers.push((name, addresses.map(drop)));
            }
        }
        let panicked = |name| {
            let reason = "an internal failure ended its lookup".to_owned();
            (name, Err(LookupError::NoAnswer(reason)))
        };
        answers.extend(asked.into_iter().map(panicked));
        let now = self.now();
        for (name, answer) in answers {
            let is_in_use = self.has(id, &name);
            let memory = self.names.entry(name.clone()).or_default();
            match answer {
                Ok(()) => {
                    memory.found = true;
                    memory.not_found = None;
                    memory.left_out = None;
                    memory.absent = None;
                }
                Err(error) => {
                    let backoff = Backoff::after(memory.absent, now, LOOKUPS, None);
                    memory.absent = Some(backoff);
                    memory.next = backoff.next;
                    if !is_in_use {
                        memory.leave_out(&name, error.to_string());
                    }
                    memory.not_found = Some(error);
                }
            }
        }
    }

    /// Why `name`, of the group `id`, cannot be in a certificate now;
    /// nothing when it can.
    fn not_ready(&self, id: &GroupId, name: &DomainName) -> Option<String> {
        if self.awaited(id).contains(name) {
            return Some(RECORD_AWAITED.to_owned());
        }
        let memory = self.names.get(name).filter(|memory| !memory.found)?;
        let reason = memory.not_found.as_ref().map(ToString::to_string);
        let reason = reason.or_else(|| memory.left_out.clone());
        Some(reason.unwrap_or_else(|| "it is tried again later".to_owned()))
    }

    /// Orders a certificate for the group `id`, whose names `new` are ready
    /// and missing, unless it would lose a name the one in use has. When that
    /// one is due for renewal, it loses in the end those that keep it from
    /// succeeding.
    async fn attempt(
        &mut self,
        hosts: &HostSet,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        new: Vec<DomainName>,
        settings: &Settings,
    ) {
        let names = groups.get(id).map_or(&[][..], Vec::as_slice);
        let in_use = names.iter().filter(|name| self.has(id, name));
        let in_use: Vec<DomainName> = in_use.cloned().collect();
        self.look_up(id, &in_use).await;
        let at_unix_ms = self.now_unix_ms();
        self.groups.entry(id.clone()).or_default().tried_at_unix_ms = at_unix_ms;
        let is_young = self.stored.held.get(id).is_some_and(|held| {
            // A clock that was ahead has it in the future.
            let age = at_unix_ms.saturating_sub(held.issued_at_unix_ms);
            (0..milliseconds(ACME_NAME_LOSS_INTERVAL)).contains(&age)
        });
        let mail_host = hosts.mail_host();
        let brings = new.contains(mail_host) && !in_use.contains(mail_host);
        let renewal = self.due(id, names);
        let awaited = self.awaited(id);
        let may_go = |name: &DomainName| {
            let given_up = renewal.is_some_and(|renewal| {
                let until = if name == mail_host {
                    renewal.without_mail_host
                } else {
                    renewal.without_names
                };
                until <= at_unix_ms
            });
            // The certificate in use goes on serving it, and the order that
            // waits brings it back.
            let is_brought_back = !new.is_empty() && awaited.contains(name);
            let memory = self.names.get(name).filter(|memory| !memory.found);
            let is_absent =
                memory.is_some_and(|memory| memory.not_found == Some(LookupError::Absent));
            given_up || is_brought_back || !is_young && name != mail_host && is_absent
        };
        let kept: Vec<DomainName> = in_use
            .iter()
            .filter(|name| !may_go(name))
            .cloned()
            .collect();
        let is_wanted = |name: &&DomainName| {
            let is_wanted = new.contains(name) || in_use.contains(name);
            is_wanted && self.not_ready(id, name).is_none()
        };
        let wanted: Vec<DomainName> = names.iter().filter(is_wanted).cloned().collect();
        let lost = kept
            .iter()
            .find_map(|name| Some((name, self.not_ready(id, name)?)))
            .filter(|_| !brings);
        let held_back = match lost {
            Some((lost, why)) => Some(format!("a new certificate would lose {lost}: {why}")),
            None if wanted.is_empty() => Some("none of its names is ready".to_owned()),
            None => None,
        };
        if let Some(reason) = held_back {
            let until = self.now() + ACME_NAME_RETRY_MAX;
            self.groups.entry(id.clone()).or_default().held_back = Some((until, reason));
            self.look_up_again(names);
            return;
        }

        let wanted = Wanted {
            kept,
            brings: brings.then(|| mail_host.clone()),
            new: if renewal.is_some() {
                wanted.clone()
            } else {
                new
            },
            names: wanted,
        };
        self.show(groups, Some(id));
        tracing::info!(group = %id, names = wanted.names.len(), "a certificate is ordered");
        let attempt = attempt_of(id, settings, at_unix_ms);
        // First, so that a server that stops in the middle does not order
        // again at each start, and that nothing is ordered for a store that
        // takes no certificate.
        let begun = self.record([(id.clone(), attempt.clone())]).await;
        let obtained = match begun {
            Ok(()) => {
                let work = self.orders.obtain(settings, id, &wanted);
                self.unless_changed(settings, work).await
            }
            Err(error) => Err(AttemptError::NotRecorded(error)),
        };
        // Whatever came of it, the names are looked up before the next one.
        self.look_up_again(names);
        match obtained {
            Ok(Outcome {
                awaits: Some(open),
                refused,
                ..
            }) => {
                self.leave_refused_out(refused);
                self.set_aside(groups, id, open, attempt).await;
            }
            Ok(outcome) => {
                (self.attempted)(outcome.issued.is_some());
                self.settle(groups, id, outcome, attempt).await;
            }
            Err(error) => {
                (self.attempted)(false);
                self.fail(groups, id, &error, attempt).await;
            }
        }
    }

    /// Has `names` looked up before they are used again.
    fn look_up_again(&mut self, names: &[DomainName]) {
        for name in names {
            if let Some(memory) = self.names.get_mut(name) {
                memory.found = false;
            }
        }
    }

    /// Commits `attempts`, the last of their groups.
    async fn record(
        &mut self,
        attempts: impl IntoIterator<Item = (GroupId, StoreAttempt)>,
    ) -> Result<(), StoreError> {
        let attempts: BTreeMap<GroupId, StoreAttempt> = attempts.into_iter().collect();
        let ops = attempts.values().cloned().map(AcmeOp::StoreAttempt);
        let now = self.orders.clock.now_unix_ms();
        stored::submit(&self.orders.store, ops, now).await?;
        self.stored.attempts.extend(attempts);
        Ok(())
    }

    /// What `work` under `settings` ends with, unless they change before.
    async fn unless_changed<T>(
        &self,
        settings: &Settings,
        work: impl Future<Output = Result<T, AttemptError>>,
    ) -> Result<T, AttemptError> {
        let mut changes = self.changes.clone();
        let mut work = pin!(caught(work));
        loop {
            changes.borrow_and_update();
            if is_another(settings, &(self.settings)()) {
                return Err(AttemptError::Abandoned);
            }
            tokio::select! {
                ended = &mut work => return ended,
                Ok(()) = changes.changed() => {}
            }
        }
    }

    /// What follows the `attempt` that failed with `error` for the group
    /// `id`, and for the others it is about.
    async fn fail(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        error: &AttemptError,
        attempt: StoreAttempt,
    ) {
        tracing::error!(group = %id, "no certificate was issued: {error}");
        let asked = self.orders.asked_by(error);
        let now = self.now();
        if error.is_of_every_group() {
            self.quiet = self.quiet.max(now + asked.unwrap_or_default());
        }
        let others = groups.iter().filter(|(other, names)| {
            let is_ordered =
                || !self.missing_now(other, names).is_empty() || self.may_renew(other, names);
            *other != id && error.is_of_every_group() && is_ordered()
        });
        let others: Vec<GroupId> = others.map(|(other, _)| other.clone()).collect();
        let mut ended = Vec::new();
        let failed = id;
        for id in others.into_iter().chain([id.clone()]) {
            let memory = self.groups.entry(id.clone()).or_default();
            let was_due = memory.next() <= now;
            let mut quiet = asked.unwrap_or_default();
            if id != *failed {
                quiet = quiet.max(ACME_RETRY_MIN);
            }
            memory.quiet = memory.quiet.max(now + quiet);
            // What was changed may be right now.
            if !matches!(error, AttemptError::Abandoned) {
                memory.failed = Some(Backoff::shared(memory.failed, now, ORDERS, asked));
            }
            if was_due {
                memory.last_attempt = Some(Attempt {
                    at_unix_ms: attempt.at_unix_ms,
                    error: Some(error.to_string()),
                });
                let attempt = StoreAttempt {
                    domain: id.stored_domain(),
                    part: id.part,
                    outcome: AttemptOutcome::Failed(error.to_string()),
                    ..attempt.clone()
                };
                ended.push((id, attempt));
            }
        }
        if !matches!(error, AttemptError::NotRecorded(_)) {
            self.record_end(ended).await;
        }
    }

    /// Commits how `attempts` ended; one that is not is taken, after a
    /// start, for one that did not end.
    async fn record_end(&mut self, attempts: Vec<(GroupId, StoreAttempt)>) {
        if let Err(error) = self.record(attempts).await {
            tracing::error!("the end of an attempt was not stored: {error}");
        }
    }

    /// Leaves the names `refused` out until each may be tried again.
    fn leave_refused_out(&mut self, refused: Refusals) {
        let now = self.now();
        for (name, refused) in refused {
            let memory = self.names.entry(name.clone()).or_default();
            let backoff = Backoff::after(memory.refused, now, ORDERS, refused.asked);
            memory.refused = Some(backoff);
            memory.next = backoff.next;
            memory.leave_out(&name, refused.reason);
        }
    }

    /// Puts the certificate of `outcome`, if there is one, in use for the
    /// group `id` and stores it, and leaves the names refused out.
    async fn settle(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        outcome: Outcome,
        mut attempt: StoreAttempt,
    ) {
        let now = self.now();
        let is_whole = outcome.refused.is_empty();
        self.leave_refused_out(outcome.refused);
        let names = groups.get(id).map_or(&[][..], Vec::as_slice);
        let failed = self.groups.get(id).and_then(|memory| memory.failed);
        let mut memory = GroupMemory {
            last_attempt: Some(Attempt {
                at_unix_ms: attempt.at_unix_ms,
                error: None,
            }),
            tried_at_unix_ms: attempt.at_unix_ms,
            ..GroupMemory::default()
        };
        let Some(issued) = outcome.issued else {
            let error = "the certification authority verified no name that is missing";
            if let Some(last) = &mut memory.last_attempt {
                last.error = Some(error.to_owned());
            }
            if self.due(id, names).is_some() {
                // The names have waits of their own, the renewal has none.
                memory.failed = Some(Backoff::after(failed, now, ORDERS, None));
            }
            self.groups.insert(id.clone(), memory);
            attempt.outcome = AttemptOutcome::Failed(error.to_owned());
            self.record_end(vec![(id.clone(), attempt)]).await;
            return;
        };
        self.groups.insert(id.clone(), memory);
        let before = self.stored.held.remove(id);
        let had = |name: &DomainName| {
            let before = before.as_ref();
            before.is_some_and(|before| before.names.contains(name))
        };
        let lost = names.iter().filter(|name| !issued.names.contains(name));
        let lost: Vec<DomainName> = lost.filter(|name| had(name)).cloned().collect();
        for name in &lost {
            if let Some(reason) = self.not_ready(id, name)
                && !self.awaited(id).contains(name)
            {
                let memory = self.names.entry(name.clone()).or_default();
                if memory.left_out.is_none() {
                    memory.leave_out(name, reason);
                }
            }
        }
        for name in &issued.names {
            self.names.remove(name);
        }
        attempt.outcome = if is_whole {
            AttemptOutcome::Obtained
        } else {
            AttemptOutcome::ObtainedInPart
        };
        tracing::info!(group = %id, names = issued.names.len(), "a certificate was issued");
        let held = Held {
            names: issued.names,
            key: issued.key,
            chain: issued.chain,
            certificate: issued.certificate,
            directory: attempt.directory.clone(),
            issued_at_unix_ms: attempt.at_unix_ms,
            row: HeldRow::Pending(Some(attempt)),
        };
        self.look_at_clock(groups, id, &held);
        self.stored.held.insert(id.clone(), held);
        let hosts = Arc::clone(&self.hosts.borrow());
        if let Some(mut before) = before
            && self.is_kept_for(&hosts, id, before.issued_at_unix_ms, &before)
        {
            before.row = HeldRow::Pending(None);
            let issued_at = before.issued_at_unix_ms;
            self.stored.kept.insert((id.clone(), issued_at), before);
        }
        // Before it is stored: a store that refuses it does not keep the
        // server from serving it.
        self.put_in_use();
        self.unstored = None;
        self.commit().await;
    }

    /// Spreads the orders when `held`, just issued for the group `id`, says
    /// that the clock of the server is ahead: the others may be neither due
    /// nor expired.
    fn look_at_clock(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        held: &Held,
    ) {
        if !is_backdated(held) {
            return;
        }
        let not_before = held.certificate.validity().not_before_unix_ms;
        tracing::warn!(
            "a certificate just issued is valid since {}, so the clock of the server may be ahead, and the others that look due follow one by one",
            Utc(not_before)
        );
        self.follow_one_by_one(groups, id, ACME_RETRY_MIN);
    }

    /// The same after a start, when the last certificate was issued shortly
    /// before.
    fn look_at_clock_after_a_start(&mut self, groups: &BTreeMap<GroupId, Vec<DomainName>>) {
        let now = self.now_unix_ms();
        let ages = self.stored.held.iter().filter_map(|(id, held)| {
            // One in the future says nothing of when it came.
            let age = u64::try_from(now.saturating_sub(held.issued_at_unix_ms)).ok()?;
            is_backdated(held).then(|| (Duration::from_millis(age), id.clone()))
        });
        if let Some((age, id)) = ages.min()
            && let Some(left) = ACME_RETRY_MIN.checked_sub(age)
        {
            self.follow_one_by_one(groups, &id, left);
        }
    }

    /// Has the groups but `id` whose certificates look due wait for `wait`.
    fn follow_one_by_one(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        wait: Duration,
    ) {
        let (now, until) = (self.now_unix_ms(), self.now() + wait);
        let others = groups.keys().filter(|other| {
            let renewal = self.renewal(other);
            *other != id && renewal.is_some_and(|renewal| renewal.due <= now)
        });
        let others: Vec<GroupId> = others.cloned().collect();
        for other in others {
            let memory = self.groups.entry(other).or_default();
            memory.quiet = memory.quiet.max(until);
            memory.held_back = Some((until, CLOCK_AHEAD.to_owned()));
        }
    }

    /// Whether the last certificate of the group `id` has `name`, valid still
    /// or not, and is not one that begins later.
    fn covers(&self, id: &GroupId, name: &DomainName) -> bool {
        self.stored.held.get(id).is_some_and(|held| {
            let validity = held.certificate.validity();
            held.names.contains(name) && validity.has_begun(self.now_unix_ms())
        })
    }

    /// The names of `hosts` that no certificate but `kept`, of the group `id`
    /// and issued at `issued_at`, has as well as it.
    fn is_kept_for(&self, hosts: &HostSet, id: &GroupId, issued_at: i64, kept: &Held) -> bool {
        let own = rank(id, issued_at, kept);
        kept.names.iter().any(|name| {
            let is_held = || self.stored.held.keys().any(|id| self.covers(id, name));
            let is_outlived = || {
                let mut others = self.stored.kept.iter();
                others.any(|((id, issued_at), other)| {
                    let validity = other.certificate.validity();
                    other.names.contains(name)
                        && rank(id, *issued_at, other) > own
                        && validity.has_begun(self.now_unix_ms())
                })
            };
            hosts.get(name).is_some() && !is_held() && !is_outlived()
        })
    }

    /// Puts the certificates in use, each for those of its names that the
    /// host set has now. Each handshake looks at their dates.
    fn put_in_use(&self) {
        let hosts = Arc::clone(&self.hosts.borrow());
        let groups = self.groups_of(&hosts);
        let is_own = |id: &GroupId, name| {
            let names = groups.get(id);
            names.is_some_and(|names: &Vec<DomainName>| names.contains(name))
        };
        let of_groups = |own: bool| {
            let held = self.stored.held.iter();
            held.flat_map(|(id, held)| held.names.iter().map(move |name| (id, held, name)))
                .filter(move |(id, _, name)| is_own(id, name) == own)
                .map(|(_, held, name)| (held, name))
        };
        let mut kept: Vec<&Held> = self.stored.kept.values().collect();
        kept.sort_by_key(|kept| kept.certificate.validity().not_after_unix_ms);
        let kept = kept.into_iter();
        let kept = kept.flat_map(|kept| kept.names.iter().map(move |name| (kept, name)));
        // The last valid one wins: that of the group a name is in, then the
        // one that expires last.
        let names = of_groups(false).chain(kept).chain(of_groups(true));
        let wanted = names.filter(|(_, name)| hosts.get(name).is_some());
        self.certificates
            .replace(wanted.map(|(held, name)| (name.clone(), held.certificate.clone())));
    }
}

/// The order in which certificates of the same name are preferred: that of the
/// group `id` issued at `issued_at`.
fn rank(id: &GroupId, issued_at: i64, held: &Held) -> (i64, i64, GroupId) {
    let expiry = held.certificate.validity().not_after_unix_ms;
    (expiry, issued_at, id.clone())
}

/// Whether `held` was valid so long before the server had it that the clock of
/// the server may be ahead.
fn is_backdated(held: &Held) -> bool {
    let not_before = held.certificate.validity().not_before_unix_ms;
    held.issued_at_unix_ms.saturating_sub(not_before) > milliseconds(CERTIFICATE_BACKDATED_MAX)
}

/// The attempt that begins at `at_unix_ms` for the group `id`.
fn attempt_of(id: &GroupId, settings: &Settings, at_unix_ms: i64) -> StoreAttempt {
    StoreAttempt {
        domain: id.stored_domain(),
        part: id.part,
        directory: settings.directory.clone(),
        at_unix_ms,
        outcome: AttemptOutcome::Begun,
    }
}

/// Whether a certification authority may answer otherwise under `now` than
/// under `before`.
fn is_another(before: &Settings, now: &Settings) -> bool {
    before.contact != now.contact || before.directory != now.directory
}

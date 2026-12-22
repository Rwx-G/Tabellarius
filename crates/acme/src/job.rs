//! The issuance job: which group is ordered now, and what is known of each.

use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tabellarius_crypto::KeyGeneration;
use tabellarius_store::{Store, StoreError};
use tabellarius_tls::{Certificates, ClientTls, ServerTls};
use tabellarius_types::Clock;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::{ACME_NAME_LOSS_INTERVAL, ACME_NAME_RETRY_MAX, ACME_RETRY_MIN};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::client::{CaClient, Lookup, LookupError};
use crate::groups::{GroupId, Position, groups};
use crate::http01::HttpChallenges;
use crate::ops::{AcmeOp, AttemptOutcome, StoreAttempt};
use crate::order::{AttemptError, Challenge, Orders, Outcome, Wanted};
use crate::retry::{Backoff, LOOKUPS, ORDERS};
use crate::settings::{Settings, SettingsSource};
use crate::stored::{self, Held, HeldRow};

/// How long the job sleeps with nothing to do: it then looks whether the
/// keys must be sealed again.
const IDLE: Duration = ACME_NAME_RETRY_MAX;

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
}

/// The state of each group, for the Operator.
#[derive(Clone, Default)]
pub struct Status(Arc<Mutex<Vec<(Position, GroupStatus)>>>);

impl Status {
    /// The groups, those of the server first, each with its place.
    pub fn groups(&self) -> Vec<(Position, GroupStatus)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, groups: Vec<(Position, GroupStatus)>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = groups;
    }
}

/// The state of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    /// Its name in the messages.
    pub group: String,
    /// The names it must have a certificate for.
    pub names: Vec<String>,
    /// The certificate in use.
    pub certificate: Option<CertificateStatus>,
    /// Those of its names that are left out for now.
    pub left_out: Vec<LeftOut>,
    /// What the job makes of it.
    pub state: State,
    /// The last attempt at a certificate.
    pub last_attempt: Option<Attempt>,
}

/// A certificate in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateStatus {
    /// Its names.
    pub names: Vec<String>,
    /// The type of its key, by its name.
    pub key_type: &'static str,
    /// The directory of the certification authority it comes from.
    pub directory: String,
    /// When it was issued, UTC Unix milliseconds.
    pub issued_at_unix_ms: i64,
}

/// A name left out of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    /// It.
    pub name: String,
    /// Why.
    pub reason: String,
}

/// What the job makes of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The certificate in use has every name.
    Issued,
    /// A certificate is being ordered.
    Ordering,
    /// A certificate is missing, or misses a name, and is ordered later.
    Waiting {
        /// What for.
        reason: String,
    },
}

/// An attempt at a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// When it began, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// Why it gave none; nothing when it gave one.
    pub error: Option<String>,
}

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
            held_back: None,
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
    /// The settings of the last pass.
    followed: Settings,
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
        let groups = memory.collect();
        let issuance = Self {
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
            followed,
            unstored: None,
            sealed_under: None,
        };
        issuance.put_in_use();
        issuance.show(&issuance.groups_of(&set), None);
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
        hosts.mark_changed();
        loop {
            changes.borrow_and_update();
            let changed = hosts.has_changed().unwrap_or(false);
            let set = Arc::clone(&hosts.borrow_and_update());
            if changed {
                // What the DNS has of a name may have changed with it.
                for memory in self.names.values_mut() {
                    if memory.refused.is_none() {
                        memory.next = Duration::ZERO;
                    }
                }
            }
            let wait = self.pass(&set).await;
            tokio::select! {
                Ok(()) = hosts.changed() => {}
                Ok(()) = changes.changed() => {}
                () = sleep(wait) => {}
            }
        }
    }

    /// Makes one order at most, and returns how long to wait before the next
    /// pass.
    async fn pass(&mut self, hosts: &HostSet) -> Duration {
        let settings = (self.settings)();
        self.follow(&settings);
        let groups = self.groups_of(hosts);
        self.forget(hosts, &groups).await;
        self.commit().await;
        self.seal_again().await;
        self.put_in_use();
        self.show(&groups, None);
        let commit = self.unstored.map(|unstored| unstored.next);
        if self.blocked().is_some() {
            return self.wait_until(commit);
        }
        for (id, names) in &groups {
            if self.groups.entry(id.clone()).or_default().next() > self.now() {
                continue;
            }
            let missing = self.missing(id, names);
            self.look_up(id, &missing).await;
            let ready: Vec<DomainName> = missing
                .into_iter()
                .filter(|name| self.names.get(name).is_some_and(|memory| memory.found))
                .collect();
            if ready.is_empty() {
                continue;
            }
            self.attempt(hosts, &groups, id, ready, &settings).await;
            self.show(&groups, None);
            return Duration::ZERO;
        }
        self.show(&groups, None);
        let next = |(id, names): (&GroupId, &Vec<DomainName>)| {
            let group = self
                .groups
                .get(id)
                .map_or(Duration::ZERO, GroupMemory::next);
            let missing = self.missing(id, names);
            let names = missing.iter().map(|name| self.names.get(name));
            let next = names.map(|name| name.map_or(Duration::ZERO, |name| name.next));
            next.min().map(|next| next.max(group))
        };
        self.wait_until(groups.iter().filter_map(next).chain(commit).min())
    }

    /// How long to sleep when nothing is due before `next`.
    fn wait_until(&self, next: Option<Duration>) -> Duration {
        next.map_or(IDLE, |next| next.saturating_sub(self.now()))
            .min(IDLE)
    }

    fn now(&self) -> Duration {
        self.orders.clock.monotonic()
    }

    fn groups_of(&self, hosts: &HostSet) -> BTreeMap<GroupId, Vec<DomainName>> {
        let held = self.stored.held.iter();
        groups(hosts, held.map(|(id, held)| (id, &held.names[..])))
    }

    /// Whether the certificate in use for the group `id` has `name`.
    fn has(&self, id: &GroupId, name: &DomainName) -> bool {
        let held = self.stored.held.get(id);
        held.is_some_and(|held| held.names.contains(name))
    }

    /// Those of `names` the group `id` has no certificate for, from the
    /// certification authority of the setting.
    fn missing(&self, id: &GroupId, names: &[DomainName]) -> Vec<DomainName> {
        let held = self.stored.held.get(id);
        let is_of_another = held.is_some_and(|held| held.directory != self.followed.directory);
        names
            .iter()
            .filter(|name| is_of_another || !self.has(id, name))
            .cloned()
            .collect()
    }

    /// Why nothing is ordered at all.
    fn blocked(&self) -> Option<&'static str> {
        if self.followed.contact.is_empty() {
            Some(
                "the setting acme.contact holds no address, so no certification authority is contacted",
            )
        } else if self.orders.challenges.is_empty() {
            Some("neither an https listener nor an http one is open, so no name can be verified")
        } else {
            None
        }
    }

    /// Another certification authority, or another contact, may accept what
    /// was refused.
    fn follow(&mut self, settings: &Settings) {
        if is_another(&self.followed, settings) {
            for memory in self.groups.values_mut() {
                memory.failed = None;
            }
            for memory in self.names.values_mut() {
                if memory.refused.take().is_some() {
                    memory.next = Duration::ZERO;
                }
            }
        }
        self.followed = settings.clone();
    }

    /// Drops what is known of names and groups that are no more, their
    /// certificates included.
    async fn forget(&mut self, hosts: &HostSet, groups: &BTreeMap<GroupId, Vec<DomainName>>) {
        self.names.retain(|name, _| hosts.get(name).is_some());
        self.groups.retain(|id, _| groups.contains_key(id));
        // A name that went to another group is served by the certificate of
        // the one it left until that one has its own.
        let is_needed = |held: &Held| {
            let mut wanted = held.names.iter().filter(|name| hosts.get(name).is_some());
            wanted.any(|name| !groups.keys().any(|id| self.has(id, name)))
        };
        let certificates: Vec<GroupId> = self
            .stored
            .held
            .iter()
            .filter(|(id, held)| !groups.contains_key(id) && !is_needed(held))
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
            let error = stored::store_certificate(&self.orders.store, id, held, now_unix_ms)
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
                sealed = stored::store_certificate(store, id, held, now).await;
            }
        }
        match sealed {
            Ok(()) => self.sealed_under = Some(newest),
            Err(error) => tracing::error!("the stored keys were not sealed again: {error}"),
        }
    }

    /// Looks up those of `names`, of the group `id`, whose time has come.
    async fn look_up(&mut self, id: &GroupId, names: &[DomainName]) {
        let now = self.now();
        let mut asked = BTreeSet::new();
        let mut lookups = JoinSet::new();
        for name in names {
            let memory = self.names.entry(name.clone()).or_default();
            if !memory.found && memory.next <= now {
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

    /// Orders a certificate for the group `id`, whose names `new` are ready
    /// and missing, unless it would lose a name the one in use has.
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
        let at_unix_ms = self.orders.clock.now_unix_ms();
        let interval = i64::try_from(ACME_NAME_LOSS_INTERVAL.as_millis()).unwrap_or(i64::MAX);
        let is_young = self.stored.held.get(id).is_some_and(|held| {
            // A clock that was ahead has it in the future.
            let age = at_unix_ms.saturating_sub(held.issued_at_unix_ms);
            (0..interval).contains(&age)
        });
        let not_found = |name: &DomainName| {
            let memory = self.names.get(name).filter(|memory| !memory.found);
            memory.map(|memory| memory.not_found.clone())
        };
        let mail_host = hosts.mail_host();
        let brings = new.contains(mail_host) && !in_use.contains(mail_host);
        let may_go = |name: &DomainName| {
            !is_young && name != mail_host && not_found(name) == Some(Some(LookupError::Absent))
        };
        let kept: Vec<DomainName> = in_use
            .iter()
            .filter(|name| !may_go(name))
            .cloned()
            .collect();
        let lost = kept
            .iter()
            .find_map(|name| Some((name, not_found(name)?)))
            .filter(|_| !brings);
        if let Some((lost, why)) = lost {
            let why = why.map_or_else(String::new, |why| format!(": {why}"));
            let reason = format!("a new certificate would lose {lost}{why}");
            let until = self.now() + ACME_NAME_RETRY_MAX;
            self.groups.entry(id.clone()).or_default().held_back = Some((until, reason));
            self.look_up_again(names);
            return;
        }

        let is_found = |name: &&DomainName| {
            let is_wanted = new.contains(name) || in_use.contains(name);
            is_wanted && not_found(name).is_none()
        };
        let wanted = Wanted {
            names: names.iter().filter(is_found).cloned().collect(),
            kept,
            brings: brings.then(|| mail_host.clone()),
            new,
        };
        self.show(groups, Some(id));
        tracing::info!(group = %id, names = wanted.names.len(), "a certificate is ordered");
        let attempt = StoreAttempt {
            domain: id.stored_domain(),
            part: id.part,
            directory: settings.directory.clone(),
            at_unix_ms,
            outcome: AttemptOutcome::Begun,
        };
        // First, so that a server that stops in the middle does not order
        // again at each start, and that nothing is ordered for a store that
        // takes no certificate.
        let begun = self.record([(id.clone(), attempt.clone())]).await;
        let obtained = match begun {
            Ok(()) => self.obtain(settings, id, &wanted).await,
            Err(error) => Err(AttemptError::NotRecorded(error)),
        };
        // Whatever came of it, the names are looked up before the next one.
        self.look_up_again(names);
        (self.attempted)(matches!(&obtained, Ok(outcome) if outcome.issued.is_some()));
        match obtained {
            Ok(outcome) => self.settle(id, outcome, attempt).await,
            Err(error) => self.fail(groups, id, &error, attempt).await,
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

    /// Makes the attempt, unless `settings` change before it ends.
    async fn obtain(
        &self,
        settings: &Settings,
        id: &GroupId,
        wanted: &Wanted,
    ) -> Result<Outcome, AttemptError> {
        let mut changes = self.changes.clone();
        let mut attempt = pin!(caught(self.orders.obtain(settings, id, wanted)));
        loop {
            changes.borrow_and_update();
            if is_another(settings, &(self.settings)()) {
                return Err(AttemptError::Abandoned);
            }
            tokio::select! {
                outcome = &mut attempt => return outcome,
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
        let asked = match error {
            // Nobody was asked.
            AttemptError::NotRecorded(_) => None,
            AttemptError::TooSlow { asked, .. } => *asked,
            _ => self.orders.client.asked_wait(),
        };
        let now = self.now();
        let others = groups.iter().filter(|(other, names)| {
            *other != id && error.is_of_every_group() && !self.missing(other, names).is_empty()
        });
        let others: Vec<GroupId> = others.map(|(other, _)| other.clone()).collect();
        let mut ended = Vec::new();
        for id in others.into_iter().chain([id.clone()]) {
            let memory = self.groups.entry(id.clone()).or_default();
            let was_due = memory.next() <= now;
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

    /// Puts the certificate of `outcome`, if there is one, in use for the
    /// group `id` and stores it, and leaves the names refused out.
    async fn settle(&mut self, id: &GroupId, outcome: Outcome, mut attempt: StoreAttempt) {
        let now = self.now();
        let is_whole = outcome.refused.is_empty();
        for (name, refused) in outcome.refused {
            let memory = self.names.entry(name.clone()).or_default();
            let backoff = Backoff::after(memory.refused, now, ORDERS, refused.asked);
            memory.refused = Some(backoff);
            memory.next = backoff.next;
            memory.leave_out(&name, refused.reason);
        }
        let mut memory = GroupMemory {
            last_attempt: Some(Attempt {
                at_unix_ms: attempt.at_unix_ms,
                error: None,
            }),
            ..GroupMemory::default()
        };
        let Some(issued) = outcome.issued else {
            let error = "the certification authority verified no name that is missing";
            if let Some(last) = &mut memory.last_attempt {
                last.error = Some(error.to_owned());
            }
            self.groups.insert(id.clone(), memory);
            attempt.outcome = AttemptOutcome::Failed(error.to_owned());
            self.record_end(vec![(id.clone(), attempt)]).await;
            return;
        };
        self.groups.insert(id.clone(), memory);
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
            row: HeldRow::Pending(attempt),
        };
        self.stored.held.insert(id.clone(), held);
        // Before it is stored: a store that refuses it does not keep the
        // server from serving it.
        self.put_in_use();
        self.unstored = None;
        self.commit().await;
    }

    /// Puts the certificates held in use, each for those of its names that
    /// the host set has now.
    fn put_in_use(&self) {
        let hosts = Arc::clone(&self.hosts.borrow());
        let groups = self.groups_of(&hosts);
        let is_own = |id: &GroupId, name| {
            let names = groups.get(id);
            names.is_some_and(|names: &Vec<DomainName>| names.contains(name))
        };
        // The certificate of the group a name is in comes last, and wins.
        let names = [false, true].into_iter().flat_map(|own| {
            let held = self.stored.held.iter();
            held.flat_map(move |(id, held)| held.names.iter().map(move |name| (id, held, name)))
                .filter(move |(id, _, name)| is_own(id, name) == own)
        });
        let wanted = names.filter(|(_, _, name)| hosts.get(name).is_some());
        self.certificates
            .replace(wanted.map(|(_, held, name)| (name.clone(), held.certificate.clone())));
    }

    /// Shows the state of `groups`, the one of `ordered` being ordered.
    fn show(&self, groups: &BTreeMap<GroupId, Vec<DomainName>>, ordered: Option<&GroupId>) {
        let blocked = self.blocked();
        let retry = ACME_RETRY_MIN.as_secs() / 60;
        let failed = format!(
            "the last attempt did not end well, another one follows; after a restart of the server, no later than {retry} minutes after it"
        );
        let shown = groups.iter().map(|(id, names)| {
            let missing = self.missing(id, names);
            let memory = self.groups.get(id);
            let held = self.stored.held.get(id);
            let left_out: Vec<LeftOut> = missing
                .iter()
                .filter_map(|name| {
                    Some(LeftOut {
                        name: name.to_string(),
                        reason: self.names.get(name)?.left_out.clone()?,
                    })
                })
                .collect();
            let waiting = |reason: &str| State::Waiting {
                reason: reason.to_owned(),
            };
            let state = if ordered == Some(id) {
                State::Ordering
            } else if missing.is_empty() {
                State::Issued
            } else if let Some(blocked) = blocked {
                waiting(blocked)
            } else if memory.is_some_and(|memory| memory.failed.is_some()) {
                waiting(&failed)
            } else if let Some((_, reason)) = memory.and_then(|memory| memory.held_back.as_ref()) {
                waiting(reason)
            } else if left_out.len() == missing.len() {
                waiting("the names left out are tried again")
            } else if held.is_some_and(|held| held.directory != self.followed.directory) {
                waiting(
                    "the certificate in use comes from another certification authority than the one of the setting acme.directory, and its turn has not come yet",
                )
            } else {
                waiting("its turn has not come yet")
            };
            let status = GroupStatus {
                group: id.to_string(),
                names: names.iter().map(ToString::to_string).collect(),
                certificate: held.map(|held| CertificateStatus {
                    names: held.names.iter().map(ToString::to_string).collect(),
                    key_type: held.key.key_type().name(),
                    directory: held.directory.clone(),
                    issued_at_unix_ms: held.issued_at_unix_ms,
                }),
                left_out,
                state,
                last_attempt: memory
                    .and_then(|memory| memory.last_attempt.clone())
                    .or_else(|| {
                        // The one of a server stopped since.
                        held.map(|held| Attempt {
                            at_unix_ms: held.issued_at_unix_ms,
                            error: None,
                        })
                    }),
            };
            (Position(id.clone()), status)
        });
        self.status.set(shown.collect());
    }
}

/// Whether a certification authority may answer otherwise under `now` than
/// under `before`.
fn is_another(before: &Settings, now: &Settings) -> bool {
    before.contact != now.contact || before.directory != now.directory
}

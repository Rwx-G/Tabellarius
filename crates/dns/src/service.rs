//! The resolver in service: which one answers, whether its validation was
//! proven, and the check that proves it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::limits::{
    DNS_BOGUS_REMEMBERED, DNS_CACHE_BYTES, DNS_CHECK_FIRST_RETRY, DNS_CHECK_INTERVAL,
    DNS_CHECK_RETRY_INTERVAL, DNS_KEY_COUNT_DEADLINE, DNS_LISTS_CACHE_BYTES, DNS_LOOKUP_DEADLINE,
    DNS_OWN_CACHES_BYTES, DNS_SECOND_CHECK_PATIENCE,
};
use tokio::sync::watch;

use crate::answer::{Absence, Answer, Found};
use crate::cache::{Absent, Usage};
use crate::dane::text;
use crate::inquiry::Inquiry;
use crate::resolver::{Host, ShortResolver, TrustAnchor, build, validated};

/// What a [`Dns`] is made of.
pub struct Settings {
    /// The `resolv.conf` naming the nameservers of the host.
    pub resolv_conf: PathBuf,
    /// The keys validation starts from.
    pub trust_anchor: TrustAnchor,
    /// Where its alerts go.
    pub alerts: Arc<dyn AlertSink>,
    /// The clock dating its checks.
    pub clock: Arc<dyn Clock>,
    /// Told the bytes the caches hold, whenever that changes.
    pub cache_usage: Box<dyn Fn(u64) + Send + Sync>,
}

/// Whether answers can be authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validation {
    /// The last check proved it.
    Available,
    /// No answer is `Secure` for now.
    Unavailable {
        /// What the last check found.
        reason: String,
    },
}

/// The state of validation, for the Administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Whether answers can be authenticated.
    pub validation: Validation,
    /// When the last check ended, UTC Unix milliseconds; `None` before the
    /// first one did.
    pub checked_at_unix_ms: Option<i64>,
}

/// The resolver of the server.
pub struct Dns {
    resolv_conf: PathBuf,
    trust_anchor: TrustAnchor,
    pub(crate) alerts: Arc<dyn AlertSink>,
    pub(crate) clock: Arc<dyn Clock>,
    cache_usage: Box<dyn Fn(u64) + Send + Sync>,
    state: Mutex<State>,
    /// Per blocklist, since when it gave documented answers only.
    quiet_lists: Mutex<HashMap<String, Duration>>,
    lists: Mutex<Lists>,
    /// How many checks ended.
    checks: watch::Sender<u64>,
}

/// What is kept of the answers of blocklists.
#[derive(Default)]
struct Lists {
    /// What asks them, with caches of its own.
    serving: Option<Arc<Serving>>,
    absent: Absent,
}

struct State {
    status: Status,
    /// What answers; `None` while the host names no nameserver.
    serving: Option<Arc<Serving>>,
    /// The last `resolv.conf` whose dropped lines were logged.
    logged_host: Vec<u8>,
}

/// A resolver with what it was built from.
pub(crate) struct Serving {
    /// The `resolv.conf` it was built from.
    host_text: Vec<u8>,
    config: ResolverConfig,
    options: ResolverOpts,
    /// The keys it validates from, if it does.
    anchor: Option<TrustAnchor>,
    resolver: ShortResolver,
    pub(crate) usage: Usage,
    /// The questions whose answer the resolver does not hold: those found to
    /// have no valid one, and those with one that it refuses. Every one is
    /// counted by `usage`, which bounds them.
    settled: Mutex<HashMap<(Name, RecordType), Settled>>,
}

/// What came of a question that the resolver had no valid answer to.
struct Settled {
    answer: Answer,
    /// The name it is about.
    end: Name,
    /// Until when it is remembered.
    until: Duration,
}

/// What came of a question.
pub(crate) struct Asked {
    pub(crate) answer: Answer,
    /// How long an absence may be kept, when its zone says it.
    pub(crate) absent_for: Option<Duration>,
    /// The name an answer with a [`Found`] is about: the one asked, or the end
    /// of its aliases.
    pub(crate) end: Name,
}

impl Serving {
    fn new(
        host_text: Vec<u8>,
        config: ResolverConfig,
        options: ResolverOpts,
        anchor: Option<TrustAnchor>,
        budget: u64,
    ) -> Result<Self, NetError> {
        Ok(Self {
            resolver: build(config.clone(), options.clone(), anchor.as_ref())?,
            host_text,
            config,
            options,
            anchor,
            usage: Usage::new(budget),
            settled: Mutex::new(HashMap::new()),
        })
    }

    /// Whether `other` asks the same nameservers and validates as this one does.
    fn is_like(&self, other: &Self) -> bool {
        self.anchor.is_some() == other.anchor.is_some() && self.host_text == other.host_text
    }

    /// Another one with empty caches, validating from `anchor`.
    pub(crate) fn fresh(&self, anchor: Option<TrustAnchor>) -> Result<Self, NetError> {
        self.emptied(anchor, self.usage.budget())
    }

    /// [`Serving::fresh`] with caches of at most `budget` bytes.
    fn emptied(&self, anchor: Option<TrustAnchor>, budget: u64) -> Result<Self, NetError> {
        Self::new(
            self.host_text.clone(),
            self.config.clone(),
            self.options.clone(),
            anchor,
            budget,
        )
    }

    pub(crate) async fn lookup(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Lookup, NetError> {
        self.resolver.lookup(name.clone(), record_type).await
    }

    /// The response to a question, asked for again past the caches, and whether
    /// the validator refuses it. The error says why there is none.
    pub(crate) async fn validated(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<(Message, bool), String> {
        let anchor = self.anchor.as_ref().ok_or("nothing is validated")?;
        let question = Query::query(name.clone(), record_type);
        validated(self.config.clone(), self.options.clone(), anchor, question)
            .await
            .map_err(|error| error.to_string())
    }

    /// Empties what it can of its caches: a lookup whose nameserver is silent has
    /// it live on, and each of many could keep another one.
    fn forget(&self) {
        self.resolver.clear_cache();
        self.settled().clear();
    }

    fn settled(&self) -> MutexGuard<'_, HashMap<(Name, RecordType), Settled>> {
        self.settled.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why validation is not proven, with the resolver that answers without it.
struct Unproven {
    serving: Option<Arc<Serving>>,
    reason: String,
}

impl Dns {
    /// The resolver `settings` describe. It answers nothing until
    /// [`Dns::watch`] runs.
    pub fn new(settings: Settings) -> Self {
        Self {
            resolv_conf: settings.resolv_conf,
            trust_anchor: settings.trust_anchor,
            alerts: settings.alerts,
            clock: settings.clock,
            cache_usage: settings.cache_usage,
            state: Mutex::new(State {
                status: Status {
                    validation: Validation::Unavailable {
                        reason: "the first check has not ended yet".to_owned(),
                    },
                    checked_at_unix_ms: None,
                },
                serving: None,
                logged_host: Vec::new(),
            }),
            quiet_lists: Mutex::new(HashMap::new()),
            lists: Mutex::default(),
            checks: watch::Sender::new(0),
        }
    }

    /// Waits until the first check ended. Before that a lookup may have no
    /// nameserver to ask, which says nothing of what it is about.
    pub async fn first_check(&self) {
        // The sender lives as long as `self`.
        let _ = self.checks.subscribe().wait_for(|ended| *ended > 0).await;
    }

    /// The same, and when that check failed, until the second one ended too, for
    /// at most [`DNS_SECOND_CHECK_PATIENCE`]: for who does without validation
    /// once it is unavailable, as it is for a moment where the network comes up
    /// after the server.
    pub async fn checks_at_start(&self) {
        self.first_check().await;
        if self.status().validation == Validation::Available {
            return;
        }
        let mut checks = self.checks.subscribe();
        let second = checks.wait_for(|ended| *ended > 1);
        let _ = tokio::time::timeout(DNS_SECOND_CHECK_PATIENCE, second).await;
    }

    /// The state of validation.
    pub fn status(&self) -> Status {
        self.state().status.clone()
    }

    /// Checks validation again and again, for as long as it is polled.
    pub async fn watch(&self) {
        let mut after_failure = DNS_CHECK_FIRST_RETRY;
        loop {
            let interval = match self.check().await {
                Validation::Available => DNS_CHECK_INTERVAL,
                Validation::Unavailable { .. } => after_failure,
            };
            after_failure = DNS_CHECK_RETRY_INTERVAL;
            tokio::time::sleep(interval).await;
        }
    }

    /// Reads the `resolv.conf` of the host and finds out whether its
    /// nameservers let answers be authenticated; returns the new state. While
    /// validation works, one failure is not believed: a lost packet would end
    /// it, and open an alert.
    pub async fn check(&self) -> Validation {
        let mut proof = self.prove().await;
        if proof.is_err() && self.status().validation == Validation::Available {
            proof = self.prove().await;
        }
        let (serving, validation) = match proof {
            Ok(serving) => (Some(serving), Validation::Available),
            Err(Unproven { serving, reason }) => (serving, Validation::Unavailable { reason }),
        };
        self.serve(
            serving,
            Status {
                validation: validation.clone(),
                checked_at_unix_ms: Some(self.clock.now_unix_ms()),
            },
        );
        self.checks.send_modify(|ended| *ended += 1);
        match &validation {
            Validation::Available => self.alerts.clear(&AlertKey::dns_validation()),
            Validation::Unavailable { reason } => {
                self.alerts.raise(Alert::DnsValidationUnavailable {
                    reason: reason.clone(),
                });
            }
        }
        validation
    }

    /// A resolver for the nameservers of the host that proved its
    /// validation.
    async fn prove(&self) -> Result<Arc<Serving>, Unproven> {
        let path = self.resolv_conf.display();
        let unusable = |reason: String| Unproven {
            serving: None,
            reason,
        };
        let text = tokio::fs::read(&self.resolv_conf)
            .await
            .map_err(|error| unusable(format!("cannot read {path}: {error}")))?;
        let host = Host::read(&text);
        self.log_dropped(&text, &host.dropped);
        if host.config.name_servers().is_empty() {
            let dropped: String = host
                .dropped
                .iter()
                .map(|line| format!("; {line}"))
                .collect();
            return Err(unusable(format!(
                "{path} names no usable nameserver{dropped}"
            )));
        }
        let unbuilt = |error: NetError| unusable(format!("the resolver cannot be built: {error}"));
        let anchor = Some(self.trust_anchor.clone());
        // Its caches are empty, so the check asks the nameservers.
        let candidate = Serving::new(text, host.config, host.options, anchor, DNS_CACHE_BYTES)
            .map_err(unbuilt)?;
        let plain = Arc::new(candidate.fresh(None).map_err(unbuilt)?);
        // Names are resolved before the first check ends.
        {
            let mut state = self.state();
            if state.serving.is_none() {
                state.serving = Some(Arc::clone(&plain));
            }
        }
        let candidate = Arc::new(candidate);
        let asked = self.check_apex(&candidate);
        let reason = match tokio::time::timeout(DNS_LOOKUP_DEADLINE, asked).await {
            Ok(Ok(true)) => return Ok(candidate),
            Ok(Ok(false)) => format!(
                "the nameservers of {path} give no valid signature for the zone {}, so they drop DNSSEC records or the clock of the host is wrong",
                self.trust_anchor.zone()
            ),
            Ok(Err(reason)) => format!("the zone {}: {reason}", self.trust_anchor.zone()),
            Err(_) => format!(
                "no answer about the zone {} in time",
                self.trust_anchor.zone()
            ),
        };
        Err(Unproven {
            serving: Some(plain),
            reason,
        })
    }

    /// Whether `candidate` authenticates what the zone of the trust anchor
    /// has at its apex, and what it has not: some nameservers pass on
    /// signatures but no proof of absence.
    async fn check_apex(&self, candidate: &Arc<Serving>) -> Result<bool, String> {
        let zone = self.trust_anchor.zone();
        let mut inquiry = Inquiry::new(self, candidate, zone);
        let present = inquiry.answer(zone, RecordType::SOA).await?;
        // An apex never has an alias.
        let absent = inquiry.answer(zone, RecordType::CNAME).await?;
        Ok(matches!(present, Answer::Secure(Found::Records(_)))
            && absent == Answer::Secure(Found::Absent(Absence::Records)))
    }

    /// Logs the lines of the `resolv.conf` `text` that are not used, once
    /// for as long as the file stays the same.
    fn log_dropped(&self, text: &[u8], dropped: &[String]) {
        let mut state = self.state();
        if state.logged_host == text {
            return;
        }
        state.logged_host = text.to_vec();
        drop(state);
        for line in dropped {
            tracing::warn!("{}: {line}", self.resolv_conf.display());
        }
    }

    /// The `record_type` records of `name`, a complete name in ASCII form.
    pub async fn lookup(&self, name: &str, record_type: RecordType) -> Answer {
        match complete(name) {
            Ok(name) => self.lookup_name(&name, record_type).await,
            Err(reason) => Answer::unavailable(reason),
        }
    }

    /// The MX records of `domain`, a complete name in ASCII form, and the name
    /// they are about when there is an answer: the domain, or the end of its
    /// aliases, in ASCII and lowercase, without a final dot.
    pub async fn mail_servers(&self, domain: &str) -> (Answer, String) {
        match complete(domain) {
            Ok(name) => {
                let (answer, end) = self.lookup_to_end(&name, RecordType::MX).await;
                (answer, text(&end))
            }
            Err(reason) => (Answer::unavailable(reason), domain.to_owned()),
        }
    }

    pub(crate) async fn lookup_name(&self, name: &Name, record_type: RecordType) -> Answer {
        self.lookup_to_end(name, record_type).await.0
    }

    /// The `record_type` records of `name`, and the name they are about when
    /// there is an answer: `name`, or the end of its aliases.
    pub(crate) async fn lookup_to_end(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> (Answer, Name) {
        match self.with_room(name, record_type) {
            Ok(serving) => {
                let asked = self.ask_fully(&serving, name, record_type).await;
                (asked.answer, asked.end)
            }
            Err(reason) => (Answer::unavailable(reason), name.clone()),
        }
    }

    /// Lookups with the state of validation of this resolver, but caches of
    /// their own, empty at first: for somebody who just changed a record and
    /// asks what the DNS holds now.
    pub fn with_own_caches(self: &Arc<Self>) -> OwnCaches {
        let serving = self
            .in_service()
            .and_then(|serving| {
                serving
                    .emptied(serving.anchor.clone(), DNS_OWN_CACHES_BYTES)
                    .map_err(|error| error.to_string())
            })
            .map(Arc::new);
        OwnCaches {
            dns: Arc::clone(self),
            serving: Mutex::new(serving),
        }
    }

    /// What asks the blocklists about `name`, with the question counted.
    pub(crate) fn for_lists(&self, name: &Name) -> Result<Arc<Serving>, String> {
        let in_service = self.in_service()?;
        let mut lists = self.lists_for(&in_service);
        if let Some(current) = &lists.serving
            && !current.usage.is_over()
            && current.usage.admit(name, RecordType::A)
        {
            return Ok(Arc::clone(current));
        }
        let fresh = in_service
            .emptied(in_service.anchor.clone(), DNS_LISTS_CACHE_BYTES)
            .map(Arc::new)
            .map_err(|error| error.to_string())?;
        fresh.usage.ask(name, RecordType::A);
        if let Some(full) = lists.serving.replace(Arc::clone(&fresh)) {
            full.forget();
        }
        Ok(fresh)
    }

    /// What asks a blocklist with nothing remembered.
    pub(crate) fn for_test(&self) -> Result<Arc<Serving>, String> {
        let in_service = self.in_service()?;
        in_service
            .emptied(in_service.anchor.clone(), DNS_OWN_CACHES_BYTES)
            .map(Arc::new)
            .map_err(|error| error.to_string())
    }

    /// Whether `list` was found lately not to hold `name`.
    pub(crate) fn is_absent(&self, list: &str, name: &Name) -> bool {
        let Some(in_service) = self.serving() else {
            return false;
        };
        let now = self.clock.monotonic();
        self.lists_for(&in_service).absent.holds(list, name, now)
    }

    /// Remembers that `list` does not hold `name`, for as long as its zone gives.
    pub(crate) fn remember_absent(&self, list: &str, name: &Name, time: Duration) {
        let now = self.clock.monotonic();
        self.lists().absent.add(list, name, now, time);
    }

    /// What is kept of the answers of blocklists, emptied when it came from other
    /// nameservers than those of `in_service`, or with another validation.
    fn lists_for(&self, in_service: &Serving) -> MutexGuard<'_, Lists> {
        let mut lists = self.lists();
        let current = lists.serving.as_ref();
        if current.is_some_and(|current| !current.is_like(in_service)) {
            *lists = Lists::default();
        }
        lists
    }

    fn lists(&self) -> MutexGuard<'_, Lists> {
        self.lists.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the bytes the caches hold.
    fn report_usage(&self) {
        let bytes = |serving: Option<Arc<Serving>>| serving.map_or(0, |one| one.usage.bytes());
        let of_lists = bytes(self.lists().serving.clone());
        (self.cache_usage)(bytes(self.serving()) + of_lists);
    }

    /// The answer of `serving`, which counted the question.
    async fn ask(&self, serving: &Arc<Serving>, name: &Name, record_type: RecordType) -> Answer {
        self.ask_fully(serving, name, record_type).await.answer
    }

    /// As [`Dns::ask`], with all that is known of the answer.
    pub(crate) async fn ask_fully(
        &self,
        serving: &Arc<Serving>,
        name: &Name,
        record_type: RecordType,
    ) -> Asked {
        let mut inquiry = Inquiry::new(self, serving, self.trust_anchor.zone());
        let found = self.find(&mut inquiry, name, record_type);
        let answer = tokio::time::timeout(DNS_LOOKUP_DEADLINE, found)
            .await
            .unwrap_or_else(|_| Answer::unavailable("no answer in time"));
        let absent_for = inquiry.absent_for();
        let end = inquiry.end.clone();
        if matches!(answer, Answer::Secure(_) | Answer::Insecure(_)) {
            // What it cannot count in time has its flat charge.
            let _ = tokio::time::timeout(DNS_KEY_COUNT_DEADLINE, inquiry.count_keys()).await;
        }
        let answer = match answer {
            // A check may have failed since the question was asked.
            Answer::Secure(found) if self.status().validation != Validation::Available => {
                Answer::Insecure(found)
            }
            answer => answer,
        };
        Asked {
            answer,
            absent_for,
            end,
        }
    }

    /// The answer to `inquiry` about the `record_type` records of `name`. A
    /// bogus one is checked before it is said. What the resolver does not hold is
    /// remembered here.
    async fn find(
        &self,
        inquiry: &mut Inquiry<'_>,
        name: &Name,
        record_type: RecordType,
    ) -> Answer {
        let serving = inquiry.serving();
        let question = (name.clone(), record_type);
        if let Some(settled) = serving.settled().get(&question)
            && self.clock.monotonic() < settled.until
        {
            inquiry.end.clone_from(&settled.end);
            return settled.answer.clone();
        }
        let (answer, is_first) = match inquiry.answer(name, record_type).await {
            Ok(Answer::Bogus) => (self.confirm(inquiry, name, record_type).await, false),
            Ok(answer) => (Ok(answer), true),
            Err(reason) => (Err(reason), false),
        };
        let answer = answer.unwrap_or_else(Answer::unavailable);
        let is_costly = answer == Answer::Bogus || !is_first && inquiry.is_exhausted();
        let time = inquiry
            .settled_for
            .or(is_costly.then_some(DNS_BOGUS_REMEMBERED));
        if let Some(time) = time {
            let settled = Settled {
                answer: answer.clone(),
                end: inquiry.end.clone(),
                until: self.clock.monotonic().saturating_add(time),
            };
            serving.settled().insert(question, settled);
        }
        answer
    }

    /// Asks once more, with empty caches, for what was bogus and has nothing
    /// missing: what is missing now may have come since, and what comes now
    /// may have been missing.
    async fn confirm(
        &self,
        inquiry: &mut Inquiry<'_>,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Answer, String> {
        inquiry.fetch_links(name, record_type).await?;
        let serving = inquiry.serving();
        let again = serving
            .fresh(serving.anchor.clone())
            .map_err(|error| error.to_string())?;
        let again = Arc::new(again);
        let mut second = Inquiry::new(self, &again, self.trust_anchor.zone());
        let answer = second.answer(name, record_type).await;
        inquiry.end = second.end;
        inquiry.settled_for = second.settled_for;
        answer
    }

    /// The resolver in service, with the question counted: replaced first by
    /// one with empty caches if its own have no room for it.
    fn with_room(&self, name: &Name, record_type: RecordType) -> Result<Arc<Serving>, String> {
        loop {
            let serving = self.in_service()?;
            if serving.usage.admit(name, record_type) {
                return Ok(serving);
            }
            self.replace(&serving);
        }
    }

    /// Counts what `result` left in the caches of `serving`, and replaces it
    /// if that passes the budget.
    pub(crate) fn count(
        &self,
        serving: &Arc<Serving>,
        name: &Name,
        record_type: RecordType,
        result: &Result<Lookup, NetError>,
    ) {
        serving.usage.count(name, record_type, result);
        let is_of_lists = || {
            let lists = self.lists();
            let current = lists.serving.as_ref();
            current.is_some_and(|current| Arc::ptr_eq(current, serving))
        };
        if self.is_serving(serving) {
            if serving.usage.is_over() {
                self.replace(serving);
                return;
            }
        } else if !is_of_lists() {
            return;
        }
        self.report_usage();
    }

    /// Puts one with empty caches in the place of `full`, unless another is
    /// in service by now: a check may have withdrawn it.
    fn replace(&self, full: &Arc<Serving>) {
        // It was built once from the same: a failure leaves none in service
        // until the next check says why.
        let fresh = full.fresh(full.anchor.clone()).ok().map(Arc::new);
        let mut state = self.state();
        if !state
            .serving
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, full))
        {
            return;
        }
        state.serving = fresh;
        drop(state);
        full.forget();
        self.report_usage();
    }

    fn is_serving(&self, serving: &Arc<Serving>) -> bool {
        self.serving()
            .is_some_and(|current| Arc::ptr_eq(&current, serving))
    }

    fn serving(&self) -> Option<Arc<Serving>> {
        self.state().serving.clone()
    }

    /// The resolver in service, or why there is none.
    fn in_service(&self) -> Result<Arc<Serving>, String> {
        self.serving()
            .ok_or_else(|| match self.status().validation {
                Validation::Unavailable { reason } => reason,
                Validation::Available => "the nameservers just changed".to_owned(),
            })
    }

    /// Records `status` and puts `next` in service, unless the resolver in
    /// service is the same but for its caches, which are worth keeping.
    fn serve(&self, next: Option<Arc<Serving>>, status: Status) {
        let mut state = self.state();
        state.status = status;
        if let (Some(current), Some(next)) = (&state.serving, &next)
            && current.is_like(next)
        {
            return;
        }
        state.serving = next;
        drop(state);
        self.report_usage();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn quiet_lists(&self) -> MutexGuard<'_, HashMap<String, Duration>> {
        self.quiet_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Lookups through caches of their own, which are dropped with this
/// ([`Dns::with_own_caches`]). Past [`DNS_OWN_CACHES_BYTES`] empty ones take
/// over.
pub struct OwnCaches {
    dns: Arc<Dns>,
    /// What answers, or why nothing does.
    serving: Mutex<Result<Arc<Serving>, String>>,
}

impl OwnCaches {
    /// As [`Dns::lookup`].
    pub async fn lookup(&self, name: &str, record_type: RecordType) -> Answer {
        let asked = complete(name).and_then(|name| {
            let serving = self.with_room(&name, record_type)?;
            Ok((serving, name))
        });
        match asked {
            Ok((serving, name)) => self.dns.ask(&serving, &name, record_type).await,
            Err(reason) => Answer::unavailable(reason),
        }
    }

    /// The resolver to ask, with the question counted.
    fn with_room(&self, name: &Name, record_type: RecordType) -> Result<Arc<Serving>, String> {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        let current = serving.clone()?;
        if !current.usage.is_over() && current.usage.admit(name, record_type) {
            return Ok(current);
        }
        let fresh = current
            .fresh(current.anchor.clone())
            .map(Arc::new)
            .map_err(|error| error.to_string())?;
        fresh.usage.ask(name, record_type);
        *serving = Ok(Arc::clone(&fresh));
        Ok(fresh)
    }
}

/// The complete name `name` spells in ASCII form, or why it spells none.
pub(crate) fn complete(name: &str) -> Result<Name, String> {
    let mut name = Name::from_ascii(name).map_err(|error| format!("not a name: {error}"))?;
    name.set_fqdn(true);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use std::io;

    use tabellarius_types::ManualClock;
    use tabellarius_types::alert::NoAlerts;
    use tabellarius_types::limits::DNS_CACHE_BYTES_PER_QUESTION;

    use super::*;
    use crate::resolver::Host;

    fn serving(anchor: Option<TrustAnchor>) -> Arc<Serving> {
        let text = b"nameserver 192.0.2.53\n";
        let host = Host::read(text);
        let serving = Serving::new(
            text.to_vec(),
            host.config,
            host.options,
            anchor,
            DNS_CACHE_BYTES,
        );
        Arc::new(serving.expect("built"))
    }

    fn dns(resolv_conf: PathBuf) -> Dns {
        Dns::new(Settings {
            resolv_conf,
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(ManualClock::new(0)),
            cache_usage: Box::new(|_| {}),
        })
    }

    /// Keeps what is logged on the thread of a test.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("sound").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_dropped_line_is_logged_once_for_each_content_of_the_file() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        // With one subscriber alive, `tracing` disables for good a log line that a
        // thread without it, that of another test, comes to first.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _logging = tracing::subscriber::set_default(subscriber);
        let file = std::env::temp_dir().join(format!("tabellarius-dns-{}", std::process::id()));
        let dns = dns(file.clone());
        let times = |address: &str| {
            let log = log.0.lock().expect("sound");
            String::from_utf8_lossy(&log).matches(address).count()
        };
        for (address, expected) in [("fe80::1", 1), ("fe80::1", 1), ("fe80::2", 1)] {
            std::fs::write(&file, format!("nameserver {address}%eth0\n")).expect("written");
            dns.check().await;
            assert_eq!(times(address), expected, "{address}");
        }
        std::fs::remove_file(&file).expect("removed");
    }

    #[tokio::test]
    async fn own_caches_stay_within_a_budget_of_their_own() {
        const ROOM: u64 = DNS_OWN_CACHES_BYTES / DNS_CACHE_BYTES_PER_QUESTION;
        let dns = Arc::new(dns(PathBuf::from("resolv.conf")));
        let in_service = serving(Some(TrustAnchor::root()));
        dns.state().serving = Some(Arc::clone(&in_service));
        let own = dns.with_own_caches();
        let resolver = |number: u64| {
            let name = complete(&format!("n{number}.example")).expect("a name");
            own.with_room(&name, RecordType::A).expect("a resolver")
        };
        let first = resolver(0);
        assert!(first.anchor.is_some(), "it validates as well");
        for number in 0..ROOM {
            assert!(Arc::ptr_eq(&resolver(number), &first), "{number}");
        }
        let next = resolver(ROOM);
        assert!(!Arc::ptr_eq(&next, &first));
        assert_eq!(next.usage.bytes(), DNS_CACHE_BYTES_PER_QUESTION);

        // An answer larger than what is left counts for the next question.
        for number in 0..=ROOM {
            let name = complete(&format!("n{number}.example")).expect("a name");
            next.usage.ask(&name, RecordType::MX);
        }
        assert!(!Arc::ptr_eq(&resolver(ROOM), &next));
        assert!(dns.is_serving(&in_service));
        assert_eq!(in_service.usage.bytes(), 0);
    }

    #[tokio::test]
    async fn a_full_resolver_is_replaced_only_while_it_is_in_service() {
        let dns = dns(PathBuf::from("resolv.conf"));
        let full = serving(Some(TrustAnchor::root()));
        dns.state().serving = Some(Arc::clone(&full));
        dns.replace(&full);
        let fresh = dns.serving().expect("another one");
        assert!(!Arc::ptr_eq(&fresh, &full));
        assert!(fresh.anchor.is_some(), "it validates as well");

        // A check put another one in service meanwhile.
        let plain = serving(None);
        dns.state().serving = Some(Arc::clone(&plain));
        dns.replace(&full);
        assert!(dns.is_serving(&plain));

        // Or withdrew it without one.
        dns.state().serving = None;
        dns.replace(&full);
        assert!(dns.serving().is_none());
    }

    /// A lookup that still uses it does not keep its caches.
    #[test]
    fn a_resolver_that_is_replaced_forgets_its_answers() {
        let dns = dns(PathBuf::new());
        let full = serving(None);
        dns.state().serving = Some(Arc::clone(&full));
        let question = (complete("example.com").expect("a name"), RecordType::A);
        let settled = Settled {
            answer: Answer::Bogus,
            end: question.0.clone(),
            until: Duration::MAX,
        };
        full.settled().insert(question, settled);
        dns.replace(&full);
        assert!(!dns.is_serving(&full));
        assert!(full.settled().is_empty());
    }
}

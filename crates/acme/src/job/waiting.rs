//! The orders that wait until somebody publishes their DNS records: set
//! aside, looked after, and taken up once every nameserver has them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ACME_ORDER_CHECK_INTERVAL, ACME_RECORD_CHECK_INTERVAL, ACME_RECORD_CHECK_INTERVAL_MAX,
    ACME_RECORD_CHECKS_MAX, ACME_RECORD_CHECKS_PER_AGE, ACME_RETRY_MIN, DNS_AUTHORITATIVE_DEADLINE,
};
use tokio::task::JoinError;

use super::{GroupMemory, Issuance, NameMemory, attempt_of};
use crate::groups::GroupId;
use crate::ops::{AcmeOp, AttemptOutcome, StoreAttempt, StoreOrder};
use crate::order::{AttemptError, Open, Resumed};
use crate::retry::{Backoff, ORDERS};
use crate::settings::Settings;
use crate::status::Attempt;
use crate::stored;

/// How an attempt ended that waits for somebody.
const AWAITS: &str = "it waits until somebody publishes the DNS records it needs";

/// How one ended whose order was over when its records were seen.
const OVER: &str =
    "the certification authority ended the order that waited for DNS records, and another follows";

/// What is known of an order that waits, on the monotonic clock.
#[derive(Default)]
pub(super) struct Waiting {
    /// What the nameservers lacked of each record at the last look.
    pub(super) lacking: Option<Vec<Vec<String>>>,
    /// When they are asked again.
    next_look: Duration,
    /// When the certification authority is asked whether it is still open.
    next_question: Duration,
    /// The last time it was taken up, when that failed.
    failed: Option<Backoff>,
    /// The certification authority ended it: it is kept until another takes
    /// its place, whose records are then others.
    pub(super) is_over: bool,
}

/// What a look at the nameservers found.
pub(super) struct Checked {
    id: GroupId,
    /// The URL of the order it was for.
    url: String,
    lacking: Vec<Vec<String>>,
}

/// How long after a look at the nameservers comes the next one, for an order
/// made `age` milliseconds ago.
fn interval_at(age: i64) -> Duration {
    let age = Duration::from_millis(u64::try_from(age).unwrap_or(0));
    let interval = age / ACME_RECORD_CHECKS_PER_AGE;
    interval.clamp(ACME_RECORD_CHECK_INTERVAL, ACME_RECORD_CHECK_INTERVAL_MAX)
}

impl Waiting {
    /// That of an order of a server stopped since, whose last attempt to take
    /// it up `failed`.
    pub(super) fn after_a_start(failed: Option<Backoff>) -> Self {
        Self {
            failed,
            ..Self::default()
        }
    }

    /// Forgets the failures, and has the nameservers asked now.
    pub(super) fn try_again(&mut self) {
        self.failed = None;
        self.next_look = Duration::ZERO;
    }

    fn is_published(&self) -> bool {
        let lacking = self.lacking.as_ref();
        lacking.is_some_and(|lacking| lacking.iter().all(Vec::is_empty))
    }

    fn next_attempt(&self) -> Duration {
        self.failed.map_or(Duration::ZERO, |failed| failed.next)
    }
}

impl Issuance {
    /// The names of the group `id` whose DNS record somebody has to publish.
    pub(super) fn awaited(&self, id: &GroupId) -> BTreeSet<DomainName> {
        let is_over = self.waiting.get(id).is_none_or(|waiting| waiting.is_over);
        let order = self.stored.orders.get(id).filter(|_| !is_over);
        let records = order.into_iter().flat_map(|order| &order.records);
        let hosts = records.map(|record| DomainName::parse(&record.host));
        hosts.filter_map(Result::ok).collect()
    }

    /// Whether `order`, which waits or waited for the group `id`, would still
    /// give something that is missing.
    pub(super) fn is_wanted(
        &self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        order: &StoreOrder,
    ) -> bool {
        let Some(names) = groups.get(id) else {
            return false;
        };
        let mut hosts = order.records.iter().map(|record| &record.host);
        let is_possible = order.directory == self.followed.directory
            && hosts.all(|host| {
                let is_it = |name: &&DomainName| name.as_str() == host;
                names
                    .iter()
                    .find(is_it)
                    .is_some_and(|name| self.dns_names.contains(name))
            });
        let missing = self.missing(id, names);
        let has = |name: &DomainName| order.names.iter().any(|ordered| ordered == name.as_str());
        is_possible && (missing.iter().any(has) || self.due(id, names).is_some())
    }

    /// Sets the order `open`, made by `attempt` for the group `id`, aside
    /// until its records are published. It is stored before it is shown: what
    /// somebody publishes is then never lost.
    pub(super) async fn set_aside(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        open: Open,
        mut attempt: StoreAttempt,
    ) {
        let begun = attempt.clone();
        attempt.outcome = AttemptOutcome::Failed(AWAITS.to_owned());
        let before = self.stored.orders.get(id);
        let replaces_records = before.is_some_and(|before| {
            let mut records = open.records.iter();
            records.any(|record| !before.records.contains(record))
        });
        let order = StoreOrder {
            domain: id.stored_domain(),
            part: id.part,
            directory: attempt.directory.clone(),
            url: open.url,
            names: open.names.iter().map(ToString::to_string).collect(),
            records: open.records,
            made_at_unix_ms: self.now_unix_ms(),
            replaces_records,
        };
        let ops = [
            AcmeOp::StoreAttempt(attempt.clone()),
            AcmeOp::StoreOrder(order.clone()),
        ];
        let now = self.now_unix_ms();
        if let Err(error) = stored::submit(&self.orders.store, ops, now).await {
            let error = AttemptError::NotRecorded(error);
            self.fail(groups, id, &error, begun).await;
            return;
        }
        let records = order.records.len();
        tracing::warn!(group = %id, records, "a certificate waits until somebody publishes DNS records");
        let memory = GroupMemory {
            last_attempt: Some(Attempt {
                at_unix_ms: attempt.at_unix_ms,
                error: Some(AWAITS.to_owned()),
            }),
            tried_at_unix_ms: attempt.at_unix_ms,
            ..GroupMemory::default()
        };
        self.groups.insert(id.clone(), memory);
        self.stored.attempts.insert(id.clone(), attempt);
        self.stored.orders.insert(id.clone(), order);
        let waiting = Waiting {
            next_question: self.now() + ACME_ORDER_CHECK_INTERVAL,
            ..Waiting::default()
        };
        self.waiting.insert(id.clone(), waiting);
    }

    /// Asks the nameservers for the records whose time has come, beside the
    /// job: they may take long, and nothing else waits for them.
    pub(super) fn check_records(&mut self) {
        let now = self.now();
        let mut due: Vec<_> = self
            .waiting
            .iter_mut()
            .filter(|(_, waiting)| !waiting.is_over && !waiting.is_published())
            .filter(|(_, waiting)| waiting.next_look <= now)
            .collect();
        due.sort_by_key(|(_, waiting)| waiting.next_look);
        let free = ACME_RECORD_CHECKS_MAX.saturating_sub(self.checks.len());
        for (id, waiting) in due.into_iter().take(free) {
            let Some(order) = self.stored.orders.get(id) else {
                continue;
            };
            let (id, url, records) = (id.clone(), order.url.clone(), order.records.clone());
            // Should it never come to an end, another one follows.
            let longest = DNS_AUTHORITATIVE_DEADLINE * u32::try_from(records.len()).unwrap_or(1);
            waiting.next_look = now + longest + ACME_RECORD_CHECK_INTERVAL_MAX;
            let published = Arc::clone(&self.published);
            self.checks.spawn(async move {
                let mut lacking = Vec::new();
                for record in records {
                    let found = published(record.name(), record.value.clone()).await;
                    lacking.push(record.lacks(&found));
                }
                Checked { id, url, lacking }
            });
        }
    }

    /// Takes in what a look at the nameservers found.
    pub(super) fn checked(&mut self, checked: Result<Checked, JoinError>) {
        let Checked { id, url, lacking } = match checked {
            Ok(checked) => checked,
            Err(error) => {
                tracing::error!("a look at the nameservers of a DNS record failed: {error}");
                return;
            }
        };
        let (now, now_unix_ms) = (self.now(), self.now_unix_ms());
        let order = self.stored.orders.get(&id).filter(|order| order.url == url);
        if let Some(order) = order
            && let Some(waiting) = self.waiting.get_mut(&id)
        {
            let age = now_unix_ms.saturating_sub(order.made_at_unix_ms);
            waiting.lacking = Some(lacking);
            waiting.next_look = now + interval_at(age);
        }
    }

    /// The group whose order can be taken up now.
    pub(super) fn published_order(&self) -> Option<GroupId> {
        let now = self.now();
        let mut waiting = self.waiting.iter();
        waiting.find_map(|(id, waiting)| {
            let is_ready = !waiting.is_over && waiting.is_published();
            (is_ready && waiting.next_attempt() <= now).then(|| id.clone())
        })
    }

    /// When an order that waits next asks for something. A look that waits
    /// for the end of another is made then.
    pub(super) fn next_of_orders(&self) -> Option<Duration> {
        let is_full = self.checks.len() >= ACME_RECORD_CHECKS_MAX;
        let waiting = self.waiting.values().filter(|waiting| !waiting.is_over);
        let next = waiting.map(|waiting| {
            let question = waiting.next_question.max(self.quiet);
            if waiting.is_published() {
                question.min(waiting.next_attempt().max(self.quiet))
            } else if is_full {
                question
            } else {
                question.min(waiting.next_look)
            }
        });
        next.min()
    }

    /// Asks the certification authority whether the orders that wait are
    /// still open: it ends one after some time, and what was published for
    /// it is then of no use. One that does not answer is asked no more for
    /// now: the job would wait as long for each of the others.
    pub(super) async fn ask_of_orders(&mut self, settings: &Settings) {
        let now = self.now();
        let due = self.waiting.iter_mut();
        let due = due.filter(|(_, waiting)| !waiting.is_over && waiting.next_question <= now);
        let mut due: Vec<(Duration, GroupId)> = due
            .map(|(id, waiting)| (waiting.next_question, id.clone()))
            .collect();
        due.sort();
        let mut due = due.into_iter().map(|(_, id)| id);
        while let Some(id) = due.next() {
            let Some(order) = self.stored.orders.get(&id) else {
                continue;
            };
            if let Some(waiting) = self.waiting.get_mut(&id) {
                waiting.next_question = now + ACME_ORDER_CHECK_INTERVAL;
            }
            let asked = self.orders.is_open(settings, &id, &order.url);
            match self.unless_changed(settings, asked).await {
                Ok(true) => {}
                Ok(false) => self.end_order(&id),
                Err(error) => {
                    tracing::warn!(group = %id, "it is not known whether an order still waits for its DNS records: {error}");
                    let now = self.now();
                    let asked = self.orders.asked_by(&error).unwrap_or_default();
                    self.quiet = self.quiet.max(now + asked);
                    // Before this one, should it be the only one that fails.
                    for id in due {
                        if let Some(waiting) = self.waiting.get_mut(&id) {
                            waiting.next_question = now + ACME_RETRY_MIN;
                        }
                    }
                    return;
                }
            }
        }
    }

    /// Notes that the order of the group `id` is over. Another one is made,
    /// not at once when this one was: a certification authority that ends
    /// each of them is not to be asked without end.
    fn end_order(&mut self, id: &GroupId) {
        let awaited = self.awaited(id);
        let made_at = self
            .stored
            .orders
            .get(id)
            .map(|order| order.made_at_unix_ms);
        let age = made_at.map_or(0, |made_at| self.now_unix_ms().saturating_sub(made_at));
        let left = milliseconds(ACME_RETRY_MIN).saturating_sub(age.max(0));
        let next = self.now() + Duration::from_millis(u64::try_from(left).unwrap_or(0));
        for name in awaited {
            let memory: &mut NameMemory = self.names.entry(name).or_default();
            memory.found = false;
            memory.next = memory.next.max(next);
        }
        if let Some(waiting) = self.waiting.get_mut(id) {
            waiting.is_over = true;
        }
        tracing::warn!(group = %id, "{OVER}");
    }

    /// Sees the order of the group `id`, whose records are published, through
    /// to its certificate.
    pub(super) async fn take_up(
        &mut self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        settings: &Settings,
    ) {
        let Some(order) = self.stored.orders.get(id) else {
            return;
        };
        let names = order.names.iter().map(|name| DomainName::parse(name));
        let open = Open {
            url: order.url.clone(),
            names: names.filter_map(Result::ok).collect(),
            records: order.records.clone(),
        };
        self.show(groups, Some(id));
        tracing::info!(group = %id, "the DNS records of a certificate are published");
        let mut attempt = attempt_of(id, settings, self.now_unix_ms());
        let begun = self.record([(id.clone(), attempt.clone())]).await;
        let ended = match begun {
            Ok(()) => {
                let work = self.orders.take_up(settings, id, &open);
                self.unless_changed(settings, work).await
            }
            Err(error) => Err(AttemptError::NotRecorded(error)),
        };
        match ended {
            Ok(Resumed::Ended(outcome)) => {
                (self.attempted)(outcome.issued.is_some());
                if outcome.issued.is_none() {
                    self.end_order(id);
                } else if let Some(waiting) = self.waiting.get_mut(id) {
                    waiting.is_over = true;
                }
                self.settle(groups, id, outcome, attempt).await;
            }
            Ok(Resumed::Gone) => {
                self.end_order(id);
                let memory = self.groups.entry(id.clone()).or_default();
                memory.last_attempt = Some(Attempt {
                    at_unix_ms: attempt.at_unix_ms,
                    error: Some(OVER.to_owned()),
                });
                attempt.outcome = AttemptOutcome::Failed(OVER.to_owned());
                self.record_end(vec![(id.clone(), attempt)]).await;
            }
            Err(error) => {
                (self.attempted)(false);
                let (now, asked) = (self.now(), self.orders.asked_by(&error));
                if let Some(waiting) = self.waiting.get_mut(id)
                    && !matches!(error, AttemptError::Abandoned)
                {
                    waiting.failed = Some(Backoff::after(waiting.failed, now, ORDERS, asked));
                    // The records may be gone by then.
                    waiting.lacking = None;
                    waiting.next_look = waiting.next_attempt();
                }
                self.fail(groups, id, &error, attempt).await;
            }
        }
    }
}

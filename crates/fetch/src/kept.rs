//! The policy in force for a domain: found, kept by the caller, and fetched
//! again when it has to be.

use std::collections::HashMap;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use hyper::StatusCode;
use tabellarius_dns::{Answer, Dns, Found as InDns, RData, RecordType};
use tabellarius_tls::ConnectError;
use tabellarius_types::Clock;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    MTA_STS_FAILURE_MAX_CHARS, MTA_STS_FAILURES_MAX, MTA_STS_KEPT_MIN, MTA_STS_REFRESH_INTERVAL,
    MTA_STS_RETRY_INTERVAL,
};
use tabellarius_types::mta_sts::{POLICY_PATH, POLICY_TYPE, policy_host, record_name};
use tabellarius_types::text::one_line;
use tokio::sync::OnceCell;

use crate::client::{FetchError, Fetcher, Pending, Redirects, Reply};
use crate::policy::{Decision, Policy, PolicyId};

/// Asks the DNS for the TXT records of a name.
pub(crate) type TextLookup = Box<dyn Fn(String) -> Pending<Answer> + Send + Sync>;

/// A policy that was fetched, as it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptPolicy {
    /// The id its record had.
    pub id: PolicyId,
    /// What it says.
    pub policy: Policy,
    /// When it was fetched, UTC Unix milliseconds.
    pub fetched_at_unix_ms: i64,
}

impl KeptPolicy {
    /// Whether it is still to be applied. One that was fetched later than now
    /// is: the clock went back.
    pub fn is_in_force(&self, now_unix_ms: i64) -> bool {
        let lifetime = self.policy.max_age().max(MTA_STS_KEPT_MIN);
        now_unix_ms
            < self
                .fetched_at_unix_ms
                .saturating_add(milliseconds(lifetime))
    }

    /// Whether it can be used without a look at the one there is now.
    /// It is no longer long before it expires, so that one failed fetch does not
    /// end it.
    fn is_fresh(&self, now_unix_ms: i64) -> bool {
        let half = (self.policy.max_age() / 2).max(MTA_STS_KEPT_MIN);
        let fresh = milliseconds(half.min(MTA_STS_REFRESH_INTERVAL));
        now_unix_ms.saturating_sub(self.fetched_at_unix_ms) < fresh
    }
}

/// Why a policy was not read or written where it is kept.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeepError(Arc<dyn Error + Send + Sync>);

impl KeepError {
    /// The error `source` of who keeps the policies.
    pub fn new(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self(source.into().into())
    }
}

/// The outcome of a read or a write of [`KeptPolicies`].
pub type Keeping<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeepError>> + Send + 'a>>;

/// Where the policies are kept, one for each domain.
pub trait KeptPolicies: Send + Sync {
    /// The policy kept for `domain`, expired or not. One that cannot be read
    /// is an error: taken for none, it would be applied no more.
    fn read<'a>(&'a self, domain: &'a DomainName) -> Keeping<'a, Option<KeptPolicy>>;

    /// Keeps `policy` for `domain`, in the place of the one before.
    fn write<'a>(&'a self, domain: &'a DomainName, policy: &'a KeptPolicy) -> Keeping<'a, ()>;
}

/// What failed when a policy was not had, as TLS-RPT tells it (RFC 8460,
/// section 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// The document was not had.
    Fetch,
    /// The certificate of its host is refused.
    Certificate,
    /// The document is no valid policy.
    InvalidPolicy,
    /// A fault of this server, which has no certification authority to trust
    /// or no valid TLS policy. The domain has no part in it, and no report
    /// names it.
    Local,
}

/// Why the policy a record names was not had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What failed.
    pub kind: FailureKind,
    /// Why, on one line, cut at [`MTA_STS_FAILURE_MAX_CHARS`].
    pub reason: String,
}

impl Failure {
    pub(crate) fn new(kind: FailureKind, reason: &str) -> Self {
        let reason = one_line(reason);
        Self {
            kind,
            reason: reason.chars().take(MTA_STS_FAILURE_MAX_CHARS).collect(),
        }
    }
}

impl From<FetchError> for Failure {
    fn from(error: FetchError) -> Self {
        let kind = match &error {
            FetchError::Tls {
                source: ConnectError::Certificate(_),
                ..
            } => FailureKind::Certificate,
            FetchError::Anchors(_)
            | FetchError::Tls {
                source: ConnectError::Policy(_),
                ..
            } => FailureKind::Local,
            _ => FailureKind::Fetch,
        };
        Self::new(kind, &error.to_string())
    }
}

/// What was found for a domain.
#[derive(Clone, Debug)]
pub struct Found {
    /// The policy in force, one of the mode `none` included.
    pub policy: Option<KeptPolicy>,
    /// Why the one its record names was not had, now or within
    /// [`MTA_STS_RETRY_INTERVAL`]. The policy is then an earlier one.
    pub failure: Option<Failure>,
    /// Why the policy, just fetched or with a time put right, is not kept.
    pub not_kept: Option<KeepError>,
}

impl Found {
    /// What the policy in force says of `mx`, a host the mail would go to.
    pub fn decision(&self, mx: &DomainName) -> Decision {
        match (&self.policy, &self.failure) {
            (Some(kept), _) => kept.policy.decision(mx),
            (None, Some(failure)) if failure.kind == FailureKind::Local => Decision::Unknown,
            (None, _) => Decision::NoPolicy,
        }
    }
}

/// A lookup under way, whose outcome all who asked for it get.
type Lookup = OnceCell<Result<Arc<Found>, KeepError>>;

/// A policy that was not had.
struct Failed {
    id: PolicyId,
    /// On the monotonic clock.
    at: Duration,
    failure: Failure,
}

/// The policies of the domains mail goes to.
pub struct Policies {
    records: TextLookup,
    pub(crate) fetcher: Fetcher,
    kept: Arc<dyn KeptPolicies>,
    clock: Arc<dyn Clock>,
    failed: Mutex<HashMap<DomainName, Failed>>,
    under_way: Mutex<HashMap<DomainName, Weak<Lookup>>>,
}

impl Policies {
    /// The policies whose records `dns` finds, fetched through `fetcher` and
    /// kept in `kept`.
    pub fn new(
        dns: Arc<Dns>,
        fetcher: Fetcher,
        kept: Arc<dyn KeptPolicies>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let records = move |name: String| -> Pending<Answer> {
            let dns = Arc::clone(&dns);
            Box::pin(async move { dns.lookup(&name, RecordType::TXT).await })
        };
        Self::with(Box::new(records), fetcher, kept, clock)
    }

    pub(crate) fn with(
        records: TextLookup,
        fetcher: Fetcher,
        kept: Arc<dyn KeptPolicies>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            records,
            fetcher,
            kept,
            clock,
            failed: Mutex::default(),
            under_way: Mutex::default(),
        }
    }

    /// The policy in force for the mail to `domain`. The error is that of a
    /// kept policy that cannot be read: whether there is one is not known.
    pub async fn of(&self, domain: &DomainName) -> Result<Arc<Found>, KeepError> {
        let lookup = self.join(domain);
        let found = lookup.get_or_init(|| self.find(domain)).await.clone();
        // Who asks from now on wants to know what holds then.
        let mut under_way = locked(&self.under_way);
        let is_this = |other: &Weak<Lookup>| std::ptr::eq(other.as_ptr(), Arc::as_ptr(&lookup));
        if under_way.get(domain).is_some_and(is_this) {
            under_way.remove(domain);
        }
        found
    }

    /// The lookup of `domain` that is under way, or a new one.
    fn join(&self, domain: &DomainName) -> Arc<Lookup> {
        let mut under_way = locked(&self.under_way);
        if let Some(lookup) = under_way.get(domain).and_then(Weak::upgrade) {
            return lookup;
        }
        // Those that everybody gave up.
        under_way.retain(|_, lookup| lookup.strong_count() > 0);
        let lookup = Arc::new(Lookup::new());
        under_way.insert(domain.clone(), Arc::downgrade(&lookup));
        lookup
    }

    async fn find(&self, domain: &DomainName) -> Result<Arc<Found>, KeepError> {
        let mut policy = self.kept.read(domain).await?;
        // Fetched while the clock was ahead: left so, it would be in force
        // until the clock is there again, and for its time from then.
        let now = self.clock.now_unix_ms();
        let mut to_write = false;
        if let Some(kept) = policy.as_mut().filter(|kept| kept.fetched_at_unix_ms > now) {
            kept.fetched_at_unix_ms = now;
            to_write = true;
        }
        let mut failure = None;
        if let Some(id) = self.named(domain).await {
            let now = self.clock.now_unix_ms();
            let is_current = |kept: &KeptPolicy| kept.id == id && !to_write && kept.is_fresh(now);
            if !policy.as_ref().is_some_and(is_current) {
                match self.fetch(domain, &id).await {
                    Ok(fetched) => {
                        policy = Some(KeptPolicy {
                            id,
                            policy: fetched,
                            fetched_at_unix_ms: self.clock.now_unix_ms(),
                        });
                        to_write = true;
                    }
                    Err(reason) => failure = Some(reason),
                }
            }
        }
        let not_kept = match &policy {
            Some(policy) if to_write => self.kept.write(domain, policy).await.err(),
            _ => None,
        };
        let now = self.clock.now_unix_ms();
        Ok(Arc::new(Found {
            policy: policy.filter(|kept| kept.is_in_force(now)),
            failure,
            not_kept,
        }))
    }

    /// The id of the policy the record of `domain` names. Whether there is
    /// none or the DNS does not say changes nothing: a policy in force stays.
    async fn named(&self, domain: &DomainName) -> Option<PolicyId> {
        let (Answer::Secure(InDns::Records(records)) | Answer::Insecure(InDns::Records(records))) =
            (self.records)(record_name(domain)).await
        else {
            return None;
        };
        let texts = records.iter().filter_map(|record| match record {
            RData::TXT(text) => Some(text.txt_data.concat()),
            _ => None,
        });
        let texts: Vec<Vec<u8>> = texts.collect();
        PolicyId::of_records(texts.iter().map(Vec::as_slice))
    }

    /// The policy `id` of `domain`, unless it was not had a moment ago.
    async fn fetch(&self, domain: &DomainName, id: &PolicyId) -> Result<Policy, Failure> {
        if let Some(failure) = self.failed_lately(domain, id) {
            return Err(failure);
        }
        let fetched = self.fetch_now(domain).await;
        match &fetched {
            Ok(_) => _ = locked(&self.failed).remove(domain),
            // It ends when it is repaired, for every domain at once.
            Err(failure) if failure.kind == FailureKind::Local => {}
            Err(failure) => self.remember(domain, id, failure),
        }
        fetched
    }

    async fn fetch_now(&self, domain: &DomainName) -> Result<Policy, Failure> {
        let host = policy_host(domain)
            .map_err(|error| Failure::new(FailureKind::Fetch, &error.to_string()))?;
        let url = format!("https://{host}{POLICY_PATH}");
        read(&self.fetcher.get(&url, Redirects::Refused).await?)
    }

    fn failed_lately(&self, domain: &DomainName, id: &PolicyId) -> Option<Failure> {
        let failed = locked(&self.failed);
        let last = failed.get(domain)?;
        let since = self.clock.monotonic().saturating_sub(last.at);
        (last.id == *id && since < MTA_STS_RETRY_INTERVAL).then(|| last.failure.clone())
    }

    fn remember(&self, domain: &DomainName, id: &PolicyId, failure: &Failure) {
        let mut failed = locked(&self.failed);
        if failed.len() >= MTA_STS_FAILURES_MAX && !failed.contains_key(domain) {
            let oldest = failed.iter().min_by_key(|(_, failed)| failed.at);
            if let Some(oldest) = oldest.map(|(domain, _)| domain.clone()) {
                failed.remove(&oldest);
            }
        }
        failed.insert(
            domain.clone(),
            Failed {
                id: id.clone(),
                at: self.clock.monotonic(),
                failure: failure.clone(),
            },
        );
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The policy `reply` holds.
fn read(reply: &Reply) -> Result<Policy, Failure> {
    if reply.status != StatusCode::OK {
        let reason = format!("the host of the policy answers {}", reply.status);
        return Err(Failure::new(FailureKind::Fetch, &reason));
    }
    let invalid = |reason: &str| Failure::new(FailureKind::InvalidPolicy, reason);
    let media_type = reply.content_type.as_deref().unwrap_or_default();
    let media_type = media_type.split(';').next().unwrap_or_default().trim();
    if !media_type.eq_ignore_ascii_case(POLICY_TYPE) {
        return Err(invalid(&format!(
            "the policy is not of the type {POLICY_TYPE}"
        )));
    }
    Policy::parse(&reply.body).map_err(|error| invalid(&error.to_string()))
}

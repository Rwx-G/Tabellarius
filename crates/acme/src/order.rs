//! One attempt at a certificate: the account, an order, its challenges and
//! what comes back.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use instant_acme::{
    Account, AuthorizationStatus, ChallengeHandle, ChallengeStatus, ChallengeType, Error,
    Identifier, Key, KeyAuthorization, NewOrder, Order, OrderStatus, Problem,
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, PublicKeyData, SignatureAlgorithm,
};
use tabellarius_crypto::{CryptoError, SigningKey, SigningKeyType};
use tabellarius_store::{Store, StoreError};
use tabellarius_tls::{Certificate, ChainError, ChallengeAnswer, ServerTls, TrustAnchorsError};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ACME_FINALIZED_ORDER_KEPT, ACME_ORDER_STEP_TIMEOUT, ACME_SEARCH_ORDERS_MAX,
};
use tabellarius_types::utc::Utc;
use tokio::time::sleep;

use crate::DnsRecord;
use crate::client::{CaClient, RequestError};
use crate::groups::GroupId;
use crate::http01::{HttpAnswer, HttpChallenges};
use crate::settings::{DEFAULT_KEY_TYPE, Settings};
use crate::stored;

/// The longest text of a certification authority that is shown.
const TOLD_MAX_CHARS: usize = 400;

/// The problems of ACME that are about a name of the order (RFC 8555, section
/// 6.7), also when nothing in them says which.
const PROBLEMS_OF_NAMES: &[&str] = &[
    "caa",
    "connection",
    "dns",
    "incorrectResponse",
    "malformed",
    "rejectedIdentifier",
    "tls",
    "unsupportedIdentifier",
];

const POLL_MIN: Duration = Duration::from_millis(250);
const POLL_MAX: Duration = Duration::from_secs(5);

/// How the server proves by itself that a name is its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// TLS-ALPN-01, on port 443 (RFC 8737).
    TlsAlpn01,
    /// HTTP-01, on port 80 (RFC 8555, section 8.3).
    Http01,
}

/// How the certification authority is shown that a name is of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    /// By the server alone.
    Answered(Challenge),
    /// By a DNS record somebody publishes: DNS-01.
    Published,
}

impl Method {
    fn wire(self) -> ChallengeType {
        match self {
            Method::Answered(Challenge::TlsAlpn01) => ChallengeType::TlsAlpn01,
            Method::Answered(Challenge::Http01) => ChallengeType::Http01,
            Method::Published => ChallengeType::Dns01,
        }
    }

    /// Its name in the messages.
    fn name(self) -> &'static str {
        match self {
            Method::Answered(Challenge::TlsAlpn01) => "TLS-ALPN-01",
            Method::Answered(Challenge::Http01) => "HTTP-01",
            Method::Published => "DNS-01",
        }
    }
}

/// Why an attempt gave no certificate.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AttemptError {
    #[error("nothing is ordered while the store does not take the attempt: {0}")]
    NotRecorded(#[source] StoreError),
    #[error(transparent)]
    TrustAnchors(#[from] TrustAnchorsError),
    #[error("the account key: {0}")]
    AccountKey(#[source] StoreError),
    #[error("the account: {0}")]
    Account(String),
    /// The certification authority knows the account no more, or closed it.
    #[error("the account: {0}")]
    Closed(String),
    /// It is asked too much, whatever it is asked for.
    #[error("{0}")]
    Limited(String),
    #[error("{0}")]
    Order(String),
    /// It refuses a name of the order, and does not say which.
    #[error("{0}")]
    Unnamed(String),
    #[error("the certification authority names {0}, which was not ordered")]
    OtherName(String),
    #[error(
        "the certification authority refuses {name} ({reason}), and without it a new certificate would lose {lost}, which the one in use has"
    )]
    WouldLose {
        lost: DomainName,
        name: DomainName,
        reason: String,
    },
    #[error("the certification authority takes too long to {step}")]
    TooSlow {
        step: &'static str,
        /// How long it asked to wait.
        asked: Option<Duration>,
    },
    #[error("the contact or the certification authority was changed during the attempt")]
    Abandoned,
    #[error("an internal failure ended the attempt")]
    Crashed,
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("the certificate issued expired on {}, so the clock of the server may be ahead", Utc(*.0))]
    Expired(i64),
    #[error("a key cannot be made: {0}")]
    Key(#[from] CryptoError),
    #[error("a certificate request cannot be made: {0}")]
    Request(#[from] rcgen::Error),
}

impl AttemptError {
    /// Whether any other group would fail the same way now.
    pub(crate) fn is_of_every_group(&self) -> bool {
        matches!(
            self,
            AttemptError::NotRecorded(_)
                | AttemptError::TrustAnchors(_)
                | AttemptError::AccountKey(_)
                | AttemptError::Account(_)
                | AttemptError::Closed(_)
                | AttemptError::Limited(_)
                | AttemptError::Expired(_)
        )
    }
}

/// A certificate just issued.
pub(crate) struct Issued {
    pub(crate) names: Vec<DomainName>,
    pub(crate) key: Arc<SigningKey>,
    pub(crate) chain: String,
    pub(crate) certificate: Certificate,
}

/// The certificate an attempt is after. The names the certification
/// authority refuses are left out of it.
pub(crate) struct Wanted {
    pub(crate) names: Vec<DomainName>,
    /// Those of `names` that are missing: without one of them a certificate
    /// would be the same again.
    pub(crate) new: Vec<DomainName>,
    /// The names it may not be without, but to bring `brings`.
    pub(crate) kept: Vec<DomainName>,
    /// The mail host, when no certificate in use has it.
    pub(crate) brings: Option<DomainName>,
}

/// What the certification authority says of a name it refuses.
#[derive(Clone)]
pub(crate) struct Refused {
    pub(crate) reason: String,
    /// How long it asked to wait.
    pub(crate) asked: Option<Duration>,
    /// Whether another challenge may still do.
    by_challenge: bool,
}

pub(crate) type Refusals = BTreeMap<DomainName, Refused>;

/// An order that waits until DNS records are published.
pub(crate) struct Open {
    pub(crate) url: String,
    pub(crate) names: Vec<DomainName>,
    /// The records, one at least.
    pub(crate) records: Vec<DnsRecord>,
}

/// What came of one order.
enum Ordered {
    Issued(Issued),
    /// The names refused, one at least: the order is over.
    Refused(Refusals),
    /// Every name is verified but those with a record.
    Awaits(Open),
}

/// What came of an order that was open.
pub(crate) enum Resumed {
    /// It was seen through.
    Ended(Outcome),
    /// It is no more, and what was published for it of no use.
    Gone,
}

/// What the certification authority made of the names of an attempt.
pub(crate) struct Outcome {
    /// Nothing when it refused every new name, or waits.
    pub(crate) issued: Option<Issued>,
    /// The order that waits for DNS records.
    pub(crate) awaits: Option<Open>,
    /// The names it refused.
    pub(crate) refused: Refusals,
}

/// What came of the challenges of an order.
struct Verified {
    refused: Refusals,
    /// The names whose verification did not end in time, one at least.
    late: Option<Late>,
    /// The records to publish for the names that are neither verified nor
    /// refused.
    awaited: Vec<DnsRecord>,
}

struct Late {
    names: Vec<(DomainName, Method)>,
    error: AttemptError,
}

/// The account in use.
struct Registered {
    directory: String,
    contact: String,
    account: Account,
}

/// An order whose certificate was requested, until it is had: it is asked
/// for again rather than ordered again.
#[derive(Clone)]
struct Finalized {
    directory: String,
    url: String,
    names: Vec<DomainName>,
    key: Arc<SigningKey>,
    /// When it is given up, on the monotonic clock.
    until: Duration,
}

/// Orders certificates, one at a time.
pub(crate) struct Orders {
    pub(crate) store: Arc<Store>,
    pub(crate) server: Arc<ServerTls>,
    pub(crate) http: Arc<HttpChallenges>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) client: CaClient,
    /// The challenges the server can answer, the first to try first.
    pub(crate) challenges: Vec<Challenge>,
    registered: Mutex<Option<Registered>>,
    finalized: Mutex<BTreeMap<GroupId, Finalized>>,
}

/// What must not appear in a message, whoever wrote it.
struct Withheld<'a> {
    contact: &'a str,
    responses: Vec<String>,
}

impl Withheld<'_> {
    /// Withholds `response`, the answer to a challenge, and its digest.
    fn of(&mut self, response: &KeyAuthorization) {
        self.responses.push(response.as_str().to_owned());
        self.responses.push(hex(response.digest().as_ref()));
    }

    fn text(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for response in &self.responses {
            text = replaced(&text, response, "<challenge response>");
        }
        text = replaced(&text, self.contact, "<contact>");
        text.chars()
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .take(TOLD_MAX_CHARS)
            .collect()
    }

    fn problem(&self, problem: &Problem) -> String {
        let detail = problem.detail.as_deref().unwrap_or("no reason given");
        let class = problem.r#type.as_deref().unwrap_or("no type");
        self.text(&format!("{detail} ({class})"))
    }

    fn error(&self, error: &Error) -> String {
        match error {
            Error::Api(problem) => format!(
                "the certification authority refuses: {}",
                self.problem(problem)
            ),
            error => self.text(&error.to_string()),
        }
    }
}

/// `text` with `other` in the place of each `hidden`, whatever its case.
fn replaced(text: &str, hidden: &str, other: &str) -> String {
    if hidden.is_empty() {
        return text.to_owned();
    }
    // Of the same length as `text`, character by character.
    let (folded, hidden) = (text.to_ascii_lowercase(), hidden.to_ascii_lowercase());
    let mut written = String::new();
    let mut end = 0;
    for (at, _) in folded.match_indices(&hidden) {
        written.push_str(&text[end..at]);
        written.push_str(other);
        end = at + hidden.len();
    }
    written + &text[end..]
}

/// Whether `error` is the problem `class` of ACME (RFC 8555, section 6.7).
fn is_problem(error: &Error, class: &str) -> bool {
    match error {
        Error::Api(problem) => class_of(problem) == Some(class),
        _ => false,
    }
}

fn class_of(problem: &Problem) -> Option<&str> {
    let named = problem.r#type.as_deref()?;
    named.strip_prefix("urn:ietf:params:acme:error:")
}

/// Those of `names` that stand as whole names in `text`.
fn names_told<'a>(text: &str, names: &'a [DomainName]) -> Vec<&'a DomainName> {
    let is_of_a_name =
        |character: char| character.is_ascii_alphanumeric() || "-_.".contains(character);
    let words = text.split(|character| !is_of_a_name(character));
    let words: BTreeSet<String> = words
        .map(|word| word.trim_matches('.').to_ascii_lowercase())
        .collect();
    let names = names.iter();
    names.filter(|name| words.contains(name.as_str())).collect()
}

/// Whether `error` says that the account is no more: closed, or not known.
fn is_of_closed_account(error: &Error) -> bool {
    is_problem(error, "accountDoesNotExist") || is_problem(error, "unauthorized")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Orders {
    pub(crate) fn new(
        store: Arc<Store>,
        server: Arc<ServerTls>,
        http: Arc<HttpChallenges>,
        clock: Arc<dyn Clock>,
        client: CaClient,
        challenges: Vec<Challenge>,
    ) -> Self {
        Self {
            store,
            server,
            http,
            clock,
            client,
            challenges,
            registered: Mutex::default(),
            finalized: Mutex::default(),
        }
    }

    /// Orders the certificate `wanted` describes for the group `id`, under
    /// `settings`.
    pub(crate) async fn obtain(
        &self,
        settings: &Settings,
        id: &GroupId,
        wanted: &Wanted,
    ) -> Result<Outcome, AttemptError> {
        self.client.start().await?;
        // Whatever ends the attempt, an account that may be what is wrong is
        // asked for again, by its key, at the next one.
        let known = lock(&self.registered)
            .take()
            .filter(|known| known.directory == settings.directory);
        let registered = match known {
            Some(known) => {
                let obtained = match self.told(settings, known).await {
                    Ok(known) => {
                        let obtained = self.with_account(&known.account, settings, id, wanted);
                        obtained.await.map(|outcome| (known, outcome))
                    }
                    Err(error) => Err(error),
                };
                match obtained {
                    Ok((known, outcome)) => {
                        *lock(&self.registered) = Some(known);
                        return Ok(outcome);
                    }
                    Err(AttemptError::Closed(_)) => self.account(settings).await?,
                    Err(error) => return Err(error),
                }
            }
            None => self.account(settings).await?,
        };
        let obtained = self.with_account(&registered.account, settings, id, wanted);
        let outcome = obtained.await.map_err(|error| match error {
            // It was just found: what is refused is the order.
            AttemptError::Closed(reason) => AttemptError::Order(reason),
            error => error,
        })?;
        *lock(&self.registered) = Some(registered);
        Ok(outcome)
    }

    /// The account of `settings` that is in use, or that
    /// [`Orders::account`] finds. It is out of use until it is put back.
    async fn registered(&self, settings: &Settings) -> Result<Registered, AttemptError> {
        self.client.start().await?;
        let known = lock(&self.registered)
            .take()
            .filter(|known| known.directory == settings.directory);
        if let Some(known) = known {
            match self.told(settings, known).await {
                Err(AttemptError::Closed(_)) => {}
                told => return told,
            }
        }
        self.account(settings).await
    }

    /// The account of `settings`, found by its key or made with it. One that
    /// was closed is replaced by another, with a key of its own.
    async fn account(&self, settings: &Settings) -> Result<Registered, AttemptError> {
        let directory = &settings.directory;
        let now = || self.clock.now_unix_ms();
        let key = stored::account_key(&self.store, directory, now())
            .await
            .map_err(AttemptError::AccountKey)?;
        match self.enter(settings, &key).await {
            Err(AttemptError::Closed(reason)) => {
                tracing::warn!(directory, "another ACME account is made: {reason}");
                let key = stored::new_account_key(&self.store, directory, now())
                    .await
                    .map_err(AttemptError::AccountKey)?;
                self.enter(settings, &key).await
            }
            entered => entered,
        }
    }

    /// The account of `key`, made when there is none, with the contact.
    async fn enter(
        &self,
        settings: &Settings,
        key: &SigningKey,
    ) -> Result<Registered, AttemptError> {
        let withheld = Withheld {
            contact: &settings.contact,
            responses: Vec::new(),
        };
        let failed = |error: Error| {
            let reason = withheld.error(&error);
            if is_of_closed_account(&error) {
                AttemptError::Closed(reason)
            } else {
                AttemptError::Account(reason)
            }
        };
        let key = key
            .lend_pkcs8(|pkcs8| Key::from_pkcs8_der(pkcs8.into()))?
            .map_err(failed)?;
        // The library returns the key it is given with the account, for a
        // caller that has yet to store it: nothing, here.
        let nothing = like_argument_of(Key::from_pkcs8_der, &[]);
        let (account, _) = Account::builder_with_http(Box::new(self.client.clone()))
            .create_from_key((key, nothing.into()), settings.directory.clone())
            .await
            .map_err(failed)?;
        let entered = Registered {
            directory: settings.directory.clone(),
            contact: String::new(),
            account,
        };
        self.told(settings, entered).await
    }

    /// `registered` once the certification authority knows the contact of
    /// `settings`.
    async fn told(
        &self,
        settings: &Settings,
        registered: Registered,
    ) -> Result<Registered, AttemptError> {
        let contact = &settings.contact;
        if registered.contact == *contact {
            return Ok(registered);
        }
        let told = registered
            .account
            .update_contacts(&[&format!("mailto:{contact}")])
            .await;
        told.map_err(|error| match &error {
            // What it says of an address may repeat it in any form.
            Error::Api(problem) => {
                let class = problem.r#type.as_deref().unwrap_or("no reason given");
                if is_of_closed_account(&error) {
                    AttemptError::Closed(format!(
                        "the certification authority refuses it ({class})"
                    ))
                } else {
                    AttemptError::Account(format!(
                        "the certification authority refuses the contact ({class})"
                    ))
                }
            }
            error => {
                let withheld = Withheld {
                    contact,
                    responses: Vec::new(),
                };
                AttemptError::Account(withheld.error(error))
            }
        })?;
        Ok(Registered {
            contact: contact.clone(),
            ..registered
        })
    }

    async fn with_account(
        &self,
        account: &Account,
        settings: &Settings,
        id: &GroupId,
        wanted: &Wanted,
    ) -> Result<Outcome, AttemptError> {
        if let Some(finalized) = self.finalized(settings, id, wanted) {
            match self.resume(account, settings, id, finalized).await {
                Ok(Ok(issued)) => {
                    return Ok(Outcome {
                        issued: Some(issued),
                        awaits: None,
                        refused: Refusals::new(),
                    });
                }
                Err(error) if lock(&self.finalized).contains_key(id) => return Err(error),
                // It will never give a certificate.
                Ok(Err(_)) | Err(_) => {}
            }
        }
        let names = &wanted.names;
        let published = settings.dns_names();
        let methods = |name: &DomainName| self.methods(&published, name);
        // How many challenges each name failed.
        let mut failed: BTreeMap<DomainName, usize> = BTreeMap::new();
        let mut refused = Refusals::new();
        // The names left out while the one refused is looked for.
        let mut put_off = Refusals::new();
        let mut searches = 0;
        // Each round costs one name one challenge at least, or is one of a
        // search, and the one after the last of them orders nothing.
        let challenges: usize = names.iter().map(|name| methods(name).len()).sum();
        for _ in 0..=challenges + ACME_SEARCH_ORDERS_MAX {
            let left: Vec<DomainName> = names
                .iter()
                .filter(|name| failed.get(name).copied().unwrap_or(0) < methods(name).len())
                .filter(|name| !put_off.contains_key(name))
                .cloned()
                .collect();
            let brings = wanted.brings.as_ref();
            if !brings.is_some_and(|name| left.contains(name))
                && let Some(lost) = wanted.kept.iter().find(|name| !left.contains(name))
                && let blamed = brings.unwrap_or(lost)
                && let Some((name, why)) = refused
                    .get_key_value(blamed)
                    .or_else(|| put_off.get_key_value(blamed))
            {
                return Err(AttemptError::WouldLose {
                    lost: lost.clone(),
                    name: name.clone(),
                    reason: why.reason.clone(),
                });
            }
            if !left.iter().any(|name| wanted.new.contains(name)) {
                refused.append(&mut put_off);
                return Ok(Outcome {
                    issued: None,
                    awaits: None,
                    refused,
                });
            }
            let ordered = self
                .one_order(account, settings, id, &left, |name| {
                    methods(name)[failed.get(name).copied().unwrap_or(0)]
                })
                .await;
            let ordered = match ordered {
                Err(AttemptError::Unnamed(reason)) => {
                    let doubtful = left.iter().filter(|name| !wanted.kept.contains(name));
                    let doubtful: Vec<&DomainName> = doubtful.collect();
                    let refusal = |reason: &str| Refused {
                        reason: reason.to_owned(),
                        asked: self.client.asked_wait(),
                        by_challenge: false,
                    };
                    let is_beside = |name: &DomainName| {
                        let mut others = left.iter().filter(|other| *other != name);
                        others.any(|other| wanted.new.contains(other))
                    };
                    match doubtful[..] {
                        [] => return Err(AttemptError::Order(reason)),
                        // The others are in a certificate already.
                        [name] if !is_beside(name) => {
                            failed.insert(name.clone(), methods(name).len());
                            refused.insert(name.clone(), refusal(&reason));
                            put_off.clear();
                        }
                        _ => {
                            let half = if searches < ACME_SEARCH_ORDERS_MAX {
                                doubtful.len() / 2
                            } else {
                                0
                            };
                            let reason = format!(
                                "an order with this name is refused, and nothing says for which of its names: {reason}"
                            );
                            let half = doubtful[half..].iter();
                            put_off.extend(half.map(|name| ((*name).clone(), refusal(&reason))));
                        }
                    }
                    searches += 1;
                    continue;
                }
                ordered => ordered?,
            };
            match ordered {
                Ordered::Issued(issued) => {
                    refused.append(&mut put_off);
                    refused.retain(|name, _| !issued.names.contains(name));
                    return Ok(Outcome {
                        issued: Some(issued),
                        awaits: None,
                        refused,
                    });
                }
                Ordered::Awaits(open) => {
                    refused.append(&mut put_off);
                    refused.retain(|name, _| !open.names.contains(name));
                    return Ok(Outcome {
                        issued: None,
                        awaits: Some(open),
                        refused,
                    });
                }
                Ordered::Refused(names_refused) => {
                    for (name, why) in names_refused {
                        let known = names.iter().find(|known| **known == name);
                        let Some(known) = known.filter(|name| left.contains(name)) else {
                            return Err(AttemptError::OtherName(name.to_string()));
                        };
                        let count = failed.entry(known.clone()).or_default();
                        *count = if why.by_challenge {
                            *count + 1
                        } else {
                            methods(known).len()
                        };
                        refused.insert(name, why);
                    }
                }
            }
        }
        Err(AttemptError::Order(
            "the certification authority refuses the order without end".to_owned(),
        ))
    }

    /// The ways to show that `name` is of the server, the first to try first:
    /// a record for those of `published`, and nothing else for them.
    fn methods(&self, published: &BTreeSet<DomainName>, name: &DomainName) -> Vec<Method> {
        if published.contains(name) {
            return vec![Method::Published];
        }
        let challenges = self.challenges.iter();
        challenges.copied().map(Method::Answered).collect()
    }

    /// Whether the order at `url`, of the group `id`, still waits: the
    /// certification authority ends one after some time.
    pub(crate) async fn is_open(
        &self,
        settings: &Settings,
        id: &GroupId,
        url: &str,
    ) -> Result<bool, AttemptError> {
        if self.requested(settings, id, url).is_some() {
            // It waits for the authority, not for somebody.
            return Ok(true);
        }
        let registered = self.registered(settings).await?;
        let withheld = Withheld {
            contact: &settings.contact,
            responses: Vec::new(),
        };
        let order = self.reopen(&registered.account, url, &withheld).await?;
        *lock(&self.registered) = Some(registered);
        Ok(order.is_some())
    }

    /// The order at `url`, while its names can still be verified and its
    /// certificate requested. One of another account is no order of this one.
    async fn reopen(
        &self,
        account: &Account,
        url: &str,
        withheld: &Withheld<'_>,
    ) -> Result<Option<Order>, AttemptError> {
        let over = |error: Error| {
            if matches!(error, Error::Api(_)) && !self.is_passing(&error) {
                Ok(None)
            } else {
                Err(self.of_order(&error, withheld))
            }
        };
        let mut order = match account.order(url.to_owned()).await {
            Ok(order) => order,
            Err(error) => return over(error),
        };
        if !matches!(
            order.state().status,
            OrderStatus::Pending | OrderStatus::Ready
        ) {
            return Ok(None);
        }
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let status = match authorization {
                Ok(authorization) => authorization.status,
                Err(error) => return over(error),
            };
            if !matches!(
                status,
                AuthorizationStatus::Pending | AuthorizationStatus::Valid
            ) {
                return Ok(None);
            }
        }
        Ok(Some(order))
    }

    /// Sees `open`, an order of the group `id` whose records are published,
    /// through to its certificate.
    pub(crate) async fn take_up(
        &self,
        settings: &Settings,
        id: &GroupId,
        open: &Open,
    ) -> Result<Resumed, AttemptError> {
        let registered = self.registered(settings).await?;
        let mut withheld = Withheld {
            contact: &settings.contact,
            responses: Vec::new(),
        };
        let account = &registered.account;
        if let Some(finalized) = self.requested(settings, id, &open.url) {
            match self.resume(account, settings, id, finalized).await {
                Ok(Ok(issued)) => {
                    *lock(&self.registered) = Some(registered);
                    return Ok(Resumed::Ended(Outcome {
                        issued: Some(issued),
                        awaits: None,
                        refused: Refusals::new(),
                    }));
                }
                Err(error) if lock(&self.finalized).contains_key(id) => return Err(error),
                // It will never give a certificate.
                Ok(Err(_)) | Err(_) => {}
            }
        }
        let Some(mut order) = self.reopen(account, &open.url, &withheld).await? else {
            return Ok(Resumed::Gone);
        };
        let verified = self
            .verify(
                &mut order,
                &open.names,
                |_| Method::Published,
                &open.records,
                &mut withheld,
            )
            .await?;
        if let Some(late) = verified.late {
            return Err(late.error);
        }
        if !verified.awaited.is_empty() {
            // It asks for other records than those published.
            return Ok(Resumed::Gone);
        }
        let ended = if verified.refused.is_empty() {
            self.finalize(&mut order, settings, id, &open.names, &withheld)
                .await?
        } else {
            Err(verified.refused)
        };
        let (issued, refused) = match ended {
            Ok(issued) => (Some(issued), Refusals::new()),
            Err(refused) => (None, refused),
        };
        *lock(&self.registered) = Some(registered);
        Ok(Resumed::Ended(Outcome {
            issued,
            awaits: None,
            refused,
        }))
    }

    /// Orders one certificate for `names`.
    async fn one_order(
        &self,
        account: &Account,
        settings: &Settings,
        id: &GroupId,
        names: &[DomainName],
        method_for: impl Fn(&DomainName) -> Method,
    ) -> Result<Ordered, AttemptError> {
        let mut withheld = Withheld {
            contact: &settings.contact,
            responses: Vec::new(),
        };
        let identifiers: Vec<Identifier> = names
            .iter()
            .map(|name| Identifier::Dns(name.as_str().to_owned()))
            .collect();
        let mut order = match account.new_order(&NewOrder::new(&identifiers)).await {
            Ok(order) => order,
            Err(error) => {
                return match self.names_of(&error, names, &withheld) {
                    Err(AttemptError::Order(reason)) if is_of_closed_account(&error) => {
                        Err(AttemptError::Closed(reason))
                    }
                    blamed => blamed.map(Ordered::Refused),
                };
            }
        };
        let mut verified = self
            .verify(&mut order, names, method_for, &[], &mut withheld)
            .await?;
        if let Some(Late { names: late, error }) = verified.late {
            if late.len() + verified.awaited.len() == names.len() {
                // None was verified: the authority is what is slow.
                return Err(error);
            }
            let asked = self.asked_by(&error);
            for (name, method) in late {
                let refused = Refused {
                    reason: format!("{} failed: {error}", method.name()),
                    asked,
                    by_challenge: true,
                };
                verified.refused.insert(name, refused);
            }
        }
        if !verified.refused.is_empty() {
            return Ok(Ordered::Refused(verified.refused));
        }
        if !verified.awaited.is_empty() {
            return Ok(Ordered::Awaits(Open {
                url: order.url().to_owned(),
                names: names.to_vec(),
                records: verified.awaited,
            }));
        }
        let finalized = self.finalize(&mut order, settings, id, names, &withheld);
        Ok(match finalized.await? {
            Ok(issued) => Ordered::Issued(issued),
            Err(refused) => Ordered::Refused(refused),
        })
    }

    /// Requests the certificate of `order`, whose `names` are verified.
    async fn finalize(
        &self,
        order: &mut Order,
        settings: &Settings,
        id: &GroupId,
        names: &[DomainName],
        withheld: &Withheld<'_>,
    ) -> Result<Result<Issued, Refusals>, AttemptError> {
        if let Err(error) = order.refresh().await {
            return self.names_of(&error, names, withheld).map(Err);
        }
        // The setting accepts no other name.
        let key_type = SigningKeyType::from_name(&settings.key_type).unwrap_or(DEFAULT_KEY_TYPE);
        let finalized = Finalized {
            directory: settings.directory.clone(),
            url: order.url().to_owned(),
            names: names.to_vec(),
            key: Arc::new(SigningKey::generate(key_type)?),
            until: self.clock.monotonic() + ACME_FINALIZED_ORDER_KEPT,
        };
        self.complete(order, id, finalized, withheld).await
    }

    /// The order at `url`, of the group `id`, if its certificate was requested
    /// already.
    fn requested(&self, settings: &Settings, id: &GroupId, url: &str) -> Option<Finalized> {
        let finalized = lock(&self.finalized);
        let order = finalized.get(id).filter(|order| order.url == url)?;
        let is_usable =
            order.until > self.clock.monotonic() && order.directory == settings.directory;
        is_usable.then(|| order.clone())
    }

    /// The order of the group `id` whose certificate was requested, when it
    /// would give what `wanted` asks for.
    fn finalized(&self, settings: &Settings, id: &GroupId, wanted: &Wanted) -> Option<Finalized> {
        let now = self.clock.monotonic();
        let mut finalized = lock(&self.finalized);
        finalized.retain(|_, order| order.until > now && order.directory == settings.directory);
        let order = finalized.get(id)?;
        let has = |name: &DomainName| order.names.contains(name);
        let brings = wanted.brings.as_ref();
        let would_do = wanted.new.iter().any(has)
            && match brings {
                Some(name) => has(name),
                None => wanted.kept.iter().all(has),
            };
        would_do.then(|| order.clone())
    }

    /// Asks again for the certificate of an order `finalized` before.
    async fn resume(
        &self,
        account: &Account,
        settings: &Settings,
        id: &GroupId,
        finalized: Finalized,
    ) -> Result<Result<Issued, Refusals>, AttemptError> {
        let withheld = Withheld {
            contact: &settings.contact,
            responses: Vec::new(),
        };
        let mut order = match account.order(finalized.url.clone()).await {
            Ok(order) => order,
            Err(error) => {
                self.drop_unless_passing(id, &error);
                return self.names_of(&error, &finalized.names, &withheld).map(Err);
            }
        };
        if order.state().status == OrderStatus::Pending {
            // It was past that when its certificate was requested.
            lock(&self.finalized).remove(id);
            return Err(AttemptError::Order("the order was reopened".to_owned()));
        }
        self.complete(&mut order, id, finalized, &withheld).await
    }

    /// Forgets the order of the group `id` whose certificate was requested,
    /// unless `error` may pass.
    fn drop_unless_passing(&self, id: &GroupId, error: &Error) {
        if !self.is_passing(error) {
            lock(&self.finalized).remove(id);
        }
    }

    /// Whether `error` says nothing of what was asked for, so that the same
    /// request may succeed later.
    fn is_passing(&self, error: &Error) -> bool {
        self.is_limited(error)
            || match error {
                Error::Api(problem) => {
                    is_problem(error, "serverInternal")
                        || problem.status.is_some_and(|status| status >= 500)
                }
                Error::Other(error) => error
                    .downcast_ref::<RequestError>()
                    .is_some_and(RequestError::is_passing),
                _ => false,
            }
    }

    /// Sees `order`, whose names are verified, through to its certificate,
    /// kept as `finalized` for as long as it may give one.
    async fn complete(
        &self,
        order: &mut Order,
        id: &GroupId,
        finalized: Finalized,
        withheld: &Withheld<'_>,
    ) -> Result<Result<Issued, Refusals>, AttemptError> {
        let Finalized { names, key, .. } = finalized.clone();
        let request = request(&key, &names)?;
        let mut is_requested = false;
        let mut polling = self.polling();
        let chain = loop {
            let state = order.state();
            let done = match (&state.error, state.status) {
                (Some(problem), _) => Err(Error::Api(problem.clone())),
                (None, OrderStatus::Invalid) => {
                    Err(Error::Str("the certification authority gives the order up"))
                }
                (None, OrderStatus::Valid) => order.certificate().await,
                (None, OrderStatus::Ready) if !is_requested => {
                    is_requested = true;
                    polling = self.polling();
                    // Before the request: its answer may be lost.
                    lock(&self.finalized).insert(id.clone(), finalized.clone());
                    order.finalize_csr(&request).await.map(|()| None)
                }
                _ => {
                    let step = if is_requested || state.status == OrderStatus::Processing {
                        "issue the certificate"
                    } else {
                        "accept the names verified"
                    };
                    polling.wait(step, self.client.asked_wait()).await?;
                    order.refresh().await.map(|_| None)
                }
            };
            match done {
                Ok(Some(chain)) => break chain,
                Ok(None) => {}
                Err(error) => {
                    self.drop_unless_passing(id, &error);
                    return self.names_of(&error, &names, withheld).map(Err);
                }
            }
        };
        // Whatever it holds, the same would come again.
        lock(&self.finalized).remove(id);
        let certificate = Certificate::from_chain(chain.as_bytes(), Arc::clone(&key), &names)?;
        let validity = certificate.validity();
        if validity.is_over(self.clock.now_unix_ms()) {
            return Err(AttemptError::Expired(validity.not_after_unix_ms));
        }
        Ok(Ok(Issued {
            names,
            key,
            chain,
            certificate,
        }))
    }

    /// Has every name of `order` verified, but those whose record is not among
    /// `published`.
    async fn verify(
        &self,
        order: &mut Order,
        names: &[DomainName],
        method_for: impl Fn(&DomainName) -> Method,
        published: &[DnsRecord],
        withheld: &mut Withheld<'_>,
    ) -> Result<Verified, AttemptError> {
        let mut refused = Refusals::new();
        let mut awaited = Vec::new();
        // The answers are given until every name is settled.
        let mut answers = Vec::new();
        let mut pending = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization =
                authorization.map_err(|error| self.of_order(&error, withheld))?;
            let named = authorization.identifier().to_string();
            let name = DomainName::parse(&named)
                .ok()
                .filter(|name| names.contains(name))
                .ok_or_else(|| AttemptError::OtherName(withheld.text(&named)))?;
            let refuse = |reason| Refused {
                reason,
                asked: self.client.asked_wait(),
                by_challenge: true,
            };
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => {
                    let reason = format!("its authorization is over ({status:?})");
                    refused.insert(name, refuse(reason));
                    continue;
                }
            }
            let kind = method_for(&name);
            let Some(mut challenge) = authorization.challenge(kind.wire()) else {
                let reason = format!("the certification authority does not offer {}", kind.name());
                refused.insert(name, refuse(reason));
                continue;
            };
            match kind {
                Method::Answered(kind) => {
                    answers.push(self.answer(kind, &name, &challenge, withheld)?);
                }
                Method::Published => {
                    let response = challenge.key_authorization();
                    withheld.of(&response);
                    let record = DnsRecord {
                        host: name.as_str().to_owned(),
                        value: response.dns_value(),
                    };
                    if !published.contains(&record) {
                        awaited.push(record);
                        continue;
                    }
                }
            }
            match challenge.set_ready().await {
                Ok(()) => pending.push((name, kind)),
                Err(Error::Api(problem)) => {
                    let failure = self.failure(kind, Some(problem), withheld)?;
                    refused.insert(name, failure);
                }
                Err(error) => return Err(self.of_order(&error, withheld)),
            }
        }

        let mut polling = self.polling();
        let mut asked = None;
        let mut late = None;
        while !pending.is_empty() {
            if let Err(error) = polling.wait("verify the names", asked).await {
                late = Some(Late {
                    names: pending,
                    error,
                });
                break;
            }
            asked = None;
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization =
                    authorization.map_err(|error| self.of_order(&error, withheld))?;
                let named = DomainName::parse(&authorization.identifier().to_string()).ok();
                let at = pending
                    .iter()
                    .position(|(name, _)| named.as_ref() == Some(name));
                let Some(at) = at else {
                    continue;
                };
                let state = authorization
                    .refresh()
                    .await
                    .map_err(|error| self.of_order(&error, withheld))?;
                match state.status {
                    AuthorizationStatus::Pending => asked = asked.max(self.client.asked_wait()),
                    AuthorizationStatus::Valid => {
                        pending.swap_remove(at);
                    }
                    _ => {
                        let (name, kind) = pending.swap_remove(at);
                        let problem = state
                            .challenges
                            .iter()
                            .filter(|challenge| challenge.status == ChallengeStatus::Invalid)
                            .find_map(|challenge| challenge.error.clone());
                        refused.insert(name, self.failure(kind, problem, withheld)?);
                    }
                }
            }
        }
        Ok(Verified {
            refused,
            late,
            awaited,
        })
    }

    /// Answers `challenge` for `name` until the value returned is dropped.
    fn answer(
        &self,
        kind: Challenge,
        name: &DomainName,
        challenge: &ChallengeHandle<'_>,
        withheld: &mut Withheld<'_>,
    ) -> Result<Answer, AttemptError> {
        let response = challenge.key_authorization();
        let digest = response.digest();
        withheld.of(&response);
        Ok(match kind {
            Challenge::TlsAlpn01 => {
                let key = Arc::new(SigningKey::generate(SigningKeyType::EcdsaP256)?);
                let mut params = CertificateParams::new([name.as_str().to_owned()])?;
                params.distinguished_name = DistinguishedName::new();
                params.custom_extensions =
                    vec![CustomExtension::new_acme_identifier(digest.as_ref())];
                let der = params.self_signed(&Signer(&key))?.der().to_vec();
                let certificate = Certificate::for_challenge(der, key)?;
                Answer::Tls(self.server.answer_challenge(name, certificate))
            }
            Challenge::Http01 => {
                Answer::Http(self.http.answer(&challenge.token, response.as_str()))
            }
        })
    }

    fn polling(&self) -> Polling<'_> {
        Polling {
            clock: &*self.clock,
            deadline: self.clock.monotonic() + ACME_ORDER_STEP_TIMEOUT,
            next: POLL_MIN,
        }
    }

    /// How long the certification authority asked to wait when it answered
    /// with `error`.
    pub(crate) fn asked_by(&self, error: &AttemptError) -> Option<Duration> {
        match error {
            // Nobody was asked.
            AttemptError::NotRecorded(_) => None,
            AttemptError::TooSlow { asked, .. } => *asked,
            _ => self.client.asked_wait(),
        }
    }

    /// Whether `error`, the answer to the last request, is that there were
    /// too many: that says nothing of what was asked.
    fn is_limited(&self, error: &Error) -> bool {
        self.client.is_limited() || is_problem(error, "rateLimited")
    }

    /// `error` as one of a whole order.
    fn of_order(&self, error: &Error, withheld: &Withheld<'_>) -> AttemptError {
        let reason = withheld.error(error);
        if self.is_limited(error) {
            AttemptError::Limited(reason)
        } else {
            AttemptError::Order(reason)
        }
    }

    /// What is said of a name whose challenge failed.
    fn failure(
        &self,
        kind: Method,
        problem: Option<Problem>,
        withheld: &Withheld<'_>,
    ) -> Result<Refused, AttemptError> {
        let error = problem.map(Error::Api);
        if let Some(error) = error.as_ref().filter(|error| self.is_limited(error)) {
            return Err(self.of_order(error, withheld));
        }
        let reason = match &error {
            Some(Error::Api(problem)) => withheld.problem(problem),
            _ => "no reason given".to_owned(),
        };
        Ok(Refused {
            reason: format!("{} failed: {reason}", kind.name()),
            asked: self.client.asked_wait(),
            by_challenge: true,
        })
    }

    /// The names `error` blames: those of its subproblems (RFC 8555, section
    /// 6.7.1), else those of the order, `names`, that its text holds. Boulder
    /// has no subproblem when a single name is refused. When it blames none,
    /// the error.
    fn names_of(
        &self,
        error: &Error,
        names: &[DomainName],
        withheld: &Withheld<'_>,
    ) -> Result<Refusals, AttemptError> {
        let mut blamed = Refusals::new();
        if let Error::Api(problem) = error
            && !self.is_passing(error)
        {
            let refused = |detail: Option<&str>| Refused {
                reason: withheld.text(detail.unwrap_or("no reason given")),
                asked: self.client.asked_wait(),
                by_challenge: false,
            };
            for part in &problem.subproblems {
                if let Some(Identifier::Dns(name)) = &part.identifier
                    && let Ok(name) = DomainName::parse(name)
                {
                    blamed.insert(name, refused(part.detail.as_deref()));
                }
            }
            let detail = problem.detail.as_deref();
            let class = class_of(problem);
            let is_of_names = class.is_some_and(|class| PROBLEMS_OF_NAMES.contains(&class));
            if blamed.is_empty() && (is_of_names || class == Some("unauthorized")) {
                let told = names_told(detail.unwrap_or_default(), names).into_iter();
                blamed.extend(told.map(|name| (name.clone(), refused(detail))));
            }
            if blamed.is_empty() && is_of_names {
                return Err(AttemptError::Unnamed(withheld.error(error)));
            }
        }
        if blamed.is_empty() {
            return Err(self.of_order(error, withheld));
        }
        Ok(blamed)
    }
}

/// The waits of one step of an order.
struct Polling<'a> {
    clock: &'a dyn Clock,
    deadline: Duration,
    next: Duration,
}

impl Polling<'_> {
    /// Waits before the next look at `step`, no shorter than `asked`, or
    /// gives up when that is past the deadline.
    async fn wait(
        &mut self,
        step: &'static str,
        asked: Option<Duration>,
    ) -> Result<(), AttemptError> {
        let wait = self.next.max(asked.unwrap_or_default());
        if self.clock.monotonic() + wait > self.deadline {
            return Err(AttemptError::TooSlow { step, asked });
        }
        sleep(wait).await;
        self.next = (self.next * 2).min(POLL_MAX);
        Ok(())
    }
}

/// Holds an answer in place.
#[expect(dead_code, reason = "held until it is dropped, which ends the answer")]
enum Answer {
    Tls(ChallengeAnswer),
    Http(HttpAnswer),
}

/// The request for a certificate of `key` with `names`, in DER.
fn request(key: &SigningKey, names: &[DomainName]) -> Result<Vec<u8>, rcgen::Error> {
    let names: Vec<String> = names.iter().map(|name| name.as_str().to_owned()).collect();
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = DistinguishedName::new();
    let request = params.serialize_request(&Signer(key))?;
    Ok(request.der().to_vec())
}

/// A key of `crypto` as rcgen signs with it: its bytes stay there.
pub(crate) struct Signer<'a>(pub(crate) &'a SigningKey);

impl PublicKeyData for Signer<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self.0.key_type() {
            SigningKeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SigningKeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

impl rcgen::SigningKey for Signer<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `bytes` as the type `function` takes, which no crate here names.
fn like_argument_of<A: From<&'static [u8]>, R>(_: impl Fn(A) -> R, bytes: &'static [u8]) -> A {
    A::from(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_withheld_is_told() {
        let withheld = Withheld {
            contact: "admin@example.com",
            responses: vec!["token.thumbprint".to_owned(), "00ff".to_owned()],
        };
        let told = withheld
            .text("admin@example.com: \"token.thumbprint\" is not\r\n\u{1b}[31m the value 00ff");
        assert_eq!(
            told,
            "<contact>: \"<challenge response>\" is not   [31m the value <challenge response>"
        );
        assert_eq!(
            withheld.text("É Admin@Example.COM, ADMIN@EXAMPLE.COM: 00FF"),
            "É <contact>, <contact>: <challenge response>"
        );
        let long = "x".repeat(2 * TOLD_MAX_CHARS);
        assert_eq!(withheld.text(&long).len(), TOLD_MAX_CHARS);
    }

    #[test]
    fn a_request_can_be_made_with_every_type_of_key() {
        let name = DomainName::parse("mail.example.com").expect("a name");
        for &key_type in SigningKeyType::ALL {
            let key = SigningKey::generate(key_type).expect("generated");
            let request = request(&key, std::slice::from_ref(&name)).expect("made");
            let text = name.as_str().as_bytes();
            assert!(request.windows(text.len()).any(|part| part == text));
            let public = key.public_key();
            assert!(request.windows(public.len()).any(|part| part == public));
        }
    }
}

use std::ops::Bound;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequest, FromRequestParts, Path, RawQuery, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_directory::{ChangeError, Changed, Refusal};
use tabellarius_dnscheck::{Check, Dnssec, Outcome, RECORDS_NOT_VERIFIED, Report, Subject};
use tabellarius_http::problem;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, CLIENT_HOST_NAMES_MAX, DOMAINS_PER_PAGE_MAX,
};
use tabellarius_types::mta_sts::MtaStsMode;

use crate::accounts::{self, ACCOUNT_SUMMARY_MAX_BYTES, AccountSummary};
use crate::aliases;
use crate::dkim;
use crate::failure::{Refused, store_failure};
use crate::page::page_start;
use crate::principal::actor;
use crate::{Admin, LocalPeer};

/// A domain or host name as a command shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameView {
    /// The form the DNS holds.
    pub name: String,
    /// The Unicode form, when it is another.
    pub unicode: Option<String>,
}

impl From<&DomainName> for NameView {
    fn from(name: &DomainName) -> Self {
        Self {
            name: name.to_string(),
            unicode: name.to_unicode(),
        }
    }
}

/// A Hosted domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainView {
    /// Its name.
    pub domain: NameView,
    /// Its client host names, in order.
    pub host_names: Vec<NameView>,
    /// The account chosen for the mail of its reserved addresses, or the
    /// first one it got. Closed, it receives none: they refuse it for now.
    pub postmaster_account: Option<AccountSummary>,
    /// The mode of its MTA-STS policy, by its name there.
    pub mta_sts_mode: String,
    /// The account that gets the mail for its addresses that lead nowhere
    /// else. While it is closed, they are unknown as without one.
    pub catch_all: Option<AccountSummary>,
}

/// A page of the Hosted domains, in the order of their names: at most
/// [`DOMAINS_PER_PAGE_MAX`] of them, those after the name the query gives as
/// [`AFTER_PARAMETER`](crate::AFTER_PARAMETER), or the first ones.
///
/// A page shows the domains as they are at one moment. Between two pages a
/// change can happen: a domain added before the end of the pages read
/// already is missing from the list, and one of theirs that was removed or
/// changed since is shown as it was. No domain is shown twice, and one that
/// was there all along is not missed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainPage {
    /// The domains.
    pub domains: Vec<DomainView>,
    /// The name to ask the next page after; none in the last page.
    pub next: Option<String>,
}

/// The most bytes of a [`NameView`] in JSON: no character of a name is
/// escaped, and one takes four bytes at most.
pub(crate) const NAME_VIEW_MAX_BYTES: usize =
    r#"{"name":"","unicode":""}"#.len() + (1 + 4) * DomainName::MAX_LEN;

/// The most bytes of a [`DomainView`] in JSON, commas included.
const DOMAIN_VIEW_MAX_BYTES: usize =
    r#"{"domain":,"host_names":[],"postmaster_account":,"mta_sts_mode":"testing","catch_all":}"#
        .len()
        + 2 * ACCOUNT_SUMMARY_MAX_BYTES
        + (1 + CLIENT_HOST_NAMES_MAX) * (NAME_VIEW_MAX_BYTES + 1);

/// The most bytes of a [`DomainPage`] in JSON.
const DOMAIN_PAGE_MAX_BYTES: usize = r#"{"domains":[],"next":""}"#.len()
    + DomainName::MAX_LEN
    + DOMAINS_PER_PAGE_MAX * (DOMAIN_VIEW_MAX_BYTES + 1);

const _: () = assert!(
    DOMAIN_PAGE_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of the Hosted domains may be larger than what a command reads"
);

/// The body that adds a Hosted domain. The answer is the [`NameView`] added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainAddition {
    /// The name, as a person types it.
    pub name: String,
    /// The primary address of the account its reserved addresses lead to, in
    /// any Hosted domain. Without one, it is the first account created in the
    /// domain.
    #[serde(default)]
    pub postmaster_account: Option<String>,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that adds a client host name to a Hosted domain. The answer is
/// the [`NameView`] added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameAddition {
    /// The name, as a person types it.
    pub name: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that removes the name its path ends with. The answer is the
/// [`NameView`] removed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that sets the mode of the MTA-STS policy of a Hosted domain. The
/// answer is an [`MtaStsModeSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtaStsModeChange {
    /// The mode, by its name in a policy.
    pub mode: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The MTA-STS policy of a Hosted domain after a [`MtaStsModeChange`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaStsModeSet {
    /// The domain.
    pub domain: NameView,
    /// The mode, by its name in a policy.
    pub mode: String,
    /// False when it was that mode already.
    pub changed: bool,
}

/// What the DNS holds for a Hosted domain, against what it should.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainVerification {
    /// The domain.
    pub domain: NameView,
    /// Whether every check passed.
    pub passed: bool,
    /// Each check.
    pub checks: Vec<DomainCheck>,
    /// The records this version does not verify.
    pub not_verified: Vec<String>,
}

/// One check of a [`DomainVerification`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCheck {
    /// What it looks at.
    pub subject: CheckSubject,
    /// The name it is about.
    pub name: String,
    /// What DNSSEC says of the answers.
    pub dnssec: DnssecState,
    /// The result.
    #[serde(flatten)]
    pub outcome: CheckOutcome,
}

/// What a [`DomainCheck`] looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSubject {
    /// Where mail for the name goes.
    MailExchanger,
    /// The addresses of the mail host, which stand for those of the server:
    /// the Administrator confirms that they are.
    MailHost,
    /// Whether the name leads to the addresses of the mail host.
    Address,
}

/// What DNSSEC says of the answers of a [`DomainCheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecState {
    /// Their signatures hold.
    Secure,
    /// Nothing authenticates them.
    Insecure,
    /// One answer is missing.
    NotKnown,
    /// Their signatures do not hold.
    Bogus,
}

/// The result of a [`DomainCheck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CheckOutcome {
    /// It is as it should be.
    Passed {
        /// What the DNS holds.
        found: String,
    },
    /// It is not.
    Failed {
        /// What the DNS holds.
        found: String,
        /// What to publish.
        publish: String,
    },
    /// The DNS did not answer all of it.
    NotKnown {
        /// Why, with what it did answer.
        reason: String,
    },
}

impl From<Check> for DomainCheck {
    fn from(check: Check) -> Self {
        Self {
            subject: match check.subject {
                Subject::MailExchanger => CheckSubject::MailExchanger,
                Subject::MailHost => CheckSubject::MailHost,
                Subject::Address => CheckSubject::Address,
            },
            name: check.name.to_string(),
            dnssec: match check.dnssec {
                Dnssec::Secure => DnssecState::Secure,
                Dnssec::Insecure => DnssecState::Insecure,
                Dnssec::NotKnown => DnssecState::NotKnown,
                Dnssec::Bogus => DnssecState::Bogus,
            },
            outcome: match check.outcome {
                Outcome::Passed { found } => CheckOutcome::Passed { found },
                Outcome::Failed { found, publish } => CheckOutcome::Failed { found, publish },
                Outcome::NotKnown { reason } => CheckOutcome::NotKnown { reason },
            },
        }
    }
}

fn verification(domain: &DomainName, report: Report) -> DomainVerification {
    DomainVerification {
        domain: domain.into(),
        passed: report.passed(),
        checks: report.checks.into_iter().map(DomainCheck::from).collect(),
        not_verified: RECORDS_NOT_VERIFIED
            .iter()
            .map(|&record| record.to_owned())
            .collect(),
    }
}

/// The name `text` spells, or the answer that says why it is none; `what`
/// tells it from the other names of the request.
pub(crate) fn typed(what: &str, text: &str) -> Result<DomainName, Refused> {
    DomainName::parse_typed(text).map_err(|rule| {
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the {what} is refused: {rule}"),
        )
    })
}

/// The Hosted domain a path names.
pub(crate) struct PathDomain(pub(crate) DomainName);

impl<S: Send + Sync> FromRequestParts<S> for PathDomain {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path(domain) = Path::<String>::from_request_parts(parts, state).await?;
        Ok(Self(typed("domain", &domain)?))
    }
}

/// The Hosted domain and the client host name a path names.
pub(crate) struct PathHostName(DomainName, DomainName);

impl<S: Send + Sync> FromRequestParts<S> for PathHostName {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path((domain, host_name)) =
            Path::<(String, String)>::from_request_parts(parts, state).await?;
        Ok(Self(
            typed("domain", &domain)?,
            typed("host name", &host_name)?,
        ))
    }
}

/// A JSON body, whose refusal is a problem document.
pub(crate) struct Body<T>(pub(crate) T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = Refused;

    async fn from_request(request: Request, state: &S) -> Result<Self, Refused> {
        let Json(body) = Json::from_request(request, state).await?;
        Ok(Self(body))
    }
}

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Response, Refused> {
    let start = page_start(query.as_deref(), "the name to list after")?;
    let start = start.map(|name| typed("name to list after", name));
    let start = start.transpose()?;
    let start = start.as_ref().map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = admin.directory.snapshot();
    let without_store = match accounts::without_store(&admin).await {
        Ok(without_store) => without_store,
        Err(failure) => return Ok(failure),
    };
    let mut rest = snapshot
        .domains()
        .range::<DomainName, _>((start, Bound::Unbounded));
    let domains: Vec<DomainView> = rest
        .by_ref()
        .take(DOMAINS_PER_PAGE_MAX)
        .map(|(domain, host_names)| DomainView {
            domain: domain.into(),
            host_names: host_names.iter().map(NameView::from).collect(),
            postmaster_account: accounts::postmaster(&snapshot, domain, &without_store),
            mta_sts_mode: snapshot
                .mta_sts_mode(domain)
                .unwrap_or_default()
                .to_string(),
            catch_all: aliases::catch_all(&snapshot, domain, &without_store),
        })
        .collect();
    let next = rest
        .next()
        .and_then(|_| domains.last())
        .map(|last| last.domain.name.clone());
    Ok(Json(DomainPage { domains, next }).into_response())
}

pub(crate) async fn add(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(addition): Body<DomainAddition>,
) -> Result<Response, Refused> {
    let DomainAddition {
        name,
        postmaster_account,
        reason,
    } = addition;
    let domain = typed("domain", &name)?;
    let postmaster = postmaster_account
        .map(|address| accounts::typed("postmaster account", &address))
        .transpose()?;
    let actor = acting(peer, &headers, reason)?;
    let changed = admin
        .directory
        .create_domain(
            &admin.store,
            actor,
            admin.clock.now_unix_ms(),
            domain.clone(),
            postmaster,
        )
        .await;
    Ok(answer(changed, &domain))
}

pub(crate) async fn remove(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let changed = admin
        .directory
        .remove_domain(
            &admin.store,
            actor,
            admin.clock.now_unix_ms(),
            domain.clone(),
        )
        .await;
    if changed.is_ok() {
        dkim::forget_removed(&admin).await;
    }
    Ok(answer(changed, &domain))
}

pub(crate) async fn add_host_name(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(NameAddition { name, reason }): Body<NameAddition>,
) -> Result<Response, Refused> {
    let host_name = typed("host name", &name)?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .add_host_name(&admin.store, actor, at_unix_ms, domain, host_name.clone())
        .await;
    Ok(answer(changed, &host_name))
}

pub(crate) async fn remove_host_name(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathHostName(domain, host_name): PathHostName,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .remove_host_name(&admin.store, actor, at_unix_ms, domain, host_name.clone())
        .await;
    Ok(answer(changed, &host_name))
}

pub(crate) async fn set_mta_sts_mode(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(MtaStsModeChange { mode, reason }): Body<MtaStsModeChange>,
) -> Result<Response, Refused> {
    let mode = MtaStsMode::from_name(&mode).ok_or_else(|| {
        let modes = MtaStsMode::ALL.map(MtaStsMode::name).join(", ");
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the mode of an MTA-STS policy is one of {modes}"),
        )
    })?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .set_mta_sts_mode(&admin.store, actor, at_unix_ms, domain.clone(), mode)
        .await;
    Ok(match changed {
        Ok(changed) => Json(MtaStsModeSet {
            domain: (&domain).into(),
            mode: mode.to_string(),
            changed: changed == Changed::Made,
        })
        .into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn verify(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
) -> Response {
    let snapshot = admin.directory.snapshot();
    if !snapshot.domains().contains_key(&domain) {
        return refusal(&Refusal::NotHosted { domain });
    }
    let report = admin.verifier.verify(snapshot.hosts(), &domain).await;
    Json(verification(&domain, report)).into_response()
}

pub(crate) fn acting(
    LocalPeer(principal): LocalPeer,
    headers: &HeaderMap,
    reason: Option<String>,
) -> Result<tabellarius_types::actor::Actor, Refused> {
    actor(principal, headers, reason)
        .map_err(|detail| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, detail))
}

const NOT_CHANGED: &str = "the Hosted domains were not changed";

/// What is said of a commit that failed when the change may be stored.
pub(crate) const NOT_KNOWN: &str =
    "it is not known whether the change was stored, which the next start of the server tells";

/// The answer to a change about `name`.
fn answer(changed: Result<(), ChangeError>, name: &DomainName) -> Response {
    match changed {
        Ok(()) => Json(NameView::from(name)).into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    }
}

/// The answer to a change of the directory that failed: `what` says which
/// part of it did not happen, when it is known.
pub(crate) fn failed(error: &ChangeError, what: &str) -> Response {
    match error {
        ChangeError::Refused(reason) => refusal(reason),
        ChangeError::Store(error) => store_failure(error, what),
        ChangeError::Unknown(error) => store_failure(error, NOT_KNOWN),
        ChangeError::Intent(_) | ChangeError::NoUidValidity | ChangeError::StoreAskedBefore => {
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(&format!("{what}: {error}")),
            )
        }
        ChangeError::Joined(source) => {
            let error: &(dyn std::error::Error + 'static) = source.as_ref();
            tracing::error!(error, "{what}");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(&format!("{what}; the log of the server says why")),
            )
        }
        ChangeError::Died => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("the change failed; whether it took effect is unknown"),
        ),
    }
}

pub(crate) fn refusal(reason: &Refusal) -> Response {
    let status = match reason {
        Refusal::NotHosted { .. }
        | Refusal::NoSuchHostName { .. }
        | Refusal::NoSuchAccount { .. }
        | Refusal::NotGranted { .. }
        | Refusal::NoSuchAlias { .. }
        | Refusal::NotTarget { .. } => StatusCode::NOT_FOUND,
        Refusal::AlreadyHosted { .. }
        | Refusal::DerivedNameOfServer { .. }
        | Refusal::DerivedNameTaken { .. }
        | Refusal::InUse { .. }
        | Refusal::HostNameTaken { .. }
        | Refusal::HostNameDerived { .. }
        | Refusal::TooManyHostNames { .. }
        | Refusal::AddressTaken { .. }
        | Refusal::NotInState { .. }
        | Refusal::AddressGranted { .. }
        | Refusal::ServesDomains { .. }
        | Refusal::GrantedAlready { .. }
        | Refusal::TooManyGrants { .. }
        | Refusal::AddressOfAlias { .. }
        | Refusal::AlreadyTarget { .. }
        | Refusal::LastTarget { .. }
        | Refusal::TooManyTargets => StatusCode::CONFLICT,
        Refusal::NoDerivedName { .. }
        | Refusal::MarkOfCopies { .. }
        | Refusal::OutsideDomain { .. }
        | Refusal::ReservedAddress { .. }
        | Refusal::OwnAddress { .. }
        | Refusal::QuotaTooLarge
        | Refusal::ExternalTarget { .. }
        | Refusal::NotAnAccount { .. }
        | Refusal::NoTarget
        | Refusal::TargetNamedTwice { .. } => StatusCode::UNPROCESSABLE_ENTITY,
    };
    problem(status, Some(&reason.to_string()))
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use serde_json::{Value, json};
    use tabellarius_directory::Uses;
    use tabellarius_store::StoreError;

    use super::*;
    use crate::accounts::{AccountState, AddressView};

    #[test]
    fn a_verification_tells_each_result_apart() {
        let domain = DomainName::parse("xn--bcher-kva.example").expect("a name");
        let check = |subject, dnssec, outcome| Check {
            subject,
            name: domain.clone(),
            dnssec,
            outcome,
        };
        let (found, publish) = ("this".to_owned(), "that".to_owned());
        let passed = Outcome::Passed {
            found: found.clone(),
        };
        let checks = vec![
            check(Subject::MailExchanger, Dnssec::Secure, passed.clone()),
            check(
                Subject::Address,
                Dnssec::Bogus,
                Outcome::Failed { found, publish },
            ),
            check(
                Subject::Address,
                Dnssec::NotKnown,
                Outcome::NotKnown {
                    reason: "why".to_owned(),
                },
            ),
            check(Subject::MailHost, Dnssec::Insecure, passed.clone()),
        ];
        let view = verification(&domain, Report { checks });
        let json = serde_json::to_value(&view).expect("JSON");
        let read: DomainVerification = serde_json::from_value(json.clone()).expect("read");
        assert_eq!(read, view);

        let name = domain.as_str();
        let expected = json!([
            {"subject": "mail_exchanger", "name": name, "dnssec": "secure",
             "outcome": "passed", "found": "this"},
            {"subject": "address", "name": name, "dnssec": "bogus",
             "outcome": "failed", "found": "this", "publish": "that"},
            {"subject": "address", "name": name, "dnssec": "not_known",
             "outcome": "not_known", "reason": "why"},
            {"subject": "mail_host", "name": name, "dnssec": "insecure",
             "outcome": "passed", "found": "this"},
        ]);
        assert_eq!(json["checks"], expected);
        assert_eq!(json["domain"]["unicode"], "b\u{fc}cher.example");
        assert_eq!(json["passed"], Value::Bool(false));
        assert_eq!(view.not_verified, RECORDS_NOT_VERIFIED);

        let checks = vec![check(Subject::Address, Dnssec::Secure, passed)];
        assert!(verification(&domain, Report { checks }).passed);
    }

    /// Names whose Unicode form takes the most bytes a character can.
    #[test]
    fn the_largest_views_are_within_their_bounds() {
        let label = |count| "\u{20000}".repeat(count);
        let mut long = String::from("example");
        while let Ok(longer) = DomainName::parse_typed(&format!("{}.{long}", label(1))) {
            long = longer.to_unicode().expect("it has one");
        }
        let name = NameView::from(&DomainName::parse_typed(&long).expect("a name"));
        assert!(name.name.len() > DomainName::MAX_LEN - 10, "{}", name.name);
        let bytes = |view: &Value| view.to_string().len();
        assert!(bytes(&json!(name)) <= NAME_VIEW_MAX_BYTES);

        // As long as a name of ASCII letters is, in both its forms.
        let letters = "a".repeat(DomainName::MAX_LEN);
        let name = NameView {
            name: letters.clone(),
            unicode: Some("\u{20000}".repeat(DomainName::MAX_LEN)),
        };
        assert_eq!(bytes(&json!(name)), NAME_VIEW_MAX_BYTES);
        let account = AccountSummary {
            id: "x".repeat(ACCOUNT_SUMMARY_MAX_BYTES / 2),
            address: AddressView {
                address: String::new(),
                unicode: None,
            },
            state: AccountState::Suspended,
            store_ready: false,
        };
        let domain = DomainView {
            domain: name.clone(),
            host_names: vec![name; CLIENT_HOST_NAMES_MAX],
            postmaster_account: Some(account.clone()),
            catch_all: Some(account),
            mta_sts_mode: MtaStsMode::ALL
                .map(|mode| mode.to_string())
                .into_iter()
                .max_by_key(String::len)
                .expect("a mode"),
        };
        assert!(bytes(&json!(domain)) <= DOMAIN_VIEW_MAX_BYTES);
        let page = DomainPage {
            domains: vec![domain; DOMAINS_PER_PAGE_MAX],
            next: Some(letters),
        };
        assert!(bytes(&json!(page)) <= DOMAIN_PAGE_MAX_BYTES);
    }

    #[tokio::test]
    async fn each_failure_of_a_change_has_its_answer() {
        let domain = DomainName::parse("example.org").expect("a name");
        let refused = |reason| ChangeError::Refused(reason);
        for (error, status, named) in [
            (
                refused(Refusal::NotHosted {
                    domain: domain.clone(),
                }),
                StatusCode::NOT_FOUND,
                "not a Hosted domain",
            ),
            (
                refused(Refusal::InUse {
                    domain: domain.clone(),
                    uses: Uses::new(1, ["3 accounts".to_owned()]),
                }),
                StatusCode::CONFLICT,
                "3 accounts",
            ),
            (
                refused(Refusal::OutsideDomain {
                    domain: domain.clone(),
                    host_name: domain.clone(),
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "inside",
            ),
            (
                ChangeError::Store(StoreError::Closed),
                StatusCode::SERVICE_UNAVAILABLE,
                "stopping",
            ),
            (
                ChangeError::Store(StoreError::BlockingJobPanicked),
                StatusCode::INTERNAL_SERVER_ERROR,
                "were not changed",
            ),
            (
                ChangeError::Joined("for the log alone".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "were not changed; the log",
            ),
            // It may have been committed: the answer must not deny it.
            (
                ChangeError::Unknown(StoreError::BlockingJobPanicked.into()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "not known whether",
            ),
            (
                ChangeError::Died,
                StatusCode::INTERNAL_SERVER_ERROR,
                "unknown",
            ),
        ] {
            let response = answer(Err(error), &domain);
            assert_eq!(response.status(), status, "{named}");
            let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
            let body = String::from_utf8(body.to_vec()).expect("text");
            assert!(body.contains(named), "{named}: {body}");
            assert!(!body.contains("for the log alone"), "{body}");
        }
    }
}

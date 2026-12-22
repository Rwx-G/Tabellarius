use std::ops::Bound;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, RawQuery, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_directory::{ChangeError, Refusal};
use tabellarius_dnscheck::{Check, Dnssec, Outcome, RECORDS_NOT_VERIFIED, Report, Subject};
use tabellarius_http::problem;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, CLIENT_HOST_NAMES_MAX, DOMAINS_PER_PAGE_MAX,
};

use crate::failure::store_failure;
use crate::principal::actor;
use crate::{AFTER_PARAMETER, Admin, LocalPeer};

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
const NAME_VIEW_MAX_BYTES: usize =
    r#"{"name":"","unicode":""}"#.len() + (1 + 4) * DomainName::MAX_LEN;

/// The most bytes of a [`DomainView`] in JSON, commas included.
const DOMAIN_VIEW_MAX_BYTES: usize = r#"{"domain":,"host_names":[]}"#.len()
    + (1 + CLIENT_HOST_NAMES_MAX) * (NAME_VIEW_MAX_BYTES + 1);

/// The most bytes of a [`DomainPage`] in JSON.
const DOMAIN_PAGE_MAX_BYTES: usize = r#"{"domains":[],"next":""}"#.len()
    + DomainName::MAX_LEN
    + DOMAINS_PER_PAGE_MAX * (DOMAIN_VIEW_MAX_BYTES + 1);

const _: () = assert!(
    DOMAIN_PAGE_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of the Hosted domains may be larger than what a command reads"
);

/// The body that adds a Hosted domain, or a client host name to one. The
/// answer is the [`NameView`] added.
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
fn typed(what: &str, text: &str) -> Result<DomainName, Refused> {
    DomainName::parse_typed(text).map_err(|rule| {
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the {what} is refused: {rule}"),
        )
    })
}

/// A request refused before anything is changed.
pub(crate) struct Refused {
    status: StatusCode,
    detail: String,
}

impl Refused {
    fn because(status: StatusCode, detail: String) -> Self {
        Self { status, detail }
    }
}

impl From<PathRejection> for Refused {
    fn from(rejection: PathRejection) -> Self {
        Self::because(rejection.status(), rejection.body_text())
    }
}

impl From<JsonRejection> for Refused {
    fn from(rejection: JsonRejection) -> Self {
        Self::because(rejection.status(), rejection.body_text())
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        problem(self.status, Some(&self.detail))
    }
}

/// The Hosted domain a path names.
pub(crate) struct PathDomain(DomainName);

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
pub(crate) struct Body<T>(T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = Refused;

    async fn from_request(request: Request, state: &S) -> Result<Self, Refused> {
        let Json(body) = Json::from_request(request, state).await?;
        Ok(Self(body))
    }
}

/// The name a page starts after, which `query` holds in the form of
/// [`DomainPage::next`]: nothing in it needs an escape.
fn page_start(query: Option<&str>) -> Result<Option<DomainName>, Refused> {
    let Some(query) = query else {
        return Ok(None);
    };
    match query.split_once('=') {
        Some((AFTER_PARAMETER, name)) => typed("name to list after", name).map(Some),
        _ => Err(Refused::because(
            StatusCode::BAD_REQUEST,
            format!("the one parameter is `{AFTER_PARAMETER}`, the name to list after"),
        )),
    }
}

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Json<DomainPage>, Refused> {
    let start = page_start(query.as_deref())?;
    let start = start.as_ref().map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = admin.directory.snapshot();
    let mut rest = snapshot
        .domains()
        .range::<DomainName, _>((start, Bound::Unbounded));
    let domains: Vec<DomainView> = rest
        .by_ref()
        .take(DOMAINS_PER_PAGE_MAX)
        .map(|(domain, host_names)| DomainView {
            domain: domain.into(),
            host_names: host_names.iter().map(NameView::from).collect(),
        })
        .collect();
    let next = rest
        .next()
        .and_then(|_| domains.last())
        .map(|last| last.domain.name.clone());
    Ok(Json(DomainPage { domains, next }))
}

pub(crate) async fn add(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(NameAddition { name, reason }): Body<NameAddition>,
) -> Result<Response, Refused> {
    let domain = typed("domain", &name)?;
    let actor = acting(peer, &headers, reason)?;
    let changed = admin
        .directory
        .create_domain(
            &admin.store,
            actor,
            admin.clock.now_unix_ms(),
            domain.clone(),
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

fn acting(
    LocalPeer(principal): LocalPeer,
    headers: &HeaderMap,
    reason: Option<String>,
) -> Result<tabellarius_types::actor::Actor, Refused> {
    actor(principal, headers, reason)
        .map_err(|detail| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, detail))
}

/// The answer to a change about `name`.
fn answer(changed: Result<(), ChangeError>, name: &DomainName) -> Response {
    match changed {
        Ok(()) => Json(NameView::from(name)).into_response(),
        Err(ChangeError::Refused(reason)) => refusal(&reason),
        Err(ChangeError::Store(error)) => {
            store_failure(&error, "the Hosted domains were not changed")
        }
        Err(ChangeError::Died) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("the change failed; whether it took effect is unknown"),
        ),
    }
}

fn refusal(reason: &Refusal) -> Response {
    let status = match reason {
        Refusal::NotHosted { .. } | Refusal::NoSuchHostName { .. } => StatusCode::NOT_FOUND,
        Refusal::AlreadyHosted { .. }
        | Refusal::DerivedNameOfServer { .. }
        | Refusal::DerivedNameTaken { .. }
        | Refusal::InUse { .. }
        | Refusal::HostNameTaken { .. }
        | Refusal::HostNameDerived { .. }
        | Refusal::TooManyHostNames { .. } => StatusCode::CONFLICT,
        Refusal::NoDerivedName { .. } | Refusal::OutsideDomain { .. } => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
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
        let domain = DomainView {
            domain: name.clone(),
            host_names: vec![name; CLIENT_HOST_NAMES_MAX],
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
            // It may have been committed: the answer must not deny it.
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
        }
    }
}

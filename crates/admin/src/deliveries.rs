//! The Delivery history: search it, and open a record.
//!
//! It shows who an application wrote to, so the audit log has an entry before
//! anything is shown, by the id of an identity or of a record. What is looked for
//! is in a body, never in a path, which a log may have.
//!
//! What an answer means is a code of the catalog with its parameters
//! ([`CauseView`]): whoever shows it makes the sentence. Everything a server
//! wrote is given as it is, for who shows it to escape.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, NotRecorded, Target};
use tabellarius_http::problem;
use tabellarius_identity::SuppressionPeriod;
use tabellarius_queue::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt, BounceReport, DeliveryEvent, DeliveryHistory,
    DeliveryStatus, DeliveryStep, DeliverySummary, Downgrade, HistoryPosition, HistoryQuery,
    PolicyMode, Protection, QueueError, Reply, Source, SuppressedBy, TlsFailure, UnsubscribeWay,
    read_delivery, search_history,
};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::catalog::CatalogMessage;
use tabellarius_types::id::{DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, DELIVERIES_PER_PAGE, DELIVERY_REPORT_ANSWER_MAX_BYTES,
    DELIVERY_STEPS_PAGE_MAX_BYTES, DELIVERY_STEPS_PER_PAGE, INBOUND_ADDRESS_MAX_BYTES,
    SENDING_IDENTITY_NAME_MAX_LEN,
};

use crate::domains::{Body, acting};
use crate::failure::{Refused, store_failure};
use crate::page::page_start;
use crate::sending_identities::list_unreadable;
use crate::suppressions::SuppressionView;
use crate::{Admin, LocalPeer};

/// The body that searches the Delivery history: every field that is set has to
/// agree. The answer is a [`DeliveryList`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeliverySearch {
    /// The id of the Sending identity that sent it, which may be gone.
    pub identity: Option<String>,
    /// The whole address of the recipient, whatever its case.
    pub recipient: Option<String>,
    /// Submitted from this moment on (UTC Unix milliseconds).
    pub since_unix_ms: Option<i64>,
    /// Submitted before this moment (UTC Unix milliseconds).
    pub until_unix_ms: Option<i64>,
    /// The name of where it stands now.
    pub status: Option<String>,
    /// The `next` of the page before this one.
    pub after: Option<String>,
}

/// Some Delivery records, the latest submission first.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryList {
    /// The records, perhaps none though others follow.
    pub deliveries: Vec<DeliveryView>,
    /// Where the next page starts; none at the end.
    pub next: Option<String>,
}

/// A Delivery record, without what happened.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryView {
    /// Its id.
    pub id: String,
    /// The id of the Sending identity that sent it.
    pub identity: String,
    /// Its name; none once it is deleted.
    pub identity_name: Option<String>,
    /// The recipient, as the application gave it.
    pub recipient: String,
    /// When it was submitted (UTC Unix milliseconds).
    pub submitted_at_unix_ms: i64,
    /// The name of where it stands.
    pub status: String,
    /// Since when (UTC Unix milliseconds).
    pub status_at_unix_ms: i64,
}

/// A Delivery record with what happened, a page at a time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecordView {
    /// The record.
    pub delivery: DeliveryView,
    /// Its message; none when none was taken for this recipient.
    pub message: Option<DeliveryMessageView>,
    /// Whether the recipient is on the Suppression list of the identity now, and
    /// why. On the first page alone.
    pub suppression: Option<SuppressionView>,
    /// What happened, in order.
    pub steps: Vec<DeliveryStepView>,
    /// Where the next page starts; none at the end.
    pub next: Option<String>,
}

/// The message of a Delivery record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryMessageView {
    /// The sender; none for the null reverse path.
    pub sender: Option<String>,
    /// The id the application got with the reply that took the message.
    pub received_id: String,
    /// Its size in bytes.
    pub size: u64,
}

/// Something that happened to a message on its way to a recipient.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum DeliveryStepView {
    /// It stands elsewhere since, or its recipient unsubscribed.
    Event(Box<DeliveryEventView>),
    /// An attempt went to a server, or was kept from one.
    Attempt(Box<DeliveryAttemptView>),
}

/// An event of a Delivery record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryEventView {
    /// The name of where it stands since, or of what its recipient did.
    pub status: String,
    /// When (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// Which attempt it is the result of, from 1; for an expiry, the last one.
    pub attempt: Option<u32>,
    /// Whether the details of that attempt are not on record, though it went to a
    /// server: they are not written yet, or were lost when this server stopped.
    pub misses_details: bool,
    /// When the next attempt is due (UTC Unix milliseconds).
    pub next_attempt_at_unix_ms: Option<i64>,
    /// What decided over the attempt, when a server did.
    pub answer: Option<DeliveryAnswerView>,
    /// What the receiver reported by mail after it had taken the message.
    pub report: Option<DeliveryReportView>,
    /// The entry of the Suppression list that kept the recipient from being written
    /// to.
    pub suppressed_by: Option<SuppressedByView>,
    /// Why it stands there, when that is known.
    pub cause: Option<CauseView>,
    /// For an expiry, why its last attempt failed, when that is known.
    pub last_cause: Option<CauseView>,
}

/// A server of an attempt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAttemptView {
    /// Which attempt, from 1.
    pub attempt: u32,
    /// When it ended (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// The name of the server.
    pub host: String,
    /// Its address; none when no connection was made.
    pub address: Option<String>,
    /// The address of this server the connection left from, where one is set.
    pub source: Option<String>,
    /// Why the server was tried with less than the TLS that is offered first;
    /// none when it was not.
    pub fallback: Option<CauseView>,
    /// How the connection was protected.
    pub protection: ProtectionView,
    /// The policy that held.
    pub policy: DeliveryPolicyView,
    /// What was not as the policy asks, or why TLS failed.
    pub failure: Option<TlsFailureView>,
    /// Why the policy the domain has now was not had.
    pub policy_failure: Option<TlsFailureView>,
    /// What the server answered.
    pub answer: Option<DeliveryAnswerView>,
    /// What that means, when it is known, or why this server ended it.
    pub cause: Option<CauseView>,
}

/// How a connection was protected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProtectionView {
    /// It ended before that was settled.
    Undecided,
    /// By nothing.
    Plaintext {
        /// Why.
        reason: PlaintextReason,
    },
    /// By TLS.
    Tls {
        /// The version.
        version: String,
        /// The group of the key exchange.
        group: Option<String>,
    },
    /// TLS failed, and nothing was sent.
    Failed {
        /// The versions this server offered.
        offered: Vec<String>,
    },
}

/// Why a connection had no TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlaintextReason {
    /// The server does not offer it.
    NotOffered,
    /// The server knows no extension.
    NoExtensions,
    /// None was tried: the [`fallback`](DeliveryAttemptView::fallback) says why.
    Fallback,
}

/// The policy of a domain that held for a server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DeliveryPolicyView {
    /// None.
    None,
    /// An MTA-STS policy.
    MtaSts {
        /// The domain that published it.
        domain: String,
        /// Its id.
        id: String,
        /// Whether mail that fails it waits.
        is_enforced: bool,
    },
    /// The TLSA records of the server (DANE).
    Dane {
        /// Their base domain.
        base: String,
        /// Some of them, as text; none where they could not be told.
        records: Vec<String>,
    },
}

/// A failure of TLS or of a policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFailureView {
    /// Its name in the reports of TLS-RPT; none for a fault of this server.
    pub kind: Option<String>,
    /// Why, which may have a text of the other server.
    pub reason: String,
}

/// What a server answered.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAnswerView {
    /// The server.
    pub host: String,
    /// What it answered to.
    pub command: AnsweredTo,
    /// The code.
    pub code: u16,
    /// The enhanced code.
    pub enhanced: Option<String>,
    /// The text, as the server wrote it.
    pub text: String,
    /// The id it gave the message.
    pub remote_id: Option<String>,
}

/// What a server answered to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnsweredTo {
    /// The connection.
    Connect,
    /// `EHLO` or `HELO`.
    Hello,
    /// `STARTTLS`.
    StartTls,
    /// `MAIL FROM`.
    MailFrom,
    /// `RCPT TO`.
    RcptTo,
    /// `DATA`.
    Data,
    /// The end of the message.
    EndOfData,
}

/// What a receiver reported by mail after it had taken a message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReportView {
    /// The server that gave up, by the name it gives itself.
    pub reporting_host: Option<String>,
    /// The server that refused the message there.
    pub remote_host: Option<String>,
    /// The status of the recipient.
    pub status: Option<String>,
    /// The code that server answered with.
    pub code: Option<u16>,
    /// The enhanced code of that answer.
    pub enhanced: Option<String>,
    /// The text of that answer.
    pub text: Option<String>,
    /// Whether the address that failed is another one, which the first one leads
    /// to.
    pub is_another_address: bool,
}

/// The entry of a Suppression list that kept a recipient from being written to, as
/// it was then.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedByView {
    /// The name of its cause.
    pub cause: String,
    /// The Delivery record of the failure that made it, or of the message by which
    /// the recipient unsubscribed. It may be gone.
    pub delivery: String,
    /// Until when it counted (UTC Unix milliseconds); none for one without an end.
    pub expires_at_unix_ms: Option<i64>,
}

/// Why something is so: a message of the catalog.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CauseView {
    /// Its code.
    pub code: String,
    /// What its sentence is told, by the names in it.
    pub params: BTreeMap<String, String>,
    /// Whether this is what a report says, and not what this server saw.
    pub is_reported: bool,
}

impl CauseView {
    fn of(message: CatalogMessage<'_>, is_reported: bool) -> Self {
        let params = message.params().into_iter();
        Self {
            code: message.code().to_owned(),
            params: params
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            is_reported,
        }
    }
}

/// What JSON makes of a byte at most.
const ESCAPED: usize = r"\u0000".len();

/// What a view has beside its texts: the names of its fields, numbers, codes,
/// ids, times and addresses of IP.
const FIELDS_MAX_BYTES: usize = 1536;

const LIST_MAX_BYTES: usize = FIELDS_MAX_BYTES
    + DELIVERIES_PER_PAGE
        * (FIELDS_MAX_BYTES + SENDING_IDENTITY_NAME_MAX_LEN + ESCAPED * INBOUND_ADDRESS_MAX_BYTES);

/// The most one step alone can be stored in: the names, the records and the reasons
/// of an attempt, with its answer.
const STEP_MAX_BYTES: usize = 8 * 1024;

/// A cause names a host its answer has, and a fallback that of its attempt.
const TIMES_SHOWN: usize = 2;

const RECORD_MAX_BYTES: usize = (1 + 1 + DELIVERY_STEPS_PER_PAGE) * FIELDS_MAX_BYTES
    + SENDING_IDENTITY_NAME_MAX_LEN
    // The recipient twice, for the Suppression list has it too, and the sender.
    + ESCAPED * (3 * INBOUND_ADDRESS_MAX_BYTES + DELIVERY_REPORT_ANSWER_MAX_BYTES)
    + TIMES_SHOWN * ESCAPED * (DELIVERY_STEPS_PAGE_MAX_BYTES + STEP_MAX_BYTES);

const _: () = assert!(
    LIST_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES && RECORD_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of the Delivery history may be larger than what a command reads"
);

impl From<Reply> for DeliveryAnswerView {
    fn from(reply: Reply) -> Self {
        Self {
            host: reply.host.to_string(),
            command: match reply.command {
                AnsweredCommand::Connect => AnsweredTo::Connect,
                AnsweredCommand::Hello => AnsweredTo::Hello,
                AnsweredCommand::StartTls => AnsweredTo::StartTls,
                AnsweredCommand::MailFrom => AnsweredTo::MailFrom,
                AnsweredCommand::RcptTo => AnsweredTo::RcptTo,
                AnsweredCommand::Data => AnsweredTo::Data,
                AnsweredCommand::EndOfData => AnsweredTo::EndOfData,
            },
            code: reply.code,
            enhanced: reply.enhanced.map(|code| code.to_string()),
            text: reply.text,
            remote_id: reply.remote_id,
        }
    }
}

/// What a server answered, and why it did or why this server ended the attempt.
fn answered(answer: Option<Answer>) -> (Option<DeliveryAnswerView>, Option<CauseView>) {
    match answer {
        None => (None, None),
        Some(Answer::Own(cause)) => (None, Some(CauseView::of(cause.message(), false))),
        Some(Answer::Reply(reply)) => {
            let cause = reply.cause().map(|cause| CauseView::of(cause, false));
            (Some(Arc::unwrap_or_clone(reply).into()), cause)
        }
    }
}

impl From<BounceReport> for DeliveryReportView {
    fn from(report: BounceReport) -> Self {
        Self {
            reporting_host: report.reporting_host,
            remote_host: report.remote_host,
            status: report.status.map(|code| code.to_string()),
            code: report.code,
            enhanced: report.enhanced.map(|code| code.to_string()),
            text: report.text,
            is_another_address: report.is_another_address,
        }
    }
}

impl From<SuppressedBy> for SuppressedByView {
    fn from(by: SuppressedBy) -> Self {
        Self {
            cause: by.cause.name().to_owned(),
            delivery: by.failure.to_string(),
            expires_at_unix_ms: by.expires_at_unix_ms,
        }
    }
}

impl DeliveryEventView {
    fn of(event: DeliveryEvent, misses_details: bool) -> Self {
        let detail = event.detail;
        let (answer, cause) = answered(detail.answer);
        let report = detail.report.map(|report| *report);
        let reported = report.as_ref().and_then(BounceReport::cause);
        let (cause, last_cause) = match event.kind {
            DeliveryStatus::Expired => {
                let expired = CauseView::of(CatalogMessage::DeliveryExpired, false);
                (Some(expired), cause)
            }
            _ => {
                let suppressed = detail.suppressed_by.map(|by| by.message());
                let unsubscribed = detail.unsubscribed_by.map(UnsubscribeWay::message);
                let own = suppressed.or(unsubscribed);
                let own = own.map(|cause| CauseView::of(cause, false));
                let reported = reported.map(|cause| CauseView::of(cause, true));
                (reported.or(own).or(cause), None)
            }
        };
        Self {
            status: event.kind.name().to_owned(),
            at_unix_ms: event.at_unix_ms,
            attempt: detail.number,
            misses_details,
            next_attempt_at_unix_ms: detail.next_attempt_at_unix_ms,
            answer,
            report: report.map(DeliveryReportView::from),
            suppressed_by: detail.suppressed_by.map(SuppressedByView::from),
            cause,
            last_cause,
        }
    }
}

impl From<TlsFailure> for TlsFailureView {
    fn from(failure: TlsFailure) -> Self {
        Self {
            kind: failure.kind.report_name().map(str::to_owned),
            reason: failure.reason,
        }
    }
}

impl From<Attempt> for DeliveryAttemptView {
    fn from(attempt: Attempt) -> Self {
        let detail = attempt.detail;
        let fallback = detail.fallback().map(|why| CauseView::of(why, false));
        let (answer, cause) = answered(detail.answer);
        Self {
            attempt: attempt.tried,
            at_unix_ms: attempt.at_unix_ms,
            host: detail.mx,
            address: detail.address.map(|address| address.to_string()),
            source: detail.source.map(|address| address.to_string()),
            fallback,
            protection: match detail.protection {
                Protection::Undecided => ProtectionView::Undecided,
                Protection::Plaintext(reason) => ProtectionView::Plaintext {
                    reason: match reason {
                        Downgrade::NotOffered => PlaintextReason::NotOffered,
                        Downgrade::NoExtensions => PlaintextReason::NoExtensions,
                        Downgrade::Fallback => PlaintextReason::Fallback,
                    },
                },
                Protection::Tls { version, group } => ProtectionView::Tls { version, group },
                Protection::Failed { offered } => ProtectionView::Failed { offered },
            },
            policy: match detail.policy {
                AppliedPolicy::None => DeliveryPolicyView::None,
                AppliedPolicy::MtaSts { domain, id, mode } => DeliveryPolicyView::MtaSts {
                    domain,
                    id,
                    is_enforced: mode == PolicyMode::Enforce,
                },
                AppliedPolicy::Dane { base, records } => DeliveryPolicyView::Dane { base, records },
            },
            failure: detail.failure.map(TlsFailureView::from),
            policy_failure: detail.policy_failure.map(TlsFailureView::from),
            answer,
            cause,
        }
    }
}

impl From<DeliveryStep> for DeliveryStepView {
    fn from(step: DeliveryStep) -> Self {
        match step {
            DeliveryStep::Event {
                event,
                misses_attempts,
            } => Self::Event(Box::new(DeliveryEventView::of(event, misses_attempts))),
            DeliveryStep::Attempt(attempt) => Self::Attempt(Box::new((*attempt).into())),
        }
    }
}

fn view(admin: &Admin, delivery: DeliverySummary) -> DeliveryView {
    let Source::Identity(identity) = delivery.source;
    let snapshot = admin.identities.snapshot();
    let name = snapshot.get(identity).map(|known| known.name.to_string());
    DeliveryView {
        id: delivery.id.to_string(),
        identity: identity.to_string(),
        identity_name: name,
        recipient: delivery.recipient,
        submitted_at_unix_ms: delivery.submitted_at_unix_ms,
        status: delivery.status.name().to_owned(),
        status_at_unix_ms: delivery.status_at_unix_ms,
    }
}

fn refused(why: impl Into<String>) -> Refused {
    Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why.into())
}

/// What `search` looks for, or why it is none. No refusal repeats an address.
fn query_of(search: &DeliverySearch) -> Result<(HistoryQuery, Option<SendingIdentityId>), Refused> {
    let identity = search.identity.as_deref().map(str::parse).transpose();
    let identity = identity
        .map_err(|_| refused("`identity` is the id of a Sending identity, and this is none"))?;
    let recipient = search.recipient.as_deref().map(|address| {
        let refusal = "the recipient is no whole address, such as user@example.net";
        AddressKey::of(address).ok_or_else(|| refused(refusal))
    });
    let status = search.status.as_deref().map(|name| {
        let known = DeliveryStatus::named(name);
        let known = known.filter(|known| DeliveryStatus::of_records().any(|it| it == *known));
        known.ok_or_else(|| {
            let known: Vec<_> = DeliveryStatus::of_records()
                .map(DeliveryStatus::name)
                .collect();
            let name = name.escape_debug();
            refused(format!(
                "no status is `{name}`: they are {}",
                known.join(", ")
            ))
        })
    });
    if let (Some(since), Some(until)) = (search.since_unix_ms, search.until_unix_ms)
        && since > until
    {
        return Err(refused("`since` is after `until`, so nothing is between"));
    }
    let query = HistoryQuery {
        source: identity.map(Source::Identity),
        recipient: recipient.transpose()?,
        since_unix_ms: search.since_unix_ms,
        until_unix_ms: search.until_unix_ms,
        status: status.transpose()?,
    };
    Ok((query, identity))
}

fn unreadable(error: &QueueError) -> Response {
    let what = "the Delivery history cannot be read";
    match error {
        QueueError::Store(error) => store_failure(error, what),
        error => {
            tracing::error!(
                error = error as &(dyn std::error::Error + 'static),
                "{what}"
            );
            let detail = format!("{what}; the log of the server says why");
            problem(StatusCode::INTERNAL_SERVER_ERROR, Some(&detail))
        }
    }
}

/// Has the audit log say that `target` was read, or gives the answer to who may
/// not see it.
async fn record(
    admin: &Admin,
    actor: Actor,
    action: Action,
    target: Target,
) -> Result<(), Response> {
    let (now, origin) = (admin.clock.now_unix_ms(), Origin::Administrator);
    let recorded = tabellarius_audit::record(&admin.store, actor, origin, now, action, target);
    recorded.await.map_err(|NotRecorded(error)| {
        let hidden = "the audit log did not record the reading, so nothing is shown";
        store_failure(&error, hidden)
    })
}

pub(crate) async fn search(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(search): Body<DeliverySearch>,
) -> Result<Response, Refused> {
    let (query, identity) = query_of(&search)?;
    let after = search.after.as_deref().map(str::parse).transpose();
    let after = after.map_err(|error| refused(format!("`after` is refused: {error}")))?;
    let actor = acting(peer, &headers, None)?;
    // Nothing was submitted after now, so a place there is the beginning too.
    let now = admin.clock.now_unix_ms();
    let is_first = after.is_none_or(|after: HistoryPosition| after.at_unix_ms >= now);
    let page = match search_history(&admin.store, query, after).await {
        Ok(page) => page,
        Err(error) => return Ok(unreadable(&error)),
    };
    // An empty page that others follow says nothing yet, and there may be many.
    // The last one says that nothing was found.
    if is_first || !page.deliveries.is_empty() || page.next.is_none() {
        let target = Target::DeliveryHistory(identity);
        let action = Action::DeliveryHistorySearch;
        if let Err(hidden) = record(&admin, actor, action, target).await {
            return Ok(hidden);
        }
    }
    let deliveries = page.deliveries.into_iter();
    Ok(Json(DeliveryList {
        deliveries: deliveries.map(|one| view(&admin, one)).collect(),
        next: page.next.map(|next| next.to_string()),
    })
    .into_response())
}

pub(crate) async fn show(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    RawQuery(after): RawQuery,
) -> Result<Response, Refused> {
    let Path(id) = id?;
    let id: DeliveryId = id
        .parse()
        .map_err(|_| refused("this is no id of a Delivery record"))?;
    let after = page_start(after.as_deref(), "the step to go on after")?;
    let after = after.map(str::parse).transpose();
    let after = after.map_err(|error| refused(format!("`after` is refused: {error}")))?;
    let actor = acting(peer, &headers, None)?;
    let (action, target) = (Action::DeliveryRecordRead, Target::DeliveryRecord(id));
    if let Err(hidden) = record(&admin, actor, action, target).await {
        return Ok(hidden);
    }
    let found = match read_delivery(&admin.store, id, after).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            let gone = "there is no such Delivery record, or not any more";
            return Err(Refused::because(StatusCode::NOT_FOUND, gone.to_owned()));
        }
        Err(error) => return Ok(unreadable(&error)),
    };
    let suppression = match after {
        Some(_) => None,
        None => match suppression_of(&admin, &found.summary).await {
            Ok(suppression) => suppression,
            Err(unreadable) => return Ok(unreadable),
        },
    };
    let DeliveryHistory {
        summary,
        message,
        steps,
        next,
    } = found;
    Ok(Json(DeliveryRecordView {
        delivery: view(&admin, summary),
        message: message.map(|message| DeliveryMessageView {
            sender: message.sender,
            received_id: message.received_id,
            size: message.size,
        }),
        suppression,
        steps: steps.into_iter().map(DeliveryStepView::from).collect(),
        next: next.map(|next| next.to_string()),
    })
    .into_response())
}

/// The entry of the recipient of `delivery` on the list of its identity now.
async fn suppression_of(
    admin: &Admin,
    delivery: &DeliverySummary,
) -> Result<Option<SuppressionView>, Response> {
    let Source::Identity(identity) = delivery.source;
    let Some(address) = AddressKey::of(&delivery.recipient) else {
        return Ok(None);
    };
    let lasts = (admin.suppression_retention)();
    let period = SuppressionPeriod::now(&admin.store, admin.clock.now_unix_ms(), lasts);
    let period = period.map_err(|error| list_unreadable(&error.into()))?;
    let (identities, store) = (&admin.identities, &admin.store);
    let found = identities.suppression(store, identity, &address, period);
    let found = found.await.map_err(|error| list_unreadable(&error))?;
    Ok(found.map(SuppressionView::from))
}

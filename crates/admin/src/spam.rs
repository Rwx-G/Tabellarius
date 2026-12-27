//! Why messages are where the spam filter filed them, those it refused, and the
//! texts it knows again.
//!
//! The first two show who wrote to whom, so the audit log has an entry before anything
//! is shown: without it, nothing is. Nor is anything forgotten of what the filter
//! learned in an account.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, AuditFamily, NotRecorded, Target};
use tabellarius_http::problem;
use tabellarius_spam::learning::{Forget, LearningError};
use tabellarius_spam::{
    AddSpamText, ListedBy, ListedText, Logged, LoggedRejection, RecordError, RefusalReason,
    RejectionQuery, RemoveSpamText, Signal, SpamFamily, SpamOp, TextHash, VerdictRecord,
    listed_texts,
};
use tabellarius_store::{Batch, DatabaseName, JudgedMessage, MailboxName, WhichMessage};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::limits::{VERDICT_PLACES_SHOWN_MAX, VERDICTS_SHOWN_MAX};

use crate::accounts::{AddressView, PathAccount};
use crate::app_passwords::account_at;
use crate::domains::{Body, Removal, acting};
use crate::failure::{Refused, store_failure};
use crate::{Admin, LocalPeer};

/// The body that asks why messages of an account are where they are. The
/// answer is a [`VerdictList`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictQuery {
    /// Which messages.
    pub message: MessageName,
    /// Why it is asked, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that has an account forget what the spam filter learned there. The answer
/// is a [`LearningForgotten`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningRemoval {
    /// Whether only what it learned from obvious spam goes, which nobody moved.
    #[serde(default)]
    pub only_obvious: bool,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What an account forgot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningForgotten {
    /// The primary address of the account.
    pub address: AddressView,
    /// How many messages the filter no longer knows.
    pub messages: u64,
}

/// How a message is named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageName {
    /// By its `Message-ID`, with or without its angle brackets. Several may
    /// have it.
    MessageId(String),
    /// By its place.
    Place(MessagePlace),
}

/// A place of a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagePlace {
    /// The name of the Mailbox.
    pub mailbox: String,
    /// The UID of the message there.
    pub uid: u32,
}

/// The messages found, the latest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictList {
    /// The primary address of the account.
    pub address: AddressView,
    /// The messages: at least one, and
    /// [`VERDICTS_SHOWN_MAX`](tabellarius_types::limits::VERDICTS_SHOWN_MAX) at
    /// most.
    pub messages: Vec<VerdictView>,
    /// Whether earlier ones have the same `Message-ID`, and are found by their
    /// place alone. Whoever writes a message chooses it, and can send others to
    /// cover one.
    pub are_others: bool,
}

/// A message and why it is where it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictView {
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// The first Mailboxes it is in now, by name.
    pub places: Vec<MessagePlace>,
    /// How many others it is in.
    pub places_left_out: usize,
    /// What the filter said of it.
    pub verdict: Verdict,
}

/// What the filter said of a message. Scores are in hundredths of a point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "few are made at once: one for each message that is shown"
)]
pub enum Verdict {
    /// It judged it.
    Judged {
        /// The points of every signal, the ones left out included.
        score: i32,
        /// The score from which a message went to Junk then.
        junk_threshold: i32,
        /// The score from which a message was refused then.
        refusal_threshold: i32,
        /// The name of the Mailbox it went to: `inbox` or `junk`.
        decision: String,
        /// The refusal that was not made, if any.
        withheld: Option<WithheldRefusal>,
        /// Whether the sender would have been told to try again later, had the
        /// message been for others.
        withheld_deferral: bool,
        /// Whether its account protects it, which its score alone would have
        /// sent to Junk.
        protected: bool,
        /// What its author was to the account then, by the name of the
        /// [`Standing`](tabellarius_spam::Standing); none when nobody could
        /// tell.
        author: Option<String>,
        /// What its reader is to be told of its author, by the names of the
        /// [`Warning`](tabellarius_spam::Warning)s.
        warnings: Vec<String>,
        /// Its pictures of which no fingerprint was made, by why: the names of
        /// [`PictureWithoutHash`](tabellarius_spam::PictureWithoutHash), and how many.
        pictures_without_hash: Vec<(String, u32)>,
        /// Why it may have more pictures than were found, by the names of
        /// [`NotLookedAt`](tabellarius_spam::NotLookedAt).
        not_looked_at: Vec<String>,
        /// How much of what the layers told of it there was no room for.
        facts_left_out: u32,
        /// The layers in service then.
        layers: Vec<JudgedLayerView>,
        /// What they found, those that tell the most first.
        signals: Vec<SignalView>,
        /// The signals the record had no room for.
        signals_left_out: u32,
        /// What was found of who sent it, as its `Authentication-Results`
        /// header says it. Empty for a message no client sent.
        authentication: Vec<MethodView>,
        /// The fuzzy hash of the text it shows, by which it can be put on the
        /// list of texts; none for a short one.
        text_hash: Option<String>,
    },
    /// It did not: the message was imported, or added by a mail client, or
    /// received by a version without a filter.
    NotJudged,
    /// There is a record that this build cannot read.
    Unreadable {
        /// Why.
        why: String,
    },
}

/// A refusal that was not made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithheldRefusal {
    /// The code of its reason.
    pub reason: String,
    /// Whether it was for the score alone.
    pub for_the_score: bool,
    /// Whether an account protects the message, or could not say: it would have
    /// been refused to nobody. Otherwise it is for an address, or a mode of the
    /// server, that refuses nothing.
    pub protected: bool,
}

/// A layer that was in service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgedLayerView {
    /// Its name.
    pub name: String,
    /// Why it was not evaluated, if it was not.
    pub not_evaluated: Option<String>,
}

/// What one method of `Authentication-Results` found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodView {
    /// Its name, such as `dkim`.
    pub method: String,
    /// Its result, such as `pass`.
    pub result: String,
    /// What the result is about: names, such as `header.d`, and values.
    pub properties: Vec<(String, String)>,
}

/// Something a layer found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalView {
    /// The layer.
    pub layer: String,
    /// What it found, in its words.
    pub name: String,
    /// The hundredths of a point it adds.
    pub score: i32,
    /// What explains it.
    pub detail: Option<String>,
    /// Whether it decides alone.
    pub decisive: bool,
}

/// The body that looks for refusals: those every field that is there agrees
/// to. The answer is a [`RejectionList`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RejectionSearch {
    /// From this moment on (UTC Unix milliseconds).
    pub since_unix_ms: Option<i64>,
    /// Before this moment (UTC Unix milliseconds).
    pub until_unix_ms: Option<i64>,
    /// The domain of the sender.
    pub sender_domain: Option<String>,
    /// A recipient.
    pub recipient: Option<String>,
    /// The code of the reason.
    pub reason: Option<String>,
    /// The `next` of the page before this one.
    pub after: Option<String>,
}

/// Some refusals, the latest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectionList {
    /// The refusals, perhaps none though others follow.
    pub rejections: Vec<RejectionView>,
    /// Where the next page starts; none at the end.
    pub next: Option<String>,
}

/// A row of the log of the refusals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectionView {
    /// When (UTC Unix milliseconds): the start of the hour, for a row that
    /// counts others.
    pub at_unix_ms: i64,
    /// The code of the reason.
    pub reason: String,
    /// How many refusals it stands for.
    pub count: u64,
    /// What it says of them.
    pub what: RejectionWhat,
}

/// What a row says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RejectionWhat {
    /// The details of one refusal.
    One {
        /// The pseudonym the logs of that day give to the client, if it was
        /// known.
        client: Option<String>,
        /// The sender, as the peer wrote it; none for the null reverse path.
        sender: Option<String>,
        /// The first recipients.
        recipients: Vec<String>,
        /// How many others there were.
        recipients_left_out: u32,
        /// The score, in hundredths of a point.
        score: i32,
        /// What the layers found, those that tell the most first.
        signals: Vec<SignalView>,
        /// The signals there was no room for.
        signals_left_out: u32,
    },
    /// One refusal whose details this build cannot read.
    Unreadable,
    /// Refusals past those of an hour that have their details.
    Others,
}

impl From<Signal> for SignalView {
    fn from(signal: Signal) -> Self {
        Self {
            layer: signal.layer,
            name: signal.name,
            score: signal.score.in_hundredths(),
            detail: signal.detail,
            decisive: signal.is_decisive,
        }
    }
}

fn views(signals: Vec<Signal>) -> Vec<SignalView> {
    signals.into_iter().map(SignalView::from).collect()
}

impl From<Result<VerdictRecord, RecordError>> for Verdict {
    fn from(record: Result<VerdictRecord, RecordError>) -> Self {
        let record = match record {
            Ok(record) => record,
            Err(error) => {
                let why = error.to_string();
                return Self::Unreadable { why };
            }
        };
        let layers = record.layers.into_iter().map(|layer| JudgedLayerView {
            name: layer.name,
            not_evaluated: layer.not_evaluated,
        });
        let methods = record.authentication.into_iter().map(|found| MethodView {
            method: found.method,
            result: found.result,
            properties: found.properties,
        });
        let facts = &record.facts;
        let warnings = facts.warnings().iter();
        let pictures = facts.kinds_without_hash().iter();
        let causes = facts.causes_not_looked_at().iter();
        Self::Judged {
            score: record.score.in_hundredths(),
            junk_threshold: record.thresholds.junk.in_hundredths(),
            refusal_threshold: record.thresholds.refusal.in_hundredths(),
            decision: record.decision.name().to_owned(),
            withheld: record.withheld.map(|withheld| WithheldRefusal {
                reason: withheld.reason,
                for_the_score: withheld.is_for_the_score,
                protected: withheld.is_protected,
            }),
            withheld_deferral: record.withheld_deferral,
            protected: record.is_protected,
            author: record.standing.map(|standing| standing.code().to_owned()),
            warnings: warnings.map(|warning| warning.code().to_owned()).collect(),
            pictures_without_hash: pictures
                .map(|(kind, count)| (kind.code().to_owned(), *count))
                .collect(),
            not_looked_at: causes.map(|cause| cause.code().to_owned()).collect(),
            facts_left_out: facts.left_out(),
            layers: layers.collect(),
            signals: views(record.signals),
            signals_left_out: record.signals_left_out,
            authentication: methods.collect(),
            text_hash: record.facts.text_hash().map(|hash| hash.to_string()),
        }
    }
}

impl From<JudgedMessage> for VerdictView {
    fn from(message: JudgedMessage) -> Self {
        let left_out = message
            .places
            .len()
            .saturating_sub(VERDICT_PLACES_SHOWN_MAX);
        let places = message.places.into_iter().take(VERDICT_PLACES_SHOWN_MAX);
        Self {
            received_at_unix_ms: message.received_at_unix_ms,
            places: places
                .map(|(mailbox, uid)| MessagePlace {
                    mailbox: mailbox.as_str().to_owned(),
                    uid,
                })
                .collect(),
            places_left_out: left_out,
            verdict: match message.verdict {
                Some(bytes) => VerdictRecord::from_bytes(&bytes).into(),
                None => Verdict::NotJudged,
            },
        }
    }
}

impl From<LoggedRejection> for RejectionView {
    fn from(row: LoggedRejection) -> Self {
        Self {
            at_unix_ms: row.at_unix_ms,
            reason: row.reason,
            count: row.count,
            what: match row.of {
                Logged::One(details) => RejectionWhat::One {
                    client: details.client,
                    sender: details.sender,
                    recipients: details.recipients,
                    recipients_left_out: details.recipients_left_out,
                    score: details.score.in_hundredths(),
                    signals: views(details.signals),
                    signals_left_out: details.signals_left_out,
                },
                Logged::Unreadable => RejectionWhat::Unreadable,
                Logged::Others => RejectionWhat::Others,
            },
        }
    }
}

/// The body that puts a text on the list of the spam filter, or dates it anew.
/// The answer is its [`SpamTextView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpamTextAddition {
    /// Its fuzzy hash, as a [`Verdict`] has it.
    pub hash: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// A text the spam filter knows again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamTextView {
    /// Its fuzzy hash.
    pub hash: String,
    /// When it was last added (UTC Unix milliseconds).
    pub added_at_unix_ms: i64,
    /// Whether the Users have it there, by what they moved to Junk.
    pub is_by_users: bool,
}

impl From<ListedText> for SpamTextView {
    fn from(text: ListedText) -> Self {
        Self {
            hash: text.hash.to_string(),
            added_at_unix_ms: text.added_at_unix_ms,
            is_by_users: text.by == ListedBy::Users,
        }
    }
}

/// The texts the spam filter knows again, the latest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamTextList {
    /// The texts: [`SPAM_TEXTS_MAX`](tabellarius_types::limits::SPAM_TEXTS_MAX) of the
    /// Operator at most, and
    /// [`SPAM_VOTED_TEXTS_MAX`](tabellarius_types::limits::SPAM_VOTED_TEXTS_MAX) of the
    /// Users.
    pub texts: Vec<SpamTextView>,
}

/// The message `name` names, or the answer that says why it names none.
fn which(name: MessageName) -> Result<WhichMessage, Refused> {
    let refused = |why: String| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why);
    match name {
        MessageName::MessageId(text) => {
            let id = text.trim();
            let bare = id.strip_prefix('<').and_then(|id| id.strip_suffix('>'));
            let id = bare.unwrap_or(id);
            if id.is_empty() {
                return Err(refused("the Message-ID is empty".to_owned()));
            }
            Ok(WhichMessage::Identifier(id.to_owned()))
        }
        MessageName::Place(MessagePlace { mailbox, uid }) => Ok(WhichMessage::Place {
            mailbox: MailboxName::parse(&mailbox)
                .map_err(|error| refused(format!("the name of the Mailbox is refused: {error}")))?,
            uid,
        }),
    }
}

/// Records that `actor` is about to be shown `target`, or gives the answer that
/// shows nothing.
pub(crate) async fn record(
    admin: &Admin,
    actor: Actor,
    action: Action,
    target: Target,
) -> Result<(), Box<Response>> {
    let refused = "the audit log did not record the reading, so nothing is shown";
    record_or(admin, actor, action, target, refused).await
}

/// Records what `actor` is about to do, or gives the answer that says `refused`.
async fn record_or(
    admin: &Admin,
    actor: Actor,
    action: Action,
    target: Target,
    refused: &'static str,
) -> Result<(), Box<Response>> {
    let now = admin.clock.now_unix_ms();
    let origin = Origin::Administrator;
    let recorded =
        tabellarius_audit::record(&admin.store, actor, origin, now, action, target).await;
    recorded.map_err(|NotRecorded(error)| Box::new(store_failure(&error, refused)))
}

/// What is shown of the messages `found`, which are one more than that when there
/// are others.
fn listed(address: AddressView, found: Vec<JudgedMessage>) -> VerdictList {
    VerdictList {
        address,
        are_others: found.len() > VERDICTS_SHOWN_MAX,
        messages: found
            .into_iter()
            .take(VERDICTS_SHOWN_MAX)
            .map(VerdictView::from)
            .collect(),
    }
}

pub(crate) async fn verdicts(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(VerdictQuery { message, reason }): Body<VerdictQuery>,
) -> Result<Response, Refused> {
    let which = which(message)?;
    let actor = acting(peer, &headers, reason)?;
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return Ok(*none),
    };
    let target = Target::Account(account);
    if let Err(hidden) = record(&admin, actor, Action::SpamVerdictRead, target).await {
        return Ok(*hidden);
    }
    Ok(match admin.store.judged_messages(account, which).await {
        Ok(found) if found.is_empty() => problem(
            StatusCode::NOT_FOUND,
            Some("the account has no such message: it was refused, deleted, or never received"),
        ),
        Ok(found) => Json(listed((&address).into(), found)).into_response(),
        Err(error) => store_failure(&error, "the verdicts cannot be read"),
    })
}

pub(crate) async fn forget(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(LearningRemoval {
        only_obvious,
        reason,
    }): Body<LearningRemoval>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return Ok(*none),
    };
    let action = Action::SpamLearningForget { only_obvious };
    let target = Target::Account(account);
    let refused = "the audit log did not record the request, so nothing is forgotten";
    if let Err(kept) = record_or(&admin, actor.clone(), action, target, refused).await {
        return Ok(*kept);
    }
    let what = match only_obvious {
        true => Forget::Obvious,
        false => Forget::Everything,
    };
    Ok(match (admin.forget_learning)(account, what, actor).await {
        Ok(messages) => Json(LearningForgotten {
            address: (&address).into(),
            messages,
        })
        .into_response(),
        Err(LearningError::Store(error)) => {
            store_failure(&error, "not everything is forgotten: ask again")
        }
        Err(error) => {
            tracing::error!("an account did not forget all it was to: {error}");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("not everything is forgotten: ask again"),
            )
        }
    })
}

pub(crate) async fn rejections(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(search): Body<RejectionSearch>,
) -> Result<Response, Refused> {
    let refused = |why: String| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why);
    if let Some(code) = &search.reason
        && RefusalReason::from_code(code).is_none()
    {
        let known: Vec<_> = RefusalReason::all().map(RefusalReason::code).collect();
        let known = known.join(", ");
        let code = code.escape_debug();
        return Err(refused(format!("no reason is `{code}`: they are {known}")));
    }
    let after = search.after.as_deref().map(str::parse).transpose();
    let after = after.map_err(|error| refused(format!("`after` is refused: {error}")))?;
    let actor = acting(peer, &headers, None)?;
    let query = RejectionQuery {
        since_unix_ms: search.since_unix_ms,
        until_unix_ms: search.until_unix_ms,
        sender_domain: search.sender_domain,
        recipient: search.recipient,
        reason: search.reason,
    };
    let page = match tabellarius_spam::rejections(&admin.store, query, after).await {
        Ok(page) => page,
        Err(error) => {
            return Ok(store_failure(&error, "the rejection log cannot be read"));
        }
    };
    // An empty page that others follow says nothing yet, and there may be many.
    // The last one says that nothing was found.
    if after.is_none() || !page.rejections.is_empty() || page.next.is_none() {
        let (action, target) = (Action::SpamRejectionLogRead, Target::SpamRejectionLog);
        if let Err(hidden) = record(&admin, actor, action, target).await {
            return Ok(*hidden);
        }
    }
    let rows = page.rejections.into_iter().map(RejectionView::from);
    Ok(Json(RejectionList {
        rejections: rows.collect(),
        next: page.next.map(|next| next.to_string()),
    })
    .into_response())
}

const TEXTS_NOT_READ: &str = "the list of texts cannot be read";

pub(crate) async fn texts(State(admin): State<Arc<Admin>>) -> Response {
    match listed_texts(&admin.store).await {
        Ok(texts) => Json(SpamTextList {
            texts: texts.into_iter().map(SpamTextView::from).collect(),
        })
        .into_response(),
        Err(error) => store_failure(&error, TEXTS_NOT_READ),
    }
}

/// Has `op` done to the text of `hash`, with its entry in the audit log.
async fn change_text(
    admin: &Admin,
    actor: Actor,
    (op, action): (SpamOp, Action),
    text: ListedText,
) -> Response {
    let mut batch = Batch::new(actor, Origin::Administrator, admin.clock.now_unix_ms());
    batch.push::<SpamFamily>(op);
    let target = Target::SpamText(text.hash.to_string());
    batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
    match admin.store.submit(DatabaseName::Global, batch).await {
        Ok(_) => Json(SpamTextView::from(text)).into_response(),
        Err(error) => store_failure(&error, "the list of texts was not changed"),
    }
}

pub(crate) async fn add_text(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(SpamTextAddition { hash, reason }): Body<SpamTextAddition>,
) -> Result<Response, Refused> {
    let hash = hash
        .trim()
        .parse::<TextHash>()
        .map_err(|error| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;
    let actor = acting(peer, &headers, reason)?;
    let text = ListedText {
        hash,
        added_at_unix_ms: admin.clock.now_unix_ms(),
        by: ListedBy::Operator,
    };
    let op = SpamOp::AddSpamText(AddSpamText::new(hash, text.added_at_unix_ms));
    Ok(change_text(&admin, actor, (op, Action::SpamTextAdd), text).await)
}

pub(crate) async fn remove_text(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    hash: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let Path(hash) = hash?;
    let hash = hash
        .parse::<TextHash>()
        .map_err(|error| Refused::because(StatusCode::NOT_FOUND, error.to_string()))?;
    let actor = acting(peer, &headers, reason)?;
    let texts = match listed_texts(&admin.store).await {
        Ok(texts) => texts,
        Err(error) => return Ok(store_failure(&error, TEXTS_NOT_READ)),
    };
    let Some(text) = texts.into_iter().find(|text| text.hash == hash) else {
        let why = "the text is not on the list".to_owned();
        return Err(Refused::because(StatusCode::NOT_FOUND, why));
    };
    let op = SpamOp::RemoveSpamText(RemoveSpamText { hash });
    Ok(change_text(&admin, actor, (op, Action::SpamTextRemove), text).await)
}

#[cfg(test)]
#[path = "spam_tests.rs"]
mod tests;

//! Sending identities: create, list, show, change, delete one, and its
//! credentials.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_auth::{
    CreateSendingCredentialError, RevokeSendingCredentialError, SendingCredential,
};
use tabellarius_directory::Changed;
use tabellarius_http::problem;
use tabellarius_identity::{
    ChangeError, CredentialError, LimitsAsked, NewIdentity, Refusal, Replacement, SendingIdentity,
    SuppressionError,
};
use tabellarius_types::address::Address;
use tabellarius_types::id::{SendingCredentialId, SendingIdentityId};
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, APP_PASSWORD_LABEL_MAX_CODE_POINTS,
    SENDING_CREDENTIALS_PER_IDENTITY_MAX, SENDING_IDENTITIES_MAX, SENDING_IDENTITY_NAME_MAX_LEN,
    SENDING_IDENTITY_SENDERS_MAX, SENDING_IDENTITY_SOURCES_MAX,
};
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SendingLimits, SourceNetwork,
};

use crate::accounts::{AddressView, ID_MAX_BYTES};
use crate::activation::{SecretText, not_stored, unavailable};
use crate::domains::{Body, NOT_KNOWN, Removal, acting};
use crate::failure::{Refused, store_failure};
use crate::{Admin, LocalPeer};
use crate::{bounce_keys, dkim};

/// The body that creates a Sending identity. The answer is a
/// [`SendingIdentityView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendingIdentityAddition {
    /// Its name, which it signs in with.
    pub name: String,
    /// The name of its type.
    #[serde(rename = "type")]
    pub kind: String,
    /// The addresses and patterns it may send as, at least one.
    pub senders: Vec<String>,
    /// The addresses and networks it signs in from; everywhere without one.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Its limits, those of a new identity where nothing is asked.
    #[serde(default)]
    pub limits: LimitsAsked,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

impl From<&AllowedSender> for AddressView {
    fn from(sender: &AllowedSender) -> Self {
        let unicode = sender.domain().to_unicode();
        Self {
            address: sender.to_string(),
            unicode: unicode.map(|domain| format!("{}@{domain}", sender.local_part())),
        }
    }
}

/// A Sending identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingIdentityView {
    /// Its name.
    pub name: String,
    /// The name of its type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Whether it is suspended.
    pub suspended: bool,
    /// The addresses and patterns it may send as.
    pub senders: Vec<AddressView>,
    /// Where it signs in from; everywhere when there is none.
    pub sources: Vec<String>,
    /// Its limits.
    pub limits: SendingLimits,
    /// When it was created (UTC Unix milliseconds).
    pub created_at_unix_ms: i64,
}

/// A Sending identity in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingIdentitySummary {
    /// Its id, which the log of the sign-ins has.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The name of its type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Whether it is suspended.
    pub suspended: bool,
    /// How many addresses and patterns it may send as.
    pub senders: usize,
    /// How many addresses and networks it signs in from; 0 for everywhere.
    pub sources: usize,
}

/// A change of a Sending identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SendingIdentityChange {
    /// Suspends it: it signs in nowhere.
    Suspend,
    /// Has a suspended one sign in again.
    Resume,
    /// Replaces what is given of it, a list as a whole.
    Replace {
        /// All it may send as.
        #[serde(default)]
        senders: Option<Vec<String>>,
        /// All it signs in from: everywhere when the list is empty.
        #[serde(default)]
        sources: Option<Vec<String>>,
        /// The limits that change.
        #[serde(default)]
        limits: LimitsAsked,
    },
}

/// The body that changes a Sending identity. The answer is a
/// [`SendingIdentityChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendingIdentityChangeRequest {
    /// The change.
    pub change: SendingIdentityChange,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What came of a change of a Sending identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingIdentityChanged {
    /// Its name.
    pub name: String,
    /// False when everything was as asked already.
    pub changed: bool,
    /// Its limits after the change, when they or a list were to change.
    pub limits: Option<SendingLimits>,
}

/// A Sending identity that was deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingIdentityDeleted {
    /// The name it had.
    pub name: String,
}

/// The body that creates a credential of a Sending identity. The answer is a
/// [`SendingCredentialCreated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendingCredentialAddition {
    /// What tells it from the others.
    pub label: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// A credential that was just created. No other answer ever holds its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingCredentialCreated {
    /// The name of the identity, which is the login.
    pub identity: String,
    /// Its id, never given to another.
    pub id: String,
    /// Its label, as it is stored.
    pub label: String,
    /// The secret, for the application.
    pub secret: SecretText,
}

/// The credentials of a Sending identity, in the order they were created in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingCredentialList {
    /// The name of the identity.
    pub identity: String,
    /// The credentials.
    pub credentials: Vec<SendingCredentialView>,
}

/// A credential as a list shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingCredentialView {
    /// Its id, never given to another.
    pub id: String,
    /// Its label.
    pub label: String,
    /// When it was created (UTC Unix milliseconds).
    pub created_at_unix_ms: i64,
    /// The last sign-in with it on record (UTC Unix milliseconds).
    pub last_use_unix_ms: Option<i64>,
}

/// A credential that was revoked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingCredentialRevoked {
    /// The name of the identity.
    pub identity: String,
    /// Its id.
    pub id: String,
}

/// The most bytes a number, the name of a type or a source takes, each with
/// its quotes.
const SHORT_MAX_BYTES: usize = 48;

const SUMMARY_MAX_BYTES: usize =
    r#"{"id":"","name":"","type":,"suspended":false,"senders":,"sources":},"#.len()
        + ID_MAX_BYTES
        + SENDING_IDENTITY_NAME_MAX_LEN
        + 3 * SHORT_MAX_BYTES;

/// A character of the Unicode form takes four bytes at most, and stands for
/// one at least of the other.
const VIEW_MAX_BYTES: usize = r#"{"name":"","type":,"suspended":false,"senders":[],"sources":[],"limits":{"per_minute":,"per_hour":,"per_day":,"per_message":,"queue_expiry_seconds":},"created_at_unix_ms":}"#.len()
    + SENDING_IDENTITY_NAME_MAX_LEN
    + 7 * SHORT_MAX_BYTES
    + SENDING_IDENTITY_SENDERS_MAX * (r#"{"address":"","unicode":""},"#.len() + 5 * Address::MAX_LEN)
    + SENDING_IDENTITY_SOURCES_MAX * (SHORT_MAX_BYTES + 3);

/// A character of a label takes four bytes at most, escaped or not, since none
/// is a control character.
const CREDENTIALS_MAX_BYTES: usize = r#"{"identity":"","credentials":[]}"#.len()
    + SENDING_IDENTITY_NAME_MAX_LEN
    + SENDING_CREDENTIALS_PER_IDENTITY_MAX
        * (r#"{"id":"","label":"","created_at_unix_ms":,"last_use_unix_ms":},"#.len()
            + ID_MAX_BYTES
            + 4 * APP_PASSWORD_LABEL_MAX_CODE_POINTS
            + 2 * SHORT_MAX_BYTES);

const _: () = assert!(
    2 + SENDING_IDENTITIES_MAX * SUMMARY_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        && VIEW_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        && CREDENTIALS_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "an answer about Sending identities may be larger than what a command reads"
);

impl From<&SendingIdentity> for SendingIdentityView {
    fn from(identity: &SendingIdentity) -> Self {
        let attributes = &identity.attributes;
        Self {
            name: identity.name.to_string(),
            kind: identity.kind.to_string(),
            suspended: identity.is_suspended,
            senders: attributes.senders.iter().map(AddressView::from).collect(),
            sources: attributes
                .sources
                .iter()
                .map(SourceNetwork::to_string)
                .collect(),
            limits: attributes.limits,
            created_at_unix_ms: identity.created_at_unix_ms,
        }
    }
}

impl SendingIdentitySummary {
    fn of(id: SendingIdentityId, identity: &SendingIdentity) -> Self {
        Self {
            id: id.to_string(),
            name: identity.name.to_string(),
            kind: identity.kind.to_string(),
            suspended: identity.is_suspended,
            senders: identity.attributes.senders.len(),
            sources: identity.attributes.sources.len(),
        }
    }
}

impl From<SendingCredential> for SendingCredentialView {
    fn from(credential: SendingCredential) -> Self {
        Self {
            id: credential.id.to_string(),
            label: credential.label,
            created_at_unix_ms: credential.created_at_unix_ms,
            last_use_unix_ms: credential.last_use_unix_ms,
        }
    }
}

/// What `read` says of a text, or the answer that says why it is refused.
fn typed<T, E: Display>(read: Result<T, E>) -> Result<T, Refused> {
    read.map_err(|rule| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, rule.to_string()))
}

fn listed<T: Ord, E: Display>(
    what: &str,
    texts: &[String],
    read: impl Fn(&str) -> Result<T, E>,
) -> Result<BTreeSet<T>, Refused> {
    let read = |text: &String| {
        let refused = |rule| format!("the {what} `{}` is refused: {rule}", text.escape_debug());
        typed(read(text).map_err(refused))
    };
    texts.iter().map(read).collect()
}

fn senders(texts: &[String]) -> Result<BTreeSet<AllowedSender>, Refused> {
    listed("sender", texts, AllowedSender::parse_typed)
}

fn sources(texts: &[String]) -> Result<BTreeSet<SourceNetwork>, Refused> {
    listed("source", texts, SourceNetwork::parse_typed)
}

/// The Sending identity a path names.
pub(crate) struct PathIdentity(pub(crate) SendingIdentityName);

impl<S: Send + Sync> FromRequestParts<S> for PathIdentity {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path(name) = Path::<String>::from_request_parts(parts, state).await?;
        typed(SendingIdentityName::parse_typed(&name)).map(Self)
    }
}

/// The credential a path names below its identity.
pub(crate) struct PathCredential(SendingIdentityName, SendingCredentialId);

impl<S: Send + Sync> FromRequestParts<S> for PathCredential {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path((name, id)) = Path::<(String, String)>::from_request_parts(parts, state).await?;
        let name = typed(SendingIdentityName::parse_typed(&name))?;
        let refused = |error| format!("the id of the credential is refused: {error}");
        Ok(Self(name, typed(id.parse().map_err(refused))?))
    }
}

/// The answer to a change that failed: `what` says which part of it did not
/// happen, when it is known.
pub(crate) fn failed(error: &ChangeError, what: &str) -> Response {
    match error {
        ChangeError::Refused(reason) => {
            let status = match reason {
                Refusal::Dkim(reason) => dkim::status_of(reason),
                Refusal::BounceKey(reason) => bounce_keys::status_of(reason),
                Refusal::NoneSuch { .. } => StatusCode::NOT_FOUND,
                Refusal::NameTaken { .. } | Refusal::TooMany => StatusCode::CONFLICT,
                Refusal::NoSender
                | Refusal::TooManySenders
                | Refusal::TooManySources
                | Refusal::Limits(_)
                | Refusal::DomainTooLong { .. }
                | Refusal::NotHosted { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            };
            problem(status, Some(&reason.to_string()))
        }
        ChangeError::Store(error) => store_failure(error, what),
        ChangeError::Unknown(error) => store_failure(error, NOT_KNOWN),
        ChangeError::Row(_) | ChangeError::Crypto(_) => {
            tracing::error!("{what}: {error}");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(&format!("{what}: {error}")),
            )
        }
        ChangeError::Suppression(error) => list_unreadable(error),
        ChangeError::Intent(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(&format!("{what}: {error}")),
        ),
        ChangeError::Died => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("the change failed; whether it took effect is unknown"),
        ),
    }
}

/// The answer when a Suppression list cannot be read.
pub(crate) fn list_unreadable(error: &SuppressionError) -> Response {
    let what = "the Suppression list cannot be read";
    match error {
        SuppressionError::Store(error) => store_failure(error, what),
        SuppressionError::Row { .. } => {
            problem(StatusCode::INTERNAL_SERVER_ERROR, Some(&error.to_string()))
        }
    }
}

const NOT_CHANGED: &str = "the Sending identities were not changed";

pub(crate) async fn list(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    let snapshot = admin.identities.snapshot();
    let all: Vec<_> = snapshot
        .iter()
        .map(|(id, identity)| SendingIdentitySummary::of(id, identity))
        .collect();
    Json(all).into_response()
}

pub(crate) async fn show(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
) -> Response {
    let snapshot = admin.identities.snapshot();
    match snapshot.named(&name) {
        Some((_, identity)) => Json(SendingIdentityView::from(&**identity)).into_response(),
        None => failed(&Refusal::NoneSuch { name }.into(), NOT_CHANGED),
    }
}

pub(crate) async fn create(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(asked): Body<SendingIdentityAddition>,
) -> Result<Response, Refused> {
    let new = NewIdentity {
        name: typed(SendingIdentityName::parse_typed(&asked.name))?,
        kind: typed(SendingIdentityType::parse_typed(&asked.kind))?,
        senders: senders(&asked.senders)?,
        sources: sources(&asked.sources)?,
        limits: asked.limits,
    };
    let actor = acting(peer, &headers, asked.reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let created = admin
        .identities
        .create(&admin.store, actor, at_unix_ms, new)
        .await;
    Ok(match created {
        Ok(identity) => Json(SendingIdentityView::from(&*identity)).into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn change(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
    headers: HeaderMap,
    Body(SendingIdentityChangeRequest { change, reason }): Body<SendingIdentityChangeRequest>,
) -> Result<Response, Refused> {
    let replacement = match &change {
        SendingIdentityChange::Replace {
            senders: to_send_as,
            sources: signs_in_from,
            limits,
        } => Some(Replacement {
            senders: to_send_as.as_deref().map(senders).transpose()?,
            sources: signs_in_from.as_deref().map(sources).transpose()?,
            limits: *limits,
        }),
        SendingIdentityChange::Suspend | SendingIdentityChange::Resume => None,
    };
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let (identities, store) = (&admin.identities, &admin.store);
    let named = name.clone();
    let changed = match replacement {
        Some(replacement) => identities
            .change(store, actor, at_unix_ms, named, replacement)
            .await
            .map(|(identity, changed)| (changed, Some(identity.attributes.limits))),
        None if change == SendingIdentityChange::Suspend => identities
            .suspend(store, actor, at_unix_ms, named)
            .await
            .map(|changed| (changed, None)),
        None => identities
            .resume(store, actor, at_unix_ms, named)
            .await
            .map(|changed| (changed, None)),
    };
    Ok(match changed {
        Ok((changed, limits)) => Json(SendingIdentityChanged {
            name: name.to_string(),
            changed: changed == Changed::Made,
            limits,
        })
        .into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn delete(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let deleted = admin
        .identities
        .delete(&admin.store, actor, at_unix_ms, name.clone())
        .await;
    Ok(match deleted {
        Ok(()) => Json(SendingIdentityDeleted {
            name: name.to_string(),
        })
        .into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn create_credential(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
    headers: HeaderMap,
    Body(SendingCredentialAddition { label, reason }): Body<SendingCredentialAddition>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let created = admin
        .identities
        .create_credential(&admin.auth, &admin.store, actor, name.clone(), label)
        .await;
    const NOT_GIVEN: &str = "no credential was given";
    Ok(match created {
        Ok(new) => not_stored(SendingCredentialCreated {
            identity: name.to_string(),
            id: new.id.to_string(),
            secret: std::mem::take(&mut *new.secret()).into(),
            label: new.label,
        }),
        Err(CredentialError::Identity(error)) => failed(&error, NOT_GIVEN),
        Err(CredentialError::Auth(error)) => match error {
            CreateSendingCredentialError::Label(rule) => {
                problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&rule.to_string()))
            }
            CreateSendingCredentialError::TooMany => {
                problem(StatusCode::CONFLICT, Some(&error.to_string()))
            }
            CreateSendingCredentialError::Unavailable(error) => unavailable(&error, NOT_GIVEN),
        },
    })
}

pub(crate) async fn credentials(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
) -> Response {
    let found = admin
        .identities
        .credentials(&admin.auth, &admin.store, &name)
        .await;
    match found {
        Ok(credentials) => Json(SendingCredentialList {
            identity: name.to_string(),
            credentials: credentials
                .into_iter()
                .map(SendingCredentialView::from)
                .collect(),
        })
        .into_response(),
        Err(error) => failed(&error, "the credentials cannot be read"),
    }
}

pub(crate) async fn revoke_credential(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathCredential(name, id): PathCredential,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let revoked = admin
        .identities
        .revoke_credential(&admin.auth, &admin.store, actor, name.clone(), id)
        .await;
    const NOT_REVOKED: &str = "it is not known whether the credential was revoked";
    Ok(match revoked {
        Ok(()) => Json(SendingCredentialRevoked {
            identity: name.to_string(),
            id: id.to_string(),
        })
        .into_response(),
        Err(CredentialError::Identity(error)) => failed(&error, NOT_REVOKED),
        Err(CredentialError::Auth(error)) => match error {
            RevokeSendingCredentialError::NoneSuch => {
                problem(StatusCode::NOT_FOUND, Some(&error.to_string()))
            }
            RevokeSendingCredentialError::Unavailable(error) => unavailable(&error, NOT_REVOKED),
        },
    })
}

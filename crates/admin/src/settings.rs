use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_config::{Outcome, SetError, SettingState, Source};
use tabellarius_http::problem;

use crate::failure::store_failure;
use crate::principal::actor;
use crate::{Admin, LocalPeer};

/// A setting as `tabellarius admin config list` shows it, its values in
/// text form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingView {
    /// Its key.
    pub key: String,
    /// Why it exists.
    pub reason: String,
    /// The name of its type.
    pub kind: String,
    /// The value in use.
    pub value: String,
    /// The value when none is set.
    pub default: String,
    /// The values allowed, in words.
    pub bounds: String,
    /// Where the value in use comes from.
    pub source: SettingSource,
    /// Why the value stored at the start was refused, when it was and the
    /// default is in use for it.
    pub refused: Option<String>,
    /// The value in use from the next start on, when it is another.
    pub at_next_start: Option<String>,
    /// Whether a new value waits for the next start.
    pub needs_restart: bool,
    /// Whether a change can weaken the security of the server.
    pub weakens_security: bool,
    /// Whether signed-out pages may show the value.
    pub public: bool,
    /// Whether the value is about a person, so no audit entry holds it.
    pub personal: bool,
}

/// Where the value in use of a [`SettingView`] comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    /// Nobody had set one: it is the default.
    Default,
    /// Somebody set it, be it to the default.
    Stored,
    /// Somebody had set one this build refuses: it is the default.
    DefaultForRefused,
}

/// The body of a change of a setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingChange {
    /// The new value, in text form.
    pub value: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The answer to a [`SettingChange`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SettingChanged {
    /// The value was stored already.
    Unchanged {
        /// It.
        value: String,
        /// Whether it is in use from the next start on, not yet.
        at_next_start: bool,
    },
    /// The value is stored.
    Changed {
        /// The value before: the default when none was stored or the one
        /// stored was refused.
        old: String,
        /// The new value.
        new: String,
        /// Whether it is in use from the next start on, not yet.
        at_next_start: bool,
    },
}

impl From<SettingState> for SettingView {
    fn from(state: SettingState) -> Self {
        let (source, refused) = match state.source {
            Source::Default => (SettingSource::Default, None),
            Source::Stored => (SettingSource::Stored, None),
            Source::DefaultForRefused(refusal) => {
                (SettingSource::DefaultForRefused, Some(refusal.to_string()))
            }
        };
        Self {
            key: state.key.to_owned(),
            reason: state.reason.to_owned(),
            kind: state.kind.to_string(),
            value: state.value.to_string(),
            default: state.default.to_string(),
            bounds: state.bounds,
            source,
            refused,
            at_next_start: state.at_next_start.map(|value| value.to_string()),
            needs_restart: state.needs_restart,
            weakens_security: state.weakens_security,
            public: state.public,
            personal: state.personal,
        }
    }
}

pub(crate) async fn list(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    let settings: Vec<SettingView> = admin
        .settings
        .list()
        .into_iter()
        .map(SettingView::from)
        .collect();
    Json(settings).into_response()
}

pub(crate) async fn change(
    LocalPeer(principal): LocalPeer,
    State(admin): State<Arc<Admin>>,
    key: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<SettingChange>, JsonRejection>,
) -> Response {
    let key = match key {
        Ok(Path(key)) => key,
        Err(rejection) => return problem(rejection.status(), Some(&rejection.body_text())),
    };
    let SettingChange { value, reason } = match body {
        Ok(Json(change)) => change,
        Err(rejection) => return problem(rejection.status(), Some(&rejection.body_text())),
    };
    let actor = match actor(principal, &headers, reason) {
        Ok(actor) => actor,
        Err(detail) => return problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&detail)),
    };
    let at_unix_ms = admin.clock.now_unix_ms();
    let refusal = {
        let (admin, key, value) = (Arc::clone(&admin), key.clone(), value.clone());
        move || (admin.setting_refusal)(&key, &value)
    };
    match admin
        .settings
        .set_unless(&admin.store, actor, at_unix_ms, &key, &value, refusal)
        .await
    {
        Ok(Outcome::Unchanged {
            value,
            at_next_start,
        }) => Json(SettingChanged::Unchanged {
            value: value.to_string(),
            at_next_start,
        })
        .into_response(),
        Ok(Outcome::Changed {
            old,
            new,
            at_next_start,
        }) => Json(SettingChanged::Changed {
            old: old.to_string(),
            new: new.to_string(),
            at_next_start,
        })
        .into_response(),
        Err(error) => not_changed(&error, "the setting was not changed"),
    }
}

/// The answer to a change that failed with `error`: `what` says which part
/// of it did not happen, when the store failed.
pub(crate) fn not_changed(error: &SetError, what: &str) -> Response {
    match error {
        SetError::UnknownKey { .. } => problem(StatusCode::NOT_FOUND, Some(&error.to_string())),
        SetError::Refused { .. } | SetError::Against { .. } | SetError::SecretRefused { .. } => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&error.to_string()))
        }
        SetError::Store(error) => store_failure(error, what),
        SetError::Died => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("the change failed; whether it took effect is unknown"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use tabellarius_config::{Kind, Refusal, Value};
    use tabellarius_store::StoreError;

    use super::*;

    #[tokio::test]
    async fn each_failure_of_a_change_has_its_answer() {
        let refusal = Refusal::NotOfKind {
            text: Some("soon".to_owned()),
            kind: Kind::Duration,
        };
        let key = "a.key";
        for (error, status, named) in [
            (
                SetError::UnknownKey {
                    key: "nope".to_owned(),
                },
                StatusCode::NOT_FOUND,
                "nope",
            ),
            (
                SetError::Refused { key, refusal },
                StatusCode::UNPROCESSABLE_ENTITY,
                "soon",
            ),
            (
                SetError::Against {
                    key,
                    value: Value::Integer(7),
                    reason: "it is taken".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "a.key cannot be 7: it is taken",
            ),
            (
                SetError::Store(StoreError::Closed),
                StatusCode::SERVICE_UNAVAILABLE,
                "stopping",
            ),
            (
                SetError::Store(StoreError::BlockingJobPanicked),
                StatusCode::INTERNAL_SERVER_ERROR,
                "was not changed",
            ),
            // It may have been committed: the answer must not deny it.
            (SetError::Died, StatusCode::INTERNAL_SERVER_ERROR, "unknown"),
        ] {
            let response = not_changed(&error, "the setting was not changed");
            assert_eq!(response.status(), status, "{error}");
            let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
            let body = String::from_utf8(body.to_vec()).expect("text");
            assert!(body.contains(named), "{named}: {body}");
        }
    }
}

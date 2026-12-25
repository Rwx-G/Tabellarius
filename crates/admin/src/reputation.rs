//! The keys of the providers of reputation services: set and removed here,
//! shown nowhere.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_config::{Secret, SetError};
use tabellarius_types::egress::reputation::{Provider, Standing};

use crate::activation::SecretText;
use crate::domains::{Body, Removal, acting};
use crate::failure::Refused;
use crate::settings::not_changed;
use crate::{Admin, LocalPeer};

/// The body that sets the key of a provider. The answer is a
/// [`ReputationKeyChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationKeyChange {
    /// The key.
    pub key: SecretText,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What became of the key of a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOutcome {
    /// It is set, and there was none.
    Set,
    /// It is set in the place of another.
    Replaced,
    /// It is removed.
    Removed,
    /// There was none to remove.
    NoneToRemove,
}

/// The answer to a change of the key of a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationKeyChanged {
    /// The provider.
    pub provider: String,
    /// What became of its key.
    pub outcome: KeyOutcome,
    /// The services of the provider, as they stand after the change.
    pub services: Vec<ServiceStanding>,
}

/// A reputation service and whether it is to be asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStanding {
    /// Its name.
    pub name: String,
    /// The setting that switches it.
    pub setting: String,
    /// Whether it is to be asked.
    pub standing: StandingView,
}

/// A [`Standing`] as the API writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandingView {
    /// It is to be asked.
    On,
    /// It is not.
    Off,
    /// It is switched on, and cannot be asked without a key.
    WithoutKey,
}

impl From<Standing> for StandingView {
    fn from(standing: Standing) -> Self {
        match standing {
            Standing::On => Self::On,
            Standing::Off => Self::Off,
            Standing::WithoutKey => Self::WithoutKey,
        }
    }
}

pub(crate) async fn set_key(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    provider: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ReputationKeyChange>, JsonRejection>,
) -> Result<Response, Refused> {
    let provider = provider_named(provider)?;
    // The reason of the rejection may quote the body, and with it the key.
    let Json(ReputationKeyChange { key, reason }) = body.map_err(|rejection| {
        let detail = "the body is not the key of a provider".to_owned();
        Refused::because(rejection.status(), detail)
    })?;
    let actor = acting(peer, &headers, reason)?;
    let (at_unix_ms, key) = (admin.clock.now_unix_ms(), Secret::new(key.into()));
    let set = admin
        .settings
        .set_secret(&admin.store, actor, at_unix_ms, provider.secret(), key)
        .await;
    Ok(answer(&admin, provider, set, |replaced| match replaced {
        true => KeyOutcome::Replaced,
        false => KeyOutcome::Set,
    }))
}

pub(crate) async fn remove_key(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    provider: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let provider = provider_named(provider)?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let removed = admin
        .settings
        .remove_secret(&admin.store, actor, at_unix_ms, provider.secret())
        .await;
    Ok(answer(&admin, provider, removed, |was_set| match was_set {
        true => KeyOutcome::Removed,
        false => KeyOutcome::NoneToRemove,
    }))
}

fn provider_named(name: Result<Path<String>, PathRejection>) -> Result<Provider, Refused> {
    let Path(name) = name?;
    name.parse().map_err(|_| {
        let known = Provider::ALL.map(Provider::as_str).join(", ");
        let detail = format!("not a provider that gives keys: there are {known}");
        Refused::because(StatusCode::NOT_FOUND, detail)
    })
}

fn answer(
    admin: &Admin,
    provider: Provider,
    changed: Result<bool, SetError>,
    outcome: impl FnOnce(bool) -> KeyOutcome,
) -> Response {
    let there_was_one = match changed {
        Ok(there_was_one) => there_was_one,
        Err(error) => return not_changed(&error, "the key was not changed"),
    };
    let services = (admin.reputation_services)(provider);
    Json(ReputationKeyChanged {
        provider: provider.to_string(),
        outcome: outcome(there_was_one),
        services: services
            .into_iter()
            .map(|(service, standing)| ServiceStanding {
                name: service.name().to_owned(),
                setting: service.setting.to_owned(),
                standing: standing.into(),
            })
            .collect(),
    })
    .into_response()
}

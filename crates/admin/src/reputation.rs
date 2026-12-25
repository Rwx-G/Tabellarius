//! The reputation services as they stand, their tests, and the keys of their
//! providers: set and removed here, shown nowhere.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_config::{Secret, SetError};
use tabellarius_spam::reputation::{KindState, ServiceState};
use tabellarius_types::egress::reputation::{Allowed, Provider, Service, Standing, Switch};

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

/// The body that has reputation services tested now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationTest {
    /// The name of the service. Without one, every service that is on.
    #[serde(default)]
    pub service: Option<String>,
}

/// A reputation service as it stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceView {
    /// Its name.
    pub name: String,
    /// The setting that switches it.
    pub setting: String,
    /// Whether it is to be asked.
    pub standing: StandingView,
    /// Why it is off, when it is.
    pub off_because: Option<String>,
    /// What it learns, from each question.
    pub discloses: String,
    /// Its terms, in one or two sentences.
    pub terms: String,
    /// Where they are.
    pub terms_url: String,
    /// When they were read, as `YYYY-MM-DD`.
    pub terms_read_on: String,
    /// What it is asked about.
    pub kinds: Vec<KindView>,
    /// When its last test ended, UTC Unix milliseconds.
    pub tested_at_unix_ms: Option<i64>,
}

/// Where a reputation service stands about one kind of thing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindView {
    /// The kind of thing.
    pub asked: String,
    /// Whether the service is in use about it.
    #[serde(flatten)]
    pub state: UseView,
}

/// Whether a service is in use, as the API writes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UseView {
    /// No test ended yet, or the service is not on.
    NotTested,
    /// It is in use.
    InUse,
    /// It is not, for its last test failed.
    TestFailed {
        /// What the test found.
        reason: String,
    },
}

impl From<ServiceState> for ServiceView {
    fn from(state: ServiceState) -> Self {
        let service = state.service;
        let kinds = state.kinds.into_iter().map(|(asked, kind)| KindView {
            asked: asked.to_string(),
            state: match kind {
                KindState::NotTested => UseView::NotTested,
                KindState::InUse => UseView::InUse,
                KindState::Failed(reason) => UseView::TestFailed { reason },
            },
        });
        let off_because = (state.standing == Standing::Off).then_some(match state.switch {
            Switch::Off => "it is switched off",
            Switch::Auto | Switch::On => match state.allowed {
                Allowed::WithKey => "its terms ask for a key",
                Allowed::PaidKey => "its terms ask for a paid key, so it waits for its switch",
                Allowed::No | Allowed::Free => "its terms do not allow it for the Install type",
            },
        });
        Self {
            name: service.name().to_owned(),
            setting: service.setting.to_owned(),
            standing: state.standing.into(),
            off_because: off_because.map(str::to_owned),
            discloses: service.egress.discloses.to_owned(),
            terms: service.terms.to_owned(),
            terms_url: service.terms_url.to_owned(),
            terms_read_on: service.read_on.to_owned(),
            kinds: kinds.collect(),
            tested_at_unix_ms: state.tested_at_unix_ms,
        }
    }
}

fn views(states: Vec<ServiceState>) -> Json<Vec<ServiceView>> {
    Json(states.into_iter().map(ServiceView::from).collect())
}

pub(crate) async fn services(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
) -> Json<Vec<ServiceView>> {
    views(admin.reputation.services())
}

pub(crate) async fn test(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    Body(ReputationTest { service }): Body<ReputationTest>,
) -> Result<Json<Vec<ServiceView>>, Refused> {
    let tested = admin.reputation.test(service.as_deref()).await;
    tested.map(views).ok_or_else(|| {
        let known: Vec<&str> = Service::CATALOG.iter().map(Service::name).collect();
        let detail = format!("not a reputation service: there are {}", known.join(", "));
        Refused::because(StatusCode::NOT_FOUND, detail)
    })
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

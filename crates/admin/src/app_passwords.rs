//! App passwords of an account: create one, list them, revoke one.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_auth::{AppPassword, CreateAppPasswordError, Protocol, RevokeAppPasswordError};
use tabellarius_directory::Refusal;
use tabellarius_http::problem;
use tabellarius_types::actor::Origin;
use tabellarius_types::address::Address;
use tabellarius_types::id::{AccountId, AppPasswordId};
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, APP_PASSWORD_LABEL_MAX_CODE_POINTS, APP_PASSWORDS_PER_ACCOUNT_MAX,
};

use crate::accounts::{ADDRESS_VIEW_MAX_BYTES, AddressView, ID_MAX_BYTES, PathAccount, typed};
use crate::activation::{SecretText, not_stored, unavailable};
use crate::domains::{Body, Removal, acting, refusal};
use crate::failure::{Refused, store_failure};
use crate::{Admin, LocalPeer};

/// The body that creates an App password. The answer is an
/// [`AppPasswordCreated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppPasswordAddition {
    /// What tells it from the others for the holder of the account.
    pub label: String,
    /// The names of the protocols it opens, at least one.
    pub scopes: Vec<String>,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// An App password that was just created. No other answer ever holds its
/// secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordCreated {
    /// The primary address of the account.
    pub address: AddressView,
    /// Its id, never given to another.
    pub id: String,
    /// Its label, as it is stored.
    pub label: String,
    /// The names of the protocols it opens.
    pub scopes: Vec<String>,
    /// The secret, for the device.
    pub secret: SecretText,
}

/// The App passwords of an account, in the order they were created in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordList {
    /// The primary address of the account.
    pub address: AddressView,
    /// The App passwords.
    pub app_passwords: Vec<AppPasswordView>,
}

/// An App password as a list shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordView {
    /// Its id, never given to another.
    pub id: String,
    /// Its label.
    pub label: String,
    /// The names of the protocols it opens.
    pub scopes: Vec<String>,
    /// When it was created (UTC Unix milliseconds).
    pub created_at_unix_ms: i64,
    /// Its last use, which is recorded once in a while; none when it was
    /// never used.
    pub last_use: Option<AppPasswordUse>,
}

/// The last use of an App password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordUse {
    /// When (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// The name of the protocol it signed in through.
    pub protocol: String,
}

/// An App password that was revoked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordRevoked {
    /// The primary address of the account.
    pub address: AddressView,
    /// Its id.
    pub id: String,
}

/// The most bytes of the name of a protocol.
const PROTOCOL_NAME_MAX_BYTES: usize = 32;

const _: () = {
    let mut at = 0;
    while at < Protocol::ALL.len() {
        assert!(Protocol::ALL[at].name().len() <= PROTOCOL_NAME_MAX_BYTES);
        at += 1;
    }
};

/// The most bytes of an [`AppPasswordView`] in JSON: a character of a label
/// takes four bytes at most, escaped or not, since none is a control
/// character.
const APP_PASSWORD_VIEW_MAX_BYTES: usize =
    r#"{"id":"","label":"","scopes":[],"created_at_unix_ms":,"last_use":{"at_unix_ms":,"protocol":""}}"#
        .len()
        + 2 * 20
        + ID_MAX_BYTES
        + 4 * APP_PASSWORD_LABEL_MAX_CODE_POINTS
        + (Protocol::ALL.len() + 1) * (PROTOCOL_NAME_MAX_BYTES + r#""","#.len());

const _: () = assert!(
    r#"{"address":,"app_passwords":[]}"#.len()
        + ADDRESS_VIEW_MAX_BYTES
        + APP_PASSWORDS_PER_ACCOUNT_MAX * (APP_PASSWORD_VIEW_MAX_BYTES + 1)
        <= ADMIN_REPLY_MAX_BYTES,
    "the App passwords of an account may be larger than what a command reads"
);

fn names(scopes: tabellarius_auth::Scopes) -> Vec<String> {
    let names = scopes.protocols().map(Protocol::name);
    names.map(str::to_owned).collect()
}

impl From<AppPassword> for AppPasswordView {
    fn from(app_password: AppPassword) -> Self {
        Self {
            id: app_password.id.to_string(),
            label: app_password.label,
            scopes: names(app_password.scopes),
            created_at_unix_ms: app_password.created_at_unix_ms,
            last_use: app_password.last_use.map(|last| AppPasswordUse {
                at_unix_ms: last.at_unix_ms,
                protocol: last.protocol,
            }),
        }
    }
}

/// The scopes `names` spells, or the answer that says why they are none.
fn scopes(names: &[String]) -> Result<tabellarius_auth::Scopes, Refused> {
    let refused = |what: &str| {
        let known = Protocol::ALL.map(Protocol::name).join(", ");
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{what}: an App password opens one or more of {known}"),
        )
    };
    let protocols = names
        .iter()
        .map(|name| {
            Protocol::from_name(name)
                .ok_or_else(|| refused(&format!("there is no scope `{}`", name.escape_debug())))
        })
        .collect::<Result<Vec<_>, _>>()?;
    tabellarius_auth::Scopes::new(protocols).ok_or_else(|| refused("no scope is given"))
}

/// The App password a path names below its account.
pub(crate) struct PathAppPassword(Address, AppPasswordId);

impl<S: Send + Sync> FromRequestParts<S> for PathAppPassword {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path((address, id)) =
            Path::<(String, String)>::from_request_parts(parts, state).await?;
        let address = typed("address", &address)?;
        let id = id.parse().map_err(|error| {
            Refused::because(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("the id of the App password is refused: {error}"),
            )
        })?;
        Ok(Self(address, id))
    }
}

/// The account at `address`, or the answer that says there is none.
pub(crate) fn account_at(admin: &Admin, address: &Address) -> Result<AccountId, Box<Response>> {
    let found = admin
        .directory
        .snapshot()
        .account_at(address)
        .map(|(id, _)| id);
    found.ok_or_else(|| {
        let address = address.clone();
        Box::new(refusal(&Refusal::NoSuchAccount { address }))
    })
}

pub(crate) async fn create(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(AppPasswordAddition {
        label,
        scopes: asked,
        reason,
    }): Body<AppPasswordAddition>,
) -> Result<Response, Refused> {
    let scopes = scopes(&asked)?;
    let actor = acting(peer, &headers, reason)?;
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return Ok(*none),
    };
    let created = admin
        .auth
        .create_app_password(
            &admin.store,
            account,
            &label,
            scopes,
            actor,
            Origin::Administrator,
        )
        .await;
    Ok(match created {
        Ok(new) => not_stored(AppPasswordCreated {
            address: (&address).into(),
            id: new.id.to_string(),
            scopes: names(scopes),
            secret: std::mem::take(&mut *new.secret()).into(),
            label: new.label,
        }),
        Err(CreateAppPasswordError::NoAccount) => refusal(&Refusal::NoSuchAccount { address }),
        Err(error @ CreateAppPasswordError::Label(_)) => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&error.to_string()))
        }
        Err(
            error @ (CreateAppPasswordError::Closed
            | CreateAppPasswordError::NotForAdministrators
            | CreateAppPasswordError::TooMany),
        ) => problem(StatusCode::CONFLICT, Some(&error.to_string())),
        Err(CreateAppPasswordError::Unavailable(error)) => {
            unavailable(&error, "no App password was given")
        }
    })
}

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
) -> Response {
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return *none,
    };
    match admin.auth.app_passwords(&admin.store, account).await {
        Ok(listed) => Json(AppPasswordList {
            address: (&address).into(),
            app_passwords: listed.into_iter().map(AppPasswordView::from).collect(),
        })
        .into_response(),
        Err(error) => store_failure(&error, "the App passwords cannot be read"),
    }
}

pub(crate) async fn revoke(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAppPassword(address, id): PathAppPassword,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return Ok(*none),
    };
    let revoked = admin
        .auth
        .revoke_app_password(&admin.store, account, id, actor, Origin::Administrator)
        .await;
    Ok(match revoked {
        Ok(()) => Json(AppPasswordRevoked {
            address: (&address).into(),
            id: id.to_string(),
        })
        .into_response(),
        Err(error @ RevokeAppPasswordError::NoneSuch) => {
            problem(StatusCode::NOT_FOUND, Some(&error.to_string()))
        }
        Err(RevokeAppPasswordError::Unavailable(error)) => unavailable(
            &error,
            "it is not known whether the App password was revoked",
        ),
    })
}

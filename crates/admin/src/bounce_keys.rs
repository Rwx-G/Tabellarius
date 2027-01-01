//! The keys of the bounce tokens: show, rotate.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_identity::{BounceKeyRefusal, BounceKeyShown};

use crate::domains::{Body, acting};
use crate::failure::Refused;
use crate::sending_identities::failed;
use crate::{Admin, LocalPeer};

/// A key of the bounce tokens. Nothing shows the key itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BounceKeyView {
    /// Its version, which each token names.
    pub version: u16,
    /// When it was made (UTC Unix milliseconds).
    pub created_at_unix_ms: i64,
    /// Until when bounces are taken for it (UTC Unix milliseconds); none while it
    /// signs.
    pub taken_until_unix_ms: Option<i64>,
}

/// The keys of the bounce tokens, by version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BounceKeyList {
    /// The keys.
    pub keys: Vec<BounceKeyView>,
}

/// The body that makes another key sign.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BounceKeyRotation {
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

impl From<&BounceKeyShown> for BounceKeyView {
    fn from(key: &BounceKeyShown) -> Self {
        Self {
            version: key.version,
            created_at_unix_ms: key.created_at_unix_ms,
            taken_until_unix_ms: key.taken_until_unix_ms,
        }
    }
}

/// The status a refusal is answered with.
pub(crate) fn status_of(refusal: &BounceKeyRefusal) -> StatusCode {
    match refusal {
        BounceKeyRefusal::TooMany { .. } | BounceKeyRefusal::NoneLeft => StatusCode::CONFLICT,
    }
}

fn listed(admin: &Admin) -> Response {
    let keys = admin.bounce_keys.shown();
    let keys = keys.iter().map(BounceKeyView::from).collect();
    Json(BounceKeyList { keys }).into_response()
}

pub(crate) async fn show(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    listed(&admin)
}

pub(crate) async fn rotate(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(BounceKeyRotation { reason }): Body<BounceKeyRotation>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let keys = &admin.bounce_keys;
    Ok(match keys.rotate(&admin.store, actor, at_unix_ms).await {
        Ok(_) => listed(&admin),
        Err(error) => failed(&error, "the key of the bounce tokens was not rotated"),
    })
}

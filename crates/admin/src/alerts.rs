use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::failure::store_failure;
use crate::{Admin, LocalPeer};

/// The alerts of the server, as `tabellarius admin alerts list` shows them:
/// the open ones first, then the latest that cleared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertList {
    /// The alerts, bounded in number.
    pub alerts: Vec<Alert>,
    /// The cleared alerts left out.
    pub omitted: u64,
}

/// One alert of an [`AlertList`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// The kind of its condition, by its stable name.
    pub kind: String,
    /// What it is about, among the conditions of its kind; empty when the
    /// kind has one condition only.
    pub subject: String,
    /// What it says.
    pub text: String,
    /// When it was raised, UTC Unix milliseconds.
    pub raised_at_unix_ms: i64,
    /// When its condition ended; nothing while it is open.
    pub cleared_at_unix_ms: Option<i64>,
}

pub(crate) async fn alerts(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    match tabellarius_alert::list(&admin.store).await {
        Ok(listing) => Json(AlertList {
            alerts: listing
                .alerts
                .into_iter()
                .map(|alert| Alert {
                    kind: alert.kind,
                    subject: alert.subject,
                    text: alert.text,
                    raised_at_unix_ms: alert.raised_at_unix_ms,
                    cleared_at_unix_ms: alert.cleared_at_unix_ms,
                })
                .collect(),
            omitted: listing.omitted,
        })
        .into_response(),
        Err(error) => store_failure(&error, "the list of alerts cannot be read"),
    }
}

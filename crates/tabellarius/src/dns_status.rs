//! The state of the resolver in the admin API. The binary adds this route:
//! `admin` has no edge to `dns` (AD-2).

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tabellarius_admin::{API_PREFIX, LocalPeer};
use tabellarius_dns::{Dns, Validation};
use tabellarius_http::problem;

/// The path of the [`DnsStatus`], under [`API_PREFIX`].
pub(crate) const DNS_STATUS_PATH: &str = "/dns/status";

/// How the server resolves names, as `tabellarius admin dns status` shows
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DnsStatus {
    #[serde(flatten)]
    pub(crate) validation: DnsValidation,
    /// When the last check of validation ended, UTC Unix milliseconds;
    /// nothing before the first one did.
    pub(crate) checked_at_unix_ms: Option<i64>,
}

/// Whether DNS answers can be authenticated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "validation", rename_all = "snake_case")]
pub(crate) enum DnsValidation {
    Available,
    Unavailable { reason: String },
}

/// `api`, the admin API, with the route telling the state of `dns`.
pub(crate) fn add_to(api: Router, dns: Arc<Dns>) -> Router {
    let route = Router::new()
        .route(&format!("{API_PREFIX}{DNS_STATUS_PATH}"), get(status))
        .with_state(dns)
        .method_not_allowed_fallback(async || problem(StatusCode::METHOD_NOT_ALLOWED, None));
    api.merge(route)
}

async fn status(_: LocalPeer, State(dns): State<Arc<Dns>>) -> Json<DnsStatus> {
    let status = dns.status();
    Json(DnsStatus {
        validation: match status.validation {
            Validation::Available => DnsValidation::Available,
            Validation::Unavailable { reason } => DnsValidation::Unavailable { reason },
        },
        checked_at_unix_ms: status.checked_at_unix_ms,
    })
}

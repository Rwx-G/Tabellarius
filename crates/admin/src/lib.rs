//! The administration API of Tabellarius (layer L4): the handlers of
//! `/api/v1/admin` (AD-31). The binary mounts [`router`] on the admin Unix
//! socket, which the command line calls; the admin listener joins later.
//!
//! Every handler receives the principal it acts for ([`LocalPeer`] on the
//! socket). The binary attaches it per connection with [`for_local_peer`],
//! after it checked the credentials of the peer; a request without one is
//! refused before its handler runs.
//!
//! Replies are JSON, errors problem documents.

#![forbid(unsafe_code)]

mod alerts;
mod audit;
mod failure;
mod principal;
mod settings;
mod status;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, put};
use tabellarius_config::Settings;
use tabellarius_http::problem;
use tabellarius_store::Store;
use tabellarius_types::Clock;

pub use alerts::{Alert, AlertList};
pub use audit::AuditVerification;
pub use principal::{LocalPeer, for_local_peer};
pub use settings::{SettingChange, SettingChanged, SettingSource, SettingView};
pub use status::{DatabaseStatus, Status, WriterState};

/// Where the API is mounted.
pub const API_PREFIX: &str = "/api/v1/admin";

/// The path of the server's [`Status`], under [`API_PREFIX`].
pub const STATUS_PATH: &str = "/status";

/// The path of the list of [`SettingView`]s, under [`API_PREFIX`]. A
/// setting is one segment below, its key, where a [`SettingChange`] is put.
pub const SETTINGS_PATH: &str = "/settings";

/// The path of the [`AuditVerification`], under [`API_PREFIX`].
pub const AUDIT_VERIFY_PATH: &str = "/audit/verify";

/// The path of the [`AlertList`], under [`API_PREFIX`].
pub const ALERTS_PATH: &str = "/alerts";

/// What the handlers act on, injected by the binary.
pub struct Admin {
    /// The open store.
    pub store: Arc<Store>,
    /// The settings `store` holds.
    pub settings: Arc<Settings>,
    /// The process clock.
    pub clock: Arc<dyn Clock>,
    /// The monotonic reading of `clock` when the process started.
    pub started: Duration,
    /// The version of the build.
    pub version: &'static str,
    /// Reads the count of internal failures since the start (NFR-14).
    pub internal_failures: Box<dyn Fn() -> u64 + Send + Sync>,
}

/// The API over `admin`, its routes under [`API_PREFIX`]. It holds the
/// store until it and its clones are dropped.
pub fn router(admin: Admin) -> Router {
    let api = Router::new()
        .route(STATUS_PATH, get(status::status))
        .route(SETTINGS_PATH, get(settings::list))
        .route(&format!("{SETTINGS_PATH}/{{key}}"), put(settings::change))
        .route(AUDIT_VERIFY_PATH, get(audit::verify))
        .route(ALERTS_PATH, get(alerts::alerts))
        .with_state(Arc::new(admin));
    Router::new()
        .nest(API_PREFIX, api)
        .fallback(async || problem(StatusCode::NOT_FOUND, None))
        .method_not_allowed_fallback(async || problem(StatusCode::METHOD_NOT_ALLOWED, None))
}

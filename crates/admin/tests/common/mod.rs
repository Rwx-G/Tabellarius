//! What the route tests share: a store with the families the API needs and
//! a call without a socket.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use tabellarius_admin::API_PREFIX;
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_config::{Settings, SettingsBuilder, SettingsFamily};
use tabellarius_store::test_families::{Alpha, Beta, GlobalNotes, test_master_keys};
use tabellarius_store::{IntentRegistry, KeyringFamily, Registry, SequenceFamily, Store};
use tabellarius_types::ManualClock;
use tower::ServiceExt;

pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("tabellarius-admin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(path.join("data")).expect("scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub async fn open_store(Scratch(scratch): &Scratch, clock: Arc<ManualClock>) -> Arc<Store> {
    let keys = test_master_keys(&scratch.join("credentials")).expect("KEK");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<SettingsFamily>()
        .family::<AlertFamily>()
        .family::<Alpha>()
        .family::<Beta>()
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(GlobalNotes)
        .build()
        .expect("intents");
    let data: &Path = &scratch.join("data");
    let store = Store::open_with_intents(data, keys, Arc::new(registry), Arc::new(intents), clock)
        .await
        .expect("opened");
    Arc::new(store)
}

/// The settings `settings` registers, as `store` holds them.
pub async fn load(settings: SettingsBuilder, store: &Store) -> Arc<Settings> {
    let registry = settings.build().expect("valid");
    let (settings, _) = Settings::load(registry, store).await.expect("loaded");
    Arc::new(settings)
}

/// The answer of `router` to a request: its status, content type and body.
pub async fn call(router: Router, request: Request<Body>) -> (StatusCode, String, Vec<u8>) {
    let response: Response = router.oneshot(request).await.expect("infallible");
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().expect("text").to_owned())
        .unwrap_or_default();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    (status, content_type, body.to_vec())
}

/// The URI of `path` of the API.
pub fn uri(path: &str) -> String {
    format!("{API_PREFIX}{path}")
}

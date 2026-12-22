use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_store::{DatabaseName, StoreError};

use crate::failure::store_failure;
use crate::{Admin, LocalPeer};

/// The state of a running server, as `tabellarius admin status` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The version of the running build.
    pub version: String,
    /// Whole seconds since the process started.
    pub uptime_seconds: u64,
    /// The server-wide databases.
    pub databases: Vec<DatabaseStatus>,
    /// The account databases open now: one opens on first use and closes
    /// once idle.
    pub open_account_databases: u64,
    /// The cross-store flows not completed yet.
    pub open_intents: u64,
    /// The internal failures since the process started.
    pub internal_failures: u64,
}

/// One database of a [`Status`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseStatus {
    /// Its path relative to the data directory.
    pub name: String,
    /// Its writer.
    pub writer: WriterState,
}

/// Whether a writer takes submissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterState {
    /// It does.
    Serving,
    /// It died: the process is about to exit.
    Stopped,
}

pub(crate) async fn status(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    match read(&admin).await {
        Ok(status) => Json(status).into_response(),
        Err(error) => store_failure(&error, "the status cannot be read"),
    }
}

async fn read(admin: &Admin) -> Result<Status, StoreError> {
    let databases = DatabaseName::SERVER
        .into_iter()
        .map(|name| {
            Ok(DatabaseStatus {
                name: name.to_string(),
                writer: if admin.store.writer_alive(name)? {
                    WriterState::Serving
                } else {
                    WriterState::Stopped
                },
            })
        })
        .collect::<Result<_, StoreError>>()?;
    Ok(Status {
        version: admin.version.to_owned(),
        uptime_seconds: admin
            .clock
            .monotonic()
            .saturating_sub(admin.started)
            .as_secs(),
        databases,
        open_account_databases: admin.store.open_accounts()?.len() as u64,
        open_intents: admin.store.open_intents().await?,
        internal_failures: (admin.internal_failures)(),
    })
}

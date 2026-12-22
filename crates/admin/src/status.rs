use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_http::problem;
use tabellarius_store::{DatabaseName, StoreError};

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
        Err(StoreError::Closed) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("the server is stopping"),
        ),
        Err(error) => unreadable(&error),
    }
}

/// The answer to a status that failed with `error`, which goes to the log
/// only.
fn unreadable(error: &StoreError) -> Response {
    let error: &(dyn std::error::Error + 'static) = error;
    tracing::error!(error, "the status cannot be read");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        Some("the status cannot be read; the log of the server says why"),
    )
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

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn a_failure_points_to_the_log_without_its_reason() {
        let response = unreadable(&StoreError::BlockingJobPanicked);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
        let body = String::from_utf8(body.to_vec()).expect("text");
        assert!(body.contains("the log of the server"), "{body}");
        assert!(!body.contains("pool"), "{body}");
    }
}

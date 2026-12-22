use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Verification, verify as verify_log};

use crate::failure::store_failure;
use crate::{Admin, LocalPeer};

/// What the verification of the audit log found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum AuditVerification {
    /// Every entry is there, as it was recorded.
    Intact {
        /// How many there are.
        entries: u64,
    },
    /// The log was altered.
    Broken {
        /// The first thing wrong with it, with the position of the entry.
        failure: String,
    },
}

pub(crate) async fn verify(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    let found = match verify_log(&admin.store).await {
        Ok(Verification::Intact { entries }) => AuditVerification::Intact { entries },
        Ok(Verification::Broken(failure)) => {
            tracing::error!("the audit log does not verify: {failure}");
            AuditVerification::Broken {
                failure: failure.to_string(),
            }
        }
        Err(error) => return store_failure(&error, "the audit log cannot be read"),
    };
    Json(found).into_response()
}

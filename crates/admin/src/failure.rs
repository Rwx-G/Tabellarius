use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use tabellarius_audit::AuditError;
use tabellarius_http::problem;
use tabellarius_store::StoreError;

/// The answer to a request the store failed with `error`: `what` says which
/// part of it did not happen. The reason goes to the log only, unless the
/// caller can act on it: an audit log whose end was altered.
pub(crate) fn store_failure(error: &StoreError, what: &str) -> Response {
    if matches!(error, StoreError::Closed) {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("the server is stopping"),
        );
    }
    let why = if tabellarius_audit::refuses_for_its_end(error) {
        AuditError::EndAltered.to_string()
    } else {
        "the log of the server says why".to_owned()
    };
    let error: &(dyn std::error::Error + 'static) = error;
    tracing::error!(error, "{what}");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        Some(&format!("{what}; {why}")),
    )
}

/// A request refused before anything is done.
pub(crate) struct Refused {
    status: StatusCode,
    detail: String,
}

impl Refused {
    pub(crate) fn because(status: StatusCode, detail: String) -> Self {
        Self { status, detail }
    }
}

impl From<PathRejection> for Refused {
    fn from(rejection: PathRejection) -> Self {
        Self::because(rejection.status(), rejection.body_text())
    }
}

impl From<JsonRejection> for Refused {
    fn from(rejection: JsonRejection) -> Self {
        Self::because(rejection.status(), rejection.body_text())
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        problem(self.status, Some(&self.detail))
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn a_failure_points_to_the_log_without_its_reason() {
        let response = store_failure(&StoreError::BlockingJobPanicked, "it cannot be read");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
        let body = String::from_utf8(body.to_vec()).expect("text");
        assert!(body.contains("it cannot be read; the log"), "{body}");
        assert!(!body.contains("pool"), "{body}");
    }

    #[test]
    fn a_closed_store_is_a_server_that_stops() {
        let response = store_failure(&StoreError::Closed, "it cannot be read");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

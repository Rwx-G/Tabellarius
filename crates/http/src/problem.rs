use axum::Json;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

/// The problem document (RFC 9457) of `status`, with `detail` when the
/// caller has something to tell the client beyond the status.
///
/// ```
/// use axum::http::StatusCode;
///
/// let response = tabellarius_http::problem(StatusCode::NOT_FOUND, None);
/// assert_eq!(response.status(), StatusCode::NOT_FOUND);
/// assert_eq!(response.headers()["content-type"], "application/problem+json");
/// ```
pub fn problem(status: StatusCode, detail: Option<&str>) -> Response {
    let mut document = serde_json::Map::new();
    document.insert("status".to_owned(), status.as_u16().into());
    if let Some(title) = status.canonical_reason() {
        document.insert("title".to_owned(), title.into());
    }
    if let Some(detail) = detail {
        document.insert("detail".to_owned(), detail.into());
    }
    let mut response = (status, Json(document)).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

use std::convert::Infallible;
use std::pin::pin;
use std::time::Duration;

use axum::RequestExt;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::StatusCode;
use axum::response::Response;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::problem;
use crate::stall::StallGuard;

/// What one connection may use. A request over a limit is answered with an
/// error status or its connection closed; neither reaches past the
/// connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// The bytes of the request line and headers of one request, and of
    /// each of the two buffers of the connection. The HTTP library needs at
    /// least 8 KiB.
    pub header_bytes: usize,
    /// The header fields of one request.
    pub headers: usize,
    /// The bytes of one request body.
    pub body_bytes: usize,
    /// How long the peer may take to send the headers of its next request,
    /// counted from the previous response.
    pub header_timeout: Duration,
    /// How long one request may take from its headers to its response, the
    /// time its body takes to arrive included.
    pub request_timeout: Duration,
    /// How long the peer may leave what was written unread.
    pub write_stall: Duration,
}

/// A connection that ended other than by a close between two requests.
#[derive(Debug, thiserror::Error)]
#[error("the HTTP connection failed: {0}")]
pub struct ConnectionError(#[from] hyper::Error);

/// Serves HTTP/1.1 requests of `stream` with `router` until the peer closes
/// it, a limit is passed, or `goodbye` is cancelled: the request under way
/// is then answered with `Connection: close`, and a connection between two
/// requests is closed at once.
///
/// A handler that panics unwinds through this future: the caller runs each
/// connection in a task of its own.
pub async fn serve_connection<S>(
    stream: S,
    router: Router,
    limits: ConnectionLimits,
    goodbye: CancellationToken,
) -> Result<(), ConnectionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let answer = answer(router.clone(), request.map(Body::new), limits);
        async move { Ok::<_, Infallible>(answer.await) }
    });
    let stream = TokioIo::new(StallGuard::new(stream, limits.write_stall));
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_headers(limits.headers)
        .max_header_size(limits.header_bytes)
        .max_buf_size(limits.header_bytes)
        .serve_connection(stream, service);
    let mut connection = pin!(connection);
    tokio::select! {
        ended = connection.as_mut() => return Ok(ended?),
        () = goodbye.cancelled() => connection.as_mut().graceful_shutdown(),
    }
    Ok(connection.await?)
}

/// The response of `router` to `request`, whose body fails past its limit
/// however the handler reads it.
async fn answer(router: Router, mut request: Request, limits: ConnectionLimits) -> Response {
    DefaultBodyLimit::max(limits.body_bytes).apply(&mut request);
    let request = request.with_limited_body();
    let is_safe = request.method().is_safe();
    match tokio::time::timeout(limits.request_timeout, router.oneshot(request)).await {
        Ok(Ok(response)) => response,
        // Not 408, which invites a client to repeat the request.
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(if is_safe {
                "the request took too long"
            } else {
                "the request took too long; whether it took effect is unknown"
            }),
        ),
    }
}

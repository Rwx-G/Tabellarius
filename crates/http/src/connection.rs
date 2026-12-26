use std::convert::Infallible;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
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
use tabellarius_content::SentWithin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::guard::{GuardedRouter, private};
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

/// Until when the answer under way on a connection may take, when it says how
/// long it does ([`SentWithin`]): the connection is cut then, however the peer
/// reads it. Whoever gives a connection a longest life lets that answer end, and
/// no other request start.
#[derive(Clone, Default)]
pub struct AnswerTime(Arc<Mutex<Option<Instant>>>);

impl AnswerTime {
    /// When the answer under way is cut.
    pub fn until(&self) -> Option<Instant> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, until: Option<Instant>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = until;
    }

    /// The time of `response` starts now. It is over when the next request comes,
    /// not when the body ends: what is left of it may wait for the peer still.
    fn starts(&self, response: &Response) {
        let time = response.extensions().get();
        // The clock of the timers, as for every limit of a connection.
        self.set(time.map(|SentWithin(time)| sleep(*time).deadline()));
    }

    /// Ends when an answer had its time, and never without one. It looks at the
    /// time each time it is polled, so it is polled with the connection.
    async fn over(&self) {
        let mut ends = None;
        poll_fn(|context| {
            let Some(until) = self.until() else {
                ends = None;
                return Poll::Pending;
            };
            let ends = ends.get_or_insert_with(|| Box::pin(sleep_until(until)));
            if ends.deadline() != until {
                ends.as_mut().reset(until);
            }
            ends.as_mut().poll(context)
        })
        .await;
    }
}

/// A connection that ended other than by a close between two requests.
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    /// The peer, its network or its request.
    #[error("the HTTP connection failed: {0}")]
    Http(#[from] hyper::Error),
    /// The peer did not read an answer within the time it had.
    #[error("the peer read an answer too slowly")]
    TooSlow,
}

/// What answers the requests of a connection.
#[derive(Clone, Debug)]
pub struct Served {
    router: Router,
    /// Whether what is answered in the place of the router is as private as what
    /// the router answers.
    is_guarded: bool,
}

impl From<Router> for Served {
    fn from(router: Router) -> Self {
        Self {
            router,
            is_guarded: false,
        }
    }
}

impl From<GuardedRouter> for Served {
    fn from(router: GuardedRouter) -> Self {
        Self {
            router: router.into_router(),
            is_guarded: true,
        }
    }
}

/// Serves HTTP/1.1 requests of `stream` with `served` until the peer closes
/// it, a limit is passed, or `goodbye` is cancelled: the request under way
/// is then answered with `Connection: close`, and a connection between two
/// requests is closed at once. A request that is not HTTP, or whose headers are
/// over a limit, never gets to `served`: its answer is a status without a body.
///
/// A handler that panics unwinds through this future: the caller runs each
/// connection in a task of its own.
pub async fn serve_connection<S>(
    stream: S,
    served: impl Into<Served>,
    limits: ConnectionLimits,
    goodbye: CancellationToken,
) -> Result<(), ConnectionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_long_answers(stream, served, limits, goodbye, AnswerTime::default()).await
}

/// The same, for whoever gives the connection a longest life: `time` has when
/// the answer under way is cut.
pub async fn serve_long_answers<S>(
    stream: S,
    served: impl Into<Served>,
    limits: ConnectionLimits,
    goodbye: CancellationToken,
    time: AnswerTime,
) -> Result<(), ConnectionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let served = served.into();
    let answers = time.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let answer = answer(served.clone(), request.map(Body::new), limits);
        let time = answers.clone();
        async move {
            time.set(None);
            let answer = answer.await;
            time.starts(&answer);
            Ok::<_, Infallible>(answer)
        }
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
    let mut over = pin!(time.over());
    // The connection goes first: what it does changes the time.
    tokio::select! {
        biased;
        ended = connection.as_mut() => return Ok(ended?),
        () = over.as_mut() => return Err(ConnectionError::TooSlow),
        () = goodbye.cancelled() => connection.as_mut().graceful_shutdown(),
    }
    tokio::select! {
        biased;
        ended = connection => Ok(ended?),
        () = over => Err(ConnectionError::TooSlow),
    }
}

/// The response of `served` to `request`, whose body fails past its limit
/// however the handler reads it.
async fn answer(served: Served, mut request: Request, limits: ConnectionLimits) -> Response {
    DefaultBodyLimit::max(limits.body_bytes).apply(&mut request);
    let request = request.with_limited_body();
    let is_safe = request.method().is_safe();
    match tokio::time::timeout(limits.request_timeout, served.router.oneshot(request)).await {
        Ok(Ok(response)) => response,
        // Not 408, which invites a client to repeat the request.
        Err(_) => {
            let late = problem(
                StatusCode::SERVICE_UNAVAILABLE,
                Some(if is_safe {
                    "the request took too long"
                } else {
                    "the request took too long; whether it took effect is unknown"
                }),
            );
            if served.is_guarded {
                private(late)
            } else {
                late
            }
        }
    }
}

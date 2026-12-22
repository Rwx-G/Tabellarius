//! What the two web listeners serve.

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode, Version, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tabellarius_acme::HttpChallenges;
use tabellarius_types::host::{DomainName, HostSet};
use tokio::sync::watch;

use crate::problem;

/// Port 80: the answers to the HTTP-01 challenges in progress, which
/// `challenges` holds, and for the names of `hosts` a redirection of
/// everything else to HTTPS. Nothing else is served without TLS.
pub fn plain_web(challenges: Arc<HttpChallenges>, hosts: watch::Receiver<Arc<HostSet>>) -> Router {
    let answers = Router::new()
        .route("/.well-known/acme-challenge/{token}", get(answer))
        .with_state(challenges);
    let redirected = Router::new().fallback(redirect).with_state(hosts);
    answers.merge(redirected).layer(from_fn(of_one_host))
}

/// HTTPS: no page is served yet.
pub fn secure_web() -> Router {
    Router::new()
        .fallback(async || problem(StatusCode::NOT_FOUND, None))
        .layer(from_fn(of_one_host))
}

/// Refuses a request of HTTP/1.1 that does not have the header `Host` once
/// (RFC 9112, section 3.2): a proxy in front may read it for another host.
async fn of_one_host(request: Request, next: Next) -> Response {
    let hosts = request.headers().get_all(header::HOST).iter().count();
    if request.version() == Version::HTTP_11 && hosts != 1 {
        return problem(StatusCode::BAD_REQUEST, None);
    }
    next.run(request).await
}

/// A `token` that is not text is that of no challenge.
async fn answer(
    State(challenges): State<Arc<HttpChallenges>>,
    token: Result<Path<String>, PathRejection>,
) -> Response {
    match token.ok().and_then(|Path(token)| challenges.get(&token)) {
        // The type RFC 8555 names, section 8.3.
        Some(answer) => {
            ([(header::CONTENT_TYPE, "application/octet-stream")], answer).into_response()
        }
        None => problem(StatusCode::NOT_FOUND, None),
    }
}

async fn redirect(
    State(hosts): State<watch::Receiver<Arc<HostSet>>>,
    request: Request,
) -> Response {
    let host = asked_host(&request).filter(|host| hosts.borrow().get(host).is_some());
    let Some(host) = host else {
        return problem(StatusCode::MISDIRECTED_REQUEST, None);
    };
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    // A request about the server itself, `*`, names no page.
    let path = if path.starts_with('/') { path } else { "/" };
    let mut headers = HeaderMap::new();
    if let Ok(location) = format!("https://{host}{path}").parse() {
        headers.insert(header::LOCATION, location);
    }
    (StatusCode::PERMANENT_REDIRECT, headers).into_response()
}

/// The host `request` is for, without its port: that of its target when it
/// has one, which goes before the header (RFC 9112, section 3.2.2).
fn asked_host(request: &Request) -> Option<DomainName> {
    let named = match request.uri().authority() {
        Some(authority) => authority.clone(),
        None => {
            let host = request.headers().get(header::HOST)?;
            host.to_str().ok()?.parse::<Authority>().ok()?
        }
    };
    DomainName::parse(named.host()).ok()
}

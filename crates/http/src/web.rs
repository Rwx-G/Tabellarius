//! What the two web listeners serve.

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode, Version, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tabellarius_acme::HttpChallenges;
use tabellarius_types::host::{DomainName, Host, HostRole, HostSet};
use tokio::sync::watch;

use crate::mta_sts::{MtaStsPolicies, POLICY_PATH, POLICY_TYPE};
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

/// HTTPS. A connection serves the name of its handshake alone: that name
/// chose the certificate the client verified, and the policy of a Hosted
/// domain holds because of that certificate (RFC 8461, section 3.3).
///
/// The names `mta-sts` of the Hosted domains serve their MTA-STS policy. No
/// other page is served yet.
#[derive(Clone)]
pub struct SecureWeb {
    hosts: watch::Receiver<Arc<HostSet>>,
    policies: MtaStsPolicies,
}

/// The name of the handshake a request came after.
#[derive(Clone)]
struct Handshake(DomainName);

impl SecureWeb {
    /// What is served for the names of `hosts`, with the policies `policies`
    /// finds; both are read at each request.
    pub fn new(hosts: watch::Receiver<Arc<HostSet>>, policies: MtaStsPolicies) -> Self {
        Self { hosts, policies }
    }

    /// What a connection serves whose handshake named `server_name`; nothing
    /// but refusals when it named no host.
    pub fn after_handshake(&self, server_name: Option<&str>) -> Router {
        let named = server_name.and_then(|name| DomainName::parse(name).ok());
        let Some(named) = named else {
            return Router::new()
                .fallback(async || problem(StatusCode::MISDIRECTED_REQUEST, None))
                .layer(from_fn(of_one_host));
        };
        let served = (self.clone(), Handshake(named));
        Router::new()
            .route(POLICY_PATH, get(policy))
            .fallback(async || problem(StatusCode::NOT_FOUND, None))
            .method_not_allowed_fallback(async || problem(StatusCode::METHOD_NOT_ALLOWED, None))
            .layer(from_fn_with_state(served.clone(), of_the_handshake))
            .layer(from_fn(of_one_host))
            .with_state(served)
    }

    /// The role of `name` and the domain it is for, while it is a name of the
    /// server.
    fn host(&self, name: &DomainName) -> Option<Host> {
        self.hosts.borrow().get(name).cloned()
    }
}

/// Refuses a request for another host than the one of its handshake, or for
/// one that is no more. The method and the path are looked at after that, and
/// the path of the policy exists on the names that have one.
async fn of_the_handshake(
    State((web, Handshake(named))): State<(SecureWeb, Handshake)>,
    request: Request,
    next: Next,
) -> Response {
    let host = web.host(&named);
    let Some(host) = host.filter(|_| asked_host(&request).as_ref() == Some(&named)) else {
        return problem(StatusCode::MISDIRECTED_REQUEST, None);
    };
    if request.uri().path() == POLICY_PATH && host.role != HostRole::MtaSts {
        return problem(StatusCode::NOT_FOUND, None);
    }
    next.run(request).await
}

/// The MTA-STS policy of the domain the name of the handshake is for.
async fn policy(State((web, Handshake(named))): State<(SecureWeb, Handshake)>) -> Response {
    let domain = web.host(&named).and_then(|host| host.domain);
    let Some(policy) = domain.and_then(|domain| (web.policies)(&domain)) else {
        // It was removed since the request came.
        return problem(StatusCode::MISDIRECTED_REQUEST, None);
    };
    let document = policy.document(web.hosts.borrow().mail_host());
    ([(header::CONTENT_TYPE, POLICY_TYPE)], document).into_response()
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

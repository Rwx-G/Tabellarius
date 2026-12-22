use axum::Router;
use axum::extract::{Extension, FromRequestParts};
use axum::http::header::USER_AGENT;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use tabellarius_http::problem;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::text::is_one_line;

/// The caller on the other end of the admin socket, a
/// [`Principal::LocalPeer`]. A handler taking it never runs without one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPeer(pub Principal);

impl<S: Sync> FromRequestParts<S> for LocalPeer {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Response> {
        parts
            .extensions
            .get::<LocalPeer>()
            .cloned()
            .ok_or_else(|| problem(StatusCode::FORBIDDEN, None))
    }
}

/// `router` for the requests of the local peer `uid`, whose credentials the
/// caller read from the socket and accepted.
pub fn for_local_peer(router: Router, uid: u32) -> Router {
    router.layer(Extension(LocalPeer(Principal::LocalPeer { uid })))
}

/// The author of a change `principal` asks for in a request with `headers`,
/// for the audit log; refused, in words, when `reason` cannot be recorded.
pub(crate) fn actor(
    principal: Principal,
    headers: &HeaderMap,
    reason: Option<String>,
) -> Result<Actor, String> {
    let mut actor = Actor::new(principal);
    if let Some(reason) = reason {
        if reason.trim().is_empty() || !is_one_line(&reason) {
            return Err(
                "a reason is one line of text, not blank, without control or text direction characters"
                    .to_owned(),
            );
        }
        actor = actor
            .with_reason(reason)
            .map_err(|refused| refused.to_string())?;
    }
    if let Some(client) = headers.get(USER_AGENT).and_then(|name| name.to_str().ok()) {
        actor = actor.with_client(client);
    }
    Ok(actor)
}

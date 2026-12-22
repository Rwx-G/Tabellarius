use axum::Router;
use axum::extract::{Extension, FromRequestParts};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use tabellarius_http::problem;
use tabellarius_types::actor::Principal;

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

//! The routes that a browser reaches with a session, and what guards them (AD-31).
//!
//! A cookie goes with every request to its host, whichever page made it. So a
//! change needs two things that a page of somebody else cannot have a browser
//! send: the header [`REQUEST_HEADER`], and an `Origin` that is that of the
//! server. They are asked for before the cookie is looked at, and of every
//! change, with a cookie or without, but of one whose address is signed
//! ([`RouteClass::SignedUrl`]): that one takes no cookie. A server that has
//! several origins takes a change from the one that its `Host` names, and not
//! from another of them.
//!
//! A route is added with its [`RouteClass`] or not at all, and
//! [`GuardedRoutes::routes`] lists them for the test that asks each of them for
//! more than it gives.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::handler::Handler;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state, map_response};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};
use tabellarius_types::origin::WebOrigin;
use tower::Service;

use crate::problem;

/// The header of every request that changes something. A form cannot send it, and
/// a script of another origin only once the server lets it, which it never does.
pub const REQUEST_HEADER: HeaderName = HeaderName::from_static("tabellarius-request");
/// Its value.
pub const REQUEST_HEADER_VALUE: HeaderValue = HeaderValue::from_static("1");

const RESOURCE_POLICY: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

/// Who may ask for a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteClass {
    /// Whoever has a session.
    Session,
    /// Whoever is about to have one: a change that takes no session.
    PreSession,
    /// Anybody. It shows nothing of anybody.
    Public,
    /// Whoever has the address, in which a token of this server says what it is
    /// for. A page of somebody else can have a browser ask for it, a change too:
    /// the token alone counts, and no cookie is looked at.
    SignedUrl,
}

/// A route that was added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedRoute {
    /// Its method.
    pub method: Method,
    /// Its path.
    pub path: &'static str,
    /// Who may ask for it.
    pub class: RouteClass,
}

/// Finds the session of a request by its headers, and leaves what its handler is
/// to know of it in the extensions; the refusal otherwise.
pub type FindSession =
    Arc<dyn Fn(&HeaderMap, &mut Extensions) -> Result<(), Response> + Send + Sync>;

/// A router that takes no route without its class.
pub struct GuardedRoutes<S> {
    origins: Vec<WebOrigin>,
    find: FindSession,
    router: Router<S>,
    routes: Vec<GuardedRoute>,
}

impl<S: Clone + Send + Sync + 'static> GuardedRoutes<S> {
    /// No route yet, for the pages of `origins`.
    pub fn new(origins: Vec<WebOrigin>, find: FindSession) -> Self {
        Self {
            origins,
            find,
            router: Router::new(),
            routes: Vec::new(),
        }
    }

    /// Answers `GET` for `path`. It must change nothing: no guard but that of its
    /// class stands before it.
    #[must_use]
    pub fn get<T: 'static>(
        self,
        path: &'static str,
        class: RouteClass,
        handler: impl Handler<T, S>,
    ) -> Self {
        self.route(Method::GET, path, class, get(handler))
    }

    /// Answers `POST` for `path`.
    #[must_use]
    pub fn post<T: 'static>(
        self,
        path: &'static str,
        class: RouteClass,
        handler: impl Handler<T, S>,
    ) -> Self {
        self.route(Method::POST, path, class, post(handler))
    }

    fn route(
        mut self,
        method: Method,
        path: &'static str,
        class: RouteClass,
        answers: MethodRouter<S>,
    ) -> Self {
        let answers = match class {
            RouteClass::Session => {
                answers.route_layer(from_fn_with_state(Arc::clone(&self.find), with_session))
            }
            RouteClass::PreSession | RouteClass::Public | RouteClass::SignedUrl => answers,
        };
        self.router = self.router.route(path, answers);
        self.routes.push(GuardedRoute {
            method,
            path,
            class,
        });
        self
    }

    /// Has the bodies of the requests to the routes there are by now follow
    /// `limit`, below that of their connection.
    #[must_use]
    pub(crate) fn with_bodies_of(mut self, limit: DefaultBodyLimit) -> Self {
        self.router = self.router.route_layer(limit);
        self
    }

    /// Every route there is.
    pub fn routes(&self) -> &[GuardedRoute] {
        &self.routes
    }

    /// The routes, behind their guard.
    pub fn router(self, state: S) -> GuardedRouter {
        let guarded = Guarded {
            origins: self.origins,
            routes: self.routes,
        };
        let router = self
            .router
            .fallback(async || problem(StatusCode::NOT_FOUND, None))
            .method_not_allowed_fallback(async || problem(StatusCode::METHOD_NOT_ALLOWED, None))
            .layer(from_fn_with_state(Arc::new(guarded), guard))
            .layer(map_response(async |response: Response| private(response)))
            .with_state(state);
        GuardedRouter(router)
    }
}

/// The routes of [`GuardedRoutes`] behind their guard. None can be added: it would
/// be reached without one.
#[derive(Clone, Debug)]
pub struct GuardedRouter(Router);

impl GuardedRouter {
    pub(crate) fn into_router(self) -> Router {
        self.0
    }
}

impl Service<Request> for GuardedRouter {
    type Response = Response;
    type Error = Infallible;
    type Future = <Router as Service<Request>>::Future;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Service::<Request>::poll_ready(&mut self.0, context)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        self.0.call(request)
    }
}

/// What the guard knows.
struct Guarded {
    origins: Vec<WebOrigin>,
    routes: Vec<GuardedRoute>,
}

impl Guarded {
    /// Whether `request` is for a path whose every route is a signed address.
    fn is_signed(&self, request: &Request) -> bool {
        let Some(path) = request.extensions().get::<MatchedPath>() else {
            return false;
        };
        let routes = self.routes.iter();
        let mut routes = routes
            .filter(|route| route.path == path.as_str())
            .peekable();
        routes.peek().is_some() && routes.all(|route| route.class == RouteClass::SignedUrl)
    }
}

/// The one value of the header `name`, when there is one and no more.
fn only<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a [u8]> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then(|| value.as_bytes())
}

async fn guard(State(guarded): State<Arc<Guarded>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    // A name that leads here is not ours for that (DNS rebinding), and a proxy may
    // read two of them for another one than we do.
    let host = match request.uri().authority() {
        Some(_) => None,
        None => only(headers, &header::HOST),
    };
    let Some(host) = host.and_then(|host| std::str::from_utf8(host).ok()) else {
        return problem(StatusCode::BAD_REQUEST, None);
    };
    let named = |origin: &&WebOrigin| origin.is_named_by(host);
    let Some(origin) = guarded.origins.iter().find(named) else {
        return problem(StatusCode::MISDIRECTED_REQUEST, None);
    };
    if !request.method().is_safe() && !guarded.is_signed(&request) {
        let is_asked = only(headers, &REQUEST_HEADER) == Some(REQUEST_HEADER_VALUE.as_bytes());
        let is_ours = only(headers, &header::ORIGIN) == Some(origin.as_str().as_bytes());
        if !is_asked || !is_ours {
            let why = "the request does not come from a page of this server";
            return problem(StatusCode::FORBIDDEN, Some(why));
        }
    }
    next.run(request).await
}

async fn with_session(
    State(find): State<FindSession>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = std::mem::take(request.headers_mut());
    let found = find(&headers, request.extensions_mut());
    *request.headers_mut() = headers;
    match found {
        Ok(()) => next.run(request).await,
        Err(refusal) => refusal,
    }
}

/// `response` as every answer behind the guard is, unless it says otherwise: kept
/// nowhere, read as what it says it is, and of no use to another origin.
pub(crate) fn private(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (RESOURCE_POLICY, "same-origin"),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

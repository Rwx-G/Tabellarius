//! The link of List mail: the page it opens, and the one request that
//! unsubscribes (RFC 8058).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tabellarius_types::Clock;
use tabellarius_types::catalog::CatalogMessage;
use tabellarius_types::limits::{
    UNSUBSCRIBE_BODY_MAX_BYTES, UNSUBSCRIBE_GUESSERS_MAX, UNSUBSCRIBE_GUESSES_MAX,
    UNSUBSCRIBE_GUESSES_PERIOD, UNSUBSCRIBE_RETRY_AFTER, UNSUBSCRIBES_AT_ONCE,
};
use tabellarius_types::origin::WebOrigin;
use tabellarius_types::peer::source_network;
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, UnsubscribeToken, Unsubscriber};
use tokio::sync::Semaphore;

use crate::guard::{GuardedRoutes, RouteClass};
use crate::problem;

/// The route of the links: [`UNSUBSCRIBE_PATH`](tabellarius_types::unsubscribe::UNSUBSCRIBE_PATH)
/// and the token.
const ROUTE: &str = "/unsubscribe/{token}";

const ROBOTS: HeaderName = HeaderName::from_static("x-robots-tag");

/// What the links ask of the server they are on.
pub trait UnsubscribeSite: Send + Sync {
    /// Whom `token` is of, if this server made it, it is not too old and they can
    /// unsubscribe; otherwise why not. It changes nothing. Anybody may write a
    /// token.
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, UnsubscribeOutcome>> + Send + '_>>;

    /// Unsubscribes `of`. It is committed once this says so, and goes to its end when
    /// the client goes away meanwhile: `over` is told of the outcome then too.
    fn unsubscribe(
        &self,
        of: Unsubscriber,
        over: Box<dyn FnOnce(UnsubscribeOutcome) + Send>,
    ) -> Pin<Box<dyn Future<Output = UnsubscribeOutcome> + Send + '_>>;

    /// Told of what each request to unsubscribe came to, and of each link that did
    /// not open.
    fn happened(&self, outcome: UnsubscribeOutcome);
}

/// The address a request came from.
#[derive(Clone, Copy)]
pub(crate) struct ClientAddress(pub(crate) IpAddr);

/// The links of a server. Whoever has one asks for the recipient it was made for:
/// neither a cookie nor a sign-in is looked at.
pub struct UnsubscribeLinks {
    site: Arc<dyn UnsubscribeSite>,
    clock: Arc<dyn Clock>,
    /// The places of those that are written.
    places: Arc<Semaphore>,
    guesses: Mutex<HashMap<IpAddr, Guesses>>,
}

/// The bad tokens of a network.
struct Guesses {
    count: usize,
    forgotten_at: Duration,
}

impl UnsubscribeLinks {
    /// The links `site` answers for. `clock` tells for how long the bad ones of a
    /// network are counted.
    pub fn new(site: Arc<dyn UnsubscribeSite>, clock: Arc<dyn Clock>) -> Self {
        Self {
            site,
            clock,
            places: Arc::new(Semaphore::new(UNSUBSCRIBES_AT_ONCE)),
            guesses: Mutex::new(HashMap::new()),
        }
    }

    /// The routes of the links, for the pages of `origin`.
    pub fn routes(origin: WebOrigin) -> GuardedRoutes<Arc<Self>> {
        // No route here has a session.
        let nobody = Arc::new(|_: &_, _: &mut _| Err(problem(StatusCode::UNAUTHORIZED, None)));
        GuardedRoutes::new(vec![origin], nobody)
            .get(ROUTE, RouteClass::SignedUrl, show)
            .post(ROUTE, RouteClass::SignedUrl, unsubscribe)
            .with_bodies_of(DefaultBodyLimit::max(UNSUBSCRIBE_BODY_MAX_BYTES))
    }

    /// Whom the token of a request from `client` is of. A right one always passes:
    /// a large provider asks for thousands from one network.
    ///
    /// One of nobody counts as a forged one does: to answer them apart would tell
    /// which ids there are.
    async fn find(
        &self,
        token: Result<Path<String>, PathRejection>,
        client: ClientAddress,
    ) -> Result<Unsubscriber, UnsubscribeOutcome> {
        let token = token
            .ok()
            .and_then(|Path(text)| UnsubscribeToken::read(&text));
        let found = match token {
            Some(token) => self.site.find(token).await,
            None => Err(UnsubscribeOutcome::Forged),
        };
        found.map_err(|outcome| match outcome {
            UnsubscribeOutcome::Forged | UnsubscribeOutcome::NotKnown
                if self.is_past_limit(client.0) =>
            {
                UnsubscribeOutcome::TooManyForged
            }
            outcome => outcome,
        })
    }

    /// Counts a bad token from `address`. Says whether its network had all it may.
    fn is_past_limit(&self, address: IpAddr) -> bool {
        let now = self.clock.monotonic();
        let mut guesses = self.guesses.lock().unwrap_or_else(PoisonError::into_inner);
        let network = source_network(address);
        if let Some(known) = guesses.get_mut(&network)
            && known.forgotten_at > now
        {
            let is_past = known.count >= UNSUBSCRIBE_GUESSES_MAX;
            known.count += usize::from(!is_past);
            return is_past;
        }
        guesses.retain(|_, known| known.forgotten_at > now);
        if guesses.len() < UNSUBSCRIBE_GUESSERS_MAX {
            // All of it at once: a table that grows holds the old one and the new
            // one for a while.
            if guesses.capacity() == 0 {
                guesses.reserve(UNSUBSCRIBE_GUESSERS_MAX);
            }
            let first = Guesses {
                count: 1,
                forgotten_at: now + UNSUBSCRIBE_GUESSES_PERIOD,
            };
            guesses.insert(network, first);
        }
        false
    }

    /// Unsubscribes `of` if there is a place, which is free again when that is over,
    /// and says what came of it.
    async fn take(&self, of: Unsubscriber) -> UnsubscribeOutcome {
        let Ok(place) = Arc::clone(&self.places).try_acquire_owned() else {
            let outcome = UnsubscribeOutcome::Busy;
            self.site.happened(outcome);
            return outcome;
        };
        let site = Arc::clone(&self.site);
        let over = move |outcome| {
            drop(place);
            site.happened(outcome);
        };
        self.site.unsubscribe(of, Box::new(over)).await
    }
}

/// A scanner opens every link of a message: this changes nothing.
async fn show(
    State(links): State<Arc<UnsubscribeLinks>>,
    Extension(client): Extension<ClientAddress>,
    token: Result<Path<String>, PathRejection>,
) -> Response {
    match links.find(token, client).await {
        Ok(_) => page(StatusCode::OK, CatalogMessage::UnsubscribeAsks, true),
        Err(outcome) => {
            links.site.happened(outcome);
            answer(outcome)
        }
    }
}

/// The token alone decides: providers send the body as a form or in parts.
async fn unsubscribe(
    State(links): State<Arc<UnsubscribeLinks>>,
    Extension(client): Extension<ClientAddress>,
    token: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    match (links.find(token, client).await, body) {
        (Ok(of), Ok(_)) => answer(links.take(of).await),
        (Ok(_), Err(rejection)) => {
            links.site.happened(UnsubscribeOutcome::NotReceived);
            page(
                rejection.status(),
                CatalogMessage::UnsubscribeNotRead,
                false,
            )
        }
        (Err(outcome), _) => {
            links.site.happened(outcome);
            answer(outcome)
        }
    }
}

/// What `outcome` is answered with. Nothing tells who it was about, nor whether
/// they had asked before.
fn answer(outcome: UnsubscribeOutcome) -> Response {
    use CatalogMessage::{
        UnsubscribeDone, UnsubscribeLater, UnsubscribeNoSuchLink, UnsubscribeNotRead,
    };
    use UnsubscribeOutcome as Outcome;
    let (status, sentence) = match outcome {
        Outcome::Unsubscribed | Outcome::Again => (StatusCode::OK, UnsubscribeDone),
        Outcome::Forged | Outcome::NotKnown => (StatusCode::NOT_FOUND, UnsubscribeNoSuchLink),
        Outcome::TooManyForged => (StatusCode::TOO_MANY_REQUESTS, UnsubscribeLater),
        Outcome::Busy | Outcome::StoreFailed => (StatusCode::SERVICE_UNAVAILABLE, UnsubscribeLater),
        Outcome::NotReceived => (StatusCode::BAD_REQUEST, UnsubscribeNotRead),
    };
    let mut response = page(status, sentence, false);
    let retry_after = match status {
        StatusCode::TOO_MANY_REQUESTS => Some(UNSUBSCRIBE_GUESSES_PERIOD),
        StatusCode::SERVICE_UNAVAILABLE => Some(UNSUBSCRIBE_RETRY_AFTER),
        _ => None,
    };
    if let Some(after) = retry_after {
        let seconds = HeaderValue::from(after.as_secs());
        response.headers_mut().insert(header::RETRY_AFTER, seconds);
    }
    response
}

const STYLE: &str = "body{font:1.125rem/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;\
padding:0 1rem;color:#1a1a1a;background:#fff}button{font:inherit;padding:.5rem 1.25rem}\
@media (prefers-color-scheme:dark){body{color:#eee;background:#1a1a1a}}";

/// What the page may do. The hash is that of [`STYLE`]: a test of the binary,
/// which may hash, says so.
const POLICY: HeaderValue = HeaderValue::from_static(
    "default-src 'none'; style-src 'sha256-SDzIdZK8HlRoa4OwktO82LD44IN2mAtxAsgeCO7lUgM='; \
     form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
);

/// A page that says `sentence`, with the button that unsubscribes when it
/// `has_button`: it posts to the address of the page. Each sentence here is of the
/// catalog alone, with no parameter, so there is nothing to escape.
fn page(status: StatusCode, sentence: CatalogMessage<'static>, has_button: bool) -> Response {
    let (title, button) = (
        CatalogMessage::UnsubscribeTitle,
        CatalogMessage::UnsubscribeButton,
    );
    let form = match has_button {
        true => format!("<form method=\"post\"><button>{button}</button></form>\n"),
        false => String::new(),
    };
    let text = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n<title>{title}</title>\n\
         <style>{STYLE}</style>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n\
         <p>{sentence}</p>\n{form}</main>\n</body>\n</html>\n"
    );
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        ),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (ROBOTS, HeaderValue::from_static("noindex")),
    ];
    (status, headers, text).into_response()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tabellarius_types::ManualClock;
    use tabellarius_types::limits::UNSUBSCRIBE_GUESSERS_BYTES;
    use tabellarius_types::unsubscribe::UNSUBSCRIBE_PATH;

    use super::*;

    struct Nothing;

    impl UnsubscribeSite for Nothing {
        fn find(
            &self,
            _: UnsubscribeToken,
        ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, UnsubscribeOutcome>> + Send + '_>>
        {
            Box::pin(async { Err(UnsubscribeOutcome::NotKnown) })
        }

        fn unsubscribe(
            &self,
            _: Unsubscriber,
            _: Box<dyn FnOnce(UnsubscribeOutcome) + Send>,
        ) -> Pin<Box<dyn Future<Output = UnsubscribeOutcome> + Send + '_>> {
            Box::pin(async { UnsubscribeOutcome::Unsubscribed })
        }

        fn happened(&self, _: UnsubscribeOutcome) {}
    }

    #[test]
    fn the_route_is_where_the_links_lead() {
        assert_eq!(ROUTE.strip_suffix("{token}"), Some(UNSUBSCRIBE_PATH));
    }

    #[test]
    fn a_full_table_counts_no_other_network_and_forgets_those_whose_time_is_over() {
        let clock = Arc::new(ManualClock::new(0));
        let links = UnsubscribeLinks::new(Arc::new(Nothing), Arc::clone(&clock) as _);
        let network = |number: usize| {
            let number = u32::try_from(number).expect("small");
            IpAddr::V4(Ipv4Addr::from_bits((10 << 24) | (number << 8) | 1))
        };
        for number in 0..UNSUBSCRIBE_GUESSERS_MAX {
            assert!(!links.is_past_limit(network(number)));
        }
        for _ in 0..=UNSUBSCRIBE_GUESSES_MAX {
            assert!(!links.is_past_limit(network(UNSUBSCRIBE_GUESSERS_MAX)));
        }
        {
            let table = links.guesses.lock().expect("whole");
            // One slot in eight stays free, and each has a byte of its own.
            let slots = (table.capacity() / 7 * 8).next_power_of_two();
            let taken = slots * (size_of::<(IpAddr, Guesses)>() + 1);
            assert!(taken as u64 <= UNSUBSCRIBE_GUESSERS_BYTES, "{taken}");
            assert_eq!(table.len(), UNSUBSCRIBE_GUESSERS_MAX);
        }
        clock.elapse(UNSUBSCRIBE_GUESSES_PERIOD);
        assert!(!links.is_past_limit(network(0)));
        assert_eq!(links.guesses.lock().expect("whole").len(), 1);
    }
}

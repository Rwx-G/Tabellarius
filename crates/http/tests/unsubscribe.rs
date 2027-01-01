//! The links of List mail: what the page and the one request of each answer, to
//! whom, and that nothing else does.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use tabellarius_http::{
    ConnectionLimits, RouteClass, SecureWeb, UnsubscribeLinks, UnsubscribeSite, serve_connection,
};
use tabellarius_types::ManualClock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::catalog::CatalogMessage;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{
    UNSUBSCRIBE_BODY_MAX_BYTES, UNSUBSCRIBE_GUESSES_MAX, UNSUBSCRIBE_GUESSES_PERIOD,
    UNSUBSCRIBE_RETRY_AFTER, UNSUBSCRIBES_AT_ONCE,
};
use tabellarius_types::origin::WebOrigin;
use tabellarius_types::unsubscribe::{
    IdHolder, UNSUBSCRIBE_PATH, UnsubscribeOutcome, UnsubscribeToken, Unsubscriber,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::{Semaphore, watch};
use tower::ServiceExt;

const WEB_HOST: &str = "mail.example.com";
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
/// The MAC of a token of the site.
const MAC: [u8; UnsubscribeToken::MAC_BYTES] = [0xa5; UnsubscribeToken::MAC_BYTES];

/// The recipients of the tokens: one that is known, one that is not any more, and
/// one the store fails for.
const KNOWN: u64 = 1;
const FORGOTTEN: u64 = 2;
const STORE_FAILS: u64 = 3;

/// Each page says one sentence, and it is `message`.
fn assert_says(body: &str, message: CatalogMessage<'_>) {
    let sentence = format!("<p>{message}</p>");
    assert!(body.contains(&sentence), "{message:?}: {body}");
    assert_eq!(body.matches("<p>").count(), 1, "{body}");
}

fn token(recipient: u64, mac: [u8; UnsubscribeToken::MAC_BYTES]) -> String {
    let number = NonZeroU64::new(recipient).expect("not 0");
    let of = Unsubscriber {
        recipient: SendingRecipientId::from_allocated(number),
        delivery: DeliveryId::from_allocated(number),
    };
    let address = AddressKey::of("user01@example.net").expect("an address");
    let holder = IdHolder {
        identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
        address: &address,
    };
    UnsubscribeToken::signed(1, of, holder, |_| mac).to_string()
}

fn link(recipient: u64) -> String {
    format!("{UNSUBSCRIBE_PATH}{}", token(recipient, MAC))
}

fn forged() -> String {
    format!("{UNSUBSCRIBE_PATH}{}", token(KNOWN, [0; 16]))
}

/// More than ever go through the gate of a [`FakeSite`] at once.
const OPEN: u32 = 1_000;

struct FakeSite {
    /// How often each recipient unsubscribed.
    unsubscribed: Mutex<BTreeMap<u64, usize>>,
    outcomes: Mutex<Vec<UnsubscribeOutcome>>,
    /// What an unsubscribe waits for.
    gate: Semaphore,
    itself: Weak<Self>,
}

fn number(of: Unsubscriber) -> u64 {
    of.recipient.allocated().get()
}

impl UnsubscribeSite for FakeSite {
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, UnsubscribeOutcome>> + Send + '_>> {
        Box::pin(async move {
            match token.recipient().allocated().get() {
                FORGOTTEN => return Err(UnsubscribeOutcome::NotKnown),
                STORE_FAILS => return Err(UnsubscribeOutcome::StoreFailed),
                _ => {}
            }
            let address = AddressKey::of("user01@example.net").expect("an address");
            let holder = IdHolder {
                identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
                address: &address,
            };
            let of = token.verified(Some(holder), |_, mac| *mac == MAC);
            of.ok_or(UnsubscribeOutcome::Forged)
        })
    }

    fn unsubscribe(
        &self,
        of: Unsubscriber,
        over: Box<dyn FnOnce(UnsubscribeOutcome) + Send>,
    ) -> Pin<Box<dyn Future<Output = UnsubscribeOutcome> + Send + '_>> {
        let site = self.itself.upgrade().expect("it is there");
        let written = tokio::spawn(async move {
            let _through = site.gate.acquire().await.expect("open");
            let times = {
                let mut unsubscribed = site.unsubscribed.lock().unwrap();
                let times = unsubscribed.entry(number(of)).or_default();
                *times += 1;
                *times
            };
            let outcome = match times {
                1 => UnsubscribeOutcome::Unsubscribed,
                _ => UnsubscribeOutcome::Again,
            };
            over(outcome);
            outcome
        });
        Box::pin(async move { written.await.expect("it ends") })
    }

    fn happened(&self, outcome: UnsubscribeOutcome) {
        self.outcomes.lock().unwrap().push(outcome);
    }
}

struct Stage {
    site: Arc<FakeSite>,
    clock: Arc<ManualClock>,
    web: SecureWeb,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

impl Stage {
    fn new() -> Self {
        let site = Arc::new_cyclic(|itself| FakeSite {
            itself: Weak::clone(itself),
            unsubscribed: Mutex::default(),
            outcomes: Mutex::default(),
            gate: Semaphore::new(OPEN as usize),
        });
        let clock = Arc::new(ManualClock::new(0));
        let links = UnsubscribeLinks::new(Arc::clone(&site) as _, Arc::clone(&clock) as _);
        let routes = UnsubscribeLinks::routes(WebOrigin::of(&name(WEB_HOST)));
        let mut hosts = HostSet::new(name(WEB_HOST)).expect("short");
        let clients = [name("imap.example.org")].into();
        let added = hosts.add_domain(&name("example.org"), &clients);
        added.expect("short");
        let hosts = watch::Sender::new(Arc::new(hosts)).subscribe();
        let web = SecureWeb::new(hosts, Arc::new(|_| None));
        Self {
            site,
            clock,
            web: web.with_unsubscribe(routes.router(Arc::new(links))),
        }
    }

    fn served_to(&self, client: IpAddr) -> Router {
        self.web.after_handshake(Some(WEB_HOST), client)
    }

    async fn ask(&self, client: IpAddr, method: Method, path: &str) -> Answer {
        self.ask_with(client, method, path, &[], "").await
    }

    async fn ask_with(
        &self,
        client: IpAddr,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        request = request.header(header::HOST, WEB_HOST);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .body(Body::from(body.to_owned()))
            .expect("a request");
        let answer = self.served_to(client).oneshot(request);
        let (parts, body) = answer.await.expect("answered").into_parts();
        let body = to_bytes(body, 100_000).await.expect("read");
        Answer {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).expect("text"),
        }
    }

    async fn post(&self, path: &str) -> StatusCode {
        self.ask(CLIENT, Method::POST, path).await.status
    }

    fn outcomes(&self) -> Vec<UnsubscribeOutcome> {
        std::mem::take(&mut *self.site.outcomes.lock().unwrap())
    }

    fn unsubscribed(&self) -> Vec<u64> {
        let unsubscribed = self.site.unsubscribed.lock().unwrap();
        unsubscribed.keys().copied().collect()
    }
}

/// A post of a provider has neither the header of the guard nor an `Origin`, or
/// one of somebody else; and no cookie matters.
#[tokio::test]
async fn one_request_unsubscribes_whatever_else_it_says() {
    let form = "application/x-www-form-urlencoded";
    let parts = "multipart/form-data; boundary=b";
    let in_parts = "--b\r\nContent-Disposition: form-data; name=\"List-Unsubscribe\"\r\n\r\n\
                    One-Click\r\n--b--\r\n";
    let longest = "a".repeat(UNSUBSCRIBE_BODY_MAX_BYTES);
    for (headers, body) in [
        (&[][..], ""),
        (&[("content-type", form)], "List-Unsubscribe=One-Click"),
        (&[("content-type", parts)], in_parts),
        (&[("content-type", form)], "List-Unsubscribe=Nothing"),
        (&[("content-type", "text/plain")], &longest),
        (
            &[
                ("origin", "https://attacker.example"),
                ("cookie", "session=right"),
                ("authorization", "Bearer a"),
            ],
            "",
        ),
        (&[("origin", "null")], ""),
    ] {
        let stage = Stage::new();
        let (method, path) = (Method::POST, link(KNOWN));
        let first = stage
            .ask_with(CLIENT, method.clone(), &path, headers, body)
            .await;
        assert_eq!(first.status, StatusCode::OK, "{headers:?}");
        for name in [header::SET_COOKIE, header::LOCATION] {
            assert!(!first.headers.contains_key(name));
        }
        // Nothing tells that it was so before.
        let again = stage.ask_with(CLIENT, method, &path, headers, body).await;
        assert_eq!((again.status, &again.body), (first.status, &first.body));
        assert_eq!(again.headers, first.headers);
        assert!(!first.body.contains("<form"), "nothing is left to do");
        assert_says(&first.body, CatalogMessage::UnsubscribeDone);
        let expected = [UnsubscribeOutcome::Unsubscribed, UnsubscribeOutcome::Again];
        assert_eq!(stage.outcomes(), expected);
        assert_eq!(stage.unsubscribed(), [KNOWN]);
    }
}

#[tokio::test]
async fn a_link_that_is_opened_changes_nothing_and_shows_one_button() {
    let stage = Stage::new();
    let shown = stage.ask(CLIENT, Method::GET, &link(KNOWN)).await;
    assert_eq!(shown.status, StatusCode::OK);
    let body = &shown.body;
    assert_eq!(body.matches("<button>").count(), 1, "{body}");
    assert_says(body, CatalogMessage::UnsubscribeAsks);
    assert!(body.contains("<form method=\"post\">"), "{body}");
    // Nothing of whom it is of, and nothing that is loaded.
    for none in [
        "<script",
        "src=",
        "href=",
        "http",
        "url(",
        &token(KNOWN, MAC),
    ] {
        assert!(!body.contains(none), "{none}: {body}");
    }
    let policy = shown.headers[header::CONTENT_SECURITY_POLICY].to_str();
    let policy = policy.expect("text");
    for directive in [
        "default-src 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "style-src 'sha256-",
    ] {
        assert!(policy.contains(directive), "{policy}");
    }
    assert!(!policy.contains("unsafe") && !policy.contains("script-src"));
    for (name, value) in [
        ("content-type", "text/html; charset=utf-8"),
        ("x-robots-tag", "noindex"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
    ] {
        assert_eq!(shown.headers[name], value);
    }
    let head = stage.ask(CLIENT, Method::HEAD, &link(KNOWN)).await;
    assert_eq!((head.status, head.body.as_str()), (StatusCode::OK, ""));
    let upper = link(KNOWN)
        .to_uppercase()
        .replace("/UNSUBSCRIBE/", UNSUBSCRIBE_PATH);
    let upper = stage.ask(CLIENT, Method::GET, &upper).await;
    assert_eq!(upper.status, StatusCode::OK, "in any case");
    assert_eq!(stage.unsubscribed(), [0; 0]);
    assert_eq!(stage.outcomes(), []);
}

#[tokio::test]
async fn whatever_is_no_link_of_this_server_has_the_same_answer() {
    let stage = Stage::new();
    let mut answers = Vec::new();
    for (path, outcome) in [
        (forged(), UnsubscribeOutcome::Forged),
        (link(FORGOTTEN), UnsubscribeOutcome::NotKnown),
        (format!("{UNSUBSCRIBE_PATH}a"), UnsubscribeOutcome::Forged),
        (format!("{UNSUBSCRIBE_PATH}%ff"), UnsubscribeOutcome::Forged),
        // As a mail address has it.
        (
            link(KNOWN).replace(UNSUBSCRIBE_PATH, "/unsubscribe/u+"),
            UnsubscribeOutcome::Forged,
        ),
    ] {
        for method in [Method::GET, Method::POST] {
            let answer = stage.ask(CLIENT, method.clone(), &path).await;
            assert_eq!(stage.outcomes(), [outcome], "{method} {path}");
            answers.push((answer.status, answer.headers, answer.body));
        }
    }
    assert_eq!(answers[0].0, StatusCode::NOT_FOUND);
    assert!(!answers[0].2.contains("<form"));
    assert_says(&answers[0].2, CatalogMessage::UnsubscribeNoSuchLink);
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    for path in [
        "/unsubscribe",
        "/unsubscribe/",
        &format!("{}/a", link(KNOWN)),
    ] {
        let absent = stage.ask(CLIENT, Method::GET, path).await;
        assert_eq!(absent.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(stage.unsubscribed(), [0; 0]);
}

#[tokio::test]
async fn a_body_that_is_too_long_changes_nothing() {
    let stage = Stage::new();
    let body = "a".repeat(UNSUBSCRIBE_BODY_MAX_BYTES + 1);
    let path = link(KNOWN);
    let refused = stage
        .ask_with(CLIENT, Method::POST, &path, &[], &body)
        .await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_says(&refused.body, CatalogMessage::UnsubscribeNotRead);
    assert_eq!(stage.unsubscribed(), [0; 0]);
    assert_eq!(stage.outcomes(), [UnsubscribeOutcome::NotReceived]);
}

/// What a client sends before it leaves is no request.
#[tokio::test]
async fn a_body_that_never_ends_changes_nothing() {
    let limits = ConnectionLimits {
        header_bytes: 8 * 1024,
        headers: 8,
        body_bytes: UNSUBSCRIBE_BODY_MAX_BYTES,
        header_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        write_stall: Duration::from_secs(5),
    };
    let stage = Stage::new();
    let (mut client, server) = duplex(64 * 1024);
    let router = stage.served_to(CLIENT);
    let served = tokio::spawn(serve_connection(server, router, limits, Default::default()));
    let path = link(KNOWN);
    let begun =
        format!("POST {path} HTTP/1.1\r\nHost: {WEB_HOST}\r\nContent-Length: 10\r\n\r\nList");
    client.write_all(begun.as_bytes()).await.expect("sent");
    client.shutdown().await.expect("closed");
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.expect("read");
    let _ = served.await.expect("no panic");
    let answer = String::from_utf8(answer).expect("text");
    assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(stage.unsubscribed(), [0; 0]);
}

#[tokio::test]
async fn a_store_that_fails_has_the_client_come_again() {
    let stage = Stage::new();
    let after = UNSUBSCRIBE_RETRY_AFTER.as_secs().to_string();
    for method in [Method::GET, Method::POST] {
        let failed = stage.ask(CLIENT, method, &link(STORE_FAILS)).await;
        assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failed.headers[header::RETRY_AFTER], after);
        assert_says(&failed.body, CatalogMessage::UnsubscribeLater);
        assert_eq!(stage.outcomes(), [UnsubscribeOutcome::StoreFailed]);
    }
}

#[tokio::test]
async fn no_other_method_and_no_other_host_has_the_route() {
    let stage = Stage::new();
    for method in [Method::PUT, Method::DELETE, Method::PATCH, Method::OPTIONS] {
        let refused = stage.ask(CLIENT, method, &link(KNOWN)).await;
        assert_eq!(refused.status, StatusCode::METHOD_NOT_ALLOWED);
    }
    let of = |handshake: Option<&str>, host: &str| {
        let router = stage.web.after_handshake(handshake, CLIENT);
        let request = Request::post(link(KNOWN)).header(header::HOST, host);
        let request = request.body(Body::empty()).expect("a request");
        async move { router.oneshot(request).await.expect("answered").status() }
    };
    let (absent, misdirected) = (StatusCode::NOT_FOUND, StatusCode::MISDIRECTED_REQUEST);
    for (host, expected) in [
        ("content.mail.example.com", absent),
        ("mta-sts.example.org", absent),
        ("imap.example.org", absent),
        ("other.example", misdirected),
    ] {
        assert_eq!(of(Some(host), host).await, expected, "{host}");
        // Nor by the name of one in the connection of another.
        assert_eq!(of(Some(host), WEB_HOST).await, misdirected, "{host}");
        assert_eq!(of(Some(WEB_HOST), host).await, misdirected, "{host}");
    }
    assert_eq!(of(None, WEB_HOST).await, misdirected);
    assert_eq!(stage.unsubscribed(), [0; 0]);
}

/// Whoever writes the host another way means the same one (RFC 9110, section
/// 4.2.3): their request does what the recipient asked for.
#[tokio::test]
async fn the_host_has_any_case_and_may_have_the_port_of_https() {
    for (host, expected) in [
        ("MAIL.Example.COM", StatusCode::OK),
        ("mail.example.com:443", StatusCode::OK),
        ("mail.example.com:8443", StatusCode::MISDIRECTED_REQUEST),
        ("mail.example.com:80", StatusCode::MISDIRECTED_REQUEST),
    ] {
        for method in [Method::GET, Method::POST] {
            let stage = Stage::new();
            let request = Request::builder().method(&method).uri(link(KNOWN));
            let request = request.header(header::HOST, host).body(Body::empty());
            let answer = stage.served_to(CLIENT).oneshot(request.expect("one"));
            let status = answer.await.expect("answered").status();
            assert_eq!(status, expected, "{method} {host}");
            let has_asked = method == Method::POST && status == StatusCode::OK;
            assert_eq!(stage.unsubscribed().len(), usize::from(has_asked));
        }
    }
}

/// The noise of one network is turned away, and nobody who has a link is.
#[tokio::test]
async fn a_network_has_so_many_bad_tokens_and_its_right_ones_always_pass() {
    let stage = Stage::new();
    let neighbour = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    let elsewhere = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let forged = forged();
    for turn in 0..UNSUBSCRIBE_GUESSES_MAX {
        let (method, client) = match turn % 2 {
            0 => (Method::GET, CLIENT),
            _ => (Method::POST, neighbour),
        };
        let refused = stage.ask(client, method, &forged).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND);
    }
    for client in [CLIENT, neighbour] {
        let refused = stage.ask(client, Method::POST, &forged).await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers.contains_key(header::RETRY_AFTER));
    }
    // Another answer would tell which ids there are.
    let too_many = stage.post(&link(FORGOTTEN)).await;
    assert_eq!(too_many, StatusCode::TOO_MANY_REQUESTS);
    let other = stage.ask(elsewhere, Method::POST, &forged).await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    stage.outcomes();

    // A large provider asks for thousands from one address.
    for _ in 0..2 * UNSUBSCRIBE_GUESSES_MAX {
        assert_eq!(stage.post(&link(KNOWN)).await, StatusCode::OK);
    }
    stage.clock.elapse(UNSUBSCRIBE_GUESSES_PERIOD);
    for turn in 0..=UNSUBSCRIBE_GUESSES_MAX {
        let path = [link(FORGOTTEN), forged.clone()][turn % 2].clone();
        let expected = match turn < UNSUBSCRIBE_GUESSES_MAX {
            true => StatusCode::NOT_FOUND,
            false => StatusCode::TOO_MANY_REQUESTS,
        };
        assert_eq!(stage.post(&path).await, expected, "{turn}");
    }
}

#[tokio::test]
async fn so_many_are_written_at_once_and_the_next_one_comes_again() {
    let stage = Stage::new();
    let closed = stage.site.gate.try_acquire_many(OPEN).expect("open");
    let (method, path) = (Method::POST, link(KNOWN));
    let mut waiting: Vec<_> = (0..UNSUBSCRIBES_AT_ONCE)
        .map(|_| Box::pin(stage.ask(CLIENT, method.clone(), &path)))
        .collect();
    for asked in &mut waiting {
        let early = tokio::time::timeout(Duration::from_millis(5), asked.as_mut()).await;
        assert!(early.is_err(), "it waits for the store");
    }
    let refused = stage.ask(CLIENT, method.clone(), &path).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(stage.outcomes(), [UnsubscribeOutcome::Busy]);
    // The page needs no place.
    let shown = stage.ask(CLIENT, Method::GET, &path).await;
    assert_eq!(shown.status, StatusCode::OK);

    drop(closed);
    for asked in waiting {
        assert_eq!(asked.await.status, StatusCode::OK);
    }
    assert_eq!(stage.post(&path).await, StatusCode::OK);
}

/// What they asked for goes on, so it has its place until then, and it counts.
#[tokio::test]
async fn one_whose_client_goes_away_keeps_its_place_and_is_counted_once_it_is_over() {
    let stage = Stage::new();
    let closed = stage.site.gate.try_acquire_many(OPEN).expect("open");
    let (method, path) = (Method::POST, link(KNOWN));
    for _ in 0..UNSUBSCRIBES_AT_ONCE {
        let asked = stage.ask(CLIENT, method.clone(), &path);
        let gone = tokio::time::timeout(Duration::from_millis(5), asked).await;
        assert!(gone.is_err(), "it waits for the store");
    }
    assert_eq!(stage.outcomes(), []);
    let refused = tokio::time::timeout(Duration::from_secs(5), stage.post(&path)).await;
    assert_eq!(refused, Ok(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(stage.outcomes(), [UnsubscribeOutcome::Busy]);

    drop(closed);
    let all_are_over = async {
        while stage.site.outcomes.lock().unwrap().len() < UNSUBSCRIBES_AT_ONCE {
            tokio::task::yield_now().await;
        }
    };
    let all_are_over = tokio::time::timeout(Duration::from_secs(5), all_are_over).await;
    all_are_over.expect("each is counted");
    let mut expected = vec![UnsubscribeOutcome::Again; UNSUBSCRIBES_AT_ONCE];
    expected[0] = UnsubscribeOutcome::Unsubscribed;
    assert_eq!(stage.outcomes(), expected);
    assert_eq!(stage.post(&path).await, StatusCode::OK);
}

/// A page of somebody else can have a browser send such a change: there is one,
/// and the token says all of it.
#[test]
fn one_change_alone_has_a_signed_address() {
    let routes = UnsubscribeLinks::routes(WebOrigin::of(&name(WEB_HOST)));
    let signed = |method: &Method| {
        let routes = routes.routes().iter();
        let of_it = routes.filter(|route| route.method == *method);
        of_it
            .map(|route| (route.path, route.class))
            .collect::<Vec<_>>()
    };
    let only = [("/unsubscribe/{token}", RouteClass::SignedUrl)];
    assert_eq!(signed(&Method::POST), only);
    assert_eq!(signed(&Method::GET), only);
    assert_eq!(routes.routes().len(), 2);
}

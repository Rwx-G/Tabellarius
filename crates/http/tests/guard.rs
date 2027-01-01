//! What the guard of the routes of a browser lets through, and the pages.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::Response;
use tabellarius_http::{
    ConnectionLimits, GuardedRoute, GuardedRouter, GuardedRoutes, NONCE_PLACE, PageFile, Pages,
    REQUEST_HEADER, RouteClass, problem, serve_connection,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::origin::WebOrigin;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:8725";
const OURS: &str = "http://127.0.0.1:8725";
/// The other origin of the server.
const OTHER_HOST: &str = "127.0.0.1:325";
const OTHER: &str = "http://127.0.0.1:325";

const SIGNED: &str = "/signed/{token}";
/// A path whose change is not signed, though its page is.
const MIXED: &str = "/mixed/{token}";

/// How often a handler ran.
type Runs = Arc<AtomicUsize>;

#[derive(Clone)]
struct Found(&'static str);

async fn anybody(State(runs): State<Runs>) -> &'static str {
    runs.fetch_add(1, Ordering::Relaxed);
    "anybody"
}

async fn somebody(State(runs): State<Runs>, Extension(Found(who)): Extension<Found>) -> String {
    runs.fetch_add(1, Ordering::Relaxed);
    who.to_owned()
}

fn routes() -> GuardedRoutes<Runs> {
    let find = |headers: &HeaderMap, extensions: &mut axum::http::Extensions| {
        let shown = headers.get(header::COOKIE);
        if shown.is_none_or(|cookie| cookie != "session=right") {
            return Err(problem(StatusCode::UNAUTHORIZED, None));
        }
        extensions.insert(Found("somebody"));
        Ok(())
    };
    let origins = [8725, 325].map(WebOrigin::loopback).to_vec();
    GuardedRoutes::new(origins, Arc::new(find))
        .get("/page", RouteClass::Public, anybody)
        .post("/open", RouteClass::PreSession, anybody)
        .get("/both", RouteClass::Session, somebody)
        .post("/both", RouteClass::Session, somebody)
        .get(SIGNED, RouteClass::SignedUrl, anybody)
        .post(SIGNED, RouteClass::SignedUrl, anybody)
        .get(MIXED, RouteClass::SignedUrl, anybody)
        .post(MIXED, RouteClass::PreSession, anybody)
}

struct Site {
    router: GuardedRouter,
    runs: Runs,
}

fn site() -> Site {
    let runs = Runs::default();
    Site {
        router: routes().router(Arc::clone(&runs)),
        runs,
    }
}

impl Site {
    async fn ask(&self, method: &Method, path: &str, headers: &[(&str, &str)]) -> Response {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::empty()).expect("a request");
        self.router.clone().oneshot(request).await.expect("served")
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::Relaxed)
    }
}

const COOKIE: (&str, &str) = ("cookie", "session=right");
const AT_US: (&str, &str) = ("host", HOST);
const FROM_US: (&str, &str) = ("origin", OURS);
const ASKED: (&str, &str) = ("tabellarius-request", "1");

#[tokio::test]
async fn a_change_needs_the_header_and_the_origin_with_a_cookie_or_without() {
    assert_eq!(ASKED.0, REQUEST_HEADER.as_str());
    let site = site();
    let wrong: [&[(&str, &str)]; 10] = [
        &[],
        &[ASKED],
        &[FROM_US],
        &[ASKED, ("origin", "null")],
        &[ASKED, ("origin", "http://127.0.0.1:8726")],
        &[ASKED, ("origin", "https://127.0.0.1:8725")],
        // Whoever has the one port may not have the other.
        &[ASKED, ("origin", OTHER)],
        &[ASKED, FROM_US, FROM_US],
        &[ASKED, ASKED, FROM_US],
        &[("tabellarius-request", "0"), FROM_US],
    ];
    for GuardedRoute {
        method,
        path,
        class,
    } in routes().routes()
    {
        if method.is_safe() || *class == RouteClass::SignedUrl {
            continue;
        }
        for wrong in wrong {
            for cookie in [&[][..], &[COOKIE]] {
                let headers = [&[AT_US], wrong, cookie].concat();
                let refused = site.ask(method, path, &headers).await;
                assert_eq!(
                    refused.status(),
                    StatusCode::FORBIDDEN,
                    "{path} {headers:?}"
                );
            }
        }
    }
    assert_eq!(site.runs(), 0, "a handler ran");
    let done = site.ask(&Method::POST, "/both", &[AT_US, ASKED, FROM_US, COOKIE]);
    assert_eq!(done.await.status(), StatusCode::OK);
    let done = site.ask(&Method::POST, "/open", &[AT_US, ASKED, FROM_US]);
    assert_eq!(done.await.status(), StatusCode::OK);
    let there = [("host", OTHER_HOST), ASKED];
    let from = async |origin| {
        let headers = [&there[..], &[("origin", origin)]].concat();
        site.ask(&Method::POST, "/open", &headers).await.status()
    };
    assert_eq!(from(OTHER).await, StatusCode::OK);
    assert_eq!(from(OURS).await, StatusCode::FORBIDDEN);
}

/// The token in the address says all of it, so a page of anybody may ask. The host
/// has to be ours still.
#[tokio::test]
async fn a_change_with_a_signed_address_needs_neither() {
    let site = site();
    for headers in [
        &[AT_US][..],
        &[AT_US, ("origin", "https://attacker.example")],
    ] {
        let done = site.ask(&Method::POST, "/signed/a", headers).await;
        assert_eq!(done.status(), StatusCode::OK);
        let no_method = site.ask(&Method::PUT, "/signed/a", headers).await;
        assert_eq!(no_method.status(), StatusCode::METHOD_NOT_ALLOWED);
        for path in ["/signed/a/b", "/signed", "/mixed/a"] {
            let refused = site.ask(&Method::POST, path, headers).await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
        }
    }
    assert_eq!(site.runs(), 2);
    for (host, status) in [
        (
            &[("host", "attacker.example")][..],
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (&[], StatusCode::BAD_REQUEST),
    ] {
        let refused = site.ask(&Method::POST, "/signed/a", host).await;
        assert_eq!(refused.status(), status);
    }
    assert_eq!(site.runs(), 2);
}

/// The guard stands before what does not exist too, whatever the method.
#[tokio::test]
async fn a_change_to_nowhere_is_guarded_as_well() {
    let site = site();
    for method in [Method::DELETE, Method::PUT, Method::PATCH, Method::POST] {
        for path in ["/both", "/nowhere"] {
            let refused = site.ask(&method, path, &[AT_US, COOKIE]).await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        }
    }
    let headers = [AT_US, ASKED, FROM_US, COOKIE];
    let nowhere = site.ask(&Method::POST, "/nowhere", &headers).await;
    assert_eq!(nowhere.status(), StatusCode::NOT_FOUND);
    let no_method = site.ask(&Method::DELETE, "/both", &headers).await;
    assert_eq!(no_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(site.runs(), 0);
}

#[tokio::test]
async fn a_route_answers_whom_its_class_names() {
    let site = site();
    for GuardedRoute {
        method,
        path,
        class,
    } in routes().routes()
    {
        let headers = [AT_US, ASKED, FROM_US];
        let without = site.ask(method, path, &headers).await.status();
        let headers = [AT_US, ASKED, FROM_US, ("cookie", "session=wrong")];
        let wrong = site.ask(method, path, &headers).await.status();
        let expected = match class {
            RouteClass::Session => StatusCode::UNAUTHORIZED,
            RouteClass::PreSession | RouteClass::Public | RouteClass::SignedUrl => StatusCode::OK,
        };
        assert_eq!((without, wrong), (expected, expected), "{method} {path}");
    }
    let found = site.ask(&Method::GET, "/both", &[AT_US, COOKIE]).await;
    let found = to_bytes(found.into_body(), 100).await.expect("read");
    assert_eq!(&found[..], b"somebody");
}

/// A name of somebody else may lead to the loopback address.
#[tokio::test]
async fn another_host_is_not_ours() {
    let site = site();
    let misdirected = StatusCode::MISDIRECTED_REQUEST;
    for (hosts, status) in [
        (&[("host", "localhost:8725")][..], misdirected),
        (&[("host", "127.0.0.1")], misdirected),
        (&[("host", "attacker.example:8725")], misdirected),
        (&[], StatusCode::BAD_REQUEST),
        (&[AT_US, AT_US], StatusCode::BAD_REQUEST),
        (&[("host", "127.0.0.1:80")], misdirected),
        (&[AT_US], StatusCode::OK),
    ] {
        let response = site.ask(&Method::GET, "/page", hosts).await;
        assert_eq!(response.status(), status, "{hosts:?}");
    }
    let whole = site.ask(&Method::GET, "http://attacker.example/page", &[AT_US]);
    assert_eq!(whole.await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn every_answer_is_kept_nowhere() {
    let site = site();
    for path in ["/page", "/both", "/nowhere"] {
        for hosts in [&[AT_US][..], &[]] {
            let response = site.ask(&Method::GET, path, hosts).await;
            let headers = response.headers();
            for (name, value) in [
                ("cache-control", "no-store"),
                ("referrer-policy", "no-referrer"),
                ("x-content-type-options", "nosniff"),
                ("cross-origin-resource-policy", "same-origin"),
            ] {
                assert_eq!(headers[name], value, "{path}");
            }
            let policy = headers["content-security-policy"].to_str().expect("text");
            assert!(policy.contains("frame-ancestors 'none'"));
        }
    }
}

/// What is answered in the place of a route is as private as the route. A request
/// that never gets to one is answered without a body.
#[tokio::test(start_paused = true)]
async fn what_the_connection_answers_is_private_or_empty() {
    let limits = ConnectionLimits {
        header_bytes: 8 * 1024,
        headers: 8,
        body_bytes: 16,
        header_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(1),
        write_stall: Duration::from_secs(5),
    };
    let asks = |method: &str, path: &str, rest: &str| {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {OURS}\r\n\
             Tabellarius-Request: 1\r\nConnection: close\r\n{rest}"
        )
    };
    for (request, status, has_body) in [
        (asks("GET", "/slow", "\r\n"), 503, true),
        (
            asks(
                "POST",
                "/reads",
                &format!("Content-Length: 99\r\n\r\n{}", "a".repeat(99)),
            ),
            413,
            true,
        ),
        (
            asks("GET", "/slow", &format!("{}\r\n", "A: b\r\n".repeat(9))),
            431,
            false,
        ),
        ("NONSENSE\r\n\r\n".to_owned(), 400, false),
    ] {
        let router =
            GuardedRoutes::<()>::new(vec![WebOrigin::loopback(8725)], Arc::new(|_, _| Ok(())))
                .get("/slow", RouteClass::Public, async || {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                })
                .post("/reads", RouteClass::PreSession, async |body: String| body)
                .router(());
        let (mut client, server) = duplex(64 * 1024);
        let served = tokio::spawn(serve_connection(server, router, limits, Default::default()));
        client.write_all(request.as_bytes()).await.expect("sent");
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.expect("read");
        let _ = served.await.expect("no panic");
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head");
        assert_eq!(!body.is_empty(), has_body, "{answer}");
        for private in [
            "content-security-policy: default-src 'none'",
            "cache-control: no-store",
        ] {
            assert_eq!(head.contains(private), has_body, "{answer}");
        }
    }
}

const PAGES: Pages = Pages {
    shell: "<script nonce=\"TABELLARIUS-CSP-NONCE\" src=\"/assets/a.js\"></script>",
    files: &[PageFile {
        name: "a.js",
        media_type: "text/javascript",
        plain: b"plain",
        gzip: b"gzip",
        brotli: b"brotli",
    }],
};

#[tokio::test]
async fn the_shell_has_the_nonce_of_its_policy() {
    let host = DomainName::parse("content.mail.example.com").expect("a name");
    let shell = PAGES.shell("abc123", &host);
    let policy = shell.headers()["content-security-policy"].to_str();
    let policy = policy.expect("text").to_owned();
    let directives: Vec<&str> = policy.split("; ").collect();
    for directive in [
        "default-src 'none'",
        "script-src 'nonce-abc123'",
        "frame-src https://content.mail.example.com",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "require-trusted-types-for 'script'",
        "trusted-types svelte-trusted-html",
    ] {
        assert!(directives.contains(&directive), "{directive}");
    }
    assert!(!policy.contains("unsafe"));
    assert_eq!(shell.headers()["cross-origin-opener-policy"], "same-origin");
    let body = to_bytes(shell.into_body(), 1_000).await.expect("read");
    let body = std::str::from_utf8(&body).expect("text");
    assert!(body.contains("nonce=\"abc123\"") && !body.contains(NONCE_PLACE));
}

#[tokio::test]
async fn a_file_is_sent_in_a_form_the_client_takes() {
    for (accepted, bytes, coding) in [
        (None, "plain", None),
        (Some("identity"), "plain", None),
        (Some("gzip, deflate"), "gzip", Some("gzip")),
        (Some("gzip, deflate, br, zstd"), "brotli", Some("br")),
        (Some("br;q=0, gzip;q=0.5"), "gzip", Some("gzip")),
        (Some("br; q=0.000"), "plain", None),
        (Some("*"), "plain", None),
    ] {
        let mut headers = HeaderMap::new();
        if let Some(accepted) = accepted {
            let value = accepted.parse().expect("a value");
            headers.insert(header::ACCEPT_ENCODING, value);
        }
        let file = PAGES.file("a.js", &headers);
        let sent = file.headers();
        let found = sent.get("content-encoding");
        assert_eq!(found.and_then(|found| found.to_str().ok()), coding);
        assert_eq!(sent["content-type"], "text/javascript");
        assert!(
            sent["cache-control"]
                .to_str()
                .expect("text")
                .contains("immutable")
        );
        assert_eq!(sent["vary"], "accept-encoding");
        let body = to_bytes(file.into_body(), 100).await.expect("read");
        assert_eq!(&body[..], bytes.as_bytes(), "{accepted:?}");
    }
    let missing = PAGES.file("b.js", &HeaderMap::new());
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

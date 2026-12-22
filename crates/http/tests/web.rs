//! What port 80 and HTTPS answer.

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, Version, header};
use tabellarius_acme::HttpChallenges;
use tabellarius_http::{plain_web, secure_web};
use tabellarius_types::host::{DomainName, HostSet};
use tokio::sync::watch;
use tower::ServiceExt;

const MAIL: &str = "mail.example.com";

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

/// The status, the location and the body of the answer to a request of
/// `target` with the `Host` header `host`.
async fn ask(
    router: &Router,
    method: Method,
    target: &str,
    host: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let mut request = Request::builder().method(method).uri(target);
    if let Some(host) = host {
        request = request.header(header::HOST, host);
    }
    let request = request.body(Body::empty()).expect("a request");
    let response = router.clone().oneshot(request).await.expect("answered");
    let location = response.headers().get(header::LOCATION);
    let location = location.map(|value| value.to_str().expect("text").to_owned());
    let status = response.status();
    let body = to_bytes(response.into_body(), 4096).await.expect("read");
    let body = String::from_utf8(body.to_vec()).expect("text");
    (status, location, body)
}

#[tokio::test]
async fn port_80_answers_the_challenges_in_progress_alone() {
    let challenges = Arc::new(HttpChallenges::default());
    let hosts = watch::Sender::new(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    let web = plain_web(Arc::clone(&challenges), hosts.subscribe());
    let held = challenges.answer("the-token", "the-token.thumbprint");
    let path = "/.well-known/acme-challenge/the-token";
    // The host is not looked at: the token is what is asked for.
    for host in [MAIL, "192.0.2.1"] {
        let answered = ask(&web, Method::GET, path, Some(host)).await;
        let expected = "the-token.thumbprint".to_owned();
        assert_eq!(answered, (StatusCode::OK, None, expected));
    }
    for other in ["other", "%ff", "the-token%ff"] {
        let other = format!("/.well-known/acme-challenge/{other}");
        let (status, location, _) = ask(&web, Method::GET, &other, Some(MAIL)).await;
        assert_eq!((status, location), (StatusCode::NOT_FOUND, None), "{other}");
    }
    drop(held);
    let (status, ..) = ask(&web, Method::GET, path, Some(MAIL)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn port_80_redirects_the_names_of_the_server_and_refuses_others() {
    let hosts = watch::Sender::new(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    let web = plain_web(Arc::default(), hosts.subscribe());
    let page = "https://mail.example.com/a/page?b=c%20d";
    for (target, host, expected) in [
        ("/a/page?b=c%20d", Some(MAIL), Some(page)),
        ("/a/page?b=c%20d", Some("MAIL.example.com:80"), Some(page)),
        (
            "http://mail.example.com/a/page?b=c%20d",
            Some("other.example.net"),
            Some(page),
        ),
        (
            "/",
            Some("content.mail.example.com"),
            Some("https://content.mail.example.com/"),
        ),
        ("*", Some(MAIL), Some("https://mail.example.com/")),
        (
            "//other.example.net/",
            Some(MAIL),
            Some("https://mail.example.com//other.example.net/"),
        ),
        (
            "/.well-known/acme-challenge/",
            Some(MAIL),
            Some("https://mail.example.com/.well-known/acme-challenge/"),
        ),
        ("/", Some("other.example.net"), None),
        ("/", Some("imap.example.org"), None),
        ("/", Some("192.0.2.1"), None),
        ("/", Some("mail.example.com@other.example.net"), None),
    ] {
        let (status, location, _) = ask(&web, Method::GET, target, host).await;
        assert_eq!(location.as_deref(), expected, "{target} {host:?}");
        let expected = expected.map_or(StatusCode::MISDIRECTED_REQUEST, |_| {
            StatusCode::PERMANENT_REDIRECT
        });
        assert_eq!(status, expected, "{target} {host:?}");
    }

    // The set is read at each request.
    let mut more = HostSet::clone(&hosts.borrow());
    let client = name("imap.example.org");
    more.add_domain(&name("example.org"), &[client].into())
        .expect("short");
    hosts.send_replace(Arc::new(more));
    let (status, ..) = ask(&web, Method::POST, "/", Some("imap.example.org")).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
}

#[tokio::test]
async fn a_request_names_one_host() {
    let hosts = watch::Sender::new(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    let challenges = Arc::new(HttpChallenges::default());
    let _held = challenges.answer("token", "response");
    let plain = plain_web(challenges, hosts.subscribe());
    let challenge = "/.well-known/acme-challenge/token";
    let (redirected, misdirected) = (
        StatusCode::PERMANENT_REDIRECT,
        StatusCode::MISDIRECTED_REQUEST,
    );
    let bad = StatusCode::BAD_REQUEST;
    for (router, target, version, named, expected) in [
        (&plain, "/", Version::HTTP_11, &[][..], bad),
        (&plain, "/", Version::HTTP_11, &[MAIL], redirected),
        (&plain, "/", Version::HTTP_11, &[MAIL, MAIL], bad),
        (&plain, challenge, Version::HTTP_11, &[], bad),
        (
            &plain,
            "http://mail.example.com/",
            Version::HTTP_11,
            &[],
            bad,
        ),
        (&secure_web(), "/", Version::HTTP_11, &[], bad),
        // Which has no such header.
        (&plain, "/", Version::HTTP_10, &[], misdirected),
        (&plain, challenge, Version::HTTP_10, &[], StatusCode::OK),
    ] {
        let mut request = Request::builder().uri(target).version(version);
        for host in named {
            request = request.header(header::HOST, *host);
        }
        let request = request.body(Body::empty()).expect("a request");
        let response = router.clone().oneshot(request).await.expect("answered");
        assert_eq!(
            response.status(),
            expected,
            "{target} {version:?} {named:?}"
        );
    }
}

#[tokio::test]
async fn https_has_no_page_yet() {
    for target in [
        "/",
        "/.well-known/acme-challenge/token",
        "/api/v1/admin/status",
    ] {
        let (status, ..) = ask(&secure_web(), Method::GET, target, Some(MAIL)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
    }
}

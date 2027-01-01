//! What port 80 and HTTPS answer.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, Version, header};
use tabellarius_acme::HttpChallenges;
use tabellarius_http::{MtaStsPolicy, SecureWeb, plain_web};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::mta_sts::MtaStsMode;
use tokio::sync::watch;
use tower::ServiceExt;

const MAIL: &str = "mail.example.com";
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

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

/// A URL of the content host that was asked for in the clear is not repeated,
/// kept or told to anybody.
#[tokio::test]
async fn port_80_says_nothing_of_the_paths_of_the_content_host() {
    let hosts = watch::Sender::new(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    let challenges = Arc::new(HttpChallenges::default());
    let web = plain_web(Arc::clone(&challenges), hosts.subscribe());
    let host = "content.mail.example.com";
    for (method, target, host) in [
        (Method::GET, "/a-secret", host),
        (Method::GET, "/", "Content.Mail.Example.com:80"),
        (
            Method::POST,
            "http://content.mail.example.com/a-secret",
            MAIL,
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(target)
            .header(header::HOST, host)
            .body(Body::empty())
            .expect("a request");
        let response = web.clone().oneshot(request).await.expect("answered");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert!(!headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert!(!format!("{headers:?}").contains("secret"), "{headers:?}");
        let body = to_bytes(response.into_body(), 4096).await.expect("read");
        assert!(body.is_empty());
    }
    // Its certificate is ordered like any other.
    let _held = challenges.answer("the-token", "the-answer");
    let path = "/.well-known/acme-challenge/the-token";
    let (status, _, body) = ask(&web, Method::GET, path, Some(host)).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "the-answer"));
}

#[tokio::test]
async fn a_request_names_one_host() {
    let hosts = watch::Sender::new(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    let challenges = Arc::new(HttpChallenges::default());
    let _held = challenges.answer("token", "response");
    let plain = plain_web(challenges, hosts.subscribe());
    let secure_web = secure(&hosts, &testing());
    let (secure, nameless) = (
        secure_web.after_handshake(Some(MAIL), CLIENT),
        secure_web.after_handshake(None, CLIENT),
    );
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
        (&secure, "/", Version::HTTP_11, &[], bad),
        (&secure, "/", Version::HTTP_11, &[MAIL, MAIL], bad),
        (&nameless, "/", Version::HTTP_11, &[], bad),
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

/// The Hosted domain whose policy the tests ask for, and its name of it.
const DOMAIN: &str = "example.org";
const POLICY_HOST: &str = "mta-sts.example.org";
const POLICY_PATH: &str = "/.well-known/mta-sts.txt";

/// The names of a server with [`DOMAIN`] and one client host name of it.
fn hosted() -> Arc<HostSet> {
    let mut hosts = HostSet::new(name(MAIL)).expect("short");
    hosts
        .add_domain(&name(DOMAIN), &[name("imap.example.org")].into())
        .expect("short");
    Arc::new(hosts)
}

/// What HTTPS serves for `hosts`, whose policies are those of `policy`.
fn secure(
    hosts: &watch::Sender<Arc<HostSet>>,
    policy: &watch::Sender<Option<MtaStsPolicy>>,
) -> SecureWeb {
    let policy = policy.subscribe();
    SecureWeb::new(
        hosts.subscribe(),
        Arc::new(move |domain| policy.borrow().filter(|_| *domain == name(DOMAIN))),
    )
}

fn testing() -> watch::Sender<Option<MtaStsPolicy>> {
    watch::Sender::new(Some(MtaStsPolicy {
        mode: MtaStsMode::Testing,
        max_age: Duration::from_secs(604_800),
    }))
}

#[tokio::test]
async fn https_serves_the_name_of_the_handshake_alone() {
    let hosts = watch::Sender::new(hosted());
    let web = secure(&hosts, &testing());
    let (ok, absent, misdirected) = (
        StatusCode::OK,
        StatusCode::NOT_FOUND,
        StatusCode::MISDIRECTED_REQUEST,
    );
    let absolute = "https://mta-sts.example.org/.well-known/mta-sts.txt";
    for (handshake, target, host, expected) in [
        (Some(POLICY_HOST), POLICY_PATH, POLICY_HOST, ok),
        (
            Some("MTA-STS.example.org"),
            POLICY_PATH,
            "Mta-Sts.Example.Org:443",
            ok,
        ),
        (
            Some(POLICY_HOST),
            "/.well-known/mta-sts.txt?a=b",
            POLICY_HOST,
            ok,
        ),
        // The host of the target goes before the header.
        (Some(POLICY_HOST), absolute, MAIL, ok),
        (Some(MAIL), absolute, MAIL, misdirected),
        (Some(POLICY_HOST), POLICY_PATH, MAIL, misdirected),
        (
            Some(POLICY_HOST),
            POLICY_PATH,
            "mta-sts.example.net",
            misdirected,
        ),
        (Some(POLICY_HOST), "/", MAIL, misdirected),
        (Some(MAIL), POLICY_PATH, POLICY_HOST, misdirected),
        (None, POLICY_PATH, POLICY_HOST, misdirected),
        (Some("192.0.2.1"), POLICY_PATH, "192.0.2.1", misdirected),
        // A name that is no more, or never was one.
        (
            Some("mta-sts.example.net"),
            POLICY_PATH,
            "mta-sts.example.net",
            misdirected,
        ),
        (
            Some("mta-sts.example.net"),
            "/",
            "mta-sts.example.net",
            misdirected,
        ),
        (Some(POLICY_HOST), "/", POLICY_HOST, absent),
        (
            Some(POLICY_HOST),
            "/.well-known/mta-sts.txt/",
            POLICY_HOST,
            absent,
        ),
        (
            Some(POLICY_HOST),
            "/.well-known/MTA-STS.txt",
            POLICY_HOST,
            absent,
        ),
        (
            Some(POLICY_HOST),
            "/api/v1/admin/status",
            POLICY_HOST,
            absent,
        ),
        // The policy is on no other name.
        (Some(MAIL), POLICY_PATH, MAIL, absent),
        (
            Some("imap.example.org"),
            POLICY_PATH,
            "imap.example.org",
            absent,
        ),
        (Some(MAIL), "/", MAIL, absent),
    ] {
        let served = web.after_handshake(handshake, CLIENT);
        let (status, location, _) = ask(&served, Method::GET, target, Some(host)).await;
        let case = format!("{handshake:?} {target} {host}");
        assert_eq!((status, location), (expected, None), "{case}");
    }
}

#[tokio::test]
async fn the_policy_is_one_document_whatever_reads_it() {
    let web = secure(&watch::Sender::new(hosted()), &testing());
    let served = web.after_handshake(Some(POLICY_HOST), CLIENT);
    let request = |method| {
        Request::builder()
            .method(method)
            .uri(POLICY_PATH)
            .header(header::HOST, POLICY_HOST)
            .body(Body::empty())
            .expect("a request")
    };
    let expected = "version: STSv1\r\nmode: testing\r\nmx: mail.example.com\r\n\
                    max_age: 604800\r\n";
    for (method, body) in [(Method::GET, expected), (Method::HEAD, "")] {
        let response = served
            .clone()
            .oneshot(request(method))
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain");
        let length = expected.len().to_string();
        assert_eq!(response.headers()[header::CONTENT_LENGTH], length.as_str());
        let read = to_bytes(response.into_body(), 4096).await.expect("read");
        assert_eq!(read, body);
    }
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        let response = served
            .clone()
            .oneshot(request(method))
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[header::ALLOW], "GET,HEAD");
    }
}

#[tokio::test]
async fn a_change_is_in_the_next_answer_of_an_open_connection() {
    let hosts = watch::Sender::new(hosted());
    let policy = testing();
    let web = secure(&hosts, &policy);
    let served = web.after_handshake(Some(POLICY_HOST), CLIENT);
    let get = async || ask(&served, Method::GET, POLICY_PATH, Some(POLICY_HOST)).await;
    for mode in MtaStsMode::ALL {
        let max_age = Duration::from_secs(60);
        policy.send_replace(Some(MtaStsPolicy { mode, max_age }));
        let (status, _, document) = get().await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            document.contains(&format!("\r\nmode: {mode}\r\n")),
            "{document}"
        );
        assert!(document.ends_with("\r\nmax_age: 60\r\n"), "{document}");
    }

    // The domain is removed.
    policy.send_replace(None);
    hosts.send_replace(Arc::new(HostSet::new(name(MAIL)).expect("short")));
    assert_eq!(get().await.0, StatusCode::MISDIRECTED_REQUEST);
}

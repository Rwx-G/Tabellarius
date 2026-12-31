//! Where a request goes, and what is taken of an answer.

use std::time::Duration;

use hyper::StatusCode;
use tabellarius_tls::ConnectError;
use tabellarius_types::limits::{
    FETCH_ADDRESSES_MAX, FETCH_ANSWER_MAX_BYTES, FETCH_BODY_MAX_BYTES, FETCH_CONNECT_TIMEOUT,
    FETCH_HEADER_MAX_BYTES, FETCH_REDIRECTS_MAX, FETCH_TIME_MAX, FETCHES_AT_ONCE,
};

use super::{Net, PUBLIC, Says, address};
use crate::client::{FetchError, Redirects, Reply};
use crate::url::RefusedUrl;

const HOST: &str = "www.example.org";
const OTHER: &str = "www.example.net";

/// Addresses no request may go to, one for each reason.
const INSIDE: &[&str] = &[
    "127.0.0.1",
    "10.0.0.5",
    "169.254.169.254",
    "168.63.129.16",
    "fd00:ec2::254",
    "::ffff:9.9.9.9",
    "64:ff9b::a00:5",
    "2002:a00:5::1",
    "2001::1",
];

fn page(host: &str, path: &str) -> String {
    format!("https://{host}{path}")
}

#[tokio::test]
async fn a_request_says_who_asks_and_nothing_more() {
    let net = Net::new(&[HOST]).await;
    net.say("www.example.org/a?b", Says::page("text"));
    let reply = net
        .fetcher()
        .get(&page(HOST, "/a?b"), Redirects::Refused)
        .await;
    let expected = Reply {
        status: StatusCode::OK,
        content_type: Some("text/plain".to_owned()),
        body: "text".into(),
    };
    assert_eq!(reply.expect("answered"), expected);
    let asked = net.asked().concat();
    let mut lines: Vec<_> = asked.lines().filter(|line| !line.is_empty()).collect();
    lines[1..].sort_unstable();
    let expected = [
        "GET /a?b HTTP/1.1",
        "host: www.example.org",
        "user-agent: Tabellarius",
    ];
    assert_eq!(lines, expected);
}

#[tokio::test]
async fn nothing_is_dialed_when_one_address_is_refused() {
    let net = Net::new(&[HOST]).await;
    let get = async || {
        net.fetcher()
            .get(&page(HOST, "/"), Redirects::Followed)
            .await
    };
    for &inside in INSIDE {
        for answer in [&[inside][..], &[PUBLIC, inside], &[inside, PUBLIC]] {
            net.lead(HOST, &[answer]);
            let error = get().await.expect_err(inside);
            let FetchError::Address { refused, .. } = error else {
                panic!("{error}")
            };
            assert_eq!(refused.address, address(inside));
        }
    }
    net.state().addresses.clear();
    let error = get().await.expect_err("no address");
    assert!(matches!(error, FetchError::NoAddress { .. }), "{error}");
    assert!(net.dialed().is_empty());
}

#[tokio::test]
async fn the_address_that_was_checked_is_dialed_without_another_lookup() {
    let net = Net::new(&[HOST]).await;
    net.say("www.example.org/", Says::page("text"));
    net.say("www.example.org/back", Says::redirect("/"));
    // The name leads inside from its second lookup on.
    let rebinds = || net.lead(HOST, &[&[PUBLIC], &["127.0.0.1"]]);
    rebinds();
    let fetcher = net.fetcher();
    let reply = fetcher.get(&page(HOST, "/"), Redirects::Followed).await;
    assert_eq!(reply.expect("answered").body, "text");
    assert_eq!(net.state().looked_up, [HOST]);
    assert_eq!(net.dialed(), [address(PUBLIC)]);

    rebinds();
    let error = fetcher.get(&page(HOST, "/back"), Redirects::Followed).await;
    let error = error.expect_err("refused");
    assert!(matches!(error, FetchError::Address { .. }), "{error}");
    assert_eq!(net.state().looked_up.len(), 3);
    assert_eq!(net.dialed().len(), 2);
}

#[tokio::test]
async fn a_redirect_goes_only_where_a_first_request_may() {
    let net = Net::new(&[HOST, OTHER]).await;
    let get = async |redirects| net.fetcher().get(&page(HOST, "/"), redirects).await;
    net.say("www.example.net/there", Says::page("text"));
    net.say(
        "www.example.org/here",
        Says::redirect("https://www.example.net/there"),
    );
    net.say("www.example.org/", Says::redirect("/here"));
    let reply = get(Redirects::Followed).await.expect("followed");
    assert_eq!(reply.body, "text");

    let dialed = |net: &Net| std::mem::take(&mut net.state().dialed).len();
    assert_eq!(dialed(&net), 3);
    for (location, reason) in [
        ("https://169.254.169.254/latest", RefusedUrl::Host),
        ("https://[::1]/", RefusedUrl::Host),
        ("http://www.example.net/there", RefusedUrl::Scheme),
        ("https://www.example.net:8443/there", RefusedUrl::Port),
        ("https://user@www.example.net/there", RefusedUrl::User),
        ("//www.example.net/there", RefusedUrl::Unreadable),
        ("there", RefusedUrl::Unreadable),
    ] {
        net.say("www.example.org/", Says::redirect(location));
        let error = get(Redirects::Followed).await.expect_err(location);
        let FetchError::Location(refused) = error else {
            panic!("{location}: {error}")
        };
        assert_eq!(refused, reason, "{location}");
        assert_eq!(dialed(&net), 1, "{location}");
    }
    net.say(
        "www.example.org/",
        Says::redirect("https://metadata.example.net/"),
    );
    for &inside in INSIDE {
        net.lead("metadata.example.net", &[&[inside]]);
        let error = get(Redirects::Followed).await.expect_err(inside);
        assert!(matches!(error, FetchError::Address { .. }), "{error}");
        assert_eq!(dialed(&net), 1, "{inside}");
    }
}

#[tokio::test]
async fn a_request_that_follows_no_redirect_fails_on_any() {
    let net = Net::new(&[HOST]).await;
    net.say("www.example.org/there", Says::page("text"));
    for status in [300, 301, 302, 303, 304, 307, 308] {
        let location = "Location: /there\r\n";
        net.say("www.example.org/", Says::answer(status, location, ""));
        let error = net
            .fetcher()
            .get(&page(HOST, "/"), Redirects::Refused)
            .await;
        let error = error.expect_err("a redirect");
        let FetchError::Redirected(told) = error else {
            panic!("{error}")
        };
        assert_eq!(told.as_u16(), status);
    }
    net.say("www.example.org/", Says::answer(302, "", ""));
    let error = net
        .fetcher()
        .get(&page(HOST, "/"), Redirects::Followed)
        .await;
    let error = error.expect_err("it leads nowhere");
    assert!(matches!(error, FetchError::Location(_)), "{error}");
}

#[tokio::test]
async fn an_answer_is_cut_at_its_limits() {
    let net = Net::new(&[HOST]).await;
    let get = async |path: String| {
        let url = page(HOST, &path);
        net.fetcher().get(&url, Redirects::Followed).await
    };
    let longest = "a".repeat(FETCH_BODY_MAX_BYTES);
    net.say("www.example.org/", Says::page(&longest));
    assert_eq!(get("/".to_owned()).await.expect("whole").body, longest);

    // Whether its length is told first or not.
    let start = "HTTP/1.1 200 X\r\n\r\n";
    for says in [
        Says::page(&format!("{longest}a")),
        Says::bytes(format!("{start}{longest}a")),
    ] {
        net.say("www.example.org/", says);
        let error = get("/".to_owned()).await.expect_err("too long");
        assert!(matches!(error, FetchError::BodyTooLong), "{error}");
    }

    let field = format!("X-Long: {}\r\n", "a".repeat(FETCH_HEADER_MAX_BYTES));
    net.say("www.example.org/", Says::answer(200, &field, ""));
    let error = get("/".to_owned()).await.expect_err("too long");
    assert!(matches!(error, FetchError::HeaderTooLong), "{error}");

    net.say(
        "www.example.org/",
        Says::answer(200, &"X: a\r\n".repeat(200), ""),
    );
    let error = get("/".to_owned()).await.expect_err("too many");
    assert!(error.to_string().contains("too many fields"), "{error}");

    // Fewer bytes than it says, or than its last chunk.
    for cut in [
        "HTTP/1.1 200 X\r\nContent-Length: 9\r\n\r\ntext",
        "HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntext\r\n",
    ] {
        net.say("www.example.org/", Says::bytes(cut));
        let error = get("/".to_owned()).await.expect_err("cut");
        assert!(matches!(error, FetchError::Http(_)), "{error}");
    }

    for step in 0..=FETCH_REDIRECTS_MAX {
        let next = Says::redirect(&format!("/{}", step + 1));
        net.say(&format!("www.example.org/{step}"), next);
    }
    net.say(
        &format!("www.example.org/{}", FETCH_REDIRECTS_MAX + 1),
        Says::page("text"),
    );
    assert_eq!(get("/1".to_owned()).await.expect("followed").body, "text");
    let error = get("/0".to_owned()).await.expect_err("too many");
    assert!(matches!(error, FetchError::TooManyRedirects), "{error}");
}

#[tokio::test]
async fn an_answer_that_does_not_end_is_given_up() {
    let net = Net::new(&[HOST]).await;
    net.say("www.example.org/", Says::hang("HTTP/1.1 302 X\r\nLoc"));
    net.say(
        "www.example.org/slow",
        Says::hang("HTTP/1.1 200 X\r\nContent-Length: 9\r\n\r\ntext"),
    );
    for path in ["/", "/slow"] {
        let fetcher = net.fetcher();
        let url = page(HOST, path);
        let get = tokio::spawn(async move { fetcher.get(&url, Redirects::Followed).await });
        net.was_asked.notified().await;
        let second = Duration::from_secs(1);
        tokio::time::pause();
        tokio::time::advance(FETCH_TIME_MAX - 2 * second).await;
        assert!(!get.is_finished(), "{path}");
        tokio::time::advance(3 * second).await;
        let error = get.await.expect("no panic").expect_err("given up");
        assert!(matches!(error, FetchError::TimedOut), "{error}");
        tokio::time::resume();
    }
}

/// The hops share the time: the second has what the first left.
#[tokio::test(start_paused = true)]
async fn the_time_is_that_of_every_hop_together() {
    let net = Net::new(&[HOST]).await;
    let started = now();
    net.say("www.example.org/", Says::redirect("/"));
    let mut fetcher = net.fetcher();
    let lookup = std::mem::replace(&mut fetcher.lookup, Box::new(|_| unreachable!()));
    fetcher.lookup = Box::new(move |host| {
        let answer = lookup(host);
        Box::pin(async move {
            tokio::time::sleep(FETCH_TIME_MAX * 2 / 3).await;
            answer.await
        })
    });
    let error = fetcher.get(&page(HOST, "/"), Redirects::Followed).await;
    let error = error.expect_err("too slow");
    assert!(matches!(error, FetchError::TimedOut), "{error}");
    assert_eq!(started.elapsed(), FETCH_TIME_MAX);
}

#[tokio::test(start_paused = true)]
async fn an_address_that_does_not_answer_leaves_time_for_the_others() {
    let net = Net::new(&[HOST]).await;
    let silent = ["9.9.9.9", "2620:fe::fe"];
    net.state().silent = silent.map(address).to_vec();
    net.lead(HOST, &[&silent]);
    let started = now();
    let error = net
        .fetcher()
        .get(&page(HOST, "/"), Redirects::Refused)
        .await;
    let error = error.expect_err("silent");
    assert!(matches!(error, FetchError::Connect { .. }), "{error}");
    assert_eq!(net.dialed(), silent.map(address));
    assert_eq!(started.elapsed(), 2 * FETCH_CONNECT_TIMEOUT);
}

#[expect(
    clippy::disallowed_methods,
    reason = "the paused clock of the test runtime"
)]
fn now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

#[tokio::test]
async fn a_server_without_a_certificate_for_the_host_is_not_asked() {
    let net = Net::new(&[HOST]).await;
    // Another network, with an authority of its own.
    let stranger = Net::new(&[HOST]).await;
    let mut fetcher = net.fetcher();
    fetcher.anchors_file = Some(stranger.anchors.clone());
    let error = fetcher.get(&page(HOST, "/"), Redirects::Refused).await;
    let error = error.expect_err("a stranger");
    assert!(
        matches!(
            error,
            FetchError::Tls {
                source: ConnectError::Certificate(_),
                ..
            }
        ),
        "{error}"
    );
    assert!(net.asked().is_empty());
}

/// Neither the header nor the body is too long here: what comes before the
/// one, and around the other, is.
#[tokio::test]
async fn an_answer_is_bounded_with_all_that_frames_it() {
    let net = Net::new(&[HOST]).await;
    let get = async || {
        let fetcher = net.fetcher();
        fetcher.get(&page(HOST, "/"), Redirects::Refused).await
    };
    let early = "HTTP/1.1 103 X\r\n\r\n";
    let last = "HTTP/1.1 200 X\r\nContent-Length: 4\r\n\r\ntext";
    net.say("www.example.org/", Says::bytes(early.repeat(3) + last));
    assert_eq!(get().await.expect("answered").body, "text");

    let early = early.repeat(FETCH_ANSWER_MAX_BYTES / early.len());
    let start = "HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunk = "1\r\na\r\n";
    let chunks = chunk.repeat(FETCH_ANSWER_MAX_BYTES / chunk.len());
    assert!(chunks.len() / chunk.len() < FETCH_BODY_MAX_BYTES);
    for bytes in [early + last, format!("{start}{chunks}0\r\n\r\n")] {
        net.say("www.example.org/", Says::bytes(bytes));
        let error = get().await.expect_err("too long");
        assert!(matches!(error, FetchError::AnswerTooLong), "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_the_first_addresses_of_a_host_are_dialed_and_all_are_checked() {
    let net = Net::new(&[HOST]).await;
    let mut addresses: Vec<_> = (0..=FETCH_ADDRESSES_MAX)
        .map(|last| format!("9.9.9.{last}"))
        .collect();
    let lead = |addresses: &[String]| {
        let addresses: Vec<_> = addresses.iter().map(String::as_str).collect();
        net.lead(HOST, &[&addresses]);
        net.state().silent = addresses.into_iter().map(address).collect();
    };
    lead(&addresses);
    let fetcher = net.fetcher();
    let error = fetcher.get(&page(HOST, "/"), Redirects::Refused).await;
    let error = error.expect_err("silent");
    assert!(matches!(error, FetchError::Connect { .. }), "{error}");
    let dialed = net.dialed();
    assert_eq!(dialed.len(), FETCH_ADDRESSES_MAX);
    assert_eq!(dialed[0], address(&addresses[0]));

    addresses.push("10.0.0.5".to_owned());
    lead(&addresses);
    let error = fetcher.get(&page(HOST, "/"), Redirects::Refused).await;
    let error = error.expect_err("one is inside");
    assert!(matches!(error, FetchError::Address { .. }), "{error}");
    assert_eq!(net.dialed().len(), FETCH_ADDRESSES_MAX);
}

#[tokio::test(start_paused = true)]
async fn a_request_waits_for_its_turn_and_has_all_of_its_time_then() {
    let net = Net::new(&[HOST]).await;
    let mut fetcher = net.fetcher();
    let lookup = std::mem::replace(&mut fetcher.lookup, Box::new(|_| unreachable!()));
    fetcher.lookup = Box::new(move |host| {
        // Told, and never answered.
        drop(lookup(host));
        Box::pin(std::future::pending())
    });
    let fetcher = std::sync::Arc::new(fetcher);
    let started = now();
    let requests: Vec<_> = (0..=FETCHES_AT_ONCE)
        .map(|_| {
            let fetcher = std::sync::Arc::clone(&fetcher);
            tokio::spawn(async move {
                let url = page(HOST, "/");
                let got = fetcher.get(&url, Redirects::Refused).await;
                got.expect_err("no answer")
            })
        })
        .collect();
    tokio::time::sleep(FETCH_TIME_MAX / 2).await;
    assert_eq!(net.state().looked_up.len(), FETCHES_AT_ONCE);
    for request in requests {
        let error = request.await.expect("no panic");
        assert!(matches!(error, FetchError::TimedOut), "{error}");
    }
    assert_eq!(net.state().looked_up.len(), FETCHES_AT_ONCE + 1);
    assert_eq!(started.elapsed(), 2 * FETCH_TIME_MAX);
}

#[tokio::test]
async fn requests_under_way_share_the_trust_anchors() {
    let net = Net::new(&[HOST]).await;
    net.say("www.example.org/", Says::page("text"));
    net.say("www.example.org/slow", Says::hang("HTTP/1.1 200 X\r\n"));
    let fetcher = net.fetcher();
    let mut slow = Box::pin(async {
        let url = page(HOST, "/slow");
        fetcher.get(&url, Redirects::Refused).await
    });
    tokio::select! {
        _ = &mut slow => panic!("it never answers"),
        () = net.was_asked.notified() => {}
    }
    std::fs::write(&net.anchors, "").expect("written");
    let get = async || fetcher.get(&page(HOST, "/"), Redirects::Refused).await;
    assert_eq!(get().await.expect("answered").body, "text");
    // Nobody has them any more: they are read again.
    drop(slow);
    let error = get().await.expect_err("no anchor");
    assert!(matches!(error, FetchError::Anchors(_)), "{error}");
}

#[tokio::test(start_paused = true)]
async fn the_addresses_of_both_families_are_dialed_in_turn() {
    let net = Net::new(&[HOST]).await;
    let v4: Vec<_> = (0..FETCH_ADDRESSES_MAX)
        .map(|last| format!("9.9.9.{last}"))
        .collect();
    let v6 = ["2620:fe::fe", "2620:fe::9"];
    let all: Vec<_> = v4.iter().map(String::as_str).chain(v6).collect();
    net.lead(HOST, &[&all]);
    net.say("www.example.org/", Says::page("text"));
    // A server without IPv4, and the first of the others is silent too.
    net.state().silent = all[..=v4.len()].iter().map(|text| address(text)).collect();
    let fetcher = net.fetcher();
    let reply = fetcher.get(&page(HOST, "/"), Redirects::Refused).await;
    assert_eq!(reply.expect("answered").body, "text");
    let expected = [&v4[0], v6[0], &v4[1], v6[1]].map(address);
    assert_eq!(net.dialed(), expected);
}

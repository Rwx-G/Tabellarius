//! What a certification authority can make of an attempt.

use hyper::Request;
use instant_acme::{BodyWrapper, HttpClient};
use serde_json::{Value, json};
use tabellarius_types::limits::{
    ACME_ATTEMPT_TIMEOUT, ACME_ORDER_STEP_TIMEOUT, ACME_REQUEST_TIMEOUT, ACME_RETRY_AFTER_MAX,
};

use super::ca::Stuck;
use super::*;
use crate::client::CaClient;

const IMAP: &str = "imap.example.org";
const DOMAIN: &str = "example.org";

/// A site whose server has a certificate for the mail host alone, and whose
/// other name is ready to be ordered at [`Site::elapse`] of
/// [`ACME_NAME_RETRY_MAX`].
async fn with_a_name_to_order() -> (Site, Server) {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    site.has_address(CONTENT, true);
    (site, server)
}

#[tokio::test]
async fn a_directory_that_is_none_is_a_failed_attempt() {
    let site = Site::new().await;
    let server = site.start(&[]).await;
    server.stop().await;
    let base = site.ca.directory();
    let base = base.trim_end_matches("/directory");
    let cases: [(&str, Value); 6] = [
        ("newNonce", json!("not a URL")),
        ("newNonce", json!("")),
        ("newNonce", json!("https://192.0.2.1/nonce")),
        ("newNonce", json!(null)),
        ("newOrder", json!(base.replace("https:", "http:"))),
        ("renewalInfo", json!("https://user@acme.example.net/")),
    ];
    for (times, (key, value)) in cases.into_iter().enumerate() {
        let site = Site::new().await;
        site.ca.state().directory = [(key, value.clone())].into();
        let server = site.start(BOTH).await;
        let group = server.own(has_failed).await;
        let error = error_of(&group);
        let told = if value.is_null() { "JSON" } else { "directory" };
        assert!(error.contains(told), "{times}: {value}: {error}");
        assert_eq!(site.asked("HEAD"), 0, "{value}");
        site.ca.state().directory.clear();
        site.elapse(ACME_RETRY_MIN);
        server.issued().await;
        server.stop().await;
    }
}

#[tokio::test]
async fn a_wait_asked_with_any_answer_is_bounded_and_kept() {
    for (asks, wait) in [
        ("7200", Duration::from_secs(7200)),
        ("18446744073709551615", ACME_RETRY_AFTER_MAX),
    ] {
        for stuck in [Stuck::Verifying, Stuck::Issuing] {
            let site = Site::new().await;
            let server = site.start(BOTH).await;
            {
                let mut state = site.ca.state();
                state.stuck = Some(stuck);
                state.asks = Some(asks);
            }
            let group = server.own(has_failed).await;
            let error = error_of(&group);
            assert!(error.contains("takes too long to"), "{error}");
            {
                let mut state = site.ca.state();
                state.stuck = None;
                state.asks = None;
            }
            site.nothing_before(wait).await;
            server.issued().await;
            server.stop().await;
        }
    }
}

#[tokio::test]
async fn a_wait_asked_before_is_forgotten_by_the_next_attempt() {
    let site = Site::new().await;
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("order", down);
    let server = site.start(BOTH).await;
    site.failed(1).await;
    let anchors = site.root.join("anchors.pem");
    let kept = std::fs::read(&anchors).expect("read");
    std::fs::remove_file(&anchors).expect("removed");
    site.nothing_before(Duration::from_secs(7200)).await;
    site.failed(2).await;
    let group = server
        .own(|group| error_of(group).contains("anchors.pem"))
        .await;
    assert!(waits_for(&group).contains("another one follows"));

    std::fs::write(&anchors, kept).expect("written");
    site.ca.state().refuses.clear();
    site.nothing_before(ACME_RETRY_MIN * 2).await;
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn the_failure_of_another_group_changes_no_wait_under_way() {
    let site = Site::new().await;
    site.host(DOMAIN, &[]);
    for name in ["mta-sts", "autoconfig"] {
        site.has_address(&format!("{name}.{DOMAIN}"), false);
    }
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("order", down);
    let server = site.start(BOTH).await;
    site.failed(1).await;

    // One of every group, which asks for less.
    let limited = refusal(429, "rateLimited", "too many", Some("60"));
    site.ca.state().refuses.insert("order", limited);
    site.has_address(&format!("mta-sts.{DOMAIN}"), true);
    site.elapse(ACME_NAME_RETRY_MAX);
    site.failed(2).await;
    let other = server.once(DOMAIN, has_failed).await;
    assert!(error_of(&other).contains("too many"), "{other:?}");
    let own = server.group("server").expect("it");
    assert!(error_of(&own).contains("down"), "{own:?}");
    site.elapse(ACME_RETRY_MIN);
    site.failed(3).await;

    // Neither brought forward nor doubled.
    site.ca.state().refuses.clear();
    let left = Duration::from_secs(7200) - ACME_NAME_RETRY_MAX - ACME_RETRY_MIN;
    site.elapse(left - Duration::from_secs(1));
    server
        .once(DOMAIN, |group| group.certificate.is_some())
        .await;
    assert_eq!(server.group("server").expect("it").certificate, None);
    site.elapse(Duration::from_secs(1));
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn an_authority_that_never_settles_or_stays_silent_is_given_up() {
    for stuck in [Stuck::Verifying, Stuck::Issuing] {
        let site = Site::new().await;
        site.ca.state().stuck = Some(stuck);
        let server = site.start(BOTH).await;
        // Read once before its challenge is asked for.
        let (polled, times) = match stuck {
            Stuck::Verifying => ("POST /authorization/0", 2),
            Stuck::Issuing => ("POST /finalize/", 1),
        };
        until(|| (site.asked(polled) >= times).then_some(())).await;
        site.clock.elapse(ACME_ORDER_STEP_TIMEOUT);
        let error = server.own(has_failed).await;
        assert!(error_of(&error).contains("takes too long to"), "{error:?}");
        site.ca.state().stuck = None;
        site.elapse(ACME_RETRY_MIN);
        server.issued().await;
        server.stop().await;
    }

    let site = Site::new().await;
    site.ca.state().hangs = Some("order");
    let server = site.start(BOTH).await;
    until(|| (site.asked("POST /order") == 1).then_some(())).await;
    tokio::time::pause();
    tokio::time::advance(ACME_REQUEST_TIMEOUT).await;
    tokio::time::resume();
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("does not answer in time"));
    site.ca.state().hangs = None;
    site.elapse(ACME_RETRY_MIN);
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn an_attempt_makes_no_request_past_its_time() {
    let site = Site::new().await;
    let ca = site.ca.address.ip();
    let clock = Arc::clone(&site.clock) as Arc<dyn Clock>;
    let client = CaClient::new(
        Arc::new(move |_| Box::pin(async move { Ok(vec![ca]) })),
        ClientTls::new(policy(), Arc::clone(&clock)),
        clock,
        Some(site.root.join("anchors.pem")),
    );
    let ask = async || {
        let request = Request::builder().uri(site.ca.directory());
        let request = request.body(BodyWrapper::default()).expect("a request");
        client.request(request).await.map(drop)
    };
    client.start().await.expect("anchors");
    site.clock
        .elapse(ACME_ATTEMPT_TIMEOUT - Duration::from_millis(1));
    ask().await.expect("in time");
    site.clock.elapse(Duration::from_millis(1));
    let error = ask().await.expect_err("too late").to_string();
    assert!(error.contains("the attempt takes too long"), "{error}");
    assert_eq!(site.asked("GET"), 1);
    client.start().await.expect("anchors");
    ask().await.expect("another attempt");
}

#[tokio::test]
async fn a_panic_ends_an_attempt_and_not_the_job() {
    let site = Site::new().await;
    site.dns(ca::HOST, Dns::Panics);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("internal failure"), "{group:?}");
    site.failed(1).await;
    site.dns(ca::HOST, Dns::Address);
    site.nothing_before(ACME_RETRY_MIN).await;
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn a_name_blamed_that_was_not_ordered_ends_the_attempt() {
    let site = Site::new().await;
    let blames = refusal(403, "malformed", "no", None).blaming("caa", &["other.example.com"]);
    site.ca.state().refuses.insert("order", blames);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("was not ordered"), "{group:?}");
    assert_eq!(site.asked("POST /order"), 1);
    server.stop().await;

    // Nor is a name refused already, in the round after.
    let site = Site::new().await;
    let blames = refusal(403, "malformed", "no", None).blaming("caa", &[CONTENT]);
    site.ca.state().refuses.insert("order", blames);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("was not ordered"), "{group:?}");
    assert_eq!(site.asked("POST /order"), 2);
    server.stop().await;
}

#[tokio::test]
async fn a_name_refused_by_the_order_is_left_out_without_the_other_challenge() {
    for step in ["order", "finalize"] {
        let site = Site::new().await;
        site.ca.state().forbids = vec![(step, CONTENT)];
        let server = site.start(BOTH).await;
        let group = server.own(|group| group.certificate.is_some()).await;
        assert_eq!(names_of(&group), [MAIL], "{step}");
        assert_eq!(left_out(&group), [CONTENT]);
        let reason = &group.left_out[0].reason;
        assert!(
            reason.contains(&format!("for \"{CONTENT}\""))
                || reason.contains(&format!("for {CONTENT}")),
            "{reason}"
        );
        assert_eq!(site.asked("POST /order"), 2 + site.asked("POST /order/"));
        let kinds: Vec<_> = site.ca.state().verified.clone();
        assert!(kinds.iter().all(|(_, kind)| *kind == ALPN), "{kinds:?}");
        server.stop().await;
    }
}

#[tokio::test]
async fn too_many_requests_refuse_no_name_and_stop_every_group() {
    let limits = [
        refusal(429, "malformed", "too many", Some("7200")),
        refusal(403, "rateLimited", "too many", Some("7200")),
    ];
    for limit in limits {
        let site = Site::new().await;
        site.host(DOMAIN, &[]);
        let limit = limit.blaming("rateLimited", &[CONTENT]);
        site.ca.state().refuses.insert("order", limit);
        let server = site.start(BOTH).await;
        for group in ["server", DOMAIN] {
            let group = server.once(group, has_failed).await;
            assert!(error_of(&group).contains("too many"), "{group:?}");
            assert_eq!(left_out(&group), [""; 0]);
        }
        site.failed(1).await;
        site.ca.state().refuses.clear();
        site.nothing_before(Duration::from_secs(7200)).await;
        server.issued().await;
        server
            .once(DOMAIN, |group| group.state == State::Issued)
            .await;
        server.stop().await;
    }
}

#[tokio::test]
async fn a_closed_account_is_replaced_once_in_the_attempt() {
    // Known from the attempt before, then by its key alone.
    for restarts in [false, true] {
        let (site, mut server) = with_a_name_to_order().await;
        site.ca.state().accounts[0].is_closed = true;
        if restarts {
            server.stop().await;
            server = site.start(BOTH).await;
        }
        site.elapse(ACME_NAME_RETRY_MAX);
        server.issued().await;
        assert_eq!(site.failed.load(Ordering::Relaxed), 0);
        {
            let state = site.ca.state();
            assert_eq!(state.accounts.len(), 2);
            assert_ne!(state.accounts[0].key, state.accounts[1].key);
        }
        server.stop().await;
    }

    // One the authority lost is made again with its key.
    let (site, server) = with_a_name_to_order().await;
    let key = std::mem::take(&mut site.ca.state().accounts)[0].key.clone();
    site.elapse(ACME_NAME_RETRY_MAX);
    server.issued().await;
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    assert_eq!(site.ca.state().accounts.len(), 1);
    assert_eq!(site.ca.state().accounts[0].key, key);
    server.stop().await;

    // An authority that closes every one gets one more.
    let site = Site::new().await;
    let closed = refusal(403, "unauthorized", "closed", None);
    site.ca.state().refuses.insert("account", closed);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("closed"), "{group:?}");
    assert_eq!(site.asked("POST /account"), 2);
    server.stop().await;
}

#[tokio::test]
async fn names_are_known_in_any_case() {
    let site = Site::new().await;
    site.ca.state().shouts = true;
    let server = site.start(BOTH).await;
    server.issued().await;
    assert_eq!(site.orders(), 1);
    server.stop().await;
}

#[tokio::test]
async fn a_certificate_requested_is_waited_for_rather_than_ordered_again() {
    let site = Site::new().await;
    site.ca.state().asks = Some("7200");
    site.ca.state().stuck = Some(Stuck::Issuing);
    let server = site.start(BOTH).await;
    server.own(has_failed).await;
    // Then it exists, and cannot be had.
    let down = refusal(503, "serverInternal", "down", None);
    {
        let mut state = site.ca.state();
        state.stuck = None;
        state.asks = None;
        state.refuses.insert("certificate", down);
    }
    site.elapse(Duration::from_secs(7200));
    server.own(|group| error_of(group).contains("down")).await;
    site.ca.state().refuses.clear();
    site.elapse(ACME_RETRY_MIN * 2);
    server.issued().await;
    site.served(&server, MAIL).await.expect("served");
    assert_eq!((site.orders(), site.asked("POST /finalize")), (1, 1));
    server.stop().await;

    // One the authority knows no more is ordered again, in the same attempt.
    let site = Site::new().await;
    site.ca.state().asks = Some("7200");
    site.ca.state().stuck = Some(Stuck::Issuing);
    let server = site.start(BOTH).await;
    server.own(has_failed).await;
    {
        let mut state = site.ca.state();
        state.stuck = None;
        state.asks = None;
        state.loses_orders = true;
    }
    site.elapse(Duration::from_secs(7200));
    until(|| (site.orders() == 2).then_some(())).await;
    server.stop().await;
}

#[tokio::test]
async fn an_address_that_does_not_answer_is_not_the_last() {
    let site = Site::new().await;
    *site.ca_addresses.lock().expect("sound") = vec![
        // Nobody listens there on that port.
        IpAddr::from([127, 0, 0, 2]),
        site.ca.address.ip(),
    ];
    let server = site.start(BOTH).await;
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn without_trust_anchors_nothing_is_issued_and_the_rest_goes_on() {
    let (site, server) = with_a_name_to_order().await;
    let before = site.served(&server, MAIL).await.expect("served");
    let anchors = site.root.join("anchors.pem");
    let kept = std::fs::read(&anchors).expect("read");
    std::fs::remove_file(&anchors).expect("removed");
    let asked = site.asked("");
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("anchors.pem"), "{group:?}");
    assert_eq!(site.asked(""), asked, "nobody is asked");
    std::fs::write(&anchors, kept).expect("written");
    assert_eq!(site.served(&server, MAIL).await, Some(before));
    site.elapse(ACME_RETRY_MIN);
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn a_change_of_the_settings_ends_the_attempt_under_way() {
    let site = Site::new().await;
    site.ca.state().hangs = Some("order");
    let server = site.start(BOTH).await;
    until(|| (site.asked("POST /order") == 1).then_some(())).await;
    // Another type of key is for the next certificate.
    site.set(|settings| settings.key_type = SigningKeyType::EcdsaP384.name().to_owned());
    site.settings_seen().await;
    assert_eq!(server.group("server").expect("it").state, State::Ordering);
    let other = "postmaster@example.com";
    site.set(|settings| settings.contact = other.to_owned());
    site.failed(1).await;
    until(|| (site.asked("POST /order") == 2).then_some(())).await;

    // The next authority is asked at once too.
    let second = Ca::start(&site.root.join("anchors.pem"), &site.clock).await;
    let answers = site.ca.answers();
    second.verify_on(answers.0, answers.1);
    site.set(|settings| settings.directory = second.directory());
    let group = server.issued().await;
    assert_eq!(second.state().contacts, [format!("mailto:{other}")]);
    let certificate = group.certificate.expect("one");
    assert_eq!(certificate.directory, second.directory());
    server.stop().await;
}

#[tokio::test]
async fn a_name_that_leaves_during_an_attempt_is_not_served() {
    let site = Site::new().await;
    site.host(DOMAIN, &[IMAP]);
    let server = site.start(BOTH).await;
    server.issued().await;
    server
        .once(DOMAIN, |group| group.state == State::Issued)
        .await;
    let other = "smtp.example.org";
    site.ca.state().stuck = Some(Stuck::Issuing);
    let requested = site.asked("POST /finalize");
    site.host(DOMAIN, &[IMAP, other]);
    until(|| (site.asked("POST /finalize") > requested).then_some(())).await;
    site.host(DOMAIN, &[IMAP]);
    site.ca.state().stuck = None;
    until(|| (site.issued.load(Ordering::Relaxed) == 3).then_some(())).await;
    site.served(&server, IMAP).await.expect("served");
    assert_eq!(site.served(&server, other).await, None);
    server.stop().await;
}

#[tokio::test]
async fn a_contact_corrected_after_a_failure_is_tried_at_once() {
    let site = Site::new().await;
    site.ca.state().refuses_contacts = true;
    let server = site.start(BOTH).await;
    site.failed(1).await;
    site.ca.state().refuses_contacts = false;
    let other = "postmaster@example.com";
    site.set(|settings| settings.contact = other.to_owned());
    server.issued().await;
    assert_eq!(site.ca.state().contacts, [format!("mailto:{other}")]);
    server.stop().await;
}

#[tokio::test]
async fn another_authority_replaces_the_certificates_that_stay_in_use_until_then() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let group = server.issued().await;
    let certificate = group.certificate.expect("one");
    assert_eq!(certificate.directory, site.ca.directory());
    let before = site.served(&server, MAIL).await.expect("served");
    let asked = site.asked("");

    let second = Ca::start(&site.root.join("anchors.pem"), &site.clock).await;
    let answers = site.ca.answers();
    second.verify_on(answers.0, answers.1);
    let down = refusal(503, "serverInternal", "down", None);
    second.state().refuses.insert("order", down);
    site.set(|settings| settings.directory = second.directory());
    let group = server.own(has_failed).await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    assert_eq!(left_out(&group), [""; 0], "both are in use");
    assert_eq!(site.served(&server, MAIL).await, Some(before.clone()));

    // A start does not take it for the one of the new authority.
    server.stop().await;
    second.state().refuses.clear();
    let server = site.start(BOTH).await;
    let answers = site.ca.answers();
    second.verify_on(answers.0, answers.1);
    assert_eq!(site.served(&server, MAIL).await, Some(before.clone()));
    site.elapse(ACME_RETRY_MIN);
    let group = server.issued().await;
    let certificate = group.certificate.expect("one");
    assert_eq!(certificate.directory, second.directory());
    assert_ne!(site.served(&server, MAIL).await, Some(before));

    assert_eq!(site.asked(""), asked, "nothing more to the first");
    let first = site.ca.state().accounts[0].key.clone();
    assert_ne!(first, second.state().accounts[0].key);
    server.stop().await;
}

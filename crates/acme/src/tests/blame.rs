//! Which name an authority refuses, whatever it says of it.

use tabellarius_types::limits::{ACME_ORDER_STEP_TIMEOUT, ACME_SEARCH_ORDERS_MAX};

use super::ca::LIFETIME;
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
const CLIENTS: &[&str] = &[
    IMAP,
    "imap4.example.org",
    "news.example.org",
    "pop.example.org",
    "smtp.example.org",
    "www.example.org",
];

/// How many orders were asked for, those refused included.
fn asked(site: &Site) -> usize {
    site.asked("POST /order") - site.asked("POST /order/")
}

/// Lets the waits after a failure pass until `condition` holds for `group`,
/// and says how many there were.
async fn after_waits(
    site: &Site,
    server: &Server,
    group: &str,
    condition: impl Fn(&GroupStatus) -> bool,
) -> usize {
    for waits in 0..=12 {
        // An attempt under way would run out of time.
        let mut idle = 0;
        while idle < 20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let group = server.group(group).expect("the group");
            if condition(&group) {
                return waits;
            }
            idle = match group.state {
                State::Ordering => 0,
                _ => idle + 1,
            };
        }
        site.elapse(ACME_RETRY_MIN * (1 << waits.min(6)));
    }
    panic!("it does not come to hold: {:#?}", server.group(group));
}

#[tokio::test]
async fn a_name_told_in_the_text_alone_is_the_one_left_out() {
    for step in ["order", "finalize"] {
        let site = Site::new().await;
        site.host(DOMAIN, CLIENTS);
        // Its text holds the name of the mail host, which is another one, and
        // the start of `imap4`.
        site.ca.state().forbids = vec![(step, CONTENT), (step, IMAP)];
        let server = site.start(BOTH).await;
        let group = server.own(|group| group.certificate.is_some()).await;
        assert_eq!(names_of(&group), [MAIL], "{step}");
        assert_eq!(left_out(&group), [CONTENT]);
        let group = server
            .once(DOMAIN, |group| group.certificate.is_some())
            .await;
        assert_eq!(names_of(&group).len(), CLIENTS.len() + 1, "{step}");
        assert_eq!(left_out(&group), [IMAP]);
        assert_eq!(site.failed.load(Ordering::Relaxed), 0);
        assert_eq!(asked(&site), 4, "two for each group");
        server.stop().await;
    }
}

#[tokio::test]
async fn several_names_refused_are_left_out_together() {
    let site = Site::new().await;
    site.host(DOMAIN, CLIENTS);
    let refused = [IMAP, "smtp.example.org"];
    site.ca.state().forbids = refused.map(|name| ("order", name)).to_vec();
    let server = site.start(BOTH).await;
    let group = server
        .once(DOMAIN, |group| group.certificate.is_some())
        .await;
    assert_eq!(left_out(&group), refused);
    server.stop().await;
}

#[tokio::test]
async fn a_name_nobody_points_out_is_found_in_a_few_orders() {
    for step in ["order", "finalize"] {
        let site = Site::new().await;
        site.host(DOMAIN, CLIENTS);
        {
            let mut state = site.ca.state();
            state.is_vague = true;
            state.forbids = vec![(step, IMAP), (step, "smtp.example.org")];
        }
        let server = site.start(BOTH).await;
        server.issued().await;
        let is_whole_but_two = |group: &GroupStatus| {
            group.certificate.is_some()
                && names_of(group).len() == CLIENTS.len()
                && !names_of(group).contains(&IMAP)
        };
        let waits = after_waits(&site, &server, DOMAIN, is_whole_but_two).await;
        assert!(waits <= 5, "{waits}");
        let bound = (waits + 1) * (ACME_SEARCH_ORDERS_MAX + 1);
        assert!(asked(&site) - 1 <= bound, "{} orders", asked(&site));
        let group = server
            .once(DOMAIN, |group| !matches!(group.state, State::Ordering))
            .await;
        let reason = &group.left_out[0].reason;
        assert!(reason.contains("forbidden by policy"), "{reason}");
        server.stop().await;
    }
}

#[tokio::test]
async fn a_name_nobody_points_out_does_not_let_the_others_expire() {
    let site = Site::new().await;
    site.host(DOMAIN, CLIENTS);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&server.once(DOMAIN, is_issued).await);
    let before = site.served(&server, IMAP).await.expect("served");
    {
        let mut state = site.ca.state();
        state.is_vague = true;
        state.forbids = vec![("order", IMAP)];
    }
    site.elapse(LIFETIME * 2 / 3);
    server.once(DOMAIN, has_failed).await;
    server.issued().await;
    // Nothing is lost while there is time.
    let half = LIFETIME / 3 / 2;
    site.elapse(half - Duration::from_secs(60));
    site.settled().await;
    assert_eq!(expiry(&server.group(DOMAIN).expect("it")), first);
    let orders = asked(&site);
    site.elapse(Duration::from_secs(60));
    let is_whole_but_one = |group: &GroupStatus| {
        expiry(group) > first
            && names_of(group).len() == CLIENTS.len() + 1
            && !names_of(group).contains(&IMAP)
    };
    let waits = after_waits(&site, &server, DOMAIN, is_whole_but_one).await;
    assert!(waits <= 5, "{waits}");
    let orders = asked(&site) - orders;
    assert!(
        orders <= (waits + 1) * (ACME_SEARCH_ORDERS_MAX + 1),
        "{orders}"
    );
    assert_eq!(site.served(&server, IMAP).await, Some(before));
    server.stop().await;
}

#[tokio::test]
async fn a_mail_host_nobody_points_out_is_still_given_up_last() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    {
        let mut state = site.ca.state();
        state.is_vague = true;
        state.forbids = vec![("order", MAIL)];
    }
    site.elapse(LIFETIME * 2 / 3);
    server.own(has_failed).await;
    let half = LIFETIME / 3 / 2;
    site.elapse(half + Duration::from_secs(60 * 60));
    site.settled().await;
    let group = server.group("server").expect("it");
    assert_eq!(expiry(&group), first);
    site.elapse(half / 2);
    let group = server.own(|group| expiry(group) > first).await;
    assert_eq!(names_of(&group), [CONTENT]);
    site.served(&server, MAIL).await.expect("by the one before");
    server.stop().await;
}

#[tokio::test]
async fn an_authority_that_refuses_everything_is_asked_a_bounded_number_of_times() {
    let site = Site::new().await;
    site.host(DOMAIN, CLIENTS);
    let vague = refusal(403, "rejectedIdentifier", "forbidden by policy", None);
    site.ca.state().refuses.insert("order", vague);
    let server = site.start(BOTH).await;
    server.once(DOMAIN, has_failed).await;
    server.own(has_failed).await;
    let most = 2 * (ACME_SEARCH_ORDERS_MAX + 1);
    assert!(asked(&site) <= most, "{}", asked(&site));
    assert_eq!(site.failed.load(Ordering::Relaxed), 2);
    server.stop().await;
}

#[tokio::test]
async fn a_name_whose_verification_never_ends_is_the_one_left_out() {
    let site = Site::new().await;
    site.host(DOMAIN, CLIENTS);
    site.ca.state().never_verified.insert(IMAP);
    let server = site.start(BOTH).await;
    server.issued().await;
    // Once for each of the two challenges.
    for challenge in ["POST /alpn/", "POST /http/"] {
        until(|| {
            let requests = site.ca.state().verified.len();
            (site.asked(challenge) > 0 && requests > CLIENTS.len()).then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        site.clock.elapse(ACME_ORDER_STEP_TIMEOUT);
    }
    let group = server
        .once(DOMAIN, |group| group.certificate.is_some())
        .await;
    assert_eq!(names_of(&group).len(), CLIENTS.len() + 1);
    assert_eq!(left_out(&group), [IMAP]);
    let reason = &group.left_out[0].reason;
    assert!(reason.contains("takes too long to verify"), "{reason}");
    server.stop().await;
}

#[tokio::test]
async fn a_name_alone_with_those_in_use_needs_no_search() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    let vague = refusal(403, "rejectedIdentifier", "not this name", None);
    site.ca.state().refuses.insert("order", vague);
    site.has_address(CONTENT, true);
    let orders = asked(&site);
    site.elapse(ACME_NAME_RETRY_MAX);
    let is_refused = |group: &GroupStatus| {
        let mut left_out = group.left_out.iter();
        left_out.any(|out| out.reason.contains("not this name"))
    };
    let group = server.own(is_refused).await;
    assert_eq!(names_of(&group), [MAIL]);
    assert_eq!(asked(&site), orders + 1);
    site.nothing_before(ACME_RETRY_MIN).await;
    site.failed(2).await;
    assert_eq!(asked(&site), orders + 2);
    server.stop().await;
}

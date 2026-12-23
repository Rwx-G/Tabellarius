//! A clock that is wrong, for a moment or for good.

use tabellarius_types::limits::CERTIFICATE_CLOCK_TOLERANCE;

use super::ca::LIFETIME;
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
const MTA_STS: &str = "mta-sts.example.org";
const DOMAINS: [(&str, &[&str]); 3] = [("example.com", &[]), ("example.net", &[]), (DOMAIN, &[])];
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

impl Site {
    /// Moves the clock of the server ahead of the one of the authority.
    fn jump(&self, ahead: Duration) {
        self.ca.state().backdates_seconds = i64::try_from(ahead.as_secs()).expect("short");
        self.elapse(ahead);
    }

    /// Sets the clock of the server right again after [`Site::jump`].
    fn jump_back(&self, ahead: Duration) {
        self.ca.state().backdates_seconds = 0;
        self.clock
            .advance(-i64::try_from(ahead.as_millis()).expect("short"));
        self.changes.send_modify(|count| *count += 1);
    }

    /// A site with four certificates valid for `lifetime`.
    async fn with_four(lifetime: Duration) -> (Self, Server) {
        let site = Self::new().await;
        site.ca.state().lifetime = Some(lifetime);
        site.host_all(&DOMAINS, &[]);
        let server = site.start(BOTH).await;
        server.issued().await;
        for (domain, _) in DOMAINS {
            server.once(domain, is_issued).await;
        }
        assert_eq!(site.orders(), 4);
        (site, server)
    }
}

#[tokio::test]
async fn a_clock_past_every_expiry_orders_one_certificate_at_a_time() {
    let (site, server) = Site::with_four(DAY * 30).await;
    site.ca.state().lifetime = None;
    site.jump(DAY * 40);
    until(|| (site.orders() >= 5).then_some(())).await;
    site.settled().await;
    assert_eq!(site.orders(), 5, "the others wait");
    // A start in between changes nothing to that.
    server.stop().await;
    let server = site.start(BOTH).await;
    site.settled().await;
    assert_eq!(site.orders(), 5, "after a start too");
    for order in 6..=8 {
        site.elapse(ACME_RETRY_MIN * 8);
        until(|| (site.orders() >= order).then_some(())).await;
        site.settled().await;
        assert_eq!(site.orders(), order);
    }
    server.stop().await;
}

#[tokio::test]
async fn a_clock_past_the_certificates_to_come_too_is_one_failure_of_every_group() {
    let (site, server) = Site::with_four(DAY * 30).await;
    site.jump(DAY * 40);
    site.failed(1).await;
    site.settled().await;
    assert_eq!(site.orders(), 5, "it fails for each the same way");
    server.stop().await;
    let server = site.start(BOTH).await;
    site.settled().await;
    assert_eq!(site.orders(), 5, "after a start too");
    server.stop().await;
}

#[tokio::test]
async fn a_clock_ahead_for_a_moment_costs_no_certificate() {
    // Kept beside another one before the clock jumps, or in use until then.
    for is_kept in [true, false] {
        let site = Site::new().await;
        site.host(DOMAIN, &[IMAP]);
        let server = site.start(BOTH).await;
        server.issued().await;
        let first = expiry(&server.once(DOMAIN, is_issued).await);
        let before = site.served(&server, IMAP).await.expect("served");
        site.ca.state().forbids = vec![("order", IMAP)];
        if is_kept {
            site.elapse(LIFETIME * 5 / 6);
            server.once(DOMAIN, |group| expiry(group) > first).await;
            server.issued().await;
        }
        let orders = site.orders();
        site.jump(LIFETIME - DAY);
        until(|| (site.orders() > orders).then_some(())).await;
        // The wait counts from the refusal, which comes after the order.
        site.settled().await;
        site.elapse(ACME_RETRY_MIN * 8);
        until(|| (site.orders() > orders + 1).then_some(())).await;
        site.elapse(DAY);
        site.settled().await;
        site.jump_back(LIFETIME);
        site.settled().await;
        let served = site.served(&server, IMAP).await;
        assert_eq!(served, Some(before.clone()), "{is_kept}");
        site.served(&server, MTA_STS).await.expect("served");
        server.stop().await;
        let server = site.start(BOTH).await;
        assert_eq!(site.served(&server, IMAP).await, Some(before), "{is_kept}");
        server.stop().await;
    }
}

#[tokio::test]
async fn a_certificate_that_begins_later_is_kept_until_then() {
    let site = Site::new().await;
    site.ca.state().backdates_seconds = -3600;
    let server = site.start(BOTH).await;
    let begins = |group: &GroupStatus| waits_for(group).contains("is not valid before");
    let is_waiting = |group: &GroupStatus| matches!(group.state, State::Waiting { .. });
    let group = server
        .own(|group| group.certificate.is_some() && is_waiting(group))
        .await;
    assert!(begins(&group), "{group:?}");
    assert_eq!(site.served(&server, MAIL).await, None);
    server.stop().await;
    let mut server = site.start(BOTH).await;
    for _ in 0..3 {
        site.elapse(ACME_RETRY_MIN);
        site.settled().await;
    }
    assert!(begins(&server.group("server").expect("it")));
    site.elapse(HOUR / 2 - CERTIFICATE_CLOCK_TOLERANCE);
    let group = server.issued().await;
    let first = expiry(&group);
    // For a client whose clock is right as well.
    site.elapse(CERTIFICATE_CLOCK_TOLERANCE);
    let before = site.served(&server, MAIL).await.expect("served");
    assert_eq!(site.orders(), 1, "the authority is not asked again");

    // The one before serves until the next one begins, after a start too.
    site.elapse(LIFETIME * 2 / 3);
    server.own(|group| expiry(group) > first).await;
    site.settled().await;
    assert_eq!(site.served(&server, MAIL).await, Some(before.clone()));
    server.stop().await;
    server = site.start(BOTH).await;
    site.settled().await;
    assert_eq!(site.served(&server, MAIL).await, Some(before.clone()));
    site.elapse(HOUR);
    server.issued().await;
    let after = site.served(&server, MAIL).await.expect("served");
    assert_ne!(after, before);
    assert_eq!(site.orders(), 2);
    site.settled().await;
    let stored = stored::certificates(&server.store).await.expect("read");
    assert_eq!((stored.held.len(), stored.kept.len()), (1, 0));
    server.stop().await;
}

#[tokio::test]
async fn a_certificate_that_ends_is_not_served_until_somebody_notices() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    // Busy with an attempt that may last for a quarter of an hour.
    site.ca.state().hangs = Some("order");
    site.host(DOMAIN, &[]);
    until(|| (site.asked("POST /order") > 1).then_some(())).await;
    site.clock
        .advance(i64::try_from((LIFETIME + DAY).as_millis()).expect("short"));
    assert_eq!(site.served_at(&server, MAIL, first).await, None);
    server.stop().await;
}

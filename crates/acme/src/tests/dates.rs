//! What the dates of a certificate ask for: its renewal, its alert and its
//! end.

use tabellarius_types::limits::{CERTIFICATE_CLOCK_TOLERANCE, CERTIFICATE_EXPIRY_ALERT};

use super::ca::LIFETIME;
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
/// Of one test alone, which reads its name in the log.
const MOVED: &str = "moved.example.org";
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

impl Site {
    /// Refuses every order from now on.
    pub(super) fn authority_is_down(&self) {
        let down = refusal(503, "serverInternal", "down for the tests", None);
        self.ca.state().refuses.insert("order", down);
    }

    pub(super) fn expiry_alerts(&self) -> Vec<Alert> {
        self.alerts.open(AlertKind::CertificateExpiry)
    }
}

#[tokio::test]
async fn a_certificate_is_renewed_when_a_third_of_its_lifetime_is_left() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    let before = site.served(&server, MAIL).await;
    site.nothing_before(LIFETIME * 2 / 3).await;
    server
        .own(|group| is_issued(group) && expiry(group) > first)
        .await;
    let after = site.served(&server, MAIL).await;
    assert!(after.is_some() && after != before, "{MAIL}");
    assert_eq!(site.served(&server, CONTENT).await, after);
    assert_eq!(site.orders(), 2);
    assert_eq!(site.alerts.raised(), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_renewal_that_fails_raises_one_alert_which_the_next_one_clears() {
    let site = Site::new().await;
    let mut server = site.start(BOTH).await;
    let first = server.issued().await;
    site.authority_is_down();
    site.elapse(LIFETIME * 2 / 3);
    server.own(has_failed).await;
    let left = LIFETIME / 3 - CERTIFICATE_EXPIRY_ALERT;
    site.nothing_told_before(left).await;
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    let told = site.expiry_alerts()[0].to_string();
    for part in ["server", MAIL, CONTENT, "down for the tests"] {
        assert!(told.contains(part), "{part}: {told}");
    }
    site.served(&server, MAIL).await.expect("still served");

    // Neither the next failures nor a start raise it again.
    for _ in 0..3 {
        site.elapse(DAY);
        site.settled().await;
        server.stop().await;
        server = site.start(BOTH).await;
        site.settled().await;
        assert_eq!((site.expiry_alerts().len(), site.alerts.raised()), (1, 1));
    }
    site.ca.state().refuses.clear();
    site.elapse(ACME_RETRY_MAX);
    server.own(|group| expiry(group) > expiry(&first)).await;
    until(|| site.expiry_alerts().is_empty().then_some(())).await;
    assert_eq!(site.alerts.raised(), 1);
    server.stop().await;
}

impl Site {
    /// Lets all but the last second of `wait` pass, in which no alert is
    /// raised, then that second.
    pub(super) async fn nothing_told_before(&self, wait: Duration) {
        let raised = self.alerts.raised();
        self.elapse(wait - Duration::from_secs(1));
        self.settled().await;
        assert_eq!(self.alerts.raised(), raised, "too early");
        self.elapse(Duration::from_secs(1));
    }
}

#[tokio::test]
async fn the_alert_about_a_group_that_is_no_more_is_cleared() {
    let site = Site::new().await;
    site.host(DOMAIN, &[]);
    let server = site.start(BOTH).await;
    server.issued().await;
    server.once(DOMAIN, is_issued).await;
    site.authority_is_down();
    site.elapse(LIFETIME * 2 / 3);
    server.once(DOMAIN, has_failed).await;
    site.elapse(LIFETIME / 3 - CERTIFICATE_EXPIRY_ALERT);
    until(|| (site.expiry_alerts().len() == 2).then_some(())).await;
    site.host_all(&[], &[]);
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    assert!(site.expiry_alerts()[0].to_string().contains(MAIL));
    server.stop().await;
}

#[tokio::test]
async fn a_certificate_of_six_days_is_renewed_two_days_ahead_without_an_alert() {
    let site = Site::new().await;
    let lifetime = DAY * 6;
    site.ca.state().lifetime = Some(lifetime);
    let server = site.start(BOTH).await;
    for _ in 0..5 {
        let expires = expiry(&server.issued().await);
        site.nothing_before(lifetime * 2 / 3).await;
        server
            .own(|group| is_issued(group) && expiry(group) > expires)
            .await;
    }
    assert_eq!(site.orders(), 6);
    assert_eq!(site.alerts.raised(), 0);
    // The first failure is told: no fourteen days are left to wait for.
    site.authority_is_down();
    site.elapse(lifetime * 2 / 3);
    server.own(has_failed).await;
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    server.stop().await;
}

#[tokio::test]
async fn a_name_refused_for_good_does_not_let_the_others_expire() {
    let site = Site::new().await;
    let log = Log::start();
    site.host(DOMAIN, &[MOVED]);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&server.once(DOMAIN, is_issued).await);
    let before = site.served(&server, MOVED).await.expect("served");
    site.ca.state().forbids = vec![("order", MOVED)];
    let due = LIFETIME * 2 / 3;
    site.elapse(due);
    let group = server.once(DOMAIN, has_failed).await;
    assert!(error_of(&group).contains("would lose"), "{group:?}");
    // Held back for half of the time that is left.
    let half = LIFETIME / 3 / 2;
    site.elapse(half - Duration::from_secs(1));
    site.settled().await;
    assert_eq!(expiry(&server.group(DOMAIN).expect("it")), first);
    site.elapse(Duration::from_secs(1));
    let group = server.once(DOMAIN, |group| expiry(group) > first).await;
    assert!(!names_of(&group).contains(&MOVED));
    let [left_out] = &group.left_out[..] else {
        panic!("{group:?}");
    };
    assert_eq!(left_out.name, MOVED);
    assert!(left_out.reason.contains("Cannot issue for"), "{left_out:?}");
    assert_eq!(left_out.served_until_unix_ms, Some(first));
    let other = "mta-sts.example.org";
    assert_eq!(site.served(&server, MOVED).await, Some(before.clone()));
    assert_ne!(site.served(&server, other).await, Some(before.clone()));

    // A start serves both as well, and the name goes with its certificate.
    server.stop().await;
    let server = site.start(BOTH).await;
    assert_eq!(site.served(&server, MOVED).await, Some(before));
    for _ in 0..8 {
        site.elapse(half / 8);
        site.settled().await;
    }
    site.elapse(Duration::from_secs(1));
    server
        .once(DOMAIN, |group| {
            group
                .left_out
                .iter()
                .any(|name| name.served_until_unix_ms.is_none())
        })
        .await;
    assert_eq!(site.served(&server, MOVED).await, None);
    site.served(&server, other).await.expect("served");
    server.stop().await;
    let store = site.store().await;
    let certificates = stored::certificates(&store).await.expect("read");
    // The date alone deletes nothing: the name does, once it is gone.
    assert_eq!(certificates.kept.len(), 1);
    let server = site.start_on(store, BOTH).await;
    site.host(DOMAIN, &[]);
    until(|| (server.group(DOMAIN)?.names.len() == 2).then_some(())).await;
    server.stop().await;
    let store = site.store().await;
    let certificates = stored::certificates(&store).await.expect("read");
    assert_eq!(certificates.kept.len(), 0, "deleted with its key");
    let log = String::from_utf8_lossy(&log.bytes()).into_owned();
    let logged = log
        .lines()
        .filter(|line| line.contains("is left out of its certificate") && line.contains(MOVED));
    // Once by each of the servers that ordered it.
    assert_eq!(logged.count(), 2, "{log}");
}

#[tokio::test]
async fn a_certificate_kept_for_a_name_is_sealed_again_too() {
    let site = Site::new().await;
    site.host(DOMAIN, &[IMAP]);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&server.once(DOMAIN, is_issued).await);
    let kept = site.served(&server, IMAP).await.expect("served");
    site.ca.state().forbids = vec![("order", IMAP)];
    site.elapse(LIFETIME * 5 / 6);
    server.once(DOMAIN, |group| expiry(group) > first).await;

    let store = Arc::clone(&server.store);
    let sealed_under = store.newest_server_dek_generation().expect("one");
    store.rotate_server_dek().await.expect("rotated");
    site.elapse(ACME_NAME_RETRY_MAX);
    let retired = async {
        while store.retire_server_dek(sealed_under).await.is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), retired)
        .await
        .expect("nothing is sealed under it any more");
    drop(store);
    server.stop().await;
    let server = site.start(BOTH).await;
    assert_eq!(site.served(&server, IMAP).await, Some(kept));
    server.stop().await;
}

#[tokio::test]
async fn the_mail_host_is_given_up_last_and_only_for_the_others() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    site.ca.state().forbids = vec![("order", MAIL)];
    site.elapse(LIFETIME * 2 / 3);
    server.own(has_failed).await;
    let half = LIFETIME / 3 / 2;
    site.elapse(half + HOUR);
    site.settled().await;
    assert_eq!(expiry(&server.group("server").expect("it")), first);
    site.elapse(half / 2);
    let group = server.own(|group| expiry(group) > first).await;
    assert_eq!(names_of(&group), [CONTENT]);
    assert_eq!(left_out(&group), [MAIL]);
    site.served(&server, MAIL).await.expect("by the one before");
    server.stop().await;
}

#[tokio::test]
async fn an_expired_certificate_is_shown_so_served_on_smtp_alone_and_replaced_at_once() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    server.stop().await;
    site.clock.elapse(LIFETIME * 2);
    site.authority_is_down();
    site.dns(CONTENT, Dns::Absent);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    // It counts for none of its names.
    let left_out: Vec<_> = group.left_out.iter().map(|out| &out.name).collect();
    assert_eq!(left_out, [CONTENT]);
    let certificate = group.certificate.expect("shown");
    assert!(certificate.expired);
    assert_eq!(certificate.expires_at_unix_ms, first);
    assert_eq!(site.served_at(&server, MAIL, first).await, None);
    let mail_host = &name(MAIL);
    site.shown_at(&server, Serves::Smtp { mail_host }, MAIL, first)
        .await
        .expect("still in use on SMTP");
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    server.stop().await;

    // Nothing but a failed attempt holds it back at a start.
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    server.stop().await;
    site.clock.elapse(LIFETIME * 2);
    let server = site.start(BOTH).await;
    let group = server
        .own(|group| is_issued(group) && expiry(group) > first)
        .await;
    assert!(!group.certificate.expect("one").expired);
    site.served(&server, MAIL).await.expect("served");
    server.stop().await;
}

#[tokio::test]
async fn a_certificate_over_when_it_comes_is_refused_for_every_group() {
    let tolerance = i64::try_from(CERTIFICATE_CLOCK_TOLERANCE.as_secs()).expect("short");
    let lifetime = i64::try_from(LIFETIME.as_secs()).expect("short");
    let site = Site::new().await;
    site.host(DOMAIN, &[]);
    site.ca.state().backdates_seconds = lifetime + 1;
    let server = site.start(BOTH).await;
    for group in ["server", DOMAIN] {
        let group = server.once(group, has_failed).await;
        assert!(error_of(&group).contains("expired on"), "{group:?}");
        assert_eq!(group.certificate, None);
    }
    assert_eq!(site.orders(), 1, "the clock is wrong for the other too");
    // One that begins a little later is as good as any.
    site.ca.state().backdates_seconds = -tolerance;
    site.elapse(ACME_RETRY_MIN);
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn a_clock_that_jumps_ahead_does_not_order_every_certificate_at_once() {
    let site = Site::new().await;
    let domains: [(&str, &[&str]); 3] = [("example.com", &[]), ("example.net", &[]), (DOMAIN, &[])];
    site.host_all(&domains, &[]);
    let server = site.start(BOTH).await;
    server.issued().await;
    for (domain, _) in domains {
        server.once(domain, is_issued).await;
    }
    assert_eq!(site.orders(), 4);
    // Ahead of the certification authority by as much.
    let ahead = LIFETIME * 3 / 4;
    site.ca.state().backdates_seconds = i64::try_from(ahead.as_secs()).expect("short");
    site.elapse(ahead);
    until(|| (site.orders() == 5).then_some(())).await;
    site.settled().await;
    assert_eq!(site.orders(), 5, "the others wait");
    // The one that was renewed is due by its dates, and not renewed again.
    for order in 6..=8 {
        site.elapse(ACME_RETRY_MIN * 8);
        until(|| (site.orders() == order).then_some(())).await;
        site.settled().await;
        assert_eq!(site.orders(), order);
    }
    site.elapse(ACME_RETRY_MAX);
    site.settled().await;
    assert_eq!(site.orders(), 8);
    server.stop().await;
}

#[tokio::test]
async fn a_new_name_goes_first_then_the_renewal_with_the_least_time_left() {
    let site = Site::new().await;
    site.ca.state().lifetime = Some(DAY * 93);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first: (&str, &[&str]) = ("example.net", &[]);
    site.ca.state().lifetime = Some(DAY * 92);
    site.host_all(&[first], &[]);
    server.once("example.net", is_issued).await;
    site.ca.state().lifetime = Some(DAY * 91);
    site.host_all(&[first, (DOMAIN, &[])], &[]);
    server.once(DOMAIN, is_issued).await;
    let before = site.orders();
    site.ca.state().lifetime = None;

    site.clock.elapse(DAY * 62);
    site.host_all(&[first, (DOMAIN, &[]), ("example.com", &[])], &[]);
    until(|| (site.issued.load(Ordering::Relaxed) == before + 4).then_some(())).await;
    let orders = site.ca.state().orders[before..].to_vec();
    let expected = [
        "mta-sts.example.com",
        "mta-sts.example.org",
        "mta-sts.example.net",
        MAIL,
    ];
    for (order, name) in orders.iter().zip(expected) {
        assert!(order.contains(name), "{name}: {orders:?}");
    }
    server.stop().await;
}

#[tokio::test]
async fn a_year_goes_by_without_an_expired_certificate_nor_an_alert() {
    let site = Site::new().await;
    // Six days for the domain that comes last.
    site.host("example.net", &["imap.example.net"]);
    let server = site.start(BOTH).await;
    server.issued().await;
    server.once("example.net", is_issued).await;
    site.ca.state().lifetime = Some(DAY * 6);
    let domains: [(&str, &[&str]); 2] = [("example.net", &["imap.example.net"]), (DOMAIN, &[IMAP])];
    site.host_all(&domains, &[]);
    server.once(DOMAIN, is_issued).await;
    for _ in 0..365 * 4 {
        site.elapse(DAY / 4);
        until(|| {
            let groups = server.status.groups();
            let now = site.clock.now_unix_ms();
            let is_well = |group: &GroupStatus| is_issued(group) && expiry(group) > now;
            // No step begins in the middle of an order, which would time out.
            let is_due = |group: &GroupStatus| expiry(group) - now <= 2 * 86_400_000;
            groups
                .iter()
                .all(|(_, group)| is_well(group) && !is_due(group))
                .then_some(())
        })
        .await;
        for host in [MAIL, "imap.example.net", IMAP] {
            site.served(&server, host).await.expect("served");
        }
    }
    assert!(site.orders() > 365 / 4, "{}", site.orders());
    assert_eq!(site.alerts.raised(), 0);
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    server.stop().await;
}

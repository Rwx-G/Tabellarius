//! Until when a person is told, and of what.

use tabellarius_types::limits::{ACME_ORDER_CHECK_INTERVAL, CERTIFICATE_EXPIRY_ALERT};

use super::ca::LIFETIME;
use super::published::{awaits, value_of};
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

impl Site {
    /// The text of the one alert open about an expiry.
    fn told(&self) -> String {
        let [alert] = &self.expiry_alerts()[..] else {
            panic!("{:?}", self.expiry_alerts());
        };
        alert.to_string()
    }
}

#[tokio::test]
async fn a_mail_host_given_up_is_told_until_a_certificate_has_it_again() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    site.ca.state().forbids = vec![("order", MAIL)];
    site.elapse(LIFETIME * 2 / 3);
    server.own(has_failed).await;
    site.elapse(LIFETIME / 4);
    let group = server.own(|group| expiry(group) > first).await;
    assert_eq!(names_of(&group), [CONTENT]);
    site.settled().await;
    let told = site.told();
    assert!(told.contains(MAIL) && !told.contains(CONTENT), "{told}");
    assert!(told.contains("Cannot issue for"), "{told}");

    // It goes dark, which ends nothing, nor does a start.
    site.elapse(LIFETIME / 12 + DAY);
    site.settled().await;
    assert_eq!(site.served(&server, MAIL).await, None);
    let told = site.told();
    assert!(told.contains("expired on"), "{told}");
    server.stop().await;
    let server = site.start(BOTH).await;
    site.settled().await;
    assert!(site.told().contains(MAIL));
    assert_eq!(site.alerts.raised(), 1);

    site.ca.state().forbids.clear();
    site.elapse(ACME_RETRY_MAX);
    server.issued().await;
    until(|| site.expiry_alerts().is_empty().then_some(())).await;
    assert_eq!(site.alerts.raised(), 1);
    server.stop().await;
}

#[tokio::test]
async fn a_name_a_kept_certificate_serves_is_told_ahead_of_its_end() {
    let site = Site::new().await;
    site.host(DOMAIN, &[IMAP]);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&server.once(DOMAIN, is_issued).await);
    site.ca.state().forbids = vec![("order", IMAP)];
    site.elapse(LIFETIME * 5 / 6);
    server.once(DOMAIN, |group| expiry(group) > first).await;
    server.issued().await;
    site.nothing_told_before(LIFETIME / 6 - CERTIFICATE_EXPIRY_ALERT)
        .await;
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    let told = site.told();
    assert!(
        told.contains(IMAP) && !told.contains("mta-sts.example.org"),
        "{told}"
    );
    // The name is not one of the server any more.
    site.host(DOMAIN, &[]);
    until(|| site.expiry_alerts().is_empty().then_some(())).await;
    server.stop().await;
}

#[tokio::test]
async fn a_renewal_that_succeeds_at_once_is_not_told() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    let first = expiry(&server.issued().await);
    server.stop().await;
    site.clock.elapse(LIFETIME * 9 / 10);
    let server = site.start(BOTH).await;
    server.own(|group| expiry(group) > first).await;
    site.settled().await;
    assert_eq!(site.alerts.raised(), 0);
    // No attempt is made at all, and none would help.
    site.set(|settings| settings.contact.clear());
    site.elapse(LIFETIME * 9 / 10);
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    assert!(site.told().contains("acme.contact"), "{}", site.told());
    server.stop().await;
}

#[tokio::test]
async fn an_open_alert_says_what_the_last_attempt_says() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    site.authority_is_down();
    site.elapse(LIFETIME * 9 / 10);
    until(|| (site.expiry_alerts().len() == 1).then_some(())).await;
    assert!(site.told().contains("down for the tests"));
    let other = refusal(503, "serverInternal", "said later", None);
    site.ca.state().refuses.insert("order", other);
    site.elapse(ACME_RETRY_MIN);
    until(|| site.told().contains("said later").then_some(())).await;
    assert_eq!(site.alerts.raised(), 1);
    server.stop().await;
}

#[tokio::test]
async fn a_record_is_told_until_its_name_is_certified_and_never_once_it_is_of_no_use() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&site.publish_shown(&server).await);
    site.elapse(LIFETIME * 2 / 3);
    let value = value_of(&server.once(DOMAIN, awaits).await);
    let told = || {
        let [alert] = &site.records_alerts()[..] else {
            panic!("{:?}", site.records_alerts());
        };
        alert.to_string()
    };
    until(|| (site.records_alerts().len() == 1).then_some(())).await;
    // The name goes dark.
    site.elapse(LIFETIME / 6);
    server.once(DOMAIN, |group| expiry(group) > first).await;
    site.elapse(LIFETIME / 6 + DAY);
    site.settled().await;
    assert_eq!(site.served(&server, IMAP).await, None);
    assert!(told().contains(&value), "{}", told());
    assert!(told().contains("expired on"), "{}", told());

    let all = 0..site.orders();
    site.ca.state().ended.extend(all);
    site.authority_is_down();
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    server.once(DOMAIN, |group| !awaits(group)).await;
    site.settled().await;
    assert!(!told().contains(&value), "{}", told());
    site.ca.state().refuses.clear();
    site.elapse(ACME_RETRY_MAX);
    let other = value_of(&server.once(DOMAIN, awaits).await);
    until(|| told().contains(&other).then_some(())).await;
    assert!(!told().contains(&value));
    site.publish_shown(&server).await;
    until(|| site.records_alerts().is_empty().then_some(())).await;
    server.stop().await;
}

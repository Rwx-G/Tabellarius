//! What an attempt that failed makes the next one wait for.

use tabellarius_types::limits::{ACME_ORDER_STEP_TIMEOUT, ACME_RECORD_CHECK_INTERVAL};

use super::ca::{LIFETIME, Stuck};
use super::published::{awaits, lacking, value_of, values};
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
const SECOND: Duration = Duration::from_secs(1);
const WAIT: Duration = Duration::from_secs(7200);

#[tokio::test]
async fn past_half_of_the_time_left_the_attempts_keep_their_pace() {
    let site = Site::new().await;
    let mut server = site.start(BOTH).await;
    server.issued().await;
    // It never goes without the mail host at that point.
    site.ca.state().forbids = vec![("order", MAIL)];
    site.elapse(LIFETIME * 2 / 3);
    site.failed(1).await;
    // What it may go without changed: one attempt at once, and no other.
    site.elapse(LIFETIME / 3 / 2);
    site.failed(2).await;
    for restarts in [false, true] {
        if restarts {
            server.stop().await;
            server = site.start(BOTH).await;
        }
        site.settled().await;
        site.failed(2).await;
    }
    site.elapse(ACME_RETRY_MIN);
    site.failed(3).await;
    server.stop().await;
}

#[tokio::test]
async fn a_wait_asked_for_holds_when_a_name_may_be_given_up() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("order", down);
    // A minute before half of the time that is left.
    let minute = Duration::from_secs(60);
    site.elapse(LIFETIME * 5 / 6 - minute);
    site.failed(1).await;
    site.ca.state().refuses.clear();
    site.elapse(minute * 2);
    site.settled().await;
    let orders = site.orders();
    assert_eq!(orders, 1);
    site.nothing_before(WAIT - minute * 2).await;
    until(|| (site.orders() == orders + 1).then_some(())).await;
    server.issued().await;
    server.stop().await;
}

/// A site whose order for [`IMAP`] can be taken up at the next look, with
/// how many orders there were and the value of its record.
async fn with_a_published_record() -> (Site, Server, usize, String) {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let group = server
        .once(DOMAIN, |group| {
            lacking(group).is_some() && group.certificate.is_some()
        })
        .await;
    let value = value_of(&group);
    site.publish(values(&[&value]), values(&[&value]));
    let orders = site.orders();
    (site, server, orders, value)
}

fn has_imap(group: &GroupStatus) -> bool {
    is_issued(group) && names_of(group).contains(&IMAP)
}

#[tokio::test]
async fn an_order_whose_certificate_cannot_be_had_yet_is_taken_up_again() {
    let (site, server, orders, value) = with_a_published_record().await;
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("finalize", down);
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    site.failed(1).await;
    site.ca.state().refuses.clear();
    site.settled().await;
    assert_eq!(value_of(&server.once(DOMAIN, awaits).await), value);
    site.nothing_before(WAIT).await;
    server.once(DOMAIN, has_imap).await;
    assert_eq!(site.orders(), orders, "the same order");
    assert_eq!(site.failed.load(Ordering::Relaxed), 1);
    server.stop().await;
}

#[tokio::test]
async fn an_order_the_authority_is_slow_to_issue_for_is_waited_for() {
    let (site, server, orders, value) = with_a_published_record().await;
    {
        let mut state = site.ca.state();
        state.stuck = Some(Stuck::Issuing);
        state.asks = Some("7200");
    }
    let requested = site.asked("POST /finalize/");
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    // It asks to wait for longer than an attempt lasts.
    site.failed(1).await;
    assert_eq!(site.asked("POST /finalize/"), requested + 1);
    site.settled().await;
    assert_eq!(value_of(&server.once(DOMAIN, awaits).await), value);
    // Longer than between two questions whether it is still open.
    for _ in 0..2 {
        site.elapse(WAIT / 2 - ACME_ORDER_STEP_TIMEOUT);
        site.settled().await;
        let group = server.group(DOMAIN).expect("it");
        assert!(awaits(&group), "nothing is over: {group:?}");
        assert_eq!(value_of(&group), value);
        let error = error_of(&group);
        assert!(error.contains("issue the certificate"), "{error}");
        assert_eq!(site.failed.load(Ordering::Relaxed), 1);
    }
    // Asked for again, it is not there yet.
    site.ca.state().asks = None;
    let polled = site.asked("POST /order/");
    site.elapse(ACME_ORDER_STEP_TIMEOUT * 2);
    // The second time, the wait for this step has begun.
    until(|| (site.asked("POST /order/") > polled + 1).then_some(())).await;
    site.clock.elapse(ACME_ORDER_STEP_TIMEOUT);
    site.failed(2).await;
    site.settled().await;
    assert_eq!(value_of(&server.once(DOMAIN, awaits).await), value);
    site.ca.state().stuck = None;
    site.elapse(ACME_RETRY_MIN * 2);
    server.once(DOMAIN, has_imap).await;
    assert_eq!(site.orders(), orders, "the same order");
    assert_eq!(site.asked("POST /finalize/"), requested + 1);
    assert_eq!(site.failed.load(Ordering::Relaxed), 2);
    server.stop().await;
}

#[tokio::test]
async fn an_order_cut_by_a_stop_is_taken_up_again_after_a_wait() {
    let (site, server, orders, value) = with_a_published_record().await;
    site.ca.state().hangs = Some("finalize");
    let requested = site.asked("POST /finalize/");
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    until(|| (site.asked("POST /finalize/") > requested).then_some(())).await;
    server.stop().await;
    site.ca.state().hangs = None;
    let server = site.start(BOTH).await;
    site.settled().await;
    let group = server.group(DOMAIN).expect("it");
    assert_eq!(value_of(&group), value);
    assert!(error_of(&group).contains("stopped before it ended"));
    site.nothing_before(ACME_RETRY_MIN).await;
    server.once(DOMAIN, has_imap).await;
    assert_eq!(site.orders(), orders, "the same order");
    server.stop().await;
}

#[tokio::test]
async fn another_contact_has_a_published_order_taken_up_at_once() {
    let (site, server, orders, _) = with_a_published_record().await;
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("finalize", down);
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    site.failed(1).await;
    site.ca.state().refuses.clear();
    site.settled().await;
    site.set(|settings| settings.contact = "postmaster@example.com".to_owned());
    server.once(DOMAIN, has_imap).await;
    assert_eq!(site.orders(), orders);
    server.stop().await;
}

#[tokio::test]
async fn certificates_dated_an_hour_back_do_not_delay_the_others() {
    let site = Site::new().await;
    site.host_all(&[("example.net", &[]), (DOMAIN, &[])], &[]);
    // As the authorities do, for the clients whose clock is late.
    site.ca.state().backdates_seconds = 3600;
    let server = site.start(BOTH).await;
    server.issued().await;
    for domain in ["example.net", DOMAIN] {
        server.once(domain, is_issued).await;
    }
    site.elapse(LIFETIME * 2 / 3);
    until(|| (site.orders() == 6).then_some(())).await;
    server.stop().await;
}

/// How long the job of a server sleeps, once it has nothing left to do.
async fn sleeps(issuance: &mut Issuance, site: &Site) -> Duration {
    let hosts = Arc::clone(&site.hosts.borrow());
    loop {
        let wait = issuance.pass(&hosts).await;
        if !wait.is_zero() {
            return wait;
        }
    }
}

#[tokio::test]
async fn the_job_sleeps_until_the_first_thing_it_has_to_do() {
    let site = Site::with_a_record().await;
    let store = site.store().await;
    let (mut issuance, _tls) = site.issuance(&store, BOTH).await;
    // A look at the nameservers is under way: the next thing is to look at
    // the keys.
    assert_eq!(sleeps(&mut issuance, &site).await, ACME_NAME_RETRY_MAX);
    issuance.end_look().await;
    assert_eq!(
        sleeps(&mut issuance, &site).await,
        ACME_RECORD_CHECK_INTERVAL
    );
    site.clock.elapse(SECOND);
    assert_eq!(
        sleeps(&mut issuance, &site).await,
        ACME_RECORD_CHECK_INTERVAL - SECOND
    );

    // With nothing to wait for, then a little before the renewal is due.
    site.set(|settings| settings.dns_names.clear());
    assert_eq!(sleeps(&mut issuance, &site).await, ACME_NAME_RETRY_MAX);
    let before = ACME_NAME_RETRY_MAX / 2;
    // The domain, whose last certificate is a second younger.
    site.host_all(&[], &[]);
    sleeps(&mut issuance, &site).await;
    site.clock.elapse(LIFETIME * 2 / 3 - SECOND - before);
    assert_eq!(sleeps(&mut issuance, &site).await, before);
    drop(issuance);
    let store = Arc::into_inner(store).expect("held here alone");
    store.close().await.expect("closed");
}

//! What the names of the server are served with, whatever comes of an
//! attempt.

use super::*;

const DOMAIN: &str = "example.org";
const AUTOCONFIG: &str = "autoconfig.example.org";
const MTA_STS: &str = "mta-sts.example.org";
const IMAP: &str = "imap.example.org";

fn is_held_back(group: &GroupStatus) -> bool {
    matches!(&group.state, State::Waiting { reason } if reason.contains("would lose"))
}

/// A site that has a certificate for the names of [`DOMAIN`].
async fn with_a_domain() -> (Site, Server) {
    let site = Site::new().await;
    site.host(DOMAIN, &[]);
    let server = site.start(BOTH).await;
    server.issued().await;
    server
        .once(DOMAIN, |group| group.state == State::Issued)
        .await;
    (site, server)
}

#[tokio::test]
async fn the_mail_host_is_never_lost() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    for lost in [Dns::Absent, Dns::Silent] {
        site.dns(MAIL, lost);
        site.has_address(CONTENT, true);
        site.elapse(ACME_NAME_LOSS_INTERVAL * 30);
        let group = server.own(is_held_back).await;
        assert!(waits_for(&group).contains(MAIL), "{group:?}");
        assert_eq!(left_out(&group), [""; 0], "{MAIL} is in use");
        assert_eq!(site.orders(), 1);
        site.served(&server, MAIL).await.expect("served");
    }
    site.has_address(MAIL, true);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.issued().await;
    assert_eq!(names_of(&group), [MAIL, CONTENT]);
    server.stop().await;
}

#[tokio::test]
async fn the_mail_host_waits_for_no_other_name() {
    let site = Site::new().await;
    site.has_address(MAIL, false);
    let server = site.start(BOTH).await;
    let group = server.own(|group| group.certificate.is_some()).await;
    assert_eq!(names_of(&group), [CONTENT]);
    // Without it, a certificate would only lose the other name.
    for kind in [ALPN, HTTP] {
        let mut state = site.ca.state();
        state.unreachable.insert((MAIL.to_owned(), kind));
    }
    site.has_address(MAIL, true);
    site.dns(CONTENT, Dns::Silent);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("would lose"), "{group:?}");
    assert_eq!(names_of(&group), [CONTENT]);

    site.ca.state().unreachable.clear();
    site.elapse(ACME_RETRY_MIN);
    let group = server.own(|group| names_of(group) == [MAIL]).await;
    assert_eq!(left_out(&group), [CONTENT]);
    let before = site.served(&server, CONTENT).await;
    assert!(before.is_some(), "the certificate it was in goes on");
    assert_ne!(site.served(&server, MAIL).await, before);
    server.stop().await;
}

#[tokio::test]
async fn no_answer_of_the_dns_is_not_an_absence() {
    let (site, server) = with_a_domain().await;
    site.clock.elapse(ACME_NAME_LOSS_INTERVAL * 30);
    site.host_but(DOMAIN, &[IMAP], &[(AUTOCONFIG, Dns::Silent)]);
    let group = server.once(DOMAIN, is_held_back).await;
    let reason = waits_for(&group);
    assert!(reason.contains(AUTOCONFIG) && reason.contains("no nameserver"));
    let orders = site.orders();
    site.elapse(ACME_NAME_LOSS_INTERVAL);
    site.settled().await;
    assert_eq!(site.orders(), orders, "whatever the age");

    site.dns(AUTOCONFIG, Dns::Absent);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server
        .once(DOMAIN, |group| names_of(group).contains(&IMAP))
        .await;
    assert!(!names_of(&group).contains(&AUTOCONFIG));
    server.stop().await;
}

#[tokio::test]
async fn a_group_held_back_looks_its_new_names_up_again() {
    let (site, server) = with_a_domain().await;
    site.host_but(DOMAIN, &[IMAP], &[(AUTOCONFIG, Dns::Silent)]);
    server.once(DOMAIN, is_held_back).await;
    let orders = site.orders();
    site.dns(IMAP, Dns::Absent);
    site.dns(AUTOCONFIG, Dns::Address);
    site.elapse(ACME_NAME_RETRY_MAX);
    server.once(DOMAIN, |group| left_out(group) == [IMAP]).await;
    assert_eq!(site.orders(), orders);
    server.stop().await;
}

#[tokio::test]
async fn a_change_of_the_hosts_looks_every_name_up_again() {
    let (site, server) = with_a_domain().await;
    site.host_but(DOMAIN, &[], &[(AUTOCONFIG, Dns::Absent)]);
    site.host_all(&[(DOMAIN, &[IMAP])], &[(IMAP, Dns::Absent)]);
    server.once(DOMAIN, |group| left_out(group) == [IMAP]).await;
    // Asleep until its next look, which the clock never reaches.
    site.settled().await;
    site.host_all(&[(DOMAIN, &[IMAP]), ("example.net", &[])], &[]);
    server
        .once(DOMAIN, |group| names_of(group).contains(&IMAP))
        .await;
    server.stop().await;
}

#[tokio::test]
async fn a_name_in_use_that_the_authority_refuses_is_not_lost() {
    let (site, server) = with_a_domain().await;
    site.ca.state().forbids = vec![("order", AUTOCONFIG)];
    site.clock.elapse(ACME_NAME_LOSS_INTERVAL * 30);
    site.host(DOMAIN, &[IMAP]);
    let group = server.once(DOMAIN, has_failed).await;
    let error = error_of(&group);
    assert!(
        error.contains("would lose") && error.contains(AUTOCONFIG),
        "{error}"
    );
    assert_eq!(names_of(&group), [AUTOCONFIG, MTA_STS]);
    site.served(&server, AUTOCONFIG).await.expect("served");
    site.ca.state().forbids.clear();
    site.elapse(ACME_RETRY_MIN);
    let group = server
        .once(DOMAIN, |group| group.state == State::Issued)
        .await;
    assert_eq!(names_of(&group).len(), 3);
    server.stop().await;
}

#[tokio::test]
async fn a_certificate_the_store_refuses_is_served_and_stored_later() {
    let site = Site::new().await;
    let server = site.start(&[]).await;
    let tamper = async |sql: &str| {
        let changed = server.store.tamper(DatabaseName::Global, sql).await;
        changed.expect("changed");
    };
    server.job.abort();
    tamper(
        "CREATE TRIGGER refuse BEFORE INSERT ON acme_certificates
         BEGIN SELECT RAISE(ABORT, 'full'); END",
    )
    .await;
    let second = site.start_on(Arc::clone(&server.store), BOTH).await;
    let group = second.issued().await;
    let shown = site.served(&second, MAIL).await.expect("served");
    let group = second
        .own(|now| has_failed(now) || group.last_attempt.is_none())
        .await;
    assert!(error_of(&group).contains("was not stored"), "{group:?}");
    assert_eq!(site.issued.load(Ordering::Relaxed), 1);

    tamper("DROP TRIGGER refuse").await;
    site.elapse(ACME_NAME_RETRY_MAX);
    second.own(|group| !has_failed(group)).await;
    assert_eq!(site.orders(), 1);
    drop(second.tls);
    second.job.abort();
    let _ = second.job.await;
    drop(second.store);
    server.stop().await;

    let server = site.start(BOTH).await;
    assert_eq!(site.served(&server, MAIL).await, Some(shown));
    assert_eq!(site.orders(), 1);
    server.stop().await;
}

#[tokio::test]
async fn nothing_is_ordered_for_a_store_that_takes_nothing() {
    let site = Site::new().await;
    let store = site.store().await;
    let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON acme_attempts
                  BEGIN SELECT RAISE(ABORT, 'full'); END";
    let changed = store.tamper(DatabaseName::Global, refuse).await;
    changed.expect("changed");
    let server = site.start_on(store, BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("nothing is ordered"), "{group:?}");
    assert_eq!(site.asked(""), 0);
    let changed = server
        .store
        .tamper(DatabaseName::Global, "DROP TRIGGER refuse");
    changed.await.expect("changed");
    site.nothing_before(ACME_RETRY_MIN).await;
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn a_name_that_changes_group_is_served_until_the_other_has_it() {
    let site = Site::new().await;
    let shared = "imap.example.net";
    site.host(DOMAIN, &[shared]);
    let server = site.start(BOTH).await;
    server
        .once(DOMAIN, |group| group.state == State::Issued)
        .await;
    server.issued().await;
    let before = site.served(&server, shared).await.expect("served");

    let down = refusal(503, "serverInternal", "down", None);
    site.ca.state().refuses.insert("order", down);
    site.host("example.net", &[shared]);
    server.once("example.net", has_failed).await;
    assert_eq!(server.group(DOMAIN), None);
    assert_eq!(site.served(&server, shared).await, Some(before.clone()));
    assert_eq!(site.served(&server, AUTOCONFIG).await, None);

    site.ca.state().refuses.clear();
    site.elapse(ACME_RETRY_MIN);
    server
        .once("example.net", |group| group.state == State::Issued)
        .await;
    let after = site.served(&server, shared).await.expect("served");
    assert_ne!(after, before);
    let gone = async {
        loop {
            let stored = stored::certificates(&server.store).await.expect("read");
            if stored.held.len() == 2 && stored.attempts.len() == 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), gone)
        .await
        .expect("the certificate of no name is deleted");
    server.stop().await;
}

#[tokio::test]
async fn a_name_left_out_is_logged_once_for_each_reason() {
    let log = Log::start();
    let domain = "once.example";
    let imap = "imap.once.example";
    let site = Site::new().await;
    site.host(domain, &[imap]);
    site.has_address(imap, false);
    let server = site.start(BOTH).await;
    let has_left_out = |reason: &'static str| {
        move |group: &GroupStatus| {
            let out = group.left_out.first();
            out.is_some_and(|out| out.reason.contains(reason))
        }
    };
    server.once(domain, has_left_out("no address")).await;
    let again = async || {
        for _ in 0..3 {
            let before = site.lookups.load(Ordering::Relaxed);
            site.elapse(ACME_NAME_RETRY_MAX);
            until(|| (site.lookups.load(Ordering::Relaxed) > before).then_some(())).await;
        }
    };
    again().await;
    let lines = || log.lines(&["left out", imap]);
    assert_eq!(lines(), 1);
    site.dns(imap, Dns::Silent);
    again().await;
    server.once(domain, has_left_out("no nameserver")).await;
    assert_eq!(lines(), 2);
    // A lookup that panics waits as the others.
    site.dns(imap, Dns::Panics);
    again().await;
    server.once(domain, has_left_out("internal failure")).await;
    let lookups = site.lookups.load(Ordering::Relaxed);
    site.settled().await;
    assert_eq!(site.lookups.load(Ordering::Relaxed), lookups);
    assert_eq!(lines(), 3);

    // Once it is found nothing is said of it any more.
    let down = refusal(503, "serverInternal", "down", None);
    site.ca.state().refuses.insert("order", down);
    site.has_address(imap, true);
    site.elapse(ACME_NAME_RETRY_MAX);
    let group = server.once(domain, has_failed).await;
    assert_eq!(left_out(&group), [""; 0]);
    server.stop().await;
}

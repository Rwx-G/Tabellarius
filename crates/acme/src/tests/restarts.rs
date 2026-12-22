//! What a server finds of the one before it.

use super::ca::LIFETIME;
use super::published::{awaits, value_of};
use super::*;
use crate::ops::AttemptOutcome;

pub(super) async fn tamper(store: &Store, sql: &str) {
    let changed = store.tamper(DatabaseName::Global, sql).await;
    changed.expect("changed");
}

#[tokio::test]
async fn an_order_cut_by_a_stop_is_made_again_with_the_same_account() {
    let site = Site::new().await;
    site.ca.state().hangs = Some("order");
    let server = site.start(BOTH).await;
    until(|| (site.asked("POST /order") > 0).then_some(())).await;
    assert_eq!(server.group("server").expect("it").state, State::Ordering);
    server.stop().await;

    site.ca.state().hangs = None;
    let store = site.store().await;
    let stored = stored::certificates(&store).await.expect("read");
    assert!(stored.held.is_empty() && stored.unusable.is_empty());
    let attempt = stored.attempts.values().next().expect("one");
    assert_eq!(attempt.outcome, AttemptOutcome::Begun);
    let server = site.start_on(store, BOTH).await;
    let group = server.own(|group| group.last_attempt.is_some()).await;
    assert!(error_of(&group).contains("stopped before it ended"));
    site.nothing_before(ACME_RETRY_MIN).await;
    server.issued().await;
    assert_eq!(site.ca.state().accounts.len(), 1);
    server.stop().await;
}

#[tokio::test]
async fn a_failed_attempt_is_shown_and_waited_for_after_a_start() {
    let site = Site::new().await;
    let down = refusal(503, "serverInternal", "said before the stop", None);
    site.ca.state().refuses.insert("order", down);
    let server = site.start(BOTH).await;
    site.failed(1).await;
    // The next wait would be twice as long.
    site.elapse(ACME_RETRY_MIN);
    site.failed(2).await;
    server.own(has_failed).await;
    let logged = logged_ops(&server.store).await;
    assert!(logged > 0);
    until_recorded(&server.store, "said before the stop").await;
    server.stop().await;
    site.ca.state().refuses.clear();

    let minute = Duration::from_secs(60);
    site.clock.elapse(minute);
    let server = site.start(BOTH).await;
    let group = server.own(has_failed).await;
    assert!(error_of(&group).contains("said before the stop"));
    let attempt = group.last_attempt.as_ref().expect("one");
    assert!(attempt.at_unix_ms > AT, "the last one");
    let minutes = (ACME_RETRY_MIN.as_secs() / 60).to_string();
    let reason = waits_for(&group);
    assert!(
        reason.contains("restart") && reason.contains(&minutes),
        "{reason}"
    );
    site.nothing_before(ACME_RETRY_MIN - minute).await;
    server.issued().await;
    server.stop().await;
}

/// Waits until the last attempt stored failed for `reason`.
async fn until_recorded(store: &Store, reason: &str) {
    let recorded = async {
        loop {
            let stored = stored::certificates(store).await.expect("read");
            let mut attempts = stored.attempts.values();
            if attempts.any(|attempt| matches!(&attempt.outcome, AttemptOutcome::Failed(why) if why.contains(reason)))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), recorded)
        .await
        .expect("recorded");
}

#[tokio::test]
async fn only_what_did_not_end_well_waits_after_a_start() {
    // Whether it is due at once after a start `later`, by what was stored.
    let is_due = async |change: &str, later: Duration| {
        let site = Site::new().await;
        let down = refusal(503, "serverInternal", "down", None);
        site.ca.state().refuses.insert("order", down);
        let server = site.start(BOTH).await;
        site.failed(1).await;
        until_recorded(&server.store, "down").await;
        server.stop().await;
        site.ca.state().refuses.clear();
        let store = site.store().await;
        tamper(&store, change).await;
        site.clock.elapse(later);
        let server = site.start_on(store, BOTH).await;
        site.settled().await;
        let is_due = site.orders() > 0;
        if !is_due {
            // No longer than the first wait, whatever the clock said.
            site.elapse(ACME_RETRY_MIN);
        }
        server.issued().await;
        server.stop().await;
        is_due
    };
    let none = Duration::ZERO;
    assert!(!is_due("", none).await);
    assert!(is_due("", ACME_RETRY_MIN).await);
    assert!(is_due("UPDATE acme_attempts SET outcome = 'obtained'", none).await);
    assert!(
        !is_due(
            "UPDATE acme_attempts SET outcome = 'obtained-in-part'",
            none
        )
        .await
    );
    // Another authority was asked, or a clock was ahead.
    assert!(
        is_due(
            "UPDATE acme_attempts SET directory = 'https://x.example/'",
            none
        )
        .await
    );
    assert!(!is_due("UPDATE acme_attempts SET at = 9223372036854775807", none).await);
    assert!(is_due("UPDATE acme_attempts SET at = -9223372036854775808", none).await);
}

#[tokio::test]
async fn a_failure_of_every_group_is_stored_for_each() {
    let site = Site::new().await;
    site.host("example.org", &[]);
    let limited = refusal(429, "rateLimited", "too many", None);
    site.ca.state().refuses.insert("order", limited);
    let server = site.start(BOTH).await;
    site.failed(1).await;
    server.once("example.org", has_failed).await;
    until_recorded(&server.store, "too many").await;
    server.stop().await;
    let asked = site.asked("");
    let server = site.start(BOTH).await;
    site.settled().await;
    assert_eq!(site.asked(""), asked);
    server.stop().await;
}

#[tokio::test]
async fn a_change_of_the_contact_after_a_start_tries_at_once() {
    let site = Site::new().await;
    site.ca.state().refuses_contacts = true;
    let server = site.start(BOTH).await;
    site.failed(1).await;
    until_recorded(&server.store, "contact").await;
    server.stop().await;
    site.ca.state().refuses_contacts = false;
    let server = site.start(BOTH).await;
    server.own(has_failed).await;
    site.set(|settings| settings.contact = "postmaster@example.com".to_owned());
    server.issued().await;
    server.stop().await;
}

#[tokio::test]
async fn the_age_of_a_certificate_survives_a_clock_that_was_ahead() {
    let site = Site::new().await;
    site.host("example.org", &[]);
    let server = site.start(BOTH).await;
    server
        .once("example.org", |group| group.state == State::Issued)
        .await;
    server.issued().await;
    server.stop().await;
    let store = site.store().await;
    let ahead = "UPDATE acme_certificates SET issued_at = issued_at + 315360000000";
    tamper(&store, ahead).await;
    let gone = ("autoconfig.example.org", Dns::Absent);
    site.host_but("example.org", &["imap.example.org"], &[gone]);
    let server = site.start_on(store, BOTH).await;
    server
        .once("example.org", |group| {
            names_of(group) == ["mta-sts.example.org", "imap.example.org"]
        })
        .await;
    server.stop().await;
}

/// The bytes a key is bound to are in the data of every release: written
/// out, they cannot change with the code.
#[test]
fn the_contexts_of_the_sealed_keys_do_not_change() {
    let of = |domain: Option<&str>, part| {
        stored::certificate_context(&GroupId {
            domain: domain.map(name),
            part,
        })
    };
    assert_eq!(of(None, 0), b"acme_certificates\0\x000");
    assert_eq!(
        of(Some("example.org"), 12),
        b"acme_certificates\0example.org\x0012"
    );
    let kept = |domain: Option<&str>, part| {
        let domain = domain.map(name);
        stored::kept_context(&GroupId { domain, part }, AT)
    };
    assert_eq!(
        kept(None, 0),
        b"acme_kept_certificates\0\x000\x001796515200000"
    );
    assert_eq!(
        kept(Some("example.org"), 12),
        b"acme_kept_certificates\0example.org\x0012\x001796515200000"
    );
    assert_eq!(
        stored::account_context("https://acme.example.com/directory"),
        b"acme_accounts\0https://acme.example.com/directory"
    );
}

#[tokio::test]
async fn a_group_whose_key_cannot_be_opened_is_ordered_again() {
    let site = Site::new().await;
    let mut hosts = HostSet::new(name(MAIL)).expect("short enough");
    hosts
        .add_domain(&name("example.org"), &[].into())
        .expect("short enough");
    for name in ["mta-sts.example.org", "autoconfig.example.org"] {
        site.has_address(name, true);
    }
    site.hosts.send_replace(Arc::new(hosts));
    let server = site.start(BOTH).await;
    until(|| (server.group("example.org")?.state == State::Issued).then_some(())).await;
    let of_domain = site.served(&server, "mta-sts.example.org").await;
    server.stop().await;

    // The key of one row in the other.
    let store = site.store().await;
    let sealed: Vec<u8> = store
        .read(DatabaseName::Global, |connection| {
            let sql = "SELECT sealed_key FROM acme_certificates WHERE domain = 'example.org'";
            connection.query_row(sql, [], |row| row.get(0))
        })
        .await
        .expect("read");
    let read = stored::certificates(&store).await.expect("read");
    let own = &read.held[&GroupId {
        domain: None,
        part: 0,
    }];
    let own_row = stored::certificate_context(&GroupId {
        domain: None,
        part: 0,
    });
    assert!(store.open_signing_key(&sealed, &own_row).is_err());
    let HeldRow::Stored(generation) = own.row else {
        panic!("stored")
    };
    let altered = StoreCertificate {
        domain: None,
        part: 0,
        names: vec![MAIL.to_owned(), CONTENT.to_owned()],
        key_type: DEFAULT_KEY_TYPE.name().to_owned(),
        key_generation: generation.get(),
        sealed_key: sealed,
        chain: own.chain.clone(),
        directory: own.directory.clone(),
        issued_at_unix_ms: AT,
    };
    submit(&store, AcmeOp::StoreCertificate(altered))
        .await
        .expect("stored");

    let read = stored::certificates(&store).await.expect("read");
    assert_eq!((read.held.len(), read.unusable.len()), (1, 1));
    let orders = site.orders();
    let server = site.start_on(store, BOTH).await;
    assert_eq!(site.served(&server, "mta-sts.example.org").await, of_domain);
    server.issued().await;
    site.served(&server, MAIL).await.expect("served");
    assert_eq!(site.orders(), orders + 1);
    server.stop().await;
}

#[tokio::test]
async fn rows_that_cannot_be_used_are_deleted_and_their_generation_retires() {
    for (change, is_ordered_again) in [
        ("UPDATE acme_certificates SET sealed_key = x'00'", true),
        ("UPDATE acme_certificates SET names = 'not_a_name'", true),
        ("UPDATE acme_certificates SET part = -1", true),
        ("UPDATE acme_certificates SET domain = 'not_a_name'", true),
        ("UPDATE acme_accounts SET sealed_key = x'00'", false),
    ] {
        let site = Site::new().await;
        let server = site.start(BOTH).await;
        server.issued().await;
        server.stop().await;
        let store = site.store().await;
        tamper(&store, change).await;
        // No attempt, which would replace the row.
        let server = site.start_on(store, &[]).await;
        let first = server.store.newest_server_dek_generation().expect("one");
        server.store.rotate_server_dek().await.expect("rotated");
        site.elapse(ACME_NAME_RETRY_MAX);
        let retired = async {
            while server.store.retire_server_dek(first).await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), retired)
            .await
            .unwrap_or_else(|_| panic!("{change}: the generation does not retire"));
        server.stop().await;

        let server = site.start(BOTH).await;
        server.issued().await;
        let orders = 1 + usize::from(is_ordered_again);
        assert_eq!(site.orders(), orders, "{change}");
        server.stop().await;
    }
}

#[tokio::test]
async fn a_certificate_in_the_place_of_a_useless_row_is_not_deleted_with_it() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    server.stop().await;
    let store = site.store().await;
    tamper(&store, "UPDATE acme_certificates SET sealed_key = x'00'").await;
    let keep = "CREATE TRIGGER keep BEFORE DELETE ON acme_certificates
                BEGIN SELECT RAISE(ABORT, 'full'); END";
    tamper(&store, keep).await;
    let server = site.start_on(store, BOTH).await;
    server.issued().await;
    assert_eq!(site.orders(), 2);
    until_stored(&server.store).await;
    tamper(&server.store, "DROP TRIGGER keep").await;
    site.elapse(ACME_RETRY_MIN);
    site.settled().await;
    server.stop().await;
    let server = site.start(&[]).await;
    site.served(&server, MAIL).await.expect("still there");
    server.stop().await;
}

/// Waits until the certificate of the server is one that can be used.
async fn until_stored(store: &Store) {
    let waiting = async {
        while stored::certificates(store)
            .await
            .expect("read")
            .held
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), waiting)
        .await
        .expect("stored");
}

#[tokio::test]
async fn a_stored_certificate_is_in_use_before_the_job_begins() {
    let site = Site::new().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    server.stop().await;
    let server = site.start(BOTH).await;
    // Which had no time to begin: the test runs on one thread.
    server.job.abort();
    site.served(&server, MAIL).await.expect("in use");
    assert_eq!(server.group("server").expect("it").state, State::Issued);
    server.stop().await;
}

#[tokio::test]
async fn an_account_whose_key_is_damaged_is_made_again() {
    let site = Site::new().await;
    site.has_address(CONTENT, false);
    let server = site.start(BOTH).await;
    server.own(|group| group.certificate.is_some()).await;
    server.stop().await;
    let store = site.store().await;
    tamper(&store, "UPDATE acme_accounts SET sealed_key = x'00'").await;
    site.has_address(CONTENT, true);
    site.clock.elapse(ACME_RETRY_MIN);
    let server = site.start_on(store, BOTH).await;
    server.issued().await;
    assert_eq!(site.ca.state().accounts.len(), 2);
    server.stop().await;
}

/// The damages to a row of `table` that make it of no use.
fn damages(table: &str, columns: &[&str]) -> Vec<String> {
    let of_group = ["part = -1", "domain = 'not_a_name'", "names = 'not_a_name'"];
    let all = of_group.iter().chain(columns);
    all.map(|damage| format!("UPDATE {table} SET {damage}"))
        .collect()
}

#[tokio::test]
async fn a_damaged_row_costs_the_certificate_in_use_nothing() {
    let (domain, imap, mta_sts) = ("example.org", "imap.example.org", "mta-sts.example.org");
    for damage in damages("acme_kept_certificates", &["sealed_key = x'00'"]) {
        let site = Site::new().await;
        site.host(domain, &[imap]);
        let server = site.start(BOTH).await;
        server.issued().await;
        let first = expiry(&server.once(domain, is_issued).await);
        site.ca.state().forbids = vec![("order", imap)];
        site.elapse(LIFETIME * 5 / 6);
        server.once(domain, |group| expiry(group) > first).await;
        server.issued().await;
        let in_use = site.served(&server, mta_sts).await.expect("served");
        site.settled().await;
        server.stop().await;
        let store = site.store().await;
        tamper(&store, &damage).await;
        let server = site.start_on(store, BOTH).await;
        site.settled().await;
        assert_eq!(site.served(&server, imap).await, None, "{damage}");
        server.stop().await;
        let store = site.store().await;
        let stored = stored::certificates(&store).await.expect("read");
        let left = (stored.held.len(), stored.kept.len(), stored.unusable.len());
        assert_eq!(left, (2, 0, 0), "{damage}");
        let server = site.start_on(store, &[]).await;
        assert_eq!(site.served(&server, mta_sts).await, Some(in_use));
        server.stop().await;
    }
    for damage in damages("acme_orders", &["records = ''"]) {
        let site = Site::with_a_record().await;
        let server = site.start(BOTH).await;
        server.issued().await;
        let group = server
            .once(domain, |group| awaits(group) && group.certificate.is_some())
            .await;
        let value = value_of(&group);
        let in_use = site.served(&server, mta_sts).await.expect("served");
        site.settled().await;
        server.stop().await;
        let store = site.store().await;
        tamper(&store, &damage).await;
        let server = site.start_on(store, BOTH).await;
        assert_eq!(server.group(domain).expect("it").records, [], "{damage}");
        site.elapse(ACME_RETRY_MIN);
        assert_ne!(value_of(&server.once(domain, awaits).await), value);
        assert_eq!(
            site.served(&server, mta_sts).await,
            Some(in_use),
            "{damage}"
        );
        site.settled().await;
        let stored = stored::certificates(&server.store).await.expect("read");
        let left = (
            stored.held.len(),
            stored.orders.len(),
            stored.unusable.len(),
        );
        assert_eq!(left, (2, 1, 0), "{damage}");
        server.stop().await;
    }
}

#[tokio::test]
async fn a_certificate_and_the_one_kept_beside_it_are_stored_together_or_not_at_all() {
    let (domain, imap) = ("example.org", "imap.example.org");
    let site = Site::new().await;
    site.host(domain, &[imap]);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = expiry(&server.once(domain, is_issued).await);
    site.settled().await;
    let refuse = "CREATE TRIGGER full BEFORE INSERT ON acme_kept_certificates
                  BEGIN SELECT RAISE(ABORT, 'full'); END";
    tamper(&server.store, refuse).await;
    site.ca.state().forbids = vec![("order", imap)];
    site.elapse(LIFETIME * 5 / 6);
    server.once(domain, |group| expiry(group) > first).await;
    site.settled().await;
    let expiries = async || {
        let stored = stored::certificates(&server.store).await.expect("read");
        let of = |held: &stored::Held| held.certificate.validity().not_after_unix_ms;
        let of_domain = stored.held.iter().filter(|(id, _)| id.domain.is_some());
        let held: Vec<i64> = of_domain.map(|(_, held)| of(held)).collect();
        (held, stored.kept.values().map(of).collect::<Vec<i64>>())
    };
    assert_eq!(expiries().await, (vec![first], vec![]), "the one before");
    tamper(&server.store, "DROP TRIGGER full").await;
    site.elapse(ACME_NAME_RETRY_MAX);
    site.settled().await;
    let (held, kept) = expiries().await;
    assert!(held[0] > first, "{held:?}");
    assert_eq!(kept, [first]);
    server.stop().await;
}

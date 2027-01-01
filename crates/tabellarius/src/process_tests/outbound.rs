//! Whether mail may leave, from the command line. The tests build the binary
//! with a `resolv.conf` that is not there, so its checks contact nobody.

use super::*;

#[path = "outbound/bounced.rs"]
mod bounced;
#[path = "outbound/sent.rs"]
mod sent;
#[path = "outbound/tls_ways.rs"]
mod tls_ways;
#[path = "outbound/unsubscribed.rs"]
mod unsubscribed;

const SENDING: &str = "outbound.sending";

/// What `tabellarius admin outbound enable` prints with `more`, then its
/// complaint when it fails.
fn enable(site: &Site, more: &[&str]) -> (String, Result<(), String>) {
    let config = site.config().display().to_string();
    let line = [&["outbound", "enable", "--config", &config], more].concat();
    let output = site.admin(SERVICE_UID, &line);
    let text = |bytes| String::from_utf8(bytes).expect("text");
    let failure = (!output.status.success()).then(|| text(output.stderr));
    (text(output.stdout), failure.map_or(Ok(()), Err))
}

fn is_on(site: &Site) -> bool {
    let status = site.administer(&["outbound", "status"]);
    let line = status.lines().next().expect("a line");
    line == "outbound mail  on"
}

#[test]
fn mail_leaves_once_the_checks_were_made_or_overridden_and_a_restart_keeps_it() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    assert!(!is_on(&site));
    assert_eq!(value_of(&site, SENDING), "off");
    for value in ["on", "on overriding dnssec", "yes"] {
        let refused = site.administer_refused(&["config", "set", SENDING, value]);
        assert!(refused.contains("admin outbound enable"), "{refused}");
    }
    assert_eq!(value_of(&site, SENDING), "off");

    let (report, refused) = enable(&site, &[]);
    let refused = refused.expect_err("nobody answers here");
    assert!(report.contains("fail     DNSSEC validation: "), "{report}");
    assert!(report.contains("fix: "), "{report}");
    assert!(refused.contains("--override dnssec"), "{refused}");
    assert!(!is_on(&site));

    // What did not pass depends on the host of the tests.
    let options = refused
        .split('`')
        .find(|part| part.starts_with("--override"));
    let options: Vec<&str> = options.expect("the options").split(' ').collect();
    let (_, missed) = enable(&site, &options[2..]);
    let missed = missed.expect_err("DNSSEC is not overridden");
    assert!(missed.contains("dnssec did not pass"), "{missed}");
    let (printed, enabled) = enable(&site, &[&options[..], &["--reason", "a test"]].concat());
    enabled.expect("enabled");
    assert!(printed.contains("mail may leave the server"), "{printed}");
    assert!(is_on(&site));
    let kept = value_of(&site, SENDING);
    let names: Vec<&str> = options.iter().copied().skip(1).step_by(2).collect();
    assert_eq!(kept, format!("on overriding {}", names.join(",")));

    for (key, value) in [
        ("outbound.source_ipv4", "192.0.2.25"),
        ("outbound.source_ipv6", "2001:db8::25"),
    ] {
        let refused = site.administer_refused(&["config", "set", key, value]);
        assert!(refused.contains("admin outbound disable"), "{refused}");
        assert_eq!(value_of(&site, key), "");
        // No change is none.
        site.administer(&["config", "set", key, ""]);
    }
    server.stop();

    let mut server = site.serve();
    server.wait_ready();
    assert!(is_on(&site));
    assert_eq!(value_of(&site, SENDING), kept);
    let disabled = site.administer(&["outbound", "disable", "--reason", "a test"]);
    assert_eq!(disabled, "no mail may leave the server\n");
    assert!(!is_on(&site));
    site.administer(&["config", "set", "outbound.source_ipv4", "192.0.2.25"]);
    let status = site.administer(&["outbound", "status"]);
    assert!(status.contains("source IPv4    192.0.2.25"), "{status}");
    server.stop();

    // Only a value that is damaged reads as off.
    for (value, expected) in [("on overriding", "off"), ("on", "on")] {
        let sql = format!("UPDATE settings SET value = '{value}' WHERE key = '{SENDING}'");
        let stored = tampered(&site, &sql);
        let mut server = stored.serve();
        server.wait_ready();
        assert_eq!(stored.setting(SENDING).0, expected, "{value}");
        assert_eq!(is_on(&stored), expected == "on", "{value}");
        server.stop();
    }
}

/// The server looks at the history when it starts, so nobody has to wait for
/// another refusal.
#[test]
fn the_alert_about_a_policy_is_there_after_a_start() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    super::submission::add_the_shop(&site);
    assert!(!site.administer(&["alerts", "list"]).contains("policy"));
    server.stop();
    let site = copy_of(&site);
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let now = SystemClock.now_unix_ms();
        crate::policy_refusals::tests::refused(&store, "user01@example.net", now).await;
        store.close().await.expect("closed");
    });
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    wait_until("the alert", || {
        let alerts = site.administer(&["alerts", "list"]);
        assert!(!alerts.contains("user01@"), "{alerts}");
        alerts.contains("Sending identity shop for their policy")
    });
    server.stop();
}

/// Mail would leave from an address that nobody checked.
#[test]
fn a_source_that_is_damaged_keeps_mail_in_until_sending_is_turned_on_again() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let key = "outbound.source_ipv4";
    site.administer(&["config", "set", key, "192.0.2.25"]);
    server.stop();
    let site = tampered(
        &site,
        &format!("UPDATE settings SET value = '127.0.0.1' WHERE key = '{key}'"),
    );
    let site = tampered(
        &site,
        &format!(
            "INSERT INTO settings SELECT '{SENDING}', kind, 'on' FROM settings WHERE key = '{key}'"
        ),
    );
    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(value_of(&site, SENDING), "on");
    let status = site.administer(&["outbound", "status"]);
    let first = status.lines().next().expect("a line");
    assert!(first.starts_with("outbound mail  off: "), "{status}");
    assert!(first.contains(key), "{status}");
    // Nothing gets past the checks: not a value, not even none.
    for value in ["192.0.2.26", ""] {
        let refused = site.administer_refused(&["config", "set", key, value]);
        assert!(refused.contains("admin outbound disable"), "{refused}");
    }
    site.administer(&["outbound", "disable"]);
    site.administer(&["config", "set", key, ""]);
    let status = site.administer(&["outbound", "status"]);
    assert!(status.contains("outbound enable"), "{status}");
    assert!(!status.contains("refused"), "{status}");
    server.stop();
}

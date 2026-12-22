//! The names verified through a DNS record somebody publishes.

use tabellarius_types::limits::{
    ACME_DNS_RENEWAL_LEAD, ACME_ORDER_CHECK_INTERVAL, ACME_RECORD_CHECK_INTERVAL,
    ACME_RECORD_CHECK_INTERVAL_MAX, ACME_RECORD_CHECKS_MAX,
};

use super::ca::{DNS, LIFETIME};
use super::*;

const DOMAIN: &str = "example.org";
const IMAP: &str = "imap.example.org";
const MTA_STS: &str = "mta-sts.example.org";
const FIRST: &str = "ns1.example.net";
const SECOND: &str = "ns2.example.net";

pub(super) fn values(values: &[&str]) -> ServerSays {
    ServerSays::Values(values.iter().map(|&value| value.to_owned()).collect())
}

/// The value of the one record `group` waits for.
pub(super) fn value_of(group: &GroupStatus) -> String {
    let [record] = &group.records[..] else {
        panic!("{group:?}");
    };
    let start = format!("_acme-challenge.{IMAP}. 300 IN TXT \"");
    let value = record.line.strip_prefix(&start).expect("the whole line");
    value.strip_suffix('"').expect("the whole line").to_owned()
}

pub(super) fn awaits(group: &GroupStatus) -> bool {
    !group.records.is_empty()
}

/// What the nameservers lack, once they were asked.
pub(super) fn lacking(group: &GroupStatus) -> Option<&[String]> {
    group.records.first()?.lacking.as_deref()
}

impl Site {
    /// Has each nameserver answer to the question for the record of [`IMAP`].
    pub(super) fn publish(&self, first: ServerSays, second: ServerSays) {
        let servers = vec![(FIRST, first), (SECOND, second)];
        let name = format!("_acme-challenge.{IMAP}");
        self.ca.state().records.insert(name, servers);
    }

    pub(super) fn records_alerts(&self) -> Vec<Alert> {
        self.alerts.open(AlertKind::DnsRecord)
    }

    /// A site whose authority verifies each name of each order, and that has
    /// [`IMAP`] among the names of the setting.
    pub(super) async fn with_a_record() -> Self {
        let site = Self::new().await;
        site.ca.state().forgets_names = true;
        site.host(DOMAIN, &[IMAP]);
        site.set(|settings| settings.dns_names = IMAP.to_owned());
        site
    }

    /// Publishes the record `server` shows on every nameserver, and returns
    /// the group once its certificate has the name.
    pub(super) async fn publish_shown(&self, server: &Server) -> GroupStatus {
        let value = value_of(&server.once(DOMAIN, |group| lacking(group).is_some()).await);
        self.publish(values(&[&value]), values(&[&value]));
        self.elapse(ACME_RECORD_CHECK_INTERVAL_MAX);
        server
            .once(DOMAIN, |group| {
                is_issued(group) && names_of(group).contains(&IMAP)
            })
            .await
    }
}

#[tokio::test]
async fn a_record_is_waited_for_until_every_nameserver_has_it() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    let group = server
        .once(DOMAIN, |group| {
            lacking(group).is_some() && group.certificate.is_some()
        })
        .await;
    let value = value_of(&group);
    assert!(waits_for(&group).contains("publish"), "{group:?}");
    assert_eq!(lacking(&group).expect("asked").len(), 2);
    assert!(!group.records_changed);
    // The other names have a certificate without it.
    assert!(!names_of(&group).contains(&IMAP) && names_of(&group).contains(&MTA_STS));
    assert_eq!(left_out(&group), [IMAP]);
    server.issued().await;
    let orders = site.orders();

    for (first, second, told) in [
        (
            values(&[&value]),
            values(&["old"]),
            vec![format!("{SECOND} has \"old\" instead")],
        ),
        (
            values(&["the last one"]),
            values(&[]),
            vec![
                format!("{FIRST} has \"the last one\" instead"),
                format!("{SECOND} has no such record"),
            ],
        ),
        (
            ServerSays::Silent("no answer in time".to_owned()),
            values(&[&value]),
            vec![format!("{FIRST} gives no answer: no answer in time")],
        ),
    ] {
        site.publish(first, second);
        site.elapse(ACME_RECORD_CHECK_INTERVAL);
        let group = server
            .once(DOMAIN, |group| {
                lacking(group).is_some_and(|found| found == told)
            })
            .await;
        assert_eq!(value_of(&group), value);
    }
    assert_eq!(site.asked("POST /dns"), 0, "the authority was told nothing");

    // Both the last one and this one are published: that is enough.
    site.publish(values(&["old", &value]), values(&[&value]));
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    let group = server
        .once(DOMAIN, |group| {
            is_issued(group) && names_of(group).contains(&IMAP)
        })
        .await;
    assert_eq!(group.records, []);
    assert_eq!(left_out(&group), [""; 0]);
    assert_eq!(names_of(&group).len(), 3);
    assert_eq!(site.orders(), orders, "the same order");
    site.served(&server, IMAP).await.expect("served");
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    // It is for the name of the setting alone.
    for (name, kind) in &site.ca.state().verified {
        assert_eq!(*kind == DNS, name == IMAP, "{name} by {kind}");
    }
    assert_eq!(site.alerts.raised(), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_start_keeps_the_order_and_its_value() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    let group = server
        .once(DOMAIN, |group| awaits(group) && group.certificate.is_some())
        .await;
    server.issued().await;
    let value = value_of(&group);
    let orders = site.orders();
    server.stop().await;
    let server = site.start(BOTH).await;
    let shown = server.group(DOMAIN).expect("shown before the job begins");
    assert_eq!(value_of(&shown), value);
    let group = site.publish_shown(&server).await;
    assert_eq!(group.records, []);
    assert_eq!(site.orders(), orders);
    server.stop().await;
}

#[tokio::test]
async fn an_order_that_is_over_gives_another_value_and_no_failure() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    let group = server
        .once(DOMAIN, |group| awaits(group) && group.certificate.is_some())
        .await;
    server.issued().await;
    let value = value_of(&group);
    // One that waits is asked about from time to time, and stays.
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    let asked = site.asked("POST /order/");
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    until(|| (site.asked("POST /order/") > asked).then_some(())).await;
    assert_eq!(value_of(&server.once(DOMAIN, awaits).await), value);
    let all = 0..site.orders();
    site.ca.state().ended.extend(all);
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    let group = server
        .once(DOMAIN, |group| awaits(group) && value_of(group) != value)
        .await;
    assert!(group.records_changed);
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    // What was published for the first is of no use, and hurts nobody.
    let other = value_of(&group);
    site.publish(values(&[&value]), values(&[&value]));
    site.elapse(ACME_RECORD_CHECK_INTERVAL_MAX);
    server
        .once(DOMAIN, |group| {
            lacking(group).is_some_and(|found| found.iter().all(|found| found.contains(&value)))
        })
        .await;
    assert_ne!(value, other);
    site.publish_shown(&server).await;
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_renewal_that_needs_somebody_says_so_and_holds_nobody_up() {
    let site = Site::with_a_record().await;
    // Longer, so that the thirty days are not the third of it.
    let lifetime = ACME_DNS_RENEWAL_LEAD * 2;
    site.ca.state().lifetime = Some(lifetime);
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = site.publish_shown(&server).await;
    site.nothing_before(lifetime - ACME_DNS_RENEWAL_LEAD).await;
    until(|| (site.records_alerts().len() == 1).then_some(())).await;
    let group = server.once(DOMAIN, awaits).await;
    let value = value_of(&group);
    let told = site.records_alerts()[0].to_string();
    assert!(told.contains(&value) && told.contains(IMAP), "{told}");
    assert!(!told.contains("token-"), "{told}");
    assert_eq!(expiry(&group), expiry(&first));

    // The server has no such name: it is renewed while that one waits.
    let own = expiry(&server.own(is_issued).await);
    site.elapse(ACME_DNS_RENEWAL_LEAD - lifetime / 3);
    server
        .own(|group| is_issued(group) && expiry(group) > own)
        .await;
    let group = server.group(DOMAIN).expect("it");
    assert_eq!(value_of(&group), value);
    assert_eq!(expiry(&group), expiry(&first));
    let raised = site.alerts.raised();
    assert_eq!(raised, 1);

    let group = site.publish_shown(&server).await;
    assert!(expiry(&group) > expiry(&first));
    until(|| site.records_alerts().is_empty().then_some(())).await;
    assert_eq!(site.alerts.raised(), raised);
    server.stop().await;
}

#[tokio::test]
async fn a_record_nobody_publishes_does_not_let_the_others_expire() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let first = site.publish_shown(&server).await;
    let before = site.served(&server, IMAP).await.expect("served");
    site.elapse(LIFETIME * 2 / 3);
    let value = value_of(&server.once(DOMAIN, awaits).await);
    let half = LIFETIME / 3 / 2;
    site.elapse(half - Duration::from_secs(1));
    site.settled().await;
    let group = server.group(DOMAIN).expect("it");
    assert_eq!(expiry(&group), expiry(&first), "it is given the time");
    site.elapse(Duration::from_secs(1));
    let group = server
        .once(DOMAIN, |group| expiry(group) > expiry(&first))
        .await;
    assert!(!names_of(&group).contains(&IMAP));
    assert_eq!(value_of(&group), value, "it can still be published");
    assert_eq!(group.left_out[0].served_until_unix_ms, Some(expiry(&first)));
    assert_eq!(site.served(&server, IMAP).await, Some(before.clone()));
    assert_eq!(site.records_alerts().len(), 1);
    let group = site.publish_shown(&server).await;
    assert_eq!(names_of(&group).len(), 3);
    assert_ne!(site.served(&server, IMAP).await, Some(before));
    until(|| site.records_alerts().is_empty().then_some(())).await;
    server.stop().await;
}

#[tokio::test]
async fn a_new_name_does_not_wait_for_the_record_of_another() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    site.publish_shown(&server).await;
    let smtp = "smtp.example.org";
    site.host(DOMAIN, &[IMAP, smtp]);
    let group = server
        .once(DOMAIN, |group| names_of(group).contains(&smtp))
        .await;
    assert!(!names_of(&group).contains(&IMAP) && awaits(&group));
    site.served(&server, IMAP).await.expect("by the one before");
    let group = site.publish_shown(&server).await;
    assert_eq!(names_of(&group).len(), 4);
    server.stop().await;
}

#[tokio::test]
async fn a_record_the_authority_does_not_find_is_asked_for_again_with_another_value() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let refused = (IMAP.to_owned(), DNS);
    site.ca.state().unreachable.insert(refused);
    let value = value_of(&server.once(DOMAIN, |group| lacking(group).is_some()).await);
    site.publish(values(&[&value]), values(&[&value]));
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    let is_refused = |group: &GroupStatus| {
        let mut left_out = group.left_out.iter();
        left_out.any(|out| out.reason.contains("DNS-01 failed"))
    };
    let group = server.once(DOMAIN, is_refused).await;
    assert!(!group.left_out[0].reason.contains("token-"), "{group:?}");
    site.ca.state().unreachable.clear();
    site.elapse(ACME_RETRY_MIN);
    let group = server
        .once(DOMAIN, |group| awaits(group) && value_of(group) != value)
        .await;
    assert!(group.records_changed);
    site.publish_shown(&server).await;
    server.stop().await;
}

#[tokio::test]
async fn a_name_taken_off_the_setting_is_verified_as_the_others() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.once(DOMAIN, awaits).await;
    site.set(|settings| settings.dns_names.clear());
    let group = server
        .once(DOMAIN, |group| {
            is_issued(group) && names_of(group).contains(&IMAP)
        })
        .await;
    assert_eq!(group.records, []);
    assert_eq!(site.asked("POST /dns"), 0);
    server.stop().await;
    let store = site.store().await;
    let certificates = stored::certificates(&store).await.expect("read");
    assert_eq!(certificates.orders.len(), 0);
}

#[tokio::test]
async fn a_name_with_a_record_needs_no_listener() {
    let site = Site::with_a_record().await;
    let server = site.start(&[]).await;
    let group = site.publish_shown_without_the_others(&server).await;
    assert_eq!(names_of(&group), [IMAP]);
    let reason = &group.left_out[0].reason;
    assert!(reason.contains("listener"), "{group:?}");
    server.stop().await;
}

impl Site {
    async fn publish_shown_without_the_others(&self, server: &Server) -> GroupStatus {
        let value = value_of(&server.once(DOMAIN, |group| lacking(group).is_some()).await);
        self.publish(values(&[&value]), values(&[&value]));
        self.elapse(ACME_RECORD_CHECK_INTERVAL);
        server
            .once(DOMAIN, |group| group.certificate.is_some())
            .await
    }
}

#[tokio::test]
async fn a_record_the_store_does_not_take_is_not_shown() {
    let site = Site::with_a_record().await;
    let store = site.store().await;
    let full = "CREATE TRIGGER full BEFORE INSERT ON acme_orders
                BEGIN SELECT RAISE(ABORT, 'full'); END";
    let written = store.read(DatabaseName::Global, |_| Ok(())).await;
    written.expect("open");
    super::restarts::tamper(&store, full).await;
    let server = site.start_on(store, BOTH).await;
    let group = server.once(DOMAIN, has_failed).await;
    assert_eq!(group.records, []);
    super::restarts::tamper(&server.store, "DROP TRIGGER full").await;
    site.elapse(ACME_RETRY_MIN);
    site.publish_shown(&server).await;
    server.stop().await;
}

impl Site {
    fn looks(&self) -> usize {
        self.looks.load(Ordering::Relaxed)
    }

    /// Has the nameservers of [`IMAP`] answer or not.
    fn silence(&self, is_silent: bool) {
        let name = format!("_acme-challenge.{IMAP}");
        let mut silent = self.silent.lock().expect("sound");
        if is_silent {
            silent.insert(name);
        } else {
            silent.remove(&name);
        }
    }
}

#[tokio::test]
async fn the_nameservers_are_asked_less_often_as_the_order_ages() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    server.once(DOMAIN, |group| lacking(group).is_some()).await;
    let second = Duration::from_secs(1);
    let hour = Duration::from_secs(60 * 60);
    // The first hour, then after a day.
    for (age, at_least, at_most) in [
        (
            Duration::ZERO,
            ACME_RECORD_CHECK_INTERVAL,
            ACME_RECORD_CHECK_INTERVAL,
        ),
        (hour * 5, second * 150, second * 160),
        (
            hour * 30,
            ACME_RECORD_CHECK_INTERVAL_MAX,
            ACME_RECORD_CHECK_INTERVAL_MAX,
        ),
    ] {
        site.elapse(age);
        site.settled().await;
        let looks = site.looks();
        site.elapse(at_least - second);
        site.settled().await;
        assert_eq!(site.looks(), looks, "{age:?}: too early");
        site.elapse(at_most - at_least + second);
        site.settled().await;
        assert_eq!(site.looks(), looks + 1, "{age:?}: too late");
    }
    // A clock set back does not stretch it.
    site.clock.advance(-1000 * 60 * 60 * 48);
    site.elapse(ACME_RECORD_CHECK_INTERVAL_MAX);
    site.settled().await;
    let looks = site.looks();
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    site.settled().await;
    assert_eq!(site.looks(), looks + 1);
    server.stop().await;
}

#[tokio::test]
async fn an_authority_that_is_down_costs_no_record_and_one_that_lost_the_order_does() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let value = value_of(&server.once(DOMAIN, |group| lacking(group).is_some()).await);
    let down = refusal(503, "serverInternal", "down", None);
    for step in ["order/", "authorization"] {
        site.ca.state().refuses.insert(step, down.clone());
        let asked = site.asked("POST /order/");
        site.elapse(ACME_ORDER_CHECK_INTERVAL);
        site.settled().await;
        assert!(site.asked("POST /order/") > asked, "{step}");
        let group = server.group(DOMAIN).expect("it");
        assert_eq!(value_of(&group), value, "{step}");
        site.ca.state().refuses.clear();
    }
    site.ca.state().loses_orders = true;
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    let group = server
        .once(DOMAIN, |group| awaits(group) && value_of(group) != value)
        .await;
    assert!(group.records_changed);
    server.stop().await;
}

#[tokio::test]
async fn several_orders_ask_a_silent_authority_one_question() {
    let site = Site::with_a_record().await;
    let others = ["imap.example.com", "imap.example.net"];
    let domains: [(&str, &[&str]); 3] = [
        (DOMAIN, &[IMAP]),
        ("example.com", &[others[0]]),
        ("example.net", &[others[1]]),
    ];
    site.host_all(&domains, &[]);
    site.set(|settings| settings.dns_names = format!("{IMAP}, {}, {}", others[0], others[1]));
    let server = site.start(BOTH).await;
    server.issued().await;
    for (domain, _) in domains {
        server
            .once(domain, |group| awaits(group) && group.certificate.is_some())
            .await;
    }
    let lines = |server: &Server| {
        let groups = server.status.groups().into_iter();
        let records = groups.flat_map(|(_, group)| group.records);
        records.map(|record| record.line).collect::<Vec<_>>()
    };
    let shown = lines(&server);
    assert_eq!(shown.len(), 3);
    let asked = || site.asked("POST /order/");
    let wait = Duration::from_secs(7200);
    let down = refusal(503, "serverInternal", "down", Some("7200"));
    site.ca.state().refuses.insert("order/", down);
    let before = asked();
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    site.settled().await;
    assert_eq!(
        asked(),
        before + 1,
        "it does not answer for the others either"
    );
    site.elapse(wait - Duration::from_secs(1));
    site.settled().await;
    assert_eq!(asked(), before + 1, "it asked to wait");
    site.ca.state().refuses.clear();
    site.elapse(Duration::from_secs(1));
    site.settled().await;
    assert_eq!(asked(), before + 4);
    assert_eq!(lines(&server), shown);
    server.stop().await;
}

#[tokio::test]
async fn a_name_refused_then_listed_shows_its_record_at_once() {
    let site = Site::new().await;
    site.host(DOMAIN, &[IMAP]);
    for kind in [ALPN, HTTP] {
        let unreachable = (IMAP.to_owned(), kind);
        site.ca.state().unreachable.insert(unreachable);
    }
    let server = site.start(BOTH).await;
    server.issued().await;
    let group = server
        .once(DOMAIN, |group| group.certificate.is_some())
        .await;
    assert_eq!(left_out(&group), [IMAP]);
    site.settled().await;
    site.set(|settings| settings.dns_names = IMAP.to_owned());
    server.once(DOMAIN, awaits).await;
    server.stop().await;
}

#[tokio::test]
async fn an_order_that_ends_before_it_is_taken_up_is_made_again_at_its_pace() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let group = server
        .once(DOMAIN, |group| {
            lacking(group).is_some() && group.certificate.is_some()
        })
        .await;
    let value = value_of(&group);
    let orders = site.orders();
    site.ca.state().ended.extend(0..orders);
    site.publish(values(&[&value]), values(&[&value]));
    site.elapse(ACME_RECORD_CHECK_INTERVAL);
    let group = server.once(DOMAIN, |group| !awaits(group)).await;
    assert!(error_of(&group).contains("ended the order"), "{group:?}");
    assert_eq!(site.asked("POST /dns"), 0);
    // Ten minutes after it was made, not at once.
    site.elapse(ACME_RETRY_MIN - ACME_RECORD_CHECK_INTERVAL - Duration::from_secs(1));
    site.settled().await;
    assert_eq!(site.orders(), orders);
    site.elapse(Duration::from_secs(1));
    let group = server.once(DOMAIN, awaits).await;
    assert_ne!(value_of(&group), value);
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_nameserver_that_does_not_answer_holds_nobody_up() {
    let site = Site::with_a_record().await;
    site.silence(true);
    let server = site.start(BOTH).await;
    server.issued().await;
    let value = value_of(&server.once(DOMAIN, awaits).await);
    until(|| (site.looks() == 1).then_some(())).await;
    site.host_all(&[(DOMAIN, &[IMAP]), ("example.net", &[])], &[]);
    server.once("example.net", is_issued).await;

    // Its order ends meanwhile, and the look at it is of no use to the next.
    site.publish(values(&[&value]), values(&[&value]));
    let all = 0..site.orders();
    site.ca.state().ended.extend(all);
    site.elapse(ACME_ORDER_CHECK_INTERVAL);
    let is_another = |group: &GroupStatus| awaits(group) && value_of(group) != value;
    server.once(DOMAIN, is_another).await;
    // One more at that order, which never answered, and one at the next.
    until(|| (site.looks() == 3).then_some(())).await;
    site.silence(false);
    let group = server.once(DOMAIN, |group| lacking(group).is_some()).await;
    assert!(is_another(&group));
    assert!(lacking(&group).expect("asked")[0].contains(&value));
    site.settled().await;
    assert_eq!(site.asked("POST /dns"), 0);
    assert_eq!(site.failed.load(Ordering::Relaxed), 0);
    server.stop().await;
}

#[tokio::test]
async fn few_looks_are_under_way_at_once_and_each_order_has_its_turn() {
    let site = Site::with_a_record().await;
    let count = ACME_RECORD_CHECKS_MAX + 2;
    let domains: Vec<String> = (0..count).map(|at| format!("d{at}.example")).collect();
    let clients: Vec<String> = domains.iter().map(|name| format!("imap.{name}")).collect();
    let clients: Vec<[&str; 1]> = clients.iter().map(|name| [name.as_str()]).collect();
    let hosts = domains.iter().zip(&clients);
    let hosts: Vec<(&str, &[&str])> = hosts.map(|(name, own)| (&**name, &own[..])).collect();
    site.host_all(&hosts, &[]);
    site.set(|settings| settings.dns_names = clients.concat().join(","));
    let records = clients
        .iter()
        .map(|[name]| format!("_acme-challenge.{name}"));
    site.silent.lock().expect("sound").extend(records);
    let server = site.start(BOTH).await;
    server.issued().await;
    for (domain, _) in &hosts {
        server.once(domain, awaits).await;
    }
    site.settled().await;
    assert_eq!(site.looks(), ACME_RECORD_CHECKS_MAX);
    site.silent.lock().expect("sound").clear();
    for (domain, _) in &hosts {
        server.once(domain, |group| lacking(group).is_some()).await;
    }
    assert_eq!(site.looks(), count);
    server.stop().await;
}

#[tokio::test]
async fn another_authority_asks_for_another_record() {
    let site = Site::with_a_record().await;
    let server = site.start(BOTH).await;
    server.issued().await;
    let group = server
        .once(DOMAIN, |group| {
            lacking(group).is_some() && group.certificate.is_some()
        })
        .await;
    let value = value_of(&group);
    let second = Ca::start(&site.root.join("anchors.pem"), &site.clock).await;
    let answers = site.ca.answers();
    second.verify_on(answers.0, answers.1);
    let asked = site.asked("");
    // What was published for the first is there when the second is asked.
    site.publish(values(&[&value]), values(&[&value]));
    site.set(|settings| settings.directory = second.directory());
    let group = server
        .once(DOMAIN, |group| awaits(group) && value_of(group) != value)
        .await;
    assert!(names_of(&group).contains(&MTA_STS), "in use until then");
    site.settled().await;
    assert_eq!(site.asked(""), asked, "nothing more to the first");
    assert_eq!(
        second
            .state()
            .verified
            .iter()
            .filter(|(_, kind)| *kind == DNS)
            .count(),
        0
    );
    server.stop().await;
}

//! What lets mail leave, over a real store: the report of a Preflight, judged
//! by the server.

#![forbid(unsafe_code)]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Scratch, admin, call, open_store, uri};
use serde_json::{Value, json};
use tabellarius_admin::{
    CheckResult, OUTBOUND_DISABLE_PATH, OUTBOUND_ENABLE_PATH, OUTBOUND_PATH, Outbound,
    OutboundCheck, OutboundDisabled, OutboundEnabled, OutboundEnabling, OutboundSources,
    OutboundStatus, for_local_peer, router,
};
use tabellarius_config::{Setting, Settings, SettingsBuilder, TextBounds};
use tabellarius_dnscheck::outbound::{CheckName, Ipv6Site, Ipv6Watch};
use tabellarius_dnscheck::preflight::{Family, Sources};
use tabellarius_dnscheck::{Absence, Answer, Answering, Found, Lookup, RData, RecordType, rdata};
use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::host::DomainName;

const AT: i64 = 1_796_515_200_000;
const PORT_25: CheckName = CheckName::Port25(Family::Ipv4);
const MAIL_HOST: &str = "mail.example.com";
const NO_SOURCE: OutboundSources = OutboundSources {
    ipv4: None,
    ipv6: None,
};

const fn text(key: &'static str, default: &'static str) -> Setting<String> {
    Setting {
        key,
        reason: "the tests need one",
        default,
        bounds: TextBounds::max_bytes(200),
        needs_restart: false,
        weakens_security: true,
        public: false,
        personal: false,
    }
}

const SENDING: Setting<String> = text("test.sending", "off");
const SOURCE: Setting<String> = text("test.source", "");
const TROUBLE: Setting<String> = text("test.trouble", "");
const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x25);

struct Site {
    peer: Router,
    store: Arc<Store>,
    settings: Arc<Settings>,
    ipv6: Arc<Ipv6Watch>,
    dns: Arc<Named>,
}

/// A DNS in which [`IPV6`] has its name, while it is true.
struct Named(AtomicBool);

impl Lookup for Named {
    fn lookup<'a>(&'a self, _: &'a str, record_type: RecordType) -> Answering<'a> {
        let record = match record_type {
            RecordType::PTR => {
                RData::PTR(rdata::PTR(format!("{MAIL_HOST}.").parse().expect("a name")))
            }
            _ => RData::AAAA(rdata::AAAA(IPV6)),
        };
        let found = match self.0.load(Ordering::Relaxed) {
            true => Found::Records(vec![record]),
            false => Found::Absent(Absence::Name),
        };
        Box::pin(async { Answer::Insecure(found) })
    }
}

impl Site {
    async fn new(scratch: &Scratch) -> Self {
        let clock = Arc::new(ManualClock::new(AT));
        let store = open_store(scratch, Arc::clone(&clock)).await;
        let mut builder = SettingsBuilder::default();
        let sending = builder.register(SENDING);
        let source = builder.register(SOURCE);
        let trouble = builder.register(TROUBLE);
        let mut admin = admin(builder, &store, clock.clone()).await;
        let dns = Arc::new(Named(AtomicBool::new(true)));
        let answering = Arc::clone(&dns);
        let ipv6 = Arc::new(Ipv6Watch::new(Ipv6Site {
            mail_host: DomainName::parse(MAIL_HOST).expect("a name"),
            set: Box::new(|| None),
            route: Box::new(|| Some(IPV6)),
            begin: Box::new(move || answering.clone()),
            clock,
            changed: Box::new(|_| ()),
        }));
        let settings = Arc::clone(&admin.settings);
        admin.outbound = Outbound {
            key: SENDING.key,
            sending: Box::new(move || sending.get().parse().unwrap_or_default()),
            sources: Box::new(move || Sources {
                ipv4: source.get().parse().ok(),
                ipv6: None,
            }),
            source_trouble: Box::new(move || Some(trouble.get()).filter(|why| !why.is_empty())),
            ipv6: Arc::clone(&ipv6),
        };
        Self {
            peer: for_local_peer(router(admin), 1000),
            store,
            settings,
            ipv6,
            dns,
        }
    }

    async fn set(&self, key: &str, value: &str) {
        let actor = Actor::new(Principal::System);
        let set = self.settings.set(&self.store, actor, AT, key, value);
        set.await.expect("set");
    }

    async fn ask(&self, method: Method, path: &str, body: &Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri(path))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid");
        let (status, _, body) = call(self.peer.clone(), request).await;
        (status, String::from_utf8(body).expect("text"))
    }

    async fn enable(&self, enabling: &OutboundEnabling) -> Result<OutboundEnabled, String> {
        let body = serde_json::to_value(enabling).expect("JSON");
        let (status, text) = self.ask(Method::POST, OUTBOUND_ENABLE_PATH, &body).await;
        if status == StatusCode::OK {
            return Ok(serde_json::from_str(&text).expect("the answer"));
        }
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
        Err(text)
    }

    async fn disable(&self) -> OutboundDisabled {
        let body = json!({});
        let (status, text) = self.ask(Method::POST, OUTBOUND_DISABLE_PATH, &body).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("the answer")
    }

    async fn status(&self) -> OutboundStatus {
        let (status, text) = self.ask(Method::GET, OUTBOUND_PATH, &json!(null)).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("a status")
    }

    /// Each value the setting had, with whether its entry is marked.
    async fn audited(&self) -> Vec<(String, bool)> {
        let read = self.store.read(DatabaseName::Global, |connection| {
            let mut entries = connection.prepare(
                "SELECT new_value, weakens_security FROM audit_entries
                 WHERE target = 'test.sending' ORDER BY position",
            )?;
            let rows = entries.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        });
        read.await.expect("read")
    }
}

/// A report in which each check passed but `failed`, with `overrides`.
fn enabling(failed: &[CheckName], overrides: &[CheckName]) -> OutboundEnabling {
    let checks = CheckName::ALL.map(|check| OutboundCheck {
        name: check.to_string(),
        result: match failed.contains(&check) {
            true => CheckResult::Failed,
            false => CheckResult::Passed,
        },
    });
    OutboundEnabling {
        checks: checks.to_vec(),
        sources: NO_SOURCE,
        mail_host: MAIL_HOST.to_owned(),
        overrides: overrides.iter().map(ToString::to_string).collect(),
        reason: Some("a test".to_owned()),
    }
}

#[tokio::test]
async fn mail_may_leave_once_the_checks_passed_or_were_overridden() {
    let scratch = Scratch::new("outbound-enable");
    let site = Site::new(&scratch).await;
    let status = site.status().await;
    assert!(!status.is_on);
    assert_eq!(status.sources, NO_SOURCE);
    assert!(status.ipv6.address.is_none() && status.ipv6.why_not.is_some());
    assert_eq!(status.ipv6.looked_at_unix_ms, None);

    let refused = site.enable(&enabling(&[PORT_25], &[])).await;
    let refused = refused.expect_err("refused");
    assert!(refused.contains("--override port-25-ipv4"), "{refused}");
    let two = enabling(&[PORT_25, CheckName::Clock], &[PORT_25]);
    let refused = site.enable(&two).await.expect_err("refused");
    assert!(refused.contains("--override clock"), "{refused}");
    assert!(!refused.contains("port-25"), "{refused}");
    assert!(!site.status().await.is_on);
    assert_eq!(site.audited().await, []);

    let overridden = enabling(&[PORT_25], &[PORT_25]);
    let enabled = site.enable(&overridden).await.expect("overridden");
    assert_eq!(enabled.overridden, [PORT_25.as_str()]);
    let status = site.status().await;
    assert!(status.is_on);
    assert_eq!(status.overridden, [PORT_25.as_str()]);

    // A failure leaves it as it was, and a report without one ends the override.
    site.enable(&enabling(&[PORT_25], &[]))
        .await
        .expect_err("refused");
    assert_eq!(site.status().await, status);
    site.enable(&enabling(&[], &[])).await.expect("passed");
    let status = site.status().await;
    assert!(status.is_on && status.overridden.is_empty());

    assert!(site.disable().await.was_on);
    assert!(!site.status().await.is_on);
    assert!(!site.disable().await.was_on);
    let entry = |value: &str| (value.to_owned(), true);
    let expected = ["on overriding port-25-ipv4", "on", "off"].map(entry);
    assert_eq!(site.audited().await, expected);
}

#[tokio::test]
async fn the_reverse_dns_of_ipv6_alone_lets_mail_leave_without_ipv6() {
    let scratch = Scratch::new("outbound-ipv6");
    let site = Site::new(&scratch).await;
    let ipv6 = CheckName::ReverseDns(Family::Ipv6);
    let refused = site.enable(&enabling(&[ipv6], &[ipv6])).await;
    let refused = refused.expect_err("refused");
    assert!(refused.contains("cannot be overridden"), "{refused}");
    let enabled = site.enable(&enabling(&[ipv6], &[])).await.expect("on");
    let expected = OutboundEnabled {
        overridden: Vec::new(),
        leaves_ipv6_out: true,
    };
    assert_eq!(enabled, expected);
    assert!(site.status().await.is_on);
}

#[tokio::test]
async fn a_report_the_server_cannot_judge_changes_nothing() {
    let scratch = Scratch::new("outbound-report");
    let site = Site::new(&scratch).await;
    let whole = enabling(&[], &[]);
    let mut lacking = whole.clone();
    lacking.checks.retain(|check| check.name != "clock");
    let mut unknown = whole.clone();
    unknown.checks[0].name = "weather".to_owned();
    let mut unknown_override = whole.clone();
    unknown_override.overrides = vec!["weather".to_owned()];
    let needless = enabling(&[], &[PORT_25]);
    let mut other_source = whole.clone();
    other_source.sources.ipv4 = Some(Ipv4Addr::new(192, 0, 2, 25));
    let mut other_host = whole.clone();
    other_host.mail_host = "mail.example.org".to_owned();
    for (enabling, named) in [
        (&other_host, "about the mail host mail.example.org"),
        (&lacking, "nothing about clock"),
        (&unknown, "no check `weather`"),
        (&unknown_override, "no check `weather`"),
        (&needless, "nothing to override"),
        (&other_source, "changed since the checks"),
    ] {
        let refused = site.enable(enabling).await.expect_err(named);
        assert!(refused.contains(named), "{named}: {refused}");
    }
    let body = serde_json::to_value(&whole).expect("JSON");
    for lacking in ["checks", "sources", "mail_host"] {
        let mut body = body.clone();
        body.as_object_mut().expect("an object").remove(lacking);
        let (status, text) = site.ask(Method::POST, OUTBOUND_ENABLE_PATH, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    }
    assert!(!site.status().await.is_on);
    assert_eq!(site.audited().await, []);

    // The address was set after the checks began.
    site.set(SOURCE.key, "192.0.2.25").await;
    let refused = site.enable(&whole).await.expect_err("refused");
    assert!(refused.contains("changed since the checks"), "{refused}");
    site.set(TROUBLE.key, "nobody knows the address").await;
    let refused = site.enable(&other_source).await.expect_err("refused");
    assert!(refused.contains("nobody knows the address"), "{refused}");
    let status = site.status().await;
    assert_eq!(status.why_off.as_deref(), Some("nobody knows the address"));
    site.set(TROUBLE.key, "").await;
    site.enable(&other_source).await.expect("the present one");
}

/// The watch may have looked long before, and its next look may be an hour
/// away.
#[tokio::test]
async fn an_ipv6_address_the_checks_leave_out_is_not_used_from_then_on() {
    let scratch = Scratch::new("outbound-withdrawn");
    let site = Site::new(&scratch).await;
    let (watching, settings) = (Arc::clone(&site.ipv6), site.settings.changes());
    let watch = tokio::spawn(async move { watching.run(settings).await });
    let becomes = async |expected: Option<Ipv6Addr>| {
        let changed = async {
            while site.ipv6.allowed() != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(10), changed);
        in_time.await.expect("looked up");
    };
    becomes(Some(IPV6)).await;

    site.dns.0.store(false, Ordering::Relaxed);
    let ipv6 = CheckName::ReverseDns(Family::Ipv6);
    let enabled = site.enable(&enabling(&[ipv6], &[])).await.expect("on");
    assert!(enabled.leaves_ipv6_out);
    assert_eq!(site.ipv6.allowed(), None);

    // The next `enable` has it looked up at once, whatever the report says.
    becomes(None).await;
    site.dns.0.store(true, Ordering::Relaxed);
    site.enable(&enabling(&[], &[])).await.expect("on");
    becomes(Some(IPV6)).await;
    site.dns.0.store(false, Ordering::Relaxed);
    site.enable(&enabling(&[], &[])).await.expect("on");
    becomes(None).await;
    watch.abort();
}

//! What a report lets mail do, and the watch of IPv6 over answers made up here.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_dns::RecordType;
use tabellarius_types::ManualClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    OUTBOUND_IPV6_CHECK_INTERVAL, OUTBOUND_IPV6_CHECK_RETRY_INTERVAL, PREFLIGHT_DEADLINE,
};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::outbound::{
    CheckName, Decision, Finding, Ipv6Site, Ipv6Use, Ipv6Watch, NotAllowed, Sending, decide,
};
use crate::preflight::{Check, Family, PROVIDERS, Report, Sender, Subject, Verdict};
use crate::preflight_tests::{
    MAIL_HOST, PUBLIC_IPV6, REVERSE_IPV6, Zone, aaaa, absent, ptr, unavailable,
};

const IPV6: CheckName = CheckName::ReverseDns(Family::Ipv6);

/// A report in which each check passed, but for `others`.
fn report(others: &[(CheckName, Finding)]) -> Vec<(CheckName, Finding)> {
    let found = |check| {
        let mut others = others.iter();
        others
            .find(|(name, _)| *name == check)
            .map_or(Finding::Passed, |(_, finding)| *finding)
    };
    CheckName::ALL.map(|check| (check, found(check))).to_vec()
}

fn on(overridden: &[CheckName]) -> Sending {
    Sending::On {
        overridden: overridden.to_vec(),
    }
}

/// The checks but the one the watch answers for.
fn those_that_count() -> impl Iterator<Item = CheckName> {
    CheckName::ALL.into_iter().filter(|check| *check != IPV6)
}

// ---------------------------------------------------------------------------
// The decision

#[test]
fn a_report_in_which_nothing_failed_lets_mail_leave() {
    let allowed = Ok(Decision {
        sending: on(&[]),
        leaves_ipv6_out: false,
    });
    assert_eq!(decide(&report(&[]), &[]), allowed);
    let not_needed = CheckName::ALL.map(|check| (check, Finding::NotNeeded));
    assert_eq!(decide(&not_needed, &[]), allowed);
}

#[test]
fn each_check_that_did_not_pass_holds_mail_back_until_it_is_overridden() {
    for check in those_that_count() {
        for finding in [Finding::Failed, Finding::NotMade] {
            let found = report(&[(check, finding)]);
            let refused = decide(&found, &[]).expect_err("refused");
            assert_eq!(refused, NotAllowed::NotPassed(vec![check]));
            let told = refused.to_string();
            assert!(told.contains(&format!("--override {check}")), "{told}");
            let decision = decide(&found, &[check]).expect("overridden");
            assert_eq!(decision.sending, on(&[check]));

            // Another one that did not pass is not covered by it.
            for other in those_that_count().filter(|other| *other != check) {
                let both = report(&[(check, finding), (other, Finding::Failed)]);
                let refused = NotAllowed::NotPassed(vec![other]);
                assert_eq!(decide(&both, &[check]), Err(refused));
                assert!(decide(&both, &[other, check]).is_ok(), "{check} {other}");
            }
        }
    }
}

#[test]
fn only_a_check_that_did_not_pass_is_overridden() {
    for check in those_that_count() {
        for finding in [Finding::Passed, Finding::NotNeeded] {
            let refused = decide(&report(&[(check, finding)]), &[check]);
            assert_eq!(refused, Err(NotAllowed::Needless(vec![check])));
        }
    }
}

#[test]
fn a_report_that_lacks_a_check_is_refused_whatever_is_overridden() {
    for check in CheckName::ALL {
        let mut found = report(&[]);
        found.retain(|(name, _)| *name != check);
        let refused = Err(NotAllowed::Lacking(vec![check]));
        assert_eq!(decide(&found, &[]), refused);
        assert_eq!(decide(&found, &[check]), refused);
    }
}

#[test]
fn a_failure_is_not_hidden_by_the_same_check_said_to_have_passed() {
    for check in those_that_count() {
        let failed = [(check, Finding::Failed)];
        for found in [
            [&report(&[])[..], &failed].concat(),
            [&failed[..], &report(&[])].concat(),
        ] {
            let refused = Err(NotAllowed::NotPassed(vec![check]));
            assert_eq!(decide(&found, &[]), refused);
        }
    }
}

#[test]
fn the_reverse_dns_of_ipv6_leaves_ipv6_out_and_is_never_overridden() {
    for finding in [Finding::Failed, Finding::NotMade] {
        let found = report(&[(IPV6, finding)]);
        let decision = Decision {
            sending: on(&[]),
            leaves_ipv6_out: true,
        };
        assert_eq!(decide(&found, &[]), Ok(decision));
        let refused = decide(&found, &[IPV6]);
        assert_eq!(refused, Err(NotAllowed::NeverOverridden(IPV6)));
    }
}

/// Nothing could leave, whatever the state says.
#[test]
fn no_override_lets_mail_leave_when_no_family_is_left() {
    let port_25 = CheckName::Port25(Family::Ipv4);
    for finding in [Finding::Failed, Finding::NotMade] {
        let others = [
            (port_25, Finding::NotNeeded),
            (IPV6, finding),
            (CheckName::Clock, Finding::Failed),
        ];
        for overridden in [&[][..], &[CheckName::Clock]] {
            let refused = decide(&report(&others), overridden);
            assert_eq!(refused, Err(NotAllowed::NoFamilyLeft));
        }
    }
    // IPv6 alone is enough while it is right.
    let decision = decide(&report(&[(port_25, Finding::NotNeeded)]), &[]);
    assert!(decision.is_ok_and(|decision| !decision.leaves_ipv6_out));
}

#[test]
fn a_report_says_the_worst_under_each_name() {
    let failed = Verdict::Failed {
        found: String::new(),
        fix: String::new(),
    };
    let warning = Verdict::Warning {
        found: String::new(),
        advice: String::new(),
    };
    let left_out = |fix: Option<&str>| Verdict::NotRun {
        reason: String::new(),
        fix: fix.map(str::to_owned),
    };
    let public = Sender::Address(IpAddr::from([192, 0, 2, 25]));
    let unknown = Sender::Unknown(Family::Ipv4);
    let checks = [
        (Subject::Dnssec, warning.clone()),
        (Subject::Clock, left_out(Some("a fix"))),
        (Subject::ReverseDns(public), failed),
        (Subject::ReverseDns(unknown), warning),
        (Subject::Blocklist(None), left_out(None)),
    ];
    let checks = checks.map(|(subject, verdict)| Check { subject, verdict });
    let report = Report {
        mail_host: DomainName::parse(MAIL_HOST).expect("a name"),
        checks: checks.to_vec(),
    };
    assert_eq!(
        report.findings(),
        [
            (CheckName::Dnssec, Finding::Passed),
            (CheckName::Clock, Finding::NotMade),
            (CheckName::ReverseDns(Family::Ipv4), Finding::Failed),
            (CheckName::Blocklists(Family::Ipv4), Finding::NotNeeded),
            (CheckName::Blocklists(Family::Ipv6), Finding::NotNeeded),
        ]
    );
}

// ---------------------------------------------------------------------------
// The state

#[test]
fn a_state_is_read_back_from_its_text() {
    let every: Vec<CheckName> = those_that_count().collect();
    let each = every.iter().map(|&check| on(&[check]));
    for state in each.chain([Sending::Off, on(&[]), on(&every)]) {
        assert_eq!(state.to_string().parse(), Ok(state));
    }
    for check in CheckName::ALL {
        assert_eq!(check.to_string().parse(), Ok(check));
    }
}

#[test]
fn a_damaged_state_lets_nothing_leave() {
    let whole = on(&those_that_count().collect::<Vec<_>>()).to_string();
    let read = |text: &str| text.parse::<Sending>().unwrap_or_default();
    // Cut anywhere, it is `on` or `on` with fewer checks, or nothing.
    for end in 0..whole.len() {
        let cut = &whole[..end];
        let state = read(cut);
        assert!(state == Sending::Off || state.to_string() == cut, "{cut}");
    }
    for text in [
        "",
        "ON",
        "true",
        "on ",
        " on",
        "on overriding ",
        "on overriding nothing",
        "on overriding clock,",
        "on overriding clock,clock",
        "on overriding clock,dnssec",
        "on overriding clock, port-25-ipv4",
        "on overriding reverse-dns-ipv6",
        "off overriding clock",
    ] {
        assert_eq!(read(text), Sending::Off, "{text:?}");
    }
}

// ---------------------------------------------------------------------------
// The watch of IPv6

const OTHER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x26);
const LITTLE: Duration = Duration::from_secs(1);

/// The address the route of a host gives.
type Route = fn() -> Option<Ipv6Addr>;

/// A watch that runs, with what it stands on.
struct Watched {
    watch: Arc<Ipv6Watch>,
    zone: Arc<Mutex<Zone>>,
    set: Arc<Mutex<Option<Ipv6Addr>>>,
    told: Arc<Mutex<Vec<Option<Ipv6Addr>>>>,
    settings: watch::Sender<u64>,
}

fn with<T, R>(shared: &Mutex<T>, act: impl FnOnce(&mut T) -> R) -> R {
    act(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

/// A DNS where [`PUBLIC_IPV6`] is in order.
fn right() -> Zone {
    Zone::right()
        .with(REVERSE_IPV6, RecordType::PTR, ptr(&[MAIL_HOST]))
        .with(MAIL_HOST, RecordType::AAAA, aaaa(PUBLIC_IPV6))
}

/// The same without the name of the address.
fn without_name() -> Zone {
    right().with(REVERSE_IPV6, RecordType::PTR, absent())
}

fn silent() -> Zone {
    right().with(REVERSE_IPV6, RecordType::PTR, unavailable())
}

impl Watched {
    /// One that made its first look.
    async fn start(zone: Zone, set: Option<Ipv6Addr>, route: Route) -> Self {
        let zone = Arc::new(Mutex::new(zone));
        let set = Arc::new(Mutex::new(set));
        let told: Arc<Mutex<Vec<_>>> = Arc::default();
        let settings = watch::Sender::new(0);
        let (now_set, answering, telling) =
            (Arc::clone(&set), Arc::clone(&zone), Arc::clone(&told));
        let watch = Ipv6Watch::new(Ipv6Site {
            mail_host: DomainName::parse(MAIL_HOST).expect("a name"),
            set: Box::new(move || with(&now_set, |set| *set)),
            route: Box::new(route),
            begin: Box::new(move || Arc::new(with(&answering, |zone| zone.clone()))),
            clock: Arc::new(ManualClock::new(7)),
            changed: Box::new(move |ipv6| {
                with(&telling, |told| told.push(ipv6.allowed.clone().ok()));
            }),
        });
        let before = watch.current();
        assert_eq!(
            (before.allowed.ok(), before.looked_at_unix_ms),
            (None, None)
        );
        let watch = Arc::new(watch);
        let (running, changes) = (Arc::clone(&watch), settings.subscribe());
        tokio::spawn(async move { running.run(changes).await });
        sleep(LITTLE).await;
        Self {
            watch,
            zone,
            set,
            told,
            settings,
        }
    }

    fn answers(&self, zone: Zone) {
        with(&self.zone, |answering| *answering = zone);
    }

    fn sets(&self, address: Option<Ipv6Addr>) {
        with(&self.set, |set| *set = address);
        self.settings.send_modify(|count| *count += 1);
    }

    fn current(&self) -> Ipv6Use {
        assert_eq!(self.watch.allowed(), self.watch.current().allowed.ok());
        self.watch.current()
    }

    fn told(&self) -> Vec<Option<Ipv6Addr>> {
        with(&self.told, |told| told.clone())
    }
}

fn routed() -> Option<Ipv6Addr> {
    Some(PUBLIC_IPV6)
}

#[tokio::test(start_paused = true)]
async fn ipv6_is_used_from_the_address_whose_name_leads_back() {
    let other_name = right()
        .with(REVERSE_IPV6, RecordType::PTR, ptr(&["host25.example.net"]))
        .with("host25.example.net", RecordType::AAAA, aaaa(PUBLIC_IPV6));
    for zone in [right(), other_name] {
        for set in [None, Some(PUBLIC_IPV6)] {
            let watched = Watched::start(zone.clone(), set, routed).await;
            let expected = Ipv6Use {
                allowed: Ok(PUBLIC_IPV6),
                unanswered: None,
                looked_at_unix_ms: Some(7),
            };
            assert_eq!(watched.current(), expected);
            assert_eq!(watched.told(), [Some(PUBLIC_IPV6)]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_reverse_dns_that_is_lost_or_repaired_counts_from_the_next_look() {
    let watched = Watched::start(without_name(), None, routed).await;
    let why = watched.current().allowed.expect_err("not allowed");
    assert!(why.contains("no PTR record"), "{why}");

    watched.answers(right());
    sleep(OUTBOUND_IPV6_CHECK_INTERVAL - 2 * LITTLE).await;
    assert_eq!(watched.watch.allowed(), None);
    sleep(2 * LITTLE).await;
    assert_eq!(watched.watch.allowed(), Some(PUBLIC_IPV6));

    watched.answers(without_name());
    sleep(OUTBOUND_IPV6_CHECK_INTERVAL).await;
    assert_eq!(watched.watch.allowed(), None);
    // Nothing new is not told again.
    sleep(3 * OUTBOUND_IPV6_CHECK_INTERVAL).await;
    assert_eq!(watched.told(), [None, Some(PUBLIC_IPV6), None]);
}

#[tokio::test(start_paused = true)]
async fn a_dns_that_does_not_answer_changes_nothing_and_is_asked_again_soon() {
    let mut mute = right();
    mute.delay = 10 * PREFLIGHT_DEADLINE;
    for quiet in [silent(), mute] {
        let watched = Watched::start(right(), None, routed).await;
        watched.answers(quiet);
        sleep(OUTBOUND_IPV6_CHECK_INTERVAL + PREFLIGHT_DEADLINE).await;
        let current = watched.current();
        assert_eq!(current.allowed, Ok(PUBLIC_IPV6));
        assert!(current.unanswered.is_some(), "{current:?}");
        watched.answers(without_name());
        sleep(OUTBOUND_IPV6_CHECK_RETRY_INTERVAL).await;
        assert_eq!(watched.watch.allowed(), None);
        assert_eq!(watched.told(), [Some(PUBLIC_IPV6), None]);

        // One that failed is not used for want of an answer either.
        watched.answers(silent());
        sleep(OUTBOUND_IPV6_CHECK_INTERVAL).await;
        let why = watched.current().allowed.expect_err("not allowed");
        assert!(why.contains("no PTR record"), "{why}");
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_is_not_used_before_the_first_answer() {
    let watched = Watched::start(silent(), None, routed).await;
    let current = watched.current();
    assert!(current.allowed.is_err() && current.unanswered.is_some());
    assert_eq!(watched.told(), []);
    watched.answers(right());
    sleep(OUTBOUND_IPV6_CHECK_RETRY_INTERVAL).await;
    assert_eq!(watched.told(), [Some(PUBLIC_IPV6)]);
}

#[tokio::test(start_paused = true)]
async fn ipv6_is_not_used_without_a_route_or_from_an_address_nobody_reaches() {
    let private = || Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    let cases: [(Route, Option<Ipv6Addr>, &str); 3] = [
        (|| None, None, "no route over IPv6"),
        (|| None, Some(PUBLIC_IPV6), "no route over IPv6"),
        (private, None, "which is private"),
    ];
    for (route, set, expected) in cases {
        let watched = Watched::start(right(), set, route).await;
        let why = watched.current().allowed.expect_err("not allowed");
        assert!(why.contains(expected), "{why}");
        assert_eq!(watched.told(), [None]);
        let asked = with(&watched.zone, |zone| with(&zone.asked, |asked| asked.len()));
        assert_eq!(asked, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn what_was_found_of_one_address_is_not_taken_for_another_that_is_set() {
    let watched = Watched::start(right(), None, routed).await;
    assert_eq!(watched.watch.allowed(), Some(PUBLIC_IPV6));
    watched.sets(Some(OTHER));
    assert_eq!(watched.watch.allowed(), None, "before it is looked up");
    sleep(LITTLE).await;
    let current = watched.current();
    assert_eq!(current.looked_at_unix_ms, Some(7), "looked up at once");
    assert!(current.allowed.is_err(), "{current:?}");

    // Nor for want of an answer.
    watched.answers(silent());
    watched.sets(Some(PUBLIC_IPV6));
    sleep(LITTLE).await;
    assert_eq!(watched.watch.allowed(), None);
}

#[tokio::test(start_paused = true)]
async fn an_address_that_is_withdrawn_comes_back_by_a_later_look_alone() {
    let watched = Watched::start(right(), None, routed).await;
    watched.answers(without_name());
    watched.watch.withdraw();
    assert_eq!(watched.watch.allowed(), None, "before any look");
    sleep(LITTLE).await;
    let why = watched.current().allowed.expect_err("not allowed");
    assert!(why.contains("no PTR record"), "looked up at once: {why}");

    // A look under way began before, and says nothing of what was found since.
    let mut slow = right();
    slow.delay = 2 * LITTLE;
    watched.answers(slow);
    watched.watch.look_again();
    sleep(LITTLE).await;
    watched.answers(silent());
    watched.watch.withdraw();
    sleep(OUTBOUND_IPV6_CHECK_RETRY_INTERVAL / 2).await;
    assert_eq!(watched.watch.allowed(), None);

    watched.answers(right());
    watched.watch.look_again();
    sleep(LITTLE).await;
    assert_eq!(watched.watch.allowed(), Some(PUBLIC_IPV6));
    let told = [Some(PUBLIC_IPV6), None, Some(PUBLIC_IPV6)];
    assert_eq!(watched.told(), told);
}

/// It would tell the providers of each server, and the server makes no
/// Preflight by itself.
#[tokio::test(start_paused = true)]
async fn a_day_of_the_watch_asks_about_the_reverse_dns_alone() {
    let watched = Watched::start(right(), None, routed).await;
    sleep(Duration::from_secs(24 * 60 * 60)).await;
    let asked = with(&watched.zone, |zone| {
        with(&zone.asked, |asked| asked.clone())
    });
    let looks = asked.iter().filter(|name| *name == REVERSE_IPV6).count();
    assert_eq!(looks, 25);
    for name in &asked {
        assert!([REVERSE_IPV6, MAIL_HOST].contains(&name.as_str()), "{name}");
        assert!(!PROVIDERS.contains(&name.as_str()), "{name}");
    }
}

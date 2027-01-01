//! The policy in force for a domain, whatever happens to its record, to its
//! host and to where it is kept.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tabellarius_dns::{Absence, Answer, Found as InDns, RData, rdata};
use tabellarius_tls::{ClientTls, PolicyText};
use tabellarius_types::ManualClock;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    MTA_STS_FAILURE_MAX_CHARS, MTA_STS_FAILURES_MAX, MTA_STS_KEPT_MIN, MTA_STS_REFRESH_INTERVAL,
    MTA_STS_REFRESHES_AT_ONCE, MTA_STS_RETRY_INTERVAL,
};
use tabellarius_types::mta_sts::MtaStsMode;

use super::{AT, Net, Says, address, name};
use crate::client::Fetcher;
use crate::kept::Failure;
use crate::{Decision, FailureKind, Found, KeepError, Keeping, KeptPolicies, KeptPolicy, Policies};

const DOMAIN: &str = "example.org";
const HOST: &str = "mta-sts.example.org";
const PAGE: &str = "mta-sts.example.org/.well-known/mta-sts.txt";
const WEEK: u64 = 7 * 24 * 60 * 60;

/// Keeps one policy, in memory.
#[derive(Default)]
struct Memory {
    kept: Mutex<Option<KeptPolicy>>,
    reads: AtomicUsize,
    is_unreadable: AtomicBool,
    is_full: AtomicBool,
    /// Takes its time to write.
    is_slow: AtomicBool,
}

impl KeptPolicies for Memory {
    fn read<'a>(&'a self, _: &'a DomainName) -> Keeping<'a, Option<KeptPolicy>> {
        Box::pin(async {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.is_unreadable.load(Ordering::Relaxed) {
                return Err(KeepError::new("unreadable"));
            }
            Ok(self.kept.lock().expect("sound").clone())
        })
    }

    fn write<'a>(&'a self, _: &'a DomainName, policy: &'a KeptPolicy) -> Keeping<'a, ()> {
        Box::pin(async {
            while self.is_slow.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if self.is_full.load(Ordering::Relaxed) {
                return Err(KeepError::new("full"));
            }
            *self.kept.lock().expect("sound") = Some(policy.clone());
            Ok(())
        })
    }
}

/// A domain with its record, its policy and what is kept of it.
struct Site {
    net: Arc<Net>,
    memory: Arc<Memory>,
    record: Arc<Mutex<Answer>>,
    /// The names whose records were asked for.
    records_of: Arc<Mutex<Vec<String>>>,
    policies: Policies,
}

fn absent() -> Answer {
    Answer::Insecure(InDns::Absent(Absence::Records))
}

fn texts(texts: &[&str]) -> Answer {
    let records = texts
        .iter()
        // In two strings, which are one text.
        .map(|text| text.split_at(text.len() / 2))
        .map(|(start, end)| rdata::TXT::try_new([start.as_bytes(), end.as_bytes()].into_iter()))
        .map(|text| RData::TXT(text.expect("short strings")));
    Answer::Insecure(InDns::Records(records.collect()))
}

fn document(mode: &str, max_age: u64) -> String {
    format!("version: STSv1\nmode: {mode}\nmx: mx.example.org\nmax_age: {max_age}\n")
}

impl Site {
    /// A domain whose record has the id `1`, and whose policy is `mode` for
    /// `max_age` seconds.
    async fn new(mode: &str, max_age: u64) -> Self {
        let net = Net::new(&[HOST]).await;
        let memory = Arc::new(Memory::default());
        let record = Arc::new(Mutex::new(absent()));
        let records_of = Arc::new(Mutex::new(Vec::new()));
        let (answer, asked) = (Arc::clone(&record), Arc::clone(&records_of));
        let policies = Policies::with(
            Box::new(move |name| {
                asked.lock().expect("sound").push(name);
                Box::pin(std::future::ready(answer.lock().expect("sound").clone()))
            }),
            net.fetcher(),
            Arc::clone(&memory) as Arc<dyn KeptPolicies>,
            Arc::clone(&net.clock) as _,
        );
        let site = Self {
            net,
            memory,
            record,
            records_of,
            policies,
        };
        site.publish("1");
        site.net.say(PAGE, Says::page(&document(mode, max_age)));
        site
    }

    fn publish(&self, id: &str) {
        self.answer(texts(&["v=spf1 -all", &format!("v=STSv1; id={id};")]));
    }

    fn answer(&self, answer: Answer) {
        *self.record.lock().expect("sound") = answer;
    }

    fn clock(&self) -> &ManualClock {
        &self.net.clock
    }

    fn fetches(&self) -> usize {
        self.net.state().looked_up.len()
    }

    async fn find(&self) -> Arc<Found> {
        self.policies.of(&name(DOMAIN)).await.expect("readable")
    }

    async fn fetcher(&mut self) -> &mut Fetcher {
        self.policies.refreshed().await;
        let shared = Arc::get_mut(&mut self.policies.shared);
        &mut shared.expect("nothing is fetched").fetcher
    }

    /// What is decided of a host the policy does not name, and the kind of
    /// the failure.
    async fn decided(&self) -> (Decision, Option<FailureKind>) {
        let found = self.find().await;
        (
            found.decision(&name("mx.example.net")),
            found.failure.as_ref().map(|failure| failure.kind),
        )
    }
}

const REFUSED: (Decision, Option<FailureKind>) = (Decision::Refused, None);

#[tokio::test]
async fn a_policy_is_fetched_once_and_applied() {
    let site = Site::new("enforce", WEEK).await;
    let found = site.find().await;
    assert!(found.failure.is_none() && found.not_kept.is_none());
    assert_eq!(found.decision(&name("mx.example.org")), Decision::Matches);
    assert_eq!(found.decision(&name("mx.example.net")), Decision::Refused);
    let kept = site.memory.kept.lock().expect("sound").clone();
    assert_eq!(kept, found.policy);
    assert_eq!(kept.expect("kept").fetched_at_unix_ms, AT);

    site.clock()
        .elapse(MTA_STS_REFRESH_INTERVAL - Duration::from_millis(1));
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 1);
    assert_eq!(
        *site.records_of.lock().expect("sound"),
        ["_mta-sts.example.org", "_mta-sts.example.org"]
    );
    // A day old.
    site.clock().elapse(Duration::from_millis(1));
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 2);
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 2);
}

#[tokio::test]
async fn another_id_has_the_policy_fetched_and_replaced() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    for (id, mode, decision) in [
        ("2", "testing", Decision::Reported),
        ("3", "none", Decision::NoPolicy),
        ("4", "enforce", Decision::Refused),
    ] {
        site.publish(id);
        site.net.say(PAGE, Says::page(&document(mode, WEEK)));
        assert_eq!(site.decided().await, (decision, None), "{mode}");
        let kept = site.memory.kept.lock().expect("sound").clone();
        assert_eq!(kept.expect("kept").id.as_str(), id);
    }
    assert_eq!(site.fetches(), 4);
}

/// Its server sends the whole answer as it is in the file.
#[tokio::test]
async fn the_policies_of_the_end_to_end_harness_are_read() {
    let of_harness = |mode: &str| {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/e2e/policies");
        let file = format!("{root}/{mode}/.well-known/mta-sts.txt");
        Says::bytes(std::fs::read(file).expect("read"))
    };
    for mode in [MtaStsMode::Enforce, MtaStsMode::Testing] {
        let site = Site::new("none", WEEK).await;
        site.net.say(PAGE, of_harness(&mode.to_string()));
        let found = site.find().await;
        assert!(found.failure.is_none(), "{:?}", found.failure);
        let kept = found.policy.as_ref().expect("a policy");
        assert_eq!(kept.policy.mode(), mode);
    }
}

/// A way a refresh fails: its name, what is told of it, and what brings it.
type Way<'a> = (&'static str, Option<FailureKind>, Box<dyn Fn() + 'a>);

fn failures(site: &Site) -> Vec<Way<'_>> {
    use FailureKind::{Fetch, InvalidPolicy};
    let answers = |answer: fn() -> Answer| Box::new(move || site.answer(answer()));
    let says = |says: Says| Box::new(move || site.net.say(PAGE, says.clone()));
    let leads = |to: &'static str| Box::new(move || site.net.lead(HOST, &[&[to]]));
    vec![
        ("no record", None, answers(absent)),
        (
            "another record",
            None,
            answers(|| texts(&["v=STSv2; id=2;"])),
        ),
        (
            "two records",
            None,
            answers(|| texts(&["v=STSv1; id=2;", "v=STSv1; id=3;"])),
        ),
        ("bogus", None, answers(|| Answer::Bogus)),
        (
            "unavailable",
            None,
            answers(|| Answer::Unavailable {
                reason: "no nameserver".to_owned(),
            }),
        ),
        ("no page", Some(Fetch), says(Says::answer(404, "", ""))),
        ("a fault", Some(Fetch), says(Says::answer(500, "", ""))),
        ("no HTTP", Some(Fetch), says(Says::bytes("text\r\n\r\n"))),
        (
            "a redirect to a policy",
            Some(Fetch),
            says(Says::redirect("/other")),
        ),
        ("an address inside", Some(Fetch), leads("10.0.0.5")),
        (
            "another type",
            Some(InvalidPolicy),
            says(Says::answer(
                200,
                "Content-Type: text/html\r\n",
                &document("none", WEEK),
            )),
        ),
        (
            "no type",
            Some(InvalidPolicy),
            says(Says::answer(200, "", &document("none", WEEK))),
        ),
        (
            "an invalid policy",
            Some(InvalidPolicy),
            says(Says::page("version: STSv1\nmode: none\n")),
        ),
    ]
}

#[tokio::test]
async fn a_failed_refresh_leaves_a_policy_until_it_expires_and_not_after() {
    let count = failures(&Site::new("enforce", WEEK).await).len();
    for at in 0..count {
        let site = Site::new("enforce", WEEK).await;
        site.net.say(
            &format!("{HOST}/other"),
            Says::page(&document("none", WEEK)),
        );
        assert_eq!(site.decided().await, REFUSED);
        site.publish("2");
        let (case, told, fail) = failures(&site).swap_remove(at);
        fail();
        assert_eq!(site.decided().await, (Decision::Refused, told), "{case}");
        site.clock()
            .elapse(Duration::from_secs(WEEK) - Duration::from_millis(1));
        assert_eq!(site.decided().await, (Decision::Refused, told), "{case}");
        site.clock().elapse(Duration::from_millis(1));
        assert_eq!(site.decided().await, (Decision::NoPolicy, told), "{case}");
        assert!(site.find().await.policy.is_none(), "{case}");
    }
}

#[tokio::test]
async fn without_a_policy_kept_a_failure_finds_none() {
    let count = failures(&Site::new("enforce", WEEK).await).len();
    for at in 0..count {
        let site = Site::new("enforce", WEEK).await;
        let (case, told, fail) = failures(&site).swap_remove(at);
        fail();
        assert_eq!(site.decided().await, (Decision::NoPolicy, told), "{case}");
        assert!(site.memory.kept.lock().expect("sound").is_none(), "{case}");
    }
}

#[tokio::test]
async fn a_refused_certificate_is_told_from_another_failure() {
    let mut site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    // The client trusts the authority of another network from now on.
    let stranger = Net::new(&[HOST]).await;
    site.fetcher().await.anchors_file = Some(stranger.anchors.clone());
    site.publish("2");
    let told = Some(FailureKind::Certificate);
    assert_eq!(site.decided().await, (Decision::Refused, told));
}

#[tokio::test]
async fn a_policy_that_was_not_had_is_not_asked_for_again_at_once() {
    let site = Site::new("enforce", WEEK).await;
    site.net.say(PAGE, Says::answer(500, "", ""));
    let failed = (Decision::NoPolicy, Some(FailureKind::Fetch));
    assert_eq!(site.decided().await, failed);
    site.clock()
        .elapse(MTA_STS_RETRY_INTERVAL - Duration::from_millis(1));
    assert_eq!(site.decided().await, failed);
    assert_eq!(site.fetches(), 1);
    // Another id is another policy.
    site.publish("2");
    assert_eq!(site.decided().await, failed);
    assert_eq!(site.fetches(), 2);
    site.net.say(PAGE, Says::page(&document("enforce", WEEK)));
    assert_eq!(site.decided().await, failed);
    assert_eq!(site.fetches(), 2);
    site.clock().elapse(MTA_STS_RETRY_INTERVAL);
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 3);
}

#[tokio::test]
async fn the_failures_remembered_are_bounded() {
    let site = Site::new("enforce", WEEK).await;
    let domain = |number: usize| name(&format!("d{number}.example.net"));
    for number in 0..=MTA_STS_FAILURES_MAX {
        site.clock().elapse(Duration::from_millis(1));
        let found = site.policies.of(&domain(number)).await.expect("readable");
        assert!(found.failure.is_some());
    }
    let fetches = site.fetches();
    assert_eq!(fetches, MTA_STS_FAILURES_MAX + 1);
    // The oldest is forgotten, and no other.
    for number in (0..=MTA_STS_FAILURES_MAX).rev() {
        site.policies.of(&domain(number)).await.expect("readable");
        let again = usize::from(number == 0);
        assert_eq!(site.fetches(), fetches + again, "{number}");
    }
}

#[test]
fn the_reason_of_a_failure_is_one_line_of_bounded_length() {
    let error = "a\n".repeat(MTA_STS_FAILURE_MAX_CHARS);
    let failure = Failure::new(FailureKind::Fetch, &error);
    assert_eq!(failure.reason.chars().count(), MTA_STS_FAILURE_MAX_CHARS);
    assert_eq!(failure.reason.lines().count(), 1);
}

#[tokio::test]
async fn a_policy_kept_for_no_time_is_applied_for_a_few_minutes() {
    let site = Site::new("enforce", 0).await;
    assert_eq!(site.decided().await, REFUSED);
    site.clock()
        .elapse(MTA_STS_KEPT_MIN - Duration::from_millis(1));
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 1);
    site.net.say(PAGE, Says::answer(500, "", ""));
    site.clock().elapse(Duration::from_millis(1));
    let failed = (Decision::NoPolicy, Some(FailureKind::Fetch));
    assert_eq!(site.decided().await, failed);
}

#[tokio::test]
async fn a_policy_fetched_later_than_now_is_applied_and_fetched_again() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    let back = milliseconds(Duration::from_secs(30 * WEEK));
    let now = AT - back;
    site.clock().advance(-back);
    site.net.say(PAGE, Says::answer(500, "", ""));
    let failed = (Decision::Refused, Some(FailureKind::Fetch));
    assert_eq!(site.decided().await, failed);
    let fetched_at = || {
        let kept = site.memory.kept.lock().expect("sound").clone();
        kept.expect("kept").fetched_at_unix_ms
    };
    assert_eq!(fetched_at(), now);
    site.clock().elapse(MTA_STS_REFRESH_INTERVAL);
    site.net.say(PAGE, Says::page(&document("testing", WEEK)));
    assert_eq!(site.decided().await, (Decision::Reported, None));
    assert_eq!(fetched_at(), now + milliseconds(MTA_STS_REFRESH_INTERVAL));
}

#[tokio::test]
async fn a_policy_fetched_later_than_now_has_its_time_from_now_on() {
    for fail in [absent(), Answer::Bogus, texts(&["v=STSv1; id=2;"])] {
        let site = Site::new("enforce", WEEK).await;
        assert_eq!(site.decided().await, REFUSED);
        site.clock()
            .advance(-milliseconds(Duration::from_secs(30 * WEEK)));
        site.answer(fail);
        site.net.say(PAGE, Says::answer(500, "", ""));
        assert_eq!(site.decided().await.0, Decision::Refused);
        site.clock()
            .elapse(Duration::from_secs(WEEK) - Duration::from_millis(1));
        assert_eq!(site.decided().await.0, Decision::Refused);
        site.clock().elapse(Duration::from_millis(1));
        assert_eq!(site.decided().await.0, Decision::NoPolicy);
    }
}

/// A day, as large providers have it: as long as the longest time between two
/// fetches.
#[tokio::test]
async fn a_policy_is_fetched_again_long_before_it_expires() {
    let max_age = MTA_STS_REFRESH_INTERVAL;
    let site = Site::new("enforce", max_age.as_secs()).await;
    assert_eq!(site.decided().await, REFUSED);
    site.net.say(PAGE, Says::answer(500, "", ""));
    site.clock().elapse(max_age / 2 - Duration::from_millis(1));
    assert_eq!(site.decided().await, REFUSED);
    let failed = (Decision::Refused, Some(FailureKind::Fetch));
    site.clock().elapse(Duration::from_millis(1));
    assert_eq!(site.decided().await, failed);
    assert_eq!(site.fetches(), 2);
    site.net
        .say(PAGE, Says::page(&document("enforce", max_age.as_secs())));
    site.clock().elapse(MTA_STS_RETRY_INTERVAL);
    assert_eq!(site.decided().await, REFUSED);
    // Past the end of the first one.
    site.clock().elapse(max_age / 2 - Duration::from_millis(1));
    assert_eq!(site.decided().await, REFUSED);
    assert_eq!(site.fetches(), 3);
}

#[tokio::test]
async fn a_fault_of_this_server_is_not_one_of_the_domain() {
    let no_anchors = |fetcher: &mut Fetcher| {
        fetcher.anchors_file = Some("/nowhere/ca.pem".into());
    };
    let no_policy = |fetcher: &mut Fetcher| {
        let text = || PolicyText {
            floor: "none".to_owned(),
            ..PolicyText::default()
        };
        fetcher.tls = ClientTls::new(Arc::new(text), Arc::new(ManualClock::new(AT)));
    };
    for fault in [&no_anchors as &dyn Fn(&mut Fetcher), &no_policy] {
        let told = Some(FailureKind::Local);
        let mut site = Site::new("enforce", WEEK).await;
        fault(site.fetcher().await);
        assert_eq!(site.decided().await, (Decision::Unknown, told));

        let mut site = Site::new("enforce", WEEK).await;
        assert_eq!(site.decided().await, REFUSED);
        fault(site.fetcher().await);
        site.publish("2");
        assert_eq!(site.decided().await, (Decision::Refused, told));
        // Repaired, it is over at once.
        *site.fetcher().await = site.net.fetcher();
        assert_eq!(site.decided().await, REFUSED);
    }
}

#[tokio::test]
async fn the_media_type_may_have_parameters() {
    let site = Site::new("enforce", WEEK).await;
    for (id, media_type) in ["text/plain; charset=UTF-8", "Text/Plain ;charset=utf-8"]
        .into_iter()
        .enumerate()
    {
        site.publish(&id.to_string());
        let field = format!("Content-Type: {media_type}\r\n");
        site.net
            .say(PAGE, Says::answer(200, &field, &document("enforce", WEEK)));
        assert_eq!(site.decided().await, REFUSED, "{media_type}");
        assert_eq!(site.fetches(), id + 1);
    }
}

#[tokio::test]
async fn a_policy_that_cannot_be_read_is_an_error() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    site.memory.is_unreadable.store(true, Ordering::Relaxed);
    // Neither who cannot be fetched from, nor who says nothing of a policy,
    // says that there was none.
    for fail in 0..failures(&site).len() {
        let (case, _, fail) = failures(&site).swap_remove(fail);
        fail();
        let error = site.policies.of(&name(DOMAIN)).await.expect_err(case);
        assert_eq!(error.to_string(), "unreadable");
        site.net.lead(HOST, &[&[super::PUBLIC]]);
        site.publish("1");
        site.clock().elapse(MTA_STS_RETRY_INTERVAL);
    }
    site.memory.is_unreadable.store(false, Ordering::Relaxed);
    site.net.say(PAGE, Says::page(&document("enforce", WEEK)));
    assert_eq!(site.decided().await, REFUSED);
}

#[tokio::test]
async fn a_policy_that_cannot_be_read_is_replaced_by_the_one_there_is() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    site.memory.is_unreadable.store(true, Ordering::Relaxed);
    site.net.say(PAGE, Says::page(&document("testing", WEEK)));
    let found = site.find().await;
    assert_eq!(found.decision(&name("mx.example.net")), Decision::Reported);
    let error = found.unread.as_ref().expect("told");
    assert_eq!(error.to_string(), "unreadable");
    site.memory.is_unreadable.store(false, Ordering::Relaxed);
    site.answer(absent());
    let found = site.find().await;
    assert_eq!(found.decision(&name("mx.example.net")), Decision::Reported);
    assert!(found.unread.is_none());
}

#[tokio::test]
async fn a_policy_in_force_is_applied_while_the_next_one_is_fetched() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    site.publish("2");
    site.net.say(PAGE, Says::hang(""));
    for _ in 0..3 {
        // Its host has a minute.
        let found = tokio::time::timeout(Duration::from_secs(10), site.find());
        let found = found.await.expect("soon");
        assert_eq!(found.decision(&name("mx.example.net")), Decision::Refused);
        assert!(found.failure.is_none());
    }
    assert_eq!(site.fetches(), 2, "one of each policy");
}

#[tokio::test]
async fn a_policy_fetched_behind_another_that_is_not_kept_is_told() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    site.publish("2");
    site.memory.is_full.store(true, Ordering::Relaxed);
    site.memory.is_slow.store(true, Ordering::Relaxed);
    assert!(site.find().await.not_kept.is_none());
    site.memory.is_slow.store(false, Ordering::Relaxed);
    site.policies.refreshed().await;
    site.answer(absent());
    let error = site.find().await.not_kept.clone().expect("told");
    assert_eq!(error.to_string(), "full");
    assert!(site.find().await.not_kept.is_none(), "once");
}

#[tokio::test]
async fn domains_with_a_policy_leave_turns_to_those_without() {
    let site = Site::new("enforce", WEEK).await;
    assert_eq!(site.decided().await, REFUSED);
    site.publish("2");
    site.net.state().silent.push(address("9.9.9.10"));
    // The one policy of this memory is that of each.
    for number in 0..=MTA_STS_REFRESHES_AT_ONCE {
        let domain = format!("d{number}.example.net");
        site.net
            .lead(&format!("mta-sts.{domain}"), &[&["9.9.9.10"]]);
        let found = site.policies.of(&name(&domain)).await.expect("readable");
        assert!(found.policy.is_some());
    }
    assert_eq!(site.fetches(), 1 + MTA_STS_REFRESHES_AT_ONCE);
}

#[tokio::test]
async fn a_policy_that_cannot_be_written_is_applied_and_told() {
    let site = Site::new("enforce", WEEK).await;
    site.memory.is_full.store(true, Ordering::Relaxed);
    let found = site.find().await;
    assert_eq!(found.decision(&name("mx.example.net")), Decision::Refused);
    assert!(found.failure.is_none());
    let error = found.not_kept.as_ref().expect("told");
    assert_eq!(error.to_string(), "full");
}

#[tokio::test]
async fn lookups_of_one_domain_at_the_same_time_make_one_fetch() {
    let site = Site::new("enforce", WEEK).await;
    // Nothing is kept that would spare the others theirs.
    site.memory.is_full.store(true, Ordering::Relaxed);
    let (one, two, three) = tokio::join!(site.find(), site.find(), site.find());
    assert!(Arc::ptr_eq(&one, &two) && Arc::ptr_eq(&two, &three));
    assert!(one.policy.is_some());
    assert_eq!(site.fetches(), 1);
    // One that comes later makes its own.
    site.find().await;
    assert_eq!(site.fetches(), 2);
}

#[tokio::test]
async fn a_lookup_that_is_given_up_goes_on_for_the_others() {
    let site = Site::new("enforce", WEEK).await;
    let mut given_up = Box::pin(site.find());
    let mut other = Box::pin(site.find());
    // Both have begun when the first is dropped, which made the fetch.
    tokio::select! {
        biased;
        _ = &mut given_up => panic!("no answer came yet"),
        _ = &mut other => panic!("the other one makes the fetch"),
        () = std::future::ready(()) => {}
    }
    drop(given_up);
    assert_eq!(
        other.await.decision(&name("mx.example.net")),
        Decision::Refused
    );
    assert_eq!(site.memory.reads.load(Ordering::Relaxed), 2);

    // And one that everybody gave up leaves nothing.
    site.publish("2");
    let mut alone = Box::pin(site.find());
    tokio::select! {
        biased;
        _ = &mut alone => panic!("no answer came yet"),
        () = std::future::ready(()) => {}
    }
    drop(alone);
    assert_eq!(site.decided().await, REFUSED);
}

#[tokio::test]
async fn a_domain_whose_host_has_no_name_has_no_policy() {
    let site = Site::new("enforce", WEEK).await;
    let labels = "a.".repeat((DomainName::MAX_LEN - 3) / 2);
    let longest = name(&format!("{labels}org"));
    let found = site.policies.of(&longest).await.expect("readable");
    assert!(found.policy.is_none());
    assert_eq!(site.fetches(), 0);
}

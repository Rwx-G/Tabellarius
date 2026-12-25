//! Shadow mode in a real store.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

use tabellarius_store::{Batch, DatabaseName, OpFamily, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::limits::{
    SHADOW_SAMPLE_BYTES, SHADOW_SAMPLE_CAUGHT_MESSAGES, SHADOW_SAMPLE_MESSAGE_MAX_BYTES,
    SHADOW_SAMPLE_MESSAGES, SHADOW_SAMPLE_PER_PAGE,
};

use super::keep::{Drawn, Room, write};
use super::*;
use crate::findings::{AccountFindings, AccountReport, ServerFindings, ServerReport};
use crate::test_support::{AT, Site};
use crate::{Cause, Decision, RefusalReason, Score, SpamFamily, Thresholds, VerdictRecord};

const WEEK_MS: i64 = 7 * DAY_MS;
const INBOX: Outcome = Outcome::Filed(Decision::Inbox);
const JUNK: Outcome = Outcome::Filed(Decision::Junk);
const TEXT: &[u8] = b"Subject: a private matter\r\n\r\nBetween us.\r\n";

fn actor() -> Actor {
    Actor::new(Principal::System)
}

async fn shadowed(name: &str) -> Site {
    let site = Site::open(name).await;
    let begun = site.store().begin_shadow(actor(), Origin::System, AT);
    begun.await.expect("begun");
    site
}

fn batch(at: i64) -> Batch {
    Batch::new(actor(), Origin::System, at)
}

fn findings() -> ServerFindings {
    let mut findings = ServerFindings::default();
    let report = ServerReport::new().signal("listed", Score::points(20), Some("192.0.2.7"));
    findings.add("lists", Ok(report));
    findings.add("links", Err(Cause::Late));
    findings
}

fn verdict(findings: &ServerFindings, recipient: &str, outcome: Outcome) -> Verdict {
    let mut account = AccountFindings::default();
    account.add("words", Ok(AccountReport::new()));
    let thresholds = Thresholds::default();
    let decision = match outcome {
        Outcome::Filed(decision) => decision,
        Outcome::Refused => Decision::Junk,
    };
    Verdict {
        recipients: vec![recipient.to_owned()],
        outcome,
        record: VerdictRecord::of(findings, &account, thresholds, decision, false),
    }
}

fn judged<'a>(findings: &'a ServerFindings, at: i64, outcomes: &[Outcome]) -> Judged<'a> {
    let verdicts = outcomes.iter().enumerate().map(|(index, outcome)| {
        let recipient = format!("user{index:02}@example.org");
        verdict(findings, &recipient, *outcome)
    });
    Judged {
        at_unix_ms: at,
        size: TEXT.len() as u64,
        server_version: "0.1.0",
        sender: Some("sender@example.net"),
        client: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
        findings,
        refusal: None,
        withheld: Vec::new(),
        verdicts: verdicts.collect(),
    }
}

async fn keep_one(site: &Site, at: i64, outcomes: &[Outcome]) -> i64 {
    let findings = findings();
    let kept = keep(
        site.store(),
        judged(&findings, at, outcomes),
        Cursor::new(TEXT),
    );
    match kept.await.expect("counted") {
        Kept::InTheSample(id) => id,
        Kept::Not(why) => panic!("{why:?}"),
    }
}

/// Reproducible draws.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> i64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) >> 1).cast_signed()
    }
}

/// Offers one message for each of `messages`: when it came, whether it is
/// caught, and its size. Their blobs are names alone. Returns how many blobs
/// were released.
async fn offer(store: &Store, messages: Vec<(i64, bool, i64)>, room: Room) -> usize {
    let written = store.write_shadow::<SpamFamily, _>(move |tx| {
        let mut draws = Draws(15);
        let mut released = 0;
        for (number, (at, is_caught, size)) in messages.into_iter().enumerate() {
            let drawn = Drawn {
                draw: draws.next(),
                is_caught,
                is_inboxed: !is_caught,
                size,
                blob: number.to_string(),
                details: Vec::new(),
            };
            let placed = write(tx, at, &BTreeMap::new(), Ok(drawn), room)?;
            released += placed.released.len();
        }
        Ok(released)
    });
    written.await.expect("written")
}

fn of_kind(report: &Report, is_caught: bool) -> BTreeMap<i64, u64> {
    let counts = report.sample.iter();
    let counts = counts.filter(|count| count.is_caught == is_caught);
    counts
        .map(|count| (count.week_unix_ms, count.count))
        .collect()
}

async fn sizes(store: &Store) -> (i64, i64) {
    let sizes = store.read(DatabaseName::Shadow, |connection| {
        connection.query_row(
            "SELECT (SELECT sum(size) FROM spam_shadow_messages),
                    (SELECT rest_bytes + caught_bytes FROM spam_shadow_state)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    });
    sizes.await.expect("read")
}

#[test]
fn a_week_begins_on_its_monday() {
    // 2026-12-06 is a Sunday.
    let monday = AT - 6 * DAY_MS;
    for at in [monday, monday + 1, AT, AT + DAY_MS - 1] {
        assert_eq!(week_of(at), monday);
    }
    assert_eq!(week_of(AT + DAY_MS), monday + WEEK_MS);
    assert_eq!(week_of(monday - 1), monday - WEEK_MS);
    assert_eq!(week_of(0), -3 * DAY_MS);
}

/// The spam comes in floods, and the rest slows down: the weeks have in the
/// sample what they had of each kind.
#[tokio::test]
async fn what_is_kept_of_each_kind_is_spread_as_the_kind_was() {
    let site = shadowed("draw").await;
    // The caught and the rest of each week.
    let weeks = [
        (500, 4_000),
        (6_000, 3_000),
        (0, 1_000),
        (1_500, 2_500),
        (500, 1_000),
    ];
    let mut messages = Vec::new();
    for (week, (caught, rest)) in weeks.into_iter().enumerate() {
        let at = AT + week as i64 * WEEK_MS;
        messages.extend((0..caught).map(|_| (at, true, 1)));
        messages.extend((0..rest).map(|_| (at, false, 1)));
    }
    let offered = messages.len();
    assert_eq!(offered, 20_000);
    let released = offer(site.store(), messages, Room::SAMPLE).await;
    assert_eq!(released, offered - SHADOW_SAMPLE_MESSAGES as usize);
    let report = report(site.store()).await.expect("read");
    let share = SHADOW_SAMPLE_CAUGHT_MESSAGES;
    for (is_caught, share) in [(true, share), (false, SHADOW_SAMPLE_MESSAGES - share)] {
        let of_week = |(caught, rest): (u64, u64)| if is_caught { caught } else { rest };
        let kept = of_kind(&report, is_caught);
        assert_eq!(kept.values().sum::<u64>(), share);
        let in_all: u64 = weeks.into_iter().map(of_week).sum();
        for (week, came) in weeks.into_iter().map(of_week).enumerate() {
            let week = week_of(AT + week as i64 * WEEK_MS);
            let kept = kept.get(&week).copied().unwrap_or_default() as f64;
            let part = came as f64 / in_all as f64;
            let expected = part * share as f64;
            // Four times what chance alone does.
            let chance = (expected * (1.0 - part)).sqrt();
            assert!(
                (kept - expected).abs() <= 4.0 * chance,
                "{is_caught} {week}: {kept} of {expected}"
            );
        }
    }
}

#[tokio::test]
async fn a_kind_uses_the_room_the_other_leaves_and_gives_it_back() {
    let site = shadowed("shares").await;
    let room = Room {
        messages: 100,
        bytes: 1_000,
        caught_messages: 30,
    };
    let of = |is_caught, count| vec![(AT, is_caught, 1); count];
    offer(site.store(), of(true, 500), room).await;
    let kept = |report: &Report, is_caught| of_kind(report, is_caught).values().sum::<u64>();
    let alone = report(site.store()).await.expect("read");
    assert_eq!((kept(&alone, true), kept(&alone, false)), (100, 0));
    offer(site.store(), of(false, 20), room).await;
    let few = report(site.store()).await.expect("read");
    assert_eq!((kept(&few, true), kept(&few, false)), (80, 20));
    offer(site.store(), of(false, 500), room).await;
    let both = report(site.store()).await.expect("read");
    assert_eq!((kept(&both, true), kept(&both, false)), (30, 70));
}

#[tokio::test]
async fn the_bytes_are_bounded_as_the_messages_are() {
    let site = shadowed("bytes").await;
    let room = Room {
        messages: 1_000,
        bytes: 10_000,
        caught_messages: 300,
    };
    let mut lengths = Draws(3);
    let mut messages = Vec::new();
    for _ in 0..2_000 {
        messages.push((AT, true, 1 + lengths.next() % 100));
        messages.push((AT, false, 1 + lengths.next() % 100));
    }
    offer(site.store(), messages, room).await;
    let (taken, counted) = sizes(site.store()).await;
    assert_eq!(taken, counted);
    assert!((9_800..=10_000).contains(&taken), "{taken}");
    let by_kind = site.store().read(DatabaseName::Shadow, |connection| {
        connection.query_row(
            "SELECT sum(size) FROM spam_shadow_messages WHERE is_caught",
            [],
            |row| row.get::<_, i64>(0),
        )
    });
    let caught = by_kind.await.expect("read");
    assert!((2_800..=3_100).contains(&caught), "{caught}");
}

/// A long message that leaves makes room for shorter ones, which would be more
/// of the later days than of the first.
#[tokio::test]
async fn no_number_above_one_that_left_comes_in() {
    let site = shadowed("limit").await;
    let room = Room {
        messages: 10,
        bytes: 100,
        caught_messages: 3,
    };
    let written = site.store().write_shadow::<SpamFamily, _>(move |tx| {
        let mut kept = Vec::new();
        for (draw, size) in [(10, 60), (50, 60), (70, 10), (50, 10), (20, 10)] {
            let drawn = Drawn {
                draw,
                is_caught: false,
                is_inboxed: true,
                size,
                blob: draw.to_string(),
                details: Vec::new(),
            };
            let placed = write(tx, AT, &BTreeMap::new(), Ok(drawn), room)?;
            kept.push(matches!(placed.kept, Kept::InTheSample(_)));
        }
        Ok(kept)
    });
    let kept = written.await.expect("written");
    assert_eq!(kept, [true, false, false, false, true]);
}

#[tokio::test]
async fn a_labeled_message_never_leaves() {
    let site = shadowed("labels").await;
    let store = site.store();
    let id = keep_one(&site, AT, &[JUNK]).await;
    let other = keep_one(&site, AT, &[INBOX]).await;
    assert!(label(store, id, Some(Label::Wanted)).await.expect("wrote"));
    let none = Room {
        messages: 1,
        bytes: 1,
        caught_messages: 0,
    };
    offer(store, vec![(AT, false, 1); 50], none).await;
    let kept = message(store, id).await.expect("read").expect("kept");
    assert_eq!(kept.sampled.label, Some(Label::Wanted));
    assert!(message(store, other).await.expect("read").is_none());
    assert_eq!(report(store).await.expect("read").labeled(), 1);

    assert!(!label(store, other, Some(Label::Spam)).await.expect("wrote"));
    assert!(label(store, id, None).await.expect("wrote"));
    offer(store, vec![(AT, true, 1)], none).await;
    assert!(message(store, id).await.expect("read").is_none());
}

#[tokio::test]
async fn a_message_is_read_with_its_verdicts() {
    let mut site = shadowed("message").await;
    let id = keep_one(&site, AT + 5, &[Outcome::Refused, INBOX]).await;
    site.start_again().await;
    let store = site.store();
    let found = message(store, id).await.expect("read").expect("kept");
    let sampled = &found.sampled;
    assert!(sampled.is_caught && sampled.is_inboxed && sampled.label.is_none());
    assert_eq!((sampled.id, sampled.at_unix_ms), (id, AT + 5));
    let verdict = found.verdict.expect("understood");
    assert_eq!(verdict.sender.as_deref(), Some("sender@example.net"));
    assert_eq!(
        verdict.client,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
    );
    let [refused, inboxed] = &verdict.verdicts[..] else {
        panic!("two verdicts");
    };
    assert_eq!(refused.outcome, Outcome::Refused);
    assert_eq!(refused.recipients, ["user00@example.org"]);
    assert_eq!(inboxed.outcome, INBOX);
    assert_eq!(inboxed.record.signals[0].name, "listed");
    assert!(!format!("{refused:?}").contains("example.org"));
    let (length, read) = text(store, id, Vec::new())
        .await
        .expect("read")
        .expect("kept");
    assert_eq!((length, &read[..]), (TEXT.len() as u64, TEXT));
    assert!(
        text(store, id + 1, Vec::new())
            .await
            .expect("read")
            .is_none()
    );
}

#[tokio::test]
async fn the_sample_is_listed_in_the_order_of_the_draw() {
    let site = shadowed("listed").await;
    let store = site.store();
    let many = SHADOW_SAMPLE_PER_PAGE + 20;
    offer(store, vec![(AT, false, 1); many], Room::SAMPLE).await;
    offer(store, vec![(AT, true, 1); 3], Room::SAMPLE).await;
    let first = sample(store, false, true, None).await.expect("read");
    assert_eq!(first.len(), SHADOW_SAMPLE_PER_PAGE);
    let last = first.last().map(|last| last.draw);
    let second = sample(store, false, true, last).await.expect("read");
    assert_eq!(second.len(), 20);
    let draws: Vec<i64> = first.iter().chain(&second).map(|one| one.draw).collect();
    assert!(draws.is_sorted() && !first.iter().any(|one| one.is_caught));
    label(store, first[0].id, Some(Label::Wanted))
        .await
        .expect("labeled");
    let unlabeled = sample(store, false, true, None).await.expect("read");
    assert_eq!(unlabeled[0].id, first[1].id);
    let all = sample(store, false, false, None).await.expect("read");
    assert_eq!(all[0].label, Some(Label::Wanted));
}

fn counted(report: &Report) -> BTreeMap<(&str, &str), u64> {
    let counts = report.counts.iter();
    counts
        .map(|count| ((count.what.as_str(), count.name.as_str()), count.count))
        .collect()
}

#[tokio::test]
async fn all_that_is_found_is_counted_whatever_is_kept() {
    let site = shadowed("counts").await;
    let store = site.store();
    keep_one(&site, AT, &[INBOX, JUNK]).await;
    let findings = findings();
    let long = Judged {
        size: SHADOW_SAMPLE_MESSAGE_MAX_BYTES + 1,
        client: None,
        refusal: Some(RefusalReason::ScoreTooHigh),
        withheld: vec![WithheldAnswer::Wait, WithheldAnswer::Deferral],
        ..judged(&findings, AT + 1, &[Outcome::Refused])
    };
    let kept = keep(store, long, std::io::empty()).await.expect("counted");
    assert_eq!(kept, Kept::Not(NotKept::TooLarge));
    let unreadable = judged(&findings, AT + 2, &[INBOX]);
    let kept = keep(store, unreadable, Unreadable).await.expect("counted");
    assert_eq!(kept, Kept::Not(NotKept::Failed));

    let report = report(store).await.expect("read");
    let expected = [
        (("answer-withheld", "deferral"), 1),
        (("answer-withheld", "wait"), 1),
        (("evaluated", "lists"), 3),
        (("evaluated", "words"), 4),
        (("message", ""), 3),
        (("not-evaluated", "links late"), 3),
        (("not-kept", "failed"), 1),
        (("not-kept", "too-large"), 1),
        (("refusal-withheld", "score-too-high"), 1),
        (("server-version", "0.1.0"), 3),
        (("thresholds", "6.00 15.00"), 4),
        (("verdict", "inbox"), 2),
        (("verdict", "junk"), 1),
        (("verdict", "refused"), 1),
        (("without-client", ""), 1),
    ];
    assert_eq!(counted(&report), BTreeMap::from(expected));
    let named: std::collections::BTreeSet<&str> =
        Counted::ALL.iter().map(|what| what.name()).collect();
    let found = report.counts.iter().map(|count| count.what.as_str());
    assert_eq!(found.collect::<std::collections::BTreeSet<_>>(), named);
    assert_eq!(report.count(Counted::Verdict), 4);
    let times = (report.first_at_unix_ms, report.last_at_unix_ms);
    assert_eq!(times, (Some(AT), Some(AT + 2)));
}

/// A message whose bytes cannot be read.
struct Unreadable;

impl std::io::Read for Unreadable {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("not today"))
    }
}

/// One that is drawn out has no file, and the one it drives out loses its own.
#[tokio::test]
async fn a_message_that_leaves_takes_its_blob_away() {
    let site = shadowed("released").await;
    let store = site.store();
    let first = keep_one(&site, AT, &[INBOX]).await;
    let blob = message(store, first).await.expect("read").expect("kept");
    let blob = blob.blob.parse().expect("an id");
    // No number is below: the next message is out, and the first one was the last.
    let full = store.write_shadow::<SpamFamily, _>(|tx| {
        Ok(tx.execute("UPDATE spam_shadow_state SET rest_limit = 0", ())?)
    });
    full.await.expect("written");
    let findings = findings();
    let next = judged(&findings, AT, &[INBOX]);
    let kept = keep(store, next, Unreadable).await.expect("counted");
    assert_eq!(kept, Kept::Not(NotKept::Full), "its text was not read");

    // The first one is over its share once the bytes are full.
    let heavy = store.write_shadow::<SpamFamily, _>(|tx| {
        let full = SHADOW_SAMPLE_BYTES as i64;
        let state = "UPDATE spam_shadow_state SET rest_bytes = ?1, rest_limit = ?2";
        tx.execute(state, (full, i64::MAX))?;
        Ok(tx.execute("UPDATE spam_shadow_messages SET size = ?1", [full])?)
    });
    heavy.await.expect("written");
    keep_one(&site, AT, &[JUNK]).await;
    assert!(message(store, first).await.expect("read").is_none());
    let gone = store.open_shadow_blob(blob, Vec::new()).await;
    assert!(gone.is_err(), "its blob is still there");
}

#[tokio::test]
async fn the_end_keeps_a_report_that_names_nobody() {
    let mut site = shadowed("report").await;
    let id = keep_one(&site, AT, &[INBOX, JUNK]).await;
    label(site.store(), id, Some(Label::Spam))
        .await
        .expect("labeled");
    let running = report(site.store()).await.expect("read");
    let ended = end(site.store(), batch(AT + 9), AT + 9, false).await;
    let ended = ended.expect("ended");
    assert_eq!(ended.report, running);
    assert!(ended.files_left.is_none());
    site.start_again().await;
    let store = site.store();
    let again = end(store, batch(AT), AT, true).await;
    assert!(matches!(again, Err(StoreError::NoShadowSample)));
    assert!(matches!(
        report(store).await,
        Err(StoreError::NoShadowSample)
    ));
    let kept = reports(store).await.expect("read");
    let [(at, Ok(kept))] = &kept[..] else {
        panic!("one report");
    };
    assert_eq!((*at, kept), (AT + 9, &running));
    assert_eq!(kept.labeled(), 1);
    let written = SpamFamily::encode(&crate::SpamOp::KeepShadowReport(KeepReport::new(0, kept)));
    let written = written.expect("encoded");
    for private in ["example", "192.0.2.7", "private", "user0"] {
        let private = private.as_bytes();
        assert!(!written.windows(private.len()).any(|part| part == private));
    }
}

/// A sample that cannot be read is ended by who says so, and by nobody else.
#[tokio::test]
async fn labels_are_not_lost_for_a_read_that_fails() {
    let mut site = shadowed("unreadable").await;
    keep_one(&site, AT, &[INBOX]).await;
    let database = "shadow/sample.db";
    site.close().await;
    std::fs::write(site.data().join(database), [7; 8_192]).expect("damaged");
    site.start().await;
    let store = site.store();
    assert!(end(store, batch(AT), AT, false).await.is_err());
    assert!(store.has_shadow_sample().await.expect("read"));
    let ended = end(store, batch(AT), AT, true).await.expect("ended");
    let lost = Report {
        is_lost: true,
        ..Report::default()
    };
    assert_eq!(ended.report, lost);
    let reports = reports(store).await.expect("read");
    assert_eq!(reports[0].1.as_ref().expect("understood"), &lost);
}

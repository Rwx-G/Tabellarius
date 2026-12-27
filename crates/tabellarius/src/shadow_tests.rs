//! What the commands print of the Shadow mode, and which source is refused.

use tabellarius_admin::{ShadowEnded, Tunnel};
use tabellarius_spam::shadow::{Count, Report, SampleCount, Waits, WithheldWeek};
use tabellarius_types::clock::{DAY_MS, WEEK_MS};
use tabellarius_types::peer::TrustedRelays;

use super::*;
use crate::settings::{ShadowSettings, shadow_source_refusal};

const AT: i64 = 1_796_515_200_000;

fn found() -> ShadowFound {
    let count = |week, what: &str, name: &str, count| Count {
        week_unix_ms: week,
        what: what.to_owned(),
        name: name.to_owned(),
        count,
    };
    let report = Report {
        first_at_unix_ms: Some(AT),
        last_at_unix_ms: Some(AT + DAY_MS),
        is_lost: false,
        weeks: Vec::new(),
        counts: vec![
            count(AT, "of-a-later-build", "x\u{1b}[31m", 1),
            count(AT, Counted::Verdict.name(), "junk", 3),
            count(AT, Counted::Message.name(), "", 4),
            count(AT + WEEK_MS, Counted::Verdict.name(), "junk", 5),
        ],
        sample: vec![SampleCount {
            week_unix_ms: AT,
            is_caught: true,
            is_inboxed: false,
            label: None,
            count: 4,
        }],
        withheld: Vec::new(),
    };
    ShadowFound {
        labeled: 2,
        ..report.into()
    }
}

fn week() -> WeekLabels {
    WeekLabels {
        week_unix_ms: AT,
        inbox: 520,
        inbox_in_sample: 520,
        inbox_labeled: 52,
        missed: 0,
        undecided: 0,
        missed_at_most: 28,
        to_label: Some(370),
        caught: 0,
        caught_labeled: 0,
        false_positives: 0,
        known_false_positives: 0,
        from_list: 0,
        revised: 0,
        not_drawn: 0,
    }
}

#[test]
fn a_week_says_what_is_known_and_what_may_be() {
    let all = WeekLabels {
        inbox_labeled: 520,
        missed: 1,
        missed_at_most: 1,
        to_label: Some(0),
        ..week()
    };
    let part = "52 of 520 are labelled, and none was spam. Up to 28 may have been missed \
                (95 percent confidence).";
    let more = |to_label, end: &str| (WeekLabels { to_label, ..week() }, format!("{part}{end}"));
    for (week, expected) in [
        (
            all.clone(),
            "All 520 messages that would have reached the Inbox are labelled. 1 was spam."
                .to_owned(),
        ),
        (
            WeekLabels { missed: 0, ..all },
            "All 520 messages that would have reached the Inbox are labelled. None was spam."
                .to_owned(),
        ),
        more(Some(370), " Label 370 more to show that it is 1 at most."),
        more(Some(0), " That shows that it is 1 at most."),
        more(
            None,
            " What the sample has is not enough to show that it is 1 at most.",
        ),
    ] {
        assert_eq!(Missed(&week).to_string(), expected);
    }
}

fn status(sample: ShadowSample, ended: Vec<ShadowEnded>) -> ShadowStatus {
    ShadowStatus {
        source: None,
        sample,
        problems: Vec::new(),
        ended,
    }
}

#[test]
fn the_report_says_what_it_shows_and_what_it_does_not() {
    let weeks = vec![WeekLabels {
        undecided: 1,
        caught: 15,
        caught_labeled: 12,
        false_positives: 2,
        known_false_positives: 1,
        from_list: 1,
        revised: 3,
        not_drawn: 4,
        ..week()
    }];
    let mut running = ShadowFound { weeks, ..found() };
    let count = |what: Counted, name: &str, count| Count {
        week_unix_ms: AT,
        what: what.name().to_owned(),
        name: name.to_owned(),
        count,
    };
    running.counts.extend([
        count(Counted::Evaluated, "lists", 3),
        count(Counted::NotEvaluated, "lists late", 1),
        count(Counted::Evaluated, "links", 4),
        count(Counted::Missed, "not-judged", 2),
        count(Counted::Missed, "refused", 1),
    ]);
    let there = |found: &ShadowFound| {
        let sample = ShadowSample::There {
            ends_at_unix_ms: None,
            found: Box::new(found.clone()),
        };
        Findings(&status(sample, Vec::new())).to_string()
    };
    let shown = there(&running);
    for expected in [
        "That the filter may be depended on: not shown yet\n",
        "2 of 300 labels are there\n",
        "No message came from a Known correspondent: no account knows anybody before mail and \
         contacts are imported. That none was caught proves nothing.\n",
        "The week of 2026-12-06: 4 copies, 4 in the sample\n",
        "    3 more copies are in none of these numbers",
        ": not judged 2, refused 1\n",
        "    1 was opened and not labelled, and counted as spam.\n",
        "12 of 15 that were caught are labelled. 2 were wanted, 1 of them",
        "Nothing is said of 4 copies",
        "counts as spam that may have been missed.\n",
        "    The layer lists was not evaluated 1 of 4 times: late 1\n",
        "This is about mail the live server let in. What it refused during SMTP is not here.\n",
        "1 label was given from the list, by sender, subject and first words.\n",
        "3 labels were changed after the filter's decision was seen.\n",
    ] {
        assert!(shown.contains(expected), "{expected}\n{shown}");
    }
    assert!(!shown.contains("The layer links"), "{shown}");
    assert_eq!(shown.matches("SMTP is not here").count(), 1);
    let mut open = running.clone();
    open.weeks.clear();
    for (waits, expected) in [
        (Waits::UnderWay, "This week is not over"),
        (Waits::Queue, "are in the queue without a label."),
    ] {
        open.withheld = vec![WithheldWeek {
            week_unix_ms: AT,
            waits,
        }];
        let shown = there(&open);
        assert!(shown.contains("The week of 2026-12-06: 4 copies, 4 in the sample\n"));
        assert!(shown.contains(expected), "{shown}");
        assert!(!shown.contains("were caught are"));
    }
    let known = count(Counted::KnownCorrespondent, "inbox", 1);
    running.counts.push(known);
    assert!(!there(&running).contains("proves nothing"));
}

#[test]
fn the_report_of_the_last_mode_that_ended_is_shown() {
    let ended = |found| ShadowEnded {
        ended_at_unix_ms: AT,
        found,
    };
    let last = vec![ended(Some(found())), ended(None)];
    for (status, expected) in [
        (status(ShadowSample::None, last), "not shown yet"),
        (status(ShadowSample::None, vec![ended(None)]), "cannot read"),
        (
            status(ShadowSample::None, Vec::new()),
            "no Shadow mode ended",
        ),
        (
            status(ShadowSample::Unreadable, Vec::new()),
            "cannot be read",
        ),
    ] {
        let shown = Findings(&status).to_string();
        assert!(shown.contains(expected), "{shown}");
    }
}

#[test]
fn the_link_comes_with_the_way_to_it() {
    let mut link = LabelingLinkMade {
        url: "http://127.0.0.1:325/shadow#token".to_owned().into(),
        expires_at_unix_ms: AT,
        tunnel: Some(Tunnel {
            port: 325,
            local_port: 8725,
            mail_host: "mail.example.com".to_owned(),
            url: "http://127.0.0.1:8725/shadow#token".to_owned().into(),
        }),
        warnings: vec!["no certificate".to_owned()],
    };
    let shown = Link(&link).to_string();
    let lines: Vec<_> = shown.lines().collect();
    assert_eq!(lines[0], "warning: no certificate");
    let tunnel = "ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
                  -L 127.0.0.1:8725:127.0.0.1:325 \
                  <user>@mail.example.com";
    assert_eq!(lines[2], tunnel);
    assert!(lines[3].contains(&Utc(AT).to_string()));
    assert_eq!(lines[4], "http://127.0.0.1:8725/shadow#token");
    assert!(lines[5].contains("8725") && lines[5].contains("this host"));
    assert_eq!(lines[6], "http://127.0.0.1:325/shadow#token");
    assert_eq!(lines.len(), 7);

    // With one port on both sides there is one link, and behind a proxy no tunnel.
    let tunnel = link.tunnel.as_mut().expect("a tunnel");
    link.url = tunnel.url.clone();
    tunnel.port = tunnel.local_port;
    let shown = Link(&link).to_string();
    assert!(shown.contains("-L 127.0.0.1:8725:127.0.0.1:8725 "));
    assert_eq!(shown.matches("#token").count(), 1, "{shown}");
    link.tunnel = None;
    let shown = Link(&link).to_string();
    assert!(!shown.contains("ssh") && shown.contains("#token"));
}

#[test]
fn the_status_says_how_the_mode_stands() {
    let status = ShadowStatus {
        source: Some("192.0.2.25".parse().expect("an address")),
        sample: ShadowSample::There {
            ends_at_unix_ms: Some(AT + 90 * DAY_MS),
            found: Box::new(found()),
        },
        problems: vec!["no copy came\u{1b}".to_owned()],
        ended: vec![
            ShadowEnded {
                ended_at_unix_ms: AT - DAY_MS,
                found: Some(ShadowFound {
                    is_lost: true,
                    ..found()
                }),
            },
            ShadowEnded {
                ended_at_unix_ms: AT - 2 * DAY_MS,
                found: None,
            },
        ],
    };
    let shown = Status(&status).to_string();
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(lines[0], "Shadow mode is on, for the copies of 192.0.2.25");
    assert!(lines[1].starts_with("problem: no copy came"));
    assert!(!shown.contains('\u{1b}'));
    assert!(lines.iter().all(|line| line.trim_end() == *line));
    let destroyed = format!(
        "there is a sample, destroyed on {} with its labels",
        Utc(AT + 90 * DAY_MS)
    );
    assert_eq!(lines[2], destroyed);
    assert_eq!(lines[4], "    in the sample  4, of which 2 labeled");
    // The weeks together, and what this build does not know at the end.
    let counted: Vec<Vec<&str>> = lines[5..8]
        .iter()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(counted[0], ["4", Counted::Message.name()]);
    assert_eq!(counted[1], ["8", Counted::Verdict.name(), "junk"]);
    assert_eq!(counted[2][..2], ["1", "of-a-later-build"]);
    assert!(lines[8].contains("admin shadow report"));
    assert!(lines[10].contains("nothing is known"));
    assert!(lines[12].contains("cannot read its report"));
    assert!(question(&status).contains("with 2 labels"));
}

#[test]
fn a_sample_that_is_empty_or_unreadable_says_so() {
    let empty = ShadowFound {
        first_at_unix_ms: None,
        last_at_unix_ms: None,
        labeled: 0,
        counts: Vec::new(),
        sample: Vec::new(),
        ..found()
    };
    for (sample, expected) in [
        (
            ShadowSample::There {
                ends_at_unix_ms: None,
                found: Box::new(empty),
            },
            "there is a sample, and it is empty",
        ),
        (ShadowSample::Unreadable, "admin shadow end --lost"),
        (ShadowSample::None, "there is no sample"),
    ] {
        let status = ShadowStatus {
            source: None,
            sample,
            problems: Vec::new(),
            ended: Vec::new(),
        };
        let shown = Status(&status).to_string();
        assert!(shown.starts_with("Shadow mode is off\n"), "{shown}");
        assert!(shown.contains(expected), "{shown}");
    }
}

/// Emptying it is always allowed, and so is any other setting.
#[test]
fn the_source_is_a_trusted_relay() {
    let relays = TrustedRelays::parse("192.0.2.25, 2001:db8::7").expect("a list");
    let is_refused = |key, value| shadow_source_refusal(key, value, &relays).is_some();
    for (value, expected) in [
        ("192.0.2.25", false),
        ("2001:DB8::7", false),
        ("", false),
        ("192.0.2.26", true),
    ] {
        assert_eq!(is_refused(ShadowSettings::KEY, value), expected, "{value}");
    }
    assert!(!is_refused("smtp.inbound.trusted_relays", "192.0.2.26"));
}

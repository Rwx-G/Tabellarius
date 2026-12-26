//! What the commands print of the Shadow mode, and which source is refused.

use tabellarius_admin::ShadowEnded;
use tabellarius_spam::shadow::{Count, SampleCount};
use tabellarius_types::peer::TrustedRelays;

use super::*;
use crate::settings::{ShadowSettings, shadow_source_refusal};

const DAY: i64 = 24 * 60 * 60 * 1000;
const AT: i64 = 1_796_515_200_000;

fn found() -> ShadowFound {
    let count = |week, what: &str, name: &str, count| Count {
        week_unix_ms: week,
        what: what.to_owned(),
        name: name.to_owned(),
        count,
    };
    ShadowFound {
        first_at_unix_ms: Some(AT),
        last_at_unix_ms: Some(AT + DAY),
        is_lost: false,
        labeled: 2,
        counts: vec![
            count(AT, "of-a-later-build", "x\u{1b}[31m", 1),
            count(AT, Counted::Verdict.name(), "junk", 3),
            count(AT, Counted::Message.name(), "", 4),
            count(AT + 7 * DAY, Counted::Verdict.name(), "junk", 5),
        ],
        sample: vec![SampleCount {
            week_unix_ms: AT,
            is_caught: true,
            is_inboxed: false,
            label: None,
            count: 4,
        }],
    }
}

#[test]
fn the_status_says_how_the_mode_stands() {
    let status = ShadowStatus {
        source: Some("192.0.2.25".parse().expect("an address")),
        sample: ShadowSample::There {
            ends_at_unix_ms: Some(AT + 90 * DAY),
            found: found(),
        },
        problems: vec!["no copy came\u{1b}".to_owned()],
        ended: vec![
            ShadowEnded {
                ended_at_unix_ms: AT - DAY,
                found: Some(ShadowFound {
                    is_lost: true,
                    ..found()
                }),
            },
            ShadowEnded {
                ended_at_unix_ms: AT - 2 * DAY,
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
        Utc(AT + 90 * DAY)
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
    assert!(lines[9].contains("nothing is known"));
    assert!(lines[11].contains("cannot read its report"));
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
                found: empty,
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

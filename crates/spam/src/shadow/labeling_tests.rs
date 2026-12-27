//! The order of the labeling, in a real store, and what is kept of it.

use std::collections::BTreeSet;

use tabellarius_store::{DatabaseName, Store};
use tabellarius_types::clock::WEEK_MS;
use tabellarius_types::limits::{
    SHADOW_QUEUE_REST_PART, SHADOW_SAMPLE_PER_PAGE, SHADOW_WEEK_SETTLES,
};

use super::keep::{Drawn, Room, write};
use super::labeling::differences_marked;
use super::report::tell_marked;
use super::tests::{label, shadowed};
use super::*;
use crate::SpamFamily;
use crate::test_support::AT;
use crate::test_support::draws::Rng;

/// When every week of these tests is over.
const LATER: i64 = AT + 10 * WEEK_MS;

fn relabel(id: i64, before: Option<Label>, label: Option<Label>) -> Relabel {
    Relabel { id, before, label }
}

/// The first label of `id`.
fn first(id: i64, label: Label) -> Relabel {
    relabel(id, None, Some(label))
}

/// Has the messages come: when, their number in the draw, and their kind. Their
/// ids are from 1 on, in this order.
async fn come(store: &Store, messages: Vec<(i64, i64, Kind)>) {
    let written = store.write_shadow::<SpamFamily, _>(move |tx| {
        for (number, (at, draw, kind)) in messages.into_iter().enumerate() {
            let last = tx.query_optional(
                "SELECT id FROM spam_shadow_messages ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            let drawn = Drawn {
                id: last.unwrap_or(0) + 1,
                draw,
                is_caught: kind != Kind::Inbox,
                is_inboxed: kind != Kind::Caught,
                is_known: false,
                size: 1,
                blob: number.to_string(),
                details: Vec::new(),
            };
            let placed = write(tx, at, &Default::default(), Ok(drawn), Room::SAMPLE)?;
            assert!(placed.released.is_empty());
        }
        Ok(())
    });
    written.await.expect("written");
}

/// Labels the messages one by one, as the view does, until none is proposed.
async fn queue(store: &Store) -> Vec<i64> {
    let mut proposed = Vec::new();
    let mut last = None;
    while let Some(id) = next_to_label(store, last).await.expect("read") {
        assert!(label(store, id, Some(Label::Wanted)).await.expect("wrote"));
        proposed.push(id);
        last = Some(id);
    }
    proposed
}

/// Whoever stops anywhere has seen of each kind what chance has of it, so that
/// neither the place of a message nor the time says which it is.
#[tokio::test]
async fn the_queue_mixes_the_kinds_evenly() {
    let site = shadowed("queue").await;
    let mut draws = Rng(4);
    let messages: Vec<_> = (0..1_000)
        .map(|number| {
            let kind = if number % 4 == 0 {
                Kind::Caught
            } else {
                Kind::Inbox
            };
            (AT, (draws.next() >> 1).cast_signed(), kind)
        })
        .collect();
    let caught: BTreeSet<i64> = (0..1_000)
        .filter(|number| number % 4 == 0)
        .map(|n| n + 1)
        .collect();
    let expected: BTreeSet<i64> = (1..)
        .zip(&messages)
        .filter(|(_, (_, draw, kind))| {
            *kind == Kind::Caught || *draw < i64::MAX / SHADOW_QUEUE_REST_PART
        })
        .map(|(id, _)| id)
        .collect();
    come(site.store(), messages).await;
    let proposed = queue(site.store()).await;
    assert_eq!(proposed.iter().copied().collect::<BTreeSet<_>>(), expected);
    assert_eq!(proposed.len(), expected.len(), "one was proposed twice");
    assert!(expected.len() > caught.len() + 50);

    let part = caught.len() as f64 / proposed.len() as f64;
    for cut in (20..=proposed.len()).step_by(20) {
        let seen = proposed[..cut]
            .iter()
            .filter(|id| caught.contains(id))
            .count();
        let chance = (cut as f64 * part * (1.0 - part)).sqrt();
        let expected = cut as f64 * part;
        assert!(
            (seen as f64 - expected).abs() <= 4.0 * chance,
            "{seen} of {cut}, not {expected}"
        );
    }
}

/// A sample that is full holds of either kind the numbers below a limit of its
/// own: the end of the queue is as mixed as its beginning.
#[tokio::test]
async fn the_queue_of_a_full_sample_is_mixed_to_its_end() {
    let site = shadowed("full-queue").await;
    let store = site.store();
    let room = Room {
        messages: 1_000,
        bytes: i64::MAX,
        caught_messages: 300,
    };
    // Few are caught, and all of them stay.
    let messages = (0..12_000).map(|number| (AT, number % 60 == 0, 1));
    super::tests::offer(store, messages.collect(), room).await;
    let read = store.read(DatabaseName::Shadow, |connection| {
        let mut select =
            connection.prepare("SELECT id FROM spam_shadow_messages WHERE is_caught")?;
        let rows = select.query_map([], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<BTreeSet<_>, _>>()
    });
    let caught = read.await.expect("read");
    assert_eq!(caught.len(), 200);
    let is_caught = queue(store)
        .await
        .into_iter()
        .map(|id| caught.contains(&id));
    let is_caught: Vec<bool> = is_caught.collect();
    assert_eq!(
        is_caught.iter().filter(|is_caught| **is_caught).count(),
        200
    );
    let part = 200.0 / is_caught.len() as f64;
    let quarter = is_caught.len() / 4;
    assert!(quarter > 60);
    for some in is_caught.chunks_exact(quarter) {
        let of_them = some.iter().filter(|is_caught| **is_caught).count() as f64;
        let chance = (quarter as f64 * part * (1.0 - part)).sqrt();
        let expected = quarter as f64 * part;
        assert!(
            (of_them - expected).abs() <= 4.0 * chance,
            "{of_them}, not {expected}"
        );
    }
}

#[tokio::test]
async fn a_message_that_was_skipped_comes_again_at_the_end() {
    let site = shadowed("skipped").await;
    let store = site.store();
    let part = SHADOW_QUEUE_REST_PART;
    come(
        store,
        vec![
            (AT, 40, Kind::Caught),
            (AT, 3, Kind::Inbox),
            (AT, i64::MAX / part, Kind::Inbox),
            (AT, 35, Kind::Both),
        ],
    )
    .await;
    let next = async |after| next_to_label(store, after).await.expect("read");
    assert_eq!(next(None).await, Some(2));
    assert_eq!(next(Some(2)).await, Some(4));
    assert_eq!(next(Some(4)).await, Some(1));
    assert_eq!(next(Some(1)).await, Some(2), "nobody labeled it");
    assert_eq!(next(Some(99)).await, Some(2), "one that left the sample");
    label(store, 2, Some(Label::Spam)).await.expect("wrote");
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(next(Some(4)).await, Some(4), "the only one");
    label(store, 4, Some(Label::Wanted)).await.expect("wrote");
    assert_eq!(next(Some(4)).await, None);
}

#[tokio::test]
async fn the_list_of_a_week_has_what_would_have_reached_the_inbox() {
    let site = shadowed("week").await;
    let store = site.store();
    let week = week_of(AT);
    let past_the_queue = i64::MAX / SHADOW_QUEUE_REST_PART;
    let mut messages = vec![
        (week, past_the_queue, Kind::Inbox),
        (week + WEEK_MS - 1, 5, Kind::Both),
        (week, 1, Kind::Caught),
        (week + WEEK_MS, 2, Kind::Inbox),
        (week - 1, 3, Kind::Inbox),
    ];
    come(store, messages.clone()).await;
    let left = async || left_of_week(store, week, LATER).await.expect("read");
    let waits = |waits| LeftOfWeek {
        waits: Some(waits),
        messages: Vec::new(),
    };
    // A list of those of the Inbox would tell what the two others are.
    for id in [2, 3] {
        assert_eq!(left().await, waits(Waits::Queue));
        label(store, id, Some(Label::Wanted)).await.expect("wrote");
    }
    assert_eq!(left().await.messages, [1]);
    let under_way = left_of_week(store, week, week + WEEK_MS).await;
    assert_eq!(under_way.expect("read"), waits(Waits::UnderWay));

    messages = (1..=SHADOW_SAMPLE_PER_PAGE as i64 + 5)
        .map(|draw| (week, past_the_queue + 1_000 - draw, Kind::Inbox))
        .collect();
    come(store, messages).await;
    let page = left().await.messages;
    assert_eq!(page.len(), SHADOW_SAMPLE_PER_PAGE);
    assert_eq!(page[0], 1);
    assert!(!page.contains(&6), "the lowest numbers come first");
    label(store, 3, None).await.expect("wrote");
    assert_eq!(
        left().await,
        waits(Waits::Queue),
        "its label was taken back"
    );
}

async fn the_week(store: &Store) -> WeekLabels {
    let report = report(store).await.expect("read");
    let [week] = &report.weeks[..] else {
        panic!("one week");
    };
    week.clone()
}

/// The decision is not shown before a label, and a label that changes after it
/// is counted, whatever is said of it later.
#[tokio::test]
async fn how_a_message_was_labeled_is_kept() {
    let site = shadowed("how").await;
    let store = site.store();
    let kinds = [Kind::Inbox, Kind::Inbox, Kind::Caught, Kind::Both];
    let messages = (1..).zip(kinds).map(|(draw, kind)| (AT, draw, kind));
    come(store, messages.collect()).await;
    assert!(opened(store, 1).await.expect("wrote"));
    assert!(!opened(store, 9).await.expect("wrote"));
    assert_eq!(the_week(store).await.undecided, 1);
    assert_eq!(told(store, vec![1, 9]).await.expect("wrote"), [1, 9]);

    let labels = [(1, Label::Wanted), (2, Label::Spam), (9, Label::Spam)];
    let labels = labels.map(|(id, label)| first(id, label)).to_vec();
    let not = label_all(store, labels).await.expect("wrote");
    assert_eq!((not.gone, not.changed), (vec![9], Vec::new()));
    let expected = Progress {
        labeled: 2,
        spam: 1,
    };
    assert_eq!(progress(store).await.expect("read"), expected);
    let whole = report(store).await.expect("read");
    assert_eq!(whole.progress(), expected);
    let found = the_week(store).await;
    assert_eq!((found.from_list, found.undecided, found.missed), (1, 0, 1));
    // The same label again, once it was opened: it is still from the list.
    assert!(opened(store, 2).await.expect("wrote"));
    label(store, 2, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(the_week(store).await.from_list, 1);

    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 0, "nothing was shown");
    assert_eq!(told(store, vec![1, 2, 3]).await.expect("wrote"), [3]);
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 0, "it is the same");
    label(store, 1, Some(Label::Wanted)).await.expect("wrote");
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 1);
}

/// A label above the numbers that stay is of no even draw, and each kind has a
/// limit of its own.
#[tokio::test]
async fn the_report_of_a_full_sample_counts_the_even_draw_alone() {
    let site = shadowed("full-report").await;
    let store = site.store();
    let messages = (0..40).map(|draw| (AT, draw, Kind::Inbox));
    come(store, messages.collect()).await;
    let labels = (1..=40).map(|id| first(id, Label::Wanted));
    label_all(store, labels.collect()).await.expect("wrote");
    let written = store.write_shadow::<SpamFamily, _>(|tx| {
        let name = Kind::Inbox.name().to_owned();
        let counts = [((Counted::Drawn, name), 520)].into();
        write(tx, AT, &counts, Err(NotKept::Full), Room::SAMPLE)?;
        let limits = "UPDATE spam_shadow_state SET rest_limit = 20, caught_limit = 10";
        Ok(tx.execute(limits, ())?)
    });
    written.await.expect("written");
    let expected = super::bound::most_spam(520, &[false; 20]);
    assert_eq!(the_week(store).await.missed_at_most, expected);
}

/// All that may be asked of a sample, but for the messages one by one.
async fn all_that_is_told(store: &Store, now: i64) -> String {
    let told = tell(store, now).await.expect("read");
    let stands = report(store).await.expect("read").without_outcomes();
    let weeks = weeks_left(store, now).await.expect("read");
    let mut lists = Vec::new();
    for week in &weeks {
        let list = left_of_week(store, week.week_unix_ms, now).await;
        lists.push(list.expect("read"));
    }
    let different = differences(store, None, now).await.expect("read");
    let next = next_to_label(store, None).await.expect("read");
    let progress = progress(store).await.expect("read");
    let proofs = (told.proof(), stands.proof());
    format!(
        "{told:?} {stands:?} {weeks:?} {lists:?} {different:?} {next:?} {progress:?} {proofs:?}"
    )
}

/// Two samples that differ by what was decided of one message in the reach of the
/// queue are told of in the same words until it has a label, opened or not, in a
/// week that is over or not.
#[tokio::test]
async fn what_is_told_says_nothing_of_a_message_without_a_label() {
    let mut told_of = Vec::new();
    for kind in [Kind::Inbox, Kind::Both, Kind::Caught] {
        let site = shadowed(kind.name()).await;
        let store = site.store();
        let past_the_queue = i64::MAX / SHADOW_QUEUE_REST_PART;
        let kinds = [Kind::Inbox, Kind::Caught, Kind::Both, kind, Kind::Inbox];
        let draws = [1, 2, 3, 4, past_the_queue];
        let messages = draws.into_iter().zip(kinds);
        come(
            store,
            messages.map(|(draw, kind)| (AT, draw, kind)).collect(),
        )
        .await;
        come(store, vec![(AT + WEEK_MS, 9, Kind::Inbox)]).await;
        // As `keep` counts them.
        let written = store.write_shadow::<SpamFamily, _>(move |tx| {
            for (what, name) in [
                (Counted::Message, ""),
                (Counted::Drawn, kind.name()),
                (Counted::NotDrawn, kind.name()),
                (
                    Counted::Verdict,
                    if kind == Kind::Inbox {
                        "inbox"
                    } else {
                        "refused"
                    },
                ),
                (
                    Counted::KnownCorrespondent,
                    if kind == Kind::Inbox { "inbox" } else { "junk" },
                ),
            ] {
                let row = (week_of(AT), what.name(), name);
                tx.execute(
                    "INSERT INTO spam_shadow_counts (week, what, name, count)
                     VALUES (?1, ?2, ?3, 1)
                     ON CONFLICT (week, what, name) DO UPDATE SET count = count + 1",
                    row,
                )?;
            }
            if kind != Kind::Inbox {
                for what in [Counted::RefusalWithheld, Counted::AnswerWithheld] {
                    let sql = "INSERT INTO spam_shadow_counts (week, what, name, count)
                               VALUES (?1, ?2, 'why', 1)";
                    tx.execute(sql, (week_of(AT), what.name()))?;
                }
            }
            Ok(())
        });
        written.await.expect("written");
        let labels = [
            first(1, Label::Spam),
            first(2, Label::Wanted),
            first(3, Label::Wanted),
            first(6, Label::Wanted),
        ];
        label_all(store, labels.to_vec()).await.expect("wrote");

        let mut answers = Vec::new();
        for now in [AT, LATER] {
            answers.push(all_that_is_told(store, now).await);
        }
        opened(store, 4).await.expect("wrote");
        for now in [AT, LATER] {
            answers.push(all_that_is_told(store, now).await);
        }
        let told = tell(store, LATER).await.expect("read");
        let withheld = WithheldWeek {
            week_unix_ms: week_of(AT),
            waits: Waits::Queue,
        };
        assert_eq!(told.withheld, [withheld]);
        assert_eq!(told.weeks.len(), 1);
        assert_eq!(told.count(Counted::Message), 1);
        told_of.push(answers);

        label(store, 4, Some(Label::Spam)).await.expect("wrote");
        let told = tell(store, LATER).await.expect("read");
        assert_eq!((told.weeks.len(), told.withheld.len()), (2, 0));
        assert!(told.count(Counted::RefusalWithheld) == u64::from(kind != Kind::Inbox));
        let stands = report(store).await.expect("read").without_outcomes();
        assert!(stands.weeks.is_empty() && stands.withheld.is_empty());
        assert_eq!(stands.count(Counted::RefusalWithheld), 0);
        assert_eq!(stands.count(Counted::Verdict), 1);
    }
    assert!(
        told_of.windows(2).all(|two| two[0] == two[1]),
        "{told_of:#?}"
    );
}

/// A week is told of when no verdict can come for it any more, and one that comes
/// all the same has it wait again.
#[tokio::test]
async fn a_week_is_told_of_once_it_is_over() {
    let site = shadowed("over").await;
    let store = site.store();
    let week = week_of(AT);
    let settles = i64::try_from(SHADOW_WEEK_SETTLES.as_millis()).expect("an hour");
    let past_the_queue = i64::MAX / SHADOW_QUEUE_REST_PART;
    let last = week + WEEK_MS - 1;
    let messages = vec![
        (last, 1, Kind::Caught),
        (last, past_the_queue, Kind::Inbox),
        (last, past_the_queue + 1, Kind::Inbox),
    ];
    come(store, messages).await;
    label(store, 1, Some(Label::Wanted)).await.expect("wrote");
    let over = last + 1 + settles;
    let withheld = async |now| tell(store, now).await.expect("read").withheld;
    let waits = |waits| {
        [WithheldWeek {
            week_unix_ms: week,
            waits,
        }]
    };
    assert_eq!(withheld(over - 1).await, waits(Waits::UnderWay));
    let compared = async |now| {
        let found = differences(store, None, now).await.expect("read");
        assert!(found.messages.is_empty());
        found.labeled
    };
    assert_eq!(compared(over - 1).await, 0);
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    label(store, 1, Some(Label::Wanted)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 0, "nothing was told");
    assert!(withheld(over).await.is_empty());

    // A label that is given after it was told changes after it too.
    label(store, 2, Some(Label::Wanted)).await.expect("wrote");
    come(store, vec![(last, 7, Kind::Inbox)]).await;
    assert_eq!(withheld(over).await, waits(Waits::Queue));
    assert_eq!(compared(over).await, 0);
    label(store, 2, Some(Label::Spam)).await.expect("wrote");
    label(store, 4, Some(Label::Wanted)).await.expect("wrote");
    label(store, 4, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 1);
    assert!(withheld(over).await.is_empty());
    label(store, 4, Some(Label::Wanted)).await.expect("wrote");
    assert_eq!(the_week(store).await.revised, 2);
}

/// A message that comes after the marks of its week and before they are read: a
/// label it gets would change later without being counted.
#[tokio::test]
async fn nothing_is_told_of_a_week_with_a_message_that_has_no_mark() {
    let site = shadowed("unmarked").await;
    let store = site.store();
    come(store, vec![(AT, 1, Kind::Inbox)]).await;
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    let over_before = week_of(AT) + WEEK_MS;
    let told = async || {
        let told = tell_marked(store, over_before).await.expect("read");
        let different = differences_marked(store, None, over_before).await;
        (told.withheld, different.expect("read").labeled)
    };
    let waits = WithheldWeek {
        week_unix_ms: week_of(AT),
        waits: Waits::UnderWay,
    };
    assert_eq!(told().await, (vec![waits], 0));
    super::told::mark(store, over_before).await.expect("wrote");
    assert_eq!(told().await, (Vec::new(), 1));
    come(store, vec![(AT, 2, Kind::Inbox)]).await;
    label(store, 2, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(told().await, (vec![waits], 0));
}

/// The numbers of a week tell the decision of each message it has, so a label that
/// changes after them is counted. One of a week that is withheld is not.
#[tokio::test]
async fn a_label_that_changes_after_the_report_is_counted() {
    let site = shadowed("told").await;
    let store = site.store();
    let week = week_of(AT);
    let at = [week, week + WEEK_MS - 1, week + WEEK_MS, week + WEEK_MS];
    let messages = (1..).zip(at).map(|(draw, at)| (at, draw, Kind::Inbox));
    come(store, messages.collect()).await;
    let labels = [1, 2, 3].map(|id| first(id, Label::Spam));
    label_all(store, labels.to_vec()).await.expect("wrote");
    assert_eq!(tell(store, LATER).await.expect("read").withheld.len(), 1);
    let labels = [1, 2, 3].map(|id| relabel(id, Some(Label::Spam), Some(Label::Wanted)));
    label_all(store, labels.to_vec()).await.expect("wrote");
    // Taken back and given again, it is still known what was changed.
    label(store, 1, None).await.expect("wrote");
    label(store, 1, Some(Label::Wanted)).await.expect("wrote");
    let weeks = report(store).await.expect("read").weeks;
    assert_eq!([weeks[0].revised, weeks[1].revised], [2, 0]);
}

/// Two windows: the second one does not know what the first one did.
#[tokio::test]
async fn a_label_somebody_else_gave_is_not_replaced() {
    let site = shadowed("windows").await;
    let store = site.store();
    let messages = (1..=3).map(|draw| (AT, draw, Kind::Inbox));
    come(store, messages.collect()).await;
    label(store, 1, Some(Label::Spam)).await.expect("wrote");
    label(store, 2, Some(Label::Wanted)).await.expect("wrote");
    let gesture = [1, 2, 3].map(|id| first(id, Label::Wanted));
    let not = label_all(store, gesture.to_vec()).await.expect("wrote");
    let changed = vec![(1, Some(Label::Spam))];
    assert_eq!((not.gone, not.changed), (Vec::new(), changed));
    assert_eq!(progress(store).await.expect("read").labeled, 3);
    // To take back what one gave does not take what the other one did.
    let undo = vec![relabel(1, Some(Label::Wanted), None)];
    let not = label_all(store, undo).await.expect("wrote");
    assert_eq!(not.changed, [(1, Some(Label::Spam))]);
    label(store, 1, None).await.expect("wrote");
    let late = vec![relabel(1, Some(Label::Spam), Some(Label::Wanted))];
    let not = label_all(store, late).await.expect("wrote");
    assert_eq!(not.changed, [(1, None)]);
}

#[tokio::test]
async fn the_weeks_left_say_how_many_messages_have_no_label() {
    let site = shadowed("weeks-left").await;
    let store = site.store();
    let week = week_of(AT);
    let past_the_queue = i64::MAX / SHADOW_QUEUE_REST_PART;
    let messages = vec![
        (week + WEEK_MS, 1, Kind::Inbox),
        // Past the queue if it were not caught.
        (week, past_the_queue, Kind::Caught),
        (week, past_the_queue, Kind::Inbox),
        (week - 1, past_the_queue, Kind::Inbox),
        (week + 2 * WEEK_MS, 1, Kind::Inbox),
    ];
    come(store, messages).await;
    label(store, 5, Some(Label::Wanted)).await.expect("wrote");
    let left = |week_unix_ms, messages, waits| WeekLeft {
        week_unix_ms,
        messages,
        waits,
    };
    let now = week + 2 * WEEK_MS - 1;
    let expected = [
        left(week - WEEK_MS, 1, None),
        left(week, 2, Some(Waits::Queue)),
        left(week + WEEK_MS, 1, Some(Waits::UnderWay)),
    ];
    assert_eq!(weeks_left(store, now).await.expect("read"), expected);
}

#[tokio::test]
async fn the_differences_are_where_somebody_would_be_wrong() {
    let site = shadowed("differences").await;
    let store = site.store();
    let kinds = [Kind::Inbox, Kind::Both, Kind::Caught];
    let six = kinds.iter().flat_map(|kind| [*kind; 2]);
    // Two came at each moment.
    let messages = (1..)
        .zip(six)
        .map(|(draw, kind)| (AT - draw / 2, draw, kind));
    come(store, messages.collect()).await;
    let after = async |id| {
        let found = differences(store, id, LATER).await.expect("read");
        assert!(found.labeled == 6 || found.messages.is_empty());
        found.messages
    };
    assert!(after(None).await.is_empty());
    let label_of = |id: i64| {
        if id % 2 == 0 {
            Label::Wanted
        } else {
            Label::Spam
        }
    };
    let labels = (1..=6).map(|id| first(id, label_of(id)));
    label_all(store, labels.collect()).await.expect("wrote");
    // One that some get and others do not is wrong for somebody either way.
    let all = [6, 4, 3, 1];
    for place in 0..all.len() {
        assert_eq!(after(Some(all[place])).await, all[place + 1..]);
    }
    // One of a moment is not skipped for the other one of it.
    label(store, 3, Some(Label::Wanted)).await.expect("wrote");
    label(store, 2, Some(Label::Spam)).await.expect("wrote");
    assert_eq!(after(None).await, [6, 4, 2, 3, 1]);
    assert_eq!(after(Some(2)).await, [3, 1]);
    assert_eq!(
        the_week(store).await.revised,
        2,
        "what is not there tells as much"
    );
}

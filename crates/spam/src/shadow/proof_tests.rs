//! What the labels of a week show of it.

use super::*;

const WEEK: i64 = 1_796_601_600_000;
const NO_LIMIT: [i64; 2] = [i64::MAX; 2];

fn row(draw: i64, kind: Kind, label: Option<Label>) -> Row {
    Row {
        draw,
        kind,
        is_known: false,
        label,
        is_opened: false,
        is_from_list: false,
        is_revised: false,
    }
}

fn count(week_unix_ms: i64, what: Counted, name: &str, count: u64) -> Count {
    Count {
        week_unix_ms,
        what: what.name().to_owned(),
        name: name.to_owned(),
        count,
    }
}

/// `all` messages for the Inbox, the first `wanted` of the draw labeled so.
fn inbox(all: i64, wanted: i64) -> Vec<Row> {
    let label = |draw| (draw < wanted).then_some(Label::Wanted);
    let rows = (0..all).map(|draw| row(draw, Kind::Inbox, label(draw)));
    rows.collect()
}

fn shown(rows: &[Row]) -> WeekLabels {
    week_labels(WEEK, rows, &[], NO_LIMIT)
}

/// The numbers the spec gives as an example.
#[test]
fn a_week_that_is_labeled_in_part_has_a_bound_and_what_it_takes() {
    let part = shown(&inbox(520, 52));
    assert_eq!((part.inbox, part.inbox_labeled), (520, 52));
    assert_eq!((part.missed, part.missed_at_most), (0, 28));
    assert_eq!(part.to_label, Some(370));
    let enough = shown(&inbox(520, 52 + 370));
    assert_eq!((enough.missed_at_most, enough.to_label), (1, Some(0)));
    let one_less = shown(&inbox(520, 52 + 369));
    assert_eq!((one_less.missed_at_most, one_less.to_label), (2, Some(1)));

    let mut all = inbox(520, 520);
    all[7].label = Some(Label::Spam);
    let all = shown(&all);
    assert_eq!((all.missed, all.missed_at_most), (1, 1));
    assert_eq!(all.to_label, Some(0));
}

/// Who opens a message and goes on without a label may have seen spam.
#[test]
fn a_message_that_was_opened_and_not_labeled_counts_as_missed() {
    let mut rows = inbox(30, 30);
    rows[3].label = None;
    rows[3].is_opened = true;
    let one = shown(&rows);
    assert_eq!((one.missed, one.undecided, one.missed_at_most), (0, 1, 1));
    rows[4] = rows[3].clone();
    let two = shown(&rows);
    // They count as spam until they have a label, which is what is still to do.
    assert_eq!((two.missed_at_most, two.to_label), (2, Some(2)));
    rows[3].label = Some(Label::Wanted);
    rows[4].label = Some(Label::Spam);
    let both = shown(&rows);
    assert_eq!((both.missed_at_most, both.to_label), (1, Some(0)));
}

/// The labels given out of order are not of the draw: a hundred short messages
/// that were chosen say nothing of the others.
#[test]
fn labels_out_of_the_order_of_the_draw_do_not_make_the_bound() {
    let mut rows = inbox(520, 0);
    for row in &mut rows[1..=100] {
        row.label = Some(Label::Wanted);
    }
    let chosen = shown(&rows);
    assert_eq!(chosen.inbox_labeled, 100);
    assert_eq!(chosen.missed_at_most, 420, "all the others");
    rows[0].label = Some(Label::Wanted);
    assert_eq!(
        shown(&rows).missed_at_most,
        shown(&inbox(520, 101)).missed_at_most
    );
}

/// The draw left some out: they are counted, and a label above those that left
/// is not of the draw.
#[test]
fn what_left_the_sample_is_in_the_bound() {
    let mut rows = inbox(40, 40);
    let counts = [count(WEEK, Counted::Drawn, Kind::Inbox.name(), 520)];
    let whole = week_labels(WEEK, &rows, &counts, [40, i64::MAX]);
    assert_eq!((whole.inbox, whole.inbox_in_sample), (520, 40));
    let of_the_draw = whole.missed_at_most;
    assert_eq!(of_the_draw, most_spam(520, &[false; 40]));
    assert_eq!(whole.to_label, None, "the sample has too few");
    rows.extend((100..150).map(|draw| row(draw, Kind::Inbox, Some(Label::Wanted))));
    let more = week_labels(WEEK, &rows, &counts, [40, i64::MAX]);
    assert_eq!(more.missed_at_most, of_the_draw.min(520 - 90));
}

/// A message that somebody gets in the Inbox and somebody else in Junk is drawn
/// with those that are caught, all of which are proposed first.
#[test]
fn the_two_kinds_are_not_one_draw() {
    let mut rows = inbox(200, 50);
    rows.extend((0..5).map(|draw| row(draw, Kind::Both, Some(Label::Wanted))));
    let week = shown(&rows);
    let inbox_alone = most_spam(200, &[false; 50]);
    assert_eq!((week.inbox, week.caught), (205, 5));
    assert_eq!(week.missed_at_most, inbox_alone);
    assert_eq!(week.false_positives, 5);

    rows[204].label = Some(Label::Spam);
    let week = shown(&rows);
    assert_eq!(week.missed_at_most, inbox_alone + 1);
    // One is spam already, so there may be no other.
    let all = 200;
    let mut looks = Looks::new(all, 1);
    let takes = (1..=all).find(|_| {
        looks.look(false);
        looks.are_too_many()
    });
    assert_eq!(week.to_label, takes.map(|takes| takes - 50));

    rows[204].label = None;
    let both_in_part = shown(&rows);
    assert_eq!(
        both_in_part.missed_at_most,
        inbox_alone + 1,
        "it may be spam"
    );
}

/// A copy that nobody can label may be missed spam, unless it was caught.
#[test]
fn copies_that_the_draw_never_had_count_in_their_week() {
    let of_kind = |kind: Kind, copies| {
        let counts = [
            count(WEEK, Counted::Message, "", 300 + copies),
            count(WEEK, Counted::Drawn, Kind::Inbox.name(), 300),
            count(WEEK, Counted::NotDrawn, kind.name(), copies),
        ];
        week_labels(WEEK, &inbox(300, 300), &counts, NO_LIMIT)
    };
    let one = of_kind(Kind::Inbox, 1);
    assert_eq!((one.inbox, one.inbox_labeled, one.not_drawn), (301, 300, 1));
    assert_eq!((one.missed_at_most, one.to_label), (1, Some(0)));
    let more = of_kind(Kind::Both, 1_000);
    assert_eq!((more.inbox, more.caught), (1_300, 1_000));
    assert_eq!((more.missed_at_most, more.to_label), (1_000, None));
    let caught = of_kind(Kind::Caught, 1_000);
    assert_eq!((caught.inbox, caught.missed_at_most), (300, 0));
    assert_eq!((caught.caught, caught.caught_labeled), (1_000, 0));

    let labels = (SHADOW_PROOF_LABELS - SHADOW_PROOF_SPAM, SHADOW_PROOF_SPAM);
    let missed = report(vec![more], 3, labels);
    assert_eq!(stands(&missed, Condition::Missed), Shown::NotYet);
    let unlabeled = report(vec![caught], 3, labels);
    assert_eq!(stands(&unlabeled, Condition::CaughtLabeled), Shown::NotYet);
}

#[test]
fn how_the_labels_were_given_is_counted() {
    let mut rows = inbox(3, 3);
    rows[0].is_from_list = true;
    rows[1].is_revised = true;
    let mut known = row(9, Kind::Caught, Some(Label::Wanted));
    known.is_known = true;
    let spam = row(8, Kind::Caught, Some(Label::Spam));
    rows.extend([known, spam, row(7, Kind::Caught, None)]);
    let counts = [count(WEEK, Counted::Message, "", 8)];
    let week = week_labels(WEEK, &rows, &counts, NO_LIMIT);
    assert_eq!((week.from_list, week.revised), (1, 1));
    assert_eq!((week.caught, week.caught_labeled), (3, 2));
    assert_eq!((week.false_positives, week.known_false_positives), (1, 1));
    assert_eq!((week.missed, week.not_drawn), (0, 2));
}

/// Reproducible draws.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }
}

/// Whoever does what the report says, until it says that it is shown. Two of the
/// messages are spam, so the claim is false.
#[test]
fn who_labels_until_it_is_shown_is_right_as_often() {
    const WEEKS: u32 = 400;
    let mut draws = Draws(99);
    let mut wrong = 0;
    for _ in 0..WEEKS {
        let (one, mut two) = (draws.below(200), draws.below(199));
        two += u64::from(two >= one);
        let mut rows = inbox(200, 0);
        let mut labeled = 0;
        while let Some(more) = shown(&rows).to_label {
            if more == 0 {
                wrong += 1;
                break;
            }
            for row in &mut rows[labeled..][..more as usize] {
                let is_spam = [one, two].contains(&row.draw.cast_unsigned());
                row.label = Some(if is_spam { Label::Spam } else { Label::Wanted });
            }
            labeled += more as usize;
        }
    }
    // Twenty are expected at most, and chance has some more.
    assert!(wrong <= WEEKS / 20 + 14, "{wrong} of {WEEKS}");
}

/// Weeks of any size, with any number of spam, labeled up to any number of the
/// draw, as the view has it done: the part of the rest is ten times shorter.
#[test]
fn the_missed_spam_is_above_the_bound_one_week_in_twenty_at_most() {
    const WEEKS: u32 = 10_000;
    let mut draws = Draws(416);
    let mut too_low = 0;
    let mut loose = 0;
    for _ in 0..WEEKS {
        let all = 20 + draws.below(400);
        let spam = draws.below(12);
        let both = draws.below(20);
        let up_to = i64::MAX / 20 * (1 + draws.below(19)).cast_signed();
        let mut truly_missed = 0;
        let rows: Vec<Row> = (0..all)
            .map(|number| {
                let kind = if number % all < both {
                    Kind::Both
                } else {
                    Kind::Inbox
                };
                let draw = (draws.next() >> 1).cast_signed();
                let is_spam = draws.below(all) < spam;
                truly_missed += u64::from(is_spam);
                let is_reached = match kind {
                    Kind::Inbox => draw < up_to / 10 * 3,
                    Kind::Both | Kind::Caught => draw < up_to,
                };
                let says = if is_spam { Label::Spam } else { Label::Wanted };
                row(draw, kind, is_reached.then_some(says))
            })
            .collect();
        let week = shown(&rows);
        assert!(week.missed <= truly_missed);
        too_low += u32::from(week.missed_at_most < truly_missed);
        loose += u32::from(week.missed_at_most > truly_missed);
    }
    assert!(too_low <= WEEKS / 20, "{too_low} of {WEEKS}");
    // It is a bound, and not one that says anything may be.
    assert!(too_low > 0 && loose > 0, "{too_low} {loose}");
}

fn report(weeks: Vec<WeekLabels>, known: u64, labels: (u64, u64)) -> Report {
    let alike = |label: Label, count| super::super::report::SampleCount {
        week_unix_ms: WEEK,
        is_caught: false,
        is_inboxed: true,
        label: Some(label.name().to_owned()),
        count,
    };
    Report {
        first_at_unix_ms: Some(WEEK),
        last_at_unix_ms: Some(WEEK + SHADOW_PROOF_DAYS * DAY_MS),
        is_lost: false,
        counts: vec![count(WEEK, Counted::KnownCorrespondent, "inbox", known)],
        sample: vec![alike(Label::Wanted, labels.0), alike(Label::Spam, labels.1)],
        weeks,
        withheld: Vec::new(),
    }
}

fn stands(report: &Report, condition: Condition) -> Shown {
    let conditions = report.proof().conditions;
    let found = conditions.into_iter().find(|(one, _)| *one == condition);
    found.expect("it is one of them").1
}

#[test]
fn each_condition_has_to_be_shown() {
    let good = shown(&inbox(300, 300));
    let labels = (SHADOW_PROOF_LABELS - SHADOW_PROOF_SPAM, SHADOW_PROOF_SPAM);
    let whole = report(vec![good.clone()], 3, labels);
    assert_eq!(whole.proof().shown, Shown::Shown);

    let fewer = |change: &dyn Fn(&mut Report)| {
        let mut other = whole.clone();
        change(&mut other);
        other
    };
    let short = fewer(&|report| report.last_at_unix_ms = Some(WEEK + DAY_MS));
    let few = fewer(&|report| report.sample[0].count -= 1);
    let no_spam = fewer(&|report| {
        report.sample[1].count -= 1;
        report.sample[0].count += 1;
    });
    let in_part = fewer(&|report| report.weeks.push(shown(&inbox(300, 30))));
    let not_all = fewer(&|report| report.weeks[0].caught += 1);
    let nobody_known = fewer(&|report| report.counts.clear());
    let withheld = |waits| super::super::report::WithheldWeek {
        week_unix_ms: WEEK,
        waits,
    };
    let is_withheld = fewer(&|report| report.withheld.push(withheld(Waits::Queue)));
    // There is always one, and nothing is claimed of it.
    let goes_on = fewer(&|report| report.withheld.push(withheld(Waits::UnderWay)));
    assert_eq!(goes_on.proof().shown, Shown::Shown);
    let begins = fewer(&|report| {
        report.weeks.clear();
        report.withheld.push(withheld(Waits::UnderWay));
    });
    for (report, condition) in [
        (short, Condition::Days),
        (few, Condition::Labels),
        (no_spam, Condition::Spam),
        (in_part, Condition::Missed),
        (not_all, Condition::CaughtLabeled),
        (nobody_known, Condition::KnownCorrespondents),
        (is_withheld.clone(), Condition::Missed),
        (is_withheld.clone(), Condition::CaughtLabeled),
        (is_withheld, Condition::KnownCorrespondents),
        (begins.clone(), Condition::Missed),
        (begins, Condition::CaughtLabeled),
    ] {
        assert_eq!(stands(&report, condition), Shown::NotYet, "{condition:?}");
        assert_eq!(report.proof().shown, Shown::NotYet, "{condition:?}");
    }
    let missed = fewer(&|report| report.weeks[0].missed = SHADOW_PROOF_MISSED_PER_WEEK + 1);
    let known = fewer(&|report| report.weeks[0].known_false_positives = 1);
    for (report, condition) in [
        (missed, Condition::Missed),
        (known, Condition::KnownCorrespondents),
    ] {
        assert_eq!(stands(&report, condition), Shown::NotMet, "{condition:?}");
        assert_eq!(report.proof().shown, Shown::NotMet, "{condition:?}");
    }
    let nothing = Report::default();
    let conditions = nothing.proof().conditions;
    assert!(conditions.iter().all(|(_, shown)| *shown == Shown::NotYet));
}

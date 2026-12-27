//! How often the filter is wrong, counted from what Users do with their mail, on a real
//! store.

#![forbid(unsafe_code)]

#[path = "support/learning.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use support::{AT, DAY, Judged, Rng, Site, account, id, one};
use tabellarius_spam::learning::{Counted, Forget};
use tabellarius_spam::metric::{Figures, Mistake, Mistakes, WeekFigures, figures, mistakes};
use tabellarius_spam::statistics::{Label, Source};
use tabellarius_spam::{AuthorProof, Decision, SpamFamily, SpamOp, Standing};
use tabellarius_store::{
    Batch, DatabaseName, FlagAction, FlagChange, Keyword, MailboxFamily, MailboxOp,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{
    SPAM_LEARNER_PAGE_MESSAGES, SPAM_LEFT_AFTER_DAYS, SPAM_METRIC_RETENTION, SPAM_MISTAKES_PER_OP,
    SPAM_MISTAKES_SHOWN_MAX, SPAM_MOVED_EXAMPLES_PER_DAY, SPAM_MOVED_SOON,
};
use tabellarius_types::week::Week;

const USER: fn() -> AccountId = || account(1);
const WEEK: i64 = tabellarius_types::clock::WEEK_MS;

/// Every week there may be.
fn ever() -> RangeInclusive<Week> {
    Week::of(0)..=Week::of(AT + 1_000 * WEEK)
}

async fn of(site: &Site, account: AccountId) -> Figures {
    figures(site.store(), account, ever()).await.expect("read")
}

/// All the weeks together.
async fn total(site: &Site) -> (u64, u64, Mistakes) {
    let figures = of(site, USER()).await;
    let mut total = (0, 0, Mistakes::default());
    for week in figures.weeks.values() {
        total.0 += week.inbox;
        total.1 += week.junk;
        total.2.missed_spam += week.mistakes.missed_spam;
        total.2.false_positives += week.mistakes.false_positives;
        total.2.known_false_positives += week.mistakes.known_false_positives;
    }
    total
}

fn wrong(missed_spam: u64, false_positives: u64, known_false_positives: u64) -> Mistakes {
    Mistakes {
        missed_spam,
        false_positives,
        known_false_positives,
    }
}

/// It is `at` now, by a clock that is right.
async fn to(site: &Site, at: i64) {
    site.elapse(at - site.now()).await;
}

fn known() -> Judged {
    Judged {
        standing: Standing::Known(AuthorProof::Undetermined),
        ..Judged::junk(7)
    }
}

/// The one message of a site after `acts`, each a pair of Mailboxes, with the learner
/// between any two of them or after them all.
async fn after(judged: Option<Judged>, acts: &[(&str, &str)]) -> Mistakes {
    let mut found = Vec::new();
    for is_split in [false, true] {
        let site = Site::open("rows", 1).await;
        let user = USER();
        let words = "cheap watches";
        let message = site.deliver(user, "sender@example.net", words, judged.as_ref());
        let message = message.await;
        for &(from, to) in acts {
            if is_split {
                site.learn().await;
            }
            match to {
                "copy to junk" => site.copy_to(user, message, from, "junk").await,
                "copy to inbox" => site.copy_to(user, message, from, "inbox").await,
                "expunged" => {
                    site.mark(user, message, from, true).await;
                    site.expunge(user, message, from).await;
                }
                "marked" => site.mark(user, message, from, true).await,
                "unmarked" => site.mark(user, message, from, false).await,
                to => site.move_to(user, message, from, to).await,
            }
        }
        site.learn().await;
        let (inbox, junk, mistakes) = total(&site).await;
        assert_eq!(inbox + junk, u64::from(judged.is_some()), "{acts:?}");
        found.push(mistakes);
    }
    assert_eq!(found[0], found[1], "{acts:?}");
    found[0]
}

/// The rows of the matrix.
#[tokio::test]
async fn a_mistake_is_what_the_user_corrected_and_did_not_take_back() {
    let (inbox, junk) = (|| Some(Judged::inbox()), || Some(Judged::junk(7)));
    let (missed, wanted, none) = (wrong(1, 0, 0), wrong(0, 1, 0), wrong(0, 0, 0));
    let to_junk = ("inbox", "junk");
    let to_inbox = ("junk", "inbox");
    assert_eq!(after(inbox(), &[to_junk]).await, missed);
    assert_eq!(after(inbox(), &[to_junk, to_inbox]).await, none);
    assert_eq!(after(inbox(), &[to_junk, to_inbox, to_junk]).await, missed);
    // The copy counts once, and the EXPUNGE of the original changes nothing.
    let copied = [("inbox", "copy to junk"), ("inbox", "expunged")];
    assert_eq!(after(inbox(), &copied).await, missed);
    // Emptying Junk does not improve the filter.
    let emptied = [to_junk, ("junk", "trash")];
    assert_eq!(after(inbox(), &emptied).await, missed);
    // The copy in Junk goes, and the message is where it was.
    let undone = [("inbox", "copy to junk"), ("junk", "expunged")];
    assert_eq!(after(inbox(), &undone).await, none);

    // Junk is emptied while the original waits for its EXPUNGE, then it is kept after all.
    let copied = [
        ("inbox", "copy to junk"),
        ("inbox", "marked"),
        ("junk", "expunged"),
    ];
    assert_eq!(after(inbox(), &copied).await, missed);
    let kept = [&copied[..], &[("inbox", "unmarked")]].concat();
    assert_eq!(after(inbox(), &kept).await, none);
    // A folder for spam of the client says no more than where the message was before.
    assert_eq!(after(inbox(), &[("inbox", "Spam")]).await, none);
    assert_eq!(after(inbox(), &[to_junk, ("junk", "Spam")]).await, missed);
    assert_eq!(after(junk(), &[("junk", "Spam")]).await, none);
    assert_eq!(after(junk(), &[to_inbox, ("inbox", "Spam")]).await, none);
    // By way of Trash, too.
    let by_trash = [("junk", "trash"), ("trash", "inbox")];
    assert_eq!(after(junk(), &by_trash).await, wanted);
    let by_trash = [to_junk, ("junk", "trash"), ("trash", "inbox")];
    assert_eq!(after(inbox(), &by_trash).await, none);

    assert_eq!(after(junk(), &[to_inbox]).await, wanted);
    assert_eq!(after(junk(), &[("junk", "Projects")]).await, wanted);
    assert_eq!(after(junk(), &[to_inbox, to_junk]).await, none);
    assert_eq!(after(junk(), &[to_inbox, to_junk, to_inbox]).await, wanted);
    let filed = [to_inbox, to_junk, ("junk", "archive")];
    assert_eq!(after(junk(), &filed).await, wanted);
    let rescued = [("junk", "copy to inbox"), ("junk", "expunged")];
    assert_eq!(after(junk(), &rescued).await, wanted);
    assert_eq!(after(junk(), &[("junk", "trash")]).await, none);
    assert_eq!(after(Some(known()), &[to_inbox]).await, wrong(0, 1, 1));

    // Deleted without a word, and never judged.
    assert_eq!(after(inbox(), &[("inbox", "trash")]).await, none);
    assert_eq!(after(None, &[to_junk]).await, none);
    assert_eq!(after(None, &[to_junk, to_inbox]).await, none);
}

/// What was destroyed keeps its mistake, which a word of before the end still takes
/// away, whether the learner saw the message before that or not.
#[tokio::test]
async fn a_mistake_outlives_its_message() {
    let site = Site::open("gone", 1).await;
    let user = USER();
    // From any Mailbox but Trash it goes there first.
    let destroy = async |message, from| {
        site.move_to(user, message, from, "trash").await;
        site.mark(user, message, "trash", true).await;
        site.expunge(user, message, "trash").await;
    };
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    destroy(message, "junk").await;
    site.learn().await;
    assert_eq!(total(&site).await, (1, 0, wrong(1, 0, 0)));

    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    assert_eq!(total(&site).await.2, wrong(2, 0, 0));
    site.move_to(user, message, "junk", "inbox").await;
    destroy(message, "inbox").await;
    site.learn().await;
    assert_eq!(total(&site).await.2, wrong(1, 0, 0));

    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    destroy(message, "junk").await;
    site.learn().await;
    assert_eq!(total(&site).await, (3, 0, wrong(2, 0, 0)));

    // The same when it came long before, and when it was in Junk and somebody wants it.
    let before = [
        one(&site, USER(), &Judged::inbox()).await,
        one(&site, USER(), &known()).await,
    ];
    site.learn().await;
    site.move_to(user, before[0], "inbox", "junk").await;
    destroy(before[0], "junk").await;
    site.move_to(user, before[1], "junk", "inbox").await;
    destroy(before[1], "inbox").await;
    site.learn().await;
    assert_eq!(total(&site).await, (4, 1, wrong(3, 1, 1)));

    let there = mistakes(site.store(), user, ever()).await.expect("read");
    assert_eq!(there.messages.len(), 4);
    assert!(there.messages.iter().all(|of| of.places.is_empty()));
    // Of the message itself nothing else is kept.
    let judged = site.store().read(DatabaseName::Account(user), |of| {
        of.query_row("SELECT count(*) FROM spam_judged", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    assert_eq!(judged.await.expect("read"), 0);
}

/// Has the first account do `op` at this moment, whatever the clock says.
async fn act_at(site: &Site, at_unix_ms: i64, op: MailboxOp) {
    let actor = Actor::new(Principal::Account(USER()));
    let mut batch = Batch::new(actor, Origin::User, at_unix_ms);
    batch.push::<MailboxFamily>(op);
    let done = site.store().submit(DatabaseName::Account(USER()), batch);
    done.await.expect("committed");
}

/// The op that moves the messages under `uids`.
async fn moving(site: &Site, from: &str, to: &str, uids: RangeInclusive<u32>) -> MailboxOp {
    let (from, to) = (
        site.mailbox(USER(), from).await,
        site.mailbox(USER(), to).await,
    );
    MailboxOp::move_messages(from, to, uids.collect())
}

/// What an import or the server moves is no word of the User.
#[tokio::test]
async fn only_a_user_corrects_the_filter() {
    let site = Site::open("origin", 1).await;
    let user = USER();
    for origin in Origin::ALL {
        if origin == Origin::User {
            continue;
        }
        let message = one(&site, USER(), &Judged::inbox()).await;
        site.learn().await;
        let uid = site.uid(user, site.mailbox(user, "inbox").await, message);
        let uid = uid.await;
        let op = moving(&site, "inbox", "junk", uid..=uid).await;
        site.act_as(user, origin, op).await;
        let figures = of(&site, user).await;
        assert_eq!(figures.not_counted_from_unix_ms, None, "{origin:?}");
        site.learn().await;
        assert_eq!(total(&site).await.2, wrong(0, 0, 0), "{origin:?}");
        assert_eq!(of(&site, user).await.last_word_at_unix_ms, None);
    }
}

/// The date of the last move is the latest one, in one page of the log and in two, and
/// a mark on a message of Junk is no move.
#[tokio::test]
async fn the_last_move_is_the_latest_one() {
    let site = Site::open("last", 1).await;
    let user = USER();
    let last = async || of(&site, user).await.last_word_at_unix_ms;
    let in_junk = one(&site, USER(), &Judged::junk(7)).await;
    site.mark(user, in_junk, "junk", true).await;
    site.mark(user, in_junk, "junk", false).await;
    site.learn().await;
    assert_eq!(last().await, None);

    for _ in 0..4 {
        one(&site, USER(), &Judged::inbox()).await;
    }
    let at = site.now();
    for (uid, ago) in [(1, 50), (2, 20), (3, 30)] {
        let op = moving(&site, "inbox", "junk", uid..=uid).await;
        act_at(&site, at - ago, op).await;
    }
    site.learn().await;
    assert_eq!(last().await, Some(at - 20));
    let op = moving(&site, "inbox", "junk", 4..=4).await;
    act_at(&site, at - 40, op).await;
    site.learn().await;
    assert_eq!(last().await, Some(at - 20));
}

/// A mistake that was none for a while is of the last time, and one that was said again
/// is of the first.
#[tokio::test]
async fn a_mistake_is_of_when_the_user_said_so() {
    let site = Site::open("said", 1).await;
    let user = USER();
    let said = async || {
        let found = mistakes(site.store(), user, ever()).await.expect("read");
        found.messages[0].said_at_unix_ms
    };
    let begun = site.now();
    let message = one(&site, USER(), &Judged::inbox()).await;
    to(&site, begun + 1).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    assert_eq!(said().await, begun + 1);
    to(&site, begun + 2).await;
    site.copy_to(user, message, "junk", "Projects").await;
    site.copy_to(user, message, "Projects", "junk").await;
    site.learn().await;
    let first = said().await;
    to(&site, begun + 3).await;
    site.mark(user, message, "Projects", true).await;
    site.learn().await;
    assert_eq!(said().await, first);
    to(&site, begun + 4).await;
    site.move_to(user, message, "junk", "inbox").await;
    to(&site, begun + 5).await;
    site.move_to(user, message, "inbox", "junk").await;
    site.learn().await;
    assert_eq!(said().await, begun + 5);
    // By way of a folder that a client calls spam it was not wanted all the time.
    to(&site, begun + 6).await;
    site.move_to(user, message, "junk", "Spam").await;
    site.move_to(user, message, "Spam", "junk").await;
    site.learn().await;
    assert_eq!(said().await, begun + 5);
}

/// A clock that was ten years ahead for one message files it in no week to come.
#[tokio::test]
async fn a_clock_that_was_ahead_dates_nothing_after_today() {
    let site = Site::open("clock", 1).await;
    let user = USER();
    let right = site.now();
    site.clock.set(right + 3_650 * DAY);
    let message = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, message, "inbox", "junk").await;
    let latest = right + DAY;
    let missing = of(&site, user).await.not_counted_from_unix_ms;
    assert_eq!(missing, Some(latest));
    site.learn().await;
    let figures = of(&site, user).await;
    let weeks: Vec<_> = figures.weeks.into_keys().collect();
    assert_eq!(weeks, [Week::of(latest)]);
    assert_eq!(figures.last_word_at_unix_ms, Some(latest));
    assert!(figures.since_unix_ms.is_some_and(|since| since <= latest));
    let found = mistakes(site.store(), user, ever()).await.expect("read");
    let mistake = &found.messages[0];
    assert_eq!(mistake.received_at_unix_ms, latest);
    assert_eq!(mistake.said_at_unix_ms, latest);
    site.move_to(user, message, "junk", "inbox").await;
    let missing = of(&site, user).await.not_counted_from_unix_ms;
    assert_eq!(missing, Some(latest));
}

/// A page of the log ends in the middle of what happened, with an op that moves or
/// destroys many: nothing is counted twice, nothing is left out.
#[tokio::test]
async fn a_page_that_ends_early_loses_nothing() {
    let site = Site::open("cut", 1).await;
    let user = USER();
    const MESSAGES: u32 = SPAM_LEARNER_PAGE_MESSAGES as u32 + 200;
    let deliver = async |count: u32| {
        for _ in 0..count {
            one(&site, USER(), &Judged::inbox()).await;
        }
    };
    deliver(MESSAGES).await;
    site.learn().await;
    // The second op ends a page, before the deliveries and the last move.
    for uids in [1..=600, 601..=MESSAGES - 100] {
        let op = moving(&site, "inbox", "junk", uids).await;
        site.act(user, op).await;
    }
    deliver(3).await;
    let op = moving(&site, "inbox", "junk", MESSAGES - 99..=MESSAGES).await;
    site.act(user, op).await;
    site.learn().await;
    let (inbox, missed) = (u64::from(MESSAGES + 3), u64::from(MESSAGES));
    assert_eq!(total(&site).await, (inbox, 0, wrong(missed, 0, 0)));

    // The learner has nothing to learn of what is destroyed, and is done at once.
    let junk = site.mailbox(user, "junk").await;
    for uids in [1..=1_000, 1_001..=MESSAGES] {
        let op = MailboxOp::remove_messages(junk, uids.collect());
        site.act_as(user, Origin::Import, op).await;
    }
    let op = moving(&site, "inbox", "junk", MESSAGES + 1..=MESSAGES + 1).await;
    site.act(user, op).await;
    site.learn().await;
    assert_eq!(total(&site).await, (inbox, 0, wrong(missed + 1, 0, 0)));
    assert_eq!(of(&site, user).await.not_counted_from_unix_ms, None);
}

/// A message counts in the week it came in, whenever the User has the time.
#[tokio::test]
async fn a_mistake_is_of_the_week_the_message_came_in() {
    let site = Site::open("weeks", 1).await;
    let user = USER();
    let begun = site.now();
    // AT is a Sunday.
    let monday = AT + DAY;
    to(&site, monday - 1).await;
    let sunday = one(&site, USER(), &Judged::inbox()).await;
    to(&site, monday).await;
    let second = one(&site, USER(), &Judged::junk(7)).await;
    site.move_to(user, sunday, "inbox", "junk").await;
    site.learn().await;
    to(&site, monday + 3 * WEEK).await;
    site.move_to(user, second, "junk", "inbox").await;
    site.learn().await;

    let figures = of(&site, user).await;
    let week = |inbox, junk, mistakes| WeekFigures {
        inbox,
        junk,
        mistakes,
    };
    let expected = [
        (Week::of(AT), week(1, 0, wrong(1, 0, 0))),
        (Week::of(monday), week(0, 1, wrong(0, 1, 0))),
    ];
    assert_eq!(figures.weeks, BTreeMap::from(expected));
    assert_eq!(figures.since_unix_ms, Some(begun));
    assert_eq!(figures.last_word_at_unix_ms, Some(monday + 3 * WEEK));
    assert_eq!(figures.not_counted_from_unix_ms, None);

    let first = Week::of(AT)..=Week::of(AT);
    let only = figures_for(&site, first).await;
    assert_eq!(only.weeks.into_keys().collect::<Vec<_>>(), [Week::of(AT)]);
}

async fn figures_for(site: &Site, weeks: RangeInclusive<Week>) -> Figures {
    figures(site.store(), USER(), weeks).await.expect("read")
}

/// What nobody read yet is said to be missing, from the first of it on.
#[tokio::test]
async fn the_figures_say_from_when_on_something_is_missing() {
    let site = Site::open("missing", 1).await;
    let user = USER();
    let missing = async || of(&site, user).await.not_counted_from_unix_ms;
    assert_eq!(missing().await, None);
    assert_eq!(of(&site, user).await.since_unix_ms, None);
    let begun = site.now();
    to(&site, begun + 1).await;
    let message = one(&site, USER(), &Judged::inbox()).await;
    to(&site, begun + 2).await;
    site.move_to(user, message, "inbox", "junk").await;
    assert_eq!(missing().await, Some(begun + 1));
    site.learn().await;
    assert_eq!(missing().await, None);
    to(&site, begun + 3).await;
    site.move_to(user, message, "junk", "trash").await;
    assert_eq!(missing().await, None, "a deletion says nothing");
    to(&site, begun + 4).await;
    // Nor does the reading of much mail, however much.
    let inbox = site.mailbox(user, "inbox").await;
    let read = one(&site, USER(), &Judged::inbox()).await;
    let uid = site.uid(user, inbox, read).await;
    site.learn().await;
    for number in 0..300 {
        let action = match number % 2 {
            0 => FlagAction::Add,
            _ => FlagAction::Remove,
        };
        let change = FlagChange {
            action,
            keywords: [Keyword::SEEN].into_iter().collect(),
            deleted: false,
        };
        let op = MailboxOp::change_flags(inbox, vec![uid], change);
        site.act(user, op).await;
    }
    assert_eq!(missing().await, None);
    site.move_to(user, message, "trash", "junk").await;
    assert_eq!(missing().await, Some(begun + 4));
}

/// A client with a filter of its own moves a message as soon as it comes.
#[tokio::test]
async fn what_is_junked_at_once_is_told_apart() {
    let site = Site::open("soon", 1).await;
    let soon = i64::try_from(SPAM_MOVED_SOON.as_millis()).expect("small");
    let mut at = AT;
    for (after, judged) in [
        (0, Judged::inbox()),
        (soon, Judged::inbox()),
        (soon + 1, Judged::inbox()),
        (0, Judged::junk(7)),
    ] {
        at += DAY;
        to(&site, at).await;
        let message = one(&site, USER(), &judged).await;
        to(&site, at + after).await;
        let (from, to) = match judged.decision {
            Decision::Inbox => ("inbox", "junk"),
            Decision::Junk => ("junk", "inbox"),
        };
        site.move_to(USER(), message, from, to).await;
        site.learn().await;
    }
    assert_eq!(of(&site, USER()).await.missed_moved_soon, 2);
    assert_eq!(total(&site).await.2, wrong(3, 1, 0));
}

/// Every message counts, though a day teaches fewer; and one act of the User is all
/// of them.
#[tokio::test]
async fn a_mass_move_counts_each_message() {
    let site = Site::open("mass", 1).await;
    let user = USER();
    let count = SPAM_MISTAKES_PER_OP.max(SPAM_MOVED_EXAMPLES_PER_DAY) + 3;
    for _ in 0..count {
        one(&site, USER(), &Judged::inbox()).await;
    }
    let (inbox, junk) = (
        site.mailbox(user, "inbox").await,
        site.mailbox(user, "junk").await,
    );
    let all: Vec<u32> = (1..=u32::try_from(count).expect("small")).collect();
    for uids in all.chunks(250) {
        let op = MailboxOp::move_messages(inbox, junk, uids.to_vec());
        site.act(user, op).await;
    }
    site.learn().await;
    let count = count as u64;
    assert_eq!(total(&site).await, (count, 0, wrong(count, 0, 0)));
    assert!(site.count(Counted::OverTheBound) > 0);

    let there = mistakes(site.store(), user, ever()).await.expect("read");
    assert_eq!(there.messages.len(), SPAM_MISTAKES_SHOWN_MAX);
    assert_eq!(there.others, count - SPAM_MISTAKES_SHOWN_MAX as u64);
    let latest = &there.messages[0];
    assert_eq!(id(latest.message), count);
    assert_eq!(latest.places.len(), 1);
}

/// Each account has its own figures, and what the filter learns by itself is none.
#[tokio::test]
async fn nobody_else_has_the_mistake_and_obvious_spam_is_none() {
    let site = Site::open("apart", 2).await;
    let (user, other) = (USER(), account(2));
    let sent = one(&site, USER(), &Judged::inbox()).await;
    let theirs = Judged::inbox();
    let theirs = site.deliver(other, "sender@example.net", "cheap watches", Some(&theirs));
    let theirs = theirs.await;
    site.move_to(user, sent, "inbox", "junk").await;
    site.learn().await;
    let of_the_other = of(&site, other).await;
    assert_eq!(of_the_other.last_word_at_unix_ms, None);
    let of_the_other: Vec<_> = of_the_other.weeks.into_values().collect();
    assert_eq!(of_the_other[0].mistakes, wrong(0, 0, 0));
    assert_eq!(of_the_other[0].inbox, 1);
    site.move_to(other, theirs, "inbox", "junk").await;

    let obvious = one(&site, USER(), &Judged::junk(12)).await;
    to(&site, AT + (SPAM_LEFT_AFTER_DAYS + 1) * DAY).await;
    site.learn_from(user, true).await.expect("learned");
    let learned = Counted::Learned(Label::Spam, Source::Obvious);
    assert_eq!(site.count(learned), 1);
    assert_eq!(total(&site).await, (1, 1, wrong(1, 0, 0)));
    site.move_to(user, obvious, "junk", "inbox").await;
    site.learn().await;
    assert_eq!(total(&site).await.2, wrong(1, 1, 0));
    let of_the_other = of(&site, other).await.weeks.into_values().next();
    assert_eq!(of_the_other.expect("a week").mistakes, wrong(1, 0, 0));
}

/// What the filter is told to forget was wrong all the same, the moves nobody read
/// yet among them.
#[tokio::test]
async fn to_forget_what_was_learned_changes_no_figure() {
    let site = Site::open("forget", 1).await;
    let user = USER();
    let mut messages = Vec::new();
    for _ in 0..3 {
        messages.push(one(&site, USER(), &Judged::inbox()).await);
    }
    site.move_to(user, messages[0], "inbox", "junk").await;
    site.learn().await;
    site.move_to(user, messages[1], "inbox", "junk").await;
    let admin = Actor::new(Principal::System);
    let learner = site.learner();
    let forgotten = learner.forget(user, Forget::Everything, &admin).await;
    assert_eq!(forgotten.expect("forgotten"), 1);
    site.learn().await;
    assert!(site.examples(user).await.is_empty());
    assert_eq!(total(&site).await, (3, 0, wrong(2, 0, 0)));
}

/// The ops of the figures in the log of the account.
async fn ops_of_the_metric(site: &Site) -> usize {
    let read = site.store().read(DatabaseName::Account(USER()), |of| {
        let mut select = of.prepare(
            "SELECT count(*) FROM oplog WHERE family = ?1 AND variant BETWEEN 14 AND 16",
        )?;
        let family = tabellarius_types::family::FamilyId::SPAM.code();
        select.query_row([family], |row| row.get::<_, i64>(0))
    });
    usize::try_from(read.await.expect("read")).expect("small")
}

/// The figures of long ago go, once, and nothing is written of a day without mail.
#[tokio::test]
async fn old_figures_go_and_quiet_days_write_nothing() {
    let site = Site::open("old", 1).await;
    let (user, begun) = (USER(), site.now());
    let old = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, old, "inbox", "junk").await;
    to(&site, AT + 2 * WEEK).await;
    let recent = one(&site, USER(), &Judged::inbox()).await;
    site.move_to(user, recent, "inbox", "junk").await;
    let daily = async || site.learn_from(user, true).await.expect("learned");
    daily().await;
    daily().await;
    assert_eq!(total(&site).await, (2, 0, wrong(2, 0, 0)));
    let written = ops_of_the_metric(&site).await;
    assert!(written > 0);
    for day in 1..=10 {
        to(&site, AT + 2 * WEEK + day * DAY).await;
        daily().await;
    }
    assert_eq!(ops_of_the_metric(&site).await, written);

    // A clock that is ahead takes none, before the store takes its time for true.
    let kept = i64::try_from(SPAM_METRIC_RETENTION.as_millis()).expect("small");
    site.clock.set(AT + 2 * kept);
    daily().await;
    assert_eq!(total(&site).await.0, 2);

    // The week of AT is not over by then.
    site.clock.set(AT + 2 * WEEK + 10 * DAY);
    to(&site, AT + kept).await;
    daily().await;
    assert_eq!(total(&site).await.0, 2);
    // The store writes the time down each hour.
    to(&site, AT + 2 * DAY + kept).await;
    for _ in 0..2 {
        daily().await;
        assert_eq!(total(&site).await, (1, 0, wrong(1, 0, 0)));
        assert_eq!(ops_of_the_metric(&site).await, written + 1);
    }
    assert_eq!(of(&site, user).await.since_unix_ms, Some(begun));
    // The learner looks at a closed account as well, and not at its mail of the day.
    to(&site, AT + 2 * WEEK + 2 * DAY + kept).await;
    to(&site, AT + 2 * WEEK + 3 * DAY + kept).await;
    site.learn().await;
    assert_eq!(total(&site).await, (0, 0, wrong(0, 0, 0)));
}

/// Each number of the family is an op of the figures or not one: the test above looks
/// for them by number.
#[test]
fn the_ops_of_the_figures_are_numbered_fourteen_to_sixteen() {
    use tabellarius_store::OpFamily;
    let samples = SpamFamily::golden_samples().into_iter();
    let of_the_metric = samples.filter(|op| {
        let (first, second) = (
            matches!(op, SpamOp::SetMistakes(_)),
            matches!(op, SpamOp::CountWeeks(_) | SpamOp::PruneMetric(_)),
        );
        first || second
    });
    let numbers: BTreeSet<_> = of_the_metric.map(|op| SpamFamily::variant(&op)).collect();
    assert_eq!(numbers, BTreeSet::from([14, 15, 16]));
}

/// The Mailboxes of the model.
const PLACES: [&str; 5] = ["inbox", "junk", "Projects", "trash", "Spam"];

/// What a model knows of a message: how it was judged, when it came, and whether the
/// filter was wrong about it, by where the User has it.
struct Told {
    message: MessageId,
    judged: Option<Judged>,
    received_at: i64,
    is_wrong: bool,
}

impl Told {
    /// The message is `in_junk`, `is_kept`, or both, since the User put it in `to`.
    fn moved(&mut self, (in_junk, is_kept): (bool, bool), from: &str, to: Option<&str>) {
        let Some(judged) = &self.judged else { return };
        let is_for_mail = |place: &str| ["inbox", "Projects"].contains(&place);
        // What is in one place alone is there by the last word on it. Of one in both,
        // or in none, the command says it, when it was from one side to the other.
        let has_it_in_junk = match (in_junk, is_kept, to) {
            (true, false, _) => Some(true),
            (false, true, _) => Some(false),
            (_, _, Some("junk")) if from != "junk" => Some(true),
            (true, true, Some(to)) if is_for_mail(to) && !is_for_mail(from) => Some(false),
            (false, false, Some(to)) if is_for_mail(to) && from == "junk" => Some(false),
            _ => None,
        };
        let is_aside = to == Some("Spam") && !in_junk && !is_kept;
        match (judged.decision, has_it_in_junk) {
            (Decision::Inbox, Some(is_wrong)) => self.is_wrong = is_wrong,
            (Decision::Junk, Some(is_right)) => self.is_wrong = !is_right,
            (Decision::Junk, None) if is_aside => self.is_wrong = false,
            (_, None) => {}
        }
    }
}

/// Random deliveries, moves, copies, marks, removals and requests to forget, with the
/// learner at any moment and stops of the server: the figures are those of a model that
/// knows each decision and asks the store where the message is.
#[tokio::test]
async fn the_figures_are_those_of_the_decisions_and_the_last_words() {
    let seed = 0x5eed_0413;
    let mut rng = Rng(seed);
    let mut wrong = 0;
    for round in 0..12 {
        let mut site = Site::open("model", 1).await;
        let user = USER();
        let mut names = BTreeMap::new();
        for place in PLACES {
            names.insert(site.mailbox(user, place).await, place);
        }
        let mut told: Vec<Told> = Vec::new();
        let mut now = site.now();
        for _ in 0..150 {
            now += i64::try_from(rng.below(DAY.unsigned_abs())).expect("small");
            to(&site, now).await;
            let kind = rng.below(14);
            if told.is_empty() || kind < 2 {
                let judged = match rng.below(5) {
                    0 => None,
                    1 | 2 => Some(Judged::inbox()),
                    3 => Some(Judged::junk(7)),
                    _ => Some(known()),
                };
                let sender = "sender@example.net";
                let message = site.deliver(user, sender, "words", judged.as_ref()).await;
                told.push(Told {
                    message,
                    judged,
                    received_at: now,
                    is_wrong: false,
                });
                continue;
            }
            match (kind, rng.below(3)) {
                (2, _) => {
                    site.learn().await;
                    continue;
                }
                (3, 0) => {
                    site.start_again().await;
                    continue;
                }
                (4, 0) => {
                    let admin = Actor::new(Principal::System);
                    let learner = site.learner();
                    let forgotten = learner.forget(user, Forget::Everything, &admin).await;
                    forgotten.expect("forgotten");
                    continue;
                }
                _ => {}
            }
            let picked = rng.below(told.len() as u64);
            let of = &mut told[usize::try_from(picked).expect("small")];
            let there = site.store().judged_copy(user, of.message).await;
            let places = there.expect("read").expect("there").places;
            let place = usize::try_from(rng.below(places.len() as u64)).expect("small");
            let (from, is_marked) = (names[&places[place].mailbox], places[place].is_deleted);
            let to = rng.one_of(&PLACES);
            let is_there = places.iter().any(|place| names[&place.mailbox] == to);
            let to = match kind {
                5..=7 if !is_there => {
                    site.copy_to(user, of.message, from, to).await;
                    Some(to)
                }
                8..=10 if !is_there => {
                    site.move_to(user, of.message, from, to).await;
                    Some(to)
                }
                11 | 12 => {
                    site.mark(user, of.message, from, !is_marked).await;
                    // What is taken back was put there.
                    is_marked.then_some(from)
                }
                13 if is_marked && places.len() > 1 => {
                    site.expunge(user, of.message, from).await;
                    None
                }
                _ => continue,
            };
            // The mark that is taken off undoes what put it on the other side.
            let from = match (from, to) {
                ("junk", Some("junk")) => "inbox",
                (from, Some(to)) if from == to => "junk",
                _ => from,
            };
            let there = site.store().judged_copy(user, of.message).await;
            let places = there.expect("read").expect("there").places;
            let is_seen = |names_of: &[&str]| {
                places
                    .iter()
                    .any(|place| !place.is_deleted && names_of.contains(&names[&place.mailbox]))
            };
            let is_seen = (is_seen(&["junk"]), is_seen(&["inbox", "Projects"]));
            of.moved(is_seen, from, to);
        }
        site.learn().await;
        let mut expected: BTreeMap<Week, WeekFigures> = BTreeMap::new();
        for of in &told {
            let Some(judged) = &of.judged else { continue };
            let week = expected.entry(Week::of(of.received_at)).or_default();
            let mistake = match judged.decision {
                Decision::Inbox => {
                    week.inbox += 1;
                    Mistake::MissedSpam
                }
                Decision::Junk => {
                    week.junk += 1;
                    match judged.standing {
                        Standing::Known(_) => Mistake::KnownFalsePositive,
                        _ => Mistake::FalsePositive,
                    }
                }
            };
            if of.is_wrong {
                week.mistakes.add(mistake);
                wrong += 1;
            }
        }
        let found = of(&site, user).await;
        assert_eq!(found.weeks, expected, "seed {seed}, round {round}");
        assert_eq!(found.not_counted_from_unix_ms, None);
    }
    assert!(wrong > 20, "{wrong}");
}

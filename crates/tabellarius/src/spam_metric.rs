//! What `tabellarius admin spam metric` prints.

use std::fmt;

use tabellarius_admin::{
    AccountMetric, MetricFigures, MetricPage, MetricWeek, MistakeList, WeekSpan,
};
use tabellarius_types::limits::{SPAM_MOVED_SOON, SPAM_MOVED_SOON_MIN};
use tabellarius_types::utc::Utc;
use tabellarius_types::week::Week;

use crate::admin_client::{Mailbox, OneLine};

/// How often the filter was wrong, a block for each account.
pub(crate) struct Metric<'a>(pub(crate) &'a MetricPage);

impl fmt::Display for Metric<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let MetricPage {
            weeks, accounts, ..
        } = self.0;
        writeln!(formatter, "messages received in {}", Weeks(weeks))?;
        if accounts.is_empty() {
            return writeln!(formatter, "there is no account");
        }
        for account in accounts {
            write_account(formatter, weeks, account)?;
        }
        if accounts.len() > 1 {
            // Of a rate, one account that never sorts would make a good one.
            let figures = accounts
                .iter()
                .filter_map(|account| account.figures.as_ref());
            let unread = accounts.len() - figures.clone().count();
            let all = figures.flat_map(|figures| &figures.weeks);
            match unread {
                0 => writeln!(formatter, "all accounts together")?,
                _ => writeln!(
                    formatter,
                    "all accounts together, without the {unread} that cannot be read"
                )?,
            }
            write_head(formatter)?;
            write_row(formatter, "all weeks", &sum(all))?;
            writeln!(formatter)?;
        }
        Ok(())
    }
}

/// The first and the last week.
struct Weeks<'a>(&'a WeekSpan);

impl fmt::Display for Weeks<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (first, last) = (
            Week::of(self.0.first_unix_ms),
            Week::of(self.0.last_unix_ms),
        );
        match first == last {
            true => write!(formatter, "week {first}"),
            false => write!(formatter, "weeks {first} to {last}"),
        }
    }
}

fn sum<'a>(weeks: impl Iterator<Item = &'a MetricWeek>) -> MetricWeek {
    let none = MetricWeek {
        week_unix_ms: 0,
        inbox: 0,
        junk: 0,
        missed_spam: 0,
        false_positives: 0,
        known_false_positives: 0,
    };
    weeks.fold(none, |all, week| MetricWeek {
        week_unix_ms: 0,
        inbox: all.inbox + week.inbox,
        junk: all.junk + week.junk,
        missed_spam: all.missed_spam + week.missed_spam,
        false_positives: all.false_positives + week.false_positives,
        known_false_positives: all.known_false_positives + week.known_false_positives,
    })
}

fn write_head(formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (judged, junk, missed) = ("judged", "in Junk", "missed spam");
    let (wrong, known) = ("false positives", "of Known correspondents");
    writeln!(
        formatter,
        "    {:<9}  {judged:>8}  {junk:>8}  {missed}  {wrong}  {known}",
        "week"
    )
}

/// One row, whose line goes on.
fn write_row(formatter: &mut fmt::Formatter<'_>, name: &str, week: &MetricWeek) -> fmt::Result {
    let (judged, junk) = (week.inbox + week.junk, week.junk);
    let (missed, wrong, known) = (
        week.missed_spam,
        week.false_positives,
        week.known_false_positives,
    );
    write!(
        formatter,
        "    {name:<9}  {judged:>8}  {junk:>8}  {missed:>11}  {wrong:>15}  {known:>23}"
    )
}

fn write_account(
    formatter: &mut fmt::Formatter<'_>,
    span: &WeekSpan,
    account: &AccountMetric,
) -> fmt::Result {
    writeln!(formatter, "{}", Mailbox(&account.address))?;
    let Some(figures) = &account.figures else {
        return writeln!(
            formatter,
            "    cannot be read: the log of the server says why"
        );
    };
    let MetricFigures {
        weeks,
        since_unix_ms,
        last_move_at_unix_ms,
        not_counted_from_unix_ms,
        missed_moved_soon,
    } = figures;
    if weeks.is_empty() {
        writeln!(formatter, "    nothing it received then was judged")?;
    } else {
        write_head(formatter)?;
    }
    for week in weeks {
        let of = Week::of(week.week_unix_ms);
        write_row(formatter, &of.to_string(), week)?;
        let begins = of.begins_at_unix_ms();
        if begins == span.current_unix_ms {
            write!(formatter, "  under way")?;
        }
        let is_first = |since: &i64| *since > begins && Week::of(*since) == of;
        if since_unix_ms.as_ref().is_some_and(is_first) {
            write!(formatter, "  not whole")?;
        }
        writeln!(formatter)?;
    }
    if let Some(from) = not_counted_from_unix_ms {
        let from = Utc(*from);
        writeln!(
            formatter,
            "    not counted yet: what was received or moved from {from} on"
        )?;
    }
    match last_move_at_unix_ms {
        Some(at) => writeln!(formatter, "    last move into or out of Junk: {}", Utc(*at))?,
        None => writeln!(
            formatter,
            "    nobody has moved a message into or out of Junk, so no mistake is known"
        )?,
    }
    let missed = sum(weeks.iter()).missed_spam;
    if *missed_moved_soon >= SPAM_MOVED_SOON_MIN && 2 * missed_moved_soon >= missed {
        let soon = SPAM_MOVED_SOON.as_secs();
        writeln!(
            formatter,
            "    {missed_moved_soon} of the {missed} missed were moved within {soon} seconds: \
             a mail client with a junk filter of its own may do that, and should have it off"
        )?;
    }
    Ok(())
}

/// The messages the filter was wrong about, one on a line.
pub(crate) struct Mistakes<'a>(pub(crate) &'a MistakeList);

impl fmt::Display for Mistakes<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let MistakeList {
            messages, others, ..
        } = self.0;
        if messages.is_empty() {
            return writeln!(formatter, "the filter was wrong about none of them");
        }
        for message in messages {
            let (received, moved) = (
                Utc(message.received_at_unix_ms),
                Utc(message.moved_at_unix_ms),
            );
            let mistake = OneLine(&message.mistake).to_string();
            write!(
                formatter,
                "{mistake:<20}  received {received}  moved {moved}  "
            )?;
            match &message.place {
                Some(place) => {
                    let mailbox = OneLine(&place.mailbox);
                    writeln!(formatter, "in {mailbox}, UID {}", place.uid)?;
                }
                None => writeln!(formatter, "deleted")?,
            }
        }
        if *others > 0 {
            writeln!(
                formatter,
                "and {others} received before: choose a week with --to"
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_admin::{AddressView, MessagePlace, MistakeView};

    use super::*;

    /// 2026-12-06T00:00:00Z, a Sunday.
    const AT: i64 = 1_796_515_200_000;

    fn address(name: &str) -> AddressView {
        AddressView {
            address: format!("{name}@example.org"),
            unicode: None,
        }
    }

    fn week(week: &str, missed_spam: u64) -> MetricWeek {
        let week: Week = week.parse().expect("a week");
        MetricWeek {
            week_unix_ms: week.begins_at_unix_ms(),
            inbox: 118,
            junk: 12,
            missed_spam,
            false_positives: 2,
            known_false_positives: 1,
        }
    }

    fn figures(weeks: Vec<MetricWeek>) -> MetricFigures {
        MetricFigures {
            weeks,
            since_unix_ms: Some(AT),
            last_move_at_unix_ms: Some(AT),
            not_counted_from_unix_ms: None,
            missed_moved_soon: 0,
        }
    }

    fn shown(accounts: Vec<(&str, Option<MetricFigures>)>) -> String {
        let accounts = accounts.into_iter().map(|(name, figures)| AccountMetric {
            address: address(name),
            figures,
        });
        let begins = |week: &str| week.parse::<Week>().expect("a week").begins_at_unix_ms();
        Metric(&MetricPage {
            weeks: WeekSpan {
                first_unix_ms: begins("2026-W48"),
                last_unix_ms: begins("2026-W50"),
                current_unix_ms: begins("2026-W50"),
            },
            accounts: accounts.collect(),
            next: None,
        })
        .to_string()
    }

    #[test]
    fn each_week_is_a_row_and_says_when_it_is_not_whole() {
        let weeks = vec![week("2026-W49", 1), week("2026-W50", 0)];
        let shown = shown(vec![("user01", Some(figures(weeks)))]);
        assert_eq!(
            shown,
            "messages received in weeks 2026-W48 to 2026-W50\n\
             user01@example.org\n    \
             week         judged   in Junk  missed spam  false positives  of Known correspondents\n    \
             2026-W49        130        12            1                2                        1  not whole\n    \
             2026-W50        130        12            0                2                        1  under way\n    \
             last move into or out of Junk: 2026-12-06 00:00:00 UTC\n"
        );
    }

    #[test]
    fn the_figures_say_what_they_are_worth() {
        let quiet = MetricFigures {
            last_move_at_unix_ms: None,
            not_counted_from_unix_ms: Some(AT),
            ..figures(Vec::new())
        };
        let shown = shown(vec![
            ("user01", Some(quiet)),
            ("user02", None),
            ("user03", Some(figures(vec![week("2026-W48", 3)]))),
            ("user04", Some(figures(vec![week("2026-W48", 4)]))),
        ]);
        for line in [
            "    nothing it received then was judged",
            "    not counted yet: what was received or moved from 2026-12-06 00:00:00 UTC on",
            "    nobody has moved a message into or out of Junk, so no mistake is known",
            "    cannot be read: the log of the server says why",
            "all accounts together, without the 1 that cannot be read",
            "    all weeks       260        24            7                4                        2",
        ] {
            assert!(shown.lines().any(|shown| shown == line), "{line}: {shown}");
        }
        let all_read = self::shown(vec![
            ("user01", Some(figures(vec![week("2026-W48", 3)]))),
            ("user03", Some(figures(Vec::new()))),
        ]);
        let mut lines = all_read.lines();
        assert!(lines.any(|shown| shown == "all accounts together"));
        let nobody = Metric(&MetricPage {
            weeks: WeekSpan {
                first_unix_ms: AT,
                last_unix_ms: AT,
                current_unix_ms: AT,
            },
            accounts: Vec::new(),
            next: None,
        })
        .to_string();
        assert_eq!(
            nobody,
            "messages received in week 2026-W49\nthere is no account\n"
        );
    }

    /// A few are no sign, nor are they among many.
    #[test]
    fn the_filter_of_a_client_is_suspected_when_most_go_at_once() {
        for (soon, missed, is_said) in [
            (SPAM_MOVED_SOON_MIN - 1, SPAM_MOVED_SOON_MIN - 1, false),
            (SPAM_MOVED_SOON_MIN, SPAM_MOVED_SOON_MIN, true),
            (SPAM_MOVED_SOON_MIN, 2 * SPAM_MOVED_SOON_MIN, true),
            (SPAM_MOVED_SOON_MIN, 2 * SPAM_MOVED_SOON_MIN + 1, false),
        ] {
            let figures = MetricFigures {
                missed_moved_soon: soon,
                ..figures(vec![week("2026-W48", missed)])
            };
            let shown = shown(vec![("user01", Some(figures))]);
            assert_eq!(shown.contains("a junk filter of its own"), is_said);
        }
    }

    #[test]
    fn the_messages_are_listed_with_where_they_are() {
        let message = |mistake: &str, place| MistakeView {
            mistake: mistake.to_owned(),
            received_at_unix_ms: AT,
            moved_at_unix_ms: AT + 1_000,
            place,
        };
        let place = MessagePlace {
            mailbox: "Junk\u{1b}".to_owned(),
            uid: 4,
        };
        let mut list = MistakeList {
            address: address("user01"),
            weeks: WeekSpan {
                first_unix_ms: AT,
                last_unix_ms: AT,
                current_unix_ms: AT,
            },
            messages: vec![
                message("missed-spam", Some(place)),
                message("known-false-positive", None),
            ],
            others: 7,
        };
        assert_eq!(
            Mistakes(&list).to_string(),
            "missed-spam           received 2026-12-06 00:00:00 UTC  \
             moved 2026-12-06 00:00:01 UTC  in Junk\\u{1b}, UID 4\n\
             known-false-positive  received 2026-12-06 00:00:00 UTC  \
             moved 2026-12-06 00:00:01 UTC  deleted\n\
             and 7 received before: choose a week with --to\n"
        );
        list.messages.clear();
        assert_eq!(
            Mistakes(&list).to_string(),
            "the filter was wrong about none of them\n"
        );
    }
}

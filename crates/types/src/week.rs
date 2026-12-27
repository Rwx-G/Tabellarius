//! The weeks figures are counted by.

use std::fmt;
use std::str::FromStr;

use crate::utc::civil;

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// A week of ISO 8601 in UTC. It begins on a Monday, and is one of the year most of
/// its days are in.
///
/// ```
/// use tabellarius_types::utc::Utc;
/// use tabellarius_types::week::Week;
///
/// let of = |day| Utc::parse(day).map(|day| Week::of(day.0).to_string());
/// assert_eq!(of("2026-12-06").as_deref(), Some("2026-W49"));
/// // The first days of a year may be of the last week of the one before.
/// assert_eq!(of("2026-12-31"), of("2027-01-01"));
/// assert_eq!("2026-W53".parse(), Ok(Week::of(1_798_761_600_000)));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Week {
    /// Its Monday, in days since 1970.
    monday: i64,
}

impl Week {
    /// The week of a moment (UTC Unix milliseconds).
    pub const fn of(at_unix_ms: i64) -> Self {
        Self::with_day(at_unix_ms.div_euclid(DAY_MS))
    }

    const fn with_day(day: i64) -> Self {
        // The first day of 1970 was a Thursday.
        let monday = day - (day + 3).rem_euclid(7);
        Self { monday }
    }

    /// When it begins (UTC Unix milliseconds).
    pub const fn begins_at_unix_ms(self) -> i64 {
        self.monday.saturating_mul(DAY_MS)
    }

    /// When the next one does.
    pub const fn ends_at_unix_ms(self) -> i64 {
        (self.monday + 7).saturating_mul(DAY_MS)
    }

    /// The one so many weeks before.
    pub const fn earlier(self, weeks: u32) -> Self {
        Self {
            monday: self.monday - 7 * weeks as i64,
        }
    }

    /// The first week of a year: the one with its 4 January.
    const fn first_of(year: i64) -> Self {
        let years = year - 1;
        let leap_days = years.div_euclid(4) - years.div_euclid(100) + years.div_euclid(400);
        // From 0001-01-01 to 1970-01-01.
        Self::with_day(365 * years + leap_days - 719_162 + 3)
    }
}

impl fmt::Display for Week {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Its Thursday is of the year most of its days are in.
        let (year, _, _) = civil(self.monday + 3);
        let number = (self.monday - Self::first_of(year).monday) / 7 + 1;
        write!(formatter, "{year:04}-W{number:02}")
    }
}

/// The text is not a week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a week is a year and its number, such as 2026-W49")]
pub struct InvalidWeek;

impl FromStr for Week {
    type Err = InvalidWeek;

    fn from_str(text: &str) -> Result<Self, InvalidWeek> {
        let (year, number) = text.split_once("-W").ok_or(InvalidWeek)?;
        let year: i64 = year.parse().map_err(|_| InvalidWeek)?;
        let number: i64 = number.parse().map_err(|_| InvalidWeek)?;
        if !(0..=9_999).contains(&year) || !(1..=53).contains(&number) {
            return Err(InvalidWeek);
        }
        let week = Self {
            monday: Self::first_of(year).monday + 7 * (number - 1),
        };
        // Most years have no week 53, and each week has one form.
        (week.to_string() == text)
            .then_some(week)
            .ok_or(InvalidWeek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utc::Utc;

    fn of(day: &str) -> String {
        Week::of(Utc::parse(day).expect("a day").0).to_string()
    }

    /// From the examples and the rule of ISO 8601.
    #[test]
    fn the_ends_of_the_years_are_in_the_week_of_iso_8601() {
        for (day, week) in [
            ("1970-01-01", "1970-W01"),
            ("2005-01-01", "2004-W53"),
            ("2005-01-02", "2004-W53"),
            ("2007-12-31", "2008-W01"),
            ("2010-01-03", "2009-W53"),
            ("2020-12-27", "2020-W52"),
            ("2020-12-28", "2020-W53"),
            ("2021-01-03", "2020-W53"),
            ("2021-01-04", "2021-W01"),
            ("2024-12-29", "2024-W52"),
            ("2024-12-30", "2025-W01"),
            ("2026-12-27", "2026-W52"),
            ("2026-12-28", "2026-W53"),
            ("2026-12-31", "2026-W53"),
            ("2027-01-01", "2026-W53"),
            ("2027-01-03", "2026-W53"),
            ("2027-01-04", "2027-W01"),
            ("2032-12-31", "2032-W53"),
            ("2033-01-02", "2032-W53"),
            ("2033-01-03", "2033-W01"),
        ] {
            assert_eq!(of(day), week, "{day}");
        }
    }

    #[test]
    fn each_week_follows_the_one_before_and_reads_as_it_prints() {
        let mut week = Week::of(0).earlier(3_000);
        for _ in 0..9_000 {
            let next = Week::of(week.ends_at_unix_ms());
            assert_eq!(next.earlier(1), week);
            assert_eq!(Week::of(week.ends_at_unix_ms() - 1), week);
            assert_eq!(Week::of(week.begins_at_unix_ms()), week);
            assert!(next.to_string() > week.to_string());
            assert_eq!(week.to_string().parse(), Ok(week));
            week = next;
        }
    }

    #[test]
    fn what_is_no_week_is_refused() {
        for text in [
            "",
            "2026",
            "2026-49",
            "2026-W0",
            "2026-W00",
            "2026-W54",
            "2025-W53",
            "2026-W5",
            "26-W05",
            "2026-w05",
            " 2026-W05",
            "2026-W+5",
            "99999-W01",
        ] {
            assert_eq!(text.parse::<Week>(), Err(InvalidWeek), "{text}");
        }
    }
}

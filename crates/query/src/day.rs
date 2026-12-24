//! Days, which is what the dates of a search are.

const SECONDS: i64 = 24 * 60 * 60;

/// A day of the calendar, whatever the zone: a search by date compares days
/// (RFC 9051, section 6.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day {
    /// Since 1970-01-01.
    days: i64,
}

impl Day {
    /// The day of a date of the Gregorian calendar, `None` when there is no
    /// such date.
    ///
    /// ```
    /// use tabellarius_query::Day;
    ///
    /// let day = Day::from_date(2026, 12, 23).expect("a date");
    /// assert_eq!(day.start_unix_seconds(), 1_797_984_000);
    /// assert_eq!(Day::from_date(2026, 2, 29), None);
    /// ```
    pub fn from_date(year: u16, month: u8, day: u8) -> Option<Self> {
        /// The days of an ordinary year before each month, then all of them.
        const BEFORE: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
        let place = usize::from(month).checked_sub(1)?;
        let (before, after) = (*BEFORE.get(place)?, *BEFORE.get(place + 1)?);
        let is_leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let length = after - before + i64::from(is_leap && month == 2);
        let day = i64::from(day);
        if !(1..=length).contains(&day) {
            return None;
        }
        // The leap days of the years before `year`, from the year 1 on. The
        // year 0 is one too.
        let leap_days = |year: i64| {
            let last = year - 1;
            last.div_euclid(4) - last.div_euclid(100) + last.div_euclid(400)
        };
        let year = i64::from(year);
        let leap_day = i64::from(is_leap && month > 2);
        Some(Self {
            days: 365 * (year - 1970) + leap_days(year) - leap_days(1970) + before + leap_day + day
                - 1,
        })
    }

    /// The day it is at an instant, on a clock `offset_minutes` east of UTC.
    ///
    /// ```
    /// use tabellarius_query::Day;
    ///
    /// assert_eq!(Day::at(-1, 0), Day::from_date(1969, 12, 31).expect("a date"));
    /// assert_eq!(Day::at(-1, 60), Day::from_date(1970, 1, 1).expect("a date"));
    /// ```
    pub const fn at(unix_seconds: i64, offset_minutes: i32) -> Self {
        let seconds = unix_seconds.saturating_add(offset_minutes as i64 * 60);
        Self {
            days: seconds.div_euclid(SECONDS),
        }
    }

    /// When the day starts, on a clock set to UTC.
    pub const fn start_unix_seconds(self) -> i64 {
        self.days.saturating_mul(SECONDS)
    }

    /// The day after this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self {
            days: self.days + 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::utc::Utc;

    use super::*;

    #[test]
    fn a_date_is_the_day_that_is_printed_for_it() {
        let mut expected = None;
        for year in 0..=9_999 {
            for month in 0..=13 {
                for day in 0..=32 {
                    let Some(found) = Day::from_date(year, month, day) else {
                        continue;
                    };
                    let printed = Utc(found.start_unix_seconds() * 1_000).to_string();
                    let date = format!("{year:04}-{month:02}-{day:02} 00:00:00 UTC");
                    assert_eq!(printed, date);
                    assert!(expected.is_none_or(|expected| expected == found), "{date}");
                    expected = Some(found.next());
                }
            }
        }
        // None is missing at the end either.
        assert_eq!(expected, Day::from_date(10_000, 1, 1));
    }

    #[test]
    fn an_instant_is_in_the_day_that_starts_before_it() {
        let day = Day::from_date(2026, 12, 23).expect("a date");
        let start = day.start_unix_seconds();
        assert_eq!(Day::at(start, 0), day);
        assert_eq!(Day::at(start - 1, 0).next(), day);
        assert_eq!(Day::at(start + SECONDS - 1, 0), day);
        assert_eq!(Day::at(start, -1).next(), day);
        // The ends of time are days too.
        assert!(Day::at(i64::MIN, i32::MIN) < Day::at(i64::MAX, i32::MAX));
        assert_eq!(Day::at(i64::MIN, 0).start_unix_seconds(), i64::MIN);
    }
}

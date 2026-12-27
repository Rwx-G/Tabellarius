//! Times as people read them.

use std::fmt;

/// A time in UTC Unix milliseconds, printed to the second.
///
/// ```
/// use tabellarius_types::utc::Utc;
///
/// assert_eq!(Utc(0).to_string(), "1970-01-01 00:00:00 UTC");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Utc(pub i64);

impl fmt::Display for Utc {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.div_euclid(1_000);
        let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        let (year, month, day) = civil(days);
        write!(
            formatter,
            "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
            second / 3_600,
            second / 60 % 60,
            second % 60
        )
    }
}

impl Utc {
    /// Reads a day, which stands for its start, or a time of a day: what
    /// [`Utc`] prints, with or without `UTC`, or with a `T` and a `Z`.
    ///
    /// ```
    /// use tabellarius_types::utc::Utc;
    ///
    /// let noon = Utc(1_796_558_400_000);
    /// for text in ["2026-12-06 12:00:00 UTC", "2026-12-06T12:00:00Z"] {
    ///     assert_eq!(Utc::parse(text), Some(noon));
    /// }
    /// assert_eq!(Utc::parse("2026-12-06").map(|day| day < noon), Some(true));
    /// assert_eq!(Utc::parse("2026-02-30"), None);
    /// ```
    pub fn parse(text: &str) -> Option<Self> {
        let (day, time) = match text.split_once([' ', 'T']) {
            Some((day, time)) => {
                let time = time.strip_suffix(" UTC").or_else(|| time.strip_suffix('Z'));
                (
                    day,
                    time.or_else(|| text.split_once(' ').map(|(_, time)| time))?,
                )
            }
            None => (text, "00:00:00"),
        };
        let [year, month, day] = numbers(day, '-', [4, 2, 2])?;
        let [hour, minute, second] = numbers(time, ':', [2, 2, 2])?;
        let is_time = hour < 24 && minute < 60 && second < 60;
        // Near enough from the mean length of a year, then exact.
        let near = (year - 1970) * 146_097 / 400 + (month - 1) * 30;
        let days = (near - 3..near + 40).find(|&days| civil(days) == (year, month, day))?;
        let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
        is_time.then_some(Self(seconds * 1_000))
    }
}

/// The numbers of `text` between `separator`s, each of so many digits.
fn numbers<const N: usize>(text: &str, separator: char, digits: [usize; N]) -> Option<[i64; N]> {
    let mut parts = text.split(separator);
    let mut numbers = [0; N];
    for (number, digits) in numbers.iter_mut().zip(digits) {
        let part = parts.next()?;
        if part.len() != digits || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

/// A time in UTC Unix milliseconds, printed to the second as a header of a
/// message has it (RFC 5322, section 3.3).
///
/// ```
/// use tabellarius_types::utc::Rfc5322;
///
/// assert_eq!(Rfc5322(0).to_string(), "Thu, 01 Jan 1970 00:00:00 +0000");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rfc5322(pub i64);

impl fmt::Display for Rfc5322 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// From the day of 1970-01-01.
        const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        let seconds = self.0.div_euclid(1_000);
        let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        let (year, month, day) = civil(days);
        write!(
            formatter,
            "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
            DAYS[days.rem_euclid(7) as usize],
            MONTHS[(month - 1) as usize],
            second / 3_600,
            second / 60 % 60,
            second % 60
        )
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A time in UTC Unix milliseconds, printed to the second as IMAP has the date
/// a message was received (RFC 3501, `date-time`), without its quotes. A year
/// has four digits there: one before or after those is the nearest.
///
/// ```
/// use tabellarius_types::utc::Rfc3501;
///
/// assert_eq!(Rfc3501(0).to_string(), "01-Jan-1970 00:00:00 +0000");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rfc3501(pub i64);

impl fmt::Display for Rfc3501 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// The first second of the year 0 and the last one of 9999.
        const SECONDS: (i64, i64) = (-62_167_219_200, 253_402_300_799);
        let seconds = self.0.div_euclid(1_000).clamp(SECONDS.0, SECONDS.1);
        let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        let (year, month, day) = civil(days);
        write!(
            formatter,
            "{day:02}-{}-{year:04} {:02}:{:02}:{:02} +0000",
            MONTHS[(month - 1) as usize],
            second / 3_600,
            second / 60 % 60,
            second % 60
        )
    }
}

/// The date `days` after 1970-01-01, in the Gregorian calendar. Years are
/// counted from March, so that a leap day ends one.
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    const DAYS_PER_ERA: i64 = 146_097;
    // Day 0 of an era is a March 1st of a year that 400 divides.
    let days = days + 719_468;
    let era = days.div_euclid(DAYS_PER_ERA);
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = (month_from_march + 2) % 12 + 1;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_printed_is_read() {
        // A bit more than four months, for every month and leap days.
        for step in 0..1_000 {
            let time = Utc(-9_000_000_000_000 + step * 10_876_543_000);
            assert_eq!(Utc::parse(&time.to_string()), Some(time), "{time}");
        }
        for text in [
            "",
            "yesterday",
            "2026-12",
            "2026-13-01",
            "2026-12-32",
            "2026-12-6",
            "2026-12-06 24:00:00",
            "2026-12-06 12:00",
            "2026-12-06T12:00:00",
            "2026-12-06 12:00:00 CET",
            "+026-12-06",
        ] {
            assert_eq!(Utc::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_year_of_imap_has_four_digits() {
        for (unix_ms, expected) in [
            (951_827_696_000, "29-Feb-2000 12:34:56 +0000"),
            (i64::MAX, "31-Dec-9999 23:59:59 +0000"),
            (i64::MIN, "01-Jan-0000 00:00:00 +0000"),
        ] {
            assert_eq!(Rfc3501(unix_ms).to_string(), expected);
        }
    }

    #[test]
    fn known_times_are_printed() {
        for (unix_ms, expected) in [
            (0, "1970-01-01 00:00:00 UTC"),
            (-1, "1969-12-31 23:59:59 UTC"),
            (951_827_696_000, "2000-02-29 12:34:56 UTC"),
            (1_796_515_200_000, "2026-12-06 00:00:00 UTC"),
            (4_107_542_399_999, "2100-02-28 23:59:59 UTC"),
            (4_107_542_400_000, "2100-03-01 00:00:00 UTC"),
        ] {
            assert_eq!(Utc(unix_ms).to_string(), expected);
        }
    }

    #[test]
    fn known_times_are_printed_for_a_header() {
        for (unix_ms, expected) in [
            (-1, "Wed, 31 Dec 1969 23:59:59 +0000"),
            (951_827_696_000, "Tue, 29 Feb 2000 12:34:56 +0000"),
            (1_796_515_200_000, "Sun, 06 Dec 2026 00:00:00 +0000"),
            (4_107_542_400_000, "Mon, 01 Mar 2100 00:00:00 +0000"),
        ] {
            assert_eq!(Rfc5322(unix_ms).to_string(), expected);
        }
    }

    #[test]
    fn each_day_follows_the_one_before() {
        let mut previous = civil(-1);
        for days in 0..300_000 {
            let (year, month, day) = civil(days);
            let follows = match previous {
                (y, m, d) if (year, month) == (y, m) => day == d + 1 && day <= 31,
                (y, 12, 31) => (year, month, day) == (y + 1, 1, 1),
                (y, m, d) => (year, month, day) == (y, m + 1, 1) && d >= 28,
            };
            assert!(follows, "{previous:?} then {:?}", (year, month, day));
            previous = (year, month, day);
        }
    }
}

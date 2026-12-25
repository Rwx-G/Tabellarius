//! Points.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_types::limits::SPAM_SIGNAL_POINTS_MAX;

const PER_POINT: i32 = 100;

/// A number of points, exact to the hundredth: a sum does not depend on the
/// order of its parts. Below zero it speaks for the message.
///
/// ```
/// use tabellarius_spam::Score;
///
/// let score = Score::hundredths(-125) + Score::points(2);
/// assert_eq!(score.to_string(), "0.75");
/// assert_eq!(Score::hundredths(-5).to_string(), "-0.05");
/// ```
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Score(i32);

impl Score {
    /// No point.
    pub const ZERO: Self = Self(0);

    /// So many points.
    pub const fn points(points: i32) -> Self {
        Self(points.saturating_mul(PER_POINT))
    }

    /// So many hundredths of a point.
    pub const fn hundredths(hundredths: i32) -> Self {
        Self(hundredths)
    }

    /// The hundredths of a point there are.
    pub const fn in_hundredths(self) -> i32 {
        self.0
    }

    /// The score one signal may have: [`SPAM_SIGNAL_POINTS_MAX`] at most, for
    /// or against, so that no sum overflows.
    pub(crate) fn of_one_signal(self) -> Self {
        let most = Self::points(SPAM_SIGNAL_POINTS_MAX).0;
        Self(self.0.clamp(-most, most))
    }

    pub(crate) const fn magnitude(self) -> u32 {
        self.0.unsigned_abs()
    }
}

impl std::ops::Add for Score {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl std::iter::Sum for Score {
    fn sum<I: Iterator<Item = Self>>(scores: I) -> Self {
        scores.fold(Self::ZERO, std::ops::Add::add)
    }
}

impl fmt::Display for Score {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (hundredths, per_point) = (self.0.unsigned_abs(), PER_POINT.unsigned_abs());
        let sign = if self.0 < 0 { "-" } else { "" };
        write!(
            formatter,
            "{sign}{}.{:02}",
            hundredths / per_point,
            hundredths % per_point
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_score_is_shown_with_its_hundredths() {
        for (hundredths, shown) in [
            (0, "0.00"),
            (1, "0.01"),
            (-1, "-0.01"),
            (-100, "-1.00"),
            (1_234, "12.34"),
            (i32::MIN, "-21474836.48"),
        ] {
            assert_eq!(Score::hundredths(hundredths).to_string(), shown);
        }
    }

    #[test]
    fn one_signal_weighs_no_more_than_the_limit() {
        let most = Score::points(SPAM_SIGNAL_POINTS_MAX);
        assert_eq!(Score::points(i32::MAX).of_one_signal(), most);
        assert_eq!(
            Score::points(i32::MIN).of_one_signal(),
            Score::points(-SPAM_SIGNAL_POINTS_MAX)
        );
        assert_eq!(Score::points(3).of_one_signal(), Score::points(3));
    }
}

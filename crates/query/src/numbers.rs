//! Sets of messages by their numbers.

use std::num::NonZeroU32;
use std::ops::RangeInclusive;

/// The UID of a message in its Mailbox.
pub type Uid = NonZeroU32;

/// A number in a set as a client writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Number {
    /// This number.
    Is(NonZeroU32),
    /// `*`: the largest one there is.
    Last,
}

/// A set of numbers as a client writes it (RFC 9051, `sequence-set`).
///
/// It names no message by itself: a number is a UID or the place of a message
/// in the Mailbox as one session sees it, and `*` depends on the messages
/// there are. So no [`Query`](crate::Query) takes one. The session resolves it
/// with the UIDs it told its client about.
///
/// ```
/// use std::num::NonZeroU32;
/// use tabellarius_query::{Number, NumberSet, Uid};
///
/// let number = |number| NonZeroU32::new(number).expect("not zero");
/// // 2:*
/// let set = NumberSet::from_iter([(Number::Is(number(2)), Number::Last)]);
/// let session: Vec<Uid> = [4, 7, 9].map(number).into();
/// let found = set.sequence_numbers(&session);
/// assert!(!found.contains(number(4)) && found.contains(number(7)));
/// let found = set.uids(&session);
/// assert!(found.contains(number(4)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NumberSet(Vec<(Number, Number)>);

/// From ranges, whose ends may be in any order. A number alone is a range
/// that starts and ends there.
impl FromIterator<(Number, Number)> for NumberSet {
    fn from_iter<I: IntoIterator<Item = (Number, Number)>>(ranges: I) -> Self {
        Self(ranges.into_iter().collect())
    }
}

impl NumberSet {
    /// The messages meant when the numbers are UIDs. `session` has the UIDs
    /// of the messages the session knows, in ascending order.
    ///
    /// A UID nobody has is no error. `*` is the last of them, and nothing in
    /// an empty Mailbox.
    pub fn uids(&self, session: &[Uid]) -> UidSet {
        let Some(&last) = session.last() else {
            return UidSet::default();
        };
        self.ranges(last).collect()
    }

    /// The messages meant when the numbers are places in `session`, the UIDs
    /// of the messages the session knows in ascending order: number 1 is the
    /// first of them.
    ///
    /// A number past the last message names none.
    pub fn sequence_numbers(&self, session: &[Uid]) -> UidSet {
        // There are no more messages than UIDs.
        let count = u32::try_from(session.len()).unwrap_or(u32::MAX);
        let Some(last) = NonZeroU32::new(count) else {
            return UidSet::default();
        };
        let at = |number: NonZeroU32| session.get(number.get() as usize - 1).copied();
        self.ranges(last)
            .filter_map(|range| {
                let end = (*range.end()).min(last);
                Some(at(*range.start())?..=at(end)?)
            })
            .collect()
    }

    fn ranges(&self, last: NonZeroU32) -> impl Iterator<Item = RangeInclusive<NonZeroU32>> {
        self.0.iter().map(move |&ends| {
            let [one, other] = <[Number; 2]>::from(ends).map(|end| match end {
                Number::Is(number) => number,
                Number::Last => last,
            });
            one.min(other)..=one.max(other)
        })
    }
}

/// Messages of one Mailbox by their UIDs: ranges in ascending order, apart
/// from one another.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UidSet(Vec<RangeInclusive<Uid>>);

/// From ranges in any order, which may overlap. One that ends before it
/// starts holds nothing.
impl FromIterator<RangeInclusive<Uid>> for UidSet {
    fn from_iter<I: IntoIterator<Item = RangeInclusive<Uid>>>(ranges: I) -> Self {
        let mut ranges: Vec<_> = ranges
            .into_iter()
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_unstable_by_key(|range| *range.start());
        ranges.dedup_by(|next, kept| {
            let touches = next.start().get() <= kept.end().get().saturating_add(1);
            if touches {
                *kept = *kept.start()..=*kept.end().max(next.end());
            }
            touches
        });
        Self(ranges)
    }
}

/// From UIDs in any order.
impl FromIterator<Uid> for UidSet {
    fn from_iter<I: IntoIterator<Item = Uid>>(uids: I) -> Self {
        uids.into_iter().map(|uid| uid..=uid).collect()
    }
}

impl UidSet {
    /// The ranges, in ascending order. At least one UID is between two.
    pub fn ranges(&self) -> &[RangeInclusive<Uid>] {
        &self.0
    }

    /// Whether it holds no UID.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether it holds `uid`.
    pub fn contains(&self, uid: Uid) -> bool {
        let after = self.0.partition_point(|range| *range.start() <= uid);
        self.0[..after]
            .last()
            .is_some_and(|range| range.contains(&uid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(number: u32) -> NonZeroU32 {
        NonZeroU32::new(number).expect("not zero")
    }

    fn written(ranges: &[(u32, u32)]) -> NumberSet {
        let end = |end| NonZeroU32::new(end).map_or(Number::Last, Number::Is);
        let ranges = ranges.iter();
        ranges.map(|&(from, to)| (end(from), end(to))).collect()
    }

    fn shown(set: &UidSet) -> Vec<(u32, u32)> {
        let ranges = set.ranges().iter();
        ranges
            .map(|range| (range.start().get(), range.end().get()))
            .collect()
    }

    /// Zero stands for `*`.
    #[test]
    fn a_set_is_resolved_with_the_messages_of_the_session() {
        let session: Vec<Uid> = [3, 5, 6, 10].map(number).into();
        for (ranges, uids, places) in [
            (&[(1, 1)][..], &[(1, 1)][..], &[(3, 3)][..]),
            (&[(2, 3)], &[(2, 3)], &[(5, 6)]),
            (&[(3, 2)], &[(2, 3)], &[(5, 6)]),
            (&[(0, 0)], &[(10, 10)], &[(10, 10)]),
            (&[(4, 0)], &[(4, 10)], &[(10, 10)]),
            // A range that starts past the last one holds the last one
            // (RFC 9051, section 6.4.9).
            (&[(20, 0)], &[(10, 20)], &[(10, 10)]),
            (&[(5, 9)], &[(5, 9)], &[]),
            (&[(1, u32::MAX)], &[(1, u32::MAX)], &[(3, 10)]),
            (
                &[(4, 4), (1, 2), (2, 2)],
                &[(1, 2), (4, 4)],
                &[(3, 5), (10, 10)],
            ),
            (&[], &[], &[]),
        ] {
            let set = written(ranges);
            assert_eq!(shown(&set.uids(&session)), uids, "{ranges:?}");
            let found = set.sequence_numbers(&session);
            assert_eq!(shown(&found), places, "{ranges:?}");
            assert!(set.uids(&[]).is_empty() && set.sequence_numbers(&[]).is_empty());
        }
    }

    #[test]
    fn ranges_that_touch_are_one() {
        let set = |ranges: &[(u32, u32)]| -> UidSet {
            let ranges = ranges.iter();
            ranges
                .map(|&(from, to)| number(from)..=number(to))
                .collect()
        };
        assert_eq!(shown(&set(&[(5, 6), (1, 2), (3, 3)])), [(1, 3), (5, 6)]);
        assert_eq!(shown(&set(&[(1, 9), (2, 3), (9, 10)])), [(1, 10)]);
        assert_eq!(shown(&set(&[(7, 6), (1, 1)])), [(1, 1)]);
        let end = u32::MAX;
        assert_eq!(shown(&set(&[(end, end), (1, end)])), [(1, end)]);
        let uids: UidSet = [4, 1, 2, 4].map(number).into_iter().collect();
        assert_eq!(shown(&uids), [(1, 2), (4, 4)]);
        let held: Vec<u32> = (1..9).filter(|&uid| uids.contains(number(uid))).collect();
        assert_eq!(held, [1, 2, 4]);
    }
}

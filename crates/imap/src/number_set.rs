//! The messages a command names, by their sequence numbers or their UIDs.

use tabellarius_types::limits::IMAP_SET_RANGES_MAX;

/// A `sequence-set` (RFC 3501). What it holds is bounded by the distinct
/// numbers in it, not by how often they are written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NumberSet {
    /// The first and the last number of each range. Once the set is read they
    /// are in order, and none touches the next one.
    ranges: Vec<(u32, u32)>,
    /// The other ends of the ranges with a `*`, the lowest and the highest.
    /// The lowest is above the highest when `*` stands alone.
    star: Option<(u32, u32)>,
}

/// The set has more ranges than are taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyRanges;

/// One end of a range; nothing for `*`.
pub type End = Option<u32>;

impl NumberSet {
    /// The set of `ranges`, whose ends come in any order.
    pub fn of(ranges: impl IntoIterator<Item = (End, End)>) -> Result<Self, TooManyRanges> {
        let mut set = Self::default();
        for (first, last) in ranges {
            set.add(first, last)?;
        }
        set.finish()?;
        Ok(set)
    }

    pub(crate) fn add(&mut self, first: End, last: End) -> Result<(), TooManyRanges> {
        match (first, last) {
            (Some(first), Some(last)) => {
                // Merged before it would grow.
                if self.ranges.len() == self.ranges.capacity() {
                    self.merge();
                    if self.ranges.len() > IMAP_SET_RANGES_MAX {
                        return Err(TooManyRanges);
                    }
                }
                self.ranges.push((first.min(last), first.max(last)));
            }
            (one, other) => {
                let (lowest, highest) = self.star.unwrap_or((u32::MAX, 0));
                self.star = Some(match one.or(other) {
                    Some(end) => (lowest.min(end), highest.max(end)),
                    None => (lowest, highest),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), TooManyRanges> {
        self.merge();
        self.ranges.shrink_to_fit();
        if self.ranges.len() > IMAP_SET_RANGES_MAX {
            return Err(TooManyRanges);
        }
        Ok(())
    }

    fn merge(&mut self) {
        self.ranges.sort_unstable();
        self.ranges.dedup_by(|next, before| {
            let touches = next.0 <= before.1.saturating_add(1);
            if touches {
                before.1 = before.1.max(next.1);
            }
            touches
        });
    }

    /// The ranges, `*` being `last`: the highest number there is.
    fn up_to(mut self, last: u32) -> Vec<(u32, u32)> {
        if let Some((lowest, highest)) = self.star {
            self.ranges.push((lowest.min(last), highest.max(last)));
            self.merge();
        }
        self.ranges
    }

    /// The places in `uids`, which are in order, of the messages it names by
    /// their sequence numbers. Nothing when it names one there is not.
    pub(crate) fn places_by_number(self, uids: &[u32]) -> Option<Places> {
        let count = u32::try_from(uids.len()).ok()?;
        let mut ranges = self.up_to(count);
        let is_there = |(first, last): &(u32, u32)| *first > 0 && *last <= count;
        if !ranges.iter().all(is_there) {
            return None;
        }
        for (first, _) in &mut ranges {
            *first -= 1;
        }
        Some(Places::of(ranges))
    }

    /// The same by their UIDs. One that is not there is passed over.
    pub(crate) fn places_by_uid(self, uids: &[u32]) -> Places {
        let Some(last) = uids.last() else {
            return Places::of(Vec::new());
        };
        let mut ranges = self.up_to(*last);
        ranges.retain_mut(|(first, last)| {
            let start = uids.partition_point(|uid| uid < first);
            let end = uids.partition_point(|uid| uid <= last);
            // A Mailbox has fewer messages than there are UIDs.
            (*first, *last) = (start as u32, end as u32);
            start < end
        });
        Places::of(ranges)
    }
}

/// Places in a list, each once and in order.
#[derive(Debug)]
pub(crate) struct Places {
    /// The first place of each range, and the one after its last.
    ranges: std::vec::IntoIter<(u32, u32)>,
    current: std::ops::Range<u32>,
}

impl Places {
    fn of(ranges: Vec<(u32, u32)>) -> Self {
        Self {
            ranges: ranges.into_iter(),
            current: 0..0,
        }
    }
}

impl Iterator for Places {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        loop {
            if let Some(place) = self.current.next() {
                return Some(place as usize);
            }
            let (first, end) = self.ranges.next()?;
            self.current = first..end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ranges: &[(End, End)]) -> NumberSet {
        NumberSet::of(ranges.iter().copied()).expect("few ranges")
    }

    /// Against the definition of a set, over every small one.
    #[test]
    fn a_set_names_what_it_is_defined_to() {
        let ends = [None, Some(1), Some(2), Some(3), Some(5), Some(9)];
        let one = || ends.iter().flat_map(|a| ends.iter().map(move |b| (*a, *b)));
        for uids in [&[][..], &[3], &[1, 2, 3], &[2, 5, 8, 9]] {
            for first in one() {
                for second in one() {
                    let ranges = [first, second];
                    let holds = |number: u32, star: u32| {
                        ranges.iter().any(|(a, b)| {
                            let (a, b) = (a.unwrap_or(star), b.unwrap_or(star));
                            (a.min(b)..=a.max(b)).contains(&number)
                        })
                    };
                    let last = uids.last().copied().unwrap_or(0);
                    let expected: Vec<usize> = (0..uids.len())
                        .filter(|place| holds(uids[*place], last))
                        .collect();
                    let by_uid: Vec<_> = set(&ranges).places_by_uid(uids).collect();
                    assert_eq!(by_uid, expected, "{ranges:?} of {uids:?}");

                    let count = uids.len() as u32;
                    let is_past = holds(0, count) || (count + 1..20).any(|n| holds(n, count));
                    let expected = (!is_past).then(|| {
                        (0..uids.len())
                            .filter(|place| holds(*place as u32 + 1, count))
                            .collect::<Vec<_>>()
                    });
                    let by_number = set(&ranges).places_by_number(uids);
                    assert_eq!(by_number.map(Iterator::collect), expected, "{ranges:?}");
                }
            }
        }
    }

    #[test]
    fn a_number_written_often_takes_the_room_of_one() {
        let again = std::iter::repeat_n([(Some(1), Some(1)), (Some(3), Some(3))], 1 << 16);
        let set = NumberSet::of(again.flatten()).expect("two ranges");
        assert_eq!((set.ranges.len(), set.ranges.capacity()), (2, 2));
        let apart = |count: usize| {
            NumberSet::of((1..=count as u32).rev().map(|n| (Some(2 * n), Some(2 * n))))
        };
        assert!(apart(IMAP_SET_RANGES_MAX).is_ok());
        assert_eq!(apart(IMAP_SET_RANGES_MAX + 1), Err(TooManyRanges));
    }
}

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

    /// The same for UIDs. A range that starts past `last` names `last` alone:
    /// no message has the UIDs between them, and one that comes later is not
    /// meant.
    fn uids_up_to(mut self, last: u32) -> Vec<(u32, u32)> {
        if let Some((lowest, _)) = self.star.take() {
            self.ranges.push((lowest.min(last), last));
            self.merge();
        }
        self.ranges
    }

    /// Whether what it names depends on the messages there are.
    pub(crate) fn has_star(&self) -> bool {
        self.star.is_some()
    }

    /// The UIDs it names in a Mailbox whose highest one is `last`.
    pub(crate) fn numbers(self, last: u32) -> Numbers {
        Numbers(self.uids_up_to(last))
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

    /// The same by their UIDs, in a Mailbox whose highest one is `last`, which
    /// may not be in `uids` yet. One that is not there is passed over.
    pub(crate) fn places_by_uid(self, uids: &[u32], last: u32) -> Places {
        let mut ranges = self.uids_up_to(last);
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

/// The numbers of a set.
pub(crate) struct Numbers(Vec<(u32, u32)>);

impl Numbers {
    /// Every number.
    pub(crate) fn all() -> Self {
        Self(vec![(1, u32::MAX)])
    }

    /// The numbers from `from` to `to` that are not in `present`, which is in
    /// order: `most` ranges at most, and where to go on from. It costs what is
    /// `present` and the ranges of the set, however long these are.
    pub(crate) fn absent_from(
        &self,
        present: &[u32],
        from: u32,
        to: u32,
        most: usize,
    ) -> (Vec<(u32, u32)>, Option<u32>) {
        let mut absent = Vec::new();
        let start = self.0.partition_point(|(_, last)| *last < from);
        for &(first, last) in &self.0[start..] {
            let (mut first, last) = (first.max(from), last.min(to));
            let there = present.partition_point(|number| *number < first);
            for &number in &present[there..] {
                if number > last || first > last {
                    break;
                }
                if first < number {
                    if absent.len() == most {
                        return (absent, Some(first));
                    }
                    absent.push((first, number - 1));
                }
                match number.checked_add(1) {
                    Some(next) => first = next,
                    None => return (absent, None),
                }
            }
            if first <= last {
                if absent.len() == most {
                    return (absent, Some(first));
                }
                absent.push((first, last));
            }
        }
        (absent, None)
    }

    pub(crate) fn has(&self, number: u32) -> bool {
        let next = self.0.partition_point(|(_, last)| *last < number);
        self.0.get(next).is_some_and(|(first, _)| *first <= number)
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

impl Places {
    /// Whether `place` is one of them. None was taken yet.
    pub(crate) fn has(&self, place: usize) -> bool {
        let ranges = self.ranges.as_slice();
        let next = ranges.partition_point(|(_, end)| *end as usize <= place);
        ranges
            .get(next)
            .is_some_and(|(first, _)| *first as usize <= place)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.current.is_empty() && self.ranges.as_slice().is_empty()
    }

    /// The first and the last place of each range that is left.
    pub(crate) fn into_ranges(self) -> impl Iterator<Item = (usize, usize)> {
        let current = (self.current.start, self.current.end);
        std::iter::once(current)
            .chain(self.ranges)
            .filter(|(first, end)| first < end)
            .map(|(first, end)| (first as usize, end as usize - 1))
    }

    /// How many are left.
    pub(crate) fn len(&self) -> usize {
        let later = self.ranges.as_slice().iter();
        self.current.len()
            + later
                .map(|(first, end)| (end - first) as usize)
                .sum::<usize>()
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
                    let known = uids.last().copied().unwrap_or(0);
                    // The last message may be one the client was not told of.
                    for last in [known, known + 1, known + 6] {
                        let written = |number: u32| {
                            ranges.iter().any(|ends| {
                                matches!(ends, (Some(a), Some(b))
                                    if (a.min(b)..=a.max(b)).contains(&&number))
                            })
                        };
                        let numbers = set(&ranges).numbers(last);
                        for number in 1..20 {
                            let expected = if number <= last {
                                holds(number, last)
                            } else {
                                written(number)
                            };
                            assert_eq!(numbers.has(number), expected, "{ranges:?} {last}");
                        }
                        let expected: Vec<usize> = (0..uids.len())
                            .filter(|place| holds(uids[*place], last))
                            .collect();
                        let by_uid: Vec<_> = set(&ranges).places_by_uid(uids, last).collect();
                        assert_eq!(by_uid, expected, "{ranges:?} of {uids:?}");
                        let mut places = set(&ranges).places_by_uid(uids, last);
                        for left in (0..=expected.len()).rev() {
                            assert_eq!(places.len(), left, "{ranges:?} of {uids:?}");
                            places.next();
                        }
                    }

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

    /// Every UID of a set without a message is told once, however few ranges
    /// are given at a time.
    #[test]
    fn what_is_absent_is_given_in_as_many_steps_as_it_takes() {
        let whole = [(1, u32::MAX)];
        let sets: [&[(u32, u32)]; 4] = [&whole, &[(4, 6)], &[(2, 2), (5, 5), (7, 30)], &[]];
        for known in sets {
            for present in [&[][..], &[1], &[2, 3, 7], &[5, 12], &[1, 3, 5, 7, 9]] {
                for (from, to) in [(1, 12), (3, 12), (12, 12), (13, 12), (1, 0)] {
                    for most in 1..4 {
                        let numbers = Numbers(known.to_vec());
                        let (mut told, mut next) = (Vec::new(), Some(from));
                        while let Some(from) = next {
                            let (absent, more) = numbers.absent_from(present, from, to, most);
                            assert!(absent.len() <= most);
                            told.extend(absent.into_iter().flat_map(|(first, last)| first..=last));
                            next = more;
                        }
                        let expected: Vec<u32> = (from..=to)
                            .filter(|uid| numbers.has(*uid) && !present.contains(uid))
                            .collect();
                        assert_eq!(told, expected, "{known:?} {present:?} {from}:{to}");
                    }
                }
            }
        }
        // It costs no more than what is there.
        let last = [u32::MAX];
        let absent = Numbers::all().absent_from(&last, 1, u32::MAX, 9);
        assert_eq!(absent, (vec![(1, u32::MAX - 1)], None));
    }

    #[test]
    fn places_are_ranges_until_they_are_taken() {
        let ranges = [(Some(1), Some(3)), (Some(5), Some(5)), (Some(8), None)];
        let mut places = set(&ranges).places_by_number(&[0; 9]).expect("all there");
        for place in 0..12 {
            assert_eq!(places.has(place), [0, 1, 2, 4, 7, 8].contains(&place));
        }
        places.next();
        let left: Vec<_> = places.into_ranges().collect();
        assert_eq!(left, [(1, 2), (4, 4), (7, 8)]);
        let mut all = set(&ranges[1..2]).places_by_number(&[0; 9]).expect("there");
        assert!(!all.is_empty());
        all.next();
        assert!(all.is_empty());
        assert_eq!(all.into_ranges().count(), 0);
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

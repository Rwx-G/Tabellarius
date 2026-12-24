//! The messages a command names, by their sequence numbers or their UIDs.

use std::ops::Range;
use std::sync::Arc;

use tabellarius_types::limits::IMAP_SET_RANGES_MAX;

use crate::marks::Marks;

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
    /// Whether `$` is in it: the messages of the last result that was saved
    /// (RFC 5182).
    has_saved: bool,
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

    /// Adds `$`.
    pub(crate) fn add_saved(&mut self) {
        self.has_saved = true;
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

    /// Whether `$` is in it.
    pub(crate) fn names_saved(&self) -> bool {
        self.has_saved
    }

    /// The ranges of places it may turn into at most, `saved` being what `$`
    /// is.
    pub(crate) fn ranges_at_most(&self, saved: &Marks) -> usize {
        let of_saved = if self.has_saved {
            saved.runs().count()
        } else {
            0
        };
        self.ranges.len() + usize::from(self.has_star()) + of_saved
    }

    /// The UIDs it names in a Mailbox whose highest one is `last`.
    pub(crate) fn numbers(self, last: u32) -> Numbers {
        Numbers {
            has_saved: self.has_saved,
            ranges: self.uids_up_to(last),
        }
    }

    /// The places in `uids`, which are in order, of the messages it names by
    /// their sequence numbers, `saved` being those of `$`. Nothing when it
    /// names one there is not.
    pub(crate) fn places_by_number(self, uids: &[u32], saved: &Arc<Marks>) -> Option<Places> {
        let count = u32::try_from(uids.len()).ok()?;
        let saved = self.has_saved.then_some(saved);
        let mut ranges = self.up_to(count);
        let is_there = |(first, last): &(u32, u32)| *first > 0 && *last <= count;
        if !ranges.iter().all(is_there) {
            return None;
        }
        for (first, _) in &mut ranges {
            *first -= 1;
        }
        Some(Places::of(ranges, saved))
    }

    /// The same for a search, where a number is a condition: one there is not
    /// is that of no message.
    pub(crate) fn places_searched(self, uids: &[u32], saved: &Arc<Marks>) -> Places {
        // A Mailbox has fewer messages than there are UIDs.
        let count = uids.len() as u32;
        let saved = self.has_saved.then_some(saved);
        let mut ranges = self.up_to(count);
        ranges.retain_mut(|(first, last)| {
            *first = first.saturating_sub(1);
            *last = (*last).min(count);
            first < last
        });
        Places::of(ranges, saved)
    }

    /// The same by their UIDs, in a Mailbox whose highest one is `last`, which
    /// may not be in `uids` yet. One that is not there is passed over.
    pub(crate) fn places_by_uid(self, uids: &[u32], last: u32, saved: &Arc<Marks>) -> Places {
        let saved = self.has_saved.then_some(saved);
        let mut ranges = self.uids_up_to(last);
        ranges.retain_mut(|(first, last)| {
            let start = uids.partition_point(|uid| uid < first);
            let end = uids.partition_point(|uid| uid <= last);
            // A Mailbox has fewer messages than there are UIDs.
            (*first, *last) = (start as u32, end as u32);
            start < end
        });
        Places::of(ranges, saved)
    }
}

/// The numbers of a set.
pub(crate) struct Numbers {
    ranges: Vec<(u32, u32)>,
    has_saved: bool,
}

impl Numbers {
    /// Every number.
    pub(crate) fn all() -> Self {
        Self {
            ranges: vec![(1, u32::MAX)],
            has_saved: false,
        }
    }

    /// The numbers from `from` to `to` that are not in `present`, which is in
    /// order: `most` ranges at most, and where to go on from. It costs what is
    /// `present` and the ranges of the set, however long these are. Those of `$`
    /// are all present.
    pub(crate) fn absent_from(
        &self,
        present: &[u32],
        from: u32,
        to: u32,
        most: usize,
    ) -> (Vec<(u32, u32)>, Option<u32>) {
        let mut absent = Vec::new();
        let start = self.ranges.partition_point(|(_, last)| *last < from);
        for &(first, last) in &self.ranges[start..] {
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

    /// Whether `number` is one of them. `is_saved` says whether it is that of a
    /// message of `$`.
    pub(crate) fn has(&self, number: u32, is_saved: impl FnOnce(u32) -> bool) -> bool {
        let next = self.ranges.partition_point(|(_, last)| *last < number);
        let next = self.ranges.get(next);
        next.is_some_and(|(first, _)| *first <= number) || self.has_saved && is_saved(number)
    }
}

/// Places in a list, each once and in order.
#[derive(Debug)]
pub(crate) struct Places {
    /// The first place of each range, and the one after its last.
    ranges: std::vec::IntoIter<(u32, u32)>,
    current: Range<u32>,
    /// Those of `$`, which the session has: they may be anywhere, and as ranges
    /// would take many times the room.
    saved: Option<Arc<Marks>>,
    /// Where the next one of `$` is looked for.
    from: usize,
    left: usize,
}

impl Places {
    /// The places in `ranges`, which are in order and apart, and those of `$`.
    fn of(ranges: Vec<(u32, u32)>, saved: Option<&Arc<Marks>>) -> Self {
        let named: usize = ranges
            .iter()
            .map(|(first, end)| (end - first) as usize)
            .sum();
        let of_saved = saved.map_or(0, |saved| {
            let twice = ranges.iter().map(|(first, end)| {
                let (first, end) = (*first as usize, *end as usize);
                saved.count_in(first..end)
            });
            saved.count() - twice.sum::<usize>()
        });
        Self {
            ranges: ranges.into_iter(),
            current: 0..0,
            saved: saved.map(Arc::clone),
            from: 0,
            left: named + of_saved,
        }
    }

    /// Whether `place` is one of them. None was taken yet.
    pub(crate) fn has(&self, place: usize) -> bool {
        let ranges = self.ranges.as_slice();
        let next = ranges.partition_point(|(_, end)| *end as usize <= place);
        let next = ranges.get(next);
        next.is_some_and(|(first, _)| *first as usize <= place)
            || self
                .saved
                .as_ref()
                .is_some_and(|saved| saved.contains(place))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.left == 0
    }

    /// The first and the last place of each range that is left.
    pub(crate) fn into_ranges(mut self) -> impl Iterator<Item = (usize, usize)> {
        let mut next = self.next();
        std::iter::from_fn(move || {
            let first = next?;
            let mut last = first;
            loop {
                next = self.next();
                if next != Some(last + 1) {
                    return Some((first, last));
                }
                last += 1;
            }
        })
    }

    /// How many are left.
    pub(crate) fn len(&self) -> usize {
        self.left
    }

    /// Ranges that hold them all together, before any is taken: those of `$`
    /// after the others.
    pub(crate) fn ranges(&self) -> impl Iterator<Item = Range<usize>> + '_ {
        let named = self.ranges.as_slice().iter();
        let saved = self.saved.iter().flat_map(|saved| saved.runs());
        named
            .map(|(first, end)| *first as usize..*end as usize)
            .chain(saved)
    }
}

impl Iterator for Places {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while self.current.is_empty()
            && let Some((first, end)) = self.ranges.next()
        {
            self.current = first..end;
        }
        let named = (!self.current.is_empty()).then_some(self.current.start as usize);
        let saved = self.saved.as_ref().and_then(|saved| saved.next(self.from));
        let place = named.into_iter().chain(saved).min()?;
        if named == Some(place) {
            self.current.start += 1;
        }
        self.from = place + 1;
        self.left -= 1;
        Some(place)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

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
                            assert_eq!(
                                numbers.has(number, |_| true),
                                expected,
                                "{ranges:?} {last}"
                            );
                        }
                        let expected: Vec<usize> = (0..uids.len())
                            .filter(|place| holds(uids[*place], last))
                            .collect();
                        let by_uid: Vec<_> = set(&ranges)
                            .places_by_uid(uids, last, &Arc::default())
                            .collect();
                        assert_eq!(by_uid, expected, "{ranges:?} of {uids:?}");
                        let mut places = set(&ranges).places_by_uid(uids, last, &Arc::default());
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
                    let by_number = set(&ranges).places_by_number(uids, &Arc::default());
                    assert_eq!(by_number.map(Iterator::collect), expected, "{ranges:?}");
                    let searched = set(&ranges).places_searched(uids, &Arc::default());
                    let expected: Vec<_> = (0..uids.len())
                        .filter(|place| holds(*place as u32 + 1, count))
                        .collect();
                    assert_eq!(searched.collect::<Vec<_>>(), expected, "{ranges:?}");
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
                        let numbers = Numbers {
                            ranges: known.to_vec(),
                            has_saved: false,
                        };
                        let (mut told, mut next) = (Vec::new(), Some(from));
                        while let Some(from) = next {
                            let (absent, more) = numbers.absent_from(present, from, to, most);
                            assert!(absent.len() <= most);
                            told.extend(absent.into_iter().flat_map(|(first, last)| first..=last));
                            next = more;
                        }
                        let expected: Vec<u32> = (from..=to)
                            .filter(|uid| numbers.has(*uid, |_| false) && !present.contains(uid))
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
        let mut places = set(&ranges)
            .places_by_number(&[0; 9], &Arc::default())
            .expect("all there");
        for place in 0..12 {
            assert_eq!(places.has(place), [0, 1, 2, 4, 7, 8].contains(&place));
        }
        places.next();
        let left: Vec<_> = places.into_ranges().collect();
        assert_eq!(left, [(1, 2), (4, 4), (7, 8)]);
        let mut all = set(&ranges[1..2])
            .places_by_number(&[0; 9], &Arc::default())
            .expect("there");
        assert!(!all.is_empty());
        all.next();
        assert!(all.is_empty());
        assert_eq!(all.into_ranges().count(), 0);

        // Those of `$` are among them, in their order.
        let mut saved = Marks::among(9);
        [0, 3, 6].into_iter().for_each(|place| saved.insert(place));
        let mut set = set(&ranges);
        set.add_saved();
        let places = set.places_by_number(&[0; 9], &Arc::new(saved));
        let mut places = places.expect("all there");
        for place in 0..80 {
            assert_eq!(places.has(place), place < 9 && place != 5);
        }
        places.next();
        let left: Vec<_> = places.into_ranges().collect();
        assert_eq!(left, [(1, 4), (6, 8)]);
    }

    /// Whatever else is in the set, and as the same ranges.
    #[test]
    fn the_messages_saved_are_named_beside_the_others() {
        let uids = [3, 5, 8, 9];
        let mut saved = Marks::among(uids.len());
        [1, 3].into_iter().for_each(|place| saved.insert(place));
        let saved = Arc::new(saved);
        for (ranges, by_number, by_uid) in [
            (&[][..], &[1, 3][..], &[1, 3][..]),
            (&[(Some(1), Some(2))], &[0, 1, 3], &[1, 3]),
            (&[(Some(3), None)], &[1, 2, 3], &[0, 1, 2, 3]),
        ] {
            let with_saved = || {
                let mut set = set(ranges);
                set.add_saved();
                set
            };
            assert_eq!(with_saved().ranges_at_most(&saved), 2 + ranges.len());
            assert_eq!(set(ranges).ranges_at_most(&saved), ranges.len());
            let places = with_saved().places_by_number(&uids, &saved).expect("there");
            assert_eq!(places.len(), by_number.len());
            let as_ranges: BTreeSet<usize> = places.ranges().flatten().collect();
            assert!(as_ranges.iter().eq(by_number));
            assert_eq!(places.collect::<Vec<_>>(), by_number);
            let searched = with_saved().places_searched(&uids, &saved);
            assert_eq!(searched.collect::<Vec<_>>(), by_number);
            let mut places = with_saved().places_by_uid(&uids, 9, &saved);
            for (taken, place) in by_uid.iter().enumerate() {
                assert_eq!(places.len(), by_uid.len() - taken);
                assert_eq!(places.next(), Some(*place));
            }
            assert_eq!(places.next(), None);
            let numbers = with_saved().numbers(9);
            assert!(numbers.has(77, |uid| uid == 77) && !numbers.has(77, |_| false));
        }
        assert!(!set(&[]).numbers(9).has(77, |_| true));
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

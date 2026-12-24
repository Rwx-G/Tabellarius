//! Some of the messages a session shows: what a search found, or what a
//! command names by the last result that was saved.

use std::ops::Range;

/// Places among the messages of a [`View`](crate::view::View), a bit for each
/// message: its size is that of the view, whatever is marked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Marks(Vec<u64>);

const BITS: usize = u64::BITS as usize;

impl Marks {
    /// None yet, among `messages`.
    pub(crate) fn among(messages: usize) -> Self {
        Self(vec![0; messages.div_ceil(BITS)])
    }

    /// The memory those among `messages` take.
    pub(crate) const fn bytes(messages: usize) -> usize {
        messages.div_ceil(BITS) * size_of::<u64>()
    }

    /// Marks `place`, which is one of the messages.
    pub(crate) fn insert(&mut self, place: usize) {
        if let Some(bits) = self.0.get_mut(place / BITS) {
            *bits |= 1 << (place % BITS);
        }
    }

    pub(crate) fn contains(&self, place: usize) -> bool {
        let bits = self.0.get(place / BITS).copied().unwrap_or(0);
        bits & 1 << (place % BITS) != 0
    }

    pub(crate) fn count(&self) -> usize {
        self.0.iter().map(|bits| bits.count_ones() as usize).sum()
    }

    /// How many are among `places`.
    pub(crate) fn count_in(&self, places: Range<usize>) -> usize {
        let before = |place: usize| {
            let whole = self.0.iter().take(place / BITS);
            let whole: usize = whole.map(|bits| bits.count_ones() as usize).sum();
            let last = self.0.get(place / BITS).copied().unwrap_or(0);
            whole + (last & !(u64::MAX << (place % BITS))).count_ones() as usize
        };
        before(places.end) - before(places.start)
    }

    /// The first one at `from` or after it.
    pub(crate) fn next(&self, from: usize) -> Option<usize> {
        self.find(from, |bits| bits)
    }

    pub(crate) fn last(&self) -> Option<usize> {
        let word = self.0.iter().rposition(|bits| *bits != 0)?;
        Some(word * BITS + self.0[word].ilog2() as usize)
    }

    /// The marks that follow one another without a gap, one range for each.
    pub(crate) fn runs(&self) -> impl Iterator<Item = Range<usize>> + '_ {
        let mut from = 0;
        std::iter::from_fn(move || {
            let start = self.next(from)?;
            from = self
                .find(start, |bits| !bits)
                .unwrap_or(self.0.len() * BITS);
            Some(start..from)
        })
    }

    /// The first bit at `from` or after it that `of` has.
    fn find(&self, from: usize, of: fn(u64) -> u64) -> Option<usize> {
        let mut word = from / BITS;
        let mut bits = of(*self.0.get(word)?) & (u64::MAX << (from % BITS));
        while bits == 0 {
            word += 1;
            bits = of(*self.0.get(word)?);
        }
        Some(word * BITS + bits.trailing_zeros() as usize)
    }

    /// What they are once the messages at the places `gone`, in order, are no
    /// more: those after them move down.
    pub(crate) fn without(&self, gone: &[usize]) -> Self {
        let mut left = Self(vec![0; self.0.len()]);
        let (mut from, mut passed) = (0, 0);
        while let Some(place) = self.next(from) {
            from = place + 1;
            while gone.get(passed).is_some_and(|gone| *gone < place) {
                passed += 1;
            }
            if gone.get(passed) != Some(&place) {
                left.insert(place - passed);
            }
        }
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks(among: usize, places: &[usize]) -> Marks {
        let mut marks = Marks::among(among);
        places.iter().for_each(|place| marks.insert(*place));
        marks
    }

    fn places(marks: &Marks) -> Vec<usize> {
        marks.runs().flatten().collect()
    }

    /// Against a list of the same places.
    #[test]
    fn the_places_marked_are_found_whatever_the_words_they_are_in() {
        for among in [1, 63, 64, 65, 200] {
            for step in [1, 2, 3, 63, 64, 65] {
                let expected: Vec<usize> = (0..among).filter(|place| place % step < 2).collect();
                let marks = marks(among, &expected);
                assert_eq!(places(&marks), expected);
                assert_eq!(marks.count(), expected.len());
                assert_eq!(marks.last(), expected.last().copied());
                for place in 0..among + 70 {
                    assert_eq!(marks.contains(place), expected.contains(&place));
                    let next = expected.iter().find(|marked| **marked >= place);
                    assert_eq!(marks.next(place), next.copied());
                }
                let runs: Vec<_> = marks.runs().collect();
                assert!(runs.windows(2).all(|pair| pair[0].end < pair[1].start));
            }
        }
        for none in [Marks::default(), Marks::among(0), Marks::among(99)] {
            assert_eq!((none.count(), none.last(), none.next(0)), (0, None, None));
            assert_eq!(none.runs().next(), None);
        }
    }

    #[test]
    fn the_marks_follow_their_messages_when_others_go() {
        let marked = [0, 2, 3, 62, 64, 65, 130];
        for gone in [
            &[][..],
            &[0],
            &[1],
            &[2, 3],
            &[1, 63, 64, 129],
            &[0, 2, 3, 62, 64, 65, 130],
            &[131],
        ] {
            let left = marked.iter().filter(|place| !gone.contains(place));
            let moved = |place: &usize| place - gone.iter().filter(|gone| *gone < place).count();
            let expected: Vec<usize> = left.map(moved).collect();
            assert_eq!(places(&marks(132, &marked).without(gone)), expected);
        }
    }
}

//! The list of the segments of an index, as FTS5 keeps it in the row 10 of
//! the table `<index>_data`: the record "structure" its source describes. A
//! database written by one version is read by the later ones, so the form does
//! not change. The tests of [`merge`](crate::merge) read those of the bundled
//! version.

use tabellarius_store::DerivedTx;

use crate::family::IndexError;

/// What follows the four bytes of the cookie when each segment says which
/// messages it is from, as those of an index do whose rows can be deleted
/// without their text.
const WITH_ORIGINS: [u8; 4] = [0xff, 0, 0, 1];

#[derive(Debug, PartialEq, Eq)]
struct Segment {
    id: i64,
    /// The first of the transactions its messages come from. With the id it
    /// names a segment for good: FTS5 gives the id of one that is gone to
    /// another, which holds later messages.
    origin: i64,
    /// The pages of the notes about deleted messages.
    deletion_pages: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct Level {
    /// How many of its segments, from the first one, a merge that is under
    /// way reads together.
    read_together: u64,
    segments: Vec<Segment>,
}

pub(crate) struct Segments(Vec<Level>);

impl Segments {
    pub(crate) fn read(tx: &DerivedTx<'_>, index: &str) -> Result<Self, IndexError> {
        let sql = format!("SELECT block FROM {index}_data WHERE id = 10");
        let record: Option<Vec<u8>> = tx.query_optional(&sql, [], |row| row.get(0))?;
        record
            .and_then(|record| Self::parse(&record))
            .ok_or(IndexError::UnreadableSegments)
    }

    fn parse(record: &[u8]) -> Option<Self> {
        let rest = record.get(4..)?;
        let mut numbers = Numbers(match rest.strip_prefix(&WITH_ORIGINS) {
            Some(rest) => rest,
            // One that is empty since it was created.
            None if rest == [0, 0, 0] => return Some(Self(Vec::new())),
            None => return None,
        });
        let levels = numbers.next()?;
        let _segments = numbers.next()?;
        let _writes = numbers.next()?;
        let level = |numbers: &mut Numbers<'_>| {
            let read_together = numbers.next()?;
            let count = numbers.next()?;
            let segments = (0..count).map(|_| {
                let id = numbers.next()?.cast_signed();
                let [_first_page, _last_page, origin, _last_origin] = numbers.array()?;
                let [deletion_pages, _deleted, _entries] = numbers.array()?;
                Some(Segment {
                    id,
                    origin: origin.cast_signed(),
                    deletion_pages,
                })
            });
            Some(Level {
                read_together,
                segments: segments.collect::<Option<_>>()?,
            })
        };
        let levels: Option<Vec<Level>> = (0..levels).map(|_| level(&mut numbers)).collect();
        levels.filter(|_| numbers.0.is_empty()).map(Self)
    }

    /// How many are in the list `record` is: a search opens each of them for
    /// each word. None when it cannot be read, as FTS5 then says.
    pub(crate) fn count_in(record: &[u8]) -> u64 {
        let count = |list: Self| list.0.iter().map(|level| level.segments.len() as u64).sum();
        Self::parse(record).map_or(0, count)
    }

    /// The id and the origin of each segment that holds a deleted message.
    pub(crate) fn with_deletions(&self) -> impl Iterator<Item = (i64, i64)> + '_ {
        let segments = self.0.iter().flat_map(|level| &level.segments);
        segments
            .filter(|segment| segment.deletion_pages > 0)
            .map(|segment| (segment.id, segment.origin))
    }

    /// How many segments a merge that is under way reads together with the
    /// one `id` names with its `origin`: zero when none reads it. `None` when
    /// there is no such segment any more, or one without a deleted message,
    /// which is another one that got the id: merging it would bring nothing,
    /// and might never end.
    pub(crate) fn read_together_with(&self, id: i64, origin: i64) -> Option<u64> {
        self.0.iter().find_map(|level| {
            let place = level.segments.iter().position(|segment| {
                segment.id == id && segment.origin == origin && segment.deletion_pages > 0
            })?;
            Some(if (place as u64) < level.read_together {
                level.read_together
            } else {
                0
            })
        })
    }
}

/// Numbers in the form of SQLite: up to eight bytes of seven bits each, the
/// first ones first, whose top bit says that another follows, then one of
/// eight bits.
struct Numbers<'a>(&'a [u8]);

impl Numbers<'_> {
    fn next(&mut self) -> Option<u64> {
        let mut number = 0;
        for place in 0..9 {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            if place == 8 {
                return Some(number << 8 | u64::from(byte));
            }
            number = number << 7 | u64::from(byte & 0x7f);
            if byte < 0x80 {
                break;
            }
        }
        Some(number)
    }

    fn array<const COUNT: usize>(&mut self) -> Option<[u64; COUNT]> {
        let mut numbers = [0; COUNT];
        for number in &mut numbers {
            *number = self.next()?;
        }
        Some(numbers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_as_sqlite_writes_them() {
        for (bytes, number) in [
            (&[0][..], 0),
            (&[0x7f], 127),
            (&[0x81, 0x00], 128),
            (&[0x81, 0x80, 0x01], 16_385),
            (&[0xff; 9], u64::MAX),
        ] {
            let mut numbers = Numbers(bytes);
            assert_eq!(numbers.next(), Some(number));
            assert!(numbers.0.is_empty());
        }
        assert_eq!(Numbers(&[0x80]).next(), None);
    }

    #[test]
    fn a_list_is_read_whole_or_not_at_all() {
        let mut record = vec![0, 0, 0, 1];
        record.extend(WITH_ORIGINS);
        // Two levels, three segments, nine writes.
        record.extend([2, 3, 9]);
        record.extend([1, 2]);
        record.extend([4, 1, 7, 2, 5, 1, 3, 20]);
        record.extend([5, 1, 7, 8, 8, 1, 2, 20]);
        record.extend([0, 1]);
        record.extend([6, 1, 7, 1, 1, 0, 0, 20]);
        let segments = Segments::parse(&record).expect("a list");
        assert_eq!(
            segments.with_deletions().collect::<Vec<_>>(),
            [(4, 2), (5, 8)]
        );
        assert_eq!(Segments::count_in(&record), 3);
        assert_eq!(segments.read_together_with(4, 2), Some(1));
        assert_eq!(segments.read_together_with(5, 8), Some(0));
        assert_eq!(
            segments.read_together_with(6, 1),
            None,
            "it holds no deleted message"
        );
        assert_eq!(
            segments.read_together_with(4, 6),
            None,
            "its id was used again"
        );

        for end in 0..record.len() {
            assert!(Segments::parse(&record[..end]).is_none(), "{end}");
        }
        record.push(0);
        assert!(Segments::parse(&record).is_none());
    }
}

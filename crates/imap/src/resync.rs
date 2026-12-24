//! What a client that comes back asks of a Mailbox it knew: the parameters of
//! `SELECT` and `EXAMINE` (RFC 7162).

use crate::number_set::NumberSet;
use crate::scanner::Scanner;

/// How much a client is told of the MODSEQs. Each does what the one before
/// does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Awareness {
    /// Nothing but what it asks for.
    #[default]
    None,
    /// Every change comes with its MODSEQ.
    CondStore,
    /// And the messages that left are told by their UIDs.
    QResync,
}

/// The parameters of a `SELECT` or an `EXAMINE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parameters {
    /// `CONDSTORE`.
    pub condstore: bool,
    /// `QRESYNC`.
    pub qresync: Option<Resync>,
}

/// What a client knows of a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resync {
    /// Its UIDVALIDITY.
    pub uid_validity: u32,
    /// The MODSEQ up to which it was told everything.
    pub modseq: u64,
    /// The UIDs it wants to hear of, unless it is all. A set of more ranges
    /// than are taken is all too: what it adds is true, and harms nobody.
    pub known: Option<NumberSet>,
    /// Some messages it knows both the number and the UID of.
    pub sample: Sample,
}

/// Numbers of messages and their UIDs, as ranges in ascending order: the first
/// number goes with the first UID, and so on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// The numbers.
    pub numbers: Vec<(u32, u32)>,
    /// The UIDs.
    pub uids: Vec<(u32, u32)>,
}

impl Sample {
    /// The highest UID that has in `uids`, those of the Mailbox in order, the
    /// number the client knows it by: it was told of everything that left up
    /// to there. It costs no more than the messages there are, however long
    /// the ranges.
    pub(crate) fn last_match(&self, uids: &[u32]) -> Option<u32> {
        let numbers = self.numbers.iter().flat_map(|(first, last)| *first..=*last);
        let known = self.uids.iter().flat_map(|(first, last)| *first..=*last);
        numbers
            .zip(known)
            .map_while(|(number, uid)| Some((uids.get(number as usize - 1)?, uid)))
            .filter(|(there, uid)| *there == uid)
            .last()
            .map(|(_, uid)| uid)
    }
}

impl Parameters {
    /// Reads what follows the name of the Mailbox, to the end of the command.
    pub(crate) fn read(mut rest: Scanner<'_>) -> Option<Self> {
        let mut parameters = Self::default();
        if rest.space().is_some() {
            let count = rest.list(|rest| {
                match rest.atom()?.to_ascii_uppercase().as_str() {
                    "CONDSTORE" if !parameters.condstore => parameters.condstore = true,
                    "QRESYNC" if parameters.qresync.is_none() => {
                        rest.space()?;
                        parameters.qresync = Some(Resync::read(rest)?);
                    }
                    _ => return None,
                }
                Some(())
            })?;
            if count == 0 {
                return None;
            }
        }
        rest.end()?;
        Some(parameters)
    }
}

impl Resync {
    fn read(rest: &mut Scanner<'_>) -> Option<Self> {
        rest.open()?;
        let uid_validity = rest.number_but_zero()?;
        rest.space()?;
        let modseq = rest.modseq()?;
        let (mut known, mut sample) = (None, Sample::default());
        let mut has_more = rest.space().is_some();
        if has_more && !rest.is_at_list() {
            known = rest.known_set()?.ok();
            has_more = rest.space().is_some();
        }
        if has_more {
            rest.open()?;
            sample.numbers = rest.ascending_ranges()?;
            rest.space()?;
            sample.uids = rest.ascending_ranges()?;
            rest.close()?;
        }
        rest.close()?;
        Some(Self {
            uid_validity,
            modseq,
            known,
            sample,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(parameters: &str) -> Option<Parameters> {
        let text = format!("{parameters}\r\n");
        Parameters::read(Scanner::new(text.as_bytes()))
    }

    #[test]
    fn what_a_client_knows_is_read_in_every_form() {
        let known = |ranges: &[(u32, u32)]| {
            let ranges = ranges.iter().map(|(a, b)| (Some(*a), Some(*b)));
            NumberSet::of(ranges).ok()
        };
        for (text, set, numbers, uids) in [
            ("(7 9)", None, vec![], vec![]),
            ("(7 9 1:5,8)", known(&[(1, 5), (8, 8)]), vec![], vec![]),
            ("(7 9 (1,3 2:3))", None, vec![(1, 1), (3, 3)], vec![(2, 3)]),
            (
                "(7 9 4 (1 2))",
                known(&[(4, 4)]),
                vec![(1, 1)],
                vec![(2, 2)],
            ),
            // What does not go up is not looked at, nor what follows.
            (
                "(7 9 (1,3,2,9 5,4))",
                None,
                vec![(1, 1), (3, 3)],
                vec![(5, 5)],
            ),
        ] {
            let resync = Resync {
                uid_validity: 7,
                modseq: 9,
                known: set,
                sample: Sample { numbers, uids },
            };
            for (parameters, condstore) in [
                (format!(" (QRESYNC {text})"), false),
                (format!(" (condstore qresync {text})"), true),
            ] {
                let qresync = Some(resync.clone());
                let expected = Parameters { condstore, qresync };
                assert_eq!(read(&parameters), Some(expected), "{parameters}");
            }
        }
        assert_eq!(read(""), Some(Parameters::default()));
    }

    #[test]
    fn what_the_grammar_does_not_have_is_no_parameter() {
        for text in [
            " ",
            " ()",
            " CONDSTORE",
            " (NEVER)",
            " (CONDSTORE CONDSTORE)",
            " (QRESYNC)",
            " (QRESYNC ())",
            " (QRESYNC (7))",
            " (QRESYNC (0 9))",
            " (QRESYNC (7 0))",
            " (QRESYNC (7 9 ))",
            " (QRESYNC (7 9 *))",
            " (QRESYNC (7 9 1:*))",
            " (QRESYNC (7 9 $))",
            " (QRESYNC (7 9 1:3,$))",
            " (QRESYNC (7 9 (1)))",
            " (QRESYNC (7 9 (1 *)))",
            " (QRESYNC (7 9 (1 2) 3))",
            " (QRESYNC (7 9) QRESYNC (7 9))",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn the_last_pair_that_matches_says_how_far_the_client_was_told() {
        let uids = [3, 6, 9, 12];
        let highest = |numbers: &[(u32, u32)], known: &[(u32, u32)]| {
            let sample = Sample {
                numbers: numbers.to_vec(),
                uids: known.to_vec(),
            };
            sample.last_match(&uids)
        };
        assert_eq!(highest(&[], &[]), None);
        assert_eq!(highest(&[(1, 3)], &[(3, 3), (6, 6), (8, 8)]), Some(6));
        assert_eq!(highest(&[(2, 3)], &[(5, 5), (9, 9)]), Some(9));
        assert_eq!(highest(&[(4, 4)], &[(12, 12), (13, 13)]), Some(12));
        let all = [(1, u32::MAX)];
        assert_eq!(highest(&all, &all), None);
    }
}

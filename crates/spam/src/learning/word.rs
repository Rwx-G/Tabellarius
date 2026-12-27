//! What the User says of a message by moving it, and what is left of all they said.
//!
//! The ops say where a message was to be seen after each of them, so the same log gives
//! the same words whenever it is read, whatever became of the Mailboxes since, and
//! however it is cut in pages. One thing is read beside it: where the filter had put a
//! message that comes out of Trash, or loses a mark, which never changes while the
//! message is there.
//!
//! What a move says may depend on what was said before: a mark that is taken off undoes
//! it. So what is left of a page is what it makes of each thing that may have been said
//! before ([`Says`]), and the same page says the same to the account and to
//! `global.db`, as long as neither let go of what was said for its age or a bound.

use std::collections::BTreeMap;

use tabellarius_store::{MessageMove, Move, PlaceKind, Presence, Seq};
use tabellarius_types::actor::Actor;
use tabellarius_types::id::MessageId;

use crate::decision::Decision;
use crate::statistics::Label;

/// What one move says of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Word {
    /// It was put in Junk.
    Spam,
    /// It was taken out of Junk to be kept.
    Wanted,
    /// It is where mail is kept and no longer in Junk: it is not the spam the User said
    /// it is, if they did.
    NotSpam,
    /// It is in Junk and no longer where mail is kept: it is not wanted, if the User
    /// said so.
    NotWanted,
    /// It is kept again, and has a place in Junk: the User undoes that they junked it,
    /// or, if they had not, does again that they took it out. Where the filter had put it
    /// tells the second from the undo of a move that was not learned ([`Word::given`]).
    KeptAgain,
    /// The same the other way round.
    JunkedAgain,
    /// It was taken out of Trash: what the User called spam is wanted. Of any other
    /// message this says nothing.
    Restored,
    /// The server found that the User kept it, which changes nothing of what they said.
    Kept,
}

/// What `moved` says, when it says something.
///
/// Whatever commands a client has for it, a message that is to be seen where mail is
/// kept and not in Junk is not spam since, and one that is in Junk alone is not wanted.
pub(crate) fn word(moved: &MessageMove) -> Option<Word> {
    use PlaceKind::{Junk, JunkByName, Kept, Trash};
    let is_in = |presence| presence == Presence::Seen;
    let (junk, kept) = (moved.whereabouts.junk, moved.whereabouts.kept);
    let (is_junk, is_kept) = (is_in(junk), is_in(kept));
    let by_place = match (is_junk, is_kept) {
        (true, false) => Some(Word::NotWanted),
        (false, true) => Some(Word::NotSpam),
        _ => None,
    };
    match moved.what {
        Move::Put { from, to: Junk } if is_junk || !is_kept => {
            (from != Some(Junk)).then_some(Word::Spam)
        }
        Move::Put {
            from: Some(Junk),
            to: Kept,
        } if is_kept || !is_junk => Some(Word::Wanted),
        Move::Put {
            from: Some(Trash | JunkByName),
            to: Kept,
        } if is_kept => Some(Word::Restored),
        Move::Put { to: JunkByName, .. } if !is_kept => Some(Word::NotWanted),
        Move::Back(Kept) if junk != Presence::Absent => Some(Word::KeptAgain),
        Move::Back(Junk) if kept != Presence::Absent => Some(Word::JunkedAgain),
        _ => by_place,
    }
}

impl Word {
    /// Whether what it says depends on where the filter had put the message.
    pub(crate) const fn depends_on_the_filter(self) -> bool {
        matches!(self, Self::Restored | Self::KeptAgain | Self::JunkedAgain)
    }

    /// What it says of a message on which the filter decided `decision`.
    ///
    /// Who has a message where the filter had put it corrects nothing by an undo. That
    /// is what is left of a move nothing was learned of, such as one past the bound of a
    /// day: it takes back what was said, and teaches nothing where nothing was.
    pub(crate) const fn given(self, decision: Option<Decision>) -> Self {
        match (self, decision) {
            // The User keeps what the filter had called spam.
            (Self::Restored, Some(Decision::Junk)) => Self::Wanted,
            (Self::KeptAgain, None | Some(Decision::Inbox)) => Self::NotSpam,
            (Self::JunkedAgain, None | Some(Decision::Junk)) => Self::NotWanted,
            _ => self,
        }
    }

    /// Whether it says the same whatever was said before.
    const fn is_whole(self) -> bool {
        matches!(self, Self::Spam | Self::Wanted)
    }

    /// The label of a message that had the label `before`.
    const fn label(self, before: Option<Label>) -> Option<Label> {
        use Label::{Spam, Wanted};
        match (self, before) {
            (Self::Spam, _) | (Self::JunkedAgain, None) => Some(Spam),
            (Self::Wanted, _)
            | (Self::KeptAgain | Self::Kept, None)
            | (Self::Restored, Some(Spam)) => Some(Wanted),
            (Self::NotSpam | Self::KeptAgain, Some(Spam))
            | (Self::NotWanted | Self::JunkedAgain, Some(Wanted)) => None,
            _ => before,
        }
    }
}

/// The labels a message may have had before.
const BEFORE: [Option<Label>; 3] = [None, Some(Label::Spam), Some(Label::Wanted)];

/// Who said something, when and where in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    at_unix_ms: i64,
    by: usize,
    seq: Seq,
    /// Whether it is the server that found the message kept, and no move.
    is_kept: bool,
}

/// What is left of what was said of a message that had one of the labels of [`BEFORE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Says {
    label: Option<Label>,
    /// Where that was said: none as long as nothing was that changes the label.
    place: Option<Place>,
}

impl Says {
    /// What is left after `word`, which is said at `place`. It has the date of what
    /// changed the label, and the position of what said it last: a word that changes
    /// nothing of this one is as if it were not there, however the log is cut.
    fn after(self, word: Word, place: Place) -> Self {
        let label = word.label(self.label);
        let said = match self.place {
            _ if label != self.label => Some(place),
            // The User says what the server only found.
            Some(said) if word.is_whole() && said.is_kept => Some(place),
            Some(said) if word.is_whole() => Some(Place {
                seq: place.seq,
                ..said
            }),
            None if word.is_whole() => Some(place),
            said => said,
        };
        Self { label, place: said }
    }
}

/// What is left of what a page says of a message, given what was said before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Left {
    pub(crate) message: MessageId,
    /// What it is an example of since, if of anything.
    pub(crate) label: Option<Label>,
    /// When that was said (UTC Unix milliseconds).
    pub(crate) at_unix_ms: i64,
    /// Who said it ([`Words::actor`]).
    pub(crate) by: usize,
    /// The position of the last op that changed the label or said it again.
    pub(crate) seq: Seq,
    /// Whether nobody said it: the server found that the message was kept. The word tells
    /// it and not the actor, for a move is one whoever gives the command.
    pub(crate) is_kept: bool,
    /// Whether the page would say something else of the message if it were read again
    /// after this was written.
    pub(crate) is_said_once: bool,
}

/// The last word on each message a part of a log speaks of.
#[derive(Default)]
pub(crate) struct Words {
    last: BTreeMap<MessageId, [Says; BEFORE.len()]>,
    /// Who said something, with their client.
    actors: Vec<Actor>,
}

impl Words {
    /// Adds what `actor` said of `message` in the op at `seq`, which comes after those
    /// before.
    pub(crate) fn add(
        &mut self,
        message: MessageId,
        word: Word,
        (seq, at_unix_ms, actor): (Seq, i64, &Actor),
    ) {
        let place = Place {
            at_unix_ms,
            by: self.number_of(actor),
            seq,
            is_kept: word == Word::Kept,
        };
        let nothing = BEFORE.map(|label| Says { label, place: None });
        let last = self.last.entry(message).or_insert(nothing);
        *last = last.map(|says| says.after(word, place));
    }

    pub(crate) fn len(&self) -> usize {
        self.last.len()
    }

    pub(crate) fn has(&self, message: MessageId) -> bool {
        self.last.contains_key(&message)
    }

    pub(crate) fn actor(&self, by: usize) -> Option<&Actor> {
        self.actors.get(by)
    }

    /// What is left of it all, of messages that had the labels `before` says: nothing of
    /// one of which nothing was said that changes its label or says it again.
    pub(crate) fn left(
        &self,
        before: impl Fn(MessageId) -> Option<Label>,
    ) -> impl Iterator<Item = Left> {
        self.last.iter().filter_map(move |(&message, last)| {
            let of = |label| BEFORE.iter().position(|before| *before == label);
            let says = last.get(of(before(message))?)?;
            let Place {
                at_unix_ms,
                by,
                seq,
                is_kept,
            } = says.place?;
            let again = last.get(of(says.label)?)?;
            Some(Left {
                message,
                label: says.label,
                at_unix_ms,
                by,
                seq,
                is_kept,
                is_said_once: again.label != says.label,
            })
        })
    }

    /// The place of `actor`: that of the op before, most often.
    fn number_of(&mut self, actor: &Actor) -> usize {
        let known = self.actors.iter().rposition(|known| known == actor);
        known.unwrap_or_else(|| {
            self.actors.push(actor.clone());
            self.actors.len() - 1
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_store::Whereabouts;
    use tabellarius_types::actor::Principal;
    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::learning::votes::{golden_samples, tests::commit};
    use crate::test_support::Site;

    const WORDS: [Word; 8] = [
        Word::Spam,
        Word::Wanted,
        Word::NotSpam,
        Word::NotWanted,
        Word::KeptAgain,
        Word::JunkedAgain,
        Word::Restored,
        Word::Kept,
    ];

    fn message(number: u64) -> MessageId {
        MessageId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    fn moved(what: Move, junk: Presence, kept: Presence) -> MessageMove {
        MessageMove {
            message: message(1),
            what,
            whereabouts: Whereabouts { junk, kept },
        }
    }

    #[test]
    fn a_move_says_what_the_table_says() {
        use PlaceKind::{Junk, JunkByName, Kept, Trash};
        use Presence::{Absent, Marked, Seen};
        let put = |from, to| Move::Put { from, to };
        for (what, junk, kept, expected) in [
            (put(Some(Kept), Junk), Seen, Absent, Some(Word::Spam)),
            (put(Some(Kept), Junk), Seen, Seen, Some(Word::Spam)),
            (put(Some(Kept), Junk), Marked, Marked, Some(Word::Spam)),
            (put(Some(Kept), Junk), Marked, Seen, Some(Word::NotSpam)),
            (put(Some(Trash), Junk), Seen, Absent, Some(Word::Spam)),
            (put(None, Junk), Seen, Absent, Some(Word::Spam)),
            (put(Some(Junk), Junk), Seen, Absent, None),
            (put(Some(Junk), Kept), Absent, Seen, Some(Word::Wanted)),
            (put(Some(Junk), Kept), Seen, Seen, Some(Word::Wanted)),
            (put(Some(Junk), Kept), Seen, Marked, Some(Word::NotWanted)),
            // To delete it says nothing, nor does a folder for spam of the client.
            (put(Some(Junk), Trash), Absent, Absent, None),
            (put(Some(Junk), Trash), Absent, Seen, Some(Word::NotSpam)),
            (
                put(Some(Junk), JunkByName),
                Absent,
                Absent,
                Some(Word::NotWanted),
            ),
            (
                put(Some(Kept), JunkByName),
                Absent,
                Absent,
                Some(Word::NotWanted),
            ),
            (
                put(Some(Kept), JunkByName),
                Absent,
                Seen,
                Some(Word::NotSpam),
            ),
            (put(Some(Kept), Trash), Absent, Absent, None),
            (put(Some(Kept), Trash), Seen, Absent, Some(Word::NotWanted)),
            (put(Some(Trash), Kept), Absent, Seen, Some(Word::Restored)),
            (
                put(Some(JunkByName), Kept),
                Absent,
                Seen,
                Some(Word::Restored),
            ),
            (put(Some(Trash), Kept), Seen, Marked, Some(Word::NotWanted)),
            (Move::Left(Junk), Absent, Seen, Some(Word::NotSpam)),
            (Move::Left(Junk), Absent, Absent, None),
            (Move::Left(Junk), Marked, Marked, None),
            (Move::Left(Kept), Seen, Marked, Some(Word::NotWanted)),
            (Move::Left(Kept), Seen, Seen, None),
            (Move::Back(Kept), Seen, Seen, Some(Word::KeptAgain)),
            (Move::Back(Kept), Marked, Seen, Some(Word::KeptAgain)),
            (Move::Back(Kept), Absent, Seen, Some(Word::NotSpam)),
            (Move::Back(Junk), Seen, Marked, Some(Word::JunkedAgain)),
            // It was to be deleted, and is not.
            (Move::Back(Junk), Seen, Absent, Some(Word::NotWanted)),
        ] {
            let moved = moved(what, junk, kept);
            assert_eq!(word(&moved), expected, "{moved:?}");
        }
    }

    /// An undo takes back what was said, and teaches where the User is against the filter
    /// alone.
    #[test]
    fn an_undo_teaches_nothing_the_filter_did_already() {
        use Decision::{Inbox, Junk};
        use Label::{Spam, Wanted};
        for (word, said, taught) in [
            (Word::KeptAgain, Spam, (Junk, Wanted)),
            (Word::JunkedAgain, Wanted, (Inbox, Spam)),
        ] {
            assert!(word.depends_on_the_filter());
            for decision in [None, Some(Inbox), Some(Junk)] {
                let word = word.given(decision);
                assert_eq!(word.label(Some(said)), None);
                let expected = (decision == Some(taught.0)).then_some(taught.1);
                assert_eq!(word.label(None), expected, "{decision:?}");
            }
        }
        for word in WORDS {
            if !word.depends_on_the_filter() {
                assert_eq!(word.given(Some(Junk)), word);
                assert_eq!(word.given(Some(Inbox)), word);
            }
        }
    }

    /// Whatever moved it and whatever was said before: a message that is to be seen in
    /// one of the two is not the other.
    #[test]
    fn where_a_message_is_to_be_seen_is_never_denied() {
        use Presence::{Absent, Marked, Seen};
        let kinds = [
            PlaceKind::Junk,
            PlaceKind::JunkByName,
            PlaceKind::Kept,
            PlaceKind::Trash,
        ];
        let mut all: Vec<Move> = Vec::new();
        for to in kinds {
            all.extend([Move::Left(to), Move::Back(to), Move::Put { from: None, to }]);
            all.extend(kinds.map(|from| Move::Put {
                from: Some(from),
                to,
            }));
        }
        for what in all {
            // These change nothing of what is seen.
            if matches!(what, Move::Put { from: Some(from), to } if from == to) {
                continue;
            }
            for other in [Absent, Marked] {
                for (junk, kept, denied) in
                    [(Seen, other, Label::Wanted), (other, Seen, Label::Spam)]
                {
                    let moved = moved(what, junk, kept);
                    // No op puts a message in a place it is not in, nor leaves the mark
                    // it takes off.
                    let (to, least) = match what {
                        Move::Put { to, .. } => (to, Marked),
                        Move::Back(to) => (to, Seen),
                        Move::Left(_) => (PlaceKind::Trash, Absent),
                    };
                    let is_there = match to {
                        PlaceKind::Junk => junk >= least,
                        PlaceKind::Kept => kept >= least,
                        PlaceKind::Trash | PlaceKind::JunkByName => true,
                    };
                    let word = word(&moved).filter(|_| is_there);
                    for before in BEFORE {
                        if let Some(word) = word {
                            assert_ne!(word.label(before), Some(denied), "{moved:?} {before:?}");
                        }
                    }
                }
            }
        }
    }

    /// However a log is cut, what is left of all its parts, one after the other, is
    /// what is left of it whole: the label, the position of what said it last, and whether
    /// that was a move.
    #[tokio::test]
    async fn a_log_in_parts_says_what_it_says_whole() {
        let user = Actor::new(Principal::LocalPeer { uid: 1 });
        let site = Site::open("parts").await;
        let mut positions = Vec::new();
        for _ in 0..4 {
            positions.push(commit(&site, golden_samples()[2].clone()).await);
        }
        let count = WORDS.len();
        for number in 0..count.pow(4) {
            let words = (0..4).map(|digit| WORDS[number / count.pow(digit) % count]);
            let words: Vec<_> = words.zip(positions.iter().copied()).collect();
            for before in BEFORE {
                // The label since, and the last position and whether the message was only
                // kept, when something was said.
                let after = |(label, last), part: &[(Word, Seq)]| {
                    let mut page = Words::default();
                    for (word, seq) in part {
                        page.add(message(1), *word, (*seq, 1, &user));
                    }
                    let left = page.left(|_| label).next();
                    left.map_or((label, last), |left| {
                        (left.label, Some((left.seq, left.is_kept)))
                    })
                };
                let one_by_one = words.chunks(1).fold((before, None), after);
                for cut in 0..=words.len() {
                    let (first, second) = words.split_at(cut);
                    let in_parts = after(after((before, None), first), second);
                    assert_eq!(in_parts, one_by_one, "{words:?} {cut}");
                }
            }
        }
    }

    /// The date is that of the word that changed something, and the position that of the
    /// last one. What the server found takes nothing from what the User said.
    #[tokio::test]
    async fn a_word_is_dated_by_what_it_changed() {
        let user = Actor::new(Principal::LocalPeer { uid: 1 });
        let system = Actor::new(Principal::System);
        let site = Site::open("positions").await;
        let mut positions = Vec::new();
        for _ in 0..5 {
            positions.push(commit(&site, golden_samples()[2].clone()).await);
        }
        let seq = |number: usize| positions[number - 1];
        let mut words = Words::default();
        let (one, other, third) = (message(1), message(2), message(3));
        words.add(one, Word::Spam, (seq(1), 10, &user));
        words.add(one, Word::Kept, (seq(2), 20, &system));
        words.add(one, Word::Spam, (seq(3), 30, &user));
        words.add(other, Word::Kept, (seq(4), 40, &system));
        words.add(third, Word::NotSpam, (seq(5), 50, &user));
        let left = |before| words.left(move |_| before).collect::<Vec<_>>();
        let of = |message, label, (seq_of, at_unix_ms), by, is_kept| Left {
            message,
            label,
            at_unix_ms,
            by,
            seq: seq(seq_of),
            is_kept,
            is_said_once: false,
        };
        let spam = of(one, Some(Label::Spam), (3, 10), 0, false);
        let kept = of(other, Some(Label::Wanted), (4, 40), 1, true);
        // What changes nothing is not there.
        assert_eq!(left(None), [spam, kept]);
        let taken_back = of(third, None, (5, 50), 0, false);
        assert_eq!(left(Some(Label::Spam)), [spam, taken_back]);
        assert_eq!(left(Some(Label::Wanted)), [spam]);

        // A move is one though the server gives the command, and says what was only found.
        let mut words = Words::default();
        words.add(one, Word::Spam, (seq(1), 10, &system));
        words.add(other, Word::Kept, (seq(2), 20, &system));
        words.add(other, Word::Wanted, (seq(3), 30, &user));
        let left: Vec<_> = words.left(|_| None).collect();
        let spam = of(one, Some(Label::Spam), (1, 10), 0, false);
        let wanted = of(other, Some(Label::Wanted), (3, 30), 1, false);
        assert_eq!(left, [spam, wanted]);

        // A mark that is taken off undoes a word, and would do it again.
        let mut words = Words::default();
        words.add(one, Word::KeptAgain, (seq(1), 10, &user));
        for (before, label, is_said_once) in [
            (Some(Label::Spam), None, true),
            (None, Some(Label::Wanted), false),
        ] {
            let left: Vec<_> = words.left(|_| before).collect();
            let expected = Left {
                is_said_once,
                ..of(one, label, (1, 10), 0, false)
            };
            assert_eq!(left, [expected]);
        }
    }
}

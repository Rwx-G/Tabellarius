//! The text of a message that a search reads.

use std::borrow::Cow;
use std::collections::VecDeque;

use mail_parser::Encoding;
use tabellarius_types::limits::SEARCH_SOURCE_MAX_BYTES;
use tabellarius_types::text::{on_one_line, searched};

use crate::bodies::Budget;
use crate::message::{Content, Message, Part, Source};
use crate::shown::{self, Wanted};

/// Between the texts of two parts.
const SEPARATOR: char = '\n';

/// The text of `message` for a search, at most `max_bytes` of UTF-8, cut
/// between two characters. `bytes` are those [`read`](crate::read()) gave the
/// message for.
///
/// It is made of the plain and HTML texts that are no attachment, HTML
/// without its markup, one line for each part. The messages the message holds
/// count like its own parts, attached or not: those in base64 or in
/// quoted-printable come after everything else. Of a `multipart/alternative`
/// only the first part that shows a text counts, since the others say the
/// same. Runs of white space are one space, as in
/// [`Message::preview`](crate::Message::preview). Unlike there, characters that
/// show nothing are left out, as [`searched`] has it, and do not count.
///
/// Of the body of each part, the first
/// [`SEARCH_SOURCE_MAX_BYTES`] are read. Nothing is decoded once the text is
/// long enough, nor past the budget [`Bodies`](crate::Bodies) has.
///
/// The memory in use, `message` included and `bytes` not, stays within what
/// is allowed to the reading,
/// [`mime_read_memory_max_bytes`](tabellarius_types::limits::mime_read_memory_max_bytes).
/// That is not what the process holds: an allocator may keep what the reading
/// freed, and glibc does unless it is tuned not to.
///
/// The names of the files and the addresses are fields of the message.
///
/// ```
/// use tabellarius_mime::{read, searchable_text};
///
/// let mail = b"Content-Type: text/html\n\n<p>See <b>you</b></p><p>there";
/// let message = read(mail);
/// assert_eq!(searchable_text(&message, mail, 100), "See you there");
/// assert_eq!(searchable_text(&message, mail, 5), "See y");
/// ```
pub fn searchable_text(message: &Message, bytes: &[u8], max_bytes: usize) -> String {
    let parts = &message.parts;
    let mut text = String::new();
    let mut budget = Budget::of_size(bytes.len());
    let mut alternatives = Alternatives::of(parts);
    // What waits comes from different bytes of the message, so together it is
    // no longer than the message, and what was searched is dropped.
    let mut waiting = VecDeque::from([(Source::Message, Cow::Borrowed(bytes))]);
    while let Some((source, bytes)) = waiting.pop_front() {
        let own = || (0..parts.len()).filter(|&place| parts[place].source == source);
        for place in own().filter(|&place| shown::is_text(&parts[place])) {
            if alternatives.has_other_than(place) {
                continue;
            }
            let used = match text.len() {
                0 => 0,
                length => length + SEPARATOR.len_utf8(),
            };
            let wanted = Wanted {
                source_max: SEARCH_SOURCE_MAX_BYTES,
                text_max: max_bytes.saturating_sub(used),
                measure: char::len_utf8,
                show: |character| searched(character).and_then(on_one_line),
            };
            if wanted.text_max == 0 {
                return text;
            }
            let Some(start) = shown::text_of(&parts[place], &bytes, wanted, &mut budget) else {
                continue;
            };
            if !start.text.is_empty() {
                if used > 0 {
                    text.push(SEPARATOR);
                }
                text.push_str(&start.text);
                alternatives.choose(place);
            }
            if start.is_cut {
                return text;
            }
        }
        for place in own().filter(|&place| is_encoded_message(&parts[place])) {
            if alternatives.has_other_than(place) {
                continue;
            }
            let part = &parts[place];
            let body = bytes.get(part.body.clone()).unwrap_or_default();
            if let Some(decoded) = budget.decode(&part.encoding, body) {
                let decoded = Cow::Owned(decoded.into_owned());
                waiting.push_back((Source::DecodedBody(place), decoded));
            }
        }
    }
    text
}

fn is_encoded_message(part: &Part) -> bool {
    part.content == Content::Message && part.encoding.decoder() != Encoding::None
}

/// The part each `multipart/alternative` gave its text by.
struct Alternatives<'x> {
    parts: &'x [Part],
    /// By the place of the multipart.
    chosen: Vec<Option<usize>>,
}

impl<'x> Alternatives<'x> {
    fn of(parts: &'x [Part]) -> Self {
        Self {
            parts,
            chosen: vec![None; parts.len()],
        }
    }

    /// The part at `place` and those that hold it, each with its holder.
    fn way_up(parts: &'x [Part], place: usize) -> impl Iterator<Item = (usize, usize)> + use<'x> {
        let above = move |place: usize| {
            // A part comes after its holder: a message that says otherwise is
            // not one this crate gave, and could go round in circles.
            let holder = parts[place].parent.filter(|&holder| holder < place)?;
            Some((place, holder))
        };
        std::iter::successors(above(place), move |&(_, holder)| above(holder))
    }

    /// Whether the part at `place` says what another one said already.
    fn has_other_than(&self, place: usize) -> bool {
        Self::way_up(self.parts, place)
            .any(|(part, holder)| self.chosen[holder].is_some_and(|chosen| chosen != part))
    }

    fn choose(&mut self, place: usize) {
        for (part, holder) in Self::way_up(self.parts, place) {
            if shown::is_multipart(&self.parts[holder], "alternative") {
                self.chosen[holder] = Some(part);
            }
        }
    }
}

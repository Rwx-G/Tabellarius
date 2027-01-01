//! A text without some of the fields of its header, read by pieces.

/// Where the reader of a text is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// At the start of a line of the header. `is_out` says whether the field
    /// before it is left out, and with it each line that goes on with it.
    Start { is_out: bool },
    /// In what may be the name of a field that is left out.
    Name,
    /// In the rest of a line of the header.
    Line { is_out: bool },
    /// Behind the header.
    Body,
}

/// Leaves the fields with some names out of a text that comes in pieces: each
/// line of its header that begins with one of them, in any case, with those it is
/// folded into. The body stays as it is.
///
/// ```
/// use tabellarius_mime::WithoutFields;
///
/// let mut kept = Vec::new();
/// let mut text = WithoutFields::new(&["List-Id"]);
/// text.push(b"To: a\r\nlist-ID : b\r\n\tc\r\nList-Ids: d\r\n\r\nList-Id: e", |piece| {
///     kept.extend_from_slice(piece);
/// });
/// text.end(|piece| kept.extend_from_slice(piece));
/// assert_eq!(kept, b"To: a\r\nList-Ids: d\r\n\r\nList-Id: e");
/// ```
pub struct WithoutFields {
    names: &'static [&'static str],
    place: Place,
    /// What came of a line while it may still be one that is left out: never more
    /// than the longest name.
    held: Vec<u8>,
}

impl WithoutFields {
    /// At the start of a text whose fields `names` are left out.
    pub fn new(names: &'static [&'static str]) -> Self {
        Self {
            names,
            place: Place::Start { is_out: false },
            held: Vec::new(),
        }
    }

    /// Reads `piece`, and gives `take` what stays of the text.
    pub fn push(&mut self, piece: &[u8], mut take: impl FnMut(&[u8])) {
        let mut rest = piece;
        while let Some(&byte) = rest.first() {
            match self.place {
                Place::Body => {
                    take(rest);
                    return;
                }
                Place::Start { is_out } => {
                    self.place = match byte {
                        b' ' | b'\t' => Place::Line { is_out },
                        // The empty line. One that ends without its LF is refused
                        // by whoever sends the text.
                        b'\r' | b'\n' => Place::Body,
                        _ => Place::Name,
                    };
                }
                Place::Name => {
                    let is_blank_or_colon = matches!(byte, b' ' | b'\t' | b':');
                    if is_blank_or_colon && self.is_a_name(|name, held| name.len() == held) {
                        self.held.clear();
                        self.place = Place::Line { is_out: true };
                        continue;
                    }
                    self.held.push(byte);
                    if self.is_a_name(|_, _| true) {
                        rest = &rest[1..];
                        continue;
                    }
                    // The byte is taken with its line.
                    self.held.pop();
                    take(&self.held);
                    self.held.clear();
                    self.place = Place::Line { is_out: false };
                }
                Place::Line { is_out } => {
                    let end = rest.iter().position(|byte| *byte == b'\n');
                    let length = end.map_or(rest.len(), |end| end + 1);
                    let (line, after) = rest.split_at(length);
                    if !is_out {
                        take(line);
                    }
                    if end.is_some() {
                        self.place = Place::Start { is_out };
                    }
                    rest = after;
                }
            }
        }
    }

    /// Gives `take` what is left at the end of the text.
    pub fn end(&self, mut take: impl FnMut(&[u8])) {
        take(&self.held);
    }

    /// Whether what is held starts one of the names whose length, with that of
    /// what is held, `is_right`.
    fn is_a_name(&self, is_right: impl Fn(&str, usize) -> bool) -> bool {
        let held = &self.held[..];
        self.names.iter().any(|name| {
            let start = name.as_bytes().get(..held.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(held))
                && is_right(name, held.len())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: &[&str] = &["List-Unsubscribe", "List-Unsubscribe-Post"];

    fn without(names: &'static [&'static str], pieces: &[&[u8]]) -> String {
        let (mut kept, mut text) = (Vec::new(), WithoutFields::new(names));
        for piece in pieces {
            text.push(piece, |piece| kept.extend_from_slice(piece));
        }
        text.end(|piece| kept.extend_from_slice(piece));
        String::from_utf8(kept).expect("text")
    }

    #[test]
    fn the_fields_go_however_they_are_written_and_cut() {
        for (text, expected) in [
            ("", ""),
            ("\r\n", "\r\n"),
            ("To: a\r\n\r\nb", "To: a\r\n\r\nb"),
            (
                "List-Unsubscribe: <a>,\r\n <b>\r\n\t<c>\r\nTo: a\r\n\r\n",
                "To: a\r\n\r\n",
            ),
            (
                "To: a\r\nLIST-unsubscribe\t: a\r\nlist-Unsubscribe-Post:\r\n b\r\nCc: c\r\n d\r\n\r\n",
                "To: a\r\nCc: c\r\n d\r\n\r\n",
            ),
            (
                "List-Unsubscribe-Posts: a\r\nList-Unsub: b\r\nX-List-Unsubscribe: c\r\n",
                "List-Unsubscribe-Posts: a\r\nList-Unsub: b\r\nX-List-Unsubscribe: c\r\n",
            ),
            // No field, and some take it for one.
            ("List-Unsubscribe a\r\nTo: b\r\n", "To: b\r\n"),
            // A line that goes on with nothing.
            (" List-Unsubscribe: a\r\n", " List-Unsubscribe: a\r\n"),
            (
                "To: a\r\n\r\nList-Unsubscribe: b\r\n c\r\n",
                "To: a\r\n\r\nList-Unsubscribe: b\r\n c\r\n",
            ),
            ("List-Unsub", "List-Unsub"),
            ("List-Unsubscribe", "List-Unsubscribe"),
            (
                "List-Unsubscribe\r\nTo: b\r\n",
                "List-Unsubscribe\r\nTo: b\r\n",
            ),
        ] {
            let bytes = text.as_bytes();
            for first in 0..=bytes.len() {
                for second in first..=bytes.len() {
                    let pieces = [&bytes[..first], &bytes[first..second], &bytes[second..]];
                    let kept = without(NAMES, &pieces);
                    assert_eq!(kept, expected, "{text:?} cut at {first} and {second}");
                }
            }
            assert_eq!(without(&[], &[bytes]), text);
        }
    }
}

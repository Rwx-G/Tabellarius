//! Comments, quoted texts and angle brackets of a structured header (RFC 5322, section
//! 3.2), found in one pass over the header.

/// The openings of comments, quoted texts and angle brackets of one value.
///
/// One that never ends would hide what follows it, and looking for its end
/// again at each opening would cost more than one pass: after the first one,
/// the openings of its kind are ordinary characters.
#[derive(Default)]
pub(crate) struct Openings {
    comments_stay_open: bool,
    quotes_stay_open: bool,
    angles_stay_open: bool,
}

impl Openings {
    /// The length of the comment that starts `text`, comments inside it
    /// included. `None` when it is not one.
    pub(crate) fn after_comment(&mut self, text: &[u8]) -> Option<usize> {
        if self.comments_stay_open {
            return None;
        }
        let mut depth = 0_usize;
        let end = end_of(text, |byte| {
            match byte {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        self.comments_stay_open = end.is_none();
        end
    }

    /// The length of the quoted text that starts `text`. `None` when it is
    /// not one.
    pub(crate) fn after_quoted(&mut self, text: &[u8]) -> Option<usize> {
        if self.quotes_stay_open {
            return None;
        }
        let mut quotes = 0_usize;
        let end = end_of(text, |byte| {
            quotes += usize::from(byte == b'"');
            quotes == 2
        });
        self.quotes_stay_open = end.is_none();
        end
    }

    /// The length of what is between angle brackets at the start of `text`,
    /// both included. `None` when another one opens first, or none closes
    /// it.
    ///
    /// A backslash hides what follows it, between quotes or not, as it does
    /// for who calls this at the next bracket. So of two brackets in a row
    /// that are asked about, the text between them is quoted for one only,
    /// and no part of the value is read more than a few times.
    pub(crate) fn after_angle(&mut self, text: &[u8]) -> Option<usize> {
        if !self.angles_stay_open {
            let mut is_quoted = false;
            let mut is_escaped = false;
            for (at, &byte) in text.iter().enumerate().skip(1) {
                match byte {
                    _ if is_escaped => is_escaped = false,
                    b'\\' => is_escaped = true,
                    b'"' => is_quoted = !is_quoted,
                    b'>' if !is_quoted => return Some(at + 1),
                    b'<' if !is_quoted => return None,
                    _ => {}
                }
            }
            // A quote that is never closed hides the bracket that is.
            self.angles_stay_open = true;
        }
        let end = 1 + text
            .get(1..)?
            .iter()
            .position(|&byte| matches!(byte, b'<' | b'>'))?;
        (text[end] == b'>').then_some(end + 1)
    }
}

/// The length of `text` up to the first byte that ends it, that one
/// included. Escaped bytes are not asked about.
fn end_of(text: &[u8], mut ends: impl FnMut(u8) -> bool) -> Option<usize> {
    let mut escaped = false;
    for (at, &byte) in text.iter().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            _ if ends(byte) => return Some(at + 1),
            _ => {}
        }
    }
    None
}

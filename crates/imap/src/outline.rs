//! The parts of a message in a few bytes each: what their places and their
//! description need, as the row of the message or a reading of the whole of it
//! has them.

use std::ops::Range;

use tabellarius_store::{MessagePart, PartContent, PartSource};
use tabellarius_types::limits::{MIME_PARTS_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES};

/// A part of a message, as an [`Outline`] has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Part<'a> {
    /// The place of the part it is in.
    pub(crate) parent: Option<usize>,
    pub(crate) content: PartContent,
    /// Whether its two ranges are of the bytes of the message.
    pub(crate) is_in_blob: bool,
    pub(crate) header: Range<u64>,
    pub(crate) body: Range<u64>,
    pub(crate) media_type: &'a str,
    pub(crate) media_subtype: &'a str,
    pub(crate) encoding: &'a str,
    pub(crate) disposition: Option<&'a str>,
}

/// The parts of a message. Many are of the same few types: each text is there
/// once.
#[derive(Debug, Default)]
pub(crate) struct Outline {
    parts: Vec<Packed>,
    /// The texts of the parts, one after the other, and where each ends.
    texts: String,
    ends: Vec<u32>,
}

#[derive(Debug)]
struct Packed {
    /// [`NOWHERE`] for the part at the top.
    parent: u32,
    header: Range<u32>,
    body: Range<u32>,
    /// The places of its type, its subtype, its encoding and its disposition
    /// among the texts, [`NO_TEXT`] for one it does not have.
    texts: [u16; 4],
    content: PartContent,
    is_in_blob: bool,
}

const NO_TEXT: u16 = u16::MAX;

const _: () = assert!(4 * MIME_PARTS_MAX < NO_TEXT as usize, "a text has no place");

const NOWHERE: u32 = u32::MAX;

const _: () = assert!(
    SMTP_MESSAGE_SIZE_MAX_BYTES <= u32::MAX as usize,
    "a place in a message does not fit"
);

fn packed(range: &Range<u64>) -> Range<u32> {
    let place = |place| u32::try_from(place).unwrap_or(u32::MAX);
    place(range.start)..place(range.end)
}

impl Outline {
    /// Of `parts`, the first ones that take no more than `most` bytes: each
    /// comes after the one it is in.
    pub(crate) fn of(parts: &[MessagePart], most: usize) -> Self {
        let mut outline = Self::default();
        for part in parts {
            let texts = [
                Some(&*part.media_type),
                Some(&*part.media_subtype),
                Some(&*part.encoding),
                part.disposition.as_deref(),
            ];
            let packed = Packed {
                parent: part.parent.unwrap_or(NOWHERE),
                header: packed(&part.header),
                body: packed(&part.body),
                texts: texts.map(|text| text.map_or(NO_TEXT, |text| outline.place_of(text))),
                content: part.content,
                is_in_blob: part.source == PartSource::Blob,
            };
            outline.parts.push(packed);
            if outline.bytes() > most {
                outline.parts.pop();
                break;
            }
        }
        outline.parts.shrink_to_fit();
        outline.texts.shrink_to_fit();
        outline.ends.shrink_to_fit();
        outline
    }

    /// The place of `text`, which is added unless it is there.
    fn place_of(&mut self, text: &str) -> u16 {
        let places = 0..self.ends.len() as u16;
        let found = places.into_iter().find(|place| self.text(*place) == text);
        found.unwrap_or_else(|| {
            self.texts.push_str(text);
            self.ends.push(self.texts.len() as u32);
            (self.ends.len() - 1) as u16
        })
    }

    fn text(&self, place: u16) -> &str {
        let place = usize::from(place);
        let before = place
            .checked_sub(1)
            .and_then(|before| self.ends.get(before));
        let start = before.map_or(0, |end| *end as usize);
        let end = self.ends.get(place).map_or(start, |end| *end as usize);
        self.texts.get(start..end).unwrap_or_default()
    }

    fn bytes(&self) -> usize {
        self.parts.len() * size_of::<Packed>() + self.texts.len() + size_of_val(&*self.ends)
    }

    pub(crate) fn len(&self) -> usize {
        self.parts.len()
    }

    pub(crate) fn get(&self, place: usize) -> Option<Part<'_>> {
        let part = self.parts.get(place)?;
        let [media_type, media_subtype, encoding, disposition] = part.texts;
        let unpacked = |range: &Range<u32>| u64::from(range.start)..u64::from(range.end);
        Some(Part {
            parent: (part.parent != NOWHERE).then_some(part.parent as usize),
            content: part.content,
            is_in_blob: part.is_in_blob,
            header: unpacked(&part.header),
            body: unpacked(&part.body),
            media_type: self.text(media_type),
            media_subtype: self.text(media_subtype),
            encoding: self.text(encoding),
            disposition: (disposition != NO_TEXT).then(|| self.text(disposition)),
        })
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_delivery::read_message;
    use tabellarius_types::limits::IMAP_OUTLINE_MAX_BYTES;

    use super::*;

    /// The parts of a message with as many of `parts` as are read of one.
    fn with_parts(parts: &[&str]) -> Vec<MessagePart> {
        let header = "Content-Type: multipart/mixed; boundary=b\r\n\r\n";
        let mut mail = header.to_owned();
        for part in parts.iter().cycle().take(MIME_PARTS_MAX) {
            mail.push_str(&format!(
                "--b\r\n{part}\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n"
            ));
        }
        mail.push_str("--b--\r\n");
        let parts = read_message(mail.as_bytes()).details.parts;
        assert_eq!(parts.len(), MIME_PARTS_MAX);
        parts
    }

    /// The parts of messages people write, each as many times as it may be
    /// there: all are described.
    #[test]
    fn the_parts_of_any_ordinary_message_are_kept_in_their_room() {
        const WORD: &str =
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        const SHEET: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        let file = |media_type: &str| {
            format!("Content-Type: {media_type}; name=a\r\nContent-Disposition: attachment")
        };
        let files = ["application/pdf", "application/octet-stream", WORD, SHEET].map(file);
        let picture = "Content-Type: image/png; name=a.png\r\nContent-Disposition: inline\r\n\
            Content-ID: <image001.png@01DB1234.ABCD5678>";
        let mut every: Vec<&str> = files.iter().map(|file| &**file).collect();
        every.extend([
            picture,
            "Content-Type: text/plain",
            "Content-Type: message/rfc822",
        ]);
        let alone = every.iter().map(std::slice::from_ref);
        for kinds in alone.chain([&every[..]]) {
            let parts = with_parts(kinds);
            let outline = Outline::of(&parts, IMAP_OUTLINE_MAX_BYTES);
            assert_eq!(outline.len(), parts.len(), "{kinds:?}");
            for (place, part) in parts.iter().enumerate() {
                let expected = Part {
                    parent: part.parent.map(|parent| parent as usize),
                    content: part.content,
                    is_in_blob: part.source == PartSource::Blob,
                    header: part.header.clone(),
                    body: part.body.clone(),
                    media_type: &part.media_type,
                    media_subtype: &part.media_subtype,
                    encoding: &part.encoding,
                    disposition: part.disposition.as_deref(),
                };
                assert_eq!(outline.get(place), Some(expected));
            }
            assert_eq!(outline.get(parts.len()), None);
            let few = Outline::of(&parts, 1_000);
            assert!((1..32).contains(&few.len()), "{}", few.len());
        }
    }
}

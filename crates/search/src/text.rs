//! What a message is found by, and the rows it has in the index.

use std::fmt;

use tabellarius_mime::{AddressGroup, FileName, Message, searchable_text};
use tabellarius_query::fold;
use tabellarius_store::DerivedTx;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    SEARCH_BODY_MAX_BYTES, SEARCH_FIELD_MAX_BYTES, SEARCH_INDEX_GATHERED_BYTES,
};

use crate::family::IndexError;

const WRITE_WORDS: &str = "INSERT OR REPLACE INTO search_words
    (rowid, subject, sender, recipients, cc, bcc, attachments, body)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
const WRITE_PARTS: &str = "INSERT OR REPLACE INTO search_parts
    (rowid, subject, sender, recipients, cc, bcc, attachments)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";

/// Between two values of one column. No text that is searched has it, so
/// none is found across two values by its characters.
const SEPARATOR: char = '\n';

/// The text a message is found by, as the index takes it.
///
/// Its `Debug` form gives its length alone.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct IndexedText {
    subject: String,
    sender: String,
    recipients: String,
    cc: String,
    bcc: String,
    attachments: String,
    body: String,
}

impl fmt::Debug for IndexedText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "IndexedText({} bytes)", self.length())
    }
}

impl IndexedText {
    /// The text of `message`, which [`tabellarius_mime::read`] gave for
    /// `bytes`: at most [`SEARCH_BODY_MAX_BYTES`] of its body and
    /// [`SEARCH_FIELD_MAX_BYTES`] of each other column.
    ///
    /// ```
    /// use tabellarius_search::IndexedText;
    ///
    /// let mail = b"Subject: Lunch\n\nAt noon?\n";
    /// let text = IndexedText::of(&tabellarius_mime::read(mail), mail);
    /// assert_eq!(text.length(), "Lunch".len() + "At noon?".len());
    /// ```
    pub fn of(message: &Message, bytes: &[u8]) -> Self {
        let addresses = |groups: &[AddressGroup]| {
            let mut column = Column::default();
            for group in groups {
                if let Some(name) = &group.name {
                    column.add(message, &[name]);
                }
                for mailbox in &group.mailboxes {
                    match (&mailbox.name, &mailbox.address) {
                        (Some(name), Some(address)) => {
                            column.add(message, &[name, " <", address, ">"]);
                        }
                        (Some(text), None) | (None, Some(text)) => column.add(message, &[text]),
                        (None, None) => {}
                    }
                }
            }
            column.0
        };
        let mut subject = Column::default();
        subject.add(message, &[&message.subject]);
        let mut attachments = Column::default();
        for name in message.parts.iter().filter_map(|p| p.file_name.as_ref()) {
            attachments.add(message, &[FileName::as_text(name)]);
        }
        let body = searchable_text(message, bytes, SEARCH_BODY_MAX_BYTES);
        let mut text = Self {
            subject: subject.0,
            sender: addresses(&message.from),
            recipients: addresses(&message.to),
            cc: addresses(&message.cc),
            bcc: addresses(&message.bcc),
            attachments: attachments.0,
            body: match fold(&body) {
                std::borrow::Cow::Owned(folded) => folded,
                std::borrow::Cow::Borrowed(_) => body,
            },
        };
        // It is held until its commit, and its memory is counted by length.
        for column in [
            &mut text.subject,
            &mut text.sender,
            &mut text.recipients,
            &mut text.cc,
            &mut text.bcc,
            &mut text.attachments,
            &mut text.body,
        ] {
            column.shrink_to_fit();
        }
        text
    }

    fn fields(&self) -> [&str; 6] {
        [
            &self.subject,
            &self.sender,
            &self.recipients,
            &self.cc,
            &self.bcc,
            &self.attachments,
        ]
    }

    /// Its length in bytes.
    pub fn length(&self) -> usize {
        self.fields().map(str::len).iter().sum::<usize>() + self.body.len()
    }

    /// The memory it takes until it is in the index: the text, a copy of the
    /// headers for the second table, and what the index gathers of the words
    /// before it writes them.
    pub fn memory(&self) -> usize {
        /// What the index has in memory for each byte of a text whose words
        /// have a few letters, and for each run of three characters, which
        /// starts at every character: an entry takes some 60 bytes.
        const GATHERED: [usize; 2] = [16, 64];
        let headers = self.fields().map(str::len).iter().sum::<usize>();
        let gathered = |text: usize| text.min(SEARCH_INDEX_GATHERED_BYTES);
        let [words, parts] = GATHERED;
        self.length() + headers + gathered(self.length() * words) + gathered(headers * parts)
    }

    /// Writes the rows of `message`, over those it has.
    pub(crate) fn write(&self, tx: &DerivedTx<'_>, message: MessageId) -> Result<(), IndexError> {
        let id = row_id(message);
        let [subject, sender, recipients, cc, bcc, attachments] = self.fields();
        let words = (
            id,
            subject,
            sender,
            recipients,
            cc,
            bcc,
            attachments,
            &self.body,
        );
        tx.execute(WRITE_WORDS, words)?;
        let [subject, sender, recipients, cc, bcc, attachments] = self.fields().map(without_marks);
        let parts = (id, subject, sender, recipients, cc, bcc, attachments);
        tx.execute(WRITE_PARTS, parts)?;
        Ok(())
    }
}

/// The key of a message in the index, which is its key in `messages`.
pub(crate) fn row_id(message: MessageId) -> i64 {
    message.allocated().get().cast_signed()
}

/// The values of one column, folded, within its limit.
#[derive(Default)]
struct Column(String);

impl Column {
    /// Adds the value the `pieces` make, those that `message` shows. One that
    /// does not fit is cut, and nothing comes after it.
    fn add(&mut self, message: &Message, pieces: &[&str]) {
        if !self.0.is_empty() {
            self.push(SEPARATOR.encode_utf8(&mut [0; 4]));
        }
        for piece in pieces {
            self.push(&fold(message.as_searched(piece)));
        }
    }

    fn push(&mut self, text: &str) {
        let left = SEARCH_FIELD_MAX_BYTES - self.0.len();
        self.0.push_str(&text[..text.floor_char_boundary(left)]);
        if left < text.len() {
            // Whatever comes next finds no room.
            self.0.extend(std::iter::repeat_n(
                ' ',
                SEARCH_FIELD_MAX_BYTES - self.0.len(),
            ));
        }
    }
}

/// `text` without the marks written after the letter they are on. The words of
/// the index have none, but its parts keep them: a letter with its accent in
/// one character is the same there as the letter alone, and one followed by
/// its accent would not be.
pub(crate) fn without_marks(text: &str) -> std::borrow::Cow<'_, str> {
    let is_mark = |character: char| matches!(character, '\u{300}'..='\u{36f}');
    if text.contains(is_mark) {
        text.replace(is_mark, "").into()
    } else {
        text.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(mail: &str) -> IndexedText {
        IndexedText::of(&tabellarius_mime::read(mail.as_bytes()), mail.as_bytes())
    }

    #[test]
    fn each_column_has_its_part_of_the_message() {
        let found = text(
            "From: Ann <ann@example.org>\nTo: team: bob@example.org, Eve;\n\
             Cc: \u{153}uvre@example.org\nBcc: x@example.org\nSubject: in\u{202e}voice\n\
             Content-Type: multipart/mixed; boundary=b\n\n\
             --b\n\nHello\n--b\nContent-Disposition: attachment; filename=\"a.pdf\"\n\nz\n\
             --b\nContent-Disposition: attachment; filename=\"b.pdf\"\n\nz\n--b--\n",
        );
        let expected = IndexedText {
            subject: "invoice".to_owned(),
            sender: "Ann <ann@example.org>".to_owned(),
            recipients: "team\nbob@example.org\nEve".to_owned(),
            cc: found.cc.clone(),
            bcc: "x@example.org".to_owned(),
            attachments: "a.pdf\nb.pdf".to_owned(),
            body: "Hello".to_owned(),
        };
        assert_eq!(found.fields(), expected.fields());
        assert_eq!(found, expected);
        assert_eq!(
            format!("{found:?}"),
            format!("IndexedText({} bytes)", found.length())
        );
    }

    #[test]
    fn a_column_past_its_limit_is_cut_and_ends_there() {
        let long = "\u{e9}".repeat(SEARCH_FIELD_MAX_BYTES);
        let mut column = Column::default();
        let message = Message::default();
        column.add(&message, &["a", &long]);
        column.add(&message, &["b"]);
        assert_eq!(column.0.len(), SEARCH_FIELD_MAX_BYTES);
        assert!(!column.0.contains('b'));
    }

    #[test]
    fn a_mark_after_its_letter_is_dropped() {
        assert_eq!(without_marks("re\u{301}union"), "reunion");
        assert_eq!(without_marks("r\u{e9}union"), "r\u{e9}union");
    }
}

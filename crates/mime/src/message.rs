//! What reading a message gives: plain data, without a type of the parser.

use std::collections::BTreeMap;
use std::mem::size_of_val;
use std::ops::Range;

use crate::file::FileNames;

/// What a message says about itself.
///
/// Every text is valid Unicode on one line
/// ([`is_one_line`](tabellarius_types::text::is_one_line)). An absent
/// header, an empty one and one that does not parse all give the empty
/// value of their field.
///
/// A header RFC 5322 (section 3.6) allows once counts by its **last**
/// occurrence, and [`Message::repeated`] names it. DKIM signs the
/// occurrences of a header from the last one up (RFC 6376, section 5.4.2),
/// so a header added above a signed one never replaces it here. The last
/// occurrence is the last one read: when [`Limit::HeaderFields`] stopped the
/// reading, later ones may exist that count nowhere, in
/// [`Message::repeated`] neither.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// The size of the message, in bytes.
    pub size: usize,
    /// `Message-ID`, without its angle brackets.
    pub message_id: Option<String>,
    /// The identifiers of `In-Reply-To`, in order.
    pub in_reply_to: Vec<String>,
    /// The identifiers of `References`, in order: the first one and the
    /// latest ones when there are more than
    /// [`MIME_IDENTIFIERS_MAX`](tabellarius_types::limits::MIME_IDENTIFIERS_MAX).
    pub references: Vec<String>,
    /// `Subject`, decoded.
    pub subject: String,
    /// The subject messages of one thread share: without the prefixes and
    /// suffixes RFC 5256 (section 2.1) removes, nor the prefixes clients
    /// write in other languages, in lower case, so that two of them are
    /// compared as they are.
    pub base_subject: String,
    /// `Date`.
    pub date: Option<Date>,
    /// `From`.
    pub from: Vec<AddressGroup>,
    /// `Sender`.
    pub sender: Vec<AddressGroup>,
    /// `Reply-To`.
    pub reply_to: Vec<AddressGroup>,
    /// `To`.
    pub to: Vec<AddressGroup>,
    /// `Cc`.
    pub cc: Vec<AddressGroup>,
    /// `Bcc`.
    pub bcc: Vec<AddressGroup>,
    /// The headers that must be unique and are not, in the order of
    /// [`Header::ALL`].
    pub repeated: Vec<Header>,
    /// The parts of the message and of the messages it holds, the part at
    /// the top first and each part after the one that holds it. Parts of one
    /// source are in the order of the bytes. Empty when the message has
    /// neither a header nor an empty line to end them.
    pub parts: Vec<Part>,
    /// Whether the message has a file to offer. The parts of a message it
    /// holds do not count, but that message does. Every part is a file
    /// except:
    ///
    /// - a multipart;
    /// - a plain or HTML text without a file name, unless it is an
    ///   attachment ([`Part::disposition`]);
    /// - a direct part of a `multipart/alternative` without a file name,
    ///   such as an invitation, unless it is an attachment;
    /// - the signature of a `multipart/signed`, of PGP or of S/MIME;
    /// - a picture with a content identifier in a message with an HTML text,
    ///   which shows it, unless it is an attachment.
    pub has_attachment: bool,
    /// The start of the text, for a list of messages: runs of white space
    /// are one space. It is that of the first plain or HTML text that shows
    /// something in its first
    /// [`MIME_PREVIEW_SOURCE_MAX_BYTES`](tabellarius_types::limits::MIME_PREVIEW_SOURCE_MAX_BYTES),
    /// attachments and held messages aside.
    pub preview: String,
    /// The bytes reading the message had to decode, at most
    /// [`MIME_DECODED_SIZE_FACTOR`](tabellarius_types::limits::MIME_DECODED_SIZE_FACTOR)
    /// times its size.
    pub decoded_bytes: usize,
    /// The limits that stopped the reading, in the order of [`Limit`]. Empty
    /// when everything was read: see [`Message::is_whole`].
    pub stopped_by: Vec<Limit>,
    /// The texts a search reads otherwise than they are shown, by those: see
    /// [`Message::as_searched`].
    pub searched: BTreeMap<String, String>,
}

impl Message {
    /// Whether everything the message holds was read. When it is not,
    /// [`Message::stopped_by`] says why, and the other fields hold what was
    /// read before.
    pub fn is_whole(&self) -> bool {
        self.stopped_by.is_empty()
    }

    /// How a search reads `shown`, a subject, a name or the name of a file of
    /// this message. A character that turns the text around it, U+202E for
    /// instance, leaves a mark where it is shown, since it could deceive. It
    /// shows nothing, so a word is found though one is in it.
    ///
    /// ```
    /// let mail = "Subject: in\u{202e}voice\n\n";
    /// let message = tabellarius_mime::read(mail.as_bytes());
    /// assert_eq!(message.subject, "in\u{fffd}voice");
    /// assert_eq!(message.as_searched(&message.subject), "invoice");
    /// ```
    pub fn as_searched<'a>(&'a self, shown: &'a str) -> &'a str {
        self.searched.get(shown).map_or(shown, String::as_str)
    }

    /// The memory it takes beside its own size, in bytes: what its texts and
    /// its lists hold.
    ///
    /// ```
    /// let mail = "Subject: Lunch\n\nAt noon";
    /// let message = tabellarius_mime::read(mail.as_bytes());
    /// assert!(message.memory() >= "Lunch".len() + "At noon".len());
    /// ```
    pub fn memory(&self) -> usize {
        let Self {
            size: _,
            message_id,
            in_reply_to,
            references,
            subject,
            base_subject,
            date: _,
            from,
            sender,
            reply_to,
            to,
            cc,
            bcc,
            repeated,
            parts,
            has_attachment: _,
            preview,
            decoded_bytes: _,
            stopped_by,
            searched,
        } = self;
        let texts = [subject, base_subject, preview].map(String::len);
        let identifiers = [in_reply_to, references]
            .map(|list| size_of_val(list.as_slice()) + list.iter().map(String::len).sum::<usize>());
        let addresses = [from, sender, reply_to, to, cc, bcc].map(|groups| {
            let groups_memory = groups.iter().map(AddressGroup::memory).sum::<usize>();
            size_of_val(groups.as_slice()) + groups_memory
        });
        let searched = searched.iter().map(|(shown, searched)| {
            2 * size_of::<(String, String)>() + shown.len() + searched.len()
        });
        length(message_id)
            + texts.iter().sum::<usize>()
            + identifiers.iter().sum::<usize>()
            + addresses.iter().sum::<usize>()
            + size_of_val(repeated.as_slice())
            + size_of_val(parts.as_slice())
            + parts.iter().map(Part::memory).sum::<usize>()
            + size_of_val(stopped_by.as_slice())
            + searched.sum::<usize>()
    }

    /// Follows a change of the header of the message: `added` bytes were put
    /// among its fields, and `removed` bytes of whole fields taken out, none
    /// of those this reading gives. What it says is then what
    /// [`read`](crate::read()) says of the new bytes, without reading them
    /// again.
    ///
    /// ```
    /// let mut message = tabellarius_mime::read(b"A: 1\nB: 2\n\nHello");
    /// message.follow_header(5, 5);
    /// assert_eq!(message, tabellarius_mime::read(b"A: 1\nX: 3\n\nHello"));
    /// ```
    pub fn follow_header(&mut self, added: usize, removed: usize) {
        let moved = |at: usize| (at + added).saturating_sub(removed);
        self.size = moved(self.size);
        for (index, part) in self.parts.iter_mut().enumerate() {
            if part.source != Source::Message {
                continue;
            }
            if index > 0 {
                part.header.start = moved(part.header.start);
            }
            part.header.end = moved(part.header.end);
            part.body = moved(part.body.start)..moved(part.body.end);
        }
    }

    /// The parts the part at `parent` holds, with their places in
    /// [`Message::parts`].
    ///
    /// ```
    /// let mail = b"Content-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b\n\ntwo\n--b--\n";
    /// let message = tabellarius_mime::read(mail);
    /// let children: Vec<usize> = message.children(0).map(|(index, _)| index).collect();
    /// assert_eq!(children, [1, 2]);
    /// ```
    pub fn children(&self, parent: usize) -> impl Iterator<Item = (usize, &Part)> {
        self.parts
            .iter()
            .enumerate()
            .filter(move |(_, part)| part.parent == Some(parent))
    }
}

fn length(text: &Option<String>) -> usize {
    text.as_ref().map_or(0, String::len)
}

/// A limit of [`tabellarius_types::limits`] that stopped the reading of a
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Limit {
    /// The message is longer than the parser can read
    /// ([`MIME_SOURCE_MAX_BYTES`](tabellarius_types::limits::MIME_SOURCE_MAX_BYTES)).
    Size,
    /// The header fields: their number
    /// ([`MIME_HEADER_FIELDS_MAX`](tabellarius_types::limits::MIME_HEADER_FIELDS_MAX)),
    /// the length of one header
    /// ([`MIME_HEADER_BLOCK_MAX_BYTES`](tabellarius_types::limits::MIME_HEADER_BLOCK_MAX_BYTES))
    /// or what they hold
    /// ([`MIME_HEADER_ITEMS_MAX`](tabellarius_types::limits::MIME_HEADER_ITEMS_MAX)).
    /// The fields past the limit are not read. The parts after them are
    /// still found, except those a skipped `Content-Type` described: a part
    /// without one is a text, whatever it holds.
    HeaderFields,
    /// Parts one inside the other
    /// ([`MIME_DEPTH_MAX`](tabellarius_types::limits::MIME_DEPTH_MAX)).
    Depth,
    /// The number of parts
    /// ([`MIME_PARTS_MAX`](tabellarius_types::limits::MIME_PARTS_MAX)).
    Parts,
    /// Encoded messages one inside the other
    /// ([`MIME_ENCODED_NESTING_MAX`](tabellarius_types::limits::MIME_ENCODED_NESTING_MAX)).
    EncodedNesting,
    /// The bytes to decode
    /// ([`MIME_DECODED_SIZE_FACTOR`](tabellarius_types::limits::MIME_DECODED_SIZE_FACTOR)).
    DecodedBytes,
    /// A value that is kept cut, or a list that is kept without some of its
    /// items ([`MIME_TEXT_MAX_BYTES`](tabellarius_types::limits::MIME_TEXT_MAX_BYTES)
    /// and the constants before it), parameters of a part included. Also a
    /// field that was not read, because the parser would take too much
    /// memory or time for its parameters
    /// ([`MIME_HEADER_TEXT_MAX_BYTES`](tabellarius_types::limits::MIME_HEADER_TEXT_MAX_BYTES),
    /// [`MIME_HEADER_FIELD_GROWTH_MAX`](tabellarius_types::limits::MIME_HEADER_FIELD_GROWTH_MAX)):
    /// without its `Content-Type`, a part is a text, whatever it holds. So is
    /// one whose boundary has a line break in it, which none may.
    HeaderValues,
}

/// A header of the message that must be unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Header {
    /// `Date`.
    Date,
    /// `From`.
    From,
    /// `Sender`.
    Sender,
    /// `Reply-To`.
    ReplyTo,
    /// `To`.
    To,
    /// `Cc`.
    Cc,
    /// `Bcc`.
    Bcc,
    /// `Message-ID`.
    MessageId,
    /// `In-Reply-To`.
    InReplyTo,
    /// `References`.
    References,
    /// `Subject`.
    Subject,
}

impl Header {
    /// Every header that must be unique.
    pub const ALL: [Self; 11] = [
        Self::Date,
        Self::From,
        Self::Sender,
        Self::ReplyTo,
        Self::To,
        Self::Cc,
        Self::Bcc,
        Self::MessageId,
        Self::InReplyTo,
        Self::References,
        Self::Subject,
    ];

    /// The name of the header, as RFC 5322 writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Date => "Date",
            Self::From => "From",
            Self::Sender => "Sender",
            Self::ReplyTo => "Reply-To",
            Self::To => "To",
            Self::Cc => "Cc",
            Self::Bcc => "Bcc",
            Self::MessageId => "Message-ID",
            Self::InReplyTo => "In-Reply-To",
            Self::References => "References",
            Self::Subject => "Subject",
        }
    }
}

/// A date a message gives. It is what the sender wrote, true or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    /// Seconds since the Unix epoch.
    pub timestamp: i64,
    /// How far east of UTC the sender's clock was, in minutes.
    pub offset_minutes: i32,
}

/// Mailboxes in a row in an address header: the members of a named group, or
/// those outside any group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressGroup {
    /// The name of the group. `None` for mailboxes outside any group.
    pub name: Option<String>,
    /// The mailboxes, in order.
    pub mailboxes: Vec<Mailbox>,
}

impl AddressGroup {
    fn memory(&self) -> usize {
        let texts = self.mailboxes.iter();
        let texts = texts.map(|mailbox| length(&mailbox.name) + length(&mailbox.address));
        length(&self.name) + size_of_val(self.mailboxes.as_slice()) + texts.sum::<usize>()
    }
}

/// One mailbox of an address header.
///
/// Both fields are `None` for a mailbox that is not valid: one with two
/// addresses, with a comment, a route or white space in its address, with a
/// control character there or one that
/// [shows nothing](tabellarius_types::text::shows_nothing). It keeps its
/// place in the list: a reader that wants one sender sees that there were
/// two, and never gets an address joined or repaired into somebody else's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mailbox {
    /// The name shown for it, decoded. It may look like an address and is
    /// none. One without a domain, such as the `<root>` of a local program,
    /// is given here when no name is beside it: nobody can answer it, and
    /// who lists the senders still has something to show.
    pub name: Option<String>,
    /// The address: one piece of the header, as written, with a local part,
    /// an `@` and a domain. Nothing says that it exists. `None` when the mailbox is a name alone, or when
    /// the address is longer than
    /// [`MIME_IDENTIFIER_MAX_BYTES`](tabellarius_types::limits::MIME_IDENTIFIER_MAX_BYTES).
    pub address: Option<String>,
}

/// What an address header holds, one after the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressEntry {
    /// A group of this name starts, and ends the one before.
    Group(String),
    /// The group ends, if there is one.
    GroupEnd,
    /// One mailbox, of the group that started last unless it ended.
    Mailbox(Mailbox),
}

/// One part of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The part that holds this one, as a place in [`Message::parts`].
    /// `None` for the part at the top.
    pub parent: Option<usize>,
    /// What the part holds.
    pub content: Content,
    /// The type, in lower case, such as `text`. The default of RFC 2045 and
    /// RFC 2046 when the part gives none that parses, a type without a
    /// subtype, or one with a character that shows nothing.
    pub media_type: String,
    /// The subtype, in lower case, such as `plain`.
    pub media_subtype: String,
    /// The `charset` parameter, as written.
    pub charset: Option<String>,
    /// How the body is encoded.
    pub encoding: TransferEncoding,
    /// How the sender wants the part shown.
    pub disposition: Option<Disposition>,
    /// The name the sender gives the file: the first of the parameters
    /// `filename*`, `filename`, `name*` and `name` that is not blank. Of a
    /// header that is repeated the last one counts, and the others only when it
    /// gives no name. A long name is cut before its end, so it keeps its
    /// extension.
    pub file_name: Option<FileName>,
    /// Whether another reader may take another name: two of these parameters
    /// differ, those of repeated headers included, or the one there is is not well written and readers do not
    /// agree on it. A name without quotes may be cut at a character that
    /// needs them, one in sections where a number is missing or a charset is
    /// named again, any one at a NUL; a charset that is not decoded here may
    /// be by others, or be taken for the name; and what is left of an encoded
    /// word may be decoded. Some senders write such names, or add one without
    /// accents to the encoded one; it can also hide what a file is.
    pub file_names_differ: bool,
    /// The ends of all the names and types these headers give, for who judges
    /// the file: [`Part::file_name`] is the first alone.
    pub file_names: FileNames,
    /// `Content-ID`, without its angle brackets.
    pub content_id: Option<String>,
    /// Whether a header that describes the part appears more than once and does
    /// not say the same each time. The last one counts, as for the headers of
    /// [`Message::repeated`].
    pub repeated: bool,
    /// The bytes the ranges of this part count in.
    pub source: Source,
    /// The header fields of the part with the empty line that ends them.
    pub header: Range<usize>,
    /// The body of the part, as transferred.
    pub body: Range<usize>,
}

impl Part {
    fn memory(&self) -> usize {
        let encoding = match &self.encoding {
            TransferEncoding::Other(name) => name.len(),
            _ => 0,
        };
        let disposition = match &self.disposition {
            Some(Disposition::Other(name)) => name.len(),
            _ => 0,
        };
        self.media_type.len()
            + self.media_subtype.len()
            + length(&self.charset)
            + encoding
            + disposition
            + self.file_name.as_ref().map_or(0, |name| name.0.len())
            + self.file_names.memory()
            + length(&self.content_id)
    }
}

/// What a part holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Content {
    /// A body of its own: text, a file, or something that was not opened.
    Leaf,
    /// Other parts.
    Multipart,
    /// A message, whose part at the top is the one child of this part. A
    /// message that [`Limit::Parts`] stopped may lack it.
    Message,
}

/// Where the bytes of a part are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// In the message as it was received.
    Message,
    /// In the decoded body of the part at this place in
    /// [`Message::parts`]: a message somebody attached in base64 or in
    /// quoted-printable. [`Bodies`](crate::Bodies) decodes it.
    DecodedBody(usize),
}

/// How the body of a part is encoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TransferEncoding {
    /// `7bit`, also when the part says nothing.
    SevenBit,
    /// `8bit`.
    EightBit,
    /// `binary`.
    Binary,
    /// `quoted-printable`.
    QuotedPrintable,
    /// `base64`.
    Base64,
    /// Another one, as written. The body is read as it is.
    Other(String),
}

/// How the sender of a part wants it shown.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// Within the message.
    Inline,
    /// As a file to open.
    Attachment,
    /// Another one, as written. RFC 2183 (section 2.8) asks to treat it as
    /// [`Disposition::Attachment`].
    Other(String),
}

/// The name a sender gives a file: a text to show, chosen by somebody else.
///
/// It is never a path. It may hold separators, `..`, a drive or a name a
/// system reserves; whoever writes the file chooses its name on their own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileName(pub(crate) String);

impl FileName {
    /// The name as a text to show.
    ///
    /// ```
    /// let mail = b"Content-Disposition: attachment; filename=\"../../elsewhere/notes.txt\"\n\n";
    /// let message = tabellarius_mime::read(mail);
    /// let name = message.parts[0].file_name.as_ref().expect("a name");
    /// assert_eq!(name.as_text(), "../../elsewhere/notes.txt");
    /// ```
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

//! The reading of a message: one parse per source, a source being the
//! message itself or an encoded message it holds.
//!
//! `mail-parser` opens the encoded messages by itself when asked, but it
//! decodes them before anything can be charged. They are opened here
//! instead, one after the other, within the budget of the message.
//!
//! Two rules bound the memory this takes. The header fields that would cost
//! the parser too much are hidden from it ([`Hidden`]), and what it made of
//! a source is dropped before the next one is parsed. The messages a source
//! holds are decoded together once it is parsed, and it is dropped then. So
//! those that wait to be read come from different bytes of the message:
//! together they are no longer than it is, and no longer than twice that
//! while a source and what it holds are both there.
//!
//! The limits on headers hold for one source, and many sources cost no more
//! than one of their size. What is kept of each part is cut, and all the
//! sources share the limit on parts. The time follows the bytes parsed, and
//! those of the encoded messages are charged to the budget.

use std::collections::VecDeque;
use std::ops::Range;

use mail_parser::{HeaderForm, HeaderName, MessageParser, MessagePart, PartFlags, PartKind};
use tabellarius_types::limits::{
    MIME_DEPTH_MAX, MIME_ENCODED_NESTING_MAX, MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_FIELDS_MAX,
    MIME_HEADER_ITEMS_MAX, MIME_HEADER_TEXT_MAX_BYTES, MIME_HEADER_VALUE_MAX_BYTES, MIME_PARTS_MAX,
    MIME_SOURCE_MAX_BYTES,
};

use crate::bodies::Budget;
use crate::file::extension_of_type;
use crate::file_name::file_name;
use crate::growth::Hidden;
use crate::headers;
use crate::identifiers::identifier_of;
use crate::kept::{self, Stops};
use crate::message::{
    Content, Disposition, Header, Limit, Message, Part, Source, TransferEncoding,
};
use crate::parameters;
use crate::shown;

/// The headers `mail-parser` knows, and keeps or parses unless told
/// otherwise. The few that are needed are parsed here, within limits; the
/// others would only cost memory. Those of `Content-Type`,
/// `Content-Disposition` and `Content-Transfer-Encoding` are always parsed,
/// and its names of vendors count as unknown.
const KNOWN: &[&str] = &[
    "Subject",
    "From",
    "To",
    "Cc",
    "Date",
    "Bcc",
    "Reply-To",
    "Sender",
    "Comments",
    "In-Reply-To",
    "Keywords",
    "Received",
    "Message-ID",
    "References",
    "Return-Path",
    "MIME-Version",
    "Content-Description",
    "Content-ID",
    "Content-Language",
    "Content-Location",
    "Resent-To",
    "Resent-From",
    "Resent-Bcc",
    "Resent-Cc",
    "Resent-Sender",
    "Resent-Date",
    "Resent-Message-ID",
    "List-Archive",
    "List-Help",
    "List-ID",
    "List-Owner",
    "List-Post",
    "List-Subscribe",
    "List-Unsubscribe",
    "DKIM-Signature",
    "ARC-Authentication-Results",
    "ARC-Message-Signature",
    "ARC-Seal",
    "DKIM2-Signature",
    "Message-Instance",
    "Accept-Language",
    "Alternate-Recipient",
    "Archived-At",
    "Authentication-Results",
    "Auto-Submitted",
    "Autoforwarded",
    "Autosubmitted",
    "Content-Alternative",
    "Content-Duration",
    "Content-features",
    "Content-MD5",
    "Content-Translation-Type",
    "Conversion",
    "Conversion-With-Loss",
    "DL-Expansion-History",
    "Deferred-Delivery",
    "Delivery-Date",
    "Discarded-X400-IPMS-Extensions",
    "Discarded-X400-MTS-Extensions",
    "Disclose-Recipients",
    "Disposition-Notification-Options",
    "Disposition-Notification-To",
    "Downgraded-Final-Recipient",
    "Downgraded-In-Reply-To",
    "Downgraded-Message-Id",
    "Downgraded-Original-Recipient",
    "Downgraded-References",
    "Encoding",
    "Expires",
    "Generate-Delivery-Report",
    "HP-Outer",
    "Importance",
    "Incomplete-Copy",
    "Language",
    "Latest-Delivery-Time",
    "List-Unsubscribe-Post",
    "Message-Context",
    "Message-Type",
    "MMHS-Exempted-Address",
    "MMHS-Extended-Authorisation-Info",
    "MMHS-Subject-Indicator-Codes",
    "MMHS-Handling-Instructions",
    "MMHS-Message-Instructions",
    "MMHS-Codress-Message-Indicator",
    "MMHS-Originator-Reference",
    "MMHS-Primary-Precedence",
    "MMHS-Copy-Precedence",
    "MMHS-Message-Type",
    "MMHS-Other-Recipients-Indicator-To",
    "MMHS-Other-Recipients-Indicator-CC",
    "MMHS-Acp127-Message-Identifier",
    "MMHS-Originator-PLAD",
    "MT-Priority",
    "Organization",
    "Original-Encoded-Information-Types",
    "Original-From",
    "Original-Message-ID",
    "Original-Recipient",
    "Originator-Return-Address",
    "Original-Subject",
    "PICS-Label",
    "Prevent-NonDelivery-Report",
    "Priority",
    "Received-SPF",
    "Reply-By",
    "Require-Recipient-Valid-Since",
    "Sensitivity",
    "Solicitation",
    "Supersedes",
    "TLS-Report-Domain",
    "TLS-Report-Submitter",
    "TLS-Required",
    "VBR-Info",
    "X400-Content-Identifier",
    "X400-Content-Return",
    "X400-Content-Type",
    "X400-MTS-Identifier",
    "X400-Originator",
    "X400-Received",
    "X400-Recipients",
    "X400-Trace",
    "Apparently-To",
    "Author",
    "CFBL-Address",
    "CFBL-Feedback-ID",
    "Delivered-To",
    "EDIINT-Features",
    "Eesst-Version",
    "Errors-To",
    "Face",
    "Form-Sub",
    "Jabber-ID",
    "MMHS-Authorizing-Users",
    "Privicon",
    "SIO-Label",
    "SIO-Label-History",
    "Wrong-Recipient",
];

/// The parameters `mail-parser` 1.0.6 reads of one `Content-*` header
/// (its `MAX_PARAMS`, which no setting changes). It drops the ones after
/// without a flag, a boundary or a name among them.
pub(crate) const PARAMETERS_READ: usize = 1_000;

/// Whether the parser may have dropped parameters of `value`.
///
/// Each parameter it counts takes a `=`, or the apostrophe that ends the
/// language of an extended one (RFC 2231). Counting both never misses a
/// dropped parameter, and names the limit for nothing when so many of these
/// characters are in the values.
fn may_drop_parameters(value: &[u8]) -> bool {
    let marks = value.iter().filter(|&&byte| matches!(byte, b'=' | b'\''));
    marks.count() > PARAMETERS_READ
}

/// The one parser of the crate. It never opens an encoded message.
pub(crate) fn parser(max_depth: usize, max_parts: usize) -> MessageParser {
    KNOWN
        .iter()
        .fold(MessageParser::new(), |parser, &name| {
            parser.header(name, HeaderForm::Ignore)
        })
        .unknown_headers(HeaderForm::Ignore)
        .max_depth(max_depth)
        .max_parts(max_parts)
        .max_encoded_nesting(0)
        .max_headers(MIME_HEADER_FIELDS_MAX)
        .max_header_size(MIME_HEADER_BLOCK_MAX_BYTES)
        .max_header_values(MIME_HEADER_ITEMS_MAX)
}

/// Reads what the message in `bytes` says about itself.
///
/// Any bytes give a result, and it costs time and memory in proportion to
/// their number. A message past a limit of [`tabellarius_types::limits`] is
/// read up to it: [`Message::stopped_by`] says so.
///
/// ```
/// use tabellarius_mime::read;
///
/// let mail = b"Message-ID: <2@example.com>\r\n\
///     References: <1@example.com>\r\n\
///     Subject: Re: [list] =?utf-8?q?caf=C3=A9?=\r\n\
///     \r\n\
///     See you there.\r\n";
/// let message = read(mail);
/// assert!(message.is_whole());
/// assert_eq!(message.message_id.as_deref(), Some("2@example.com"));
/// assert_eq!(message.references, ["1@example.com"]);
/// assert_eq!(message.subject, "Re: [list] caf\u{e9}");
/// assert_eq!(message.base_subject, "caf\u{e9}");
/// assert_eq!(message.preview, "See you there.");
/// assert_eq!(&mail[message.parts[0].body.clone()], b"See you there.\r\n");
/// ```
pub fn read(bytes: &[u8]) -> Message {
    read_within(bytes, MIME_SOURCE_MAX_BYTES, MIME_HEADER_TEXT_MAX_BYTES)
}

/// [`read`] of the first `source_max` bytes, with `text_max` bytes for the
/// text of headers the parser copies.
fn read_within(bytes: &[u8], source_max: usize, text_max: usize) -> Message {
    let mut reading = Reading {
        message: Message {
            size: bytes.len(),
            ..Message::default()
        },
        stops: Stops::default(),
        budget: Budget::of_size(bytes.len()),
        depths: Vec::new(),
        closed: Vec::new(),
    };
    let bytes = match bytes.get(..source_max) {
        Some(start) if start.len() < bytes.len() => {
            reading.stops.add(Limit::Size);
            start
        }
        _ => bytes,
    };
    let mut hidden = Hidden::of(bytes, text_max);
    if hidden.is_empty() {
        reading.source(bytes, &hidden, Source::Message, 0);
    } else {
        let mut copy = bytes.to_vec();
        hidden.swap(&mut copy);
        reading.source(&copy, &hidden, Source::Message, 0);
    }
    let parts = &reading.message.parts;
    let preview = shown::preview(parts, bytes, &mut reading.budget, &mut reading.stops);
    reading.message.has_attachment = shown::has_attachment(parts);
    reading.message.preview = preview;

    let mut waiting = VecDeque::new();
    reading.open(bytes, &mut waiting);
    while let Some(mut next) = waiting.pop_front() {
        let mut hidden = Hidden::of(&next.bytes, text_max);
        hidden.swap(&mut next.bytes);
        let source = Source::DecodedBody(next.part);
        reading.source(&next.bytes, &hidden, source, next.nesting);
        // The messages it holds are decoded from the bytes as they were.
        hidden.swap(&mut next.bytes);
        reading.open(&next.bytes, &mut waiting);
    }
    let Reading {
        mut message,
        stops,
        budget,
        ..
    } = reading;
    message.decoded_bytes = budget.spent();
    (message.stopped_by, message.searched) = stops.into_parts();
    message
}

/// An encoded message of the source that was just parsed.
struct Closed {
    /// The part that holds it.
    part: usize,
    /// How many encoded messages it is in, itself included.
    nesting: usize,
}

/// An encoded message, decoded, that is not read yet.
struct Opened {
    part: usize,
    nesting: usize,
    bytes: Vec<u8>,
}

struct Reading {
    message: Message,
    stops: Stops,
    budget: Budget,
    /// How deep each part is, the part at the top being at one.
    depths: Vec<usize>,
    closed: Vec<Closed>,
}

impl Reading {
    /// Reads the parts of `source`, whose bytes are `bytes`, inside
    /// `nesting` encoded messages. Some of its fields are `hidden` there.
    fn source(&mut self, bytes: &[u8], hidden: &Hidden, source: Source, nesting: usize) {
        let holder = match source {
            Source::Message => None,
            Source::DecodedBody(part) => Some(part),
        };
        let above = holder.map_or(0, |part| self.depths[part]);
        let first = self.message.parts.len();
        let room = MIME_PARTS_MAX - first;
        // One part more than there is room for tells a message that has it
        // from one that ends at the limit.
        let parser = parser(MIME_DEPTH_MAX - above, room + 1);
        let Some(parsed) = parser.parse(bytes) else {
            return;
        };
        if parsed.parts().len() > room {
            self.stops.add(Limit::Parts);
        }
        if let Some(part) = holder.filter(|_| room > 0) {
            self.message.parts[part].content = Content::Message;
        }
        for found in parsed.parts().take(room) {
            let place = self.message.parts.len();
            let parent = found
                .parent()
                .or_else(|| found.message().container())
                .map(|parent| first + parent.id() as usize)
                .or(holder);
            let depth = parent.map_or(1, |parent| self.depths[parent] + 1);
            // The parser marks more than the parts it did not open: also the
            // one it was reading when the number of parts stopped it.
            if depth == MIME_DEPTH_MAX && found.flags().contains(PartFlags::LIMIT_REACHED) {
                self.stops.add(Limit::Depth);
            }
            if found.flags().contains(PartFlags::HEADER_LIMIT) {
                self.stops.add(Limit::HeaderFields);
            }
            let part = self.part(&found, hidden, parent, source);
            if holds_encoded_message(&found, &part) {
                if nesting == MIME_ENCODED_NESTING_MAX {
                    self.stops.add(Limit::EncodedNesting);
                } else if depth == MIME_DEPTH_MAX {
                    self.stops.add(Limit::Depth);
                } else {
                    self.closed.push(Closed {
                        part: place,
                        nesting: nesting + 1,
                    });
                }
            }
            self.depths.push(depth);
            self.message.parts.push(part);
        }
        if source == Source::Message {
            let mut fields = Vec::new();
            for field in parsed.root().headers() {
                let Some(header) = Header::of(&field.name()) else {
                    continue;
                };
                if hidden.touches(&range_of(&field)) {
                    self.stops.add(Limit::HeaderValues);
                } else {
                    fields.push((header, field.raw_value()));
                }
            }
            headers::read(fields, &mut self.message, &mut self.stops);
        }
    }

    /// Decodes the encoded messages found in `source`, within the budget.
    fn open(&mut self, source: &[u8], waiting: &mut VecDeque<Opened>) {
        for Closed { part, nesting } in std::mem::take(&mut self.closed) {
            let holder = &self.message.parts[part];
            match self
                .budget
                .decode(&holder.encoding, &source[holder.body.clone()])
            {
                Some(decoded) => waiting.push_back(Opened {
                    part,
                    nesting,
                    bytes: decoded.into_owned(),
                }),
                None => self.stops.add(Limit::DecodedBytes),
            }
        }
    }

    fn part(
        &mut self,
        found: &MessagePart<'_>,
        hidden: &Hidden,
        parent: Option<usize>,
        source: Source,
    ) -> Part {
        let stops = &mut self.stops;
        let content_type = found.content_type();
        let subtype = content_type
            .as_ref()
            .and_then(|given| given.subtype())
            .filter(|subtype| !subtype.is_empty());
        let (media_type, media_subtype) = match (&content_type, subtype) {
            // Cleaned, `rfc822` and a form feed would name a message the
            // parser did not see.
            (Some(given), Some(subtype)) if is_clean(given.ctype()) && is_clean(subtype) => {
                (kept::text(given.ctype(), stops), kept::text(subtype, stops))
            }
            // The parser reads it as one.
            (Some(_), _) if found.is_multipart() => ("multipart".to_owned(), "mixed".to_owned()),
            (None, _) if in_digest(found) => ("message".to_owned(), "rfc822".to_owned()),
            // A type that is not valid is a plain text (RFC 2045, section
            // 5.2).
            _ => ("text".to_owned(), "plain".to_owned()),
        };
        let mut describing = Describing::default();
        for field in found.headers() {
            // A hidden line may also be folded into another field, whose
            // value is not what was written then.
            if hidden.touches(&range_of(&field)) {
                if hidden.describes_part(field.name().as_str(), field.offset_field() as usize)
                    || describing.of(&field.name()).is_some()
                {
                    stops.add(Limit::HeaderValues);
                }
            } else if let Some(seen) = describing.of(&field.name()) {
                seen.values.push(field.raw_value());
            }
        }
        if content_type
            .as_ref()
            .and_then(|given| given.attribute("boundary"))
            .is_some_and(|boundary| hidden.may_add_a_boundary(boundary))
        {
            stops.add(Limit::HeaderValues);
        }
        let types = &describing.media_type.values;
        for value in types.iter().chain(&describing.disposition.values) {
            if may_drop_parameters(value) {
                stops.add(Limit::HeaderValues);
            }
        }
        let (file_name, file_names_differ, mut file_names) =
            file_name(&describing.disposition.values, types, stops);
        let other_types = types.iter().rev().skip(1).filter_map(|value| {
            let (media_type, media_subtype) = declared_type(value)?;
            extension_of_type(&media_type, &media_subtype)
        });
        file_names.declared = extension_of_type(&media_type, &media_subtype)
            .into_iter()
            .chain(other_types)
            .collect();
        let header = found.offset_header() as usize..found.offset_body() as usize;
        Part {
            parent,
            content: match found.kind() {
                PartKind::Multipart => Content::Multipart,
                PartKind::Message(_) => Content::Message,
                PartKind::Text | PartKind::Html | PartKind::Binary | PartKind::InlineBinary => {
                    Content::Leaf
                }
            },
            media_type,
            media_subtype,
            charset: content_type
                .and_then(|given| given.attribute("charset"))
                .map(|charset| {
                    let not_lost = charset
                        .contains(char::REPLACEMENT_CHARACTER)
                        .then(|| charset_not_lost(describing.media_type.last(), stops));
                    kept::text(not_lost.flatten().as_deref().unwrap_or(charset), stops)
                })
                .filter(|charset| !charset.is_empty()),
            encoding: TransferEncoding::of(describing.encoding.last().unwrap_or_default(), stops),
            disposition: found.content_disposition().map(|given| {
                let wanted = given.ctype();
                if wanted.eq_ignore_ascii_case("inline") {
                    Disposition::Inline
                } else if wanted.eq_ignore_ascii_case("attachment") {
                    Disposition::Attachment
                } else {
                    Disposition::Other(kept::text(wanted, stops))
                }
            }),
            file_name,
            file_names_differ,
            file_names,
            content_id: describing
                .identifier
                .last()
                .and_then(|value| identifier_of(value, stops)),
            repeated: describing.repeated(),
            source,
            header,
            body: found.offset_body() as usize..found.offset_end() as usize,
        }
    }
}

/// The `charset` in a raw `media_type` that the parser lost a part of, when
/// that is for the charset it is written in itself.
fn charset_not_lost(media_type: Option<&[u8]>, stops: &mut Stops) -> Option<String> {
    let media_type = media_type?;
    // What the parser copied of the message is still there: one more copy has
    // to be a small part of that.
    if media_type.len() > MIME_HEADER_VALUE_MAX_BYTES {
        stops.add(Limit::HeaderValues);
        return None;
    }
    parameters::not_lost(media_type, "charset")
}

fn range_of(field: &mail_parser::Header<'_>) -> Range<usize> {
    field.offset_field() as usize..field.offset_end() as usize
}

/// The headers that describe a part and that the parser does not give as
/// they are needed here.
#[derive(Default)]
struct Describing<'x> {
    media_type: Seen<'x>,
    disposition: Seen<'x>,
    encoding: Seen<'x>,
    identifier: Seen<'x>,
}

/// The values of a header, in their order. The last one counts.
#[derive(Default)]
struct Seen<'x> {
    values: Vec<&'x [u8]>,
}

impl<'x> Seen<'x> {
    fn last(&self) -> Option<&'x [u8]> {
        self.values.last().copied()
    }
}

impl<'x> Describing<'x> {
    fn of(&mut self, name: &HeaderName<'_>) -> Option<&mut Seen<'x>> {
        match name {
            HeaderName::ContentType => Some(&mut self.media_type),
            HeaderName::ContentDisposition => Some(&mut self.disposition),
            HeaderName::ContentTransferEncoding => Some(&mut self.encoding),
            HeaderName::ContentId => Some(&mut self.identifier),
            _ => None,
        }
    }

    fn repeated(&self) -> bool {
        [
            &self.media_type,
            &self.disposition,
            &self.encoding,
            &self.identifier,
        ]
        .iter()
        .any(|seen| {
            let mut values = seen.values.iter().map(|value| value.trim_ascii());
            let first = values.next();
            values.any(|value| Some(value) != first)
        })
    }
}

/// The type and the subtype in a raw `value` of `Content-Type`, in lower case.
fn declared_type(value: &[u8]) -> Option<(String, String)> {
    /// Far more than any type has.
    const READ: usize = 256;
    let end = value.iter().position(|&byte| byte == b';');
    let value = &value[..end.unwrap_or(value.len()).min(READ)];
    let parsed = HeaderForm::ContentType.parse(value);
    let given = parsed.value().as_content_type()?;
    let subtype = given.subtype()?.to_lowercase();
    Some((given.ctype().to_lowercase(), subtype))
}

/// Whether `name` is what is left of it once kept.
fn is_clean(name: &str) -> bool {
    kept::is_exact(name.as_bytes()) && name.trim() == name
}

/// Whether the parts beside this one are messages unless they say
/// otherwise (RFC 2046, section 5.1.5).
fn in_digest(found: &MessagePart<'_>) -> bool {
    found
        .parent()
        .is_some_and(|parent| parent.is_content_type("multipart", "digest"))
}

/// Whether the part is a message the parser left closed because it is
/// encoded.
fn holds_encoded_message(found: &MessagePart<'_>, part: &Part) -> bool {
    matches!(found.kind(), PartKind::Binary | PartKind::InlineBinary)
        && found.encoding() != mail_parser::Encoding::None
        && part.media_type == "message"
        && matches!(part.media_subtype.as_str(), "rfc822" | "global")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::Choice;

    #[test]
    fn a_message_longer_than_the_parser_can_read_is_read_up_to_there() {
        let mail = b"Subject: x\n\nfirst second";
        let whole = read_within(mail, mail.len(), usize::MAX);
        assert!(whole.is_whole());
        assert_eq!(whole.preview, "first second");

        let start = read_within(mail, mail.len() - " second".len(), usize::MAX);
        assert_eq!(start.stopped_by, [Limit::Size]);
        assert_eq!(start.size, mail.len());
        assert_eq!(start.preview, "first");
    }

    impl Choice {
        /// A multipart of lines that may be a boundary, a field that is
        /// hidden, or both.
        fn mail(&mut self) -> Vec<u8> {
            const LINES: &[&[u8]] = &[
                b"\n",
                b"text\n",
                b"--b",
                b"--b\n",
                b"--b--\n",
                b"--b:\n",
                b"--c",
                b"--c\n",
                b"-x--b ",
                b" ",
                b":",
                b"Subject",
                b"Subject: x\n",
                b"Content-Type",
                b"Content-ID: <1@example.com>\n",
                b"Content-Type: message/rfc822\n\n",
                b"Content-Type: multipart/mixed; boundary=c\n\n",
                b"Content-Disposition: attachment; filename=evil.exe\n",
            ];
            let boundary = [&b"b"[..], b"b:", b"b: x"][self.below(3)];
            let mut mail = [
                &b"Content-Type: multipart/mixed; boundary=\""[..],
                boundary,
                b"\"\n\n",
            ]
            .concat();
            for _ in 0..3 + self.below(12) {
                match self.below(4) {
                    0 => {
                        mail.extend([0xff; 60]);
                        mail.extend_from_slice([&b":"[..], b": x\n", b"\n"][self.below(3)]);
                    }
                    1 => {
                        mail.extend_from_slice(b"Content-Type: text/html; a=");
                        mail.extend([b'a'; 200]);
                        mail.push(b'\n');
                    }
                    _ => mail.extend_from_slice(LINES[self.below(LINES.len())]),
                }
            }
            mail
        }
    }

    #[test]
    fn a_message_is_the_same_with_fields_hidden_or_a_limit_is_named() {
        let mut choice = Choice(0x2545_f491_4f6c_dd1d);
        let mut same = 0;
        let mut named = 0;
        for _ in 0..100_000 {
            let mail = choice.mail();
            if Hidden::of(&mail, 0).is_empty() {
                continue;
            }
            let hidden = read_within(&mail, mail.len(), 0);
            if hidden.is_whole() {
                let shown = String::from_utf8_lossy(&mail);
                assert_eq!(
                    hidden,
                    read_within(&mail, mail.len(), usize::MAX),
                    "{shown}"
                );
                same += 1;
            } else {
                assert_eq!(hidden.stopped_by, [Limit::HeaderValues]);
                named += 1;
            }
        }
        assert!(same > 10_000 && named > 10_000, "{same} {named}");
    }

    #[test]
    fn a_parameter_the_parser_drops_is_not_dropped_silently() {
        let mail = |others: usize| {
            format!(
                "Content-Type: text/plain{}; charset=utf-8\n\ntext",
                "; a=b".repeat(others)
            )
        };
        let whole = read(mail(PARAMETERS_READ - 1).as_bytes());
        assert!(whole.is_whole());
        assert_eq!(whole.parts[0].charset.as_deref(), Some("utf-8"));

        let stopped = read(mail(PARAMETERS_READ).as_bytes());
        assert_eq!(stopped.parts[0].charset, None);
        assert_eq!(stopped.stopped_by, [Limit::HeaderValues]);

        // One `=`, two parameters: the name and its language.
        let languages = "; a*=x'y'z".repeat(PARAMETERS_READ / 2);
        let mail = format!("Content-Type: text/plain{languages}; charset=utf-8\n\ntext");
        let stopped = read(mail.as_bytes());
        assert_eq!(stopped.parts[0].charset, None);
        assert_eq!(stopped.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn the_parser_keeps_no_header_it_can_ignore() {
        // The parser shows the form of every name it knows: a version that
        // knows more of them fails here.
        let shown = format!("{:?}", parser(1, 1));
        let start = shown.find("forms: [").expect("the forms") + "forms: [".len();
        let end = shown[start..].find(']').expect("an end") + start;
        let forms: Vec<&str> = shown[start..end].split(", ").collect();
        assert!(forms.len() > KNOWN.len());
        let kept: Vec<&str> = forms.into_iter().filter(|form| *form != "Ignore").collect();
        // What `growth` counts: Content-Transfer-Encoding, Content-Type and
        // Content-Disposition.
        assert_eq!(kept, ["Text", "ContentType", "ContentType"]);
    }
}

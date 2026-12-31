//! Delivery reports: what a server that gave a message back says of each of its
//! recipients.
//!
//! A report comes from anyone, and holds a message somebody else wrote. So the
//! one part made for programs is read (RFC 3464, RFC 6533), where a server puts
//! it, and of the servers that write none the few texts of [`FORMATS`].

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

use tabellarius_types::limits::{
    DELIVERY_REPORT_ANSWER_MAX_BYTES, DELIVERY_REPORT_HOST_MAX_BYTES,
    DELIVERY_REPORT_RECIPIENTS_MAX, DELIVERY_REPORT_SOURCE_MAX_BYTES, DELIVERY_STATUS_MAX_BYTES,
};
use tabellarius_types::text::on_one_line;

use crate::bodies::Bodies;
use crate::described::fields;
use crate::kept::{self, Stops};
use crate::message::{Content, Limit, Message, Part};
use crate::read::read;

/// What a delivery report says. Whoever wrote it may lie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryReport {
    /// What it was read from.
    pub source: ReportSource,
    /// The server that reports.
    pub reporting_mta: Option<ReportText>,
    /// The recipients it reports on, in order. None when the part made for
    /// programs cannot be read.
    pub recipients: Vec<ReportedRecipient>,
    /// Whether nothing was left out for a limit, or for the message ending
    /// before the report does.
    pub is_whole: bool,
}

/// What a report is read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportSource {
    /// The part made for programs (RFC 3464, RFC 6533).
    StatusPart,
    /// A text for people, in the format of a server that writes no such part.
    /// Anybody may have written the same words.
    Text,
}

impl ReportSource {
    fn empty_report(self) -> DeliveryReport {
        DeliveryReport {
            source: self,
            reporting_mta: None,
            recipients: Vec::new(),
            is_whole: false,
        }
    }
}

/// What a report says of one recipient.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ReportedRecipient {
    /// The address the sender gave, when the server knows it, as the report
    /// writes it.
    pub original: Option<ReportText>,
    /// What [`ReportedRecipient::original`] stands for if the server left it
    /// encoded, as RFC 3461 asks, when that is another address. Some servers
    /// decode it and nothing tells which did, so either may be the one the
    /// sender gave.
    pub original_decoded: Option<ReportText>,
    /// The address the server tried last. It may be one the sender never
    /// wrote to.
    pub address: Option<ReportText>,
    /// What became of the message. `None` for a word RFC 3464 does not have.
    pub action: Option<ReportedAction>,
    /// The code of that.
    pub status: Option<EnhancedCode>,
    /// The server that answered the one that reports.
    pub remote_mta: Option<ReportText>,
    /// Its answer.
    pub diagnostic: Option<Diagnostic>,
}

impl ReportedRecipient {
    /// Whether the message was given up for this recipient. A delay is no
    /// failure, whatever its code is.
    pub fn has_failed(&self) -> bool {
        match self.action {
            Some(action) => action == ReportedAction::Failed,
            None => self.status.is_some_and(|status| status.class == 5),
        }
    }
}

/// What became of a message for one recipient (RFC 3464, section 2.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportedAction {
    /// Given up.
    Failed,
    /// Not delivered yet.
    Delayed,
    /// Delivered.
    Delivered,
    /// Handed to a server that sends no reports.
    Relayed,
    /// Delivered to a list, and sent on to its members.
    Expanded,
}

impl ReportedAction {
    /// Every action.
    pub const ALL: [Self; 5] = [
        Self::Failed,
        Self::Delayed,
        Self::Delivered,
        Self::Relayed,
        Self::Expanded,
    ];

    /// The word a report has for it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
            Self::Delivered => "delivered",
            Self::Relayed => "relayed",
            Self::Expanded => "expanded",
        }
    }
}

/// The answer of a server, as the report repeats it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Its type in lower case, such as `smtp`, when it has one.
    pub kind: Option<ReportText>,
    /// The answer. It may name another address than the one the sender wrote
    /// to, such as the one an alias leads to: whoever shows it tells that.
    pub text: ReportText,
    /// The code an answer of SMTP starts with.
    pub code: Option<u16>,
    /// The enhanced code after it.
    pub enhanced: Option<EnhancedCode>,
}

const SMTP: &str = "smtp";

impl Diagnostic {
    fn smtp(text: ReportText) -> Self {
        let (code, enhanced) = codes(&text.0);
        Self {
            kind: Some(ReportText(SMTP.to_owned())),
            text,
            code,
            enhanced,
        }
    }

    fn other(kind: Option<ReportText>, text: ReportText) -> Self {
        Self {
            kind,
            text,
            code: None,
            enhanced: None,
        }
    }
}

/// An enhanced status code (RFC 3463).
///
/// ```
/// use tabellarius_mime::EnhancedCode;
///
/// let code = EnhancedCode::parse("5.1.10").expect("a code");
/// assert_eq!((code.class, code.subject, code.detail), (5, 1, 10));
/// assert_eq!(code.to_string(), "5.1.10");
/// assert_eq!(EnhancedCode::parse("3.1.1"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnhancedCode {
    /// 2 for a success, 4 for a failure that may pass, 5 for one that will not.
    pub class: u8,
    /// What it is about.
    pub subject: u16,
    /// What happened.
    pub detail: u16,
}

impl EnhancedCode {
    /// The code written as `text`, and nothing else.
    pub fn parse(text: &str) -> Option<Self> {
        let number = |text: &str| {
            let is_one = matches!(text.len(), 1..=3) && text.bytes().all(|b| b.is_ascii_digit());
            is_one.then(|| text.parse().ok()).flatten()
        };
        let (class, rest) = text.split_once('.')?;
        let (subject, detail) = rest.split_once('.')?;
        Some(Self {
            class: match class {
                "2" => 2,
                "4" => 4,
                "5" => 5,
                _ => return None,
            },
            subject: number(subject)?,
            detail: number(detail)?,
        })
    }
}

impl fmt::Display for EnhancedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

/// A text of a report, on one line
/// ([`is_one_line`](tabellarius_types::text::is_one_line)). `Debug` does not
/// show it: it is an address, or may hold one.
#[derive(Clone, PartialEq, Eq)]
pub struct ReportText(String);

impl ReportText {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ReportText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReportText({} bytes)", self.0.len())
    }
}

/// What the message in `bytes` says as a delivery report. `None` when it is
/// none.
///
/// The first [`DELIVERY_REPORT_SOURCE_MAX_BYTES`] are read, and nothing of the
/// message a report returns, not even a report in it.
///
/// ```
/// use tabellarius_mime::delivery_report;
///
/// let mail = b"Content-Type: multipart/report; boundary=b\r\n\r\n\
///     --b\r\nContent-Type: message/delivery-status\r\n\r\n\
///     Reporting-MTA: dns; mx.example.org\r\n\r\n\
///     Final-Recipient: rfc822; user@example.org\r\n\
///     Action: failed\r\nStatus: 5.0.0\r\n\
///     Diagnostic-Code: smtp; 550 5.1.1 No such user\r\n\r\n--b--\r\n";
/// let report = delivery_report(mail).expect("a report");
/// let recipient = &report.recipients[0];
/// assert!(report.is_whole && recipient.has_failed());
/// let address = recipient.address.as_ref().expect("an address");
/// assert_eq!(address.as_str(), "user@example.org");
/// assert_eq!(recipient.diagnostic.as_ref().and_then(|it| it.code), Some(550));
/// assert_eq!(delivery_report(b"Subject: Hello\r\n\r\nHow are you?"), None);
/// ```
pub fn delivery_report(bytes: &[u8]) -> Option<DeliveryReport> {
    let start = &bytes[..bytes.len().min(DELIVERY_REPORT_SOURCE_MAX_BYTES)];
    let message = read(start);
    let mut stops = Stops::default();
    let mut report = match status_part(&message) {
        Some(index) => from_status(&message, start, index, &mut stops),
        None => from_text(&message, start, start.len() < bytes.len(), &mut stops)?,
    };
    report.is_whole = stops.into_parts().0.is_empty();
    Some(report)
}

/// The place of the part made for programs. That of a report inside a returned
/// message is a part of that message, never of the one at the top.
fn status_part(message: &Message) -> Option<usize> {
    if message.parts.first()?.content != Content::Multipart {
        return None;
    }
    let is_status = |part: &Part| {
        let subtype = part.media_subtype.as_str();
        part.media_type == "message"
            && matches!(subtype, "delivery-status" | "global-delivery-status")
    };
    let mut parts = message.children(0);
    parts
        .find(|(_, part)| is_status(part))
        .map(|(index, _)| index)
}

fn from_status(message: &Message, bytes: &[u8], index: usize, stops: &mut Stops) -> DeliveryReport {
    let mut report = ReportSource::StatusPart.empty_report();
    let mut bodies = Bodies::new(message, bytes);
    let Ok(status) = bodies.decoded(index) else {
        stops.add(Limit::DecodedBytes);
        return report;
    };
    let read = &status[..status.len().min(DELIVERY_STATUS_MAX_BYTES)];
    // A part that a boundary ends is followed by it.
    let is_cut = read.len() < status.len() || message.parts[index].body.end >= bytes.len();
    if is_cut {
        stops.add(Limit::Size);
    }
    // A cut may leave the start of a line that is not empty.
    let is_empty = |line: &[u8]| line.ends_with(b"\n") && line.trim_ascii().is_empty();
    for (range, is_whole) in paragraphs(read, is_empty) {
        let group: Vec<_> = fields(&read[range]).collect();
        let mut parts = by_recipient(&group);
        if is_cut && !is_whole {
            parts.pop();
        }
        for part in parts {
            if report.reporting_mta.is_none() {
                let value = first_of(part, "Reporting-MTA");
                report.reporting_mta = value.and_then(|value| host(&value, stops));
            }
            if let Some(recipient) = recipient(part, stops) {
                if report.recipients.len() == DELIVERY_REPORT_RECIPIENTS_MAX {
                    stops.add(Limit::Parts);
                    return report;
                }
                report.recipients.push(recipient);
            }
        }
    }
    report
}

/// The name of a field and its value as written.
type Field<'x> = (&'x [u8], &'x [u8]);

fn is_named((name, _): &Field<'_>, wanted: &str) -> bool {
    name.eq_ignore_ascii_case(wanted.as_bytes())
}

/// `group` cut where a second `Final-Recipient` begins another recipient: an
/// Exim 4.84 built to write reports puts no empty line between two, and has
/// the `Action` of each first.
fn by_recipient<'g, 'x>(group: &'g [Field<'x>]) -> Vec<&'g [Field<'x>]> {
    const FINAL: &str = "Final-Recipient";
    const FIRST: [&str; 3] = [FINAL, "Original-Recipient", "Action"];
    let mut parts = Vec::new();
    let mut start = 0;
    // Past it are repeated fields alone, which may be of the next recipient.
    let mut end = 0;
    let mut has = [false; FIRST.len()];
    for (place, field) in group.iter().enumerate() {
        let known = FIRST.iter().position(|name| is_named(field, name));
        if known.is_some_and(|known| has[known]) {
            if !is_named(field, FINAL) {
                continue;
            }
            parts.push(&group[start..end]);
            start = end;
            has = FIRST.map(|name| {
                group[start..place]
                    .iter()
                    .any(|field| is_named(field, name))
            });
        }
        if let Some(known) = known {
            has[known] = true;
        }
        end = place + 1;
    }
    parts.push(&group[start..]);
    parts
}

/// The value of the first field `name`. An Exim built to say more has a second
/// `Remote-MTA`, with the address of the server the first one names.
fn first_of<'x>(group: &[Field<'x>], name: &str) -> Option<Cow<'x, str>> {
    let (_, value) = group.iter().find(|field| is_named(field, name))?;
    Some(String::from_utf8_lossy(value))
}

/// The recipient a group of fields is about. The first group is about the
/// message, and has none of these fields.
fn recipient(group: &[Field<'_>], stops: &mut Stops) -> Option<ReportedRecipient> {
    let original = first_of(group, "Original-Recipient");
    let last = first_of(group, "Final-Recipient");
    let action = first_of(group, "Action");
    let status = first_of(group, "Status");
    let remote_mta = first_of(group, "Remote-MTA");
    let diagnostic = first_of(group, "Diagnostic-Code");
    let values = [&original, &last, &action, &status, &remote_mta, &diagnostic];
    if values.iter().all(|value| value.is_none()) {
        return None;
    }
    let action = action.and_then(|value| {
        let word = first_word(&value);
        let mut known = ReportedAction::ALL.into_iter();
        known.find(|action| action.name().eq_ignore_ascii_case(word))
    });
    let original = original.as_deref().and_then(typed).and_then(address_of);
    let last = last.as_deref().and_then(|value| match typed(value) {
        // Without a type it is one of the mail.
        None if !value.contains(';') => address_of((RFC822, value)),
        typed => address_of(typed?),
    });
    let decoded = original.as_ref().filter(|it| !it.is_utf8);
    let decoded = decoded.and_then(|it| from_xtext(&it.address));
    Some(ReportedRecipient {
        original: original.and_then(|it| kept_address(&it.address, stops)),
        original_decoded: decoded.and_then(|decoded| kept_address(&decoded, stops)),
        address: last.and_then(|it| kept_address(&it.address, stops)),
        action,
        status: status.and_then(|value| EnhancedCode::parse(first_word(&value))),
        remote_mta: remote_mta.and_then(|value| host(&value, stops)),
        diagnostic: diagnostic.and_then(|value| typed_diagnostic(&value, stops)),
    })
}

/// `value` up to a blank or a comment.
fn first_word(value: &str) -> &str {
    let is_end = |character: char| character.is_whitespace() || character == '(';
    value.trim_start().split(is_end).next().unwrap_or_default()
}

/// The type before the `;` of a value, and what follows.
fn typed(value: &str) -> Option<(&str, &str)> {
    let (kind, rest) = value.split_once(';')?;
    let kind = kind.trim();
    let is_type = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    (!kind.is_empty() && kind.bytes().all(is_type)).then_some((kind, rest))
}

const RFC822: &str = "rfc822";

/// An address of a report, but for what [`from_xtext`] makes of it.
struct Typed<'t> {
    address: Cow<'t, str>,
    is_utf8: bool,
}

/// The address of a type and what follows it. `None` for a type that is not of
/// the mail.
fn address_of<'t>((kind, written): (&str, &'t str)) -> Option<Typed<'t>> {
    let written = Cow::Borrowed(one_address(written)?);
    let is_utf8 = kind.eq_ignore_ascii_case("utf-8");
    let address = if is_utf8 {
        from_embedded(&written).map_or(written, Cow::Owned)
    } else if kind.eq_ignore_ascii_case(RFC822) {
        written
    } else {
        return None;
    };
    Some(Typed { address, is_utf8 })
}

/// `address` as it is. `None` when bytes of it were no text, for what stands in
/// their place could be that of another one.
fn kept_address(address: &str, stops: &mut Stops) -> Option<ReportText> {
    if !address.contains('@') || address.contains(char::REPLACEMENT_CHARACTER) {
        return None;
    }
    kept::address(address.as_bytes(), stops).map(ReportText)
}

/// The address `text` is, without the brackets or the comment that may be with
/// it. A text that holds more is none: a part of it could be somebody else's.
fn one_address(text: &str) -> Option<&str> {
    let text = text.trim();
    let (mut is_quoted, mut is_escaped) = (false, false);
    let end = text.find(|character: char| {
        if is_escaped {
            is_escaped = false;
        } else if is_quoted && character == '\\' {
            is_escaped = true;
        } else if character == '"' {
            is_quoted = !is_quoted;
        } else {
            return !is_quoted && (character.is_whitespace() || character == '(');
        }
        false
    });
    let (address, rest) = text.split_at(end.unwrap_or(text.len()));
    let rest = rest.trim_start();
    if !rest.is_empty() && !rest.starts_with('(') {
        return None;
    }
    let inside = address
        .strip_prefix('<')
        .and_then(|it| it.strip_suffix('>'));
    Some(inside.unwrap_or(address))
}

/// The text `written` encodes as xtext (RFC 3461, section 4). `None` when it
/// encodes nothing or is no xtext, which has a `+` before two digits only, in
/// upper case. An address that nobody encoded may still have that form, as
/// `a+2026@example.org` does.
fn from_xtext(written: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(written.len());
    let mut rest = written.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'+' => {
                let (digits, after) = rest.split_at_checked(2)?;
                if !digits
                    .iter()
                    .all(|it| matches!(it, b'0'..=b'9' | b'A'..=b'F'))
                {
                    return None;
                }
                let digits = std::str::from_utf8(digits).ok()?;
                bytes.push(u8::from_str_radix(digits, 16).ok()?);
                rest = after;
            }
            b'=' => return None,
            byte if byte.is_ascii_graphic() => bytes.push(byte),
            _ => return None,
        }
    }
    (bytes.len() < written.len()).then(|| String::from_utf8(bytes).ok())?
}

/// The text `written` encodes with the `\x{...}` of RFC 6533 (section 3).
/// `None` when one of them is not well written.
fn from_embedded(written: &str) -> Option<String> {
    let mut decoded = String::with_capacity(written.len());
    let mut rest = written;
    while let Some((before, after)) = rest.split_once("\\x{") {
        let (digits, after) = after.split_once('}')?;
        let is_number = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
        let point = u32::from_str_radix(digits, 16).ok().filter(|_| is_number)?;
        decoded.push_str(before);
        decoded.push(char::from_u32(point)?);
        rest = after;
    }
    decoded.push_str(rest);
    Some(decoded)
}

/// The name in a value such as `dns; mx.example.org`, or its address.
fn host(value: &str, stops: &mut Stops) -> Option<ReportText> {
    let (_, name) = typed(value)?;
    let name = first_word(name);
    // That of the root of the DNS, which Gmail writes.
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > DELIVERY_REPORT_HOST_MAX_BYTES {
        stops.add(Limit::HeaderValues);
        return None;
    }
    kept::identifier(name.as_bytes(), stops).map(ReportText)
}

fn typed_diagnostic(value: &str, stops: &mut Stops) -> Option<Diagnostic> {
    let Some((kind, text)) = typed(value) else {
        return Some(Diagnostic::other(None, answer(value, stops)?));
    };
    let text = answer(text, stops)?;
    if kind.eq_ignore_ascii_case(SMTP) {
        return Some(Diagnostic::smtp(text));
    }
    let kind = answer(&kind.to_ascii_lowercase(), stops);
    Some(Diagnostic::other(kind, text))
}

/// `text` on one line, a run of blanks being one space, up to
/// [`DELIVERY_REPORT_ANSWER_MAX_BYTES`].
fn answer(text: &str, stops: &mut Stops) -> Option<ReportText> {
    let mut kept = String::new();
    let mut is_after_blank = false;
    for character in text.chars().filter_map(on_one_line) {
        if character == ' ' {
            is_after_blank = !kept.is_empty();
            continue;
        }
        let length = usize::from(is_after_blank) + character.len_utf8();
        if kept.len() + length > DELIVERY_REPORT_ANSWER_MAX_BYTES {
            stops.add(Limit::HeaderValues);
            break;
        }
        if is_after_blank {
            kept.push(' ');
            is_after_blank = false;
        }
        kept.push(character);
    }
    (!kept.is_empty()).then_some(ReportText(kept))
}

/// The basic and the enhanced code a reply of SMTP starts with.
fn codes(reply: &str) -> (Option<u16>, Option<EnhancedCode>) {
    let (code, text) = match basic_code(reply) {
        // A `-` in place of the space tells that more lines follow.
        Some(code) => (Some(code), reply.get(4..).unwrap_or_default()),
        None => (None, reply),
    };
    (code, EnhancedCode::parse(first_word(text)))
}

fn basic_code(reply: &str) -> Option<u16> {
    let (digits, after) = reply.as_bytes().split_first_chunk()?;
    match (digits, after.first()) {
        ([b'2'..=b'5', b'0'..=b'5', b'0'..=b'9'], None | Some(b' ' | b'-')) => {
            reply[..digits.len()].parse().ok()
        }
        _ => None,
    }
}

/// How a server that writes no part for programs tells people that it gave a
/// message up. Such a text says nothing but that: a notice of delay is none of
/// these.
struct Format {
    /// A field its header has.
    header: Option<&'static str>,
    /// What its body starts with.
    opening: &'static str,
    /// How the last paragraph before the recipients ends.
    before_recipients: &'static str,
    /// Whether one paragraph has all the recipients. Each has its own
    /// otherwise, at its start.
    is_one_list: bool,
    /// What stands on both sides of an address, alone on its line. The answer
    /// is on the lines after it.
    around_address: (&'static str, &'static str),
    /// What stands on both sides of the address that led to this one, on the
    /// lines before the answer. The last of them has the one the sender gave.
    around_original: &'static [(&'static str, &'static str)],
    /// What announces the reply of another server, which follows a colon.
    before_reply: &'static str,
    /// What the enhanced code of any other answer stands in.
    around_code: Option<(&'static str, &'static str)>,
    /// What the paragraph before the returned message starts with. Nothing is
    /// read from there on.
    before_copy: &'static str,
}

/// Each has a message in `tests/fixtures`, which the tests ask for.
const FORMATS: &[Format] = &[
    // The qmail-send Bounce Message Format, https://cr.yp.to/proto/qsbmf.txt,
    // with the codes of https://cr.yp.to/proto/hcmssc.txt.
    Format {
        header: None,
        opening: "Hi. This is the",
        before_recipients: "",
        is_one_list: false,
        around_address: ("<", ">:"),
        around_original: &[],
        before_reply: "Remote host said",
        around_code: Some(("(#", ")")),
        before_copy: "-",
    },
    // Exim built without reports for programs, as 4.84 still is by default:
    // `src/deliver.c`, and `src/transports/smtp.c` for the replies, in
    // https://github.com/Exim/exim/tree/exim-4_80/src/src.
    Format {
        header: Some("X-Failed-Recipients"),
        opening: "This message was created automatically by mail delivery software.",
        before_recipients: "address(es) failed:",
        is_one_list: true,
        around_address: ("  ", ""),
        around_original: &[
            ("(generated from ", ")"),
            ("(ultimately generated from ", ")"),
            ("generated by ", ""),
        ],
        before_reply: "SMTP error from remote",
        around_code: None,
        before_copy: "------ This is a copy of",
    },
];

/// Reads a message that is one plain text, as these servers write it.
fn from_text(
    message: &Message,
    bytes: &[u8],
    is_cut: bool,
    stops: &mut Stops,
) -> Option<DeliveryReport> {
    let top = message.parts.first()?;
    let is_plain = top.media_type == "text" && top.media_subtype == "plain";
    if top.content != Content::Leaf || !is_plain {
        return None;
    }
    let text = Bodies::new(message, bytes).text(0).ok()?;
    let header = &bytes[top.header.clone()];
    let mut formats = FORMATS.iter();
    formats
        .find(|format| format.is_of(header, &text))?
        .read(&text, is_cut, stops)
}

impl Format {
    fn is_of(&self, header: &[u8], text: &str) -> bool {
        let has = |wanted: &str| {
            fields(header).any(|(name, _)| name.eq_ignore_ascii_case(wanted.as_bytes()))
        };
        text.starts_with(self.opening) && self.header.is_none_or(has)
    }

    /// The recipients of `text`, whose end is missing when it `is_cut`. `None`
    /// when it has none: the opening alone may be of anybody.
    fn read(&self, text: &str, is_cut: bool, stops: &mut Stops) -> Option<DeliveryReport> {
        let mut report = ReportSource::Text.empty_report();
        let mut is_at_copy = false;
        let is_empty = |line: &[u8]| matches!(line, b"\n" | b"\r\n");
        let paragraphs = paragraphs(text.as_bytes(), is_empty);
        let paragraphs = paragraphs.map(|(range, is_whole)| (&text[range], is_whole));
        let mut paragraphs = paragraphs.take_while(|(paragraph, _)| {
            is_at_copy = paragraph.starts_with(self.before_copy);
            !is_at_copy
        });
        paragraphs.find(|(paragraph, _)| paragraph.trim_end().ends_with(self.before_recipients))?;
        let mut is_list_whole = false;
        for (paragraph, is_whole) in paragraphs {
            let mut entries = self.entries(paragraph);
            if is_cut && !is_whole {
                entries.pop();
            }
            for (address, description) in entries {
                if report.recipients.len() == DELIVERY_REPORT_RECIPIENTS_MAX {
                    stops.add(Limit::Parts);
                    return Some(report);
                }
                let recipient = self.recipient(address, description, stops);
                report.recipients.push(recipient);
            }
            if self.is_one_list {
                is_list_whole = is_whole;
                break;
            }
        }
        if is_cut && !is_at_copy && !is_list_whole {
            stops.add(Limit::Size);
        }
        (!report.recipients.is_empty()).then_some(report)
    }

    /// The addresses of a `paragraph` with the lines after each, one more than
    /// are kept at most.
    fn entries<'t>(&self, paragraph: &'t str) -> Vec<(&'t str, &'t str)> {
        let mut entries = Vec::new();
        let (mut at, mut described_from) = (0, 0);
        for line in paragraph.split_inclusive('\n') {
            let may_be_one = at == 0 || self.is_one_list;
            let address = may_be_one.then(|| self.address_in(line)).flatten();
            at += line.len();
            if let Some(address) = address {
                if entries.len() > DELIVERY_REPORT_RECIPIENTS_MAX {
                    break;
                }
                entries.push((address, ""));
                described_from = at;
            } else if let Some((_, description)) = entries.last_mut() {
                *description = &paragraph[described_from..at];
            }
        }
        entries
    }

    fn address_in<'t>(&self, line: &'t str) -> Option<&'t str> {
        let (before, after) = self.around_address;
        let inside = line.trim_end().strip_prefix(before)?.strip_suffix(after)?;
        (!inside.is_empty() && !inside.starts_with(' ')).then_some(inside)
    }

    fn recipient(&self, address: &str, description: &str, stops: &mut Stops) -> ReportedRecipient {
        let mut description = description;
        let mut original = None;
        while let Some((line, after)) = description.split_once('\n')
            && let Some(address) = self.original_in(line)
        {
            original = Some(address);
            description = after;
        }
        let mut kept = |text| one_address(text).and_then(|it| kept_address(it, stops));
        let mut recipient = ReportedRecipient {
            original: original.and_then(&mut kept),
            address: kept(address),
            action: Some(ReportedAction::Failed),
            ..ReportedRecipient::default()
        };
        if let Some(text) = answer(description, stops) {
            if let Some(reply) = self.reply_in(&text.0) {
                recipient.diagnostic = Some(Diagnostic::smtp(ReportText(reply.to_owned())));
            } else {
                recipient.status = self.code_in(&text.0);
                recipient.diagnostic = Some(Diagnostic::other(None, text));
            }
        }
        recipient
    }

    fn original_in<'t>(&self, line: &'t str) -> Option<&'t str> {
        let line = line.trim();
        let mut around = self.around_original.iter();
        around.find_map(|(before, after)| line.strip_prefix(before)?.strip_suffix(after))
    }

    fn reply_in<'t>(&self, text: &'t str) -> Option<&'t str> {
        const COLON: &str = ": ";
        let text = &text[text.find(self.before_reply)?..];
        let mut colons = text.match_indices(COLON);
        colons.find_map(|(at, _)| {
            let reply = &text[at + COLON.len()..];
            basic_code(reply).map(|_| reply)
        })
    }

    fn code_in(&self, text: &str) -> Option<EnhancedCode> {
        let (before, after) = self.around_code?;
        let (_, code) = text.split_once(before)?;
        EnhancedCode::parse(code.split_once(after)?.0)
    }
}

/// The runs of lines between those that are empty, with whether one ends each.
fn paragraphs(
    text: &[u8],
    is_empty: impl Fn(&[u8]) -> bool,
) -> impl Iterator<Item = (Range<usize>, bool)> {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < text.len() {
            let (start, mut end) = (at, at);
            let mut is_whole = false;
            for line in text[start..].split_inclusive(|byte| *byte == b'\n') {
                at += line.len();
                if is_empty(line) {
                    is_whole = true;
                    break;
                }
                end = at;
            }
            if end > start {
                return Some((start..end, is_whole));
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    #[test]
    fn each_format_has_a_fixture_it_alone_knows() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut known = vec![0; FORMATS.len()];
        for entry in fs::read_dir(directory).expect("the fixtures are listed") {
            let mail = fs::read(entry.expect("an entry").path()).expect("a fixture is readable");
            let message = read(&mail);
            let Ok(text) = Bodies::new(&message, &mail).text(0) else {
                continue;
            };
            let header = &mail[message.parts[0].header.clone()];
            let formats: Vec<usize> = (0..FORMATS.len())
                .filter(|&place| FORMATS[place].is_of(header, &text))
                .collect();
            assert!(formats.len() < 2, "two formats know one message");
            if delivery_report(&mail).is_some() {
                formats.iter().for_each(|&place| known[place] += 1);
            }
        }
        for (format, count) in FORMATS.iter().zip(known) {
            assert!(count > 0, "no fixture for: {}", format.opening);
        }
    }

    /// The original, what it decodes to and the last address, of one value.
    fn addresses(value: &str) -> ([Option<String>; 3], bool) {
        let group = [
            (&b"Original-Recipient"[..], value.as_bytes()),
            (b"Final-Recipient", value.as_bytes()),
        ];
        let mut stops = Stops::default();
        let read = recipient(&group, &mut stops).expect("a recipient");
        let texts = [read.original, read.original_decoded, read.address];
        let is_whole = stops.into_limits().is_empty();
        (texts.map(|text| text.map(|text| text.0)), is_whole)
    }

    #[test]
    fn an_address_is_read_as_written_and_the_original_decoded_beside() {
        let long = format!("rfc822; {}@example.org", "a".repeat(1_000));
        for (value, address, decoded) in [
            ("rfc822; a@example.org", Some("a@example.org"), None),
            (" RFC822;a@example.org\r\n", Some("a@example.org"), None),
            ("rfc822; <a@example.org>", Some("a@example.org"), None),
            ("rfc822; a@example.org (b)", Some("a@example.org"), None),
            ("rfc822; <a@example.org> (b c)", Some("a@example.org"), None),
            ("rfc822; <a@example.org>(b)", Some("a@example.org"), None),
            (
                "rfc822; \"a (\\\" b\"@example.org (c)",
                Some("\"a (\\\" b\"@example.org"),
                None,
            ),
            // Decoded already, or never encoded: nothing tells.
            (
                "rfc822; jane+3Dprinter@example.org",
                Some("jane+3Dprinter@example.org"),
                Some("jane=printer@example.org"),
            ),
            (
                "rfc822; a+2Bb@example.org",
                Some("a+2Bb@example.org"),
                Some("a+b@example.org"),
            ),
            (
                "rfc822; +22a+20b+22@example.org",
                Some("+22a+20b+22@example.org"),
                Some("\"a b\"@example.org"),
            ),
            (
                "rfc822; a+2026@example.org",
                Some("a+2026@example.org"),
                Some("a 26@example.org"),
            ),
            (
                "rfc822; andr+C3+A9@example.org",
                Some("andr+C3+A9@example.org"),
                Some("andr\u{e9}@example.org"),
            ),
            // No xtext, or one of no text.
            ("rfc822; a+2b@example.org", Some("a+2b@example.org"), None),
            (
                "rfc822; a+2Bb+c@example.org",
                Some("a+2Bb+c@example.org"),
                None,
            ),
            (
                "rfc822; a=b+2B@example.org",
                Some("a=b+2B@example.org"),
                None,
            ),
            ("rfc822; a+FF@example.org", Some("a+FF@example.org"), None),
            ("rfc822; a+0A@example.org", Some("a+0A@example.org"), None),
            ("rfc822; a@example.org+2", Some("a@example.org+2"), None),
            (
                "utf-8; andr\u{e9}+2B@example.org",
                Some("andr\u{e9}+2B@example.org"),
                None,
            ),
            (
                "UTF-8; andr\\x{E9}\\x{2B}b@example.org",
                Some("andr\u{e9}+b@example.org"),
                None,
            ),
            (
                "utf-8; a\\x{}b\\x{+E9}@example.org",
                Some("a\\x{}b\\x{+E9}@example.org"),
                None,
            ),
            (
                "utf-8; a\\x{D800}@example.org",
                Some("a\\x{D800}@example.org"),
                None,
            ),
            (
                "utf-8; a\\x{E9@example.org",
                Some("a\\x{E9@example.org"),
                None,
            ),
            ("utf-8; a\\x{A}b@example.org", None, None),
            ("utf-8; a\\x{200B}b@example.org", None, None),
            ("rfc822; a b@example.org", None, None),
            ("rfc822; a@example.org b@example.org", None, None),
            ("rfc822; (b) a@example.org", None, None),
            ("rfc822; a", None, None),
            ("rfc822;", None, None),
            ("x400; a@example.org", None, None),
            ("a b; a@example.org", None, None),
            (&long, None, None),
        ] {
            let (read, is_whole) = addresses(value);
            let expected = [address, decoded, address];
            assert_eq!(read.each_ref().map(Option::as_deref), expected, "{value}");
            assert_eq!(is_whole, value != long, "{value}");
        }
    }

    #[test]
    fn a_last_address_without_a_type_is_one_of_the_mail() {
        let (read, _) = addresses(" <a@example.org> (b)");
        assert_eq!(read, [None, None, Some("a@example.org".to_owned())]);
    }

    #[test]
    fn an_address_that_is_no_text_is_left_out() {
        for value in [
            &b"rfc822; andr\xe9@example.org"[..],
            b"utf-8; a\xff@example.org",
        ] {
            let group = [
                (&b"Original-Recipient"[..], value),
                (b"Final-Recipient", value),
            ];
            let read = recipient(&group, &mut Stops::default()).expect("a recipient");
            assert_eq!(read, ReportedRecipient::default());
        }
    }

    #[test]
    fn the_codes_of_a_reply_are_read() {
        let enhanced = |text| Some(EnhancedCode::parse(text).expect("a code"));
        for (reply, expected) in [
            ("550 5.1.1 No such user", (Some(550), enhanced("5.1.1"))),
            ("550-5.7.26 No", (Some(550), enhanced("5.7.26"))),
            ("550 No such user", (Some(550), None)),
            ("550", (Some(550), None)),
            ("5.1.1 No such user", (None, enhanced("5.1.1"))),
            ("550\u{e9}", (None, None)),
            ("55", (None, None)),
            ("5500 No", (None, None)),
            ("192.0.2.1 is listed", (None, None)),
            ("560 No", (None, None)),
            ("550 5.1.1.1", (Some(550), None)),
            ("550 5.1000.1", (Some(550), None)),
            ("550 5.+1.1", (Some(550), None)),
        ] {
            assert_eq!(codes(reply), expected, "{reply}");
        }
    }

    #[test]
    fn debug_shows_no_text_of_a_report() {
        let text = |text: &str| ReportText(text.to_owned());
        let report = DeliveryReport {
            source: ReportSource::Text,
            reporting_mta: Some(text("secret")),
            recipients: vec![ReportedRecipient {
                original: Some(text("secret")),
                original_decoded: Some(text("secret")),
                address: Some(text("secret")),
                remote_mta: Some(text("secret")),
                diagnostic: Some(Diagnostic::other(Some(text("secret")), text("secret"))),
                ..ReportedRecipient::default()
            }],
            is_whole: true,
        };
        let shown = format!("{report:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("ReportText(6 bytes)"), "{shown}");
    }
}

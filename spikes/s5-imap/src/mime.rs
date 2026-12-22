//! Just enough RFC 5322 and MIME parsing for FETCH ENVELOPE, BODY,
//! BODYSTRUCTURE, body sections and SEARCH. The real server uses
//! `mail-parser` behind the `mime` crate's guard (S6); this spike keeps to
//! its Stack rows and parses by hand.

use std::ops::Range;

use imap_types::body::{
    BasicFields, Body, BodyStructure, Disposition, Language, Location, MultiPartExtensionData,
    SinglePartExtensionData, SpecificFields,
};
use imap_types::core::{IString, Literal, NString, Quoted, Vec1};
use imap_types::envelope::{Address, Envelope};

/// Deeper nesting is treated as an opaque leaf.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct Part {
    pub header: Range<usize>,
    pub body: Range<usize>,
    pub mime_type: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    pub children: Vec<Part>,
    /// The encapsulated message of a `message/rfc822` part.
    pub message: Option<Box<Part>>,
}

impl Part {
    fn is_multipart(&self) -> bool {
        self.mime_type == "multipart"
    }
}

pub fn parse(raw: &[u8]) -> Part {
    parse_part(raw, 0, raw.len(), false, 0)
}

/// End of the header block of `raw[start..end]`: the index of the first
/// body byte (after the blank line), or `end` when there is no blank line.
fn header_end(raw: &[u8], start: usize, end: usize) -> usize {
    let mut index = start;
    while index < end {
        let line_end = raw[index..end]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| index + offset + 1)
            .unwrap_or(end);
        let line = &raw[index..line_end];
        if line == b"\r\n" || line == b"\n" {
            return line_end;
        }
        index = line_end;
    }
    end
}

/// Unfolded header fields of `raw[range]`, names as written.
pub fn fields(raw: &[u8], range: Range<usize>) -> Vec<(String, Vec<u8>)> {
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    for line in raw[range].split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some((_, value)) = fields.last_mut() {
                value.extend_from_slice(line);
            }
            continue;
        }
        if let Some(colon) = line.iter().position(|&byte| byte == b':') {
            let name = String::from_utf8_lossy(&line[..colon]).trim().to_owned();
            let value = trim(&line[colon + 1..]).to_vec();
            fields.push((name, value));
        }
    }
    fields
}

fn trim(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &value[start..end]
}

pub fn field<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(have, _)| have.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_slice())
}

type Params = Vec<(String, String)>;

/// `type/subtype; name=value; ...`, names lowercased.
fn content_type(value: Option<&[u8]>) -> Option<(String, String, Params)> {
    let value = String::from_utf8_lossy(value?).into_owned();
    let (kind, rest) = split_params(&value);
    let (mime_type, subtype) = kind.split_once('/')?;
    let (mime_type, subtype) = (
        mime_type.trim().to_ascii_lowercase(),
        subtype.trim().to_ascii_lowercase(),
    );
    if mime_type.is_empty() || subtype.is_empty() {
        return None;
    }
    Some((mime_type, subtype, rest))
}

/// Splits `value; a=b; c="d"` into the value and its parameters.
fn split_params(value: &str) -> (String, Vec<(String, String)>) {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            '\\' if quoted => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ';' if !quoted => parts.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    parts.push(current);
    let head = parts.remove(0).trim().to_owned();
    let params = parts
        .into_iter()
        .filter_map(|param| {
            let (name, value) = param.split_once('=')?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            let value = match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                Some(inner) => inner.replace("\\\"", "\"").replace("\\\\", "\\"),
                None => value.to_owned(),
            };
            (!name.is_empty()).then_some((name, value))
        })
        .collect();
    (head, params)
}

fn parse_part(raw: &[u8], start: usize, end: usize, digest_child: bool, depth: usize) -> Part {
    let body_start = header_end(raw, start, end);
    let header = start..body_start;
    let part_fields = fields(raw, header.clone());
    let (mime_type, subtype, params) = match content_type(field(&part_fields, "Content-Type")) {
        Some(found) => found,
        None if digest_child => ("message".to_owned(), "rfc822".to_owned(), Vec::new()),
        None => (
            "text".to_owned(),
            "plain".to_owned(),
            vec![("charset".to_owned(), "us-ascii".to_owned())],
        ),
    };
    let mut part = Part {
        header,
        body: body_start..end,
        mime_type,
        subtype,
        params,
        children: Vec::new(),
        message: None,
    };
    if depth >= MAX_DEPTH {
        // A multipart cut here has no children, which BODYSTRUCTURE cannot
        // express: show the cut part as opaque bytes.
        if part.is_multipart() {
            part.mime_type = "application".to_owned();
            part.subtype = "octet-stream".to_owned();
            part.params.clear();
        }
        return part;
    }
    if part.is_multipart() {
        let boundary = part
            .params
            .iter()
            .find(|(name, _)| name == "boundary")
            .map(|(_, value)| value.clone());
        if let Some(boundary) = boundary {
            let digest = part.subtype == "digest";
            for range in split_multipart(raw, body_start, end, boundary.as_bytes()) {
                part.children
                    .push(parse_part(raw, range.start, range.end, digest, depth + 1));
            }
        }
        if part.children.is_empty() {
            // A multipart without parts is shown as one empty text part.
            part.children.push(Part {
                header: body_start..body_start,
                body: body_start..body_start,
                mime_type: "text".to_owned(),
                subtype: "plain".to_owned(),
                params: vec![("charset".to_owned(), "us-ascii".to_owned())],
                children: Vec::new(),
                message: None,
            });
        }
    } else if part.mime_type == "message" && part.subtype == "rfc822" {
        part.message = Some(Box::new(parse_part(raw, body_start, end, false, depth + 1)));
    }
    part
}

/// Byte ranges of the body parts between `--boundary` lines. The line
/// break before a delimiter belongs to the delimiter.
fn split_multipart(raw: &[u8], start: usize, end: usize, boundary: &[u8]) -> Vec<Range<usize>> {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let mut parts = Vec::new();
    let mut current: Option<usize> = None;
    let mut index = start;
    while index < end {
        let line_end = raw[index..end]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| index + offset + 1)
            .unwrap_or(end);
        let line = &raw[index..line_end];
        if line.starts_with(&delimiter) {
            let rest = &line[delimiter.len()..];
            let closing = rest.starts_with(b"--");
            let rest = if closing { &rest[2..] } else { rest };
            if trim(rest).is_empty() {
                if let Some(part_start) = current {
                    let mut part_end = index;
                    if part_end > part_start && raw[part_end - 1] == b'\n' {
                        part_end -= 1;
                        if part_end > part_start && raw[part_end - 1] == b'\r' {
                            part_end -= 1;
                        }
                    }
                    parts.push(part_start..part_end.max(part_start));
                }
                if closing {
                    return parts;
                }
                current = Some(line_end);
            }
        }
        index = line_end;
    }
    if let Some(part_start) = current {
        parts.push(part_start..end);
    }
    parts
}

// --- addresses -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Special(char),
    Comment(String),
}

fn tokenize(value: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = value.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            c if c.is_whitespace() => {
                chars.next();
            }
            '(' => {
                let mut level = 0;
                let mut text = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(next) = chars.next() {
                                text.push(next);
                            }
                            continue;
                        }
                        '(' => {
                            level += 1;
                            if level == 1 {
                                continue;
                            }
                        }
                        ')' => {
                            level -= 1;
                            if level == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    text.push(c);
                }
                tokens.push(Token::Comment(text.trim().to_owned()));
            }
            '"' => {
                chars.next();
                let mut text = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(next) = chars.next() {
                                text.push(next);
                            }
                        }
                        '"' => break,
                        _ => text.push(c),
                    }
                }
                tokens.push(Token::Quoted(text));
            }
            '<' | '>' | '@' | ',' | ':' | ';' | '.' => {
                chars.next();
                tokens.push(Token::Special(c));
            }
            // A `)` with no `(` is dropped, or the loop would never advance.
            ')' => {
                chars.next();
            }
            _ => {
                let mut word = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || "()<>@,:;.\"".contains(c) {
                        break;
                    }
                    word.push(c);
                    chars.next();
                }
                tokens.push(Token::Word(word));
            }
        }
    }
    tokens
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailAddress {
    pub name: Option<String>,
    /// Source route (`@a,@b`), obsolete but still in the ENVELOPE.
    pub adl: Option<String>,
    pub mailbox: Option<String>,
    pub host: Option<String>,
}

/// Phrase words joined by single spaces, dots kept tight.
fn phrase(tokens: &[Token]) -> String {
    let mut text = String::new();
    for token in tokens {
        match token {
            Token::Word(word) | Token::Quoted(word) => {
                if !text.is_empty() && !text.ends_with('.') {
                    text.push(' ');
                }
                text.push_str(word);
            }
            Token::Special('.') => text.push('.'),
            Token::Special(_) | Token::Comment(_) => {}
        }
    }
    text
}

/// `local@domain` from addr-spec tokens, words joined without spaces.
fn addr_spec(tokens: &[Token]) -> (Option<String>, Option<String>) {
    let tokens: Vec<Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Comment(_)))
        .cloned()
        .collect();
    let tokens = tokens.as_slice();
    let at = tokens
        .iter()
        .position(|token| *token == Token::Special('@'));
    match at {
        Some(at) => (Some(join(&tokens[..at])), Some(join(&tokens[at + 1..]))),
        None if tokens.is_empty() => (None, None),
        // RFC 3501: a missing host is the empty string, not NIL, outside groups.
        None => (Some(join(tokens)), Some(String::new())),
    }
}

fn join(tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|token| match token {
            Token::Word(word) | Token::Quoted(word) => word.clone(),
            Token::Special(c) => c.to_string(),
            Token::Comment(_) => String::new(),
        })
        .collect()
}

/// A bare `addr-spec (comment)` has no phrase; like Dovecot, the
/// trailing comment becomes the display name.
fn comment_name(tokens: &[Token]) -> Option<String> {
    tokens.iter().rev().find_map(|token| match token {
        Token::Comment(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    })
}

/// An address list in ENVELOPE form: groups become a start marker (host
/// NIL, mailbox = group name) and an end marker (all NIL).
pub fn addresses(value: &[u8]) -> Vec<MailAddress> {
    let tokens = tokenize(&String::from_utf8_lossy(value));
    let mut result = Vec::new();
    let mut index = 0;
    let mut in_group = false;
    while index < tokens.len() {
        let start = index;
        while index < tokens.len()
            && !matches!(tokens[index], Token::Special(',' | '<' | ':' | ';'))
        {
            index += 1;
        }
        match tokens.get(index) {
            Some(Token::Special('<')) => {
                let name = phrase(&tokens[start..index]);
                let angle = index + 1;
                while index < tokens.len() && tokens[index] != Token::Special('>') {
                    index += 1;
                }
                // A source route ("@a,@b:") before the address goes to adl.
                let mut inner = &tokens[angle..index.min(tokens.len())];
                let mut adl = None;
                if let Some(colon) = inner.iter().position(|token| *token == Token::Special(':')) {
                    adl = Some(join(&inner[..colon]));
                    inner = &inner[colon + 1..];
                }
                let (mailbox, host) = addr_spec(inner);
                result.push(MailAddress {
                    name: (!name.is_empty()).then_some(name),
                    adl,
                    mailbox,
                    host,
                });
                index += 1;
                while index < tokens.len() && !matches!(tokens[index], Token::Special(',' | ';')) {
                    index += 1;
                }
                continue;
            }
            Some(Token::Special(':')) if !in_group => {
                result.push(MailAddress {
                    name: None,
                    adl: None,
                    mailbox: Some(phrase(&tokens[start..index])),
                    host: None,
                });
                in_group = true;
                index += 1;
                continue;
            }
            _ => {}
        }
        if index > start {
            let (mailbox, host) = addr_spec(&tokens[start..index]);
            if mailbox.is_some() {
                result.push(MailAddress {
                    name: comment_name(&tokens[start..index]),
                    adl: None,
                    mailbox,
                    host,
                });
            }
        }
        if tokens.get(index) == Some(&Token::Special(';')) && in_group {
            result.push(MailAddress {
                name: None,
                adl: None,
                mailbox: None,
                host: None,
            });
            in_group = false;
        }
        index += 1;
    }
    if in_group {
        result.push(MailAddress {
            name: None,
            adl: None,
            mailbox: None,
            host: None,
        });
    }
    result
}

// --- imap-types values ---------------------------------------------------

/// An IString holding `bytes`: quoted when it can be, else a literal (NUL
/// bytes, which no IMAP string may carry, are dropped).
pub fn istring(bytes: &[u8]) -> IString<'static> {
    if let Ok(quoted) = Quoted::try_from(bytes.to_vec()) {
        return IString::Quoted(quoted);
    }
    let cleaned: Vec<u8> = bytes.iter().copied().filter(|&byte| byte != 0).collect();
    match Literal::try_from(cleaned) {
        Ok(literal) => IString::Literal(literal),
        Err(_) => IString::Quoted(Quoted::try_from("").expect("the empty string is quotable")),
    }
}

pub fn nstring(bytes: Option<&[u8]>) -> NString<'static> {
    NString(bytes.map(istring))
}

fn address_list(value: Option<&[u8]>) -> Vec<Address<'static>> {
    value
        .map(addresses)
        .unwrap_or_default()
        .into_iter()
        .map(|address| Address {
            name: nstring(address.name.as_deref().map(str::as_bytes)),
            adl: nstring(address.adl.as_deref().map(str::as_bytes)),
            mailbox: nstring(address.mailbox.as_deref().map(str::as_bytes)),
            host: nstring(address.host.as_deref().map(str::as_bytes)),
        })
        .collect()
}

pub fn envelope(raw: &[u8], part: &Part) -> Envelope<'static> {
    let fields = fields(raw, part.header.clone());
    let get = |name: &str| field(&fields, name).filter(|value| !value.is_empty());
    let from = address_list(get("From"));
    let sender = match get("Sender") {
        Some(value) => address_list(Some(value)),
        None => from.clone(),
    };
    let reply_to = match get("Reply-To") {
        Some(value) => address_list(Some(value)),
        None => from.clone(),
    };
    Envelope {
        date: nstring(get("Date")),
        subject: nstring(get("Subject")),
        from,
        sender,
        reply_to,
        to: address_list(get("To")),
        cc: address_list(get("Cc")),
        bcc: address_list(get("Bcc")),
        in_reply_to: nstring(get("In-Reply-To")),
        message_id: nstring(get("Message-ID")),
    }
}

fn line_count(bytes: &[u8]) -> u32 {
    let newlines = bytes.iter().filter(|&&byte| byte == b'\n').count() as u32;
    if bytes.last().is_some_and(|&byte| byte != b'\n') {
        newlines + 1
    } else {
        newlines
    }
}

fn params_list(params: &[(String, String)]) -> Vec<(IString<'static>, IString<'static>)> {
    params
        .iter()
        .map(|(name, value)| (istring(name.as_bytes()), istring(value.as_bytes())))
        .collect()
}

fn disposition(fields: &[(String, Vec<u8>)]) -> Disposition<'static> {
    let disposition = field(fields, "Content-Disposition").map(|value| {
        let (kind, params) = split_params(&String::from_utf8_lossy(value));
        (
            istring(kind.to_ascii_lowercase().as_bytes()),
            params_list(&params),
        )
    });
    let language = field(fields, "Content-Language")
        .map(|value| {
            String::from_utf8_lossy(value)
                .split(',')
                .map(|tag| istring(tag.trim().as_bytes()))
                .collect()
        })
        .unwrap_or_default();
    Disposition {
        disposition,
        tail: Some(Language {
            language,
            tail: Some(Location {
                location: nstring(field(fields, "Content-Location")),
                extensions: Vec::new(),
            }),
        }),
    }
}

/// BODY (`extended = false`) or BODYSTRUCTURE of a part.
pub fn body_structure(raw: &[u8], part: &Part, extended: bool) -> BodyStructure<'static> {
    let part_fields = fields(raw, part.header.clone());
    if part.is_multipart() {
        let bodies: Vec<BodyStructure<'static>> = part
            .children
            .iter()
            .map(|child| body_structure(raw, child, extended))
            .collect();
        let bodies = Vec1::try_from(bodies).expect("a parsed multipart has at least one part");
        return BodyStructure::Multi {
            bodies,
            subtype: istring(part.subtype.as_bytes()),
            extension_data: extended.then(|| MultiPartExtensionData {
                parameter_list: params_list(&part.params),
                tail: Some(disposition(&part_fields)),
            }),
        };
    }
    let body_bytes = &raw[part.body.clone()];
    let encoding = field(&part_fields, "Content-Transfer-Encoding")
        .map(|value| String::from_utf8_lossy(value).trim().to_ascii_uppercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "7BIT".to_owned());
    let basic = BasicFields {
        parameter_list: params_list(&part.params),
        id: nstring(field(&part_fields, "Content-ID")),
        description: nstring(field(&part_fields, "Content-Description")),
        content_transfer_encoding: istring(encoding.as_bytes()),
        size: body_bytes.len() as u32,
    };
    let specific = match (&part.message, part.mime_type.as_str()) {
        (Some(message), _) => SpecificFields::Message {
            envelope: Box::new(envelope(raw, message)),
            body_structure: Box::new(body_structure(raw, message, extended)),
            number_of_lines: line_count(body_bytes),
        },
        (None, "text") => SpecificFields::Text {
            subtype: istring(part.subtype.as_bytes()),
            number_of_lines: line_count(body_bytes),
        },
        (None, _) => SpecificFields::Basic {
            r#type: istring(part.mime_type.as_bytes()),
            subtype: istring(part.subtype.as_bytes()),
        },
    };
    BodyStructure::Single {
        body: Body { basic, specific },
        extension_data: extended.then(|| SinglePartExtensionData {
            md5: nstring(field(&part_fields, "Content-MD5")),
            tail: Some(disposition(&part_fields)),
        }),
    }
}

// --- sections ------------------------------------------------------------

/// Resolves a part number path (RFC 3501 6.4.5) from the message root.
pub fn resolve<'a>(root: &'a Part, path: &[u32]) -> Option<&'a Part> {
    let mut current = root;
    for (depth, &number) in path.iter().enumerate() {
        let index = number.checked_sub(1)? as usize;
        let container: &Part = if depth == 0 {
            current
        } else {
            match &current.message {
                Some(message) => message,
                None => current,
            }
        };
        current = if container.is_multipart() {
            container.children.get(index)?
        } else if index == 0 && (depth == 0 || current.message.is_some()) {
            container
        } else {
            return None;
        };
    }
    Some(current)
}

/// The header lines of `raw[range]` whose names are (or, with `not`, are
/// not) in `names`, followed by the blank line.
pub fn header_fields(raw: &[u8], range: Range<usize>, names: &[String], not: bool) -> Vec<u8> {
    let mut output = Vec::new();
    let mut keep = false;
    let block = &raw[range];
    let mut index = 0;
    while index < block.len() {
        let line_end = block[index..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| index + offset + 1)
            .unwrap_or(block.len());
        let line = &block[index..line_end];
        index = line_end;
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if line[0] != b' ' && line[0] != b'\t' {
            let name = line
                .iter()
                .position(|&byte| byte == b':')
                .map(|colon| String::from_utf8_lossy(&line[..colon]).trim().to_owned());
            keep = match name {
                Some(name) => {
                    names
                        .iter()
                        .any(|wanted| wanted.eq_ignore_ascii_case(&name))
                        != not
                }
                None => false,
            };
        }
        if keep {
            output.extend_from_slice(line);
            if !line.ends_with(b"\n") {
                output.extend_from_slice(b"\r\n");
            }
        }
    }
    output.extend_from_slice(b"\r\n");
    output
}

// --- dates ---------------------------------------------------------------

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `dd-Mon-yyyy hh:mm:ss +0000` for an INTERNALDATE in UTC.
pub fn internal_date_text(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let in_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{day:02}-{}-{year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        in_day / 3600,
        in_day % 3600 / 60,
        in_day % 60
    )
}

/// Milliseconds of chrono's `DateTime<FixedOffset>` display form,
/// `2024-01-02 03:04:05 +01:00`.
pub fn parse_chrono_datetime(text: &str) -> Option<i64> {
    let mut parts = text.split(' ');
    let date = parts.next()?;
    let time = parts.next()?;
    let zone = parts.next()?;
    let days = parse_iso_date(date)?;
    let mut hms = time.split(':').map(|n| n.parse::<i64>().ok());
    let (h, m, s) = (hms.next()??, hms.next()??, hms.next()?.unwrap_or(0));
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let zone = zone.trim_start_matches(['+', '-']);
    let (zh, zm) = zone.split_once(':')?;
    let offset = sign * (zh.parse::<i64>().ok()? * 3600 + zm.parse::<i64>().ok()? * 60);
    Some(((days * 86_400 + h * 3600 + m * 60 + s) - offset) * 1000)
}

/// Days of chrono's `NaiveDate` display form, `2024-01-02`.
pub fn parse_iso_date(text: &str) -> Option<i64> {
    let mut parts = text.splitn(3, '-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<u32>().ok()?;
    let day = parts.next()?.parse::<u32>().ok()?;
    Some(days_from_civil(year, month, day))
}

/// The date part of an RFC 5322 Date header, as days (time and zone are
/// disregarded, RFC 3501 SENTBEFORE/SENTON/SENTSINCE).
pub fn header_date_days(value: &[u8]) -> Option<i64> {
    let text = String::from_utf8_lossy(value);
    let text = match text.split_once(',') {
        Some((_, rest)) => rest.to_owned(),
        None => text.into_owned(),
    };
    let mut words = text.split_whitespace();
    let day = words.next()?.parse::<u32>().ok()?;
    let month = words.next()?;
    let month = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month))? as u32
        + 1;
    let mut year = words.next()?.parse::<i64>().ok()?;
    if year < 50 {
        year += 2000;
    } else if year < 1000 {
        year += 1900;
    }
    Some(days_from_civil(year, month, day))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for days in [-1, 0, 19_000, 20_000, 2_932_896] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(internal_date_text(0), "01-Jan-1970 00:00:00 +0000");
        assert_eq!(parse_chrono_datetime("1970-01-01 01:00:00 +01:00"), Some(0));
        assert_eq!(header_date_days(b"Thu, 1 Jan 1970 23:00:00 -0500"), Some(0));
    }

    #[test]
    fn addresses_cover_names_groups_and_bare_specs() {
        let parsed = addresses(b"\"Doe, J.\" <j@example.com>, bare@example.org, team: a@x.test;");
        assert_eq!(parsed[0].name.as_deref(), Some("Doe, J."));
        assert_eq!(parsed[0].mailbox.as_deref(), Some("j"));
        assert_eq!(parsed[1].host.as_deref(), Some("example.org"));
        assert_eq!(parsed[2].mailbox.as_deref(), Some("team"));
        assert_eq!(parsed[2].host, None);
        assert_eq!(parsed[3].mailbox.as_deref(), Some("a"));
        assert_eq!(
            parsed[4],
            MailAddress {
                name: None,
                adl: None,
                mailbox: None,
                host: None
            }
        );
    }

    #[test]
    fn a_stray_closing_parenthesis_ends_tokenizing() {
        let parsed = addresses(b"a) b@c.example, x)");
        assert_eq!(parsed[0].host.as_deref(), Some("c.example"));
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn a_multipart_cut_at_the_depth_limit_has_a_bodystructure() {
        let mut raw = Vec::new();
        for level in 0..=MAX_DEPTH {
            raw.extend_from_slice(
                format!(
                    "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
                )
                .as_bytes(),
            );
        }
        raw.extend_from_slice(b"\r\nleaf\r\n");
        let root = parse(&raw);
        let mut cut = &root;
        while let Some(child) = cut.children.first() {
            cut = child;
        }
        assert_eq!(cut.mime_type, "application");
        let _ = body_structure(&raw, &root, true);
    }

    #[test]
    fn comments_name_bare_specs_and_vanish_inside_addresses() {
        let parsed =
            addresses(b"user@domain (Real Name), <user (c)@ (c) domain.org>, <@route:u@d>");
        assert_eq!(parsed[0].name.as_deref(), Some("Real Name"));
        assert_eq!(parsed[0].host.as_deref(), Some("domain"));
        assert_eq!(parsed[1].name, None);
        assert_eq!(parsed[1].mailbox.as_deref(), Some("user"));
        assert_eq!(parsed[1].host.as_deref(), Some("domain.org"));
        assert_eq!(parsed[2].adl.as_deref(), Some("@route"));
        assert_eq!(parsed[2].mailbox.as_deref(), Some("u"));
    }

    #[test]
    fn multipart_parts_resolve_by_number() {
        let raw = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\npre\r\n--b\r\n\r\none\r\n--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\ninner body\r\n--b--\r\n";
        let root = parse(raw);
        assert_eq!(root.children.len(), 2);
        assert_eq!(&raw[resolve(&root, &[1]).unwrap().body.clone()], b"one");
        let inner = resolve(&root, &[2]).unwrap();
        assert_eq!(
            &raw[inner.body.clone()],
            b"Subject: inner\r\n\r\ninner body"
        );
        assert_eq!(
            &raw[resolve(&root, &[2, 1]).unwrap().body.clone()],
            b"inner body"
        );
        assert!(resolve(&root, &[3]).is_none());
    }

    #[test]
    fn single_part_body_is_part_one() {
        let raw = b"Subject: x\r\n\r\nhello\r\n";
        let root = parse(raw);
        assert_eq!(
            &raw[resolve(&root, &[1]).unwrap().body.clone()],
            b"hello\r\n"
        );
        assert!(resolve(&root, &[2]).is_none());
    }

    #[test]
    fn header_fields_filter_and_end_with_a_blank_line() {
        let raw = b"From: a@b\r\nSubject: x\r\n y\r\nTo: c@d\r\n\r\nbody";
        let names = vec!["subject".to_owned()];
        assert_eq!(
            header_fields(raw, 0..raw.len(), &names, false),
            b"Subject: x\r\n y\r\n\r\n"
        );
        assert_eq!(
            header_fields(raw, 0..raw.len(), &names, true),
            b"From: a@b\r\nTo: c@d\r\n\r\n"
        );
    }
}

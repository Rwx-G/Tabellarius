//! What a person sees of a message in a list: whether it has a file, and how
//! its text starts.

use mail_parser::{Charset, html_to_text};
use tabellarius_types::limits::{MIME_PREVIEW_MAX_CHARS, MIME_PREVIEW_SOURCE_MAX_BYTES};
use tabellarius_types::text::{one_line, shows_nothing};

use crate::bodies::Budget;
use crate::kept::Stops;
use crate::message::{Content, Disposition, Limit, Part};

/// The parts of the message itself, with their places: not those of the
/// messages it holds.
fn own(parts: &[Part]) -> impl Iterator<Item = (usize, &Part)> {
    let mut own: Vec<bool> = Vec::with_capacity(parts.len());
    for part in parts {
        own.push(
            part.parent
                .is_none_or(|parent| own[parent] && parts[parent].content != Content::Message),
        );
    }
    parts
        .iter()
        .enumerate()
        .zip(own)
        .filter_map(|(part, own)| own.then_some(part))
}

fn is_attached(part: &Part) -> bool {
    // RFC 2183, section 2.8: a disposition nobody knows is an attachment.
    matches!(
        part.disposition,
        Some(Disposition::Attachment | Disposition::Other(_))
    )
}

fn is_text(part: &Part) -> bool {
    part.content == Content::Leaf
        && part.media_type == "text"
        && matches!(part.media_subtype.as_str(), "plain" | "html")
        && !is_attached(part)
}

/// Whether the message has a file to offer: the rule is that of
/// [`Message::has_attachment`](crate::Message::has_attachment).
pub(crate) fn has_attachment(parts: &[Part]) -> bool {
    let has_html = own(parts).any(|(_, part)| is_text(part) && part.media_subtype == "html");
    own(parts).any(|(_, part)| {
        let holder = part.parent.map(|parent| &parts[parent]);
        let in_multipart = |subtype: &str| {
            holder.is_some_and(|holder| {
                holder.content == Content::Multipart && holder.media_subtype == subtype
            })
        };
        let is_signature = in_multipart("signed")
            && part.media_type == "application"
            && matches!(
                part.media_subtype.as_str(),
                "pgp-signature" | "pkcs7-signature" | "x-pkcs7-signature"
            );
        let is_shown_by_the_html = has_html
            && part.media_type == "image"
            && part.content_id.is_some()
            && !is_attached(part);
        // One that was not opened is read as a leaf.
        let is_container = part.content == Content::Multipart || part.media_type == "multipart";
        let is_nameless = part.file_name.is_none();
        let is_a_way_to_read_it = in_multipart("alternative") && !is_attached(part);
        !is_container
            && !is_signature
            && !is_shown_by_the_html
            && !(is_nameless && (is_text(part) || is_a_way_to_read_it))
    })
}

/// The start of the first text of the message that shows something. `bytes`
/// are those of the message.
pub(crate) fn preview(
    parts: &[Part],
    bytes: &[u8],
    budget: &mut Budget,
    stops: &mut Stops,
) -> String {
    for (_, part) in own(parts).filter(|(_, part)| is_text(part)) {
        let body = &bytes[part.body.clone()];
        let start = &body[..body.len().min(MIME_PREVIEW_SOURCE_MAX_BYTES)];
        let Some(decoded) = budget.decode(&part.encoding, start) else {
            stops.add(Limit::DecodedBytes);
            return String::new();
        };
        let charset = part
            .charset
            .as_deref()
            .and_then(|label| Charset::from_label(label.as_bytes()))
            .unwrap_or_default();
        let mut text = charset.decode(&decoded);
        if start.len() < body.len() {
            // The last character may be cut in the middle.
            let whole = text.trim_end_matches(char::REPLACEMENT_CHARACTER).len();
            text.to_mut().truncate(whole);
        }
        let shown = if part.media_subtype == "html" {
            start_of(&html_to_text(&text))
        } else {
            start_of(&text)
        };
        // Newsletters fill the start of their text with characters that show
        // nothing.
        if !shown
            .chars()
            .all(|character| character.is_whitespace() || shows_nothing(character))
        {
            return shown;
        }
    }
    String::new()
}

/// The first characters of `text`, with one space for each run of white
/// space.
fn start_of(text: &str) -> String {
    let mut start = String::new();
    let mut length = 0;
    for word in text.split_whitespace() {
        let word = one_line(word);
        let space = usize::from(length > 0);
        if word.is_empty() || length + space >= MIME_PREVIEW_MAX_CHARS {
            continue;
        }
        if space > 0 {
            start.push(' ');
        }
        length += space;
        for character in word.chars().take(MIME_PREVIEW_MAX_CHARS - length) {
            start.push(character);
            length += 1;
        }
        if length == MIME_PREVIEW_MAX_CHARS {
            break;
        }
    }
    start
}

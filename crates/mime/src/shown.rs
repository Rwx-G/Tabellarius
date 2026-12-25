//! What a person sees of a message: whether it has a file, and the text of
//! its parts, whose start is the preview.

use std::collections::BTreeMap;

use mail_parser::html_to_text;
use tabellarius_types::limits::{MIME_PREVIEW_MAX_CHARS, MIME_PREVIEW_SOURCE_MAX_BYTES};
use tabellarius_types::text::{on_one_line, shows_nothing};

use crate::bodies::Budget;
use crate::charset;
use crate::kept::Stops;
use crate::message::{Content, Disposition, Limit, Message, Part};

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

/// Whether the part is a multipart of this `subtype`.
pub(crate) fn is_multipart(part: &Part, subtype: &str) -> bool {
    part.content == Content::Multipart && part.media_subtype == subtype
}

/// Whether the part is a text the message shows, not one it attaches.
pub(crate) fn is_text(part: &Part) -> bool {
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
        let in_multipart =
            |subtype: &str| holder.is_some_and(|holder| is_multipart(holder, subtype));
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

/// A text among the parts of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextPart {
    /// Its place in [`Message::parts`].
    pub part: usize,
    /// Whether it is HTML; plain otherwise.
    pub is_html: bool,
    /// Whether most readers show it. Of a `multipart/alternative` they show the
    /// last part that has HTML, or the last one that has a text.
    pub is_shown: bool,
}

/// The texts of `message` that are no attachment, in their order. Those of the
/// messages it holds are not among them: a reader opens each on its own.
///
/// ```
/// use tabellarius_mime::{read, text_parts};
///
/// let mail = b"Content-Type: multipart/alternative; boundary=b\n\n\
///     --b\n\nplain\n--b\nContent-Type: text/html\n\n<p>page\n--b--\n";
/// let parts = text_parts(&read(mail));
/// let seen: Vec<_> = parts.iter().map(|it| (it.part, it.is_html, it.is_shown)).collect();
/// assert_eq!(seen, [(1, false, false), (2, true, true)]);
/// ```
pub fn text_parts(message: &Message) -> Vec<TextPart> {
    let parts = &message.parts;
    // Each part up from a text with the alternative that holds it.
    let ways_up = |part: usize| {
        let above = |part: usize| parts[part].parent.map(|holder| (part, holder));
        std::iter::successors(above(part), move |&(_, holder)| above(holder))
            .filter(|&(_, holder)| is_multipart(&parts[holder], "alternative"))
    };
    let mut texts: Vec<_> = own(parts)
        .filter(|(_, part)| is_text(part))
        .map(|(place, part)| TextPart {
            part: place,
            is_html: part.media_subtype == "html",
            is_shown: true,
        })
        .collect();
    let mut chosen: BTreeMap<usize, (bool, usize)> = BTreeMap::new();
    for text in &texts {
        for (way, holder) in ways_up(text.part) {
            let best = chosen.entry(holder).or_default();
            *best = (*best).max((text.is_html, way));
        }
    }
    for text in &mut texts {
        text.is_shown = ways_up(text.part)
            .all(|(way, holder)| chosen.get(&holder).is_none_or(|&(_, best)| best == way));
    }
    texts
}

/// How much of a text is wanted.
#[derive(Clone, Copy)]
pub(crate) struct Wanted {
    /// The bytes of the body that are read, as transferred.
    pub(crate) source_max: usize,
    /// The most the text may measure, in what `measure` counts.
    pub(crate) text_max: usize,
    pub(crate) measure: fn(char) -> usize,
    /// What stands for a character in the text, `None` for nothing.
    pub(crate) show: fn(char) -> Option<char>,
}

/// The start of a text, with one space for each run of white space.
#[derive(Default)]
pub(crate) struct Start {
    pub(crate) text: String,
    /// Whether the text went on past [`Wanted::text_max`].
    pub(crate) is_cut: bool,
}

/// The start of the first text of the message that shows something. `bytes`
/// are those of the message.
pub(crate) fn preview(
    parts: &[Part],
    bytes: &[u8],
    budget: &mut Budget,
    stops: &mut Stops,
) -> String {
    let wanted = Wanted {
        source_max: MIME_PREVIEW_SOURCE_MAX_BYTES,
        text_max: MIME_PREVIEW_MAX_CHARS,
        measure: |_| 1,
        show: on_one_line,
    };
    // Newsletters fill the start of their text with characters that show
    // nothing.
    let shows = |character: char| !character.is_whitespace() && !shows_nothing(character);
    for (_, part) in own(parts).filter(|(_, part)| is_text(part)) {
        let Some(start) = text_of(part, bytes, wanted, budget) else {
            stops.add(Limit::DecodedBytes);
            return String::new();
        };
        if start.text.chars().any(shows) {
            return start.text;
        }
    }
    String::new()
}

/// The start of the text of `part`, whose ranges count in `source`. `None`
/// when the budget does not cover it.
pub(crate) fn text_of(
    part: &Part,
    source: &[u8],
    wanted: Wanted,
    budget: &mut Budget,
) -> Option<Start> {
    let body = source.get(part.body.clone()).unwrap_or_default();
    let read = &body[..body.len().min(wanted.source_max)];
    let decoded = budget.decode(&part.encoding, read)?;
    let is_cut = read.len() < body.len();
    let text = charset::body(part.charset.as_deref(), &decoded, is_cut);
    Some(if part.media_subtype == "html" {
        start_of(&html_to_text(&text), wanted)
    } else {
        start_of(&text, wanted)
    })
}

fn start_of(text: &str, wanted: Wanted) -> Start {
    let mut start = Start::default();
    let mut length = 0;
    let mut is_apart = false;
    // One character at a time: a word may be as long as the text, and a copy
    // of it would count in the memory.
    for character in text.chars().filter_map(wanted.show) {
        if character.is_whitespace() {
            is_apart = !start.text.is_empty();
            continue;
        }
        if is_apart {
            length += (wanted.measure)(' ');
        }
        length += (wanted.measure)(character);
        if length > wanted.text_max {
            start.is_cut = true;
            break;
        }
        if is_apart {
            start.text.push(' ');
            is_apart = false;
        }
        start.text.push(character);
    }
    start
}

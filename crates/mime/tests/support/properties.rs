//! What holds of any bytes that are read: shared by the tests of the crate
//! and by its fuzz target.

use std::collections::BTreeMap;
use std::ops::Range;

use mail_parser::{HeaderForm, MessageParser};
use tabellarius_mime::{
    AddressGroup, Bodies, BodyError, Content, Disposition, Limit, Message, Part, Source,
    TransferEncoding, Unclaimed, read, searchable_text,
};
use tabellarius_types::limits::{
    MIME_ADDRESSES_MAX, MIME_DECODED_SIZE_FACTOR, MIME_DEPTH_MAX, MIME_ENCODED_NESTING_MAX,
    MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_FIELDS_MAX, MIME_HEADER_ITEMS_MAX,
    MIME_IDENTIFIERS_MAX, MIME_PARTS_MAX, MIME_PREVIEW_MAX_CHARS, MIME_PREVIEW_SOURCE_MAX_BYTES,
    MIME_TEXT_MAX_BYTES, SEARCH_BODY_MAX_BYTES,
};
use tabellarius_types::text::{is_one_line, searched, shows_nothing};

/// Reads `bytes` and panics when something that must hold does not.
pub fn check(bytes: &[u8]) -> Message {
    let message = read(bytes);
    assert_eq!(message, read(bytes), "a second reading differs");
    assert_eq!(message.size, bytes.len());
    let budget = bytes.len() * MIME_DECODED_SIZE_FACTOR;
    assert!(message.decoded_bytes <= budget);
    check_tree(&message);
    check_texts(&message);
    check_addresses(&message, bytes);
    check_ranges(&message, bytes);
    check_walk(&message, bytes, budget);
    check_searchable(&message, bytes);
    check_header_change(bytes);
    if message.is_whole() {
        check_closed(&message, bytes);
        check_structure(&message, bytes);
        check_labels(&message, bytes);
    }
    message
}

/// A message whose header the server changed is not read again: what was read
/// follows the change, to what a reading would give.
fn check_header_change(bytes: &[u8]) {
    const TRACE: &[u8] = b"Return-Path: <>\r\n";
    const ADDED: &[u8] = b"Authentication-Results: mail.example.org;\r\n\tspf=pass\r\n";
    const READ_AGAIN: usize = 1 << 16;
    if bytes.len() > READ_AGAIN || bytes.starts_with(b" ") || bytes.starts_with(b"\t") {
        return;
    }
    let before = [TRACE, bytes].concat();
    let mut unclaimed = Unclaimed::from(TRACE.len());
    let mut after = [TRACE, ADDED].concat();
    let mut kept = 0;
    while let Some(piece) = unclaimed.next(&before, None) {
        kept += piece.len();
        after.extend_from_slice(&before[piece]);
    }
    let (mut message, again) = (read(&before), read(&after));
    if message.is_whole() && again.is_whole() {
        message.follow_header(ADDED.len(), bytes.len() - kept);
        assert_eq!(message, again, "the change of a header");
    }
}

/// Charsets the encoding standard of the WHATWG names and does not decode:
/// the parser reads one U+FFFD for any text in them.
pub const UNDECODED: &[&str] = &[
    "iso-2022-kr",
    "iso-2022-cn",
    "iso-2022-cn-ext",
    "csiso2022kr",
    "hz-gb-2312",
    "replacement",
];

/// Nothing is lost for a label alone: what is read of a message that is
/// whole is what is read of it with charsets nobody knows in the place of
/// those the parser knows and does not decode.
///
/// A boundary the parser would lose is hidden, so a message with one is not
/// whole.
fn check_labels(message: &Message, bytes: &[u8]) {
    /// Reading a longer message once more would take too long.
    const READ_AGAIN: usize = 1 << 16;
    let mut lines = bytes.split(|&byte| byte == b'\n');
    if bytes.len() > READ_AGAIN || lines.any(may_be_no_label) {
        return;
    }
    let others = with_unknown_labels(bytes);
    if others == bytes {
        return;
    }
    let other = read(&others);
    if !other.is_whole() {
        return;
    }
    let shown = |message: &Message| {
        let parts = message.parts.iter();
        let parts = parts.filter(|part| part.source == Source::Message);
        let parts: Vec<_> = parts
            .map(|part| {
                let names = (&part.charset, &part.file_name, part.file_names_differ);
                (&part.header, &part.body, names)
            })
            .collect();
        let senders = (&message.from, &message.sender, &message.reply_to);
        let recipients = (&message.to, &message.cc, &message.bcc);
        let texts = (&message.subject, senders, recipients);
        // A byte order mark says how a text is written, and is none of it.
        let shown = format!("{texts:?} {parts:#?}").replace(r"\u{feff}", "");
        // A label in a text is another one there.
        let shown = with_unknown_labels(shown.as_bytes());
        String::from_utf8_lossy(&shown).into_owned()
    };
    assert_eq!(shown(message), shown(&other), "lost for a label");
}

/// Every place of one of [`UNDECODED`] in `line`, and its end.
fn labels(line: &[u8]) -> impl Iterator<Item = Range<usize>> {
    UNDECODED.iter().flat_map(|label| {
        let label = label.as_bytes();
        let pieces = line.windows(label.len()).enumerate();
        pieces
            .filter(|(_, piece)| piece.eq_ignore_ascii_case(label))
            .map(|(at, piece)| at..at + piece.len())
    })
}

/// Whether what looks like a label in `line` may be something else: a part
/// of a text in base64, of a boundary, or of a value of RFC 2231, whose charset
/// may read these bytes as other characters.
fn may_be_no_label(line: &[u8]) -> bool {
    let is_base64 = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=');
    let is_boundary = line.trim_ascii_start().starts_with(b"--");
    labels(line).any(|label| {
        let before = &line[..label.start];
        is_boundary
            || line.get(label.end).is_some_and(is_base64)
            || before.last().is_some_and(u8::is_ascii_alphanumeric)
            || (before.windows(2).any(|pair| pair == b"*=") && !before.ends_with(b"*="))
            || before.ends_with(b"?b?")
            || before.ends_with(b"?B?")
    })
}

/// `text` with the last letter of each of [`UNDECODED`] another one: then
/// nobody knows it.
fn with_unknown_labels(text: &[u8]) -> Vec<u8> {
    let mut others = text.to_vec();
    for label in labels(text) {
        others[label.end - 1] = b'x';
    }
    others
}

/// The parts of a message that is whole are those the parser finds alone,
/// without anything hidden from it.
fn check_structure(message: &Message, bytes: &[u8]) {
    let parser = MessageParser::new()
        .unknown_headers(HeaderForm::Ignore)
        .max_depth(MIME_DEPTH_MAX)
        .max_parts(MIME_PARTS_MAX + 1)
        .max_encoded_nesting(0)
        .max_headers(MIME_HEADER_FIELDS_MAX)
        .max_header_size(MIME_HEADER_BLOCK_MAX_BYTES)
        .max_header_values(MIME_HEADER_ITEMS_MAX);
    let holders = message
        .parts
        .iter()
        .enumerate()
        .filter_map(|(index, part)| {
            let is_opened = message
                .children(index)
                .any(|(_, child)| child.source == Source::DecodedBody(index));
            (is_opened && part.content == Content::Message).then_some(index)
        });
    for holder in std::iter::once(None).chain(holders.map(Some)) {
        // One budget each, as a walk down to one body has.
        let mut bodies = Bodies::new(message, bytes);
        let body = holder.map(|index| bodies.decoded(index).expect("the reading decoded it"));
        let source = holder.map_or(Source::Message, Source::DecodedBody);
        let places: Vec<usize> = (0..message.parts.len())
            .filter(|&index| message.parts[index].source == source)
            .collect();
        let read = places.iter().map(|&index| {
            let part = &message.parts[index];
            let parent = part
                .parent
                .and_then(|parent| places.iter().position(|&place| place == parent));
            (part.header.start, part.body.clone(), parent)
        });
        let parsed = parser.parse(body.as_deref().unwrap_or(bytes));
        let found = parsed.iter().flat_map(|parsed| {
            parsed.parts().map(|part| {
                let parent = part.parent().or_else(|| part.message().container());
                let body = part.offset_body() as usize..part.offset_end() as usize;
                let parent = parent.map(|parent| parent.id() as usize);
                (part.offset_header() as usize, body, parent)
            })
        });
        assert!(read.eq(found), "the parts of {source:?} are others");
    }
}

/// A message is left closed in one that is whole only when there is nothing
/// to read in it.
fn check_closed(message: &Message, bytes: &[u8]) {
    for (index, part) in message.parts.iter().enumerate() {
        if part.content == Content::Leaf
            && part.media_type == "message"
            && matches!(part.media_subtype.as_str(), "rfc822" | "global")
        {
            let mut bodies = Bodies::new(message, bytes);
            let body = bodies.decoded(index).expect("the reading decoded it");
            assert!(read(&body).parts.is_empty(), "left closed: {part:?}");
        }
    }
}

fn check_tree(message: &Message) {
    assert!(message.parts.len() <= MIME_PARTS_MAX);
    let mut depths = Vec::new();
    let mut nesting = Vec::new();
    for (index, part) in message.parts.iter().enumerate() {
        assert_eq!(part.parent.is_none(), index == 0);
        let (depth, encoded) = match part.parent {
            None => (1, 0),
            Some(parent) => {
                assert!(parent < index, "a part comes before the one that holds it");
                let holder = &message.parts[parent];
                assert_ne!(holder.content, Content::Leaf);
                let entered = part.source != holder.source;
                if entered {
                    assert_eq!(part.source, Source::DecodedBody(parent));
                }
                (depths[parent] + 1, nesting[parent] + usize::from(entered))
            }
        };
        assert!(depth <= MIME_DEPTH_MAX);
        assert!(encoded <= MIME_ENCODED_NESTING_MAX);
        depths.push(depth);
        nesting.push(encoded);
        let children = message.children(index).count();
        match part.content {
            Content::Leaf => assert_eq!(children, 0),
            Content::Message => assert!(
                children == 1 || message.stopped_by.contains(&Limit::Parts),
                "a message has one part at the top"
            ),
            Content::Multipart => {}
        }
    }
    // A limit is named because it was reached.
    for limit in &message.stopped_by {
        assert!(!message.is_whole());
        match limit {
            Limit::Depth => assert!(depths.contains(&MIME_DEPTH_MAX)),
            Limit::Parts => assert_eq!(message.parts.len(), MIME_PARTS_MAX),
            Limit::EncodedNesting => assert!(nesting.contains(&MIME_ENCODED_NESTING_MAX)),
            _ => {}
        }
    }
}

/// An address is one piece of the header as it is written, with a local
/// part, a domain and one `@` between them.
fn check_addresses(message: &Message, bytes: &[u8]) {
    /// Longer messages would take too long to search.
    const SEARCHED: usize = 1 << 16;
    let lists = [
        &message.from,
        &message.sender,
        &message.reply_to,
        &message.to,
        &message.cc,
        &message.bcc,
    ];
    let mailboxes = lists
        .into_iter()
        .flatten()
        .flat_map(|group| &group.mailboxes);
    for address in mailboxes.filter_map(|mailbox| mailbox.address.as_ref()) {
        let (local, domain) = address.rsplit_once('@').expect("an address has an @");
        assert!(!local.is_empty() && !domain.is_empty(), "{address:?}");
        let is_quoted = local.len() > 1 && local.starts_with('"') && local.ends_with('"');
        assert!(
            is_quoted || !local.contains(['@', '"', '\\', ' ']),
            "{address:?}"
        );
        assert!(!domain.contains(['"', '\\', ' ', '<', '>']), "{address:?}");
        assert!(!address.chars().any(shows_nothing), "{address:?}");
        if bytes.len() <= SEARCHED {
            let mut pieces = bytes.windows(address.len());
            assert!(
                pieces.any(|piece| piece == address.as_bytes()),
                "{address:?}"
            );
        }
    }
}

/// A text and what a search reads for it are the same to a search, but for
/// the marks that stand for a character that turns a line.
fn check_searched(message: &Message, shown: &str) {
    let read = message.as_searched(shown);
    assert!(is_one_line(read), "{read:?}");
    assert!(read.len() <= MIME_TEXT_MAX_BYTES);
    if !shown.contains('\u{fffd}') {
        assert_eq!(read, shown);
    }
}

fn check_texts(message: &Message) {
    check_searched(message, &message.subject);
    let shown = |text: &str| {
        assert!(is_one_line(text), "{text:?}");
        assert!(text.len() <= MIME_TEXT_MAX_BYTES);
    };
    let groups = |groups: &[AddressGroup]| {
        assert!(groups.len() <= MIME_ADDRESSES_MAX);
        let mailboxes = groups.iter().flat_map(|group| &group.mailboxes);
        assert!(mailboxes.clone().count() <= MIME_ADDRESSES_MAX);
        for name in groups.iter().filter_map(|group| group.name.as_ref()) {
            shown(name);
        }
        for mailbox in mailboxes {
            mailbox
                .name
                .iter()
                .chain(&mailbox.address)
                .for_each(|text| shown(text));
        }
    };
    for list in [
        &message.from,
        &message.sender,
        &message.reply_to,
        &message.to,
        &message.cc,
        &message.bcc,
    ] {
        groups(list);
    }
    for list in [&message.references, &message.in_reply_to] {
        assert!(list.len() <= MIME_IDENTIFIERS_MAX);
    }
    let identifiers = message.message_id.iter();
    for identifier in identifiers
        .chain(&message.references)
        .chain(&message.in_reply_to)
    {
        shown(identifier);
        assert!(!identifier.is_empty());
    }
    shown(&message.subject);
    shown(&message.base_subject);
    shown(&message.preview);
    assert!(message.preview.chars().count() <= MIME_PREVIEW_MAX_CHARS);
    for part in &message.parts {
        shown(&part.media_type);
        shown(&part.media_subtype);
        part.charset
            .iter()
            .chain(&part.content_id)
            .for_each(|text| shown(text));
        if let Some(name) = &part.file_name {
            shown(name.as_text());
        }
        if let TransferEncoding::Other(name) = &part.encoding {
            shown(name);
        }
        if let Some(Disposition::Other(name)) = &part.disposition {
            shown(name);
        }
    }
}

/// The parts that hold no other part of their own source: they share its
/// bytes out.
fn leaves_of_sources(message: &Message) -> impl Iterator<Item = &Part> {
    message
        .parts
        .iter()
        .enumerate()
        .filter_map(|(index, part)| {
            let mut children = message.children(index);
            children
                .all(|(_, child)| child.source != part.source)
                .then_some(part)
        })
}

fn check_ranges(message: &Message, bytes: &[u8]) {
    let mut ends: BTreeMap<Option<usize>, usize> = BTreeMap::new();
    for part in leaves_of_sources(message) {
        assert!(part.header.start <= part.header.end);
        assert_eq!(part.header.end, part.body.start);
        assert!(part.body.start <= part.body.end);
        let source = match part.source {
            Source::Message => {
                assert!(part.body.end <= bytes.len());
                None
            }
            Source::DecodedBody(holder) => Some(holder),
        };
        let end = ends.entry(source).or_default();
        assert!(*end <= part.header.start, "two leaves overlap: {part:?}");
        *end = part.body.end;
    }
}

/// The text for a search is lines that are each safe, with nothing that cannot
/// be seen. A shorter one is the start of a longer one. It starts with what a
/// search reads of the preview when no text of another message may come
/// before.
fn check_searchable(message: &Message, bytes: &[u8]) {
    let whole = searchable_text(message, bytes, SEARCH_BODY_MAX_BYTES);
    assert!(whole.len() <= SEARCH_BODY_MAX_BYTES);
    assert!(
        whole.is_empty()
            || whole
                .lines()
                .all(|line| is_one_line(line) && line == line.trim())
    );
    assert!(!whole.contains("  "));
    assert!(!whole.chars().any(shows_nothing), "{whole:?}");
    for shorter in [0, 1, 2, whole.len() / 2, whole.len().saturating_sub(1)] {
        let cut = searchable_text(message, bytes, shorter);
        assert!(cut.len() <= shorter);
        assert!(whole.starts_with(&cut), "{cut:?} {whole:?}");
    }
    let holds_none = message
        .parts
        .iter()
        .all(|part| part.content != Content::Message);
    if holds_none && bytes.len() <= MIME_PREVIEW_SOURCE_MAX_BYTES {
        // The preview shows U+FFFD for some characters that show nothing.
        let known = message.preview.split(char::REPLACEMENT_CHARACTER).next();
        let known: String = known
            .unwrap_or_default()
            .chars()
            .filter_map(searched)
            .collect();
        let known = known.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(known.is_empty() || !whole.is_empty(), "{message:?}");
        if !may_hide_a_start(message, bytes) {
            assert!(whole.starts_with(&known), "{message:?} {whole:?}");
            assert!(!message.preview.is_empty() || whole.is_empty(), "{whole:?}");
        }
    }
}

/// Whether a text may start with as many characters that show nothing as a
/// preview has. The preview then skips that text, and a search does not. In
/// the charsets that are named here such a character takes a byte that is not
/// ASCII, or an entity of HTML.
fn may_hide_a_start(message: &Message, bytes: &[u8]) -> bool {
    let mut bodies = Bodies::new(message, bytes);
    message.parts.iter().enumerate().any(|(place, part)| {
        if part.content != Content::Leaf || part.media_type != "text" {
            return false;
        }
        let is_like_ascii = part.charset.as_deref().is_none_or(|charset| {
            ["utf-8", "us-ascii", "iso-8859-1"]
                .iter()
                .any(|known| charset.eq_ignore_ascii_case(known))
        });
        let hidden = |body: &[u8]| {
            let may_hide = body
                .iter()
                .filter(|&&byte| !byte.is_ascii() || byte == b'&');
            may_hide.count()
        };
        !is_like_ascii
            || bodies
                .decoded(place)
                .is_ok_and(|body| hidden(&body) >= MIME_PREVIEW_MAX_CHARS)
    })
}

fn check_walk(message: &Message, bytes: &[u8], budget: usize) {
    // The reading opened every source within the budget: so can a walk.
    let mut raw = Bodies::new(message, bytes);
    for (index, part) in message.parts.iter().enumerate() {
        let body = raw.raw(index).expect("the body of a part");
        assert_eq!(body.len(), part.body.len());
        if part.source == Source::Message {
            assert_eq!(body, &bytes[part.body.clone()]);
        }
    }
    let mut walk = Bodies::new(message, bytes);
    let mut decoded = 0;
    for (index, part) in message.parts.iter().enumerate() {
        if part.content != Content::Leaf {
            continue;
        }
        match walk.decoded(index) {
            Ok(body) => {
                if matches!(
                    part.encoding,
                    TransferEncoding::Base64 | TransferEncoding::QuotedPrintable
                ) {
                    decoded += body.len();
                }
            }
            Err(error) => assert_eq!(error, BodyError::OverBudget),
        }
    }
    assert!(decoded <= budget);
    assert_eq!(
        walk.raw(message.parts.len()),
        Err(BodyError::NoSuchPart),
        "a part past the last one"
    );
}

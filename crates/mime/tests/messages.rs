//! Messages read as a whole: ordinary ones, those past a limit, and what
//! holds of all of them.

#![forbid(unsafe_code)]

#[path = "support/choice.rs"]
mod choice;
#[path = "support/hostile.rs"]
mod hostile;
#[path = "support/properties.rs"]
mod properties;
#[path = "support/shapes.rs"]
mod shapes;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use choice::{Choice, replaced};
use hostile::{TEXTS, list};
use mail_parser::{Charset, HeaderForm};
use properties::{UNDECODED, check};
use tabellarius_mime::{
    Bodies, BodyError, Content, Disposition, Header, Limit, Mailbox, Message, Part, Source,
    TransferEncoding, searchable_text,
};
use tabellarius_types::limits::{
    MIME_DECODED_SIZE_FACTOR, MIME_DEPTH_MAX, MIME_ENCODED_NESTING_MAX,
    MIME_HEADER_BLOCK_MAX_BYTES, MIME_HEADER_FIELDS_MAX, MIME_HEADER_ITEMS_MAX,
    MIME_HEADER_TEXT_MAX_BYTES, MIME_HEADER_VALUE_MAX_BYTES, MIME_IDENTIFIERS_MAX, MIME_PARTS_MAX,
    MIME_PREVIEW_MAX_CHARS, MIME_PREVIEW_SOURCE_MAX_BYTES, MIME_TEXT_MAX_BYTES,
    SEARCH_BODY_MAX_BYTES, SEARCH_SOURCE_MAX_BYTES,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn fixtures() -> Vec<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mails: Vec<Vec<u8>> = fs::read_dir(dir)
        .expect("the fixtures are listed")
        .map(|entry| fs::read(entry.expect("an entry").path()).expect("a fixture is readable"))
        .collect();
    assert!(!mails.is_empty());
    mails
}

/// The tree as a text: a line per part, indented by its depth.
fn tree(message: &Message) -> Vec<String> {
    fn add(message: &Message, index: usize, depth: usize, lines: &mut Vec<String>) {
        let part = &message.parts[index];
        lines.push(format!(
            "{}{}/{}",
            "  ".repeat(depth),
            part.media_type,
            part.media_subtype
        ));
        for (child, _) in message.children(index) {
            add(message, child, depth + 1, lines);
        }
    }
    let mut lines = Vec::new();
    if !message.parts.is_empty() {
        add(message, 0, 0, &mut lines);
    }
    lines
}

fn part_of<'m>(message: &'m Message, media_type: &str, subtype: &str) -> (usize, &'m Part) {
    message
        .parts
        .iter()
        .enumerate()
        .find(|(_, part)| part.media_type == media_type && part.media_subtype == subtype)
        .unwrap_or_else(|| panic!("no {media_type}/{subtype}"))
}

fn name_of(part: &Part) -> Option<&str> {
    part.file_name.as_ref().map(|name| name.as_text())
}

fn decoded(message: &Message, mail: &[u8], part: usize) -> Vec<u8> {
    let mut bodies = Bodies::new(message, mail);
    bodies.decoded(part).expect("a body").into_owned()
}

fn one_mailbox(name: Option<&str>, address: &str) -> Vec<Mailbox> {
    vec![Mailbox {
        name: name.map(str::to_owned),
        address: Some(address.to_owned()),
    }]
}

// ---------------------------------------------------------------------------
// Ordinary mail

#[test]
fn a_plain_message_gives_its_headers_and_its_text() {
    let mail = fixture("plain.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert!(message.repeated.is_empty());
    assert_eq!(message.message_id.as_deref(), Some("3.plain@example.com"));
    assert_eq!(message.in_reply_to, ["2.plain@example.org"]);
    assert_eq!(
        message.references,
        ["1.plain@example.com", "2.plain@example.org"]
    );
    assert_eq!(message.subject, "Re: The plan");
    assert_eq!(message.base_subject, "the plan");
    let date = message.date.expect("a date");
    assert_eq!((date.timestamp, date.offset_minutes), (1_797_930_000, 60));
    assert_eq!(
        message.from[0].mailboxes,
        one_mailbox(Some("Ann Example"), "ann@example.com")
    );
    assert_eq!(
        message.sender[0].mailboxes,
        one_mailbox(None, "office@example.com")
    );
    assert_eq!(
        message.reply_to[0].mailboxes,
        one_mailbox(Some("Ann"), "ann+reply@example.com")
    );
    assert_eq!(message.to[0].mailboxes.len(), 2);
    assert_eq!(
        message.to[0].mailboxes[..1],
        one_mailbox(Some("Bob, of Sales"), "bob@example.org")
    );
    assert_eq!(message.cc[0].name.as_deref(), Some("Team"));
    assert_eq!(message.cc[0].mailboxes.len(), 2);
    assert_eq!(
        message.bcc[0].mailboxes,
        one_mailbox(None, "archive@example.com")
    );
    assert_eq!(message.preview, "Hello Bob, the plan is ready. Ann");
    assert!(!message.has_attachment);

    assert_eq!(tree(&message), ["text/plain"]);
    let part = &message.parts[0];
    assert_eq!(part.charset.as_deref(), Some("us-ascii"));
    assert_eq!(part.header.start, 0);
    assert!(mail[part.header.clone()].ends_with(b"charset=us-ascii\r\n\r\n"));
    assert!(mail[part.body.clone()].starts_with(b"Hello Bob,\r\n"));
    assert_eq!(part.body.end, mail.len());
}

#[test]
fn the_parts_of_an_alternative_are_two_texts_and_no_attachment() {
    let mail = fixture("alternative.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert_eq!(
        tree(&message),
        ["multipart/alternative", "  text/plain", "  text/html"]
    );
    assert!(!message.has_attachment);
    assert_eq!(
        message.preview,
        "Lunch at the caf\u{e9} at noon, as every week."
    );
    let (text, part) = part_of(&message, "text", "plain");
    assert_eq!(part.encoding, TransferEncoding::QuotedPrintable);
    assert_eq!(part.charset.as_deref(), Some("utf-8"));
    assert_eq!(
        &mail[part.body.clone()],
        b"Lunch at the caf=C3=A9 at noon,=20\r\nas every week."
    );
    assert_eq!(
        decoded(&message, &mail, text),
        "Lunch at the caf\u{e9} at noon, \r\nas every week.".as_bytes()
    );
    let (html, part) = part_of(&message, "text", "html");
    assert_eq!(part.encoding, TransferEncoding::Base64);
    assert!(decoded(&message, &mail, html).starts_with(b"<p>Lunch"));
}

#[test]
fn attachments_are_named_and_a_picture_of_the_text_is_not_one() {
    let mail = fixture("mixed.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert_eq!(
        tree(&message),
        [
            "multipart/mixed",
            "  multipart/related",
            "    text/html",
            "    image/png",
            "  application/pdf",
            "  text/csv",
        ]
    );
    assert!(message.has_attachment);
    assert_eq!(message.preview, "The report, with");

    let (_, picture) = part_of(&message, "image", "png");
    assert_eq!(picture.content_id.as_deref(), Some("logo@example.com"));
    assert_eq!(picture.disposition, Some(Disposition::Inline));
    let (report, part) = part_of(&message, "application", "pdf");
    assert_eq!(part.disposition, Some(Disposition::Attachment));
    assert_eq!(name_of(part), Some("report.pdf"));
    assert!(decoded(&message, &mail, report).starts_with(b"%PDF-1.7"));
    let (_, table) = part_of(&message, "text", "csv");
    assert_eq!(name_of(table), Some("r\u{e9}sum\u{e9}.csv"));
    assert_eq!(&mail[table.body.clone()], b"month,sum\r\n1,2");
}

#[test]
fn what_counts_as_an_attachment() {
    const TEXT: &str = "Content-Type: text/plain\n";
    const HTML: &str = "Content-Type: text/html\n";
    const PICTURE: &str = "Content-Type: image/png\nContent-ID: <i@example.com>\n";
    let has = |subtype: &str, parts: &[&str]| {
        let parts: String = parts
            .iter()
            .map(|part| format!("--b\n{part}\nx\n"))
            .collect();
        let mail = format!("Content-Type: multipart/{subtype}; boundary=b\n\n{parts}--b--\n");
        check(mail.as_bytes()).has_attachment
    };
    let with = |part: &str, more: &str| format!("{part}{more}\n");
    let disposed = |part: &str, how: &str| with(part, &format!("Content-Disposition: {how}"));

    // The text, in one or several forms.
    assert!(!check(b"\ntext").has_attachment);
    assert!(!has("mixed", &[TEXT, HTML]));
    assert!(!has("mixed", &[&disposed(TEXT, "inline")]));
    assert!(!has(
        "alternative",
        &[TEXT, "Content-Type: text/calendar\n"]
    ));
    assert!(!has("alternative", &["Content-Type: application/x\n"]));
    // A text that is a file.
    assert!(has("mixed", &[TEXT, &disposed(TEXT, "attachment")]));
    assert!(has("mixed", &[&disposed(TEXT, "attachment")]));
    assert!(has("mixed", &[&disposed(TEXT, "inline; filename=a.txt")]));
    assert!(has("mixed", &[TEXT, &disposed(TEXT, "x-other")]));
    assert!(has("mixed", &["Content-Type: text/plain; name=a.txt\n"]));
    assert!(has("mixed", &[TEXT, "Content-Type: text/calendar\n"]));
    assert!(check(b"Content-Disposition: attachment\n\ntext").has_attachment);
    assert!(check(b"Content-Type: application/pdf\n\nx").has_attachment);
    // One in an alternative.
    let named = "Content-Type: text/calendar; name=a.ics\n";
    assert!(has("alternative", &[TEXT, named]));
    let attached = disposed("Content-Type: text/calendar\n", "attachment");
    assert!(has("alternative", &[TEXT, &attached]));
    // Signatures, where they are one.
    for signature in ["pgp-signature", "pkcs7-signature", "X-PKCS7-Signature"] {
        let part = format!("Content-Type: application/{signature}; name=signature\n");
        assert!(!has("signed", &[TEXT, &part]), "{signature}");
        assert!(
            !has("signed", &[TEXT, &disposed(&part, "attachment")]),
            "{signature}"
        );
        assert!(has("mixed", &[TEXT, &part]), "{signature}");
    }
    assert!(has("signed", &[TEXT, "Content-Type: application/pdf\n"]));
    // Pictures the HTML shows, whatever is before it.
    assert!(!has("related", &[HTML, PICTURE]));
    assert!(!has("related", &[PICTURE, HTML]));
    assert!(!has(
        "related",
        &[HTML, &disposed(PICTURE, "inline; filename=a.png")]
    ));
    assert!(has("related", &[HTML, &disposed(PICTURE, "attachment")]));
    assert!(has("mixed", &[HTML, "Content-Type: image/png\n"]));
    let inline = disposed("Content-Type: image/png\n", "inline");
    assert!(has("mixed", &[HTML, &inline]));
    assert!(has("mixed", &[TEXT, PICTURE]));
    let attached_html = disposed(HTML, "attachment");
    assert!(has("mixed", &[TEXT, &attached_html, PICTURE]));
    let sheet = "Content-Type: application/pdf\nContent-ID: <i@example.com>\n";
    assert!(has("related", &[HTML, &disposed(sheet, "inline")]));
    // A held message is a file. What it holds is not one of the message.
    let held = |inner: &str| format!("Content-Type: message/rfc822\n\n{inner}");
    assert!(has("mixed", &[TEXT, &held(TEXT)]));
    assert!(!has(
        "alternative",
        &[TEXT, &held("Content-Type: application/pdf\n")]
    ));
    assert!(has("mixed", &[TEXT, PICTURE, &held(HTML)]));
}

#[test]
fn messages_a_message_holds_are_opened_encoded_or_not() {
    let mail = fixture("attached-messages.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert_eq!(
        tree(&message),
        [
            "multipart/mixed",
            "  text/plain",
            "  message/rfc822",
            "    multipart/mixed",
            "      text/plain",
            "      application/octet-stream",
            "  message/rfc822",
            "    multipart/mixed",
            "      text/plain",
            "      application/octet-stream",
        ]
    );
    assert!(message.has_attachment);
    assert_eq!(message.preview, "See below.");
    let holders: Vec<usize> = (0..message.parts.len())
        .filter(|&index| message.parts[index].content == Content::Message)
        .collect();
    let [plain, encoded] = holders[..] else {
        panic!("{holders:?}");
    };
    // The same message twice: in the bytes of the mail, and in the decoded
    // body of a part of it.
    let mut read = Bodies::new(&message, &mail);
    let mut bodies = |holder: usize| {
        let (top, part) = message.children(holder).next().expect("a message");
        let source = part.source;
        let parts: Vec<(Vec<u8>, Vec<u8>)> = message
            .children(top)
            .map(|(index, _)| {
                (
                    read.header(index).expect("a header").to_vec(),
                    read.decoded(index).expect("a body").into_owned(),
                )
            })
            .collect();
        (source, parts)
    };
    let (source, in_mail) = bodies(plain);
    assert_eq!(source, Source::Message);
    let (source, in_body) = bodies(encoded);
    assert_eq!(source, Source::DecodedBody(encoded));
    assert_eq!(in_mail, in_body);
    assert_eq!(in_mail[1].1, b"notes of the meeting");
}

#[test]
fn the_parts_of_a_digest_are_messages() {
    let mail = fixture("digest.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert_eq!(
        tree(&message),
        [
            "multipart/digest",
            "  message/rfc822",
            "    text/plain",
            "  message/rfc822",
            "    text/plain",
        ]
    );
    assert_eq!(message.base_subject, "digest");
}

#[test]
fn an_encoded_message_of_a_digest_is_opened_too() {
    let mail = format!(
        "Content-Type: multipart/digest; boundary=d\n\n--d\n\
         Content-Transfer-Encoding: base64\n\n{}\n--d--\n",
        shapes::base64(b"Subject: x\n\ntext")
    );
    let message = check(mail.as_bytes());
    assert_eq!(
        tree(&message),
        ["multipart/digest", "  message/rfc822", "    text/plain"]
    );
}

// ---------------------------------------------------------------------------
// Nothing to read

#[test]
fn a_message_with_nothing_in_it_gives_an_empty_result() {
    for mail in [
        &b""[..],
        b"\n",
        b"\r\n",
        b"no header",
        b"no header\nat all\n",
    ] {
        let message = check(mail);
        let expected = Message {
            size: mail.len(),
            parts: message.parts.clone(),
            ..Message::default()
        };
        assert_eq!(message, expected, "{mail:?}");
        assert!(message.parts.iter().all(|part| part.body.is_empty()));
    }
}

#[test]
fn a_message_of_headers_alone_or_of_a_body_alone_is_read() {
    for mail in ["Subject: x", "Subject: x\r\n", "Subject: x\r\n\r\n"] {
        let message = check(mail.as_bytes());
        assert_eq!(message.subject, "x");
        assert!(message.parts[0].body.is_empty());
        assert_eq!(message.preview, "");
        assert!(message.is_whole());
    }
    let message = check(b"\r\ntext");
    assert_eq!(message.preview, "text");
    assert_eq!(message.parts[0].body, 2..6);
}

// ---------------------------------------------------------------------------
// Limits

fn deepest(message: &Message) -> usize {
    let mut depths: Vec<usize> = Vec::new();
    for part in &message.parts {
        depths.push(part.parent.map_or(1, |parent| depths[parent] + 1));
    }
    depths.into_iter().max().unwrap_or_default()
}

#[test]
fn parts_are_read_as_deep_as_the_limit() {
    // The text is one part deeper than the multiparts around it.
    let whole = check(&shapes::nested(MIME_DEPTH_MAX - 1));
    assert!(whole.is_whole());
    assert_eq!(deepest(&whole), MIME_DEPTH_MAX);
    assert_eq!(whole.preview, "deep");

    let stopped = check(&shapes::nested(MIME_DEPTH_MAX));
    assert_eq!(stopped.stopped_by, [Limit::Depth]);
    assert_eq!(deepest(&stopped), MIME_DEPTH_MAX);
    assert_eq!(stopped.subject, "shape");
}

#[test]
fn an_encoded_message_counts_in_the_depth() {
    let around = |levels: usize| {
        // An encoded message with one multipart around its text, in the
        // last of `levels` multiparts.
        let inner = shapes::base64(&shapes::nested(1));
        let mail = String::from_utf8(shapes::nested(levels)).expect("ASCII");
        mail.replace(
            "Content-Type: text/plain\r\n\r\ndeep\r\n",
            &format!(
                "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{inner}"
            ),
        )
        .into_bytes()
    };
    let whole = check(&around(MIME_DEPTH_MAX - 3));
    assert!(whole.is_whole());
    assert_eq!(deepest(&whole), MIME_DEPTH_MAX);
    for levels in [MIME_DEPTH_MAX - 2, MIME_DEPTH_MAX - 1] {
        let stopped = check(&around(levels));
        assert_eq!(stopped.stopped_by, [Limit::Depth], "{levels}");
        assert_eq!(deepest(&stopped), MIME_DEPTH_MAX);
    }
}

#[test]
fn as_many_parts_are_read_as_the_limit() {
    let whole = check(&shapes::wide(MIME_PARTS_MAX - 1));
    assert!(whole.is_whole());
    assert_eq!(whole.parts.len(), MIME_PARTS_MAX);

    let stopped = check(&shapes::wide(MIME_PARTS_MAX));
    assert_eq!(stopped.stopped_by, [Limit::Parts]);
    // The parts read are those of the whole message, their ranges included.
    assert_eq!(stopped.parts[1..], whole.parts[1..]);
}

#[test]
fn the_parts_of_an_encoded_message_count_with_the_others() {
    let mail = |children: usize| {
        let mut mail = b"Content-Type: multipart/mixed; boundary=out\n\n--out\n\
            Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n"
            .to_vec();
        mail.extend_from_slice(shapes::base64(&shapes::wide(children)).as_bytes());
        mail.extend_from_slice(b"\n--out--\n");
        mail
    };
    // The multipart, the message in it and its own multipart.
    let whole = check(&mail(MIME_PARTS_MAX - 3));
    assert!(whole.is_whole());
    assert_eq!(whole.parts.len(), MIME_PARTS_MAX);
    let stopped = check(&mail(MIME_PARTS_MAX - 2));
    assert_eq!(stopped.stopped_by, [Limit::Parts]);
    assert_eq!(stopped.parts.len(), MIME_PARTS_MAX);
}

#[test]
fn encoded_messages_are_opened_as_far_as_the_limit() {
    for (encoding, encode) in [
        ("base64", shapes::base64 as fn(&[u8]) -> String),
        ("quoted-printable", shapes::quoted_printable),
    ] {
        let chain = |levels| shapes::encoded_chain(levels, encoding, encode);
        let whole = check(&chain(MIME_ENCODED_NESTING_MAX));
        assert!(whole.is_whole(), "{encoding}: {:?}", whole.stopped_by);
        // One part for each message that holds another, and the text.
        assert_eq!(whole.parts.len(), MIME_ENCODED_NESTING_MAX + 1);
        assert!(whole.decoded_bytes > 0);

        let stopped = check(&chain(MIME_ENCODED_NESTING_MAX + 1));
        assert_eq!(stopped.stopped_by, [Limit::EncodedNesting], "{encoding}");
        let last = stopped.parts.last().expect("parts");
        assert_eq!(last.content, Content::Leaf);
        assert_eq!(last.media_type, "message");
    }
}

#[test]
fn a_message_that_decodes_to_more_than_its_budget_stops_there() {
    // Quoted-printable barely shrinks, so each level of a large text costs
    // the size of the message once more.
    let text = "a line of an ordinary length, repeated often enough\r\n".repeat(1_000);
    let mut mail = format!("Subject: x\r\n\r\n{text}");
    for _ in 0..MIME_ENCODED_NESTING_MAX {
        mail = format!(
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
            shapes::quoted_printable(mail.as_bytes())
        );
    }
    let message = check(mail.as_bytes());
    assert_eq!(message.stopped_by, [Limit::DecodedBytes]);
    // The message at the top and one for each size of it that was decoded.
    assert_eq!(message.parts.len(), 1 + MIME_DECODED_SIZE_FACTOR);
}

#[test]
fn messages_that_hold_themselves_stop_at_a_limit() {
    // The sizes of spike S6.
    let encoded = |levels| shapes::encoded_chain(levels, "base64", shapes::base64);
    for (mail, limits) in [
        (shapes::message_chain(4_096), &[Limit::Depth][..]),
        // Every level has the same boundary, so what is too deep comes back
        // as more parts of the levels that are read.
        (
            shapes::multipart_chain(4_096),
            &[Limit::Depth, Limit::Parts],
        ),
        (shapes::nested(1_000), &[Limit::Depth]),
        (encoded(12), &[Limit::EncodedNesting]),
        (shapes::wide(100_000), &[Limit::Parts]),
    ] {
        let message = check(&mail);
        assert_eq!(message.stopped_by, limits);
        assert_eq!(message.subject, "shape");
        assert!(message.parts.len() > 1);
    }
}

/// Where a message with much in its headers is read.
#[derive(Debug, Clone, Copy)]
enum Place {
    Top,
    /// In a `message/rfc822` part: one source with the message around it.
    Nested,
    /// The same in base64: a source of its own.
    Encoded,
}

impl Place {
    const ALL: [Self; 3] = [Self::Top, Self::Nested, Self::Encoded];

    /// The header fields of the same source that come before those of the
    /// message.
    fn fields_before(self) -> usize {
        match self {
            Self::Top | Self::Encoded => 0,
            Self::Nested => 2,
        }
    }

    /// The parameters of the same source that come before those of the
    /// message.
    fn items_before(self) -> usize {
        match self {
            Self::Top | Self::Encoded => 0,
            Self::Nested => 1,
        }
    }

    /// Reads `mail` there, and gives its parts without those around it.
    fn read(self, mail: &str) -> (Message, Vec<Part>) {
        let (encoding, body) = match self {
            Self::Top => {
                let message = check(mail.as_bytes());
                let parts = message.parts.clone();
                return (message, parts);
            }
            Self::Nested => ("", mail.to_owned()),
            Self::Encoded => (
                "Content-Transfer-Encoding: base64\n",
                shapes::base64(mail.as_bytes()),
            ),
        };
        let message = check(
            format!(
                "Content-Type: multipart/mixed; boundary=out\n\n--out\n\
                 Content-Type: message/rfc822\n{encoding}\n{body}\n--out\n\nlast\n--out--\n"
            )
            .as_bytes(),
        );
        // The part after the message is found, whatever was in there.
        let (last, _) = message.children(0).last().expect("parts");
        assert!(message.children(last).next().is_none());
        let holder = message
            .parts
            .iter()
            .position(|part| part.content == Content::Message)
            .expect("the message is opened");
        let inside: Vec<Part> = (0..message.parts.len())
            .filter(|&index| {
                std::iter::successors(message.parts[index].parent, |&up| message.parts[up].parent)
                    .any(|up| up == holder)
            })
            .map(|index| message.parts[index].clone())
            .collect();
        assert_eq!(message.parts.len(), inside.len() + 3);
        (message, inside)
    }
}

/// A multipart with one part for each of `headers`, then one of HTML.
fn with_headers(headers: &[String]) -> String {
    let mut mail = "Content-Type: multipart/mixed; boundary=in\n\n".to_owned();
    for header in headers {
        mail.push_str(&format!("--in\n{header}\ntext\n"));
    }
    mail + "--in\nContent-Type: text/html\n\n<p>after\n--in--\n"
}

#[test]
fn as_many_header_fields_are_read_as_the_limit() {
    for place in Place::ALL {
        // Those of the multipart and of the HTML count with the others.
        let room = MIME_HEADER_FIELDS_MAX - place.fields_before() - 2;
        let mail = |count: usize| with_headers(&["a:\n".repeat(count)]);
        let (message, whole) = place.read(&mail(room));
        assert!(message.is_whole(), "{place:?}");
        assert_eq!(whole[2].media_subtype, "html");

        for over in [1, 1_000] {
            let (message, parts) = place.read(&mail(room + over));
            assert_eq!(message.stopped_by, [Limit::HeaderFields], "{place:?}");
            // The part is there, without the type it gave.
            assert_eq!(parts.len(), whole.len());
            assert_eq!(parts[2].media_subtype, "plain");
            assert_eq!(parts[2].body.len(), whole[2].body.len());
            assert_eq!(
                parts[1].header.len(),
                whole[1].header.len() + "a:\n".len() * over
            );
        }
    }
}

#[test]
fn a_header_is_read_as_far_as_the_limit() {
    let last = "Content-ID: <last@example.com>\n";
    for place in Place::ALL {
        let mail = |length: usize| {
            let padding = length - "X: \n".len() - last.len();
            with_headers(&[format!("X: {}\n{last}", "x".repeat(padding))])
        };
        let (message, whole) = place.read(&mail(MIME_HEADER_BLOCK_MAX_BYTES));
        assert!(message.is_whole(), "{place:?}");
        assert_eq!(whole[1].content_id.as_deref(), Some("last@example.com"));

        let (message, parts) = place.read(&mail(MIME_HEADER_BLOCK_MAX_BYTES + 1));
        assert_eq!(message.stopped_by, [Limit::HeaderFields], "{place:?}");
        assert_eq!(parts[1].content_id, None);
        // The header of the next part has the whole length again.
        assert_eq!(parts[2].media_subtype, "html");
    }
}

#[test]
fn as_many_header_items_are_read_as_the_limit() {
    let parameters = |count: usize| {
        let each = 1_000;
        let field = |count: usize| format!("Content-Type: a/b{}\n", ";a=b".repeat(count));
        field(each).repeat(count / each) + &field(count % each)
    };
    for place in Place::ALL {
        // The boundary of the multipart counts too, and the HTML is read
        // while there is room for one more.
        let room = MIME_HEADER_ITEMS_MAX - place.items_before() - 2;
        // They do not fit in one header.
        let mail =
            |count: usize| with_headers(&[parameters(room / 2), parameters(count - room / 2)]);
        let (message, whole) = place.read(&mail(room));
        assert!(message.is_whole(), "{place:?}");
        assert_eq!(whole[3].media_subtype, "html");

        let (message, parts) = place.read(&mail(room + 1));
        assert_eq!(message.stopped_by, [Limit::HeaderFields], "{place:?}");
        assert_eq!(parts.len(), whole.len());
        assert_eq!(parts[3].media_subtype, "plain");
    }
}

/// Files with a name in sections, as RFC 2231 writes a long one.
fn files_with_long_names(count: usize, name: &str) -> String {
    let encoded: String = name.bytes().map(|byte| format!("%{byte:02X}")).collect();
    let sections: String = encoded
        .as_bytes()
        .chunks(60)
        .enumerate()
        .map(|(index, section)| {
            let charset = if index == 0 { "UTF-8''" } else { "" };
            let section = String::from_utf8_lossy(section);
            format!(";\r\n filename*{index}*={charset}{section}")
        })
        .collect();
    let file = format!(
        "--b\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment{sections}\r\n\r\n{}",
        shapes::base64(&[7; 6_000])
    );
    format!(
        "Subject: files\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
        file.repeat(count)
    )
}

#[test]
fn a_large_message_full_of_encoded_file_names_stays_whole() {
    let name = format!(
        "{}.pdf",
        "\u{440}\u{435}\u{437}\u{44e}\u{43c}\u{435} ".repeat(8)
    );
    let mail = files_with_long_names(MIME_PARTS_MAX - 1, &name);
    let message = check(mail.as_bytes());
    assert!(message.is_whole());
    assert_eq!(message.parts.len(), MIME_PARTS_MAX);
    for part in &message.parts[1..] {
        let found = part.file_name.as_ref().expect("a name");
        assert_eq!(found.as_text(), name);
    }
}

#[test]
fn a_large_message_of_forwarded_mail_stays_whole() {
    // What comes with mail that went through many servers. None of it is
    // text the parser copies.
    let trace = "X-Trace: * =?utf-8?q?hop?= signed--by; b=QUJDREVGR0g\r\n".repeat(200);
    let mail = format!("{trace}Content-Type: text/plain; charset=utf-8\r\n\r\ntext\r\n");
    let holder = "--b\r\nContent-Type: message/rfc822\r\n\r\n";
    let count = MIME_PARTS_MAX / 2 - 1;
    let message = check(
        format!(
            "{trace}Content-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
            format!("{holder}{mail}").repeat(count / 4)
        )
        .as_bytes(),
    );
    assert!(message.is_whole(), "{:?}", message.stopped_by);
    assert_eq!(message.parts.len(), 1 + 2 * (count / 4));
}

/// A field whose text the parser would make many times as long.
fn growing_field(length: usize) -> String {
    format!("Content-Type: a/b; a*0*=x''=?{}\n", "x".repeat(length))
}

#[test]
fn fields_that_cost_too_much_are_lost_alone() {
    // An honest part after so many that not all of them may be read, and
    // after one that costs more than any other.
    let honest = "--b\nContent-Type: application/pdf; name=\"a.pdf\"\n\nlast\n--b--\n";
    let mail = format!(
        "Subject: kept\nContent-Type: multipart/mixed; boundary=b\nMessage-ID: <1@example.com>\n\n\
         {}--b\n{}\nx\n{honest}",
        format!("--b\n{}\nx\n", growing_field(30_000)).repeat(200),
        growing_field(900_000),
    );
    for place in Place::ALL {
        let (message, parts) = place.read(&mail);
        assert_eq!(message.stopped_by, [Limit::HeaderValues], "{place:?}");
        assert_eq!(parts.len(), 203);
        let read = parts.iter().filter(|part| part.media_type == "a").count();
        assert!((1..200).contains(&read), "{place:?}: {read}");
        // The first ones are read, the most expensive one is not, and the
        // others are texts.
        assert!(parts[1..=read].iter().all(|part| part.media_type == "a"));
        assert!(
            parts[read + 1..202]
                .iter()
                .all(|part| part.media_type == "text")
        );
        let last = &parts[202];
        assert_eq!(last.media_subtype, "pdf");
        assert_eq!(name_of(last), Some("a.pdf"));
    }
    let message = check(mail.as_bytes());
    assert_eq!(message.subject, "kept");
    assert_eq!(message.message_id.as_deref(), Some("1@example.com"));
    // What is hidden from the parser is still there for a reader.
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    assert_eq!(
        bodies.header(200).expect("a header"),
        format!("{}\n", growing_field(30_000)).as_bytes()
    );
}

#[test]
fn a_field_that_costs_far_more_than_its_length_is_lost_in_any_message() {
    // Each language copies the name of the parameter.
    let quadratic = format!("; {}*=x'y'{}", "a".repeat(2_000), ";=y'y'".repeat(300));
    for place in Place::ALL {
        let (message, parts) = place.read(&format!(
            "Content-Type: a/b{quadratic}\nContent-ID: <1@example.com>\n\ntext"
        ));
        assert_eq!(message.stopped_by, [Limit::HeaderValues], "{place:?}");
        assert_eq!(parts[0].media_type, "text");
        assert_eq!(parts[0].content_id.as_deref(), Some("1@example.com"));
    }
    // Folded into another field, which is lost with it.
    let mail =
        format!("Subject: x\n Content-Type: a/b{quadratic}\nMessage-ID: <1@example.com>\n\n");
    let message = check(mail.as_bytes());
    assert_eq!(message.stopped_by, [Limit::HeaderValues]);
    assert_eq!(message.subject, "");
    assert_eq!(message.message_id.as_deref(), Some("1@example.com"));
    // In a text, it is a text.
    let mail = format!("Subject: x\n\nContent-Type: a/b{quadratic}\n");
    let message = check(mail.as_bytes());
    assert!(message.is_whole());
    assert!(message.preview.starts_with("Content-Type: a/b; aaa"));
}

#[test]
fn a_boundary_that_cannot_be_compared_is_lost() {
    // One that names such a charset is not looked at when it is this long.
    let too_long = format!(
        "boundary=a; x={}; y*=replacement''z",
        "x".repeat(MIME_HEADER_VALUE_MAX_BYTES)
    );
    // The parser would compare it with all that follows each line of
    // dashes.
    for boundary in [
        "boundary*=''a%0Ab",
        "boundary*=\"''a%0Ab\"",
        "boundary*0*=''a%0A; boundary*1=b",
        "boundary*=utf-7''a+AAo-b",
        "boundary=\"=?utf-8?q?a=0Ab?=\"",
        "boundary=\"a\n \\b\"",
        "BOUNDARY=\"=?utf-8?b?YQpi?=\"",
        // Nor does it decode these, which another reader may.
        "boundary*=iso-2022-kr''a",
        "boundary*=\"x\\iso-2022-kr''a\"",
        "boundary*=\"\r\n iso-2022-kr''a\"",
        "boundary*='iso-2022-kr'a",
        "boundary*0*x=iso-2022-kr''a",
        "boundary*=\"\\hz-gb-2312''a\"",
        "boundary=\"=?iso-2022-cn?q?a?=\"",
        // UTF-16 for the parser, and a character nobody compares.
        "boundary*=gb2312''%FF%FEa%00",
        "boundary*=shift_jis''%95%5C",
        &too_long,
    ] {
        for place in Place::ALL {
            let (message, parts) = place.read(&format!(
                "Content-Type: multipart/mixed; {boundary}\n\n--a\nb\n\none\n--a\nb--\n"
            ));
            assert_eq!(
                message.stopped_by,
                [Limit::HeaderValues],
                "{boundary:?} {place:?}"
            );
            assert_eq!(parts[0].media_type, "text", "{boundary:?}");
        }
    }
    // One that is written in these ways without one is read.
    for boundary in [
        "boundary*=''a%20b",
        "boundary=\"=?utf-8?q?a_b?=\"",
        "boundary=\"a\\ b\"",
        "boundary*=shift_jis''a%20b",
    ] {
        let mail = format!("Content-Type: multipart/mixed; {boundary}\n\n--a b\n\none\n--a b--\n");
        let message = check(mail.as_bytes());
        assert!(message.is_whole());
        assert_eq!(tree(&message), ["multipart/mixed", "  text/plain"]);
    }
    // So is one with the name of such a charset somewhere else in its field.
    for (parameters, line) in [
        ("boundary=b; name=\"=?iso-2022-kr?q?a?=\"", "b"),
        (
            "boundary*=\"utf-8''b%EF%BF%BD\"; x=replacement",
            "b\u{fffd}",
        ),
        (
            "boundary=\"b\u{fffd}\"; name=\"\\my replacement\"",
            "b\u{fffd}",
        ),
        ("boundary*=utf-8''a%FF", "a\u{fffd}"),
        ("boundary=replacement", "replacement"),
    ] {
        let mail =
            format!("Content-Type: multipart/mixed; {parameters}\n\n--{line}\n\none\n--{line}--\n");
        let message = check(mail.as_bytes());
        assert!(message.is_whole(), "{parameters:?}");
        assert_eq!(tree(&message), ["multipart/mixed", "  text/plain"]);
    }
    // In a text, it is a text.
    let mail = b"Subject: x\n\nContent-Type: a/b; boundary*=''%0A\n";
    assert!(check(mail).is_whole());
}

#[test]
fn a_field_hidden_beside_a_boundary_leaves_the_boundary() {
    let quadratic = format!("; {}*=x'y'{}", "a".repeat(2_000), ";=y'y'".repeat(300));
    for name in [
        &b"\xff"[..],
        b"\xff\xff",
        b"x\xff",
        b":\xff\xff",
        b"\xc3\xa9\xff",
    ] {
        for (line, broken) in [
            (&b"--b "[..], &b""[..]),
            (b"--b\t", b""),
            // Found in the middle of a line, where no line has it.
            (b"x --b ", b""),
            (b"-x--b ", b""),
        ] {
            let mail = [
                b"Content-Type: multipart/mixed; boundary=b\n\ntext\n",
                line,
                name,
                b":\n Content-Type: a/b",
                quadratic.as_bytes(),
                b"\nContent-Disposition: attachment; filename=evil.exe\n\nx\n",
                broken,
            ]
            .concat();
            let message = check(&mail);
            assert_eq!(message.stopped_by, [Limit::HeaderValues]);
            let shown = String::from_utf8_lossy(&mail[..60]).into_owned();
            assert_eq!(message.parts.len(), 2, "{shown:?}");
            assert_eq!(name_of(&message.parts[1]), Some("evil.exe"), "{shown:?}");
            assert!(message.has_attachment);
        }
    }
}

#[test]
fn names_that_cost_too_much_leave_the_boundaries_they_are_on() {
    // More than the parser may copy, all of it on lines of boundaries.
    let name = vec![0xff; 500_000];
    let part = [&b"--b "[..], &name, b":\n\ntext\n"].concat();
    let count = 2 * MIME_HEADER_TEXT_MAX_BYTES / (3 * name.len());
    let mail = [
        &b"Content-Type: multipart/mixed; boundary=b\n\n"[..],
        &part.repeat(count),
        b"--b--\n",
    ]
    .concat();
    let message = check(&mail);
    assert_eq!(message.parts.len(), 1 + count);
}

#[test]
fn the_last_occurrence_of_a_header_is_the_last_one_read() {
    let mail = format!(
        "Subject: first\n{}Subject: last\n\ntext",
        "a:\n".repeat(MIME_HEADER_FIELDS_MAX)
    );
    let message = check(mail.as_bytes());
    assert_eq!(message.subject, "first");
    assert!(message.repeated.is_empty());
    assert_eq!(message.stopped_by, [Limit::HeaderFields]);
    assert_eq!(message.preview, "text");
}

// ---------------------------------------------------------------------------
// Text

#[test]
fn encoded_text_is_decoded_or_replaced() {
    let mail = fixture("encoded-text.eml");
    let message = check(&mail);
    assert!(message.is_whole());
    assert_eq!(
        message.from[0].mailboxes,
        one_mailbox(Some("Andr\u{e9} Example"), "andre@example.com")
    );
    assert_eq!(
        message.to[0].mailboxes[0].name.as_deref(),
        Some("\u{c9}ric")
    );
    // SMTPUTF8 (RFC 6532).
    assert_eq!(
        message.to[0].mailboxes[1].address.as_deref(),
        Some("dvo\u{159}\u{e1}k@example.org")
    );
    assert_eq!(
        message.subject,
        "Caf\u{e9} cr\u{e8}me \u{e0} emporter \u{fffd} =?utf-8?b?*broken*?="
    );
    assert_eq!(message.preview, "\u{e9} \u{fffd}");
    let names: Vec<&str> = message
        .parts
        .iter()
        .filter_map(|part| part.file_name.as_ref())
        .map(|name| name.as_text())
        .collect();
    assert_eq!(names, ["r\u{e9}sum\u{e9}.txt", "\u{e9}t\u{e9}.txt"]);
    // What is not base64 is skipped; an unknown encoding is left as it is.
    assert_eq!(decoded(&message, &mail, 2), b"Hello");
    assert_eq!(
        message.parts[3].encoding,
        TransferEncoding::Other("x-unknown".to_owned())
    );
    assert_eq!(decoded(&message, &mail, 3), b"as it is");
}

/// What a fixture in a charset of several bytes per character says.
struct Several {
    fixture: &'static str,
    subject: &'static str,
    sender: &'static str,
    /// The first line of the text, and its bytes.
    text: &'static str,
    bytes: &'static [u8],
    file: &'static str,
}

const JAPANESE: Several = Several {
    fixture: "charset-shift-jis.eml",
    subject: "\u{4f1a}\u{8b70}\u{306e}\u{8cc7}\u{6599}\u{3068}\u{8868}",
    sender: "\u{4f50}\u{85e4} \u{82b1}\u{5b50}",
    text: "\u{8868}\u{3068}\u{30bd}\u{30d5}\u{30c8}\u{3092}\u{9001}\u{308a}\u{307e}\u{3059}\u{3002}",
    bytes: b"\x95\x5c\x82\xc6\x83\x5c\x83t\x83g\x82\xf0\x91\x97\x82\xe8\x82\xdc\x82\xb7\x81B",
    file: "\u{8b70}\u{4e8b}\u{9332}.txt",
};

const CHINESE: Several = Several {
    fixture: "charset-gb2312.eml",
    subject: "\u{4f1a}\u{8bae}\u{8d44}\u{6599}\u{548c}\u{8868}\u{683c}",
    sender: "\u{738b} \u{5c0f}\u{660e}",
    text: "\u{8bf7}\u{67e5}\u{6536}\u{9644}\u{4ef6}\u{4e2d}\u{7684}\u{6587}\u{4ef6}\u{3002}",
    bytes: b"\xc7\xeb\xb2\xe9\xca\xd5\xb8\xbd\xbc\xfe\xd6\xd0\xb5\xc4\xce\xc4\xbc\xfe\xa1\xa3",
    file: "\u{4f1a}\u{8bae}\u{8bb0}\u{5f55}.txt",
};

/// In each, the subject is in three encoded words and the file name in two
/// sections, both cut inside a character.
const SEVERAL_BYTES: &[Several] = &[
    JAPANESE,
    Several {
        fixture: "charset-iso-2022-jp.eml",
        bytes: b"\x1b$BI=$H%=%U%H$rAw$j$^$9!#\x1b(B",
        ..JAPANESE
    },
    Several {
        fixture: "charset-euc-jp.eml",
        bytes: b"\xc9\xbd\xa4\xc8\xa5\xbd\xa5\xd5\xa5\xc8\xa4\xf2\xc1\xf7\xa4\xea\xa4\xde\xa4\xb9\xa1\xa3",
        ..JAPANESE
    },
    CHINESE,
    Several {
        fixture: "charset-gbk.eml",
        sender: "\u{9ec4} \u{9555}\u{9ad8}",
        ..CHINESE
    },
    // With a character of four bytes in the subject and in the text.
    Several {
        fixture: "charset-gb18030.eml",
        subject: "\u{4f1a}\u{8bae}\u{20000}\u{8d44}\u{6599}",
        text: "\u{8bf7}\u{67e5}\u{6536} \u{20000}\u{3447} \u{9644}\u{4ef6}\u{3002}",
        bytes: b"\xc7\xeb\xb2\xe9\xca\xd5 \x952\x826\xfeV \xb8\xbd\xbc\xfe\xa1\xa3",
        ..CHINESE
    },
    Several {
        fixture: "charset-big5.eml",
        subject: "\u{6703}\u{8b70}\u{6210}\u{529f}\u{7684}\u{8cc7}\u{6599}",
        sender: "\u{8a31} \u{529f}\u{84cb}",
        text: "\u{8acb}\u{67e5}\u{6536}\u{9644}\u{4ef6}\u{4e2d}\u{7684}\u{6587}\u{4ef6}\u{3002}",
        bytes: b"\xbd\xd0\xacd\xa6\xac\xaa\xfe\xa5\xf3\xa4\xa4\xaa\xba\xa4\xe5\xa5\xf3\xa1C",
        file: "\u{6703}\u{8b70}\u{8a18}\u{9304}.txt",
    },
    Several {
        fixture: "charset-euc-kr.eml",
        subject: "\u{d68c}\u{c758} \u{c790}\u{b8cc}\u{c640} \u{d45c}",
        sender: "\u{ae40} \u{bbfc}\u{c218}",
        text: "\u{cca8}\u{bd80}\u{d55c} \u{d30c}\u{c77c}\u{c744} \u{d655}\u{c778}\u{d574} \u{c8fc}\u{c138}\u{c694}.",
        bytes: b"\xc3\xb7\xba\xce\xc7\xd1 \xc6\xc4\xc0\xcf\xc0\xbb \xc8\xae\xc0\xce\xc7\xd8 \xc1\xd6\xbc\xbc\xbf\xe4.",
        file: "\u{d68c}\u{c758}\u{b85d}.txt",
    },
];

#[test]
fn charsets_of_several_bytes_are_read_as_the_text_they_are() {
    for wanted in SEVERAL_BYTES {
        let name = wanted.fixture;
        let mail = fixture(name);
        let message = check(&mail);
        assert!(message.is_whole(), "{name}");
        assert_eq!(message.subject, wanted.subject, "{name}");
        assert_eq!(
            message.from[0].mailboxes,
            one_mailbox(Some(wanted.sender), "sender@example.com"),
            "{name}"
        );
        assert_eq!(
            message.preview,
            format!("{} <ASCII>", wanted.text),
            "{name}"
        );
        assert_eq!(name_of(&message.parts[2]), Some(wanted.file), "{name}");
        // `name` and `filename` say the same, each in its own way.
        assert!(!message.parts[2].file_names_differ, "{name}");
        // The body is given as it came, in its charset.
        assert_eq!(
            decoded(&message, &mail, 1),
            [wanted.bytes, b"\r\n<ASCII>"].concat(),
            "{name}"
        );
    }
}

#[test]
fn a_preview_in_a_charset_of_several_bytes_ends_with_a_character() {
    for wanted in SEVERAL_BYTES {
        let message = check(&fixture(wanted.fixture));
        let charset = message.parts[1].charset.as_deref().expect("a charset");
        let mut previews = Vec::new();
        for read in 0..=wanted.bytes.len() {
            let start = " ".repeat(MIME_PREVIEW_SOURCE_MAX_BYTES - read);
            let mail = [
                format!("Content-Type: text/plain; charset={charset}\n\n{start}").as_bytes(),
                wanted.bytes,
                b"more",
            ]
            .concat();
            let preview = check(&mail).preview;
            assert!(
                wanted.text.starts_with(&preview),
                "{charset} {read}: {preview:?}"
            );
            previews.push(preview);
        }
        assert_eq!(previews.last().map(String::as_str), Some(wanted.text));
        // Each character that shows is the last one of a cut: none waits for
        // the next.
        previews.dedup();
        let shown = wanted.text.chars().filter(|letter| *letter != ' ').count();
        assert_eq!(previews.len(), 1 + shown, "{charset}: {previews:?}");
    }
    let long = "\u{3042}".repeat(MIME_PREVIEW_MAX_CHARS + 1);
    let mail = [
        &b"Content-Type: text/plain; charset=shift_jis\n\n"[..],
        &b"\x82\xa0".repeat(MIME_PREVIEW_MAX_CHARS + 1),
    ]
    .concat();
    let preview = check(&mail).preview;
    assert_eq!(preview.chars().count(), MIME_PREVIEW_MAX_CHARS);
    assert!(long.starts_with(&preview));
}

#[test]
fn texts_in_charsets_that_are_not_decoded_are_read_wherever_they_are() {
    let message = check(&fixture("undecoded-charsets.eml"));
    assert!(message.is_whole());
    assert_eq!(message.subject, "Invoice of March");
    assert_eq!(
        message.from[0].mailboxes,
        one_mailbox(Some("Ann Example"), "ann@example.com")
    );
    assert_eq!(message.preview, "the text");
    assert_eq!(message.parts[1].charset.as_deref(), Some("us-ascii"));
    let names: Vec<_> = message.parts.iter().filter_map(name_of).collect();
    assert_eq!(names, ["folded.exe", "in sections.exe", "in words.exe"]);
}

#[test]
fn a_charset_written_in_one_that_is_not_decoded_is_read() {
    for charset in [
        "charset*=iso-2022-kr''shift_jis",
        "charset=\"=?iso-2022-kr?q?shift=5Fjis?=\"",
    ] {
        let mail = [
            format!("Content-Type: text/plain; {charset}\n\n").as_bytes(),
            b"\x95\x5c",
        ]
        .concat();
        let message = check(&mail);
        assert!(message.is_whole());
        assert_eq!(message.parts[0].charset.as_deref(), Some("shift_jis"));
        assert_eq!(message.preview, "\u{8868}", "{charset}");
    }
    // One in a long field is lost, and told.
    let mail = format!(
        "Content-Type: a/b; x={}; charset*=iso-2022-kr''shift_jis\n\n",
        "x".repeat(MIME_HEADER_VALUE_MAX_BYTES)
    );
    let message = check(mail.as_bytes());
    assert_eq!(message.parts[0].charset.as_deref(), Some("\u{fffd}"));
    assert_eq!(message.stopped_by, [Limit::HeaderValues]);
}

#[test]
fn markup_after_a_byte_that_is_wrong_is_markup() {
    for (charset, wrong) in [
        ("shift_jis", &b"\x83"[..]),
        ("euc-jp", b"\x8f\xb0"),
        ("gb2312", b"\xb1"),
        ("gbk", b"\x81"),
        ("gb18030", b"\x81\x30\x81"),
        ("big5", b"\xa5"),
        ("euc-kr", b"\xc7"),
        ("iso-2022-jp", b"\x1b$BI\n"),
    ] {
        let mail = [
            format!("Content-Type: text/html; charset={charset}\n\n<p>").as_bytes(),
            wrong,
            b"<style>hidden</style> <b>shown</b>",
        ]
        .concat();
        let preview = check(&mail).preview;
        assert!(preview.ends_with("shown"), "{charset}: {preview:?}");
        assert!(!preview.contains("hidden"), "{charset}: {preview:?}");
    }
}

#[test]
fn a_file_name_is_a_text_and_every_text_is_one_safe_line() {
    let message = check(&fixture("unsafe-names.eml"));
    assert_eq!(message.subject, "Invoice \u{fffd} fdp.exe   second line");
    let names: Vec<&str> = message
        .parts
        .iter()
        .filter_map(|part| part.file_name.as_ref())
        .map(|name| name.as_text())
        .collect();
    assert_eq!(
        names,
        [
            "../../elsewhere/notes.txt",
            "C:\\Elsewhere\\a\u{fffd}gpj.exe",
            "nul\u{fffd}tab line end.txt",
        ]
    );
}

#[test]
fn a_long_text_is_cut_and_the_result_says_so() {
    let mail = format!("Subject: {}\n\ntext", "x".repeat(MIME_TEXT_MAX_BYTES + 1));
    let message = check(mail.as_bytes());
    assert_eq!(message.subject.len(), MIME_TEXT_MAX_BYTES);
    assert_eq!(message.stopped_by, [Limit::HeaderValues]);
}

#[test]
fn a_preview_is_the_start_of_the_text() {
    // A last word that is cut.
    let word = "\u{e9}t ";
    let mail = format!(
        "Content-Type: text/plain; charset=utf-8\n\n\n \t{}",
        word.repeat(MIME_PREVIEW_MAX_CHARS)
    );
    let message = check(mail.as_bytes());
    assert!(message.is_whole());
    assert_eq!(message.preview.chars().count(), MIME_PREVIEW_MAX_CHARS);
    assert!(
        word.repeat(MIME_PREVIEW_MAX_CHARS)
            .starts_with(&message.preview)
    );

    let html = b"Content-Type: text/html\n\n<style>p { color: red }</style><p>a&amp;b &#x202e;c";
    assert_eq!(check(html).preview, "a&b \u{fffd}c");
}

#[test]
fn a_preview_is_that_of_the_first_text_that_shows_something() {
    let preview = |subtype: &str, parts: &[&str]| {
        let parts: String = parts.iter().map(|part| format!("--b\n{part}\n")).collect();
        let mail = format!("Content-Type: multipart/{subtype}; boundary=b\n\n{parts}--b--\n");
        check(mail.as_bytes()).preview
    };
    let html = "Content-Type: text/html\n\n<p>shown  <b>here</b>";
    // An empty text, one of characters that show nothing, a picture and an
    // attachment are passed over.
    for blank in [
        "\n",
        "\n \t \n\n",
        "Content-Type: text/plain; charset=utf-8\n\n\u{200b}\u{feff} \u{34f}\u{a0}\u{200c}",
        "Content-Type: text/html\n\n<style>p {}</style><img src=x>",
        "Content-Type: image/png\n\npicture",
        "Content-Disposition: attachment\n\nattached",
        "Content-Type: message/rfc822\n\nSubject: x\n\nheld",
    ] {
        assert_eq!(
            preview("alternative", &[blank, html]),
            "shown here",
            "{blank:?}"
        );
        assert_eq!(preview("mixed", &[blank]), "", "{blank:?}");
    }
    assert_eq!(preview("mixed", &["\nfirst", html]), "first");
    // A charset of one byte, and a character that is cut at the end of what
    // is read.
    assert_eq!(
        check(b"Content-Type: text/plain; charset=windows-1252\n\ncaf\xe9 \x80").preview,
        "caf\u{e9} \u{20ac}"
    );
    let long = |end: &str| {
        let start = " ".repeat(MIME_PREVIEW_SOURCE_MAX_BYTES - "ab".len() - 1);
        check(format!("\n{start}ab{end}").as_bytes()).preview
    };
    assert_eq!(long("\u{e9}\u{e9}"), "ab");
    assert_eq!(long("cd"), "abc");
}

#[test]
fn a_preview_costs_the_start_of_the_texts_and_says_so() {
    let raw = shapes::base64(&b"<br>".repeat(MIME_PREVIEW_SOURCE_MAX_BYTES));
    let mail = format!("Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n{raw}");
    let message = check(mail.as_bytes());
    assert!(message.is_whole());
    assert_eq!(message.preview, "");
    // Four characters of base64 give three bytes, and a line of 76 has a
    // break of two.
    let characters = MIME_PREVIEW_SOURCE_MAX_BYTES - 2 * (MIME_PREVIEW_SOURCE_MAX_BYTES / 78);
    let decoded = message.decoded_bytes;
    assert!(decoded.abs_diff(characters / 4 * 3) <= 3, "{decoded}");
}

// ---------------------------------------------------------------------------
// The text for a search

/// The text of `mail` for a search, once it was checked.
fn searched(mail: &[u8]) -> String {
    searchable_text(&check(mail), mail, SEARCH_BODY_MAX_BYTES)
}

fn multipart(subtype: &str, parts: &[&str]) -> String {
    let parts: String = parts.iter().map(|part| format!("--b\n{part}\n")).collect();
    format!("Content-Type: multipart/{subtype}; boundary=b\n\n{parts}--b--\n")
}

const PLAIN: &str = "\nplain text";
const HTML: &str = "Content-Type: text/html\n\n<style>p {}</style><p>caf&eacute;  <b>x</b>";

#[test]
fn a_search_reads_the_texts_of_the_message_and_not_its_files() {
    let mail = multipart(
        "mixed",
        &[
            PLAIN,
            HTML,
            "Content-Disposition: attachment; filename=a.txt\n\nof a file",
            "Content-Type: text/csv\n\nof a table",
            "Content-Disposition: inline; filename=b.txt\n\nshown",
        ],
    );
    assert_eq!(searched(mail.as_bytes()), "plain text\ncaf\u{e9} x\nshown");
    assert_eq!(searched(b""), "");
    assert_eq!(searched(b"Content-Type: image/png\n\nx"), "");
}

#[test]
fn a_search_reads_the_first_part_of_an_alternative_that_shows_a_text() {
    let text = |parts: &[&str]| searched(multipart("alternative", parts).as_bytes());
    assert_eq!(text(&[PLAIN, HTML]), "plain text");
    assert_eq!(text(&[HTML, PLAIN]), "caf\u{e9} x");
    assert_eq!(text(&["\n \t", "\n\u{200b}", HTML, PLAIN]), "caf\u{e9} x");
    // A part of several texts is one part.
    let two = multipart("mixed", &[PLAIN, HTML]).replace("=b\n", "=c\n");
    let two = two.replace("--b", "--c");
    assert_eq!(text(&["\n", &two, "\nother"]), "plain text\ncaf\u{e9} x");
    // What is around the alternative counts all the same.
    let inner = multipart("alternative", &[PLAIN, HTML]).replace("=b\n", "=c\n");
    let inner = inner.replace("--b", "--c");
    let mail = multipart("mixed", &["\nbefore", &inner, "\nafter"]);
    assert_eq!(searched(mail.as_bytes()), "before\nplain text\nafter");
}

#[test]
fn a_search_reads_the_messages_a_message_holds() {
    let mail = fixture("attached-messages.eml");
    let text = searched(&mail);
    // The message that is held twice, encoded the second time.
    let lines: Vec<&str> = text.lines().collect();
    let [own, plain, encoded] = lines[..] else {
        panic!("{lines:?}");
    };
    assert_eq!(own, "See below.");
    assert!(!plain.is_empty());
    assert_eq!(plain, encoded);

    let held = format!(
        "Content-Type: message/rfc822\nContent-Disposition: attachment\n\
         Content-Transfer-Encoding: base64\n\n{}",
        shapes::base64(b"Subject: x\n\nheld")
    );
    let mixed = multipart("mixed", &[&held, PLAIN]);
    assert_eq!(searched(mixed.as_bytes()), "plain text\nheld");
    // Said already by another part of the alternative, or by none.
    let alternative = multipart("alternative", &[PLAIN, &held]);
    assert_eq!(searched(alternative.as_bytes()), "plain text");
    let alternative = multipart("alternative", &["\n", &held]);
    assert_eq!(searched(alternative.as_bytes()), "held");
}

/// The texts whose start shows nothing used to end the search there.
#[test]
fn a_search_reads_past_what_shows_nothing() {
    let filler = "\u{200b}".repeat(SEARCH_BODY_MAX_BYTES);
    let filler = format!("\n{filler}");
    let html = "Content-Type: text/html\n\n<b>pay now</b>";
    for subtype in ["alternative", "mixed"] {
        let mail = multipart(subtype, &[&filler, html]);
        assert_eq!(check(mail.as_bytes()).preview, "pay now");
        assert_eq!(searched(mail.as_bytes()), "pay now", "{subtype}");
    }
    assert_eq!(searched(format!("{filler}after").as_bytes()), "after");

    for (written, text) in [
        ("in\u{ad}voice", "invoice"),
        ("in\u{200b}v\u{2060}oi\u{feff}ce", "invoice"),
        ("in\u{202e}voice", "invoice"),
        // A blank is a blank, whatever Unicode says it is.
        ("two\u{2800}words", "two words"),
        ("two \u{3164} words", "two words"),
        ("two\u{ad}\n\u{ad}\twords", "two words"),
        ("a\x01b", "a\u{fffd}b"),
    ] {
        let mail = format!("\n{written}");
        assert_eq!(searched(mail.as_bytes()), text, "{written:?}");
        // The limit counts what is given.
        let message = check(mail.as_bytes());
        let found = searchable_text(&message, mail.as_bytes(), text.len());
        assert_eq!(found, text, "{written:?}");
    }
    let html = b"Content-Type: text/html\n\nin&shy;voice<wbr>s";
    assert_eq!(searched(html), "invoices");
}

#[test]
fn the_text_for_a_search_ends_with_a_character_at_its_limit() {
    let mail = multipart("mixed", &["\nab", "\n\u{e9}t\u{e9}", "\nc"]);
    let message = check(mail.as_bytes());
    let whole = "ab\n\u{e9}t\u{e9}\nc";
    for (length, text) in [
        (0, ""),
        (1, "a"),
        (2, "ab"),
        // No line end without a line.
        (3, "ab"),
        (4, "ab"),
        (5, "ab\n\u{e9}"),
        (7, "ab\n\u{e9}t"),
        (8, "ab\n\u{e9}t\u{e9}"),
        (9, "ab\n\u{e9}t\u{e9}"),
        (10, whole),
        (usize::MAX, whole),
    ] {
        let found = searchable_text(&message, mail.as_bytes(), length);
        assert_eq!(found, text, "{length}");
    }
    // Nor a space without a word.
    assert_eq!(searchable_text(&check(b"\nab c"), b"\nab c", 3), "ab");

    let long = "\u{e9}".repeat(SEARCH_BODY_MAX_BYTES);
    let mail = format!("\na{long}");
    let text = searchable_text(&check(b""), mail.as_bytes(), SEARCH_BODY_MAX_BYTES);
    assert_eq!(text, "", "a message that is not the one of the bytes");
    let text = searched(mail.as_bytes());
    assert_eq!(text.len(), SEARCH_BODY_MAX_BYTES - 1);
}

#[test]
fn a_search_reads_each_body_up_to_its_limit() {
    let start = " ".repeat(SEARCH_SOURCE_MAX_BYTES - 2);
    let mail = multipart("mixed", &[&format!("\n{start}abcd"), "\nnext"]);
    assert_eq!(searched(mail.as_bytes()), "ab\nnext");
}

// ---------------------------------------------------------------------------
// Headers

#[test]
fn hundreds_of_references_keep_the_first_and_the_latest() {
    let name = |number: usize| format!("{number}@example.com");
    let count = 500;
    let mut mail = String::from("References:");
    for number in 0..count {
        mail.push_str(&format!("\r\n <{}> (a comment)", name(number)));
    }
    let message = check((mail + "\r\n\r\n").as_bytes());
    assert_eq!(message.references.len(), MIME_IDENTIFIERS_MAX);
    assert_eq!(message.references.first(), Some(&name(0)));
    assert_eq!(message.references.last(), Some(&name(count - 1)));
    assert_eq!(message.stopped_by, [Limit::HeaderValues]);
}

#[test]
fn an_address_that_is_not_valid_keeps_its_place_and_nothing_else() {
    let message = check(&fixture("invalid-addresses.eml"));
    assert!(message.is_whole());
    // A bare CR between two addresses.
    assert_eq!(message.from[0].mailboxes, [Mailbox::default()]);
    // A NUL in the second address, a comment in the third.
    assert_eq!(
        message.to[0].mailboxes,
        [
            one_mailbox(None, "ann@example.com"),
            vec![Mailbox::default()],
            vec![Mailbox::default()],
        ]
        .concat()
    );
}

#[test]
fn a_repeated_header_counts_by_its_last_occurrence() {
    let message = check(&fixture("repeated.eml"));
    assert_eq!(
        message.from[0].mailboxes,
        one_mailbox(None, "second@example.org")
    );
    assert_eq!(message.subject, "Second");
    assert_eq!(message.repeated, [Header::From, Header::Subject]);
    assert_eq!(tree(&message), ["text/plain"]);
    assert!(message.parts[0].repeated);
    assert!(!check(&fixture("plain.eml")).parts[0].repeated);
}

#[test]
fn an_encoded_message_keeps_its_headers_to_itself() {
    let inner = "From: other@example.org\nTo: other@example.org\nSubject: Other\n\
        Date: 1 Jan 2020 00:00:00 +0000\nMessage-ID: <other@example.org>\n\
        References: <more@example.org>\n\nother text";
    let outer = "From: ann@example.com\nSubject: Mine\nMessage-ID: <mine@example.com>\n\
        Content-Type: message/rfc822\n";
    for mail in [
        format!("{outer}\n{inner}"),
        format!(
            "{outer}Content-Transfer-Encoding: base64\n\n{}",
            shapes::base64(inner.as_bytes())
        ),
    ] {
        let message = check(mail.as_bytes());
        assert!(message.is_whole());
        assert_eq!(tree(&message), ["message/rfc822", "  text/plain"]);
        assert_eq!(
            message.from[0].mailboxes,
            one_mailbox(None, "ann@example.com")
        );
        assert_eq!(message.subject, "Mine");
        assert_eq!(message.message_id.as_deref(), Some("mine@example.com"));
        assert_eq!((message.to, message.date), (Vec::new(), None));
        assert!(message.references.is_empty());
        assert_eq!(message.preview, "");
    }
}

#[test]
fn a_message_has_the_first_of_its_identifiers() {
    let identifier = |value: &str| {
        let message = check(format!("Message-ID: {value}\n\n").as_bytes());
        assert!(message.is_whole());
        message.message_id
    };
    let first = Some("1@example.com".to_owned());
    assert_eq!(identifier("<1@example.com> <2@example.com>"), first);
    assert_eq!(identifier("1@example.com"), first);
    assert_eq!(identifier("1@example.com 2@example.com"), None);
}

#[test]
fn a_header_that_describes_a_part_counts_by_its_last_occurrence() {
    let read = |fields: &str| {
        let message = check(format!("{fields}\nQQ==").as_bytes());
        assert!(message.is_whole());
        message.parts[0].clone()
    };
    let (html, attached) = (
        "Content-Type: text/html\n",
        "Content-Disposition: attachment\n",
    );
    let part = read(&format!("{html}Content-Type: text/csv; name=a.csv\n"));
    assert_eq!((part.media_subtype.as_str(), part.repeated), ("csv", true));
    assert_eq!(name_of(&part), Some("a.csv"));
    let part = read(&format!(
        "{attached}Content-Disposition: inline; filename=b\n"
    ));
    assert_eq!(
        (part.disposition.clone(), part.repeated),
        (Some(Disposition::Inline), true)
    );
    assert_eq!(name_of(&part), Some("b"));
    // What the others say is told.
    let part = read(&format!(
        "{html}Content-Type: text/csv; name=a.csv\n\
         Content-Disposition: attachment; filename=\"b.exe\"\n{attached}"
    ));
    assert_eq!(
        (name_of(&part), part.file_names_differ),
        (Some("a.csv"), true)
    );
    let ends: Vec<_> = part.file_names.ends.iter().copied().collect();
    let declared: Vec<_> = part.file_names.declared.iter().copied().collect();
    assert_eq!((ends, declared), (vec!["csv", "exe"], vec!["html", "txt"]));
    let part = read(&format!(
        "Content-Disposition: attachment; filename=\"b.exe\"\n{attached}"
    ));
    assert_eq!(
        (name_of(&part), part.file_names_differ),
        (Some("b.exe"), true)
    );
    let encoding = |name: &str| format!("Content-Transfer-Encoding: {name}\n");
    let part = read(&(encoding("base64") + &encoding("8bit")));
    assert_eq!(
        (part.encoding, part.repeated),
        (TransferEncoding::EightBit, true)
    );
    let part = read("Content-ID: <1@example.com>\nContent-ID: <2@example.com>\n");
    assert_eq!(part.content_id.as_deref(), Some("2@example.com"));
    assert!(part.repeated);
    // One that comes back says no more.
    assert!(!read(&format!("{html}{html}{attached}{attached}")).repeated);
    let part = read(&format!(
        "{html}{attached}{}Content-ID: <1@x>\n",
        encoding("base64")
    ));
    assert!(!part.repeated);
}

#[test]
fn a_part_is_described_whatever_the_case_of_its_header() {
    let mail = b"CONTENT-TYPE: TEXT/HTML; CHARSET=UTF-8; NAME=A.html\n\
        content-disposition: INLINE\ncontent-transfer-encoding: BASE64\n\nPHA+eA==";
    let message = check(mail);
    let part = &message.parts[0];
    assert_eq!(
        (part.media_type.as_str(), part.media_subtype.as_str()),
        ("text", "html")
    );
    assert_eq!(part.charset.as_deref(), Some("UTF-8"));
    assert_eq!(part.disposition, Some(Disposition::Inline));
    assert_eq!(part.encoding, TransferEncoding::Base64);
    assert_eq!(name_of(part), Some("A.html"));
    assert_eq!(message.preview, "x");
    // What was decoded for the preview.
    assert_eq!(message.decoded_bytes, "<p>x".len());
}

#[test]
fn a_type_that_is_not_valid_is_a_plain_text() {
    for value in ["text", "html", "application", "/", "text/", "", ";name=a"] {
        let message = check(format!("Content-Type: {value}\n\ntext").as_bytes());
        assert_eq!(tree(&message), ["text/plain"], "{value:?}");
        assert_eq!(message.preview, "text", "{value:?}");
        assert_eq!(message.parts[0].content, Content::Leaf);
    }
    // Without what shows nothing, they would be other types than the parser
    // read.
    for value in [
        "message/rfc822\u{c}",
        "message\u{b}/rfc822",
        "text/html\u{200e}",
        "text/\u{a0}html",
    ] {
        let message = check(format!("Content-Type: {value}\n\nSubject: x\n\ntext").as_bytes());
        assert_eq!(tree(&message), ["text/plain"], "{value:?}");
        assert!(message.is_whole(), "{value:?}");
    }
    // The parser opens these.
    for value in ["multipart", "multipart/digest\u{c}"] {
        let mail = format!("Content-Type: {value}; boundary=b\n\n--b\n\ntext\n--b--\n");
        assert_eq!(
            tree(&check(mail.as_bytes())),
            ["multipart/mixed", "  text/plain"],
            "{value:?}"
        );
    }
}

#[test]
fn a_disposition_nobody_knows_is_named() {
    let message = check(b"Content-Disposition: X-Other; filename=a\n\ntext");
    let part = &message.parts[0];
    let Some(Disposition::Other(name)) = &part.disposition else {
        panic!("{:?}", part.disposition);
    };
    assert!(name.eq_ignore_ascii_case("x-other"));
    assert_eq!(name_of(part), Some("a"));
}

#[test]
fn parameters_dropped_from_a_disposition_are_not_dropped_silently() {
    let mail = |count: usize| {
        format!(
            "Content-Disposition: attachment{}\n\ntext",
            ";a=b".repeat(count)
        )
    };
    assert!(check(mail(1_000).as_bytes()).is_whole());
    let stopped = check(mail(1_001).as_bytes());
    assert_eq!(stopped.stopped_by, [Limit::HeaderValues]);
}

#[test]
fn two_names_of_a_file_that_differ_are_told() {
    let part = |disposition: &str| {
        let mail = format!("Content-Type: a/b; name=a.txt\nContent-Disposition: {disposition}\n\n");
        check(mail.as_bytes()).parts[0].clone()
    };
    let same = part("attachment; filename=a.txt");
    assert_eq!(
        (name_of(&same), same.file_names_differ),
        (Some("a.txt"), false)
    );
    let other = part("attachment; filename=a.txt; filename*=utf-8''b.exe");
    assert_eq!(
        (name_of(&other), other.file_names_differ),
        (Some("b.exe"), true)
    );
}

#[test]
fn a_header_with_openings_never_closed_is_read_in_one_pass() {
    // A generous bound: a second pass for each opening takes hours.
    const TIME: Duration = Duration::from_secs(20);
    // What opens, then what hides its end from it and opens again, then
    // what may end them all.
    for (start, piece, end) in [
        ("", "(\" <", ""),
        ("", "(", ""),
        ("(", "(\\", ""),
        ("\"", "\\\" ", ""),
        ("<\"", "<\\\"", ""),
        ("", "\\\r\\\"", ""),
        ("", "<\\\"", "\"<"),
        ("", "<\"\\", "\"<"),
        ("", "<(\")", "\"<"),
        ("", "<", ""),
        ("", "=?x?q? ", ""),
        ("", "=?<>", ""),
        ("", "=?x?q?", ""),
        ("", "=?x?q?(x)", ""),
        ("", "=?", ""),
        ("", "a:<", ""),
        ("", "[ ", ""),
        ("", "@[", ""),
        ("", ";filename=\"", ""),
        ("", ";filename=", ""),
        ("", ";filename=a\n ", ""),
        ("", ";filename*0=a", ""),
    ] {
        for name in [
            "References",
            "Message-ID",
            "To",
            "Date",
            "Content-Disposition",
        ] {
            // What ends them must be read.
            let length = if name == "To" {
                MIME_HEADER_VALUE_MAX_BYTES
            } else {
                MIME_HEADER_BLOCK_MAX_BYTES
            };
            let value = piece.repeat((length - 100) / piece.len());
            let mail = format!("{name}: x; {start}{value}{end}\n\ntext");
            #[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
            let start = Instant::now();
            check(mail.as_bytes());
            #[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
            let time = start.elapsed();
            assert!(time < TIME, "{name}, {piece:?}: {time:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Bodies

#[test]
fn the_header_of_a_part_is_given_as_written() {
    let inner = "Subject: =?utf-8?q?a?=\r\nX-Other:  b \r\n\r\ntext";
    let mail = format!(
        "Subject: x\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n{}",
        shapes::base64(inner.as_bytes())
    );
    let message = check(mail.as_bytes());
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    assert_eq!(
        bodies.header(0),
        Ok(&b"Subject: x\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n"[..])
    );
    assert_eq!(
        bodies.header(1),
        Ok(&b"Subject: =?utf-8?q?a?=\r\nX-Other:  b \r\n\r\n"[..])
    );
    assert_eq!(message.decoded_bytes, inner.len());
}

#[test]
fn message_global_is_opened_like_message_rfc822() {
    let inner = "Subject: caf\u{e9}\n\ntext";
    for (encoding, body) in [
        ("8bit", inner.to_owned()),
        ("base64", shapes::base64(inner.as_bytes())),
    ] {
        let mail = format!(
            "Content-Type: message/global\nContent-Transfer-Encoding: {encoding}\n\n{body}"
        );
        let message = check(mail.as_bytes());
        assert_eq!(
            tree(&message),
            ["message/global", "  text/plain"],
            "{encoding}"
        );
        assert_eq!(decoded(&message, mail.as_bytes(), 1), b"text");
    }
}

#[test]
fn bodies_are_decoded_until_the_budget_is_spent() {
    let body = shapes::base64(&[b'x'; 3_000]);
    let mail = format!("Content-Transfer-Encoding: base64\n\n{body}");
    let message = check(mail.as_bytes());
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    let calls = MIME_DECODED_SIZE_FACTOR * mail.len() / 3_000;
    assert!(calls >= MIME_DECODED_SIZE_FACTOR);
    for _ in 0..calls {
        assert_eq!(bodies.decoded(0).expect("within the budget").len(), 3_000);
    }
    for _ in 0..2 {
        assert_eq!(bodies.decoded(0), Err(BodyError::OverBudget));
    }
    // What is not decoded is still there.
    assert_eq!(bodies.raw(0), Ok(body.as_bytes()));
}

#[test]
fn the_bytes_of_another_message_give_an_error_and_no_panic() {
    let mail = fixture("attached-messages.eml");
    let message = check(&mail);
    let mut found = 0;
    for other in [&b""[..], b"short", &mail[..mail.len() / 2]] {
        let mut bodies = Bodies::new(&message, other);
        for part in 0..message.parts.len() {
            for error in [
                bodies.header(part).err(),
                bodies.raw(part).err(),
                bodies.decoded(part).err(),
            ]
            .into_iter()
            .flatten()
            {
                assert!(matches!(
                    error,
                    BodyError::NoSuchPart | BodyError::OverBudget
                ));
                found += 1;
            }
        }
    }
    assert!(found > 0);
}

// ---------------------------------------------------------------------------
// Any bytes

#[test]
fn every_start_of_a_message_is_read() {
    for mail in fixtures() {
        for length in 0..=mail.len() {
            check(&mail[..length]);
        }
    }
}

#[test]
fn damaged_messages_are_read() {
    // A deterministic choice (xorshift), so that a failure comes back.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut below = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % bound as u64).expect("below a usize")
    };
    let mails = fixtures();
    for _ in 0..20_000 {
        let mut mail = mails[below(mails.len())].clone();
        for _ in 0..1 + below(4) {
            let at = below(mail.len());
            let end = mail.len().min(at + below(80));
            match below(4) {
                0 => mail[at] = u8::try_from(below(256)).expect("a byte"),
                1 => drop(mail.drain(at..end)),
                2 => {
                    let copied = mail[at..end].to_vec();
                    let to = below(mail.len());
                    mail.splice(to..to, copied);
                }
                _ => {
                    let other = &mails[below(mails.len())];
                    let from = below(other.len());
                    let taken = other[from..other.len().min(from + 200)].to_vec();
                    mail.splice(at..end, taken);
                }
            }
            if mail.is_empty() {
                break;
            }
        }
        check(&mail);
    }
}

/// [`check`] reads each message again with charsets nobody knows, and what
/// is lost of the first alone was lost for a label.
#[test]
fn nothing_is_lost_in_silence_for_a_label() {
    const NAMES: [&[&[u8]]; 3] = [
        &[b"boundary", b"Boundary ", b"name", b"x"],
        &[b"charset", b"Charset", b"name", b"x"],
        &[b"filename", b"filename ", b"FileName", b"x"],
    ];
    for label in UNDECODED {
        assert_eq!(
            Charset::from_label(label.as_bytes()),
            Some(Charset::Replacement)
        );
    }
    let mut choice = Choice(0x2545_f491_4f6c_dd1d);
    let (mut whole, mut named, mut parted) = (0, 0, 0);
    for _ in 0..30_000 {
        let is_valid = choice.below(2) == 0;
        let [boundary, charset, name] =
            NAMES.map(|names| list(&mut choice, names, TEXTS, is_valid));
        let written = |label: &[u8]| {
            let boundary = [&b"multipart/mixed; "[..], &boundary].concat();
            // What the lines between the parts hold: the boundary the parser
            // finds with a charset nobody knows.
            let line = replaced(&boundary, b"BOUNDARY", b"iso-2022-kx");
            let line = replaced(&line, b"OTHER", b"iso-2022-kx");
            let parsed = HeaderForm::ContentType.parse(&line);
            let line = parsed
                .value()
                .as_content_type()
                .and_then(|parsed| parsed.attribute("boundary"))
                .unwrap_or("b");
            let line = replaced(line.as_bytes(), b"iso-2022-kx", label);
            let mail = [
                b"Content-Type: ",
                &boundary[..],
                b"\n\n--",
                &line,
                b"\nContent-Type: text/plain; ",
                &charset,
                b"\nContent-Disposition: attachment; ",
                &name,
                b"\n\ntext\n--",
                &line,
                b"--\n",
            ]
            .concat();
            replaced(&replaced(&mail, b"BOUNDARY", label), b"OTHER", label)
        };
        let label = choice.below(UNDECODED.len());
        let message = check(&written(UNDECODED[label].as_bytes()));
        whole += usize::from(message.is_whole());
        parted += usize::from(message.is_whole() && message.parts.len() > 1);
        named += usize::from(message.parts.iter().any(|part| name_of(part).is_some()));
    }
    assert!(
        whole > 5_000 && named > 5_000 && parted > 1_000,
        "{whole} {named} {parted}"
    );
}

/// Where a character that turns a line is shown as a mark, a search reads the
/// text without it: in the subject, in the names and in the name of a file.
#[test]
fn a_search_reads_a_text_without_what_turns_a_line() {
    let turning = ['\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}'];
    for character in turning {
        let mail = format!(
            "From: Mar{character}tin <a@example.org>\nTo: Cl{character}ub: b@example.org;\n\
             Subject: in{character}voice\n\
             Content-Disposition: attachment; filename=\"re{character}port.pdf\"\n\nbody\n"
        );
        let message = tabellarius_mime::read(mail.as_bytes());
        let name = message.from[0].mailboxes[0].name.as_deref();
        let file = message.parts[0].file_name.as_ref();
        let read = |shown: Option<&str>| {
            let shown = shown.expect("a text");
            assert!(shown.contains('\u{fffd}'), "{shown:?}");
            message.as_searched(shown).to_owned()
        };
        assert_eq!(read(Some(&message.subject)), "invoice");
        assert_eq!(read(name), "Martin");
        assert_eq!(read(message.to[0].name.as_deref()), "Club");
        assert_eq!(
            read(file.map(tabellarius_mime::FileName::as_text)),
            "report.pdf"
        );
        assert_eq!(message.as_searched("another text"), "another text");
    }
}

/// The texts of `mail`: their part, whether they are HTML, whether they show.
fn texts_of(mail: &str) -> Vec<(usize, bool, bool)> {
    let texts = tabellarius_mime::text_parts(&tabellarius_mime::read(mail.as_bytes()));
    texts
        .iter()
        .map(|it| (it.part, it.is_html, it.is_shown))
        .collect()
}

#[test]
fn of_an_alternative_the_part_most_readers_show_is_told() {
    let alternative = |parts: &str| {
        texts_of(&format!(
            "Content-Type: multipart/alternative; boundary=b\n\n{parts}--b--\n"
        ))
    };
    let (plain, html) = ("--b\n\na\n", "--b\nContent-Type: text/html\n\na\n");
    assert_eq!(
        alternative(&[plain, html].concat()),
        [(1, false, false), (2, true, true)]
    );
    // Whatever their order: a page is what is shown.
    assert_eq!(
        alternative(&[html, plain].concat()),
        [(1, true, true), (2, false, false)]
    );
    assert_eq!(
        alternative(&[html, html].concat()),
        [(1, true, false), (2, true, true)]
    );
    assert_eq!(
        alternative(&[plain, plain].concat()),
        [(1, false, false), (2, false, true)]
    );
    let related = "--b\nContent-Type: multipart/related; boundary=c\n\n\
        --c\nContent-Type: text/html\n\na\n--c\n\nb\n--c--\n";
    assert_eq!(
        alternative(&[plain, related].concat()),
        [(1, false, false), (3, true, true), (4, false, true)]
    );
}

#[test]
fn the_texts_of_a_message_are_not_those_it_attaches() {
    let mail = "Content-Type: multipart/mixed; boundary=b\n\n--b\n\na\n\
        --b\nContent-Type: message/rfc822\n\n\na\n\
        --b\nContent-Disposition: attachment\n\na\n\
        --b\nContent-Type: text/csv\n\na\n--b\nContent-Type: text/html\n\na\n--b--\n";
    let texts: Vec<_> = texts_of(mail).iter().map(|it| (it.1, it.2)).collect();
    assert_eq!(texts, [(false, true), (true, true)]);
}

#[test]
fn the_start_of_a_page_is_that_of_what_shows() {
    let filler = format!("<!--{}-->", "a".repeat(100_000));
    for (header, page) in [
        ("", format!("{filler}<p>caf\u{e9}</p>")),
        (
            "\nContent-Transfer-Encoding: quoted-printable",
            format!("{filler}<p>caf=C3=\n=A9</p>"),
        ),
    ] {
        let mail = format!("Content-Type: text/html; charset=utf-8{header}\n\n{page}");
        let message = tabellarius_mime::read(mail.as_bytes());
        let mut bodies = Bodies::new(&message, mail.as_bytes());
        for (most, passed, wanted) in [
            (100, 1_000_000, ("<!><p>caf\u{e9}</p>", 15, false)),
            (15, 1_000_000, ("<!><p>caf\u{e9}</p>", 15, false)),
            // Half of a character is none.
            (10, 1_000_000, ("<!><p>caf", 10, true)),
            (100, 1_000, ("<!>", 3, true)),
        ] {
            let start = bodies.start_of_page(0, most, passed, &mut || true);
            let start = start.expect("a part").expect("nothing stops it");
            assert_eq!((&*start.text, start.kept, start.is_cut), wanted, "{most}");
            assert!(start.passed >= passed.min(filler.len()));
        }
        assert_eq!(bodies.start_of_page(0, 100, 100, &mut || false), Ok(None));
        let none = bodies.start_of_page(1, 1, 1, &mut || true);
        assert_eq!(none, Err(BodyError::NoSuchPart));
    }
    // Where a `<` may be half of a character, nothing is left out.
    let mail = "Content-Type: text/html; charset=iso-2022-jp\n\n<!--a--><p>b";
    let message = tabellarius_mime::read(mail.as_bytes());
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    let start = bodies.start_of_page(0, 100, 100, &mut || true);
    let start = start.expect("a part").expect("nothing stops it");
    assert_eq!(start.text, "<!--a--><p>b");
}

#[test]
fn the_start_of_a_text_is_decoded_alone() {
    let mail = "Content-Type: text/plain; charset=utf-8\n\
        Content-Transfer-Encoding: quoted-printable\n\na=C3=A9b=C3=A9\n";
    let message = tabellarius_mime::read(mail.as_bytes());
    let mut bodies = Bodies::new(&message, mail.as_bytes());
    for (most, wanted) in [
        (0, ("", true)),
        (1, ("a", true)),
        // Half of a character is none.
        (4, ("a", true)),
        (7, ("a\u{e9}", true)),
        (100, ("a\u{e9}b\u{e9}\n", false)),
    ] {
        let (text, is_cut) = bodies.start_of_text(0, most).expect("a part");
        assert_eq!((&*text, is_cut), wanted, "{most}");
    }
    assert_eq!(bodies.start_of_text(1, 1), Err(BodyError::NoSuchPart));
}

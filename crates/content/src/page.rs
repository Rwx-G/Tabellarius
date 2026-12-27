//! The body of a message as a page: its HTML cleaned, its text escaped, its
//! pictures by URLs of this origin.

use std::collections::{HashMap, HashSet};

use tabellarius_mime::{Html, MessageUrl, RewriteUrl, Stretches, UrlKind, UrlUse, decoded_text};
use tabellarius_store::{MessageDetails, MessagePart, PartContent, Partial};
use tabellarius_types::id::MessageId;
use tabellarius_types::limits::{
    CONTENT_PAGE_BYTES, CONTENT_PAGE_MAX_BYTES, HTML_SOURCE_MAX_BYTES, html_memory_max_bytes,
};

use crate::body::shown_parts;
use crate::reads::decoding;
use crate::token::{Object, Principal, Purpose};
use crate::urls::Signer;

/// The start of every page. The cleaning is made for a page that starts so
/// and is read as UTF-8. What a message does not say is as in a browser: dark
/// on light, since the messages that name one colour count on the other.
const START: &str = "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><style>\
:root{color-scheme:light;background:#fff;color:#000}\
body{margin:0;font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}\
.tabellarius-text{margin:0;font:inherit;white-space:pre-wrap}\
.tabellarius-image{display:block;max-width:100%;height:auto}\
</style></head><body>";
const END: &str = "</body></html>\n";

/// Stands for what is left out.
const CUT: &str = "<p class=\"tabellarius-cut\">[...]</p>";
const TEXT_START: &str = "<pre class=\"tabellarius-text\">";
const TEXT_END: &str = "</pre>";

/// What is kept of the room for the start, the end and the mark of a cut.
const FRAME_BYTES: usize = START.len() + END.len() + CUT.len();

/// The page of a message, in pieces: joining them would take it twice.
pub(crate) struct Page {
    pub(crate) pieces: Vec<String>,
}

impl Page {
    /// Its bytes.
    pub(crate) fn len(&self) -> usize {
        self.pieces.iter().map(String::len).sum()
    }
}

/// The message a page is of.
pub(crate) struct Subject<'x> {
    pub(crate) principal: Principal,
    pub(crate) message: MessageId,
    pub(crate) details: &'x MessageDetails,
    /// When the URL of the page ends, and so those of its pictures (UTC Unix
    /// milliseconds).
    pub(crate) expires_at: i64,
}

/// A piece of a page that is not whole yet.
enum Piece {
    Text(String),
    /// A picture of the body, unless a page shows it in its place.
    Picture(u32),
}

/// The most memory [`make`] takes for a message of these `details`, by the texts
/// it shows, their row included.
pub(crate) fn memory_of(details: &MessageDetails) -> u64 {
    const ROW_AND_PICTURES: usize = 1024 * 1024;
    /// A byte may take three in UTF-8.
    const GROWTH: usize = 3;
    /// `&` takes five bytes once it is escaped, in a text that grows as it is
    /// written.
    const ESCAPED: usize = 10;
    let mut source = HTML_SOURCE_MAX_BYTES;
    let mut needed = ROW_AND_PICTURES;
    for place in shown_parts(&details.parts) {
        let part = details.parts.get(place as usize);
        let Some(part) = part.filter(|part| part.media_type == "text") else {
            continue;
        };
        // Decoded, it is no longer.
        let stored = part.body.end.saturating_sub(part.body.start);
        let bytes = usize::try_from(stored).unwrap_or(source).min(source);
        source -= bytes;
        let text = GROWTH * bytes;
        needed += bytes + text;
        needed += if part.media_subtype == "html" {
            // The page that is written of it included.
            html_memory_max_bytes(text)
        } else {
            ESCAPED * bytes
        };
    }
    CONTENT_PAGE_BYTES.min(needed as u64)
}

/// Makes the page of `subject`, whose bytes are `bytes`, with the URLs
/// `signer` signs for its pictures. Once `go_on` answers that it took long enough, what
/// is not cleaned yet is shown as text alone.
pub(crate) fn make<S: Stretches>(
    subject: &Subject<'_>,
    signer: &Signer,
    bytes: &mut S,
    go_on: &mut dyn FnMut() -> bool,
) -> Result<Page, S::Error> {
    let parts = &subject.details.parts;
    let mut pictures = Pictures::of(subject, signer);
    let mut pieces = Vec::new();
    let mut room = CONTENT_PAGE_MAX_BYTES - FRAME_BYTES;
    let mut source = HTML_SOURCE_MAX_BYTES;
    // The row may leave out the last parts, and the reading what is too deep.
    let mut is_cut = subject.details.partial.iter().any(|partial| {
        matches!(
            partial,
            Partial::Size | Partial::Depth | Partial::Parts | Partial::Row
        )
    });
    for place in shown_parts(parts) {
        let Some(part) = parts.get(place as usize) else {
            continue;
        };
        if part.media_type == "image" {
            let bound = pictures.element(place).len();
            if bound > room {
                is_cut = true;
                break;
            }
            room -= bound;
            pieces.push(Piece::Picture(place));
            continue;
        }
        // Sounds and films are offered as files.
        if part.media_type != "text" {
            continue;
        }
        let read = read(part, source, bytes)?;
        source -= read.bytes;
        is_cut |= read.is_cut;
        let piece = if part.media_subtype == "html" {
            let clean = Html::read(&read.text).clean_while(&mut pictures, go_on);
            is_cut |= clean.is_cut;
            clean.html
        } else {
            let (escaped, is_whole) = escape(&read.text, room);
            is_cut |= !is_whole;
            escaped
        };
        // A cleaned page is not cut: its end closes what it opens.
        if piece.len() > room {
            is_cut = true;
            break;
        }
        room -= piece.len();
        pieces.push(Piece::Text(piece));
    }

    let mut page = Page {
        pieces: vec![START.to_owned()],
    };
    for piece in pieces {
        match piece {
            Piece::Text(text) => page.pieces.push(text),
            Piece::Picture(place) if pictures.used.contains(&place) => {}
            Piece::Picture(place) => page.pieces.push(pictures.element(place)),
        }
    }
    if is_cut {
        page.pieces.push(CUT.to_owned());
    }
    page.pieces.push(END.to_owned());
    for piece in &mut page.pieces {
        // They are counted by their length.
        piece.shrink_to_fit();
    }
    Ok(page)
}

/// The text of a part.
struct Read {
    text: String,
    /// The bytes it was read from, once decoded.
    bytes: usize,
    is_cut: bool,
}

/// The text of the first `most` bytes of `part`, decoded.
fn read<S: Stretches>(part: &MessagePart, most: usize, bytes: &mut S) -> Result<Read, S::Error> {
    let mut source = Vec::new();
    let mut is_cut = false;
    // The parts of the body are of no message that is encoded.
    if let Some(mut decoding) = decoding(part) {
        while source.len() < most && decoding.decode(bytes, most - source.len(), &mut source)? > 0 {
        }
        is_cut = source.len() == most && decoding.decode(bytes, 1, &mut Vec::new())? > 0;
    }
    let text = decoded_text(part.charset.as_deref(), &source, is_cut).into_owned();
    Ok(Read {
        text,
        bytes: source.len(),
        is_cut,
    })
}

/// `text` as a browser shows it as it is, in at most `room` bytes, and whether
/// all of it is there.
fn escape(text: &str, room: usize) -> (String, bool) {
    // The parser drops a line break that comes first.
    const FIRST: char = '\n';
    let Some(room) = room.checked_sub(TEXT_START.len() + FIRST.len_utf8() + TEXT_END.len()) else {
        return (String::new(), text.is_empty());
    };
    let mut html = TEXT_START.to_owned();
    html.push(FIRST);
    let most = html.len() + room;
    let mut is_whole = true;
    let mut one = [0; 4];
    for character in text.chars() {
        let written = match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            // A browser reads a page without them.
            '\0' | '\r' => continue,
            other => other.encode_utf8(&mut one),
        };
        if html.len() + written.len() > most {
            is_whole = false;
            break;
        }
        html.push_str(written);
    }
    html.push_str(TEXT_END);
    (html, is_whole)
}

/// The pictures of a message that its page may show.
struct Pictures<'x> {
    subject: &'x Subject<'x>,
    signer: &'x Signer,
    /// The place of each, by its `Content-ID`.
    named: HashMap<&'x str, u32>,
    /// Those a cleaned page shows.
    used: HashSet<u32>,
}

impl<'x> Pictures<'x> {
    fn of(subject: &'x Subject<'x>, signer: &'x Signer) -> Self {
        let parts = &subject.details.parts;
        let mut named = HashMap::new();
        // Whether each is a part of the message itself: the names of those of
        // a message it holds are of that one.
        let mut own: Vec<bool> = Vec::with_capacity(parts.len());
        for (place, part) in (0..).zip(parts) {
            let is_own = part.parent.is_none_or(|parent| {
                let parent = parent as usize;
                own.get(parent).copied().unwrap_or_default()
                    && parts[parent].content != PartContent::Message
            });
            own.push(is_own);
            if let Some(name) = part.content_id.as_deref()
                && is_own
                && part.content == PartContent::Leaf
            {
                // The first of a name is the one that has it.
                named.entry(name).or_insert(place);
            }
        }
        Self {
            subject,
            signer,
            named,
            used: HashSet::new(),
        }
    }

    fn url(&self, place: u32) -> String {
        let object = Object {
            purpose: Purpose::Image,
            principal: self.subject.principal,
            message: self.subject.message,
            part: Some(place),
        };
        let url = self.signer.sign(&object, self.subject.expires_at);
        url.as_str().to_owned()
    }

    /// The picture at `place`, in the page.
    fn element(&self, place: u32) -> String {
        // The URL has nothing to escape.
        let url = self.url(place);
        format!("<img class=\"tabellarius-image\" alt=\"\" src=\"{url}\">")
    }

    /// The place of the picture of the address `url`, of the scheme `cid`
    /// (RFC 2392): the identifier, with its reserved characters encoded, which
    /// some clients forget.
    fn place_of(&self, url: &str) -> Option<u32> {
        let (_, name) = url.split_once(':')?;
        let place = self.named.get(name).copied();
        place.or_else(|| self.named.get(percent_decoded(name)?.as_str()).copied())
    }
}

/// Keeps the links and the pictures of the message, and blocks the rest.
impl RewriteUrl for Pictures<'_> {
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String> {
        match (url.usage, url.kind) {
            (UrlUse::Link, _) => Some(url.url.to_owned()),
            (UrlUse::Image | UrlUse::StyleImage, UrlKind::Part) => {
                let place = self.place_of(url.url)?;
                self.used.insert(place);
                Some(self.url(place))
            }
            (UrlUse::Image | UrlUse::StyleImage, _) => None,
        }
    }
}

fn percent_decoded(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let digits = [bytes.next()?, bytes.next()?];
            u8::from_str_radix(std::str::from_utf8(&digits).ok()?, 16).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_crypto::KeyGeneration;
    use tabellarius_types::id::{AccountId, AllocatedId};

    use super::*;
    use crate::body::tests::part;

    const EXPIRES_AT: i64 = 1_798_156_800_000;

    /// A message of parts written one after the other.
    #[derive(Default)]
    struct Written {
        bytes: Vec<u8>,
        details: MessageDetails,
        /// Whether its texts may not be cleaned any more.
        is_late: bool,
    }

    impl Written {
        fn add(&mut self, mut part: MessagePart, body: &[u8]) -> &mut Self {
            let start = self.bytes.len() as u64;
            self.bytes.extend(body);
            part.body = start..self.bytes.len() as u64;
            self.details.parts.push(part);
            self
        }

        fn page(&self) -> String {
            let subject = Subject {
                principal: principal(),
                message: message(),
                details: &self.details,
                expires_at: EXPIRES_AT,
            };
            let made = make(
                &subject,
                &Signer::of_the_tests(),
                &mut &self.bytes[..],
                &mut || !self.is_late,
            );
            let page = made.expect("in memory");
            assert!(page.len() <= CONTENT_PAGE_MAX_BYTES);
            let page = page.pieces.concat();
            let inside = page.strip_prefix(START).expect("our start");
            inside.strip_suffix(END).expect("our end").to_owned()
        }
    }

    fn principal() -> Principal {
        Principal::Account(AccountId::from_allocated(NonZeroU64::MIN))
    }

    fn message() -> MessageId {
        MessageId::from_allocated(NonZeroU64::MIN)
    }

    fn picture(parent: u32, id: &str) -> MessagePart {
        MessagePart {
            content_id: Some(id.to_owned()),
            ..part(Some(parent), "image/png")
        }
    }

    /// The parts whose URLs `page` has, in order.
    fn signed_parts(page: &str) -> Vec<Option<u32>> {
        let start = "https://content.mail.example.com/";
        let tokens = page.split(start).skip(1).map(|rest| &rest[..88]);
        tokens
            .map(|token| {
                let generation = KeyGeneration::new(1).expect("small");
                let opened =
                    crate::token::open(token, EXPIRES_AT, |named, _, _| named == generation);
                let (object, expires_at) = opened.expect("a token");
                assert_eq!(expires_at, EXPIRES_AT);
                assert_eq!(object.purpose, Purpose::Image);
                assert_eq!((object.principal, object.message), (principal(), message()));
                object.part
            })
            .collect()
    }

    #[test]
    fn a_text_is_shown_as_it_is() {
        let mut written = Written::default();
        let text = MessagePart {
            encoding: "quoted-printable".to_owned(),
            charset: Some("iso-8859-1".to_owned()),
            ..part(None, "text/plain")
        };
        written.add(text, b"\r\n<b>caf=E9</b> & <script>alert(1)</script>\r\n");
        assert_eq!(
            written.page(),
            "<pre class=\"tabellarius-text\">\n\n&lt;b&gt;caf\u{e9}&lt;/b&gt; &amp; \
             &lt;script&gt;alert(1)&lt;/script&gt;\n</pre>"
        );
    }

    #[test]
    fn the_pictures_of_the_message_alone_are_signed() {
        let html = b"<p style='background:url(cid:a%40x)'><img src=cid:a@x><img src=CID:b>\
                     <img src=cid:held><img src=cid:nowhere><img src=https://evil.example/p>\
                     <img src='data:image/png;base64,AAAA'><a href=https://good.example/>go</a>";
        let mut written = Written::default();
        written
            .add(part(None, "multipart/related"), b"")
            .add(part(Some(0), "text/html"), html)
            .add(picture(0, "a@x"), b"")
            .add(picture(0, "b"), b"")
            .add(part(Some(0), "message/rfc822"), b"")
            .add(picture(4, "held"), b"");
        let page = written.page();
        assert_eq!(signed_parts(&page), [Some(2), Some(2), Some(3)]);
        assert!(
            !page.contains("evil.example") && !page.contains("data:"),
            "{page}"
        );
        assert!(page.contains("href=\"https://good.example/\""), "{page}");
        assert!(!page.contains(CUT));
    }

    /// The page is there, and says that it is not whole.
    #[test]
    fn a_page_that_takes_too_long_is_shown_as_its_text() {
        let mut written = Written {
            is_late: true,
            ..Written::default()
        };
        let html = b"<style>b{color:red}</style><p style=color:red>See <b>this</b><script>x()";
        written.add(part(None, "text/html"), html);
        let page = written.page();
        assert!(page.contains("<main>See this </main>"), "{page}");
        assert!(page.ends_with(CUT) && !page.contains("red"), "{page}");
    }

    #[test]
    fn the_parts_of_the_body_follow_each_other() {
        let mut written = Written::default();
        written
            .add(part(None, "multipart/mixed"), b"")
            .add(part(Some(0), "text/plain"), b"one")
            .add(part(Some(0), "image/png"), b"")
            .add(part(Some(0), "text/html"), b"<b>two</b><img src=cid:shown>")
            .add(picture(0, "shown"), b"")
            .add(part(Some(0), "audio/mpeg"), b"three");
        let page = written.page();
        // The second picture is in the HTML, and not once more after it.
        assert_eq!(signed_parts(&page), [Some(2), Some(4)]);
        let place = |text: &str| page.find(text).expect(text);
        assert!(place("one") < place("tabellarius-image"));
        assert!(place("tabellarius-image") < place("<b>two</b>"));
        assert!(!page.contains("three"));
    }

    #[test]
    fn a_long_body_is_cut_and_says_so() {
        let of = |kind: &str, bodies: &[Vec<u8>]| {
            let mut written = Written::default();
            written.add(part(None, "multipart/mixed"), b"");
            for body in bodies {
                written.add(part(Some(0), kind), body);
            }
            written.page()
        };
        let whole = of("text/plain", &[vec![b'a'; HTML_SOURCE_MAX_BYTES]]);
        assert!(!whole.contains(CUT));
        for kind in ["text/plain", "text/html"] {
            let half = vec![b'a'; HTML_SOURCE_MAX_BYTES / 2];
            for bodies in [
                vec![vec![b'a'; HTML_SOURCE_MAX_BYTES + 1]],
                vec![half.clone(), half, b"b".to_vec()],
            ] {
                let page = of(kind, &bodies);
                assert!(page.ends_with(CUT), "{kind}");
                assert!(page.len() > HTML_SOURCE_MAX_BYTES);
            }
        }
        // Each of its bytes takes five in the page.
        let page = of("text/plain", &[vec![b'&'; HTML_SOURCE_MAX_BYTES]]);
        assert!(page.ends_with(&format!("&amp;{TEXT_END}{CUT}")));

        // What the row does not say may be of the body, or never is.
        for (partial, is_cut) in [
            (Partial::Size, true),
            (Partial::Depth, true),
            (Partial::Parts, true),
            (Partial::Row, true),
            (Partial::HeaderFields, false),
            (Partial::HeaderValues, false),
        ] {
            let mut written = Written::default();
            written.add(part(None, "text/plain"), b"text");
            written.details.partial.push(partial);
            assert_eq!(written.page().ends_with(CUT), is_cut, "{partial:?}");
        }
    }

    /// The first part of a name has it, and what holds other parts is no
    /// picture.
    #[test]
    fn a_name_is_that_of_one_picture() {
        let named = |kind: &str, id: &str| MessagePart {
            content_id: Some(id.to_owned()),
            ..part(Some(0), kind)
        };
        let html = b"<img src=cid:twice><img src=cid:several>";
        let mut written = Written::default();
        written
            .add(part(None, "multipart/related"), b"")
            .add(part(Some(0), "text/html"), html)
            .add(named("multipart/mixed", "several"), b"")
            .add(picture(0, "twice"), b"")
            .add(picture(0, "twice"), b"");
        assert_eq!(signed_parts(&written.page()), [Some(3)]);
    }

    #[test]
    fn a_message_without_a_body_is_an_empty_page() {
        assert_eq!(Written::default().page(), "");
    }
}

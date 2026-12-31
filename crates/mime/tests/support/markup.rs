//! What must hold of every page the crate cleans, whatever it was made of.
//! The tests check it on their corpus, and the fuzz targets on what they find.
//!
//! The output is read with the tokenizer of `html5ever` and with a small
//! reader of styles, both apart from the crate. Neither knows the lists of
//! what is kept: they look for what could run, load or reach out of the page,
//! which the lists here name with the reason.

use std::cell::RefCell;

use html5ever::TokenizerResult;
use html5ever::buffer_queue::BufferQueue;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use tabellarius_mime::{
    Bodies, CONTAINER_CLASS, Html, LinkTarget, MessageUrl, Outline, PictureSource, RewriteUrl,
    Shown, UrlKind, UrlUse, read,
};
use tabellarius_types::limits::HTML_DEPTH_MAX;

/// A start tag, its attributes as a browser has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub name: String,
    pub attributes: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Start(Tag),
    End(String),
    Text(String),
    /// A comment, a doctype or an error of syntax.
    Other(String),
}

#[derive(Default)]
struct Pieces(RefCell<Vec<Piece>>);

impl TokenSink for Pieces {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        let mut pieces = self.0.borrow_mut();
        match token {
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => {
                let attributes = tag
                    .attrs
                    .iter()
                    .map(|it| (it.name.local.to_string(), it.value.to_string()));
                let name = tag.name.to_string();
                let is_style = name == "style";
                pieces.push(Piece::Start(Tag {
                    name,
                    attributes: attributes.collect(),
                }));
                if is_style {
                    return TokenSinkResult::RawData(RawKind::Rawtext);
                }
            }
            Token::TagToken(tag) => pieces.push(Piece::End(tag.name.to_string())),
            Token::CharacterTokens(more) => match pieces.last_mut() {
                Some(Piece::Text(text)) => text.push_str(&more),
                _ => pieces.push(Piece::Text(more.to_string())),
            },
            Token::EOFToken => {}
            // A control character in a text: it stays there and does nothing.
            Token::ParseError(error) if error.starts_with("Bad character") => {}
            // `&#13;`, the only way to write a carriage return.
            Token::ParseError(error) if error.ends_with("reference value 0x00000D") => {}
            other => pieces.push(Piece::Other(format!("{other:?}"))),
        }
        TokenSinkResult::Continue
    }
}

/// `html` cut into its tags and texts. The sheets are raw texts.
pub fn pieces(html: &str) -> Vec<Piece> {
    let options = TokenizerOpts {
        exact_errors: true,
        ..TokenizerOpts::default()
    };
    let tokenizer = Tokenizer::new(Pieces::default(), options);
    let input = BufferQueue::default();
    input.push_back(html.into());
    while !matches!(tokenizer.feed(&input), TokenizerResult::Done) {}
    tokenizer.end();
    tokenizer.sink.0.take()
}

/// A caller that gives each address a mark, one that tries to get out of
/// where it is put.
#[derive(Default)]
pub struct Marks {
    pub asked: Vec<(UrlUse, String)>,
    pub given: Vec<String>,
}

impl RewriteUrl for Marks {
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String> {
        self.asked.push((url.usage, url.url.to_owned()));
        let mark = format!("mark:{}:\"'</style>&amp;<b x=\\\n)}}", self.given.len());
        self.given.push(mark.clone());
        Some(mark)
    }
}

/// A caller that keeps each address, or refuses all of them.
#[derive(Default)]
struct Same {
    refuses: bool,
    given: Vec<String>,
}

impl RewriteUrl for Same {
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String> {
        if self.refuses {
            return None;
        }
        self.given.push(url.url.to_owned());
        Some(url.url.to_owned())
    }
}

/// Things no page may have, each group with what one of them would do.
pub type Never = &'static [(&'static str, &'static [&'static str])];

pub const ELEMENTS: Never = &[
    (
        "runs a script or a program",
        &["applet", "embed", "object", "param", "script"],
    ),
    (
        "loads something, or changes where the rest is loaded from",
        &[
            "audio",
            "base",
            "bgsound",
            "fencedframe",
            "frame",
            "frameset",
            "iframe",
            "link",
            "picture",
            "portal",
            "source",
            "track",
            "video",
        ],
    ),
    (
        "changes how the page is read, or leaves it",
        &["head", "html", "body", "meta"],
    ),
    (
        "takes what the reader types or chooses, or shows as if it did",
        &[
            "button",
            "datalist",
            "fieldset",
            "form",
            "input",
            "keygen",
            "label",
            "legend",
            "meter",
            "optgroup",
            "option",
            "output",
            "progress",
            "select",
            "selectedcontent",
            "textarea",
        ],
    ),
    (
        "is read by other rules than those of HTML, or its content is",
        &[
            "listing",
            "math",
            "noembed",
            "noframes",
            "noscript",
            "plaintext",
            "style",
            "svg",
            "template",
            "title",
            "xmp",
        ],
    ),
    (
        "opens and closes, moves, or is drawn by a script",
        &["canvas", "details", "dialog", "marquee", "slot", "summary"],
    ),
];

pub const ATTRIBUTES: Never = &[
    (
        "names an address that is not asked for",
        &[
            "action",
            "archive",
            "cite",
            "classid",
            "codebase",
            "data",
            "formaction",
            "imagesrcset",
            "longdesc",
            "lowsrc",
            "manifest",
            "ping",
            "poster",
            "profile",
            "srcdoc",
            "srcset",
            "xmlns",
        ],
    ),
    (
        "says how an address is loaded, or saves what it gives",
        &[
            "allow",
            "attributionsrc",
            "crossorigin",
            "download",
            "fetchpriority",
            "http-equiv",
            "integrity",
            "loading",
            "nonce",
            "referrerpolicy",
            "sandbox",
            "sizes",
        ],
    ),
    (
        "acts on the page around by the name of one of its elements",
        &[
            "command",
            "commandfor",
            "contextmenu",
            "for",
            "form",
            "headers",
            "interestfor",
            "list",
            "popovertarget",
            "popovertargetaction",
        ],
    ),
    (
        "takes the keyboard, the focus or the mouse",
        &[
            "accesskey",
            "autofocus",
            "contenteditable",
            "draggable",
            "enterkeyhint",
            "inert",
            "inputmode",
            "tabindex",
        ],
    ),
    (
        "makes an element one of a script of the page around",
        &[
            "elementtiming",
            "exportparts",
            "is",
            "part",
            "popover",
            "slot",
        ],
    ),
    (
        "speaks to a screen reader at once, or for an element of the page around",
        &[
            "aria-activedescendant",
            "aria-controls",
            "aria-flowto",
            "aria-live",
            "aria-owns",
        ],
    ),
];

pub const PROPERTIES: Never = &[
    (
        "runs a script in an old browser",
        &["-moz-binding", "behavior", "-ms-behavior"],
    ),
    (
        "takes an element out of its place, or puts it over others",
        &[
            "-webkit-transform",
            "bottom",
            "inset",
            "inset-block",
            "inset-inline-start",
            "left",
            "offset",
            "offset-path",
            "position",
            "position-anchor",
            "right",
            "rotate",
            "scale",
            "top",
            "transform",
            "translate",
            "z-index",
            "zoom",
        ],
    ),
    (
        "adds a text the message does not have",
        &["content", "counter-increment", "quotes"],
    ),
    (
        "changes what a click does, or how the pointer shows",
        &[
            "-webkit-user-modify",
            "cursor",
            "pointer-events",
            "resize",
            "touch-action",
            "user-select",
        ],
    ),
    (
        "moves without the reader, or follows what the reader does",
        &[
            "animation",
            "animation-name",
            "scroll-behavior",
            "scroll-snap-type",
            "scroll-timeline",
            "transition",
            "view-timeline",
        ],
    ),
    (
        "loads a picture by another way, or draws with what is behind",
        &[
            "-webkit-mask-image",
            "backdrop-filter",
            "border-image",
            "border-image-source",
            "clip-path",
            "filter",
            "mask",
            "mask-image",
            "mix-blend-mode",
            "shape-outside",
        ],
    ),
    (
        "names something of the page around, or undoes what holds the message",
        &[
            "all",
            "anchor-name",
            "contain",
            "container",
            "container-name",
            "font-palette",
            "isolation",
            "page",
            "view-transition-name",
            "will-change",
        ],
    ),
];

pub const FUNCTIONS: Never = &[
    ("runs a script", &["expression", "javascript", "paint"]),
    (
        "takes a value from the page around or from the device",
        &["anchor", "attr", "element", "env", "if", "toggle", "var"],
    ),
    (
        "names an address that is not asked for",
        &[
            "-moz-image-rect",
            "-webkit-image-set",
            "cross-fade",
            "image",
            "image-set",
            "src",
            "url-prefix",
        ],
    ),
    (
        "draws without end",
        &["repeating-linear-gradient", "repeating-radial-gradient"],
    ),
];

pub const PSEUDO_CLASSES: Never = &[
    (
        "tells the sender, by the image it asks for, what the reader does",
        &[
            "autofill",
            "checked",
            "focus-visible",
            "focus-within",
            "fullscreen",
            "modal",
            "open",
            "placeholder-shown",
            "popover-open",
            "target",
            "target-within",
            "user-invalid",
        ],
    ),
    (
        "speaks of the page around, or of its fields",
        &[
            "default",
            "defined",
            "disabled",
            "enabled",
            "has-slotted",
            "host",
            "host-context",
            "invalid",
            "read-only",
            "read-write",
            "required",
            "scope",
            "state",
            "valid",
        ],
    ),
    (
        "matches an element once something is taken out of it",
        &["empty", "has"],
    ),
    (
        "names other selectors, each of which would have to stay in the container",
        &["-moz-any", "-webkit-any", "is", "where"],
    ),
];

/// Those of a media query, a type of media among them.
pub const MEDIA: Never = &[
    (
        "tells the sender which device the reader has",
        &[
            "any-hover",
            "any-pointer",
            "aspect-ratio",
            "color",
            "color-gamut",
            "color-index",
            "device-aspect-ratio",
            "device-posture",
            "display-mode",
            "dynamic-range",
            "grid",
            "horizontal-viewport-segments",
            "hover",
            "monochrome",
            "pointer",
            "scan",
            "update",
            "video-color-gamut",
        ],
    ),
    (
        "tells the sender of what the reader sees or hears badly",
        &[
            "forced-colors",
            "inverted-colors",
            "prefers-contrast",
            "prefers-reduced-data",
            "prefers-reduced-transparency",
            "speech",
        ],
    ),
    (
        "tells whether scripts run",
        &["-moz-bool-pref", "scripting"],
    ),
];

/// Why there may be no `name`, when there may not.
fn why_never(never: Never, name: &str) -> Option<&'static str> {
    let mut groups = never.iter();
    groups
        .find(|(_, names)| names.iter().any(|it| name.eq_ignore_ascii_case(it)))
        .map(|&(why, _)| why)
}

/// What each id and name of a message starts with.
const PREFIX: &str = "tabellarius-";

/// The style of the container.
const OUTER: &str = "contain:paint;overflow:auto";

/// The attributes whose value is a text to the browser, whatever it says.
const TEXTS: &[&str] = &["alt", "aria-label", "class", "face", "title"];

/// Refuses a page that could do anything but show itself.
///
/// # Panics
///
/// When something does not hold.
pub fn check(text: &str) {
    let html = Html::read(text);
    let mut marks = Marks::default();
    let clean = html.clean(&mut marks);
    check_page(&clean.html, &marks.given);
    let blocked = html.clean(&mut Same {
        refuses: true,
        ..Same::default()
    });
    check_page(&blocked.html, &[]);

    // One more cleaning changes nothing but the container it adds.
    let mut same = Same::default();
    let kept = html.clean(&mut same);
    check_page(&kept.html, &same.given);
    let again = Html::read(&kept.html).clean(&mut Same::default());
    // A page that is as large as may be is past a limit with one more element.
    if !kept.is_cut && !again.is_cut {
        // What holds the container is no style of a message.
        let page = without_sheet(&kept.html).replacen(OUTER, "overflow:auto;", 1);
        let start = format!("<div class=\"{CONTAINER_CLASS}\" style=\"{OUTER}\"><main>");
        assert_eq!(
            without_sheet(&again.html),
            format!("{start}{page}</main></div>"),
            "a second cleaning of {:?}",
            kept.html
        );
    }

    let page = html.outline(&mut || true).expect("nothing stops it");
    check_places(&page);
    check_start(text.as_bytes(), "utf-8");
    let styled = html.texts();
    assert_eq!(styled, page.texts);
    let mut before = 0;
    for text in &styled.texts {
        assert_eq!(text.before, before);
        assert!(text.characters > 0 && text.characters <= text.text.chars().count());
        before += text.characters;
        let style = &text.style;
        for number in [style.font_size, style.line_height, style.shift] {
            check_shown(number, |it| it.is_finite() && it >= 0.0);
        }
        // Infinite where nothing cuts the text.
        check_shown(style.room, |it| it >= 0.0);
        check_shown(style.opacity, |it| (0.0..=1.0).contains(&it));
        check_shown(style.color, |_| true);
        check_shown(style.background, |_| true);
        check_shown(style.is_displayed, |_| true);
        check_shown(style.is_visible, |_| true);
    }
    assert_eq!(styled.characters, before);
}

/// What is left out of the start of `page`, in this charset, changes nothing of
/// what it shows, or the start says so.
///
/// # Panics
///
/// When it changes something.
pub fn check_start(page: &[u8], charset: &str) {
    let mut mail = format!("Content-Type: text/html; charset={charset}\n\n").into_bytes();
    mail.extend_from_slice(page);
    let message = read(&mail);
    let mut bodies = Bodies::new(&message, &mail);
    let (whole, _) = bodies.start_of_text(0, usize::MAX).expect("a part");
    let start = bodies.start_of_page(0, 2 * page.len() + 1, usize::MAX, &mut || true);
    let start = start.expect("a part").expect("nothing stops it");
    // `<?` at the end gets the `>` of a comment.
    assert!(start.kept <= page.len() + 1);
    let (page, abridged) = (Html::read(&whole), Html::read(&start.text));
    let [page, abridged] =
        [&page, &abridged].map(|it| it.outline(&mut || true).expect("nothing stops it"));
    // A limit on what the parser does may be met in one of them alone.
    if !start.is_cut && !page.texts.is_cut && !abridged.texts.is_cut {
        assert_eq!(abridged, page, "{whole:?} as {:?}", start.text);
    }
}

fn check_places(page: &Outline<'_>) {
    let is_one = |link: Option<usize>| link.is_none_or(|link| link < page.links.len());
    assert!(page.texts.texts.iter().all(|text| is_one(text.link)));
    for link in &page.links {
        if let LinkTarget::Address { kind, url, .. } = &link.target {
            assert_ne!(*kind, UrlKind::Data);
            // What is read of an address is read the same again.
            let LinkTarget::Address {
                url: again,
                is_disguised,
                ..
            } = LinkTarget::of(url)
            else {
                panic!("no address any more: {url}");
            };
            assert_eq!((&again, is_disguised), (url, false));
        }
    }
    for picture in &page.pictures {
        assert!(is_one(picture.link));
        for side in [picture.width, picture.height].into_iter().flatten() {
            assert!(side.is_finite() && side >= 0.0);
        }
        check_shown(picture.style.contrast(), |it| (0.0..=765.0).contains(&it));
        if let PictureSource::Remote(url) = &picture.source {
            assert!(url.starts_with("http://") || url.starts_with("https://"));
        }
    }
}

fn check_shown<T: Copy + PartialEq + std::fmt::Debug>(shown: Shown<T>, is_one: impl Fn(T) -> bool) {
    let values = shown.value.into_iter().chain(shown.otherwise);
    assert!(values.into_iter().all(is_one), "{shown:?}");
    assert!(!shown.is_certain || shown.otherwise.is_none(), "{shown:?}");
    assert!(
        shown.otherwise.is_none() || shown.otherwise != shown.value,
        "{shown:?}"
    );
}

/// The page without the sheet at its start.
fn without_sheet(html: &str) -> &str {
    html.split_once("</style>").map_or(html, |(_, page)| page)
}

fn check_page(html: &str, given: &[String]) {
    let mut pieces = pieces(html).into_iter().peekable();
    if html.starts_with("<style>") {
        assert!(matches!(pieces.next(), Some(Piece::Start(tag)) if tag.attributes.is_empty()));
        match pieces.next() {
            Some(Piece::Text(sheet)) => check_sheet(&sheet, given),
            other => panic!("a sheet, not {other:?}"),
        }
        assert_eq!(pieces.next(), Some(Piece::End("style".to_owned())));
    }
    let outer = [("class", CONTAINER_CLASS), ("style", OUTER)];
    let outer = outer.map(|(name, value)| (name.to_owned(), value.to_owned()));
    match pieces.next() {
        Some(Piece::Start(tag)) => {
            assert_eq!((&*tag.name, &*tag.attributes), ("div", &outer[..]));
        }
        other => panic!("the container, not {other:?}"),
    }
    match pieces.peek() {
        Some(Piece::Start(tag)) => assert_eq!(tag.name, "main"),
        other => panic!("the body, not {other:?}"),
    }
    // All of it is in the second one.
    assert_eq!(pieces.next_back(), Some(Piece::End("div".to_owned())));
    let mut open: Vec<String> = Vec::new();
    let mut is_closed = false;
    for piece in pieces {
        assert!(!is_closed, "after the body: {piece:?}");
        match piece {
            Piece::Start(tag) => {
                check_tag(&tag, given);
                if !matches!(&*tag.name, "area" | "br" | "col" | "hr" | "img" | "wbr") {
                    open.push(tag.name);
                }
                assert!(open.len() < HTML_DEPTH_MAX);
            }
            Piece::End(name) => {
                assert_eq!(open.pop(), Some(name));
                is_closed = open.is_empty();
            }
            Piece::Text(_) => {}
            Piece::Other(what) => panic!("{what} in {html:?}"),
        }
    }
    assert!(is_closed, "the body is open at the end");
}

fn check_tag(tag: &Tag, given: &[String]) {
    assert!(
        tag.name.chars().all(|it| it.is_ascii_alphanumeric()),
        "{tag:?}"
    );
    if let Some(why) = why_never(ELEMENTS, &tag.name) {
        panic!("one that {why}: {tag:?}");
    }
    let value_of = |wanted: &str| {
        let mut attributes = tag.attributes.iter();
        attributes
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value.as_str())
    };
    for (name, value) in &tag.attributes {
        let is_plain = |it: char| it.is_ascii_lowercase() || it == '-';
        assert!(name.chars().all(is_plain), "{tag:?}");
        assert!(
            !name.starts_with("on") && !name.starts_with("data-"),
            "{tag:?}"
        );
        if let Some(why) = why_never(ATTRIBUTES, name) {
            panic!("one that {why}: {name} of {tag:?}");
        }
        if matches!(&**name, "id" | "name") {
            // A script of the page around finds a field and a picture by its
            // name.
            assert!(name == "id" || matches!(&*tag.name, "a" | "map"), "{tag:?}");
            assert!(value.starts_with(PREFIX), "{tag:?}");
        } else if matches!(&**name, "aria-describedby" | "aria-labelledby") {
            let mut names = value.split(' ');
            assert!(names.all(|it| it.starts_with(PREFIX)), "{tag:?}");
        } else if name == "usemap" {
            let place = value.strip_prefix('#');
            assert!(place.is_some_and(|it| it.starts_with(PREFIX)), "{tag:?}");
        } else if name == "role" {
            let speaks = ["alert", "application", "button", "dialog", "link", "status"];
            assert!(!speaks.contains(&&**value), "{tag:?}");
        } else if name == "style" {
            check_declarations(value, given);
        } else if name == "rel" {
            assert_eq!(value, "noopener noreferrer");
        } else if name == "target" {
            assert_eq!(value, "_blank");
        } else if !TEXTS.contains(&&**name) {
            // Any other value is an address that was given, or too plain to
            // be one.
            let is_plain = !matches!(&**name, "href" | "src" | "background")
                && !value.contains([':', '/', '\\', '&', '<']);
            let place = value.strip_prefix('#');
            let is_place = place
                .and_then(|it| it.strip_prefix(PREFIX))
                .is_some_and(|it| {
                    let mut places = given.iter().filter_map(|it| it.strip_prefix('#'));
                    places.any(|given| given == it || Some(given) == place)
                });
            let is_given = given.contains(value) && place.is_none();
            assert!(is_plain || is_given || is_place, "{name} of {tag:?}");
        }
    }
    if let Some(address) = value_of("href") {
        assert!(value_of("rel").is_some(), "{tag:?}");
        // A place of the message is not looked for in another window.
        let leaves = !address.starts_with('#');
        assert_eq!(value_of("target").is_some(), leaves, "{tag:?}");
    }
}

/// Reads a style: each string in it, then the rest with every string and
/// address as `""`.
fn outside_strings(style: &str, given: &[String]) -> String {
    let mut outside = String::new();
    let mut characters = style.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '"' {
            assert!(character != '\'' && character != '<', "{style:?}");
            if character == '\\' {
                // No letter is written as an escape: a name reads as it is. But for
                // the `e` of a unit, which with a digit after it would be read as
                // the exponent of the number before.
                let digits: String = characters
                    .clone()
                    .take_while(char::is_ascii_hexdigit)
                    .take(6)
                    .collect();
                let code = u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32);
                let next = code.or_else(|| characters.peek().copied());
                // What is escaped is no sign of the syntax.
                let length = digits.len().max(1);
                characters.nth(length - 1);
                if !digits.is_empty() {
                    characters.next_if_eq(&' ');
                }
                let is_of_a_unit = matches!(next, Some('e' | 'E'))
                    && outside.ends_with(|it: char| it.is_ascii_digit())
                    && characters
                        .peek()
                        .is_some_and(|it| it.is_ascii_digit() || *it == '-');
                assert!(
                    is_of_a_unit || next.is_some_and(|it| !it.is_ascii_alphabetic()),
                    "{style:?}"
                );
                outside.push('_');
            } else {
                outside.push(character);
            }
            continue;
        }
        let mut string = String::new();
        loop {
            match characters.next().expect("a string is closed") {
                '"' => break,
                '\\' => {
                    let mut digits = String::new();
                    while let Some(digit) = characters.next_if(char::is_ascii_hexdigit) {
                        digits.push(digit);
                    }
                    if digits.is_empty() {
                        string.extend(characters.next());
                    } else {
                        characters.next_if_eq(&' ');
                        let code = u32::from_str_radix(&digits, 16).expect("digits");
                        string.push(char::from_u32(code).expect("a character"));
                    }
                }
                other => {
                    assert!(!matches!(other, '\n' | '\r' | '\x0c' | '<'), "{style:?}");
                    string.push(other);
                }
            }
        }
        if outside.ends_with("url(") {
            assert!(given.contains(&string), "{string:?} in {style:?}");
            assert_eq!(characters.peek(), Some(&')'), "{style:?}");
        }
        outside.push_str("\"\"");
    }
    assert!(
        !outside.contains("/*") && !outside.contains("*/"),
        "{style:?}"
    );
    for (at, _) in outside.match_indices('(') {
        let start = outside[..at]
            .rfind(|it: char| !it.is_alphanumeric() && it != '-' && it != '_')
            .map_or(0, |before| before + 1);
        let name = &outside[start..at];
        if let Some(why) = why_never(FUNCTIONS, name) {
            panic!("one that {why}: {name} in {style:?}");
        }
        assert!(
            !name.eq_ignore_ascii_case("url") || outside[at..].starts_with("(\"\")"),
            "{style:?}"
        );
    }
    let count = |bracket: char| outside.matches(bracket).count();
    assert_eq!(count('('), count(')'), "{style:?}");
    outside
}

fn check_plain_declarations(outside: &str) {
    assert!(!outside.contains(['{', '}', '@', '[', ']']), "{outside:?}");
    let rest = outside.strip_suffix(';').expect("the last one is closed");
    for declaration in rest.split(';') {
        let (name, value) = declaration.split_once(':').expect("a name and a value");
        assert!(
            name.chars().all(|it| it.is_ascii_lowercase() || it == '-') && !name.starts_with("--"),
            "{name}"
        );
        if let Some(why) = why_never(PROPERTIES, name) {
            panic!("one that {why}: {name}");
        }
        // Elsewhere it is no picture: a font, a cursor, a page of filters.
        let has_image = name.starts_with("background") || name.starts_with("list-style");
        assert!(has_image || !value.contains("url("), "{declaration:?}");
        check_operators(value);
    }
}

/// A bracket without a name, and a sum, are only read in a function. A browser
/// drops the declaration otherwise, and what is read as dropped would show.
fn check_operators(value: &str) {
    let mut depth = 0;
    let mut before = ' ';
    for character in value.chars() {
        let is_named = before.is_alphanumeric() || "-_".contains(before);
        match character {
            '(' => {
                assert!(depth > 0 || is_named, "{value:?}");
                depth += 1;
            }
            ')' => depth -= 1,
            '*' => assert!(depth > 0, "{value:?}"),
            _ => {}
        }
        before = character;
    }
}

/// The parts of a list at its commas, but for those in brackets.
fn parts(list: &str) -> Vec<&str> {
    let mut depth = 0;
    list.split(|character: char| {
        match character {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        character == ',' && depth == 0
    })
    .collect()
}

fn check_media(media: &str) {
    let is_of_a_word = |it: char| it.is_ascii_alphanumeric() || it == '-';
    for word in media.split(|it: char| !is_of_a_word(it)) {
        let plain = word.replacen("min-", "", 1).replacen("max-", "", 1);
        if let Some(why) = why_never(MEDIA, &plain) {
            panic!("one that {why}: {media:?}");
        }
    }
}

fn check_selector(selector: &str) {
    let left = selector.strip_prefix(&format!(".{CONTAINER_CLASS} "));
    let left = left.unwrap_or_else(|| panic!("{selector:?}"));
    // Neither a sibling of the container, nor the container itself.
    assert!(!left.trim_start().starts_with(['+', '~']), "{selector:?}");
    // What is a child of it is the body.
    if let Some(child) = left.strip_prefix("> ") {
        let is_body = ["main", "*", ":first-child"].iter().any(|it| {
            let rest = child.strip_prefix(it);
            rest.is_some_and(|rest| !rest.starts_with(|it: char| it.is_alphanumeric() || it == '-'))
        });
        assert!(is_body, "{selector:?}");
    }
    assert!(!selector.contains("::"), "{selector:?}");
    for (at, _) in left.match_indices(':') {
        let name = &left[at + 1..];
        let end = name.find(|it: char| !it.is_ascii_alphanumeric() && it != '-');
        let (name, rest) = name.split_at(end.unwrap_or(name.len()));
        if let Some(why) = why_never(PSEUDO_CLASSES, name) {
            panic!("one that {why}: {selector:?}");
        }
        let takes_more = name == "not" || name.starts_with("nth-");
        assert_eq!(rest.starts_with('('), takes_more, "{selector:?}");
    }
    // Every id is one of a message.
    for (at, _) in left.match_indices('#') {
        assert!(left[at + 1..].starts_with(PREFIX), "{selector:?}");
    }
}

fn check_declarations(style: &str, given: &[String]) {
    check_plain_declarations(&outside_strings(style, given));
}

fn check_sheet(sheet: &str, given: &[String]) {
    let outside = outside_strings(sheet, given);
    let mut rest = outside.as_str();
    let mut is_in_media = false;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('}') {
            assert!(is_in_media, "{sheet:?}");
            is_in_media = false;
            rest = after;
            continue;
        }
        let (prelude, after) = rest.split_once('{').expect("a rule has a block");
        if let Some(media) = prelude.strip_prefix("@media ") {
            assert!(
                !is_in_media && !media.contains(['@', ';', '}', '"']),
                "{sheet:?}"
            );
            check_media(media);
            is_in_media = true;
            rest = after;
            continue;
        }
        assert!(!prelude.contains(['@', ';', '}']), "{prelude:?}");
        for selector in parts(prelude) {
            check_selector(selector);
        }
        let (block, after) = after.split_once('}').expect("a block is closed");
        check_plain_declarations(block);
        rest = after;
    }
    assert!(!is_in_media, "{sheet:?}");
}

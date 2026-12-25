//! What is kept of a page: the elements, and the attributes of each.

use std::borrow::Cow;

use super::urls::UrlUse;
use crate::css::selectors::prefixed;

/// The element that stands for the body of the message. One that no rule of
/// the page around speaks of, and that seldom is in a message: the selectors
/// have to tell them apart.
pub(crate) const INNER: &str = "main";

/// The start of each id and name of a message in the page it is put in, so
/// that none is one of that page.
pub(crate) const PLACE_PREFIX: &str = "tabellarius-";

/// What becomes of an element of HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fate {
    Kept,
    /// Its content takes its place.
    Unwrapped,
    /// Its content goes with it.
    Removed,
}

/// The elements that are kept, each with the attributes it may have beside
/// those of [`EVERYWHERE`] and of [`ADDRESSES`]. None has a content that a
/// browser reads as raw text: with one, what is written could be read
/// otherwise than it was checked.
const KEPT: &[(&str, &[&str])] = &[
    ("a", &["name"]),
    ("abbr", &[]),
    ("address", &[]),
    ("area", &["alt", "coords", "shape"]),
    ("article", &[]),
    ("aside", &[]),
    ("b", &[]),
    ("bdi", &[]),
    ("bdo", &[]),
    ("big", &[]),
    ("blockquote", &[]),
    ("br", &["clear"]),
    ("caption", &["align", "valign"]),
    ("center", &[]),
    ("cite", &[]),
    ("code", &[]),
    ("col", &["align", "span", "valign", "width"]),
    ("colgroup", &["align", "span", "valign", "width"]),
    ("dd", &[]),
    ("del", &[]),
    ("dfn", &[]),
    ("div", &["align"]),
    ("dl", &[]),
    ("dt", &[]),
    ("em", &[]),
    ("figcaption", &[]),
    ("figure", &[]),
    ("font", &["color", "face", "size"]),
    ("footer", &[]),
    ("h1", &["align"]),
    ("h2", &["align"]),
    ("h3", &["align"]),
    ("h4", &["align"]),
    ("h5", &["align"]),
    ("h6", &["align"]),
    ("header", &[]),
    ("hr", &["align", "color", "noshade", "size", "width"]),
    ("i", &[]),
    (
        "img",
        &[
            "align", "alt", "border", "height", "hspace", "usemap", "vspace", "width",
        ],
    ),
    ("ins", &[]),
    ("kbd", &[]),
    ("li", &["type", "value"]),
    ("main", &[]),
    ("map", &["name"]),
    ("mark", &[]),
    ("nav", &[]),
    ("ol", &["start", "type"]),
    ("p", &["align"]),
    ("pre", &[]),
    ("q", &[]),
    ("s", &[]),
    ("samp", &[]),
    ("section", &[]),
    ("small", &[]),
    ("span", &[]),
    ("strike", &[]),
    ("strong", &[]),
    ("sub", &[]),
    ("sup", &[]),
    (
        "table",
        &[
            "align",
            "bgcolor",
            "border",
            "bordercolor",
            "cellpadding",
            "cellspacing",
            "frame",
            "height",
            "rules",
            "width",
        ],
    ),
    ("tbody", &["align", "bgcolor", "valign"]),
    (
        "td",
        &[
            "align", "bgcolor", "colspan", "height", "nowrap", "rowspan", "valign", "width",
        ],
    ),
    ("tfoot", &["align", "bgcolor", "valign"]),
    (
        "th",
        &[
            "align", "bgcolor", "colspan", "height", "nowrap", "rowspan", "valign", "width",
        ],
    ),
    ("thead", &["align", "bgcolor", "valign"]),
    ("time", &[]),
    ("tr", &["align", "bgcolor", "height", "valign"]),
    ("tt", &[]),
    ("u", &[]),
    ("ul", &["type"]),
    ("var", &[]),
    ("wbr", &[]),
];

/// The elements that go with their content, which a browser does not show, or
/// not as a text. Any other that is not kept is unwrapped: one that never has
/// a content goes away so.
const REMOVED: &[&str] = &[
    "applet",
    "canvas",
    "datalist",
    "dialog",
    "fencedframe",
    "iframe",
    "meter",
    "noembed",
    "noframes",
    "object",
    "optgroup",
    "option",
    "portal",
    "progress",
    "script",
    "select",
    "selectedcontent",
    "style",
    "template",
    "textarea",
    "title",
];

/// The attributes any element may have. `style` is read as CSS.
const EVERYWHERE: &[&str] = &[
    "aria-describedby",
    "aria-hidden",
    "aria-label",
    "aria-labelledby",
    "aria-level",
    "class",
    "dir",
    "id",
    "lang",
    "role",
    "style",
    "title",
];

/// The attributes whose value is a text of the message. That of any other is a
/// word, a number or a colour.
const TEXTS: &[&str] = &["alt", "aria-label", "class", "face", "title"];

/// The roles an element may take: those of a text and of its layout. The
/// others say to a screen reader that something can be used, or that it has
/// to be read at once.
const ROLES: &[&str] = &[
    "article",
    "cell",
    "columnheader",
    "contentinfo",
    "definition",
    "figure",
    "heading",
    "img",
    "list",
    "listitem",
    "none",
    "note",
    "paragraph",
    "presentation",
    "row",
    "rowgroup",
    "rowheader",
    "separator",
    "table",
    "term",
];

/// The attributes that hold an address. They are written nowhere but through
/// the caller of the cleaning, so none is in another list here.
const ADDRESSES: &[(&str, &str, UrlUse)] = &[
    ("a", "href", UrlUse::Link),
    ("area", "href", UrlUse::Link),
    ("body", "background", UrlUse::Image),
    ("img", "src", UrlUse::Image),
    ("table", "background", UrlUse::Image),
    ("tbody", "background", UrlUse::Image),
    ("td", "background", UrlUse::Image),
    ("tfoot", "background", UrlUse::Image),
    ("th", "background", UrlUse::Image),
    ("thead", "background", UrlUse::Image),
    ("tr", "background", UrlUse::Image),
];

/// The attributes that are read and never kept as the message has them: they
/// say what an image had, what a sheet is, how the page shows, what a program
/// reads of it, where a form and a link of an SVG lead. The last two are those
/// this crate writes itself, which it reads again.
const READ_ONLY: &[&str] = &[
    "action",
    "formaction",
    "hidden",
    "itemscope",
    "link",
    "media",
    "open",
    "popover",
    "srcset",
    "text",
    "type",
    "xlink:href",
    "rel",
    "target",
];

/// The classes and the ids of the elements in which mail programs put the message
/// that is answered or forwarded, beside `<blockquote>`.
const QUOTES: &[&str] = &[
    "gmail_quote",
    "moz-forward-container",
    "protonmail_quote",
    "yahoo_quoted",
    "zmail_extra",
];

/// Whether the element holds a message that is quoted, by its name, its `class`
/// and its `id`.
pub(super) fn is_a_quote(name: &str, class: Option<&str>, id: Option<&str>) -> bool {
    let mut words = class
        .into_iter()
        .chain(id)
        .flat_map(str::split_ascii_whitespace);
    name == "blockquote" || words.any(|word| QUOTES.iter().any(|known| word.starts_with(known)))
}

/// The elements that are in the line of a text, for a browser. One it does not
/// know is too.
const IN_A_LINE: &[&str] = &[
    "a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "label", "mark", "nobr", "q", "s", "samp", "small", "span", "strike", "strong", "sub",
    "sup", "time", "tt", "u", "var",
];

pub(super) fn is_in_a_line(name: &str) -> bool {
    IN_A_LINE.binary_search(&name).is_ok() || name.contains(['-', ':'])
}

/// Whether what follows the start or the end of the element is in another line
/// than what comes before.
pub(super) fn breaks_the_line(name: &str) -> bool {
    !is_in_a_line(name) && !matches!(name, "area" | "img" | "map" | "wbr")
}

pub(super) fn is_of_a_table(name: &str) -> bool {
    matches!(
        name,
        "caption" | "col" | "colgroup" | "table" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr"
    )
}

pub(super) fn fate(name: &str) -> Fate {
    if attributes_of(name).is_some() {
        Fate::Kept
    } else if REMOVED.binary_search(&name).is_ok() {
        Fate::Removed
    } else {
        Fate::Unwrapped
    }
}

fn attributes_of(element: &str) -> Option<&'static [&'static str]> {
    KEPT.binary_search_by_key(&element, |(name, _)| name)
        .ok()
        .map(|place| KEPT[place].1)
}

/// What the page has for the attribute `name` of `element`, `None` when it is
/// not kept. The addresses and the styles are for others to read.
pub(super) fn kept<'v>(element: &str, name: &str, value: &'v str) -> Option<Cow<'v, str>> {
    let is_listed =
        EVERYWHERE.contains(&name) || attributes_of(element).is_some_and(|own| own.contains(&name));
    if !is_listed {
        return None;
    }
    let is_plain =
        |character: char| character.is_ascii_alphanumeric() || " #%()*+,-.;".contains(character);
    match name {
        "id" | "name" => (!value.is_empty()).then(|| prefixed(value)),
        "usemap" => {
            let place = value.strip_prefix('#').filter(|place| !place.is_empty())?;
            Some(Cow::Owned(format!("#{}", prefixed(place))))
        }
        "aria-describedby" | "aria-labelledby" => {
            let places: Vec<_> = value.split_ascii_whitespace().map(prefixed).collect();
            (!places.is_empty()).then(|| Cow::Owned(places.join(" ")))
        }
        "role" => {
            let mut roles = value.split_ascii_whitespace();
            let are_known = roles.all(|role| ROLES.iter().any(|it| role.eq_ignore_ascii_case(it)));
            are_known.then_some(Cow::Borrowed(value))
        }
        _ if TEXTS.contains(&name) => Some(Cow::Borrowed(value)),
        _ => value.chars().all(is_plain).then_some(Cow::Borrowed(value)),
    }
}

/// What the address in the attribute `name` of `element` is for.
pub(super) fn address(element: &str, name: &str) -> Option<UrlUse> {
    ADDRESSES
        .iter()
        .find(|(holder, attribute, _)| (*holder, *attribute) == (element, name))
        .map(|&(_, _, usage)| usage)
}

/// Whether the attribute `name` of `element` holds an address.
pub(super) fn is_address(element: &str, name: &str) -> bool {
    address(element, name).is_some()
}

/// Whether the attribute `name` is looked at on any element. The others are
/// dropped as they are read.
pub(super) fn is_read(name: &str) -> bool {
    // The body has the attributes of a table too, and is no element that is
    // kept.
    EVERYWHERE.contains(&name)
        || READ_ONLY.contains(&name)
        || ADDRESSES.iter().any(|(_, attribute, _)| *attribute == name)
        || KEPT.iter().any(|(_, own)| own.contains(&name))
}

/// Whether nothing is ever in the element, which then has no end tag.
pub(super) fn is_void(name: &str) -> bool {
    matches!(name, "area" | "br" | "col" | "hr" | "img" | "wbr")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::tree::Tree;

    #[test]
    fn the_lists_are_in_order_and_share_nothing() {
        assert!(KEPT.is_sorted_by_key(|(name, _)| name));
        assert!(REMOVED.is_sorted() && IN_A_LINE.is_sorted());
        for (element, own) in KEPT {
            assert!(!REMOVED.contains(element), "{element}");
            for name in own.iter().chain(EVERYWHERE) {
                assert_eq!(address(element, name), None, "{element} {name}");
                assert!(!name.starts_with("on"), "{element} {name}");
            }
        }
    }

    #[test]
    fn an_element_that_is_kept_holds_what_is_in_it_as_markup() {
        for (name, _) in KEPT {
            let read = Tree::read(&format!("a<{name}><i>b</i>"));
            let has_element = read.elements().any(|id| read.name(id) == Some("i"));
            assert!(has_element, "{name}");
        }
    }

    /// The writer leaves out the end tag of the elements the parser holds for
    /// void, and of no other.
    #[test]
    fn an_element_is_void_as_the_parser_has_it() {
        for (name, _) in KEPT {
            // Some elements are read in a table alone.
            let read = Tree::read(&format!("<table><{name}>a"));
            let read_alone = Tree::read(&format!("<{name}>a"));
            let holds = [read, read_alone].iter().any(|tree| {
                tree.elements()
                    .any(|id| tree.name(id) == Some(name) && tree.children(id).next().is_some())
            });
            let holds_no_text = matches!(
                *name,
                "colgroup" | "table" | "tbody" | "tfoot" | "thead" | "tr"
            );
            assert_eq!(is_void(name), !holds && !holds_no_text, "{name}");
        }
    }
}

//! A tree without what could run, track or leave its place.

use std::fmt::Write;
use std::sync::Arc;

use html5ever::{LocalName, local_name};
use tabellarius_types::limits::{
    CSS_WRITTEN_MAX_BYTES, HTML_ADDRESSES_MAX, HTML_ADDRESSES_MAX_BYTES, HTML_DEPTH_MAX,
    HTML_PASSES_MAX, HTML_PASSES_MAX_BYTES,
};

use super::elements::{self, Fate, INNER, address, fate, kept};
use super::style::root_size;
use super::tree::{Attributes, Data, Id, Step, Tree};
use super::urls::{self, MessageUrl, RewriteUrl, UrlKind, UrlUse};
use super::write;
use crate::css::colors::{self, Color};
use crate::css::selectors::prefixed;
use crate::css::sheet::{Declaration, Sheets, declarations};
use crate::css::{values, written};
use crate::steps::Steps;

/// The class of the element a cleaned page is in.
pub const CONTAINER_CLASS: &str = "tabellarius-message";

/// The style of that element. What is in it is painted there alone, whatever
/// its margins, its shadows and its size, and what is too large for it can be
/// scrolled to.
const CONTAINER_STYLE: &str = "contain:paint;overflow:auto";

/// The elements around the content: those of the page it is put in, the
/// container and the one that stands for the body.
const AROUND: usize = 4;

/// A page that is safe to show.
#[derive(Clone, PartialEq, Eq)]
pub struct CleanHtml {
    /// The page: a `<style>` when there is something for it, then one `<div>`
    /// of the class [`CONTAINER_CLASS`], with one `<main>` in it.
    pub html: String,
    /// Whether a limit left some of the page out.
    pub is_cut: bool,
    /// The images the page asks for and does not have here.
    pub images_left_out: ImagesLeftOut,
}

impl std::fmt::Debug for CleanHtml {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Nothing of what the message says.
        f.debug_struct("CleanHtml")
            .field("is_cut", &self.is_cut)
            .field("images_left_out", &self.images_left_out)
            .finish_non_exhaustive()
    }
}

/// How many images a page lost, by why. Those of the styles count too, each
/// time a rule names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImagesLeftOut {
    /// On another host, and blocked by the caller.
    pub remote: usize,
    /// Parts of the message, blocked by the caller.
    pub parts: usize,
    /// Written in the page, and blocked by the caller.
    pub data: usize,
    /// `<img>` elements without an address that is read here: one that is only
    /// in `srcset`, a relative one, or one of a scheme that is not allowed.
    /// The caller was not asked.
    pub unread: usize,
}

/// Asks the caller for the addresses, and counts.
struct Addresses<'r> {
    rewriter: &'r mut dyn RewriteUrl,
    left_out: ImagesLeftOut,
    /// How many addresses the caller may still be asked for, and the bytes its
    /// answers may still have.
    count: usize,
    room: usize,
    /// The size of the text of the page: see [`values::write`].
    root: Option<f32>,
    /// Whether a limit left an address or a style out.
    is_cut: bool,
    /// Whether to go on: once not, nothing more is written, and the page is given up.
    steps: Steps<'r>,
}

enum Answer {
    Given(String),
    Blocked,
    Unread,
}

impl Addresses<'_> {
    /// The only way for an address from the message into the page.
    fn ask(&mut self, text: &str, usage: UrlUse) -> Answer {
        let Some((kind, url)) = urls::read(text, usage) else {
            return Answer::Unread;
        };
        let url = MessageUrl {
            usage,
            kind,
            url: &url,
        };
        let Some(count) = self.count.checked_sub(1) else {
            self.is_cut = true;
            return Answer::Unread;
        };
        self.count = count;
        if let Some(mut answer) = self.rewriter.rewrite(&url) {
            if let Some(place) = answer.strip_prefix('#') {
                answer = format!("#{}", prefixed(place));
            }
            let Some(room) = self.room.checked_sub(answer.len()) else {
                self.is_cut = true;
                return Answer::Unread;
            };
            self.room = room;
            return Answer::Given(answer);
        }
        if usage != UrlUse::Link {
            match kind {
                UrlKind::Remote => self.left_out.remote += 1,
                UrlKind::Part => self.left_out.parts += 1,
                UrlKind::Data => self.left_out.data += 1,
                UrlKind::Place | UrlKind::Mail | UrlKind::Phone => {}
            }
        }
        Answer::Blocked
    }

    fn given(&mut self, text: &str, usage: UrlUse) -> Option<String> {
        match self.ask(text, usage) {
            Answer::Given(url) => Some(url),
            Answer::Blocked | Answer::Unread => None,
        }
    }

    /// Writes `declaration`, one for the root of the page or for another
    /// element.
    fn write(&mut self, declaration: &Declaration<'_>, is_of_root: bool, out: &mut String) {
        if !self.steps.goes_on() {
            return;
        }
        // There, the size of the text is no share of itself.
        let is_size = matches!(declaration.name, "font" | "font-size");
        let root = self.root.filter(|_| !(is_of_root && is_size));
        let mut ask = |url: &str| self.given(url, UrlUse::StyleImage);
        values::write(declaration, root, &mut ask, out);
    }

    /// The style an attribute of this value becomes.
    fn style(&mut self, text: &str, is_of_root: bool) -> String {
        let mut out = String::new();
        let mut declarations = declarations(text);
        for declaration in declarations.by_ref() {
            self.write(&declaration, is_of_root, &mut out);
        }
        self.is_cut |= declarations.is_cut();
        out
    }

    /// The attributes an element that is kept has in the page.
    fn attributes(&mut self, tree: &Tree, id: Id, element: &str) -> Attributes {
        let mut attributes = Attributes::new();
        for (name, value) in tree.attributes(id) {
            if !self.steps.goes_on() {
                break;
            }
            if let Some(usage) = address(element, name) {
                if element == "img" {
                    // Below, with what else may be there.
                    continue;
                }
                let Some(url) = self.given(value, usage) else {
                    continue;
                };
                let leaves_the_page = !url.starts_with('#');
                attributes.push((name.clone(), url));
                if usage == UrlUse::Link {
                    let mut add = |name, value: &str| attributes.push((name, value.to_owned()));
                    add(local_name!("rel"), "noopener noreferrer");
                    if leaves_the_page {
                        add(local_name!("target"), "_blank");
                    }
                }
            } else if &**name == "style" {
                let style = self.style(value, false);
                if !style.is_empty() {
                    attributes.push((name.clone(), style));
                }
            } else if let Some(value) = kept(element, name, value) {
                attributes.push((name.clone(), value.into_owned()));
            }
        }
        if element == "img" {
            let source = tree.attribute(id, "src").unwrap_or_default();
            match self.ask(source, UrlUse::Image) {
                Answer::Given(url) => attributes.push((local_name!("src"), url)),
                Answer::Blocked => {}
                Answer::Unread => {
                    let others = tree.attribute(id, "srcset").unwrap_or_default();
                    let has_any = |text: &str| !text.trim().is_empty();
                    self.left_out.unread += usize::from(has_any(source) || has_any(others));
                }
            }
        }
        // As the parser gives them, so that one more cleaning changes nothing.
        attributes.sort();
        attributes
    }
}

/// What becomes of an element in a copy.
enum Copied {
    With(Arc<Attributes>),
    Unwrapped,
    Removed,
}

/// Puts what is in `from` under `to` of `copy`, as `becomes` says for each
/// element.
fn copy_into(
    copy: &mut Tree,
    to: Id,
    tree: &Tree,
    from: Id,
    mut becomes: impl FnMut(Id, &str) -> Copied,
) {
    // The elements that are open, here and there.
    let mut open: Vec<(Id, Id)> = Vec::new();
    let mut walk = tree.walk(from);
    while let Some(step) = walk.next() {
        let parent = open.last().map_or(to, |&(_, copied)| copied);
        match step {
            Step::Enter(id) => match tree.data(id) {
                Data::Text(text) => copy.append_text(parent, text),
                Data::Element {
                    name,
                    is_html: true,
                    ..
                } => match becomes(id, name) {
                    Copied::With(_) if open.len() + AROUND >= HTML_DEPTH_MAX => {
                        copy.is_cut = true;
                    }
                    Copied::With(attributes) => {
                        let copied = copy.add(Data::Element {
                            name: name.clone(),
                            is_html: true,
                            attributes,
                        });
                        copy.append(parent, copied);
                        open.push((id, copied));
                    }
                    Copied::Unwrapped => {}
                    Copied::Removed => walk.pass(id),
                },
                Data::Element { .. } | Data::Page => walk.pass(id),
            },
            Step::Leave(id) => {
                if open.last().is_some_and(|&(entered, _)| entered == id) {
                    open.pop();
                }
            }
        }
    }
}

/// The element that stands for the page itself.
fn of_the_page(tree: &Tree, name: &str) -> Option<Id> {
    tree.elements().find(|&id| tree.name(id) == Some(name))
}

/// The attributes of the element that stands for the page: those of `html` and
/// of the body that say how it is written. The colours are in the sheet: see
/// [`sheet_of`].
fn inner(tree: &Tree, page: [Option<Id>; 2], addresses: &mut Addresses<'_>) -> Attributes {
    let mut attributes = Attributes::new();
    let of_both = page.into_iter().flatten().flat_map(|id| {
        let is_of_root = tree.name(id) == Some("html");
        let attributes = tree.attributes(id).iter();
        attributes.map(move |(name, value)| (name, value, is_of_root))
    });
    for (name, value, is_of_root) in of_both {
        let value = match &**name {
            // Those of both, one after the other.
            "class" => value.trim().to_owned(),
            "style" => addresses.style(value, is_of_root),
            "dir" | "id" | "lang" => match kept("body", name, value) {
                Some(value) => value.into_owned(),
                None => continue,
            },
            _ => continue,
        };
        match attributes.iter_mut().find(|(known, _)| known == name) {
            Some((_, known)) if &**name == "class" => {
                known.push(' ');
                known.push_str(&value);
            }
            Some((_, known)) if &**name == "style" => known.push_str(&value),
            // Those of the body are the nearest to the text.
            Some((_, known)) => *known = value,
            None => attributes.push((name.clone(), value)),
        }
    }
    attributes.retain(|(_, value)| !value.is_empty());
    attributes.sort();
    attributes
}

/// The sheet of the page. What the attributes of the body say comes first, and
/// is no stronger than a rule for any element.
fn sheet_of(
    tree: &Tree,
    body: Option<Id>,
    sheets: &Sheets<'_>,
    addresses: &mut Addresses<'_>,
) -> String {
    let mut out = String::new();
    let of_body = |name: &str| body.and_then(|body| tree.attribute(body, name));
    let color = |name: &str| of_body(name).and_then(colors::legacy);
    // Writing to a string does not fail.
    let mut colored = |of: &str,
                       property: &str,
                       Color {
                           red, green, blue, ..
                       }: Color| {
        let _ = write!(
            out,
            ".{CONTAINER_CLASS}{of}{{{property}:#{red:02x}{green:02x}{blue:02x};}}"
        );
    };
    if let Some(background) = color("bgcolor") {
        colored(" > *", "background-color", background);
    }
    if let Some(text) = color("text") {
        colored(" > *", "color", text);
    }
    if let Some(link) = color("link") {
        colored(" a", "color", link);
    }
    let image = of_body("background")
        .zip(address("body", "background"))
        .and_then(|(image, usage)| addresses.given(image, usage));
    if let Some(image) = image {
        let _ = write!(out, ".{CONTAINER_CLASS} > *{{background-image:");
        written::url(&image, &mut out);
        out.push_str(";}");
    }
    let mut around: Arc<str> = "".into();
    for rule in &sheets.rules {
        let Some(condition) = &sheets.conditions[rule.condition].written else {
            continue;
        };
        for is_of_root in [true, false] {
            if out.len() > CSS_WRITTEN_MAX_BYTES {
                addresses.is_cut = true;
                break;
            }
            if !addresses.steps.goes_on() {
                return String::new();
            }
            let selectors: Vec<String> = rule
                .selectors
                .iter()
                .filter(|selector| selector.is_for_the_root() == is_of_root)
                .filter_map(|selector| selector.within(CONTAINER_CLASS))
                .take_while(|_| addresses.steps.goes_on())
                .collect();
            if selectors.is_empty() {
                continue;
            }
            let mut declarations = String::new();
            for declaration in &rule.declarations {
                addresses.write(declaration, is_of_root, &mut declarations);
            }
            if declarations.is_empty() {
                continue;
            }
            if !Arc::ptr_eq(&around, condition) && around != *condition {
                if !around.is_empty() {
                    out.push('}');
                }
                if !condition.is_empty() {
                    let _ = write!(out, "@media {condition}{{");
                }
                around = Arc::clone(condition);
            }
            let _ = write!(out, "{}{{{declarations}}}", selectors.join(","));
        }
    }
    if !around.is_empty() {
        out.push('}');
    }
    out
}

/// The text of the page alone, in its container.
fn text_alone(page: &Tree) -> String {
    let mut out = format!("<div class=\"{CONTAINER_CLASS}\" style=\"{CONTAINER_STYLE}\"><{INNER}>");
    for step in page.walk(Tree::top()) {
        if let Step::Enter(id) = step
            && let Some(text) = page.text(id)
        {
            write::escaped(text, &mut out);
            out.push(' ');
        }
    }
    let _ = write!(out, "</{INNER}></div>");
    out
}

/// An empty page, and the element of it that stands for the body.
fn framed(attributes: Attributes) -> (Tree, Id) {
    let mut page = Tree::new();
    let mut add = |parent, name: &str, attributes| {
        let id = page.add(Data::Element {
            name: LocalName::from(name),
            is_html: true,
            attributes: Arc::new(attributes),
        });
        page.append(parent, id);
        id
    };
    let outer = vec![
        (local_name!("class"), CONTAINER_CLASS.to_owned()),
        (local_name!("style"), CONTAINER_STYLE.to_owned()),
    ];
    let container = add(Tree::top(), "div", outer);
    let inner = add(container, INNER, attributes);
    (page, inner)
}

/// Whether all of `page` is in the element that stands for the body.
fn is_framed(page: &Tree) -> bool {
    let only = |of: Id, wanted: &str| {
        let mut children = page.children(of);
        let first = children.next().filter(|&id| page.name(id) == Some(wanted));
        first.filter(|_| children.next().is_none())
    };
    only(Tree::top(), "div")
        .filter(|&outer| page.attribute(outer, "style") == Some(CONTAINER_STYLE))
        .and_then(|outer| only(outer, INNER))
        .is_some()
}

/// `page` written so that a browser makes the same tree of it, or its text
/// alone when no way was found. The second value is whether it has all of it.
///
/// A tree may be one that no text gives: the parser moves a paragraph out of
/// another, or an element out of a table. What it makes of the text is then
/// taken as the page. It has no element and no attribute that the text does
/// not have, so nothing is asked again of the caller.
fn stable(mut page: Tree, steps: &mut Steps<'_>) -> (String, bool) {
    let mut bytes = 0;
    let mut is_whole = true;
    for _ in 0..HTML_PASSES_MAX {
        if !steps.goes_on() {
            break;
        }
        let mut written = String::new();
        write::inside(&page, Tree::top(), &mut written);
        if !steps.goes_on() {
            break;
        }
        let Some(read) = Tree::read_again_while(&written, &mut || steps.goes_on()) else {
            break;
        };
        let Some(body) = of_the_page(&read, "body") else {
            break;
        };
        if !steps.goes_on() {
            break;
        }
        if page.is_same(Tree::top(), &read, body) {
            return (written, is_whole);
        }
        bytes += written.len();
        if read.is_cut || bytes > HTML_PASSES_MAX_BYTES {
            break;
        }
        let mut copy = Tree::new();
        copy_into(&mut copy, Tree::top(), &read, body, |id, name| {
            steps.take(1);
            match (fate(name), read.data(id)) {
                (Fate::Kept, Data::Element { attributes, .. }) => {
                    Copied::With(Arc::clone(attributes))
                }
                _ => Copied::Unwrapped,
            }
        });
        // The parser may put more elements in each other than there were.
        is_whole &= !copy.is_cut;
        page = copy;
        if !is_framed(&page) {
            break;
        }
    }
    (text_alone(&page), false)
}

pub(super) fn clean(
    tree: &Tree,
    sheets: &Sheets<'_>,
    is_cut: bool,
    rewriter: &mut dyn RewriteUrl,
    go_on: &mut dyn FnMut() -> bool,
) -> CleanHtml {
    let mut addresses = Addresses {
        rewriter,
        left_out: ImagesLeftOut::default(),
        count: HTML_ADDRESSES_MAX,
        room: HTML_ADDRESSES_MAX_BYTES,
        root: root_size(tree, sheets, go_on),
        is_cut: false,
        steps: Steps::new(usize::MAX, go_on),
    };
    let body = of_the_page(tree, "body");
    let sheet = sheet_of(tree, body, sheets, &mut addresses);
    let of_both = [of_the_page(tree, "html"), body];
    let (mut page, container) = framed(inner(tree, of_both, &mut addresses));
    if let Some(body) = body {
        copy_into(
            &mut page,
            container,
            tree,
            body,
            |id, name| match elements::fate(name) {
                Fate::Removed => Copied::Removed,
                // Of a page that is given up the text alone is shown.
                Fate::Kept if addresses.steps.goes_on() => {
                    Copied::With(Arc::new(addresses.attributes(tree, id, name)))
                }
                Fate::Kept | Fate::Unwrapped => Copied::Unwrapped,
            },
        );
    }
    let is_cut = is_cut || sheets.is_cut || page.is_cut || addresses.is_cut;
    let (page, is_whole) = stable(page, &mut addresses.steps);
    let sheet = if addresses.steps.is_stopped() {
        String::new()
    } else {
        sheet
    };
    let mut html = String::new();
    if !sheet.is_empty() {
        let _ = write!(html, "<style>{sheet}</style>");
    }
    html.push_str(&page);
    CleanHtml {
        html,
        is_cut: is_cut || !is_whole,
        images_left_out: addresses.left_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockRemote, Html};

    const START: &str = "<div class=\"tabellarius-message\" style=\"contain:paint;overflow:auto\">";

    fn cleaned(text: &str) -> String {
        Html::read(text).clean(&mut BlockRemote).html
    }

    /// What is in the container.
    fn inside(text: &str) -> String {
        let html = cleaned(text);
        let start = format!("{START}<main>");
        html.strip_prefix(&start)
            .and_then(|html| html.strip_suffix("</main></div>"))
            .unwrap_or_else(|| panic!("{html}"))
            .to_owned()
    }

    /// The sheet is the only thing that comes out longer than it is: a selector is
    /// written again for each part of its rule.
    #[test]
    fn a_sheet_that_is_written_much_longer_is_cut() {
        let long = "a".repeat(100_000);
        for (parts, is_cut) in [(10, false), (100, true)] {
            let rule = "color:red;@media print{}".repeat(parts);
            let page = format!("<style>.{long}{{{rule}}}</style><p>See");
            let clean = Html::read(&page).clean(&mut BlockRemote);
            assert_eq!(clean.is_cut, is_cut, "{parts}");
            // One rule may go past it.
            assert!(
                clean.html.len() < CSS_WRITTEN_MAX_BYTES + 2 * long.len(),
                "{parts}"
            );
            assert!(clean.html.ends_with("See</p></main></div>"), "{parts}");
        }
    }

    /// Wherever it is stopped the page says so, has its text, and nothing is asked again.
    #[test]
    fn a_page_that_is_stopped_anywhere_is_its_text() {
        let page = "<style>p{color:red;margin:0}@keyframes a{to{color:red}}q,b{color:red}</style>\
                    <p title=a style='color:red;animation:a'>See <a href=//a.example><b>this</b></a>";
        let html = Html::read(page);
        let mut count = 0;
        let whole = html.clean_while(&mut BlockRemote, &mut || {
            count += 1;
            true
        });
        assert!(!whole.is_cut && count > 10);
        for last in 0..count {
            let mut asked = 0;
            let clean = html.clean_while(&mut BlockRemote, &mut || {
                asked += 1;
                asked <= last
            });
            assert_eq!((clean.is_cut, asked), (true, last + 1));
            assert!(
                !clean.html.contains("<style>") && !clean.html.contains("<p"),
                "{last}"
            );
            let words: Vec<_> = clean.html.split([' ', '<', '>']).collect();
            assert!(words.contains(&"See") && words.contains(&"this"), "{last}");
        }
    }

    #[test]
    fn an_element_is_kept_unwrapped_or_removed() {
        for (text, wanted) in [
            ("<p>a</p>", "<p>a</p>"),
            (
                "<p align=' center' dir='a:b' lang=en-GB>a",
                "<p align=\" center\" lang=\"en-GB\">a</p>",
            ),
            ("<form><button>a</button></form>", "a"),
            ("a<o:p>b</o:p>", "ab"),
            ("a<script>b</script><svg><p>c", "a<p>c</p>"),
            ("a<svg><text>b</text></svg>c", "ac"),
            ("a<select><option>b</select><textarea>c</textarea>d", "ad"),
            ("a<template>b</template><noscript>c</noscript>", "ac"),
            ("a<plaintext></div><p>", "a&lt;/div&gt;&lt;p&gt;"),
            ("a<b/onclick=x title=\"<\">", "a<b title=\"&lt;\"></b>"),
            ("<pre>\n\na</pre>", "<pre>\n\na</pre>"),
            ("a&#13;b\u{a0}", "a&#13;b&nbsp;"),
            (
                "<p title='a&#13;\u{a0}&gt;\"' class='&amp;lt;'>",
                "<p class=\"&#38;lt;\" title=\"a&#13;&nbsp;&gt;&#34;\"></p>",
            ),
            (
                "<table width='600px;' bgcolor='#ffffff;'><td>a",
                "<table bgcolor=\"#ffffff;\" width=\"600px;\"><tbody><tr><td>a</td></tr></tbody></table>",
            ),
            (
                "<table role=presentation aria-hidden=true summary=x><td role='row alert'>a",
                "<table aria-hidden=\"true\" role=\"presentation\"><tbody><tr><td>a</td></tr></tbody></table>",
            ),
            (
                "<video poster=//a/><source src=//a/><p>a</p></video><audio>b</audio>",
                "<p>a</p>b",
            ),
            (
                "<main>a</main><details open><summary>b</summary>c",
                "<main>a</main>bc",
            ),
            ("<output>a</output><label>b</label><menu>c</menu>", "abc"),
        ] {
            assert_eq!(inside(text), wanted, "{text}");
        }
    }

    #[test]
    fn the_body_becomes_an_element_of_the_container() {
        assert_eq!(
            cleaned(
                "<style>body{margin:0}body.x p{margin:0}.x{margin:0}</style><html class=z id=a lang=en \
                 style=margin:0><body class=x id=b bgcolor=white text=red link=#00f onload=a \
                 style='color:red;position:fixed' lang=fr>a"
            ),
            format!(
                "<style>.tabellarius-message > *{{background-color:#ffffff;}}\
                 .tabellarius-message > *{{color:#ff0000;}}\
                 .tabellarius-message a{{color:#0000ff;}}\
                 .tabellarius-message > main{{margin:0;}}\
                 .tabellarius-message > main.x p{{margin:0;}}\
                 .tabellarius-message .x{{margin:0;}}</style>\
                 {START}<main class=\"z x\" id=\"tabellarius-b\" lang=\"fr\" \
                 style=\"margin:0;color:red;\">a</main></div>"
            )
        );
        let written = cleaned("<html dir=rtl><body dir=a:b background=//a/ style=x>a");
        assert_eq!(written, format!("{START}<main dir=\"rtl\">a</main></div>"));
    }

    /// The names of a message are its own, wherever they stand.
    #[test]
    fn each_name_of_a_place_starts_with_ours() {
        assert_eq!(
            cleaned(
                "<style>#x,[id=x]{margin:0}</style><p id=x>a<a name=y href=#x>b</a><a href=#y>c</a>\
                 <img src=a usemap=#m><map name=m><area shape=rect coords=0,0,1,1 alt=d \
                 href=//h.example/></map><p aria-labelledby=' x  y' id='' role=heading>"
            ),
            format!(
                "<style>.tabellarius-message #tabellarius-x,\
                 .tabellarius-message [id=\"tabellarius-x\"]{{margin:0;}}</style>{START}<main>\
                 <p id=\"tabellarius-x\">a<a href=\"#tabellarius-x\" name=\"tabellarius-y\" \
                 rel=\"noopener noreferrer\">b</a><a href=\"#tabellarius-y\" \
                 rel=\"noopener noreferrer\">c</a><img usemap=\"#tabellarius-m\">\
                 <map name=\"tabellarius-m\"><area alt=\"d\" coords=\"0,0,1,1\" \
                 href=\"https://h.example/\" rel=\"noopener noreferrer\" shape=\"rect\" \
                 target=\"_blank\"></map></p><p aria-labelledby=\"tabellarius-x tabellarius-y\" \
                 role=\"heading\"></p></main></div>"
            )
        );
        // What the caller answers is no place of the page around either.
        struct ToAPlace;
        impl RewriteUrl for ToAPlace {
            fn rewrite(&mut self, _: &MessageUrl<'_>) -> Option<String> {
                Some("#app".to_owned())
            }
        }
        let clean = Html::read("<a href=//a/>b").clean(&mut ToAPlace);
        assert!(clean.html.contains("href=\"#tabellarius-app\""));
    }

    #[test]
    fn a_size_of_the_page_goes_into_those_that_follow_it() {
        let html = cleaned(
            "<style>html{font-size:62.5%}h1{font-size:2.4rem}</style><h1 style=margin:1rem>a",
        );
        assert!(html.contains("h1{font-size:24px;}"), "{html}");
        assert!(html.contains("<h1 style=\"margin:10px;\">"), "{html}");
        // The root has no other size to be a share of.
        let html = cleaned("<style>:root,p{font-size:2rem;margin:1rem}</style><p>a");
        assert!(
            html.starts_with(
                "<style>.tabellarius-message > :first-child{font-size:2rem;margin:32px;}\
                 .tabellarius-message p{font-size:64px;margin:32px;}</style>"
            ),
            "{html}"
        );
        let html = cleaned("<h1 style=margin:1rem>a");
        assert!(html.contains("<h1 style=\"margin:1rem;\">"), "{html}");
    }

    /// Past a number of addresses, or of bytes in the answers, no more is
    /// asked for.
    #[test]
    fn the_addresses_of_a_page_have_a_limit() {
        struct Counts(usize, usize);
        impl RewriteUrl for Counts {
            fn rewrite(&mut self, _: &MessageUrl<'_>) -> Option<String> {
                self.0 += 1;
                Some("a".repeat(self.1))
            }
        }
        for (count, length, asked, is_cut) in [
            (HTML_ADDRESSES_MAX, 1, HTML_ADDRESSES_MAX, false),
            (HTML_ADDRESSES_MAX + 9, 1, HTML_ADDRESSES_MAX, true),
            (4, HTML_ADDRESSES_MAX_BYTES / 4, 4, false),
            (5, HTML_ADDRESSES_MAX_BYTES / 4, 5, true),
        ] {
            for page in [
                "<img src=//a>".repeat(count),
                format!(
                    "<p style='background:{}'>",
                    vec!["url(//a)"; count].join(",")
                ),
            ] {
                let mut counts = Counts(0, length);
                let clean = Html::read(&page).clean(&mut counts);
                assert_eq!(
                    (counts.0, clean.is_cut),
                    (asked, is_cut),
                    "{count} {length}"
                );
            }
        }
    }

    #[test]
    fn rules_of_one_condition_are_written_together() {
        assert_eq!(
            cleaned(
                "<style media=print>p{margin:0}</style><style>@media print{q{margin:0}}s{margin:0}@media screen{u{margin:0}@media print{i{margin:0}}}@media (max-width:1px){@media print{b{margin:0}}b{margin:1px}}</style>"
            ),
            "<style>@media print{.tabellarius-message p{margin:0;}\
             .tabellarius-message q{margin:0;}}\
             .tabellarius-message s{margin:0;}\
             .tabellarius-message u{margin:0;}\
             @media print{.tabellarius-message i{margin:0;}}\
             @media (max-width:1px){.tabellarius-message b{margin:1px;}}</style>\
             <div class=\"tabellarius-message\" style=\"contain:paint;overflow:auto\">\
             <main></main></div>"
        );
    }

    /// A tree no text gives: the parser takes the inner paragraph out.
    #[test]
    fn a_tree_that_cannot_be_written_becomes_one_that_can() {
        let (mut page, inner) = framed(Attributes::new());
        let element = |page: &mut Tree, parent, name: &str, class: &str| {
            let id = page.add(Data::Element {
                name: LocalName::from(name),
                is_html: true,
                attributes: Arc::new(vec![(local_name!("class"), class.to_owned())]),
            });
            page.append(parent, id);
            id
        };
        let outer = element(&mut page, inner, "p", "a");
        let inner = element(&mut page, outer, "p", "b");
        page.append_text(inner, "x");
        assert_eq!(
            stable(page, &mut Steps::new(usize::MAX, &mut || true)),
            (
                format!("{START}<main><p class=\"a\"></p><p class=\"b\">x</p><p></p></main></div>"),
                true
            )
        );
    }

    /// The parser puts a row and a table body around each cell. What is then
    /// too deep is left out, and past what is read again only the text stays.
    #[test]
    fn a_page_that_gets_deeper_is_cut() {
        let cells = |count: usize| {
            let (mut page, mut parent) = framed(Attributes::new());
            for name in ["table", "td"].repeat(count) {
                let id = page.add(Data::Element {
                    name: LocalName::from(name),
                    is_html: true,
                    attributes: Arc::default(),
                });
                page.append(parent, id);
                parent = id;
            }
            page.append_text(parent, "end");
            let (html, is_whole) = stable(page, &mut Steps::new(usize::MAX, &mut || true));
            assert!(html.contains("end"), "{count}");
            (html.matches("<td>").count(), is_whole)
        };
        assert_eq!(cells(100), (100, true));
        let (count, is_whole) = cells(150);
        assert!((1..150).contains(&count) && !is_whole, "{count}");
        assert_eq!(cells(HTML_DEPTH_MAX), (0, false));
    }

    /// Reading again what was written is work as any other: it is stopped at each piece.
    #[test]
    fn a_page_that_is_read_again_can_be_stopped_while_it_is() {
        let stopped_at = |last: usize| {
            let (mut page, inner) = framed(Attributes::new());
            page.append_text(inner, &"a".repeat(1024 * 1024));
            let mut asked = 0;
            let mut go_on = || {
                asked += 1;
                asked < last
            };
            let (_, is_whole) = stable(page, &mut Steps::new(usize::MAX, &mut go_on));
            (asked, is_whole)
        };
        let (asked, is_whole) = stopped_at(usize::MAX);
        assert!(is_whole && asked > 10, "{asked}");
        for last in 1..=asked {
            assert_eq!(stopped_at(last), (last, false));
        }
    }

    #[test]
    fn a_page_is_framed_when_all_of_it_is_in_the_body() {
        let page = |html: &str| {
            let read = Tree::read_again_while(html, &mut || true).expect("not stopped");
            let body = of_the_page(&read, "body").expect("a body");
            let mut copy = Tree::new();
            copy_into(&mut copy, Tree::top(), &read, body, |id, _| {
                let Data::Element { attributes, .. } = read.data(id) else {
                    unreachable!("an element");
                };
                Copied::With(Arc::clone(attributes))
            });
            is_framed(&copy)
        };
        assert!(page(&format!("{START}<main>a<main></main></main></div>")));
        for html in [
            String::new(),
            format!("{START}</div>"),
            format!("{START}a<main></main></div>"),
            format!("{START}<main></main>a</div>"),
            format!("{START}<main></main></div>a"),
            format!("a{START}<main></main></div>"),
            format!("{START}<p></p></div>"),
            "<div class=tabellarius-message><main></main></div>".to_owned(),
        ] {
            assert!(!page(&html), "{html}");
        }
    }

    #[test]
    fn images_that_are_not_shown_are_counted() {
        let clean = |text: &str| Html::read(text).clean(&mut BlockRemote).images_left_out;
        let none = ImagesLeftOut::default();
        for (text, wanted) in [
            ("<img src=https://a/>", ImagesLeftOut { remote: 1, ..none }),
            ("<img src=cid:a>", ImagesLeftOut { parts: 1, ..none }),
            (
                "<img src=data:image/png,a>",
                ImagesLeftOut { data: 1, ..none },
            ),
            (
                "<img srcset='https://a/ 1x'>",
                ImagesLeftOut { unread: 1, ..none },
            ),
            (
                "<img src='' srcset=https://a/>",
                ImagesLeftOut { unread: 1, ..none },
            ),
            ("<img src=a.png>", ImagesLeftOut { unread: 1, ..none }),
            (
                "<img src=//a/ srcset=https://a/>",
                ImagesLeftOut { remote: 1, ..none },
            ),
            ("<img alt=a><img src=' '>", none),
            (
                "<table background=//a/><tr><td style='background:url(//b/)'><style>p{background:url(//c/)}",
                ImagesLeftOut { remote: 3, ..none },
            ),
            ("<a href=https://a/>", none),
        ] {
            assert_eq!(clean(text), wanted, "{text}");
        }
    }

    #[test]
    fn a_page_deeper_than_the_limit_keeps_its_text() {
        let deep = |depth: usize| {
            let mut tree = Tree::new();
            let mut parent = Tree::top();
            for _ in 0..depth {
                let id = tree.add(Data::Element {
                    name: local_name!("div"),
                    is_html: true,
                    attributes: Arc::default(),
                });
                tree.append(parent, id);
                parent = id;
            }
            tree.append_text(parent, "end");
            let mut copy = Tree::new();
            copy_into(&mut copy, Tree::top(), &tree, Tree::top(), |_, _| {
                Copied::With(Arc::default())
            });
            let depth = copy.elements().count();
            let mut written = String::new();
            write::inside(&copy, Tree::top(), &mut written);
            assert!(written.contains("end"));
            (depth, copy.is_cut)
        };
        assert_eq!(
            deep(HTML_DEPTH_MAX - AROUND),
            (HTML_DEPTH_MAX - AROUND, false)
        );
        assert_eq!(deep(HTML_DEPTH_MAX), (HTML_DEPTH_MAX - AROUND, true));
    }
}

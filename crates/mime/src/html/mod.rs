//! The HTML of a message: read once into a tree, from which a clean page is
//! written and the style of each text is worked out.

pub(crate) mod abridged;
mod attributes;
mod clean;
pub(crate) mod elements;
mod outline;
mod parse;
mod style;
pub(crate) mod tree;
mod urls;
mod write;

use std::borrow::Cow;
use std::fmt;

use tabellarius_types::limits::{CSS_SHEETS_MAX_BYTES, HTML_SOURCE_MAX_BYTES};

pub use clean::{CONTAINER_CLASS, CleanHtml, ImagesLeftOut};
pub use outline::{LinkKind, Outline, PageLink, PagePicture, PictureSource};
pub use style::{Hiding, Hidings, Shown, StyledText, StyledTexts, TextStyle};
pub use urls::{BlockRemote, LinkTarget, MessageUrl, RewriteUrl, UrlKind, UrlUse, percent_decoded};

use crate::css::sheet::Sheets;
use outline::Places;
use tree::{Step, Tree};

/// An HTML text of a message, read as a browser that runs no script reads it.
///
/// ```
/// use tabellarius_mime::{BlockRemote, Html};
///
/// let html = Html::read("<p onclick=run()>See <a href=https://example.com>this</a><script>run()");
/// let clean = html.clean(&mut BlockRemote);
/// assert_eq!(
///     clean.html,
///     "<div class=\"tabellarius-message\" style=\"contain:paint;overflow:auto\"><main>\
///      <p>See <a href=\"https://example.com\" rel=\"noopener noreferrer\" \
///      target=\"_blank\">this</a></p></main></div>"
/// );
/// ```
pub struct Html {
    tree: Tree,
    /// The style sheets in the page, each with its `media` attribute.
    sheets: Vec<(String, Option<String>)>,
    /// How many are elsewhere.
    other_sheets: usize,
    is_cut: bool,
}

/// The start of `text`, at most `most` bytes, cut between two characters.
fn start_of(text: &str, most: usize) -> &str {
    &text[..text.floor_char_boundary(most)]
}

/// A style sheet of a page.
struct Sheet<'t> {
    /// `None` when it is elsewhere.
    text: Option<Cow<'t, str>>,
    media: Option<&'t str>,
}

/// The sheets a browser takes, in their order: the `<style>` elements, those
/// of an SVG too, and the `<link>` elements. What is in a template is no part
/// of the page. Of those that have a title, a browser takes the ones that have
/// the first.
fn sheets_of(tree: &Tree) -> Vec<Sheet<'_>> {
    let mut sheets = Vec::new();
    let mut set = None;
    let mut walk = tree.walk(Tree::top());
    while let Some(step) = walk.next() {
        let Step::Enter(id) = step else {
            continue;
        };
        let name = tree.name(id);
        if name == Some("template") {
            walk.pass(id);
            continue;
        }
        let kind = tree.attribute(id, "type");
        let is_css = kind.is_none_or(|kind| kind.is_empty() || kind.eq_ignore_ascii_case(CSS));
        if !is_css {
            continue;
        }
        let is_linked = name == Some("link") && {
            let rel = tree.attribute(id, "rel").unwrap_or_default();
            let words: Vec<_> = rel.split_ascii_whitespace().collect();
            let has = |wanted: &str| words.iter().any(|it| it.eq_ignore_ascii_case(wanted));
            has("stylesheet") && !has("alternate")
        };
        let is_written = name == Some("style") || tree.is_style_of_svg(id);
        let title = tree.attribute(id, "title").filter(|it| !it.is_empty());
        if (is_linked || is_written) && title.is_some() && *set.get_or_insert(title) != title {
            continue;
        }
        let media = tree.attribute(id, "media");
        if is_written {
            let mut texts = tree.children(id).filter_map(|child| tree.text(child));
            let mut text = Cow::Borrowed(texts.next().unwrap_or_default());
            for more in texts {
                text.to_mut().push_str(more);
            }
            sheets.push(Sheet {
                text: Some(text),
                media,
            });
        } else if is_linked {
            let address = tree.attribute(id, "href").unwrap_or_default();
            if !address.is_empty() {
                let text = urls::sheet_in(address).map(Cow::Owned);
                sheets.push(Sheet { text, media });
            }
        }
    }
    sheets
}

/// The address of the `<base>` of a page: that of the first one that has any.
fn base_of(tree: &Tree) -> Option<&str> {
    let mut walk = tree.walk(Tree::top());
    while let Some(step) = walk.next() {
        let Step::Enter(id) = step else {
            continue;
        };
        match tree.name(id) {
            Some("template") => walk.pass(id),
            Some("base") => {
                if let Some(address) = tree.attribute(id, "href") {
                    return Some(address);
                }
            }
            _ => {}
        }
    }
    None
}

/// The type of a style sheet.
const CSS: &str = "text/css";

impl Html {
    /// Reads `text`, within the limits of [`tabellarius_types::limits`] whose
    /// names start with `HTML_` and `CSS_`. It takes any text.
    pub fn read(text: &str) -> Self {
        let read = start_of(text, HTML_SOURCE_MAX_BYTES);
        Self::of(text, read, Tree::read(read))
    }

    /// The same, or `None` once `go_on` answers that nobody waits for it. It is asked
    /// every few kilobytes.
    ///
    /// ```
    /// use tabellarius_mime::Html;
    ///
    /// assert!(Html::read_while("<p>See", &mut || true).is_some());
    /// assert!(Html::read_while("<p>See", &mut || false).is_none());
    /// ```
    pub fn read_while(text: &str, go_on: &mut dyn FnMut() -> bool) -> Option<Self> {
        let read = start_of(text, HTML_SOURCE_MAX_BYTES);
        let tree = Tree::read_while(read, go_on)?;
        Some(Self::of(text, read, tree))
    }

    /// The page `text`, of which `read` was read as `tree`.
    fn of(text: &str, read: &str, tree: Tree) -> Self {
        let mut room = CSS_SHEETS_MAX_BYTES;
        let mut is_cut = read.len() < text.len() || tree.is_cut;
        let mut sheets = Vec::new();
        let mut other_sheets = 0;
        for sheet in sheets_of(&tree) {
            let Some(text) = sheet.text else {
                other_sheets += 1;
                continue;
            };
            let kept = start_of(&text, room);
            room -= kept.len();
            is_cut |= kept.len() < text.len();
            sheets.push((kept.to_owned(), sheet.media.map(str::to_owned)));
        }
        Self {
            tree,
            sheets,
            other_sheets,
            is_cut,
        }
    }

    fn sheets(&self, go_on: &mut dyn FnMut() -> bool) -> Option<Sheets<'_>> {
        let mut sheets = Sheets::default();
        for (text, media) in &self.sheets {
            sheets.add_while(text, media.as_deref(), go_on)?;
        }
        Some(sheets)
    }

    /// The page without what could run, track its reader or show outside of
    /// its place. Each address it keeps is what `rewriter` answered for it.
    ///
    /// The result is an optional `<style>` and one `<div>`, of the class
    /// [`CONTAINER_CLASS`], to put in the body of a page that is served as
    /// UTF-8, by its `Content-Type`, and starts with `<!DOCTYPE html>`: read
    /// otherwise, it is not the page that was checked. The `<div>` lets
    /// nothing in it show outside, and no rule of the message speaks of it.
    /// The one `<main>` in it stands for the body of the message, whose class,
    /// id, language and style it has. Every id and name starts with
    /// `tabellarius-`. A second reading gives the same tree.
    pub fn clean(&self, rewriter: &mut dyn RewriteUrl) -> CleanHtml {
        self.clean_while(rewriter, &mut || true)
    }

    /// The same, with its text alone once `go_on` answers that it took long enough: it
    /// says then that it is cut. It is asked at each rule, each declaration and each
    /// attribute.
    ///
    /// ```
    /// use tabellarius_mime::{BlockRemote, Html};
    ///
    /// let html = Html::read("<style>p{color:red}</style><p>See<script>run()");
    /// let clean = html.clean_while(&mut BlockRemote, &mut || false);
    /// assert!(clean.is_cut);
    /// assert!(clean.html.ends_with("<main>See </main></div>"));
    /// ```
    pub fn clean_while(
        &self,
        rewriter: &mut dyn RewriteUrl,
        go_on: &mut dyn FnMut() -> bool,
    ) -> CleanHtml {
        let mut is_over = false;
        let mut go_on = || {
            is_over = is_over || !go_on();
            !is_over
        };
        // Without them the page is not what it was: see `clean::clean`, which asks again.
        let sheets = self.sheets(&mut go_on).unwrap_or_default();
        clean::clean(&self.tree, &sheets, self.is_cut, rewriter, &mut go_on)
    }

    /// The texts of the page, each as the page as it came would show it, with
    /// its style and its place. Those of elements that are no part of a page,
    /// such as a script or a title, are not among them.
    ///
    /// ```
    /// use tabellarius_mime::Html;
    ///
    /// let html = Html::read("<style>.x p{font-size:0}</style><p>See<div class=x><p>hidden");
    /// let texts = html.texts();
    /// assert_eq!(texts.texts[0].style.font_size.value, Some(16.0));
    /// assert_eq!(texts.texts[1].style.font_size.value, Some(0.0));
    /// assert_eq!((texts.texts[1].before, texts.texts[1].characters), (3, 6));
    /// ```
    pub fn texts(&self) -> StyledTexts<'_> {
        let outline = self.outline(&mut || true);
        // Nothing stopped it.
        outline.map_or_else(StyledTexts::default, |outline| outline.texts)
    }

    /// Those texts, with the links and the pictures of the page. `None` once
    /// `go_on` answers that nobody waits for them: it is asked at each rule of
    /// its sheets, at each element and at each text.
    ///
    /// ```
    /// use tabellarius_mime::{Html, LinkTarget};
    ///
    /// let html = Html::read("<a href=https://example.com>See <img src=cid:a width=600></a>");
    /// let page = html.outline(&mut || true).expect("nothing stops it");
    /// assert!(matches!(page.links[0].target, LinkTarget::Address { .. }));
    /// assert_eq!(page.texts.texts[0].link, Some(0));
    /// assert_eq!((page.pictures[0].link, page.pictures[0].width), (Some(0), Some(600.0)));
    /// ```
    pub fn outline(&self, go_on: &mut dyn FnMut() -> bool) -> Option<Outline<'_>> {
        let sheets = self.sheets(go_on)?;
        let found = StyledTexts {
            other_sheets: self.other_sheets + sheets.imports,
            is_cut: self.is_cut || sheets.is_cut,
            ..StyledTexts::default()
        };
        let places = Places::of(base_of(&self.tree));
        style::outline(&self.tree, &sheets, found, places, go_on)
    }
}

impl fmt::Debug for Html {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nothing of what the message says.
        f.debug_struct("Html")
            .field("is_cut", &self.is_cut)
            .finish_non_exhaustive()
    }
}

//! `html5ever` run within limits.
//!
//! What the parser does for a tag grows with the elements that are open, and
//! it has no limit of its own. So a gate stands between its tokenizer and its
//! tree builder: it counts what the builder holds, and what goes past a limit
//! does not reach it.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use html5ever::buffer_queue::BufferQueue;
use html5ever::interface::{ElementFlags, NodeOrText, QuirksMode, Tracer, TreeSink};
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use html5ever::tree_builder::{TreeBuilder, TreeBuilderOpts};
use html5ever::{Attribute, ExpandedName, LocalName, QualName, TokenizerResult, local_name, ns};
use tabellarius_types::limits::{
    HTML_ATTRIBUTES_MAX_BYTES, HTML_DEPTH_MAX, HTML_NODES_MAX, HTML_OPEN_MAX, HTML_PARSE_STEPS_MAX,
    HTML_TAG_ATTRIBUTES_MAX,
};

use super::attributes::bounded;
use super::elements::is_read;
use super::tree::{Attributes, Data, Id, Tree};

/// The elements that are open are counted once in so many tags.
const TAGS_BETWEEN_COUNTS: usize = 32;

/// What it costs the parser to compare a tag with one that waits to be opened
/// again, in the steps it takes to look at an open element.
const STEPS_OF_A_COMPARISON: usize = 16;

/// The text is given to the parser in pieces of this size, so that it holds
/// no second copy of it.
const PIECE_BYTES: usize = 64 * 1024;

/// The elements a browser may open again after they were closed (HTML
/// standard, section 13.2.4.3). The parser compares each with those that wait.
const FORMATTING: &[&str] = &[
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];

/// The elements whose content is a text to the tokenizer once the builder has
/// seen their start: without it, that text would be read as markup.
const RAW_TEXT: &[&str] = &[
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
    "script",
    "style",
    "textarea",
    "title",
    "xmp",
];

/// A node as the builder knows it.
#[derive(Clone)]
struct Handle {
    id: Id,
    element: Rc<Element>,
}

struct Element {
    name: QualName,
    is_integration_point: bool,
}

/// What the builder makes the tree in.
struct Sink {
    tree: RefCell<Tree>,
    /// The lists of attributes of the tags so far, by the place their tag has
    /// as its only attribute: see [`Gate::put_aside`].
    lists: RefCell<Vec<Arc<Attributes>>>,
    /// The bytes the attributes of the next elements may still have.
    room: Cell<usize>,
}

impl Sink {
    fn list(&self, attributes: &[Attribute]) -> Arc<Attributes> {
        let place = attributes
            .iter()
            .find(|attribute| attribute.name.local == local_name!("id"))
            .and_then(|attribute| attribute.value.parse::<usize>().ok());
        let lists = self.lists.borrow();
        let Some(list) = place.and_then(|place| lists.get(place)) else {
            return Arc::default();
        };
        let bytes = list.iter().map(|(_, value)| value.len()).sum();
        let Some(room) = self.room.get().checked_sub(bytes) else {
            self.tree.borrow_mut().is_cut = true;
            return Arc::default();
        };
        self.room.set(room);
        Arc::clone(list)
    }
}

impl TreeSink for Sink {
    type Handle = Handle;
    type Output = Self;
    type ElemName<'a> = ExpandedName<'a>;

    fn finish(self) -> Self {
        self
    }

    fn parse_error(&self, _: Cow<'static, str>) {}

    fn get_document(&self) -> Handle {
        Handle {
            id: Tree::top(),
            element: Rc::new(Element {
                name: QualName::new(None, ns!(), local_name!("")),
                is_integration_point: false,
            }),
        }
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> ExpandedName<'a> {
        target.element.name.expanded()
    }

    fn create_element(
        &self,
        name: QualName,
        attributes: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Handle {
        let attributes = self.list(&attributes);
        let id = self.tree.borrow_mut().add(Data::Element {
            name: name.local.clone(),
            is_html: name.ns == ns!(html),
            attributes,
        });
        Handle {
            id,
            element: Rc::new(Element {
                name,
                is_integration_point: flags.mathml_annotation_xml_integration_point,
            }),
        }
    }

    // The gate passes no comment on, and HTML has no processing instruction.
    fn create_comment(&self, _: StrTendril) -> Handle {
        self.nothing()
    }

    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Handle {
        self.nothing()
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        let mut tree = self.tree.borrow_mut();
        match child {
            NodeOrText::AppendNode(node) => tree.append(parent.id, node.id),
            NodeOrText::AppendText(text) => tree.append_text(parent.id, &text),
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        previous: &Handle,
        child: NodeOrText<Handle>,
    ) {
        let has_parent = self.tree.borrow().parent(element.id).is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(previous, child);
        }
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}

    // Nothing keeps a template, so its content is kept as any other.
    fn get_template_contents(&self, target: &Handle) -> Handle {
        target.clone()
    }

    fn same_node(&self, one: &Handle, other: &Handle) -> bool {
        one.id == other.id
    }

    fn set_quirks_mode(&self, _: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Handle, child: NodeOrText<Handle>) {
        let mut tree = self.tree.borrow_mut();
        match child {
            NodeOrText::AppendNode(node) => tree.insert_before(sibling.id, node.id),
            NodeOrText::AppendText(text) => tree.insert_text_before(sibling.id, &text),
        }
    }

    fn add_attrs_if_missing(&self, target: &Handle, attributes: Vec<Attribute>) {
        let list = self.list(&attributes);
        self.tree.borrow_mut().add_attributes(target.id, &list);
    }

    fn remove_from_parent(&self, target: &Handle) {
        self.tree.borrow_mut().detach(target.id);
    }

    fn reparent_children(&self, node: &Handle, parent: &Handle) {
        let mut tree = self.tree.borrow_mut();
        let children: Vec<Id> = tree.children(node.id).collect();
        for child in children {
            tree.append(parent.id, child);
        }
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &Handle) -> bool {
        handle.element.is_integration_point
    }

    fn allow_declarative_shadow_roots(&self, _: &Handle) -> bool {
        false
    }
}

impl Sink {
    /// A node that is put in no page.
    fn nothing(&self) -> Handle {
        Handle {
            id: self.tree.borrow_mut().add(Data::Text(String::new())),
            element: self.get_document().element,
        }
    }
}

/// Counts what the builder goes through for a tag.
struct Count(Cell<usize>);

impl Tracer for Count {
    type Handle = Handle;

    fn trace_handle(&self, _: &Handle) {
        self.0.set(self.0.get() + 1);
    }
}

/// What the parser may hold and do for one text.
#[derive(Clone, Copy)]
struct Limits {
    open: usize,
    nodes: usize,
    steps: usize,
    /// The bytes of the attributes of all the elements.
    attributes: usize,
}

/// Those of what a message holds.
const OF_MESSAGE: Limits = Limits {
    open: HTML_OPEN_MAX,
    nodes: HTML_NODES_MAX,
    steps: HTML_PARSE_STEPS_MAX,
    attributes: HTML_ATTRIBUTES_MAX_BYTES,
};

/// Those of a page this crate wrote. Its size and its depth are bounded, so
/// it is read whole: with every element open and waiting to be opened again,
/// and an element the parser adds around each.
const OF_WRITTEN: Limits = Limits {
    open: 2 * HTML_DEPTH_MAX,
    nodes: 2 * HTML_NODES_MAX,
    steps: 2 * HTML_PARSE_STEPS_MAX,
    // The addresses of the caller may be longer than those of the message.
    attributes: 4 * HTML_ATTRIBUTES_MAX_BYTES,
};

struct Gate {
    limits: Limits,
    builder: TreeBuilder<Handle, Sink>,
    /// The place of each list of attributes in [`Sink::lists`].
    places: RefCell<BTreeMap<Arc<Attributes>, usize>>,
    tags: Cell<usize>,
    /// The elements the builder held when they were last counted.
    open: Cell<usize>,
    steps: Cell<usize>,
    /// Whether nothing more is passed on.
    is_full: Cell<bool>,
    is_cut: Cell<bool>,
}

impl Gate {
    fn new(limits: Limits) -> Self {
        let sink = Sink {
            tree: RefCell::new(Tree::new()),
            lists: RefCell::default(),
            room: Cell::new(limits.attributes),
        };
        let options = TreeBuilderOpts {
            // A message frame runs no script, so `<noscript>` shows there.
            scripting_enabled: false,
            // The page is shown in one that has a doctype. This is how to have
            // it read by the same rules, whatever doctype it brings.
            iframe_srcdoc: true,
            drop_doctype: true,
            ..TreeBuilderOpts::default()
        };
        Self {
            limits,
            builder: TreeBuilder::new(sink, options),
            places: RefCell::default(),
            tags: Cell::new(0),
            open: Cell::new(0),
            steps: Cell::new(0),
            is_full: Cell::new(false),
            is_cut: Cell::new(false),
        }
    }

    fn stop(&self) {
        self.is_full.set(true);
        self.is_cut.set(true);
    }

    /// Whether the start tag `name` has to reach the builder, however many
    /// elements are open.
    fn is_raw_text(&self, name: &LocalName) -> bool {
        RAW_TEXT.contains(&&**name)
            && !self
                .builder
                .adjusted_current_node_present_but_not_in_html_namespace()
    }

    /// Takes the attributes out of `tag`, but for those the builder looks at,
    /// and leaves the place of their list instead.
    ///
    /// The builder copies the attributes of an element each time it opens it
    /// again, and sorts them each time it compares two. Two tags have the same
    /// place when they have the same attributes, so it finds the same.
    fn put_aside(&self, tag: &mut Tag) {
        let mut list: Attributes = Vec::new();
        tag.attrs.retain(|attribute| {
            let name = &attribute.name.local;
            if is_read(name) {
                list.push((name.clone(), attribute.value.to_string()));
            }
            // The type of `<input>`, the encoding of `<annotation-xml>`, and
            // what makes `<font>` one of HTML inside of an SVG.
            matches!(&**name, "type" | "encoding" | "color" | "face" | "size")
        });
        if list.is_empty() {
            return;
        }
        list.sort();
        let list = Arc::new(list);
        let mut places = self.places.borrow_mut();
        let place = *places.entry(list).or_insert_with_key(|list| {
            let mut lists = self.builder.sink.lists.borrow_mut();
            lists.push(Arc::clone(list));
            lists.len() - 1
        });
        tag.attrs.push(Attribute {
            name: QualName::new(None, ns!(), local_name!("id")),
            value: place.to_string().into(),
        });
    }

    /// Whether `tag` goes to the builder, made ready for it.
    fn takes(&self, tag: &mut Tag) -> bool {
        let tags = self.tags.get();
        self.tags.set(tags + 1);
        if tags.is_multiple_of(TAGS_BETWEEN_COUNTS) {
            let count = Count(Cell::new(0));
            self.builder.trace_handles(&count);
            self.open.set(count.0.get());
        }
        if tag.kind == TagKind::EndTag {
            tag.attrs.clear();
            return true;
        }
        if self.open.get() >= self.limits.open && !self.is_raw_text(&tag.name) {
            self.is_cut.set(true);
            return false;
        }
        if FORMATTING.contains(&&*tag.name) {
            self.spend(self.open.get() * STEPS_OF_A_COMPARISON);
        }
        self.put_aside(tag);
        true
    }

    fn spend(&self, steps: usize) {
        self.steps.set(self.steps.get() + steps);
        if self.steps.get() > self.limits.steps {
            self.stop();
        }
    }
}

impl TokenSink for Gate {
    type Handle = Handle;

    fn process_token(&self, mut token: Token, line: u64) -> TokenSinkResult<Handle> {
        let is_passed = match &mut token {
            Token::EOFToken => true,
            _ if self.is_full.get() => false,
            Token::TagToken(tag) => self.takes(tag),
            // Nothing of these is kept, nor tells the builder anything.
            Token::CommentToken(_) | Token::ParseError(_) => false,
            _ => true,
        };
        if !is_passed {
            return TokenSinkResult::Continue;
        }
        let nodes = || self.builder.sink.tree.borrow().len();
        let before = nodes();
        let result = self.builder.process_token(token, line);
        let after = nodes();
        // Each node the token made was looked for among those that are open.
        self.spend((1 + after - before) * (1 + self.open.get()));
        if after >= self.limits.nodes {
            self.stop();
        }
        result
    }

    fn end(&self) {
        self.builder.end();
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.builder
            .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

impl Tree {
    /// The tree a browser that runs no script makes of `text`, without its
    /// comments. A template holds what it holds as any element does.
    pub(crate) fn read(text: &str) -> Self {
        // Nothing stops it.
        Self::read_while(text, &mut || true).unwrap_or_else(Self::new)
    }

    /// The same, or `None` once `go_on` says to stop: it is asked as the text is looked at, and
    /// at each piece.
    pub(crate) fn read_while(text: &str, go_on: &mut dyn FnMut() -> bool) -> Option<Self> {
        Self::read_within(OF_MESSAGE, text, go_on)
    }

    /// The same for a page this crate wrote.
    pub(super) fn read_again_while(written: &str, go_on: &mut dyn FnMut() -> bool) -> Option<Self> {
        Self::read_within(OF_WRITTEN, written, go_on)
    }

    fn read_within(limits: Limits, text: &str, go_on: &mut dyn FnMut() -> bool) -> Option<Self> {
        let bounded = bounded(text, HTML_TAG_ATTRIBUTES_MAX, go_on)?;
        let tokenizer = Tokenizer::new(Gate::new(limits), TokenizerOpts::default());
        let input = BufferQueue::default();
        let mut rest = bounded;
        while !rest.is_empty() && !tokenizer.sink.is_full.get() {
            if !go_on() {
                return None;
            }
            // A piece holds one character at least.
            let (piece, others) = rest.split_at(rest.floor_char_boundary(PIECE_BYTES));
            rest = others;
            input.push_back(piece.into());
            // The tokenizer stops at a script or a `<meta>` that says a
            // charset. Neither changes anything here.
            while !matches!(tokenizer.feed(&input), TokenizerResult::Done) {}
        }
        tokenizer.end();
        let gate = tokenizer.sink;
        let is_cut = gate.is_cut.get() || bounded.len() < text.len();
        let mut tree = gate.builder.sink.tree.into_inner();
        tree.is_cut |= is_cut;
        Some(tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::tree::Step;

    /// The page as one line: elements with their content in brackets.
    fn drawn(tree: &Tree) -> String {
        let mut drawn = String::new();
        for step in tree.walk(Tree::top()) {
            match step {
                Step::Enter(id) => match tree.data(id) {
                    Data::Element { name, is_html, .. } => {
                        drawn.push_str(if *is_html { "" } else { "~" });
                        drawn.push_str(name);
                        drawn.push('(');
                    }
                    Data::Text(text) => drawn.push_str(text),
                    Data::Page => {}
                },
                Step::Leave(id) if tree.text(id).is_none() => drawn.push(')'),
                Step::Leave(_) => {}
            }
        }
        drawn
    }

    #[test]
    fn a_page_is_read_as_a_browser_without_script_reads_it() {
        for (text, wanted) in [
            ("a", "html(head()body(a))"),
            ("<p>a<p>b", "html(head()body(p(a)p(b)))"),
            // The rules of a page with a doctype.
            ("<p><table>", "html(head()body(p()table()))"),
            (
                "<!doctype html public '-//W3C//DTD HTML 3.2//EN'><p><table>",
                "html(head()body(p()table()))",
            ),
            (
                "<table>a<tr><td>b",
                "html(head()body(atable(tbody(tr(td(b))))))",
            ),
            ("<b><p>a</b>b", "html(head()body(b()p(b(a)b)))"),
            ("<noscript><p>a", "html(head(noscript())body(p(a)))"),
            ("a<noscript><p>b", "html(head()body(anoscript(p(b))))"),
            ("a<template><p>b", "html(head()body(atemplate(p(b))))"),
            ("a<svg><p>b", "html(head()body(a~svg()p(b)))"),
            ("a<svg><title><p>b", "html(head()body(a~svg(~title(p(b)))))"),
            ("a<plaintext><p>b", "html(head()body(aplaintext(<p>b)))"),
            ("a<!-- <p> -->b<![if x]>c", "html(head()body(abc))"),
            (
                "a<svg><![CDATA[<p>]]></svg><![CDATA[<p>]]>",
                "html(head()body(a~svg(<p>)]]>))",
            ),
            (
                "<math><annotation-xml encoding=text/html><p>a",
                "html(head()body(~math(~annotation-xml(p(a)))))",
            ),
            (
                "<table><input type=hidden><input>",
                "html(head()body(input()table(input())))",
            ),
        ] {
            let tree = Tree::read(text);
            assert_eq!(drawn(&tree), wanted, "{text}");
            assert!(!tree.is_cut, "{text}");
        }
    }

    #[test]
    fn attributes_follow_their_element_when_it_is_opened_again() {
        let tree = Tree::read("<p><b class=x title=y>1<p>2");
        let bold: Vec<_> = tree
            .elements()
            .filter(|&id| tree.name(id) == Some("b"))
            .collect();
        assert_eq!(bold.len(), 2);
        for id in bold {
            assert_eq!(tree.attribute(id, "class"), Some("x"));
            assert_eq!(tree.attribute(id, "title"), Some("y"));
        }
    }

    #[test]
    fn only_three_of_the_same_elements_are_opened_again() {
        let count = |text: &str| {
            let tree = Tree::read(text);
            tree.elements()
                .filter(|&id| tree.name(id) == Some("b"))
                .count()
        };
        assert_eq!(
            count(&("<p>".to_owned() + &"<b class=x>".repeat(5) + "1<p>2")),
            8
        );
        let different: String = (0..5).map(|at| format!("<b class={at}>")).collect();
        assert_eq!(count(&("<p>".to_owned() + &different + "1<p>2")), 10);
    }

    #[test]
    fn a_second_body_adds_the_attributes_it_brings() {
        let tree = Tree::read("<body class=a><body class=b title=c>");
        let body = tree
            .elements()
            .find(|&id| tree.name(id) == Some("body"))
            .expect("a body");
        assert_eq!(tree.attribute(body, "class"), Some("a"));
        assert_eq!(tree.attribute(body, "title"), Some("c"));
    }

    #[test]
    fn past_the_open_elements_the_text_stays() {
        for piece in ["<div>", "<b class=x>", "<svg><title>", "<table><td>"] {
            let text = format!("{}<style>p{{}}</style>end", piece.repeat(5_000));
            let tree = Tree::read(&text);
            assert!(tree.is_cut, "{piece}");
            assert!(tree.len() < 4 * HTML_OPEN_MAX, "{piece}: {}", tree.len());
            assert!(drawn(&tree).contains("end"), "{piece}");
        }
        let tree = Tree::read(&"<div>".repeat(HTML_OPEN_MAX - 2 * TAGS_BETWEEN_COUNTS));
        assert!(!tree.is_cut);
    }

    #[test]
    fn a_style_too_deep_is_still_no_text() {
        let text = format!("{}<style>p{{}}</style>end", "<div>".repeat(5_000));
        let tree = Tree::read(&text);
        let style = tree.elements().find(|&id| tree.name(id) == Some("style"));
        assert!(style.is_some());
    }

    #[test]
    fn past_the_nodes_the_page_ends() {
        let tree = Tree::read(&"<p>a".repeat(HTML_NODES_MAX));
        assert!(tree.is_cut);
        assert!(tree.len() <= HTML_NODES_MAX + HTML_OPEN_MAX);
    }

    /// A browser opens no more than three elements that are the same again, in
    /// whatever order their attributes are.
    #[test]
    fn the_order_of_attributes_makes_no_other_element() {
        for (last, count) in [("id=b class=a", 4 + 3), ("id=c class=a", 4 + 4)] {
            let page = format!("<p>{}<b {last}><p>x", "<b class=a id=b>".repeat(3));
            let tree = Tree::read(&page);
            let bold = tree.elements().filter(|&id| tree.name(id) == Some("b"));
            assert_eq!(bold.count(), count, "{last}");
        }
    }

    #[test]
    fn past_the_steps_the_page_ends() {
        let open: String = (0..180).map(|at| format!("<b class={at}>")).collect();
        for (count, is_cut) in [(10_000, false), (30_000, true)] {
            let tree = Tree::read(&(open.clone() + &"<b></b>".repeat(count) + "<hr>"));
            // It is not the number of nodes that ends it.
            assert!(tree.len() < HTML_NODES_MAX / 2);
            assert_eq!(tree.is_cut, is_cut);
            let is_whole = tree.elements().any(|id| tree.name(id) == Some("hr"));
            assert_eq!(is_whole, !is_cut);
        }
    }
}

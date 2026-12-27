//! The tree of a page: its elements and texts in one list, so that a deep one
//! is dropped, walked and compared without a function that calls itself.

use std::num::NonZeroU32;
use std::sync::Arc;

use html5ever::LocalName;

use crate::steps::Steps;

/// The place of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Id(NonZeroU32);

impl Id {
    fn place(self) -> usize {
        self.0.get() as usize - 1
    }
}

/// The attributes of an element, by their name.
pub(crate) type Attributes = Vec<(LocalName, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Data {
    /// The top of a tree.
    Page,
    Text(String),
    Element {
        name: LocalName,
        /// Whether it is an element of HTML, not of SVG or MathML.
        is_html: bool,
        attributes: Arc<Attributes>,
    },
}

#[derive(Debug, Clone, Default)]
struct Links {
    parent: Option<Id>,
    first: Option<Id>,
    last: Option<Id>,
    previous: Option<Id>,
    next: Option<Id>,
}

#[derive(Debug)]
pub(crate) struct Tree {
    nodes: Vec<(Links, Data)>,
    /// Whether a limit left some of the page out.
    pub(crate) is_cut: bool,
}

/// A step of a walk through a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Enter(Id),
    Leave(Id),
}

/// Goes through what is in a node, itself excluded.
pub(crate) struct Walk<'t> {
    tree: &'t Tree,
    top: Id,
    next: Step,
}

impl Walk<'_> {
    /// Goes past what is in the node just entered.
    pub(crate) fn pass(&mut self, entered: Id) {
        self.next = Step::Leave(entered);
    }
}

impl Iterator for Walk<'_> {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        let step = self.next;
        if step == Step::Leave(self.top) {
            return None;
        }
        self.next = match step {
            Step::Enter(id) => self
                .tree
                .links(id)
                .first
                .map_or(Step::Leave(id), Step::Enter),
            Step::Leave(id) => {
                let links = self.tree.links(id);
                links.next.map_or(Step::Leave(links.parent?), Step::Enter)
            }
        };
        Some(step)
    }
}

impl Tree {
    /// A tree of its top alone.
    pub(crate) fn new() -> Self {
        Self {
            nodes: vec![(Links::default(), Data::Page)],
            is_cut: false,
        }
    }

    pub(crate) const fn top() -> Id {
        Id(NonZeroU32::MIN)
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    fn links(&self, id: Id) -> &Links {
        &self.nodes[id.place()].0
    }

    fn links_mut(&mut self, id: Id) -> &mut Links {
        &mut self.nodes[id.place()].0
    }

    pub(crate) fn data(&self, id: Id) -> &Data {
        &self.nodes[id.place()].1
    }

    /// A new node, in no place yet.
    ///
    /// # Panics
    ///
    /// With more nodes than a `u32` counts, which the limits exclude.
    pub(crate) fn add(&mut self, data: Data) -> Id {
        self.nodes.push((Links::default(), data));
        let count = u32::try_from(self.nodes.len()).ok();
        Id(count
            .and_then(NonZeroU32::new)
            .expect("the limits allow fewer nodes"))
    }

    pub(crate) fn parent(&self, id: Id) -> Option<Id> {
        self.links(id).parent
    }

    /// Takes `id` out of its place, with what is in it.
    pub(crate) fn detach(&mut self, id: Id) {
        let links = std::mem::take(self.links_mut(id));
        self.links_mut(id).first = links.first;
        self.links_mut(id).last = links.last;
        let Some(parent) = links.parent else {
            return;
        };
        match links.previous {
            Some(previous) => self.links_mut(previous).next = links.next,
            None => self.links_mut(parent).first = links.next,
        }
        match links.next {
            Some(next) => self.links_mut(next).previous = links.previous,
            None => self.links_mut(parent).last = links.previous,
        }
    }

    pub(crate) fn append(&mut self, parent: Id, child: Id) {
        self.detach(child);
        let last = self.links(parent).last;
        let links = self.links_mut(child);
        links.parent = Some(parent);
        links.previous = last;
        match last {
            Some(last) => self.links_mut(last).next = Some(child),
            None => self.links_mut(parent).first = Some(child),
        }
        self.links_mut(parent).last = Some(child);
    }

    pub(crate) fn insert_before(&mut self, sibling: Id, child: Id) {
        self.detach(child);
        let (parent, previous) = {
            let links = self.links(sibling);
            (links.parent, links.previous)
        };
        let links = self.links_mut(child);
        links.parent = parent;
        links.previous = previous;
        links.next = Some(sibling);
        self.links_mut(sibling).previous = Some(child);
        match (previous, parent) {
            (Some(previous), _) => self.links_mut(previous).next = Some(child),
            (None, Some(parent)) => self.links_mut(parent).first = Some(child),
            (None, None) => {}
        }
    }

    /// Puts `text` at the end of the text `id`; `false` when it is no text.
    fn extend(&mut self, id: Option<Id>, text: &str) -> bool {
        match id.map(|id| &mut self.nodes[id.place()].1) {
            Some(Data::Text(before)) => {
                before.push_str(text);
                true
            }
            _ => false,
        }
    }

    /// Puts `text` at the end of what is in `parent`.
    pub(crate) fn append_text(&mut self, parent: Id, text: &str) {
        if !self.extend(self.links(parent).last, text) {
            let child = self.add(Data::Text(text.to_owned()));
            self.append(parent, child);
        }
    }

    pub(crate) fn insert_text_before(&mut self, sibling: Id, text: &str) {
        if !self.extend(self.links(sibling).previous, text) {
            let child = self.add(Data::Text(text.to_owned()));
            self.insert_before(sibling, child);
        }
    }

    /// Adds the attributes an element does not have.
    pub(crate) fn add_attributes(&mut self, id: Id, more: &Attributes) {
        if let Data::Element { attributes, .. } = &mut self.nodes[id.place()].1 {
            let new: Vec<_> = more
                .iter()
                .filter(|(name, _)| attributes.iter().all(|(known, _)| known != name))
                .cloned()
                .collect();
            if !new.is_empty() {
                Arc::make_mut(attributes).extend(new);
            }
        }
    }

    pub(crate) fn walk(&self, top: Id) -> Walk<'_> {
        Walk {
            tree: self,
            top,
            next: self.links(top).first.map_or(Step::Leave(top), Step::Enter),
        }
    }

    pub(crate) fn children(&self, id: Id) -> impl Iterator<Item = Id> {
        std::iter::successors(self.links(id).first, |&child| self.links(child).next)
    }

    /// Every element of the page, in its order.
    pub(crate) fn elements(&self) -> impl Iterator<Item = Id> {
        self.walk(Self::top()).filter_map(|step| match step {
            Step::Enter(id) if self.name(id).is_some() => Some(id),
            _ => None,
        })
    }

    /// The name of an element of HTML.
    pub(crate) fn name(&self, id: Id) -> Option<&str> {
        match self.data(id) {
            Data::Element {
                name,
                is_html: true,
                ..
            } => Some(name),
            _ => None,
        }
    }

    /// Whether this is a `<style>` of an SVG, which is one of the page.
    pub(crate) fn is_style_of_svg(&self, id: Id) -> bool {
        let foreign = |id: Id| match self.data(id) {
            Data::Element {
                name,
                is_html: false,
                ..
            } => Some(&**name),
            _ => None,
        };
        let around = std::iter::successors(Some(id), |&id| self.holder(id));
        let mut names = around.map_while(foreign);
        names.next() == Some("style")
            && names
                .find(|name| matches!(*name, "math" | "svg"))
                .is_some_and(|name| name == "svg")
    }

    pub(crate) fn text(&self, id: Id) -> Option<&str> {
        match self.data(id) {
            Data::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn attributes(&self, id: Id) -> &[(LocalName, String)] {
        match self.data(id) {
            Data::Element { attributes, .. } => attributes,
            _ => &[],
        }
    }

    pub(crate) fn attribute(&self, id: Id, wanted: &str) -> Option<&str> {
        self.attributes(id)
            .iter()
            .find(|(name, _)| &**name == wanted)
            .map(|(_, value)| value.as_str())
    }

    /// The element this one is in.
    pub(crate) fn holder(&self, id: Id) -> Option<Id> {
        self.parent(id)
            .filter(|&parent| matches!(self.data(parent), Data::Element { .. }))
    }

    fn element_beside(
        &self,
        id: Id,
        steps: &mut Steps<'_>,
        beside: impl Fn(&Links) -> Option<Id>,
    ) -> Option<Id> {
        let mut other = beside(self.links(id));
        while let Some(id) = other {
            steps.take(1);
            if matches!(self.data(id), Data::Element { .. }) {
                break;
            }
            other = beside(self.links(id));
        }
        other
    }

    /// The element before this one in the same element.
    pub(crate) fn element_before(&self, id: Id, steps: &mut Steps<'_>) -> Option<Id> {
        self.element_beside(id, steps, |links| links.previous)
    }

    pub(crate) fn element_after(&self, id: Id, steps: &mut Steps<'_>) -> Option<Id> {
        self.element_beside(id, steps, |links| links.next)
    }

    /// Whether what is in `own` is the same as what is in `theirs` of `other`:
    /// the elements, their attributes in any order, and the texts.
    pub(crate) fn is_same(&self, own: Id, other: &Self, theirs: Id) -> bool {
        let is_same_node = |own: Id, theirs: Id| match (self.data(own), other.data(theirs)) {
            (
                Data::Element {
                    name,
                    is_html,
                    attributes,
                },
                Data::Element {
                    name: other_name,
                    is_html: other_is_html,
                    attributes: other_attributes,
                },
            ) => {
                name == other_name
                    && is_html == other_is_html
                    && attributes.len() == other_attributes.len()
                    && attributes.iter().all(|it| other_attributes.contains(it))
            }
            (own, theirs) => own == theirs,
        };
        let mut other_steps = other.walk(theirs);
        self.walk(own).all(|step| match (step, other_steps.next()) {
            (Step::Enter(own), Some(Step::Enter(theirs))) => is_same_node(own, theirs),
            (Step::Leave(_), Some(Step::Leave(_))) => true,
            _ => false,
        }) && other_steps.next().is_none()
    }
}

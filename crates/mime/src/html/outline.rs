//! Where a page leads and what it shows beside its texts.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use tabellarius_types::limits::{HTML_ADDRESSES_MAX, HTML_ADDRESSES_MAX_BYTES};

use super::style::{StyledTexts, TextStyle};
use super::urls::{self, Base, LinkTarget};

/// What a page shows and where it leads, by [`Html::outline`].
///
/// [`Html::outline`]: super::Html::outline
#[derive(Debug, Clone, PartialEq)]
pub struct Outline<'x> {
    /// Its texts. Their `is_cut` is that of all of this.
    pub texts: StyledTexts<'x>,
    /// Its links, in its order. An address without a scheme is read against the
    /// `<base>` of the page.
    pub links: Vec<PageLink>,
    /// Its pictures, in its order.
    pub pictures: Vec<PagePicture>,
}

/// What a link of a page is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// An `<a>`, around a text or a picture.
    Around,
    /// A place on a picture, whose text is not told: an `<area>`, or a link in an
    /// SVG.
    Area,
    /// Where a `<form>`, or a button of one, sends what is written in it.
    Form,
}

/// A link of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageLink {
    /// Where it leads.
    pub target: LinkTarget,
    /// What it is.
    pub kind: LinkKind,
}

/// Where the file of a picture is.
#[derive(Clone, PartialEq, Eq)]
pub enum PictureSource {
    /// On another host, at this address.
    Remote(String),
    /// In the part of the message that has this `Content-ID`.
    Part(String),
    /// In the page itself, in an address of this many bytes.
    Page(usize),
    /// It is not told: the address is in a style or in a `srcset`, or leads
    /// nowhere.
    Unknown,
}

/// Shows nothing of the address.
impl fmt::Debug for PictureSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Remote(_) => "Remote",
            Self::Part(_) => "Part",
            Self::Page(_) => "Page",
            Self::Unknown => "Unknown",
        })
    }
}

/// A picture of a page: an `<img>`, or one behind an element. Of those a style
/// sets behind elements in one another, the outermost is told.
#[derive(Debug, Clone, PartialEq)]
pub struct PagePicture {
    /// Where its file is.
    pub source: PictureSource,
    /// Whether it is behind an element.
    pub is_background: bool,
    /// The width the page gives it, in pixels; `None` when it gives none, or
    /// one that depends on something else, and for one behind an element.
    pub width: Option<f32>,
    /// The height, likewise.
    pub height: Option<f32>,
    /// The link it is in, by its place among those of the page.
    pub link: Option<usize>,
    /// How a text in its place would show.
    pub style: Arc<TextStyle>,
}

/// The links and pictures found so far, within the limits on addresses.
pub(super) struct Places {
    pub(super) links: Vec<PageLink>,
    pub(super) pictures: Vec<PagePicture>,
    base: Option<Base>,
    addresses: usize,
    room: usize,
    /// Whether one had no room: what follows is not looked at.
    pub(super) is_cut: bool,
}

impl Places {
    /// Those of a page whose `<base>` has the address `base`.
    pub(super) fn of(base: Option<&str>) -> Self {
        Self {
            links: Vec::new(),
            pictures: Vec::new(),
            base: base.and_then(Base::of),
            addresses: 0,
            room: HTML_ADDRESSES_MAX_BYTES,
            is_cut: false,
        }
    }

    /// Counts an address, `None` when there is no room for it.
    fn take(&mut self, address: &str) -> Option<()> {
        let room = self.room.checked_sub(address.len());
        if self.addresses == HTML_ADDRESSES_MAX || room.is_none() {
            self.is_cut = true;
            return None;
        }
        self.addresses += 1;
        self.room = room?;
        Some(())
    }

    /// `address` as it is read against the base of the page.
    fn whole<'a>(&self, address: &'a str) -> Cow<'a, str> {
        let whole = self.base.as_ref().and_then(|base| base.with(address));
        whole.map_or(Cow::Borrowed(address), Cow::Owned)
    }

    /// The place of the link to `address`.
    pub(super) fn link(&mut self, address: &str, kind: LinkKind) -> Option<usize> {
        if self.is_cut {
            return None;
        }
        let address = self.whole(address);
        self.take(&address)?;
        self.links.push(PageLink {
            target: LinkTarget::of(&address),
            kind,
        });
        Some(self.links.len() - 1)
    }

    /// What the `address` of a picture says.
    pub(super) fn source(&mut self, address: Option<&str>) -> PictureSource {
        let Some(address) = address else {
            return PictureSource::Unknown;
        };
        if urls::is_data(address) {
            // Its length says enough, and it is held once already.
            return PictureSource::Page(address.len());
        }
        if self.is_cut {
            return PictureSource::Unknown;
        }
        let address = self.whole(address);
        match self.take(&address) {
            Some(()) => urls::picture(&address),
            None => PictureSource::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Once there is no room for an address, no other one is taken, however short:
    /// what is told of a page is its start.
    #[test]
    fn nothing_is_taken_after_the_address_there_is_no_room_for() {
        let long = format!(
            "https://example.net/{}",
            "a".repeat(HTML_ADDRESSES_MAX_BYTES)
        );
        const SHORT: &str = "https://example.org/";
        let mut places = Places::of(None);
        assert_eq!(places.link(SHORT, LinkKind::Around), Some(0));
        assert!(matches!(
            places.source(Some(SHORT)),
            PictureSource::Remote(_)
        ));
        assert_eq!(places.link(&long, LinkKind::Around), None);
        assert_eq!(places.link(SHORT, LinkKind::Around), None);
        assert_eq!(places.source(Some(SHORT)), PictureSource::Unknown);
        assert_eq!((places.links.len(), places.is_cut), (1, true));
    }
}

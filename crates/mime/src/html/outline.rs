//! Where a page leads and what it shows beside its texts.

use std::fmt;
use std::sync::Arc;

use tabellarius_types::limits::{HTML_ADDRESSES_MAX, HTML_ADDRESSES_MAX_BYTES};

use super::style::{StyledTexts, TextStyle};
use super::urls::{self, LinkTarget};

/// What a page shows and where it leads, by [`Html::outline`].
///
/// [`Html::outline`]: super::Html::outline
#[derive(Debug, Clone, PartialEq)]
pub struct Outline<'x> {
    /// Its texts. Their `is_cut` is that of all of this.
    pub texts: StyledTexts<'x>,
    /// Its links, in its order: the `<a>` and `<area>` with an address.
    pub links: Vec<PageLink>,
    /// Its pictures, in its order.
    pub pictures: Vec<PagePicture>,
}

/// A link of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageLink {
    /// Where it leads.
    pub target: LinkTarget,
    /// Whether it is an `<area>`: a place on a picture, without a text.
    pub is_area: bool,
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
    addresses: usize,
    room: usize,
    pub(super) is_cut: bool,
}

impl Places {
    pub(super) fn new() -> Self {
        Self {
            links: Vec::new(),
            pictures: Vec::new(),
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

    /// The place of the link to `address`.
    pub(super) fn link(&mut self, address: &str, is_area: bool) -> Option<usize> {
        self.take(address)?;
        self.links.push(PageLink {
            target: LinkTarget::of(address),
            is_area,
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
        match self.take(address) {
            Some(()) => urls::picture(address),
            None => PictureSource::Unknown,
        }
    }
}

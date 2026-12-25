//! The links and the pictures of a message, and the addresses in its plain
//! texts.

use std::cmp::Reverse;
use std::fmt;

use tabellarius_mime::{LinkTarget, UrlKind};
use tabellarius_types::limits::{
    SPAM_LINK_ADDRESS_MAX_BYTES, SPAM_LINKS_MAX, SPAM_LINKS_MAX_BYTES,
};

/// The place of one letter on a screen, in pixels: what a picture is counted in,
/// beside a text.
const LETTER: f32 = 128.0;

/// The place of a picture nobody knows the size of, in pixels.
const UNKNOWN_PLACE: f32 = 300.0 * 250.0;

/// No side counts for more, in pixels: a page may state any.
const SIDE_MAX: f32 = 2_000.0;

/// The address of another host.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    /// The host a browser goes to, in the form the DNS holds; an IPv6 address
    /// has its brackets.
    pub host: String,
    /// The port, when it is not that of the scheme.
    pub port: Option<u16>,
    /// Whether something stands before an `@` in front of the host.
    pub has_user: bool,
    /// Whether that is one plain word, which looks like no host.
    pub is_user_a_word: bool,
    /// Whether the host is written so that a reader takes it for something else.
    pub is_disguised: bool,
    /// The start of the address, whole when `is_cut` is not set.
    pub url: String,
    /// Whether it goes on.
    pub is_cut: bool,
}

/// Where a link leads.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// To another host.
    Remote(Address),
    /// To a new message, by the start of this `mailto:` address.
    Mail(String),
    /// It runs a script: `javascript:` with something in it, or `vbscript:`.
    Script {
        /// Whether it is the latter, which no reader runs any more.
        is_visual_basic: bool,
    },
    /// To a page in the address itself (`data:`).
    Data,
    /// To something of the computer: any other scheme.
    Other,
}

/// Where a link stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// Around a text or a picture of a page.
    Page,
    /// On a part of a picture of a page (`<area>`, or a link in an SVG).
    Area,
    /// Where a form of a page sends what is written in it.
    Form,
    /// In a text, whose reader makes a link of it.
    Text,
}

/// A link of a message.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// Where it leads. One that leads to a place of the page, to a phone or
    /// nowhere is not told.
    pub target: Target,
    /// Where it stands.
    pub place: Place,
    /// The start of its text a reader sees, on one line. At most
    /// [`SPAM_LINK_TEXT_MAX_BYTES`](tabellarius_types::limits::SPAM_LINK_TEXT_MAX_BYTES).
    pub text: String,
    /// How much a reader sees of it, in letters: a picture counts for those its
    /// place would hold. None for a link nobody sees.
    pub seen: usize,
    /// How many times it is there.
    pub times: usize,
    /// Whether it is only in a message that is quoted, by an answer or by who
    /// forwards it.
    pub is_quoted: bool,
}

/// Where the file of a picture is.
#[derive(Clone, PartialEq, Eq)]
pub enum PictureFile {
    /// On this host.
    Remote(String),
    /// In the part at this place in
    /// [`Message::parts`](tabellarius_mime::Message::parts).
    Part(usize),
    /// In the page, in an address of this many bytes.
    Page(usize),
    /// It is not known, or not there.
    Unknown,
}

/// A picture of a page.
#[derive(Clone, PartialEq)]
pub struct Picture {
    /// Where its file is.
    pub file: PictureFile,
    /// The width the page gives it, in pixels, when it says one.
    pub width: Option<f32>,
    /// The height, likewise.
    pub height: Option<f32>,
    /// Whether it is behind something else.
    pub is_background: bool,
    /// Whether it is in a link to another host.
    pub is_linked: bool,
    /// Whether a reader sees it, once it is loaded.
    pub is_seen: bool,
}

/// Shows nothing of the address.
impl fmt::Debug for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Address")
            .field("has_user", &self.has_user)
            .field("is_disguised", &self.is_disguised)
            .finish_non_exhaustive()
    }
}

/// Shows nothing of the address.
impl fmt::Debug for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(address) => address.fmt(formatter),
            Self::Mail(_) => formatter.write_str("Mail"),
            Self::Script { is_visual_basic } => formatter
                .debug_struct("Script")
                .field("is_visual_basic", is_visual_basic)
                .finish(),
            Self::Data => formatter.write_str("Data"),
            Self::Other => formatter.write_str("Other"),
        }
    }
}

/// Shows nothing of the host.
impl fmt::Debug for PictureFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(_) => formatter.write_str("Remote"),
            Self::Part(part) => formatter.debug_tuple("Part").field(part).finish(),
            Self::Page(bytes) => formatter.debug_tuple("Page").field(bytes).finish(),
            Self::Unknown => formatter.write_str("Unknown"),
        }
    }
}

/// Shows nothing of the text.
impl fmt::Debug for Link {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Link")
            .field("target", &self.target)
            .field("place", &self.place)
            .field("seen", &self.seen)
            .field("times", &self.times)
            .field("is_quoted", &self.is_quoted)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Picture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Picture")
            .field("file", &self.file)
            .field("size", &(self.width, self.height))
            .field("is_background", &self.is_background)
            .field("is_linked", &self.is_linked)
            .field("is_seen", &self.is_seen)
            .finish()
    }
}

/// Cuts `text` to `most` bytes, and gives back what it held beyond.
fn cut(text: &mut String, most: usize) -> bool {
    let is_cut = text.len() > most;
    text.truncate(text.floor_char_boundary(most));
    text.shrink_to_fit();
    is_cut
}

impl Address {
    /// That of `url`, as [`LinkTarget`] has it.
    fn of(mut url: String, is_disguised: bool) -> Self {
        let (scheme, rest) = url.split_once("://").unwrap_or_default();
        let is_secure = scheme == "https";
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let (user, place) = authority.rsplit_once('@').unwrap_or(("", authority));
        let has_user = authority.len() > place.len() && !user.is_empty();
        let is_of_words = |letter: char| letter.is_ascii_alphanumeric() || "-_+".contains(letter);
        let is_user_a_word = has_user && user.chars().all(is_of_words);
        let (host, port) = match place.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, port.parse().ok()),
            _ => (place, None),
        };
        let port = port.filter(|&port: &u16| port != if is_secure { 443 } else { 80 });
        let host = host.to_owned();
        let is_cut = cut(&mut url, SPAM_LINK_ADDRESS_MAX_BYTES);
        Self {
            host,
            port,
            has_user,
            is_user_a_word,
            is_disguised,
            url,
            is_cut,
        }
    }
}

/// The host of `url`, as [`tabellarius_mime`] has an address of another host.
pub(super) fn host_of(url: String) -> String {
    Address::of(url, false).host
}

impl Target {
    /// What `target` is to a layer, `None` for what leads nowhere else.
    pub(super) fn of(target: LinkTarget) -> Option<Self> {
        Some(match target {
            LinkTarget::Address {
                kind: UrlKind::Remote,
                url,
                is_disguised,
            } => Self::Remote(Address::of(url, is_disguised)),
            LinkTarget::Address {
                kind: UrlKind::Mail,
                mut url,
                ..
            } => {
                cut(&mut url, SPAM_LINK_ADDRESS_MAX_BYTES);
                Self::Mail(url)
            }
            LinkTarget::Script => Self::Script {
                is_visual_basic: false,
            },
            LinkTarget::VisualBasic => Self::Script {
                is_visual_basic: true,
            },
            LinkTarget::Data => Self::Data,
            LinkTarget::Other => Self::Other,
            LinkTarget::Address { .. } | LinkTarget::IdleScript | LinkTarget::Nowhere => {
                return None;
            }
        })
    }

    fn bytes(&self) -> usize {
        match self {
            Self::Remote(address) => address.host.len() + address.url.len(),
            Self::Mail(address) => address.len(),
            Self::Script { .. } | Self::Data | Self::Other => 0,
        }
    }
}

impl Link {
    pub(super) fn memory(&self) -> usize {
        size_of::<Self>() + self.target.bytes() + self.text.len()
    }
}

impl Picture {
    pub(super) fn memory(&self) -> usize {
        let host = match &self.file {
            PictureFile::Remote(host) => host.len(),
            _ => 0,
        };
        size_of::<Self>() + host
    }

    /// The letters its place would hold.
    pub(super) fn letters(&self) -> usize {
        let side = |side: Option<f32>| side.map(|side| side.min(SIDE_MAX));
        let place = match (side(self.width), side(self.height)) {
            (Some(width), Some(height)) => width * height,
            // As wide as twice its height, or as high as half of its width.
            (Some(width), None) => width * width / 2.0,
            (None, Some(height)) => height * height * 2.0,
            (None, None) => UNKNOWN_PLACE,
        };
        letters(place)
    }
}

/// What a link on a part of a picture, or a form, is counted for.
pub(super) fn letters_of_an_area() -> usize {
    letters(UNKNOWN_PLACE)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a place is neither less than nothing nor larger than its sides allow"
)]
fn letters(place: f32) -> usize {
    (place / LETTER) as usize
}

/// The first of `all` that have room, and how many have none.
fn within<T>(all: Vec<T>, room: &mut usize, bytes: impl Fn(&T) -> usize) -> (Vec<T>, usize) {
    let count = all.len();
    let mut kept = Vec::with_capacity(count.min(SPAM_LINKS_MAX));
    for one in all {
        let Some(left) = room.checked_sub(bytes(&one)) else {
            continue;
        };
        if kept.len() == SPAM_LINKS_MAX {
            break;
        }
        *room = left;
        kept.push(one);
    }
    let left_out = count - kept.len();
    (kept, left_out)
}

/// `links` with each target of the same text once, those most seen first, and
/// how many are left out.
pub(super) fn settled(mut links: Vec<Link>, room: &mut usize) -> (Vec<Link>, usize) {
    let mut order: Vec<usize> = (0..links.len()).collect();
    let key = |at: usize| (&links[at].target, &links[at].text, links[at].place);
    order.sort_by(|&one, &other| key(one).cmp(&key(other)));
    let mut first: Option<usize> = None;
    for at in order {
        if let Some(first) = first
            && links[first].target == links[at].target
            && links[first].text == links[at].text
            && links[first].place == links[at].place
        {
            links[first].seen = links[first].seen.saturating_add(links[at].seen);
            links[first].times += links[at].times;
            links[first].is_quoted &= links[at].is_quoted;
            links[at].times = 0;
        } else {
            first = Some(at);
        }
    }
    links.retain(|link| link.times > 0);
    // The order of the message holds between those that are seen alike.
    links.sort_by_key(|link| Reverse(link.seen));
    within(links, room, |link| link.target.bytes() + link.text.len())
}

/// `pictures`, those a reader sees first and then the largest, and how many are
/// left out.
pub(super) fn largest(mut pictures: Vec<Picture>, room: &mut usize) -> (Vec<Picture>, usize) {
    pictures.sort_by_key(|picture| Reverse((picture.is_seen, picture.letters())));
    within(pictures, room, |picture| {
        picture.memory() - size_of::<Picture>()
    })
}

/// The room for the addresses of a message.
pub(super) const ROOM: usize = SPAM_LINKS_MAX_BYTES;

/// Whether `word` has an address in it: no word of a language.
pub(super) fn has_address(word: &str) -> bool {
    start_of_address(word).is_some()
}

/// Where the address in `word` starts: `http://`, `https://`, or `www.` where no
/// letter stands before.
fn start_of_address(word: &str) -> Option<usize> {
    let bytes = word.as_bytes();
    let starts = |at: usize, with: &str| {
        let there = bytes.get(at..at + with.len());
        there.is_some_and(|there| there.eq_ignore_ascii_case(with.as_bytes()))
    };
    (0..bytes.len()).find(|&at| match bytes[at] {
        b'h' | b'H' => starts(at, "http://") || starts(at, "https://"),
        b'w' | b'W' => {
            let is_apart =
                at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] > 127);
            is_apart && starts(at, "www.")
        }
        _ => false,
    })
}

/// The address in `word`, as the reader of a plain text makes a link of it: not
/// with the end of the sentence, nor with a bracket that opened before it.
fn address_in(word: &str) -> Option<&str> {
    const BRACKETS: [(char, char); 3] = [('(', ')'), ('[', ']'), ('{', '}')];
    let address = &word[start_of_address(word)?..];
    let mut never_opened = BRACKETS.map(|(open, close)| {
        let count = |bracket: char| address.matches(bracket).count();
        count(close).saturating_sub(count(open))
    });
    Some(address.trim_end_matches(|last: char| {
        let bracket = BRACKETS.iter().position(|&(_, close)| close == last);
        match bracket.map(|at| &mut never_opened[at]) {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => ".,;:!?'*_".contains(last),
        }
    }))
}

/// The addresses of other hosts a reader of `text` finds in it, each as it is
/// written and with where it leads.
pub(super) fn addresses(text: &str) -> impl Iterator<Item = (&str, Target)> {
    let words = text.split(|it: char| it.is_whitespace() || matches!(it, '<' | '>' | '"'));
    words.filter_map(|word| {
        let written = address_in(word)?;
        let has_scheme = written.starts_with(['h', 'H']);
        let target = if has_scheme {
            LinkTarget::of(written)
        } else {
            LinkTarget::of(&format!("http://{written}"))
        };
        Some((written, Target::of(target)?))
    })
}

//! The addresses of a page: read as a browser reads them, then given to the
//! caller, who says what is written.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use idna::AsciiDenyList;
use tabellarius_types::text::shows_nothing;

use super::outline::PictureSource;
use crate::transfer::Decoding;

/// What a page uses an address for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlUse {
    /// A link the reader may follow.
    Link,
    /// An image of the page.
    Image,
    /// An image a style names. Loading it may tell the sender more than an
    /// image of the page does: a sheet asks for one by the size of the window,
    /// its orientation, the density of the screen, the colours and the motion
    /// the reader prefers, whether the page is printed, and what the mouse or
    /// the keyboard is on.
    StyleImage,
}

/// The kind of an address, by its scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlKind {
    /// A place of the page itself: `#name`.
    Place,
    /// `http` or `https`: another host.
    Remote,
    /// `mailto`.
    Mail,
    /// `tel`.
    Phone,
    /// `cid`: a part of the message (RFC 2392).
    Part,
    /// `data`: an image written in the page.
    Data,
}

/// An address of a page, of a scheme that is allowed for its use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MessageUrl<'x> {
    /// What the page uses it for.
    pub usage: UrlUse,
    /// Its kind.
    pub kind: UrlKind,
    /// The address, whole: `//host/` is `https://host/` here. It has no
    /// space, no control character of ASCII, no `"`, no backtick and neither
    /// `<` nor `>`; those are percent-encoded. It may have a `'`. One of [`UrlKind::Remote`] has `://` after its
    /// scheme, no `\` before its query, and the host a browser goes to:
    /// decoded but for those characters, in the form the DNS holds, without the
    /// dot of its root, or an address in its usual form.
    pub url: &'x str,
}

impl std::fmt::Debug for MessageUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The address is what the message says.
        f.debug_struct("MessageUrl")
            .field("usage", &self.usage)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Says what a cleaned page has for each address of a message (AD-16). There
/// is no other way for an address into the page.
pub trait RewriteUrl {
    /// The address to write in the place of `url`, `None` for none.
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String>;
}

/// Keeps the links and blocks every image: a page cleaned with it asks for
/// nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockRemote;

impl RewriteUrl for BlockRemote {
    fn rewrite(&mut self, url: &MessageUrl<'_>) -> Option<String> {
        (url.usage == UrlUse::Link).then(|| url.url.to_owned())
    }
}

/// The schemes that are allowed, and whether for a link and for an image.
const SCHEMES: &[(&str, UrlKind, bool, bool)] = &[
    ("cid", UrlKind::Part, false, true),
    ("data", UrlKind::Data, false, true),
    ("http", UrlKind::Remote, true, true),
    ("https", UrlKind::Remote, true, true),
    ("mailto", UrlKind::Mail, true, false),
    ("tel", UrlKind::Phone, true, false),
];

/// The types of an image written in the page. An SVG is not one: it is a page
/// of its own.
const DATA_TYPES: &[&str] = &[
    "image/bmp",
    "image/gif",
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
];

/// Where a link leads.
#[derive(Clone, PartialEq, Eq)]
pub enum LinkTarget {
    /// An address a reader may follow, which the cleaned page keeps.
    Address {
        /// Its kind.
        kind: UrlKind,
        /// The address, as [`MessageUrl::url`] has it.
        url: String,
        /// Whether the host is written so that a reader takes it for something
        /// else: percent-encoded, as a number, in letters of another form, with
        /// characters that show nothing. A name of another script, and capital
        /// letters, are no disguise.
        is_disguised: bool,
    },
    /// `javascript:` with something to run.
    Script,
    /// `javascript:` with nothing to run, as `void(0)`.
    IdleScript,
    /// `vbscript:`.
    VisualBasic,
    /// `data:`: a page in the address itself.
    Data,
    /// Any other scheme.
    Other,
    /// Nowhere: no scheme, or a host no browser finds.
    Nowhere,
}

/// Shows nothing of the address.
impl std::fmt::Debug for LinkTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address {
                kind, is_disguised, ..
            } => f
                .debug_struct("Address")
                .field("kind", kind)
                .field("is_disguised", is_disguised)
                .finish_non_exhaustive(),
            Self::Script => f.write_str("Script"),
            Self::IdleScript => f.write_str("IdleScript"),
            Self::VisualBasic => f.write_str("VisualBasic"),
            Self::Data => f.write_str("Data"),
            Self::Other => f.write_str("Other"),
            Self::Nowhere => f.write_str("Nowhere"),
        }
    }
}

/// What `javascript:` has when it does nothing, without spaces and `;`.
const IDLE_SCRIPTS: &[&str] = &["", "//", "void(0)", "void0", "void('')", "returnfalse"];

impl LinkTarget {
    /// Where a link to `text` leads, as a browser reads it.
    ///
    /// ```
    /// use tabellarius_mime::{LinkTarget, UrlKind};
    ///
    /// let LinkTarget::Address { kind, url, is_disguised } = LinkTarget::of("//%65xample.com/a")
    /// else {
    ///     panic!("an address");
    /// };
    /// assert_eq!((kind, &*url), (UrlKind::Remote, "https://example.com/a"));
    /// assert!(is_disguised);
    /// assert_eq!(LinkTarget::of("JavaScript:void(0);"), LinkTarget::IdleScript);
    /// ```
    pub fn of(text: &str) -> Self {
        let written = as_read(text);
        if let Some(address) = allowed(&written, UrlUse::Link) {
            return Self::Address {
                kind: address.kind,
                url: address.url,
                is_disguised: address.is_disguised,
            };
        }
        let Some((scheme, rest)) = written.split_once(':') else {
            return Self::Nowhere;
        };
        let is = |known: &str| scheme.eq_ignore_ascii_case(known);
        if is("javascript") {
            // A space is percent-encoded here.
            let left = rest.replace("%20", "").replace(';', "");
            let is_idle = IDLE_SCRIPTS.iter().any(|it| left.eq_ignore_ascii_case(it));
            return if is_idle {
                Self::IdleScript
            } else {
                Self::Script
            };
        }
        if is("vbscript") {
            return Self::VisualBasic;
        }
        if is("data") {
            return Self::Data;
        }
        // Without the shape of a scheme it is a relative address.
        let is_scheme = scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|it| it.is_ascii_alphanumeric() || "+-.".contains(it));
        let is_known = SCHEMES.iter().any(|(known, ..)| is(known));
        if is_scheme && !(is_known && !is("cid")) {
            Self::Other
        } else {
            Self::Nowhere
        }
    }
}

/// What the addresses of a page that have no scheme are read against, by its
/// `<base>`.
pub(super) struct Base {
    /// `http` or `https`.
    scheme: String,
    /// The scheme, the host and the port. The user a `<base>` may name leads
    /// nowhere else, and is left out.
    origin: String,
    /// The path up to its last `/`, with it.
    folder: String,
    /// The path and the query.
    page: String,
}

/// No longer path of a [`Base`] is kept, in bytes: each link has a copy of it. Of
/// a longer one the host counts alone.
const BASE_PATH_MAX_BYTES: usize = 256;

/// The same for its host and its port: no name a browser finds is longer.
const BASE_HOST_MAX_BYTES: usize = 300;

impl Base {
    /// That of a page with a `<base>` of this address, `None` when a browser reads
    /// nothing against it.
    pub(super) fn of(address: &str) -> Option<Self> {
        let (kind, url) = read(address, UrlUse::Link)?;
        if kind != UrlKind::Remote {
            return None;
        }
        let url = url.split('#').next()?;
        let (scheme, rest) = url.split_once("://")?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, page) = rest.split_at(end);
        let host = authority.rsplit('@').next()?;
        if host.len() > BASE_HOST_MAX_BYTES {
            return None;
        }
        let page = Some(page).filter(|page| page.len() <= BASE_PATH_MAX_BYTES);
        let page = page.unwrap_or_default();
        let path = page.split('?').next().unwrap_or_default();
        let folder = path.rfind('/').map_or("/", |at| &path[..=at]);
        Some(Self {
            scheme: scheme.to_owned(),
            origin: format!("{scheme}://{host}"),
            folder: folder.to_owned(),
            page: page.to_owned(),
        })
    }

    /// The address `text` is once it is read against this one (URL standard,
    /// section 4.4). `None` when it is one by itself.
    pub(super) fn with(&self, text: &str) -> Option<String> {
        let text = as_read(text);
        // The scheme alone, without the `//`, is that of this page.
        let own = text
            .split_once(':')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(&self.scheme))
            .map(|(_, rest)| rest)
            .filter(|rest| !(rest.starts_with(['/', '\\']) && rest[1..].starts_with(['/', '\\'])));
        let has_scheme = text.split_once(':').is_some_and(|(scheme, _)| {
            scheme.starts_with(|first: char| first.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|it| it.is_ascii_alphanumeric() || "+-.".contains(it))
        });
        let rest = match own {
            Some(rest) => rest,
            None if has_scheme => return None,
            None => &text,
        };
        let mut start = rest.chars().map(|it| if it == '\\' { '/' } else { it });
        let Self { origin, page, .. } = self;
        Some(match (start.next(), start.next()) {
            (Some('/'), Some('/')) => format!("{}:{rest}", self.scheme),
            (Some('/'), _) => format!("{origin}{rest}"),
            (Some('?'), _) => {
                let path = page.split('?').next().unwrap_or_default();
                format!("{origin}{path}{rest}")
            }
            (Some('#') | None, _) => format!("{origin}{page}{rest}"),
            _ => format!("{origin}{}{rest}", self.folder),
        })
    }
}

/// Whether the address `text` holds what it is for.
pub(super) fn is_data(text: &str) -> bool {
    let shown = text.chars().filter(|it| *it > ' ');
    let mut scheme = shown.take(5).map(|it| it.to_ascii_lowercase());
    "data:".chars().all(|wanted| scheme.next() == Some(wanted))
}

/// Where the picture at the address `text` is.
pub(super) fn picture(text: &str) -> PictureSource {
    match read(text, UrlUse::Image) {
        Some((UrlKind::Remote, url)) => PictureSource::Remote(url),
        Some((UrlKind::Part, url)) => {
            let id = url.split_once(':').map_or("", |(_, id)| id);
            PictureSource::Part(String::from_utf8_lossy(&percent_decoded(id)).into_owned())
        }
        _ => PictureSource::Unknown,
    }
}

/// The address `text` gives when it is used for `usage`, with its kind.
/// `None` when it is empty, relative, or of a scheme that is not allowed.
pub(super) fn read(text: &str, usage: UrlUse) -> Option<(UrlKind, String)> {
    allowed(&as_read(text), usage).map(|address| (address.kind, address.url))
}

/// `text` as a browser takes it for an address.
fn as_read(text: &str) -> String {
    // As the URL standard has it (section 4.4): nothing up to the space
    // around, no tab and no line break anywhere.
    let trimmed = text.trim_matches(|character| character <= ' ');
    let mut url = String::with_capacity(trimmed.len());
    for character in trimmed.chars() {
        match character {
            '\t' | '\n' | '\r' => {}
            '"' | '<' | '>' | '`' | '\0'..=' ' | '\x7f' => {
                // Each is one byte in UTF-8.
                let byte = u32::from(character);
                url.push('%');
                for digit in [byte / 16, byte % 16] {
                    url.extend(char::from_digit(digit, 16).map(|digit| digit.to_ascii_uppercase()));
                }
            }
            _ => url.push(character),
        }
    }
    url
}

/// An address that is allowed.
struct Allowed {
    kind: UrlKind,
    url: String,
    /// See [`LinkTarget::Address`].
    is_disguised: bool,
}

impl Allowed {
    fn plain(kind: UrlKind, url: String) -> Self {
        Self {
            kind,
            url,
            is_disguised: false,
        }
    }
}

/// The address `url` gives, once [`as_read`], when it is allowed for `usage`.
fn allowed(url: &str, usage: UrlUse) -> Option<Allowed> {
    if url.len() > 1 && url.starts_with('#') {
        return (usage == UrlUse::Link).then(|| Allowed::plain(UrlKind::Place, url.to_owned()));
    }
    if url.starts_with(['/', '\\']) && url[1..].starts_with(['/', '\\']) {
        return remote("https", url);
    }
    let (scheme, rest) = url.split_once(':')?;
    let &(scheme, kind, in_link, in_image) = SCHEMES
        .iter()
        .find(|(known, ..)| scheme.eq_ignore_ascii_case(known))?;
    let is_allowed = match usage {
        UrlUse::Link => in_link,
        UrlUse::Image | UrlUse::StyleImage => in_image,
    };
    if !is_allowed || rest.is_empty() {
        return None;
    }
    if kind == UrlKind::Remote {
        return remote(scheme, rest);
    }
    if kind == UrlKind::Data {
        let media = rest.split([';', ',']).next()?;
        if !DATA_TYPES.iter().any(|it| media.eq_ignore_ascii_case(it)) {
            return None;
        }
    }
    Some(Allowed::plain(kind, format!("{scheme}:{rest}")))
}

/// An address of `scheme` for what follows its colon. A browser takes any
/// number of `/` and `\` before the host, none included, and a `\` for a `/`
/// up to the query.
fn remote(scheme: &str, rest: &str) -> Option<Allowed> {
    let rest = rest.trim_start_matches(['/', '\\']);
    let place = rest.find(['?', '#']).unwrap_or(rest.len());
    let (before, query) = rest.split_at(place);
    let place = before.find(['/', '\\']).unwrap_or(before.len());
    let (authority, path) = before.split_at(place);
    let (user, place) = match authority.rsplit_once('@') {
        // What is before the last one is no host.
        Some((user, place)) => (user.replace('@', "%40"), place),
        None => (String::new(), authority),
    };
    let (name, port) = match place.rsplit_once(':') {
        Some((name, port)) if !port.contains(']') => (name, port),
        _ => (place, ""),
    };
    let host = host(name)?;
    let mut url = format!("{scheme}://");
    if !matches!(user.as_str(), "" | ":") {
        url.push_str(&user);
        url.push('@');
    }
    url.push_str(&host);
    if !port.is_empty() {
        let is_number = port.bytes().all(|byte| byte.is_ascii_digit());
        let port: u16 = port.parse().ok().filter(|_| is_number)?;
        if port != if scheme == "http" { 80 } else { 443 } {
            url.push(':');
            url.push_str(&port.to_string());
        }
    }
    url.push_str(&path.replace('\\', "/"));
    url.push_str(query);
    Some(Allowed {
        kind: UrlKind::Remote,
        url,
        is_disguised: is_disguised(name, &host),
    })
}

/// Whether `written` hides from its reader that it is `host`.
fn is_disguised(written: &str, host: &str) -> bool {
    let written = written.strip_suffix(STOPS).unwrap_or(written);
    if host.starts_with('[') {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return written != host;
    }
    // Two characters some scripts need show nothing either.
    let hides =
        |it: char| it == '%' || (shows_nothing(it) && !matches!(it, '\u{200c}' | '\u{200d}'));
    let mut labels = host.split('.');
    let are_same = written.split(STOPS).all(|label| {
        labels.next().is_some_and(|it| {
            label.eq_ignore_ascii_case(it) || (it.starts_with("xn--") && !label.contains(hides))
        })
    });
    !are_same || labels.next().is_some()
}

/// What stands between two labels of a name: the full stop of Chinese and Japanese
/// is one too.
const STOPS: [char; 2] = ['.', '\u{3002}'];

/// No name of a host is longer, in bytes, however it is written. The work of
/// its conversion grows faster than its length.
const HOST_MAX_BYTES: usize = 1024;

/// The host a browser goes to for `text` (URL standard, section 3.5), without the
/// dot of the root: with it or without, it is the same one. `None` when it goes
/// nowhere.
fn host(text: &str) -> Option<String> {
    if text.len() > HOST_MAX_BYTES {
        return None;
    }
    if let Some(address) = text.strip_prefix('[') {
        let address: Ipv6Addr = address.strip_suffix(']')?.parse().ok()?;
        return Some(format!("[{address}]"));
    }
    let decoded = percent_decoded(text);
    let decoded = String::from_utf8_lossy(&decoded);
    let name = idna::domain_to_ascii_cow(decoded.as_bytes(), AsciiDenyList::URL).ok()?;
    let labels = name.strip_suffix('.').unwrap_or(&name);
    // No name of the DNS has an empty label.
    if labels.split('.').any(str::is_empty) {
        return None;
    }
    let last = labels.rsplit('.').next().unwrap_or_default();
    let is_number = !last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit());
    if is_number || number(last).is_some() {
        return ipv4(labels).map(|address| address.to_string());
    }
    // A host may have a quote, and a wildcard of the DNS answers for it. It
    // stays encoded, as everywhere in an address.
    let name = as_read(labels);
    // What is written here is read again by who takes the page.
    (name.len() <= HOST_MAX_BYTES).then_some(name)
}

/// A part of an IPv4 address: in base 16 after `0x`, in base 8 after `0`.
fn number(text: &str) -> Option<u32> {
    let (digits, base) = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&text[2..], 16),
        [b'0', _, ..] => (&text[1..], 8),
        _ => (text, 10),
    };
    if digits.is_empty() {
        return (base == 16).then_some(0);
    }
    let is_plain = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    u32::from_str_radix(digits, base).ok().filter(|_| is_plain)
}

/// An address of one to four parts, the last of which has all that is left.
fn ipv4(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<u32> = text.split('.').map(number).collect::<Option<_>>()?;
    let (&last, first) = parts.split_last()?;
    if first.len() > 3 {
        return None;
    }
    let mut address = 0_u32;
    for &part in first {
        address = address << 8 | u32::from(u8::try_from(part).ok()?);
    }
    let left = 32 - 8 * u32::try_from(first.len()).ok()?;
    if left < 32 && last >> left != 0 {
        return None;
    }
    let address = address.checked_shl(left).unwrap_or(0) | last;
    Some(Ipv4Addr::from(address))
}

/// The bytes `text` stands for, each `%` and two digits after it being one. A
/// `%` without them stands for itself.
///
/// ```
/// assert_eq!(*tabellarius_mime::percent_decoded("a%2Fb%zz"), *b"a/b%zz");
/// ```
pub fn percent_decoded(text: &str) -> Cow<'_, [u8]> {
    if !text.contains('%') {
        return Cow::Borrowed(text.as_bytes());
    }
    let digit = |byte: Option<&u8>| byte.and_then(|&byte| char::from(byte).to_digit(16));
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        let pair = digit(after.first()).zip(digit(after.get(1)));
        let escaped = pair
            .filter(|_| byte == b'%')
            .and_then(|(high, low)| u8::try_from(high * 16 + low).ok());
        decoded.push(escaped.unwrap_or(byte));
        rest = &after[if escaped.is_some() { 2 } else { 0 }..];
    }
    Cow::Owned(decoded)
}

/// The style sheet that is in `address` itself, `None` when it is elsewhere.
pub(super) fn sheet_in(address: &str) -> Option<String> {
    let address = address.trim_matches(|character| character <= ' ');
    let (scheme, rest) = address.split_once(':')?;
    let (kind, text) = rest.split_once(',')?;
    let mut words = kind.split(';').map(str::trim);
    let is_sheet =
        scheme.eq_ignore_ascii_case("data") && words.next()?.eq_ignore_ascii_case(super::CSS);
    if !is_sheet {
        return None;
    }
    let text = text.split('#').next().unwrap_or_default();
    let mut decoded = percent_decoded(text);
    if words
        .next_back()
        .is_some_and(|it| it.eq_ignore_ascii_case("base64"))
    {
        let mut bytes = Vec::new();
        let mut decoding = Decoding::new("base64", 0..decoded.len() as u64)?;
        let Ok(_) = decoding.decode(&mut decoded.as_ref(), decoded.len(), &mut bytes);
        decoded = Cow::Owned(bytes);
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(text: &str) -> Option<String> {
        read(text, UrlUse::Link).map(|(_, url)| url)
    }

    fn image(text: &str) -> Option<String> {
        read(text, UrlUse::Image).map(|(_, url)| url)
    }

    #[test]
    fn a_remote_address_is_whole_however_it_is_written() {
        for text in [
            "https://h.example/a",
            " \u{1}https://h.example/a \n",
            "HTTPS://h.example/a",
            "ht\ntps:/\t/h.example/a",
            "https:h.example/a",
            "https:\\\\h.example\\a",
            "https:////h.example/a",
            "//h.example/a",
            "\\/h.example/a",
        ] {
            assert_eq!(link(text).as_deref(), Some("https://h.example/a"), "{text}");
        }
        // A browser goes to the first host, and so does who reads this.
        assert_eq!(
            link("https://a.example\\@b.example/?\\").as_deref(),
            Some("https://a.example/@b.example/?\\")
        );
        for (text, wanted) in [
            ("https://ex%61mple.com/", "https://example.com/"),
            ("https://pay\u{ad}pal.example/", "https://paypal.example/"),
            ("https://\u{ff45}vil.example/", "https://evil.example/"),
            ("https://EVIL.example", "https://evil.example"),
            ("https://evil.example./a.", "https://evil.example/a."),
            ("https://evil.example%2E:8080", "https://evil.example:8080"),
            (
                "https://\u{4f8b}.example\u{3002}/",
                "https://xn--fsq.example/",
            ),
            (
                "https://b\u{fc}cher.example/",
                "https://xn--bcher-kva.example/",
            ),
            ("https://h.example:443/", "https://h.example/"),
            ("http://h.example:0443/", "http://h.example:443/"),
            ("https://h.example:/", "https://h.example/"),
            ("https://user:pw@h.example/", "https://user:pw@h.example/"),
            (
                "https://bank.example@h.example/",
                "https://bank.example@h.example/",
            ),
            ("https://a@b@h.example/", "https://a%40b@h.example/"),
            ("https://a\"%60b.example/", "https://a%22%60b.example/"),
            ("https://@h.example/", "https://h.example/"),
            ("http://2130706433/", "http://127.0.0.1/"),
            ("http://0x7f.1/", "http://127.0.0.1/"),
            ("http://0300.0250.1.%32/", "http://192.168.1.2/"),
            ("http://[0:0::1]:8080/", "http://[::1]:8080/"),
            (
                "https://h.example/%61\u{e9}?q=%62",
                "https://h.example/%61\u{e9}?q=%62",
            ),
        ] {
            assert_eq!(link(text).as_deref(), Some(wanted), "{text}");
        }
        assert_eq!(
            link("http://h/a b\"<>`\u{b}").as_deref(),
            Some("http://h/a%20b%22%3C%3E%60")
        );
    }

    /// Whoever writes an address between quotes, in a page or in a style, or
    /// finds one in a text, has it whole.
    #[test]
    fn nothing_that_ends_an_address_is_left_in_one() {
        let mut found = Vec::new();
        for byte in 0..=0x7f_u8 {
            for piece in [char::from(byte).to_string(), format!("%{byte:02x}")] {
                for (before, after) in [
                    ("https://", "h.example/"),
                    ("https://h", ".example/"),
                    ("https://\u{fc}", ".example/"),
                    ("https://h.example", ""),
                    ("https://u", "@h.example/"),
                    ("https://u:p", "@h.example/"),
                    ("https://h.example:", "/"),
                    ("https://h.example:8", "0/"),
                    ("https://[::1", "]/"),
                    ("https://192.0.2.1", "/"),
                    ("https://h.example/a", "b"),
                    ("https://h.example/?a", "b"),
                    ("https://h.example/#a", "b"),
                    ("mailto:a", "@h.example"),
                    ("tel:1", "2"),
                    ("cid:a", "@h.example"),
                    ("data:image/png,a", "b"),
                    ("#a", "b"),
                ] {
                    let text = format!("{before}{piece}{after}");
                    for url in [link(&text), image(&text)].into_iter().flatten() {
                        let ends = |it: char| it.is_ascii_control() || " \"<>`".contains(it);
                        if url.contains(ends) {
                            found.push((text.clone(), url));
                        }
                    }
                }
            }
        }
        assert_eq!(found, []);
    }

    #[test]
    fn a_scheme_is_allowed_for_some_uses() {
        assert_eq!(
            link("mailto:a@b?subject=c").as_deref(),
            Some("mailto:a@b?subject=c")
        );
        assert_eq!(link("TEL:+1").as_deref(), Some("tel:+1"));
        assert_eq!(link("#top").as_deref(), Some("#top"));
        assert_eq!(image("cid:a@b").as_deref(), Some("cid:a@b"));
        assert_eq!(
            image("data:image/PNG;base64,AA==").as_deref(),
            Some("data:image/PNG;base64,AA==")
        );
        for text in ["cid:a@b", "data:image/png,a", "data:text/html,a"] {
            assert_eq!(link(text), None, "{text}");
        }
        for text in [
            "mailto:a@b",
            "tel:1",
            "#a",
            "data:image/svg+xml,a",
            "data:,a",
            "data:text/html,a",
        ] {
            assert_eq!(image(text), None, "{text}");
        }
    }

    #[test]
    fn what_runs_or_leads_nowhere_is_no_address() {
        for text in [
            "",
            " ",
            "#",
            "javascript:a",
            "java\nscript:a",
            "\u{1}javascript:a",
            "java\u{1}script:a",
            " JaVaScRiPt:a",
            "vbscript:a",
            "file:///a",
            "blob:a",
            "about:blank",
            "view-source:https://a",
            "x-any:a",
            "a.html",
            "/a",
            "?a",
            "https:",
            "https://",
            "https://?a",
            "http\u{e9}://a",
            "ftp://h.example/a",
            "https://h.example:80:90/",
            "https://h.example:x/",
            "https://h.example:+80/",
            "https://h.example:65536/",
            "https://h%2fexample/",
            "https://h example/",
            "https://@/",
            "https://./",
            "https://h.example../",
            "https://h..example/",
            "https://.h.example/",
            "https://[::1/",
            "https://1.2.3.4.5/",
            "https://256.1.1.1/",
            "https://4294967296/",
            "https://a.09/",
            ":a",
        ] {
            for usage in [UrlUse::Link, UrlUse::Image, UrlUse::StyleImage] {
                assert_eq!(read(text, usage), None, "{text:?}");
            }
        }
    }

    #[test]
    fn a_link_says_what_it_does_when_it_leads_nowhere() {
        for (text, wanted) in [
            ("javascript:alert(1)", LinkTarget::Script),
            (" java\nscript:a", LinkTarget::Script),
            ("javascript:", LinkTarget::IdleScript),
            ("JavaScript: void(0) ;", LinkTarget::IdleScript),
            ("javascript:return false;", LinkTarget::IdleScript),
            ("vbscript:a", LinkTarget::VisualBasic),
            ("data:text/html,a", LinkTarget::Data),
            ("file:///a", LinkTarget::Other),
            ("cid:a@b", LinkTarget::Other),
            ("ms-word:ofe|u|https://h.example/", LinkTarget::Other),
            ("", LinkTarget::Nowhere),
            ("a.html", LinkTarget::Nowhere),
            ("/a?b=c:d", LinkTarget::Nowhere),
            ("https://", LinkTarget::Nowhere),
            ("https://h example/", LinkTarget::Nowhere),
        ] {
            assert_eq!(LinkTarget::of(text), wanted, "{text}");
        }
    }

    #[test]
    fn a_host_is_in_disguise_when_its_reader_sees_another() {
        for (text, wanted) in [
            ("https://h.example/%61?a%62", false),
            ("https://EVIL.example./", false),
            ("https://192.0.2.1./", false),
            ("https://example\u{3002}org\u{3002}/", false),
            ("https://evil.example%2e/", true),
            ("https://b\u{fc}cher.example/", false),
            ("https://\u{4f8b}\u{3048}\u{3002}example/", false),
            ("https://\u{645}\u{6cc}\u{200c}\u{62e}.example/", false),
            ("https://192.0.2.1/", false),
            ("https://[2001:DB8:0::1]/", false),
            ("https://user@h.example/", false),
            ("https://a\"b.example/", false),
            ("https://ex%61mple.com/", true),
            ("https://pay\u{ad}pal.example/", true),
            ("https://\u{ff45}vil.example/", true),
            ("https://evil\u{ff0e}example/", true),
            ("https://3221225985/", true),
            ("https://0xc0.0.2.1/", true),
        ] {
            let LinkTarget::Address { is_disguised, .. } = LinkTarget::of(text) else {
                panic!("an address: {text}");
            };
            assert_eq!(is_disguised, wanted, "{text}");
        }
    }

    #[test]
    fn an_address_that_is_read_again_is_the_same_and_in_no_disguise() {
        let letters = "\u{fc}\u{4f8b}".repeat(200);
        for host in [
            "a\"b.example",
            "a`b.example",
            "\u{fc}\"b.example",
            "ex%61mple.com",
            "3221225985",
            &"\"".repeat(HOST_MAX_BYTES / 3),
            &"\"".repeat(HOST_MAX_BYTES / 3 + 1),
            &letters,
        ] {
            let LinkTarget::Address { url, .. } = LinkTarget::of(&format!("https://{host}/"))
            else {
                assert!(host.len() > HOST_MAX_BYTES / 3, "{host}");
                continue;
            };
            let again = LinkTarget::Address {
                kind: UrlKind::Remote,
                url: url.clone(),
                is_disguised: false,
            };
            assert!(LinkTarget::of(&url) == again, "{url}");
        }
    }

    #[test]
    fn an_address_without_a_scheme_is_read_against_the_base() {
        for (base, text, wanted) in [
            (
                "https://evil.example/a/b?c#d",
                "login",
                Some("https://evil.example/a/login"),
            ),
            (
                "https://evil.example/a/b?c#d",
                "/x:y",
                Some("https://evil.example/x:y"),
            ),
            (
                "https://evil.example/a/b?c#d",
                "?e",
                Some("https://evil.example/a/b?e"),
            ),
            (
                "https://evil.example/a/b?c#d",
                "#e",
                Some("https://evil.example/a/b?c#e"),
            ),
            (
                "https://evil.example/a/b?c#d",
                " ",
                Some("https://evil.example/a/b?c"),
            ),
            (
                "https://evil.example",
                "login",
                Some("https://evil.example/login"),
            ),
            (
                "http://evil.example",
                "\\/h.example/a",
                Some("http:\\/h.example/a"),
            ),
            // One of its own scheme is no address of a host without the `//`.
            (
                "https://evil.example/a",
                "https:bank.example",
                Some("https://evil.example/bank.example"),
            ),
            ("https://evil.example/a", "http:bank.example", None),
            ("https://evil.example/a", "https://bank.example", None),
            ("https://evil.example/a", "mailto:a@b.example", None),
            ("https://evil.example/a", "javascript:run()", None),
        ] {
            let base = Base::of(base).expect("a base");
            assert_eq!(base.with(text).as_deref(), wanted, "{text}");
        }
        for text in [
            "",
            "a/b",
            "#a",
            "mailto:a@b.example",
            "data:text/html,a",
            "https://",
        ] {
            assert!(Base::of(text).is_none(), "{text}");
        }
        // Each link would have a copy of it.
        let long = "a".repeat(BASE_HOST_MAX_BYTES);
        let base = Base::of(&format!("https://{long}@h.example/a/")).expect("a base");
        assert_eq!(base.with("b").as_deref(), Some("https://h.example/a/b"));
        assert!(
            Base::of(&format!("https://h.example:{}1/", "0".repeat(300)))
                .is_none_or(|base| base.origin.len() <= "https://".len() + BASE_HOST_MAX_BYTES)
        );
        let longest = format!("/{}/", "a".repeat(BASE_PATH_MAX_BYTES - 2));
        let longer = format!("/a{longest}");
        for (path, kept) in [(&*longest, &*longest), (&*longer, "/")] {
            let base = Base::of(&format!("https://h.example{path}")).expect("a base");
            assert_eq!(base.with("x"), Some(format!("https://h.example{kept}x")));
        }
    }

    #[test]
    fn a_picture_is_elsewhere_in_the_message_or_in_the_page() {
        let remote = PictureSource::Remote("https://h.example/a".to_owned());
        assert_eq!(picture("//h.example/a"), remote);
        assert_eq!(picture("CID:a%40b"), PictureSource::Part("a@b".to_owned()));
        for text in ["", "a.png", "file:///a.png", "mailto:a@b"] {
            assert_eq!(picture(text), PictureSource::Unknown, "{text}");
        }
        for (text, wanted) in [
            ("data:,", true),
            (" DA\nta:image/png,", true),
            ("data", false),
        ] {
            assert_eq!(is_data(text), wanted, "{text}");
        }
    }

    #[test]
    fn a_host_that_is_too_long_is_none() {
        let of = |length: usize| host(&"a".repeat(length)).is_some();
        assert!(of(HOST_MAX_BYTES) && !of(HOST_MAX_BYTES + 1));
    }

    #[test]
    fn a_sheet_is_read_out_of_its_address() {
        for (text, wanted) in [
            (" data:text/css,p{a:%62}#c ", Some("p{a:b}")),
            ("DATA:Text/CSS;charset=utf-8,%zz", Some("%zz")),
            ("data:text/css;base64,cHth%4fWJ9", Some("p{a\u{39}b}")),
            ("data:text/plain,p{}", None),
            ("https://h.example/text/css,p", None),
            ("a.css", None),
        ] {
            assert_eq!(sheet_in(text).as_deref(), wanted, "{text}");
        }
    }
}

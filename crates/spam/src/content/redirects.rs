//! Where a link leads past the redirectors it names. Nothing is fetched: an
//! address in an address is read, and nothing else.

use std::borrow::Cow;

use tabellarius_mime::{Decoding, TransferEncoding, percent_decoded};
use tabellarius_types::limits::SPAM_LINK_UNWRAPPING_MAX;

use super::links::{Address, Target};

/// The hosts a redirector answers at.
enum Host {
    /// This one, and the same below `www.`.
    Is(&'static str),
    /// All those below this name.
    Below(&'static str),
}

/// Where a redirector has the address it leads to.
enum Holds {
    /// In the first of these parameters, percent-encoded.
    Parameter(&'static [&'static str]),
    /// In the parameter `u`, as Proofpoint writes it: `-` for `%` and `_` for `/`.
    ProofpointV2,
    /// In the path, between two `__`.
    ProofpointV3,
    /// In the parameter `u`, in base64 after `a1`.
    Bing,
    /// In the path, without its scheme.
    Path,
}

struct Redirector {
    host: Host,
    /// What the path starts with.
    path: &'static str,
    holds: Holds,
}

const fn at(host: &'static str, path: &'static str, holds: Holds) -> Redirector {
    Redirector {
        host: Host::Is(host),
        path,
        holds,
    }
}

const fn below(host: &'static str, path: &'static str, holds: Holds) -> Redirector {
    Redirector {
        host: Host::Below(host),
        path,
        holds,
    }
}

const GOOGLE: Holds = Holds::Parameter(&["url", "q"]);

/// Those that lead anybody to the address they are given: the search engines, the
/// large sites that warn their users, and the filters that rewrite the links of
/// the mail they pass on.
const REDIRECTORS: &[Redirector] = &[
    at("google.com", "/url", GOOGLE),
    at("google.be", "/url", GOOGLE),
    at("google.ca", "/url", GOOGLE),
    at("google.ch", "/url", GOOGLE),
    at("google.co.uk", "/url", GOOGLE),
    at("google.com.au", "/url", GOOGLE),
    at("google.com.br", "/url", GOOGLE),
    at("google.de", "/url", GOOGLE),
    at("google.es", "/url", GOOGLE),
    at("google.fr", "/url", GOOGLE),
    at("google.it", "/url", GOOGLE),
    at("google.nl", "/url", GOOGLE),
    at("google.com", "/amp/s/", Holds::Path),
    at("cdn.ampproject.org", "/c/s/", Holds::Path),
    below("cdn.ampproject.org", "/c/s/", Holds::Path),
    at(
        "googleadservices.com",
        "/pagead/",
        Holds::Parameter(&["adurl"]),
    ),
    below("g.doubleclick.net", "/", Holds::Parameter(&["adurl"])),
    at("bing.com", "/ck/a", Holds::Bing),
    at("duckduckgo.com", "/l/", Holds::Parameter(&["uddg"])),
    at("youtube.com", "/redirect", Holds::Parameter(&["q"])),
    at("l.facebook.com", "/l.php", Holds::Parameter(&["u"])),
    at("lm.facebook.com", "/l.php", Holds::Parameter(&["u"])),
    at("l.messenger.com", "/l.php", Holds::Parameter(&["u"])),
    at("l.instagram.com", "/", Holds::Parameter(&["u"])),
    at(
        "linkedin.com",
        "/redir/redirect",
        Holds::Parameter(&["url"]),
    ),
    at("out.reddit.com", "/", Holds::Parameter(&["url"])),
    at("t.umblr.com", "/redirect", Holds::Parameter(&["z"])),
    at(
        "steamcommunity.com",
        "/linkfilter/",
        Holds::Parameter(&["u", "url"]),
    ),
    at("slack-redir.net", "/link", Holds::Parameter(&["url"])),
    at("vk.com", "/away.php", Holds::Parameter(&["to"])),
    below(
        "safelinks.protection.outlook.com",
        "/",
        Holds::Parameter(&["url"]),
    ),
    at(
        "urldefense.proofpoint.com",
        "/v1/url",
        Holds::Parameter(&["u"]),
    ),
    at("urldefense.proofpoint.com", "/v2/url", Holds::ProofpointV2),
    at("urldefense.proofpoint.com", "/v3/", Holds::ProofpointV3),
    at("urldefense.com", "/v3/", Holds::ProofpointV3),
];

/// Those that give a short address in the place of any: where they lead, they
/// alone know.
const SHORTENERS: &[&str] = &[
    "bit.ly",
    "bl.ink",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "j.mp",
    "ow.ly",
    "qrco.de",
    "rb.gy",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "t.co",
    "t.ly",
    "tiny.cc",
    "tinyurl.com",
    "v.gd",
];

/// Where a link leads once what is known of redirectors is applied to it.
#[derive(Clone, PartialEq, Eq)]
pub struct Unwrapped {
    /// The last address that could be read.
    pub end: Address,
    /// Whether that one leads further, and nobody read where: there are more
    /// redirectors one in the other than
    /// [`SPAM_LINK_UNWRAPPING_MAX`], or the address was cut in the middle.
    pub is_unfinished: bool,
    /// The hosts in the parameters of each of the addresses, the last one
    /// included, which may lead there or only name them.
    pub named: Vec<String>,
    /// Those where a redirector may lead as well: it has more than one address
    /// where it looks for the one, and which it takes is its own business.
    pub rivals: Vec<String>,
}

/// Shows nothing of the hosts.
impl std::fmt::Debug for Unwrapped {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Unwrapped")
            .field("is_unfinished", &self.is_unfinished)
            .field("named", &self.named.len())
            .field("rivals", &self.rivals.len())
            .finish_non_exhaustive()
    }
}

/// Without the `www.` it may start with.
fn bare(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// Whether `host` is one that shortens addresses.
pub(super) fn is_a_shortener(host: &str) -> bool {
    SHORTENERS.contains(&bare(host))
}

/// The parameters of `url`, by their names, and whether each goes to the end of
/// it. The values are percent-encoded.
fn parameters(url: &str) -> impl Iterator<Item = (String, &str, bool)> {
    let whole = url.split('#').next().unwrap_or_default();
    let query = whole.split_once('?').map_or("", |(_, query)| query);
    let mut left = query.len();
    query.split('&').map(move |pair| {
        left = left.saturating_sub(pair.len());
        let is_last = left == 0 && whole.len() == url.len();
        left = left.saturating_sub(1);
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decoded(name), value, is_last)
    })
}

/// The path of `url`.
fn place(url: &str) -> &str {
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    rest[..end].find('/').map_or("", |at| &rest[at..end])
}

/// Whether `url` leads to more than the first page of its host.
fn has_a_place(url: &str) -> bool {
    place(url).len() > 1 || url.contains('?')
}

/// `url` with the path a browser asks for: a `..` in it takes the name before
/// away (WHATWG URL, section 4.4).
fn straight(url: &str) -> Cow<'_, str> {
    let path = place(url);
    let is = |name: &str, wanted: &str| decoded(name) == wanted;
    if !path.split('/').any(|name| is(name, ".") || is(name, "..")) {
        return Cow::Borrowed(url);
    }
    let mut names: Vec<&str> = Vec::new();
    let mut all = path.split('/').skip(1).peekable();
    while let Some(name) = all.next() {
        let is_back = is(name, "..");
        if is_back {
            names.pop();
        } else if !is(name, ".") {
            names.push(name);
            continue;
        }
        if all.peek().is_none() {
            names.push("");
        }
    }
    // Both are of one text: the path is a part of the address.
    let start = url.find("://").map_or(0, |at| at + 3);
    let start = url[start..].find('/').map_or(url.len(), |at| start + at);
    let after = &url[start + path.len()..];
    Cow::Owned(format!("{}/{}{after}", &url[..start], names.join("/")))
}

/// Whether `value` starts with the scheme of an address of the web.
fn has_scheme(value: &str) -> bool {
    ["http://", "https://"].iter().any(|scheme| {
        let start = value.get(..scheme.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })
}

/// The address a redirector leads to when it is given `value`, which needs no scheme.
fn taken_for(value: &str) -> Option<Address> {
    Address::read(value).or_else(|| {
        let host = value.split(['/', '?', '#', ':']).next()?;
        let (start, ending) = host.rsplit_once('.')?;
        let is_a_name = !start.is_empty()
            && !host.contains(char::is_whitespace)
            && ending.len() >= 2
            && ending.chars().all(char::is_alphabetic);
        is_a_name.then(|| Address::read(&format!("https://{value}")))?
    })
}

/// The host of `address`, that of a parameter, when it is one that goes on to its end.
fn host_of(address: Address, may_go_on: bool) -> Option<String> {
    let is_cut = may_go_on && place(&address.url).is_empty();
    (!is_cut).then_some(address.host)
}

/// The host of the address that `value`, a parameter, is.
fn named_by(value: &str, may_go_on: bool) -> Option<String> {
    let value = decoded(value);
    let address = has_scheme(&value).then(|| Address::read(&value))??;
    host_of(address, may_go_on)
}

/// The hosts in the parameters of `address`.
fn named_in(address: &Address) -> impl Iterator<Item = String> {
    parameters(&address.url)
        .filter_map(|(_, value, is_last)| named_by(value, address.is_cut && is_last))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn decoded(value: &str) -> String {
    text(&percent_decoded(value))
}

impl Holds {
    /// The address that `url` leads to, if it is there, and whether it goes to the
    /// end of `url`.
    fn find(&self, url: &str, path: &str) -> Option<(String, bool)> {
        let parameter = |wanted: &str| {
            let mut all = parameters(url);
            let found = all.find(|(name, value, _)| *name == wanted && !value.is_empty());
            found.map(|(_, value, is_last)| (value, is_last))
        };
        match self {
            Self::Parameter(names) => {
                let (value, is_last) = names.iter().find_map(|name| parameter(name))?;
                Some((decoded(value), is_last))
            }
            Self::ProofpointV2 => {
                let (value, is_last) = parameter("u")?;
                let value = value.replace('-', "%").replace('_', "/");
                Some((decoded(&value), is_last))
            }
            Self::ProofpointV3 => {
                let (_, rest) = url.split_once("/v3/__")?;
                let (address, is_last) = match rest.split_once("__;") {
                    Some((address, _)) => (address, false),
                    None => (rest, true),
                };
                // It writes one `/` of the two when a program put them together.
                let address = match address.split_once(":/") {
                    Some((scheme, rest)) => format!("{scheme}://{}", rest.trim_start_matches('/')),
                    None => address.to_owned(),
                };
                Some((address, is_last))
            }
            Self::Bing => {
                let (value, is_last) = parameter("u")?;
                let value = value.strip_prefix("a1")?;
                let value = value.replace('-', "+").replace('_', "/").into_bytes();
                let mut address = Vec::new();
                let mut decoding = Decoding::of(&TransferEncoding::Base64, 0..value.len() as u64);
                let Ok(_) = decoding.decode(&mut value.as_slice(), value.len(), &mut address);
                Some((text(&address), is_last))
            }
            Self::Path => {
                let (_, rest) = url.split_once(path)?;
                let has_end = rest.contains('/');
                Some((format!("https://{rest}"), !has_end))
            }
        }
    }
}

impl Holds {
    /// The other hosts than `next` that `url` has where the redirector looks for
    /// the one it leads to.
    fn rivals(&self, url: &str, next: &str, is_cut: bool) -> Vec<String> {
        let names = match self {
            Self::Parameter(names) => names,
            Self::ProofpointV2 | Self::ProofpointV3 | Self::Bing | Self::Path => return Vec::new(),
        };
        let own = parameters(url).filter(|(name, ..)| names.contains(&&**name));
        let hosts = own.filter_map(|(_, value, is_last)| {
            host_of(taken_for(&decoded(value))?, is_cut && is_last)
        });
        hosts.filter(|host| host != next).collect()
    }
}

/// What a link gives to the one that reads it.
enum Step {
    /// It is no redirector.
    End,
    /// It leads there, or to one of these hosts.
    To(Address, Vec<String>),
    /// It leads somewhere, which was cut.
    Cut,
}

fn step(address: &Address) -> Step {
    let host = bare(&address.host);
    let url = straight(&address.url);
    let path = decoded(place(&url));
    let is_at = |redirector: &&Redirector| {
        let is_host = match redirector.host {
            Host::Is(known) => host == known,
            Host::Below(known) => host
                .strip_suffix(known)
                .is_some_and(|start| start.ends_with('.')),
        };
        is_host && path.starts_with(redirector.path)
    };
    let mut known = REDIRECTORS.iter().filter(is_at).peekable();
    if known.peek().is_none() {
        return Step::End;
    }
    let found = known.find_map(|redirector| {
        let found = redirector.holds.find(&url, redirector.path)?;
        Some((found, &redirector.holds))
    });
    let Some(((next, is_last), holds)) = found else {
        // What was cut may have it.
        return if address.is_cut { Step::Cut } else { Step::End };
    };
    let is_cut = address.is_cut && is_last;
    match taken_for(&next) {
        // The name of its host may go on.
        Some(next) if is_cut && place(&next.url).is_empty() => Step::Cut,
        Some(mut next) => {
            next.is_cut |= is_cut;
            let rivals = holds.rivals(&url, &next.host, address.is_cut);
            Step::To(next, rivals)
        }
        None if is_cut => Step::Cut,
        // A redirector that is given anything else stays where it is.
        None => Step::End,
    }
}

impl Address {
    /// The address of another host that `text` is, as a browser reads it.
    ///
    /// ```
    /// use tabellarius_spam::content::Address;
    ///
    /// let link = "https://www.google.com/url?q=https%3A%2F%2Fshop.example%2Fa&sa=D";
    /// let link = Address::read(link).expect("an address");
    /// assert_eq!(link.host, "www.google.com");
    /// assert_eq!(link.unwrapped().end.host, "shop.example");
    /// ```
    pub fn read(text: &str) -> Option<Self> {
        match Target::of(tabellarius_mime::LinkTarget::of(text))? {
            Target::Remote(address) => Some(address),
            _ => None,
        }
    }

    /// Whether it leads to more than the first page of its host.
    pub(super) fn has_a_place(&self) -> bool {
        has_a_place(&self.url)
    }

    /// Where it leads past the redirectors that are known, whose addresses hold
    /// the one they lead to.
    pub fn unwrapped(&self) -> Unwrapped {
        let mut end = Cow::Borrowed(self);
        let mut is_unfinished = false;
        let (mut named, mut rivals) = (Vec::new(), Vec::new());
        for depth in 0..=SPAM_LINK_UNWRAPPING_MAX {
            match step(&end) {
                Step::End => break,
                Step::Cut => {
                    is_unfinished = true;
                    break;
                }
                Step::To(..) if depth == SPAM_LINK_UNWRAPPING_MAX => is_unfinished = true,
                Step::To(next, others) => {
                    named.extend(named_in(&end).filter(|host| *host != next.host));
                    rivals.extend(others);
                    end = Cow::Owned(next);
                }
            }
        }
        named.extend(named_in(&end));
        Unwrapped {
            named,
            rivals,
            is_unfinished,
            end: end.into_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn unwrapped(url: &str) -> Unwrapped {
        Address::read(url).expect(url).unwrapped()
    }

    fn encoded(url: &str) -> String {
        url.bytes().map(|byte| format!("%{byte:02X}")).collect()
    }

    #[test]
    fn a_known_redirector_leads_where_it_says() {
        for (url, wanted) in [
            (
                "https://www.google.com/url?sa=t&q=https://evil.example/a%3Fb&x=1",
                "https://evil.example/a?b",
            ),
            (
                "https://google.com/amp/s/evil.example/a",
                "https://evil.example/a",
            ),
            (
                "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2F&data=05",
                "https://evil.example/",
            ),
            (
                "https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_a-5Fb&d=Dw",
                "https://evil.example/a_b",
            ),
            (
                "https://urldefense.com/v3/__https://evil.example/a__;!!AAA!bbb$",
                "https://evil.example/a",
            ),
            (
                "https://urldefense.com/v3/__https:/evil.example/a__;!!AAA!bbb$",
                "https://evil.example/a",
            ),
            (
                "https://www.bing.com/ck/a?!&&p=1&u=a1aHR0cHM6Ly9ldmlsLmV4YW1wbGUvYQ&ntb=1",
                "https://evil.example/a",
            ),
            (
                "https://l.facebook.com/l.php?u=//evil.example",
                "https://evil.example",
            ),
        ] {
            let read = unwrapped(url);
            assert_eq!(read.end.url, wanted, "{url}");
            assert!(!read.is_unfinished);
        }
    }

    /// Each row of the table is reached, and by the address of its own site alone.
    #[test]
    fn every_redirector_of_the_table_is_followed() {
        for redirector in REDIRECTORS {
            let host = match redirector.host {
                Host::Is(host) => host.to_owned(),
                Host::Below(host) => format!("a.{host}"),
            };
            let address = |holds: &Holds| match holds {
                Holds::Parameter(names) => {
                    format!("?a=b&{}={}", names[0], encoded("https://end.example/"))
                }
                Holds::ProofpointV2 => "?u=https-3A__end.example_".to_owned(),
                Holds::ProofpointV3 => "__https://end.example/__;!!a".to_owned(),
                Holds::Bing => "?u=a1aHR0cHM6Ly9lbmQuZXhhbXBsZS8".to_owned(),
                Holds::Path => "end.example/".to_owned(),
            };
            let rest = format!("{}{}", redirector.path, address(&redirector.holds));
            let url = format!("https://{host}{rest}");
            assert_eq!(unwrapped(&url).end.host, "end.example", "{url}");
            for other in ["other.example", &format!("{host}.example")] {
                let url = format!("https://{other}{rest}");
                assert_eq!(unwrapped(&url).end.host, *other, "{url}");
            }
        }
        let shorteners: BTreeSet<_> = SHORTENERS.iter().collect();
        assert_eq!(shorteners.len(), SHORTENERS.len());
        assert!(is_a_shortener("www.bit.ly") && !is_a_shortener("orbit.ly"));
    }

    #[test]
    fn what_a_redirector_is_given_may_be_no_address() {
        for given in [
            "",
            "/a",
            "javascript:a",
            "mailto:a@b.example",
            "https://",
            "%00",
        ] {
            let url = format!("https://www.google.com/url?q={given}");
            let read = unwrapped(&url);
            assert_eq!(
                (&*read.end.host, read.is_unfinished),
                ("www.google.com", false),
                "{given}"
            );
        }
    }

    #[test]
    fn redirectors_one_in_the_other_are_followed_up_to_a_limit() {
        let nested = |depth: usize| {
            (0..depth).fold("https://end.example/".to_owned(), |url, _| {
                format!(
                    "https://www.google.com/url?q={}",
                    url.replace('%', "%25").replace('&', "%26")
                )
            })
        };
        let read = unwrapped(&nested(SPAM_LINK_UNWRAPPING_MAX));
        assert_eq!(
            (&*read.end.host, read.is_unfinished),
            ("end.example", false)
        );
        let read = unwrapped(&nested(SPAM_LINK_UNWRAPPING_MAX + 1));
        assert_eq!(
            (&*read.end.host, read.is_unfinished),
            ("www.google.com", true)
        );
    }

    /// A stranger who writes a long address hides no host behind its end.
    #[test]
    fn an_address_that_was_cut_is_not_read_as_whole() {
        let most = tabellarius_types::limits::SPAM_LINK_ADDRESS_MAX_BYTES;
        let start = "https://www.google.com/url?a=";
        let filler = |url: &str, cut: usize| "a".repeat(most - start.len() - url.len() + cut);
        let end = "&q=https://evil.example.org/";
        for (cut, is_unfinished) in [(0, false), (1, true), (5, true), (25, true), (27, true)] {
            let url = format!("{start}{}{end}", filler(end, cut));
            let read = unwrapped(&url);
            assert_eq!(read.is_unfinished, is_unfinished, "{cut}");
            assert_eq!(read.end.host == "evil.example.org", !is_unfinished, "{cut}");
        }
        let start = "https://h.example/?a=";
        let end = "&u=https://bank.example.org";
        let url = format!(
            "{start}{}{end}aaaa",
            "a".repeat(most - start.len() - end.len() + 4)
        );
        assert_eq!(unwrapped(&url).named, Vec::<String>::new());
    }

    #[test]
    fn the_addresses_in_the_parameters_of_any_link_are_named() {
        let url = "https://h.example/a?u=https%3A%2F%2Fbank.example%2F&v=HTTP://b.example&w=c.example#x?y=https://d.example";
        assert_eq!(unwrapped(url).named, ["bank.example", "b.example"]);
    }
}

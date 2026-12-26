//! Which part of the name of a host somebody registered.

use std::net::IpAddr;

/// The version of the lists of this module. Whoever keeps what [`registered`] gave makes it
/// again when it grows, which it does with each change of a list: a test holds them to it.
pub const VERSION: u32 = 1;

/// What a country gives as the last label but one to anybody's names, whichever
/// it is: `co` in `example.co.uk`.
pub const KINDS: &[&str] = &["ac", "co", "com", "edu", "gob", "gouv", "gov", "net", "org"];

/// The other names strangers register names under. Two hosts below one of them
/// have nothing in common.
///
/// The Public Suffix List has thousands of them and changes every week. These are the
/// ones mail has most, and what a name that is missing here costs is small: two
/// strangers pass for one.
const SHARED: &[&str] = &[
    // In the list of <https://publicsuffix.org/list/public_suffix_list.dat>, version
    // 2026-12-23_14-22-00_UTC.
    "altervista.org",
    "amplifyapp.com",
    "appspot.com",
    "asso.fr",
    "azureedge.net",
    "azurefd.net",
    "azurestaticapps.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "blogspot.com",
    "bubbleapps.io",
    "carrd.co",
    "cloudfront.net",
    "cloudfunctions.net",
    "co.com",
    "ddns.net",
    "de.com",
    "deno.dev",
    "duckdns.org",
    "dyndns.org",
    "elasticbeanstalk.com",
    "eu.com",
    "firebaseapp.com",
    "firm.in",
    "fly.dev",
    "framer.ai",
    "framer.app",
    "framer.website",
    "gitbook.io",
    "github.io",
    "gitlab.io",
    "go.jp",
    "googleapis.com",
    "herokuapp.com",
    "hopto.org",
    "lovable.app",
    "ltd.uk",
    "me.uk",
    "myshopify.com",
    "ne.jp",
    "netlify.app",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.app",
    "ngrok.io",
    "nhs.uk",
    "no-ip.org",
    "notion.site",
    "ondigitalocean.app",
    "onrender.com",
    "or.at",
    "or.jp",
    "or.kr",
    "pages.dev",
    "pantheonsite.io",
    "plc.uk",
    "r2.dev",
    "readthedocs.io",
    "repl.co",
    "replit.app",
    "s3.amazonaws.com",
    "softr.app",
    "square.site",
    "streamlit.app",
    "supabase.co",
    "surge.sh",
    "translate.goog",
    "trycloudflare.com",
    "uk.com",
    "up.railway.app",
    "vercel.app",
    "web.app",
    "web.core.windows.net",
    "webflow.io",
    "wixsite.com",
    "wixstudio.com",
    "workers.dev",
    "yolasite.com",
    // Not in it: whoever gives a place to anybody's pages below these did not ask to
    // be.
    "canva.site",
    "glitch.me",
    "godaddysites.com",
    "jimdosite.com",
    "mystrikingly.com",
    "sch.uk",
    "sharepoint.com",
    "substack.com",
    "tumblr.com",
    "webnode.page",
    "weebly.com",
    "wordpress.com",
];

/// The start of `name` before `ending` and a dot.
fn before<'n>(name: &'n str, ending: &str) -> Option<&'n str> {
    name.strip_suffix(ending)?.strip_suffix('.')
}

/// The part of `host` that somebody registered: its last two labels, or one more
/// than what is shared. An address is its own. `host` is in lower case.
///
/// ```
/// use tabellarius_types::registered::registered;
///
/// assert_eq!(registered("www.example.org"), "example.org");
/// assert_eq!(registered("shop.example.co.uk"), "example.co.uk");
/// ```
pub fn registered(host: &str) -> &str {
    if address_of(host).is_some() {
        return host;
    }
    let last_label = |name: &str| name.rfind('.').map_or(0, |at| at + 1);
    let Some(at) = host.rfind('.') else {
        return host;
    };
    let two = &host[last_label(&host[..at])..];
    let is_a_kind = |label: &str| host.len() - at == 3 && KINDS.contains(&label);
    let start = SHARED.iter().find_map(|ending| before(host, ending));
    let start = start.or_else(|| {
        let (label, _) = two.split_once('.')?;
        before(host, two).filter(|_| is_a_kind(label))
    });
    start.map_or(two, |start| &host[last_label(start)..])
}

/// What stands in `host` before the ending strangers share: `mail.example` in
/// `mail.example.org`. An address and an ending have nothing there.
///
/// ```
/// use tabellarius_types::registered::before_the_ending;
///
/// assert_eq!(before_the_ending("www.example.co.uk"), "www.example");
/// assert_eq!(before_the_ending("example.org.github.io"), "example.org");
/// ```
pub fn before_the_ending(host: &str) -> &str {
    if address_of(host).is_some() {
        return "";
    }
    let ending = registered(host).split_once('.');
    ending
        .and_then(|(_, ending)| before(host, ending))
        .unwrap_or_default()
}

/// The address `host` is, in brackets or not, when it is no name.
pub fn address_of(host: &str) -> Option<IpAddr> {
    let inside = host.strip_prefix('[').and_then(|it| it.strip_suffix(']'));
    inside.unwrap_or(host).parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_registered_below_what_strangers_share() {
        for (host, wanted) in [
            ("example.org", "example.org"),
            ("a.b.example.org", "example.org"),
            ("shop.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            ("co.uk", "co.uk"),
            ("a.b.com.br", "b.com.br"),
            ("a.t.co", "t.co"),
            ("a.co.example", "co.example"),
            ("a.b.asso.fr", "b.asso.fr"),
            ("a.b.github.io", "b.github.io"),
            ("x.blob.core.windows.net", "x.blob.core.windows.net"),
            ("taco.uk", "taco.uk"),
            ("localhost", "localhost"),
            ("192.0.2.1", "192.0.2.1"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        ] {
            assert_eq!(registered(host), wanted, "{host}");
        }
        assert!(SHARED.iter().all(|ending| ending.contains('.')));
        let mut names = SHARED.to_vec();
        names.sort_unstable();
        assert!(
            names.is_sorted_by(|one, other| one < other),
            "one is there twice"
        );
    }

    /// What was made with other lists would stay, and be compared with what these give.
    #[test]
    fn a_change_of_a_list_is_another_version() {
        let names = KINDS.iter().chain(SHARED);
        let bytes = names.flat_map(|name| name.bytes().chain(*b"\n"));
        let sum = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |sum, byte| {
            (sum ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
        assert_eq!((VERSION, sum), (1, 6_063_508_999_285_888_002));
    }

    #[test]
    fn what_is_before_an_ending_is_found() {
        for (host, wanted) in [
            ("example.org", "example"),
            ("a.example.org", "a.example"),
            ("example.org.pages.dev", "example.org"),
            ("example.org.com.co", "example.org"),
            ("github.io", "github"),
            ("localhost", ""),
            ("192.0.2.1", ""),
        ] {
            assert_eq!(before_the_ending(host), wanted, "{host}");
        }
    }
}

//! The names of hosts: which go together, and which one the text of a link shows.

use std::net::IpAddr;

use super::links::{self, Address};

/// What a country gives as the last label but one to anybody's names, whichever
/// it is: `co` in `example.co.uk`.
const KINDS: &[&str] = &["ac", "co", "com", "edu", "gob", "gouv", "gov", "net", "org"];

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

/// The domains where anybody gets an address for the asking. Mail from one of them
/// says nothing of what the next sender there is.
///
/// Nobody has a list of all of them. What a name that is missing costs is that its
/// users answer for each other.
const MAIL_OF_ANYBODY: &[&str] = &[
    "126.com",
    "139.com",
    "163.com",
    "abv.bg",
    "aim.com",
    "alice.it",
    "aliyun.com",
    "anonaddy.me",
    "aol.com",
    "att.net",
    "bbox.fr",
    "bellsouth.net",
    "bigpond.com",
    "bk.ru",
    "bluewin.ch",
    "bol.com.br",
    "btinternet.com",
    "centrum.cz",
    "charter.net",
    "comcast.net",
    "cox.net",
    "daum.net",
    "disroot.org",
    "docomo.ne.jp",
    "duck.com",
    "email.com",
    "email.cz",
    "ezweb.ne.jp",
    "fastmail.com",
    "fastmail.fm",
    "foxmail.com",
    "free.fr",
    "freenet.de",
    "gmail.com",
    "googlemail.com",
    "hanmail.net",
    "hey.com",
    "home.nl",
    "icloud.com",
    "inbox.lv",
    "inbox.ru",
    "interia.pl",
    "kpnmail.nl",
    "laposte.net",
    "libero.it",
    "list.ru",
    "live.co.uk",
    "live.com",
    "live.fr",
    "live.nl",
    "mac.com",
    "mail.com",
    "mail.ru",
    "mailbox.org",
    "me.com",
    "mozmail.com",
    "msn.com",
    "naver.com",
    "neuf.fr",
    "numericable.fr",
    "o2.pl",
    "onet.pl",
    "optusnet.com.au",
    "orange.fr",
    "passport.com",
    "pm.me",
    "posteo.de",
    "privaterelay.appleid.com",
    "proton.me",
    "protonmail.ch",
    "protonmail.com",
    "qq.com",
    "rambler.ru",
    "rediffmail.com",
    "riseup.net",
    "rocketmail.com",
    "rogers.com",
    "sapo.pt",
    "sbcglobal.net",
    "seznam.cz",
    "sfr.fr",
    "shaw.ca",
    "simplelogin.com",
    "sina.com",
    "skynet.be",
    "softbank.ne.jp",
    "sohu.com",
    "sympatico.ca",
    "t-online.de",
    "talktalk.net",
    "telenet.be",
    "terra.com.br",
    "tin.it",
    "tiscali.it",
    "tuta.com",
    "tuta.io",
    "tutanota.com",
    "tutanota.de",
    "ukr.net",
    "uol.com.br",
    "verizon.net",
    "videotron.ca",
    "virgilio.it",
    "virginmedia.com",
    "vp.pl",
    "wanadoo.fr",
    "web.de",
    "wp.pl",
    "xs4all.nl",
    "ya.ru",
    "yandex.com",
    "yandex.ru",
    "yeah.net",
    "ymail.com",
    "ziggo.nl",
    "zoho.com",
    "zohomail.com",
];

/// Those that have a domain in many countries, by its first label. Somebody else's
/// that begins the same is taken for one, which only asks more of its users.
const MAIL_OF_ANYBODY_ANYWHERE: &[&str] = &["gmx", "hotmail", "outlook", "yahoo"];

/// Whether anybody can have an address at `domain`, or at one above it: what one
/// sender there does is nothing the others answer for. `domain` is in lower case.
///
/// ```
/// use tabellarius_spam::content::is_mail_of_anybody;
///
/// assert!(is_mail_of_anybody("gmail.com") && is_mail_of_anybody("yahoo.co.uk"));
/// assert!(!is_mail_of_anybody("example.org"));
/// ```
pub fn is_mail_of_anybody(domain: &str) -> bool {
    let is_below = |listed: &&str| domain == *listed || before(domain, listed).is_some();
    let first = registered(domain).split('.').next().unwrap_or_default();
    MAIL_OF_ANYBODY.iter().any(is_below) || MAIL_OF_ANYBODY_ANYWHERE.contains(&first)
}

/// The start of `name` before `ending` and a dot.
fn before<'n>(name: &'n str, ending: &str) -> Option<&'n str> {
    name.strip_suffix(ending)?.strip_suffix('.')
}

/// The part of `host` that somebody registered: its last two labels, or one more
/// than what is shared. An address is its own.
pub(crate) fn registered(host: &str) -> &str {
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

/// Whether both are hosts of the same, by what was registered.
pub(super) fn are_related(one: &str, other: &str) -> bool {
    registered(one) == registered(other)
}

/// The address `host` is, when it is no name.
pub(super) fn address_of(host: &str) -> Option<IpAddr> {
    let inside = host.strip_prefix('[').and_then(|it| it.strip_suffix(']'));
    inside.unwrap_or(host).parse().ok()
}

/// Whether `address` is of the network of its reader, such as that of a printer
/// that sends its reports.
pub(super) fn is_near(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
        }
    }
}

/// The endings of a name that alone, with nothing around it, is that of a site to
/// its reader. None is one that files, programs or sentences end with: `main.go`,
/// `ASP.NET`, `foo.cc` and `Notes.app` are no sites. So a deceiving `bank.net`
/// alone is not told, while `www.bank.net` and `bank.net/login` are.
const ALONE: &[&str] = &[
    "at", "au", "bank", "be", "biz", "ca", "ch", "cloud", "club", "cn", "com", "de", "dk", "edu",
    "es", "eu", "fi", "fr", "gov", "icu", "ie", "it", "jp", "nl", "online", "org", "pl", "ru",
    "se", "shop", "site", "store", "uk", "xyz",
];

/// Those that are one with a path behind it, beside [`ALONE`] and those of
/// countries.
const WITH_A_PATH: &[&str] = &["app", "info", "live", "net", "news", "pro", "tech", "top"];

/// The endings of two letters that are those of files, whatever is behind.
const FILES: &[&str] = &[
    "ai", "cc", "cs", "go", "gz", "js", "md", "ps", "py", "rs", "sh", "ts", "vb",
];

/// What the names of files start with that end as those of sites do, before the code
/// of a language or not: `messages.fr`, `README.it`, `build.pl`.
const STARTS_OF_FILES: &[&str] = &[
    "build",
    "changelog",
    "config",
    "default",
    "faq",
    "help",
    "index",
    "install",
    "labels",
    "license",
    "locale",
    "main",
    "messages",
    "readme",
    "script",
    "setup",
    "strings",
    "test",
    "translations",
];

/// The address the text of a link shows to its reader, if it shows one: one that
/// starts with `http://`, `https://` or `www.`, or the name of a host alone, which
/// may have a path. What stands around it and is no letter nor digit, such as an
/// arrow or a bracket, is no part of it.
pub(super) fn shown_in(text: &str) -> Option<Address> {
    let address = |target: links::Target| match target {
        links::Target::Remote(address) => Some(address),
        _ => None,
    };
    if let Some((_, target)) = links::addresses(text).next() {
        return address(target);
    }
    let name = text.trim_matches(|it: char| !it.is_alphanumeric());
    if name.contains(char::is_whitespace) {
        return None;
    }
    let end = name.find(['/', '?', '#']).unwrap_or(name.len());
    let has_a_path = name[end..].starts_with('/');
    let host = &name[..end];
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    let (start, ending) = host.rsplit_once('.')?;
    let ending = ending.to_ascii_lowercase();
    let ending = ending.as_str();
    let is_of_a_country = || ending.len() == 2 && ending.bytes().all(|it| it.is_ascii_lowercase());
    let is_a_file = || {
        STARTS_OF_FILES
            .iter()
            .any(|it| it.eq_ignore_ascii_case(start))
    };
    // Below what a country gives to anybody's names: `bank.com.br`.
    let kind = || {
        start
            .rsplit_once('.')
            .map(|(_, kind)| kind.to_ascii_lowercase())
    };
    let is_of_a_kind = || is_of_a_country() && kind().is_some_and(|it| KINDS.contains(&&*it));
    let is_a_site = ALONE.contains(&ending) && (has_a_path || !is_a_file())
        || is_of_a_kind()
        || has_a_path
            && (WITH_A_PATH.contains(&ending) || is_of_a_country() && !FILES.contains(&ending));
    if !is_a_site || host.contains('@') || start.len() < 2 {
        return None;
    }
    Address::read(&format!("http://{name}"))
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
        assert!(are_related("www.bank.example", "bank.example"));
        assert!(!are_related("bank.example", "bank.example.evil.example"));
        assert!(!are_related("a.co.uk", "b.co.uk") && !are_related("192.0.2.1", "198.0.2.1"));
        assert!(SHARED.iter().all(|ending| ending.contains('.')));
        let mut names = SHARED.to_vec();
        names.sort_unstable();
        assert!(
            names.is_sorted_by(|one, other| one < other),
            "one is there twice"
        );
    }

    #[test]
    fn whoever_gives_addresses_to_anybody_is_known() {
        assert!(MAIL_OF_ANYBODY.is_sorted() && MAIL_OF_ANYBODY_ANYWHERE.is_sorted());
        for listed in MAIL_OF_ANYBODY {
            assert!(is_mail_of_anybody(listed), "{listed}");
            assert!(is_mail_of_anybody(&format!("mail.{listed}")));
            assert!(!is_mail_of_anybody(&format!("not{listed}")), "{listed}");
        }
        for name in MAIL_OF_ANYBODY_ANYWHERE {
            assert!(is_mail_of_anybody(&format!("{name}.fr")));
            assert!(is_mail_of_anybody(&format!("{name}.co.uk")));
            assert!(!is_mail_of_anybody(&format!("{name}.example.org")));
        }
    }

    #[test]
    fn a_text_shows_a_host_when_its_reader_takes_it_for_one() {
        for (text, wanted) in [
            ("https://bank.example/login", Some("bank.example")),
            ("Go to www.bank.example now", Some("www.bank.example")),
            ("bank.com", Some("bank.com")),
            ("(Bank.COM/login)", Some("bank.com")),
            ("bank.co.uk", Some("bank.co.uk")),
            ("bank.com.br", Some("bank.com.br")),
            ("Bank.COM.hk", Some("bank.com.hk")),
            ("bank.pl", Some("bank.pl")),
            ("bank.ca", Some("bank.ca")),
            ("index.fr/login", Some("index.fr")),
            ("index.com/login", Some("index.com")),
            ("bank.fr.", Some("bank.fr")),
            ("https://bank.example@evil.example/", Some("evil.example")),
            ("Click here", None),
            ("\u{bb} bank.com", Some("bank.com")),
            ("bank.com/login?id=3", Some("bank.com")),
            ("bank.com?a@b", Some("bank.com")),
            ("bank.com:8080/", Some("bank.com")),
            ("www.bank.net", Some("www.bank.net")),
            ("bank.net/login", Some("bank.net")),
            ("bank.pt/login", Some("bank.pt")),
            ("bank.info/login", Some("bank.info")),
            // What is lost so that no file and no product is taken for a site.
            ("bank.net", None),
            ("bank.pt", None),
            ("bank.info", None),
            ("bank.ai/login", None),
            ("main.go", None),
            ("src/main.go", None),
            ("main.go/", None),
            ("ASP.NET", None),
            ("Node.js", None),
            ("foo.cc", None),
            ("e.com", None),
            ("Notes.app", None),
            ("you@bank.com", None),
            ("bank.com:a", None),
            ("report.pdf", None),
            ("messages.fr", None),
            ("strings.es", None),
            ("README.it", None),
            ("lang/messages.fr", None),
            ("com.br", None),
            ("setup.sh", None),
            ("M.Dupont", None),
            ("e.g", None),
            ("12.50", None),
            ("see bank.com", None),
            ("https://very-long-name\u{2026}", None),
            ("", None),
        ] {
            let host = shown_in(text).map(|address| address.host);
            assert_eq!(host.as_deref(), wanted, "{text}");
        }
    }

    #[test]
    fn the_devices_of_a_house_are_near() {
        let near = |host| is_near(address_of(host).expect(host));
        assert!(near("192.168.1.2") && near("10.0.0.1") && near("[fe80::1]") && near("[fd00::1]"));
        assert!(near("[::ffff:10.0.0.1]") && !near("192.0.2.1") && !near("[2001:db8::1]"));
        assert_eq!(address_of("example.org"), None);
    }
}

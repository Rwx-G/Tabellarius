//! What the settings of the section `acme` may hold.

use std::collections::BTreeSet;
use std::sync::Arc;

use hyper::Uri;
use tabellarius_crypto::SigningKeyType;
use tabellarius_types::host::DomainName;

use crate::dns01::RECORD_LABEL;

/// The certification authority asked when nobody set another: Let's
/// Encrypt.
pub const DEFAULT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// The type of the keys of the certificates when nobody set another: the
/// one every client of TLS 1.2 verifies.
pub const DEFAULT_KEY_TYPE: SigningKeyType = SigningKeyType::EcdsaP256;

/// The settings in use, as the Operator wrote them.
#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    /// The address a certification authority may write to; empty while
    /// nobody set one, and then none is contacted.
    pub contact: String,
    /// The URL of the directory of the certification authority.
    pub directory: String,
    /// The type of the keys of the certificates, by its name.
    pub key_type: String,
    /// The names verified through a DNS record somebody publishes, separated
    /// by commas.
    pub dns_names: String,
}

impl Settings {
    /// The names of [`Settings::dns_names`].
    pub(crate) fn dns_names(&self) -> BTreeSet<DomainName> {
        // The setting accepts nothing that is not a name.
        let names = names_in(&self.dns_names).map(DomainName::parse);
        names.filter_map(Result::ok).collect()
    }
}

/// Gives the settings in use at the moment it is called.
pub type SettingsSource = Arc<dyn Fn() -> Settings + Send + Sync>;

/// Whether `text` is a contact: empty, or one address and nothing a
/// `mailto` URL would read otherwise (RFC 3986, section 2).
pub fn allows_contact(text: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b".!$'*+-/=_~".contains(&byte);
    text.is_empty()
        || text.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.len() <= 64
                && local.bytes().all(allowed)
                && DomainName::parse(domain).is_ok()
        })
}

/// What [`allows_contact`] accepts, in words.
pub fn describe_contact() -> String {
    "one e-mail address, or nothing".to_owned()
}

/// Whether `text` is the URL of a directory: HTTPS, on a named host.
pub fn allows_directory(text: &str) -> bool {
    !text.contains('#') && text.parse().is_ok_and(|uri| host_of(&uri).is_some())
}

/// What [`allows_directory`] accepts, in words.
pub fn describe_directory() -> String {
    "a URL that starts with https:// and names a host".to_owned()
}

/// The host and the port `uri` names, when it is one the server may contact:
/// HTTPS, with a name and no user.
pub(crate) fn host_of(uri: &Uri) -> Option<(DomainName, u16)> {
    let authority = uri.authority()?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return None;
    }
    let host = DomainName::parse(authority.host()).ok()?;
    let port = match authority.port() {
        Some(port) => port.as_u16(),
        // `host:` and a number out of range have none either.
        None if authority.as_str() == authority.host() => 443,
        None => return None,
    };
    Some((host, port))
}

/// Whether `text` names a type of key.
pub fn allows_key_type(text: &str) -> bool {
    SigningKeyType::from_name(text).is_some()
}

/// What [`allows_key_type`] accepts, in words.
pub fn describe_key_type() -> String {
    let names: Vec<_> = SigningKeyType::ALL
        .iter()
        .map(|key_type| key_type.name())
        .collect();
    names.join(" or ")
}

/// The names `text` lists.
fn names_in(text: &str) -> impl Iterator<Item = &str> {
    let listed = (!text.trim().is_empty()).then(|| text.split(',').map(str::trim));
    listed.into_iter().flatten()
}

/// Whether `text` lists names to verify through a DNS record: none, or each
/// of them once, short enough for the record to have a name.
pub fn allows_dns_names(text: &str) -> bool {
    let mut listed = BTreeSet::new();
    let has_a_record =
        |name: &DomainName| RECORD_LABEL.len() + 1 + name.as_str().len() <= DomainName::MAX_LEN;
    names_in(text).all(|name| {
        let name = DomainName::parse(name).ok().filter(has_a_record);
        name.is_some_and(|name| listed.insert(name))
    })
}

/// What [`allows_dns_names`] accepts, in words.
pub fn describe_dns_names() -> String {
    let longest = DomainName::MAX_LEN - RECORD_LABEL.len() - 1;
    format!(
        "host names separated by commas, each once and of at most {longest} characters, or nothing"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_is_one_address_or_nothing() {
        for contact in ["", "admin@example.com", "first.last+acme@example.com"] {
            assert!(allows_contact(contact), "{contact}");
        }
        for other in [
            "admin",
            "@example.com",
            "admin@",
            "admin@localhost",
            "mailto:admin@example.com",
            "admin@example.com,other@example.com",
            "admin@example.com?subject=x",
            "a b@example.com",
            "a%40b@example.com",
            "a#b@example.com",
            "a^b@example.com",
            "a`b@example.com",
            "a{b@example.com",
            "a|b@example.com",
            "a}b@example.com",
            "admin@example.com\n",
        ] {
            assert!(!allows_contact(other), "{other}");
        }
    }

    #[test]
    fn a_directory_is_an_https_url_with_a_named_host() {
        for (url, host, port) in [
            (DEFAULT_DIRECTORY, "acme-v02.api.letsencrypt.org", 443),
            (
                "https://acme.example.com:14000/dir",
                "acme.example.com",
                14000,
            ),
        ] {
            assert!(allows_directory(url), "{url}");
            let uri = url.parse().expect("a URL");
            let host = DomainName::parse(host).expect("a name");
            assert_eq!(host_of(&uri), Some((host, port)));
        }
        for other in [
            "",
            "acme.example.com",
            "/directory",
            "http://acme.example.com/directory",
            "https://192.0.2.1/directory",
            "https://[2001:db8::1]/directory",
            "https://localhost/directory",
            "https://user@acme.example.com/directory",
            "https://acme.example.com:99999/directory",
            "https://acme.example.com/directory#fragment",
            "https://acme example.com/",
        ] {
            assert!(!allows_directory(other), "{other}");
        }
    }

    #[test]
    fn names_to_verify_through_the_dns_are_listed_once_each() {
        let of_length = |length: usize| {
            let end = ".example.org";
            let labels = "a.".repeat(length.div_ceil(2));
            let start = length - end.len();
            format!(
                "{}b{end}",
                &labels[labels.len() - start - 1..labels.len() - 2]
            )
        };
        let longest = DomainName::MAX_LEN - "_acme-challenge.".len();
        assert_eq!(of_length(longest).len(), longest);
        assert!(allows_dns_names(&of_length(longest)));
        assert!(describe_dns_names().contains(&longest.to_string()));
        for (text, names) in [
            ("", vec![]),
            (" ", vec![]),
            ("imap.example.org", vec!["imap.example.org"]),
            (
                "Imap.example.org, mail.example.com",
                vec!["imap.example.org", "mail.example.com"],
            ),
        ] {
            assert!(allows_dns_names(text), "{text}");
            let settings = Settings {
                contact: String::new(),
                directory: String::new(),
                key_type: String::new(),
                dns_names: text.to_owned(),
            };
            let read = settings.dns_names();
            assert_eq!(
                read.iter().map(DomainName::as_str).collect::<Vec<_>>(),
                names
            );
        }
        for other in [
            ",",
            "imap.example.org,",
            "imap.example.org mail.example.com",
            "imap.example.org,IMAP.example.org",
            "*.example.org",
            "192.0.2.1",
            &of_length(DomainName::MAX_LEN),
            &of_length(longest + 1),
        ] {
            assert!(!allows_dns_names(other), "{other}");
        }
    }

    #[test]
    fn every_type_of_key_can_be_chosen_and_is_named() {
        for key_type in SigningKeyType::ALL {
            assert!(allows_key_type(key_type.name()));
            assert!(describe_key_type().contains(key_type.name()));
        }
        assert!(!allows_key_type("rsa-2048"));
    }
}

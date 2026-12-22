//! The names of the server in the DNS, and the one set of them that routing,
//! certificates and DNS checks share (AD-16).
//!
//! A set is a value: whoever derives it publishes a new one, and a holder
//! compares it with the one it had.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The longest name of the DNS in characters, without its final dot.
const NAME_MAX_LEN: usize = 253;
const LABEL_MAX_LEN: usize = 63;

const CONTENT_LABEL: &str = "content";
const MTA_STS_LABEL: &str = "mta-sts";
const AUTOCONFIG_LABEL: &str = "autoconfig";

/// A host or domain name: lowercase, in the form the DNS holds, of two
/// labels or more, without a final dot.
///
/// ```
/// use tabellarius_types::host::DomainName;
///
/// let name = DomainName::parse("Mail.Example.org.").expect("a name");
/// assert_eq!(name.as_str(), "mail.example.org");
/// assert!(DomainName::parse("192.0.2.1").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName(String);

/// Why a text is not a [`DomainName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDomainName {
    /// It is longer than a name can be.
    #[error("a name has at most {NAME_MAX_LEN} characters")]
    TooLong,
    /// It has one label, or none.
    #[error("a name has at least two labels joined by a dot")]
    OneLabel,
    /// A label is empty or too long.
    #[error("each label of a name has 1 to {LABEL_MAX_LEN} characters")]
    LabelLength,
    /// A label holds another character, or a hyphen at an end.
    #[error("a label holds letters, digits and hyphens, with no hyphen at either end")]
    LabelCharacter,
    /// The last label is a number, as in an IP address.
    #[error("the last label of a name is not a number")]
    NumericEnd,
}

impl DomainName {
    /// Reads `text`, in any case and with or without its final dot.
    pub fn parse(text: &str) -> Result<Self, InvalidDomainName> {
        let name = text.strip_suffix('.').unwrap_or(text);
        if name.len() > NAME_MAX_LEN {
            return Err(InvalidDomainName::TooLong);
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > LABEL_MAX_LEN {
                return Err(InvalidDomainName::LabelLength);
            }
            let allowed = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
            if !label.bytes().all(allowed) || label.starts_with('-') || label.ends_with('-') {
                return Err(InvalidDomainName::LabelCharacter);
            }
        }
        let (_, last) = name.rsplit_once('.').ok_or(InvalidDomainName::OneLabel)?;
        if last.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(InvalidDomainName::NumericEnd);
        }
        Ok(Self(name.to_ascii_lowercase()))
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the name is below `parent`, and not `parent` itself.
    pub fn is_below(&self, parent: &Self) -> bool {
        self.0
            .strip_suffix(parent.as_str())
            .is_some_and(|start| start.ends_with('.'))
    }

    /// The name `label` has below this one.
    fn child(&self, label: &str) -> Result<Self, InvalidDomainName> {
        Self::parse(&format!("{label}.{self}"))
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a name of the server serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostRole {
    /// The host mail is exchanged with, which also serves the web until a
    /// web host of its own can be set (epic 7).
    Mail,
    /// The content of messages, on an origin of its own.
    Content,
    /// The MTA-STS policy of a Hosted domain.
    MtaSts,
    /// The settings mail clients look for in a Hosted domain.
    Autoconfig,
    /// A name mail clients of a Hosted domain connect to.
    Client,
}

/// One name of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// What it serves.
    pub role: HostRole,
    /// The Hosted domain it belongs to; none for a name of the server
    /// itself.
    pub domain: Option<DomainName>,
}

/// Every name the server answers to.
///
/// ```
/// use tabellarius_types::host::{DomainName, HostRole, HostSet};
///
/// let name = |text| DomainName::parse(text).expect("a name");
/// let mut hosts = HostSet::new(name("mail.example.com")).expect("short enough");
/// hosts.add_domain(&name("example.org"), &[].into()).expect("short enough");
/// let host = hosts.get(&name("mta-sts.example.org")).expect("derived");
/// assert_eq!(host.role, HostRole::MtaSts);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSet {
    mail_host: DomainName,
    hosts: BTreeMap<DomainName, Host>,
}

impl HostSet {
    /// The names of a server without a Hosted domain; refused when a name
    /// derived from `mail_host` is too long.
    pub fn new(mail_host: DomainName) -> Result<Self, InvalidDomainName> {
        let server = |role| Host { role, domain: None };
        let hosts = BTreeMap::from([
            (mail_host.child(CONTENT_LABEL)?, server(HostRole::Content)),
            (mail_host.clone(), server(HostRole::Mail)),
        ]);
        Ok(Self { mail_host, hosts })
    }

    /// Adds the names of the Hosted domain `domain`, `clients` among them. A
    /// name the set has already keeps what it serves. Refused, changing
    /// nothing, when a name derived from `domain` is too long.
    pub fn add_domain(
        &mut self,
        domain: &DomainName,
        clients: &BTreeSet<DomainName>,
    ) -> Result<(), InvalidDomainName> {
        let derived = [
            (domain.child(MTA_STS_LABEL)?, HostRole::MtaSts),
            (domain.child(AUTOCONFIG_LABEL)?, HostRole::Autoconfig),
        ];
        let clients = clients
            .iter()
            .map(|client| (client.clone(), HostRole::Client));
        for (name, role) in derived.into_iter().chain(clients) {
            self.hosts.entry(name).or_insert_with(|| Host {
                role,
                domain: Some(domain.clone()),
            });
        }
        Ok(())
    }

    /// The host mail is exchanged with.
    pub fn mail_host(&self) -> &DomainName {
        &self.mail_host
    }

    /// What `name` is, when it is a name of the server.
    pub fn get(&self, name: &DomainName) -> Option<&Host> {
        self.hosts.get(name)
    }

    /// Every name, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&DomainName, &Host)> {
        self.hosts.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
    }

    /// A name of exactly `len` characters.
    fn name_of(len: usize) -> String {
        let labels = "a.".repeat(len / 2);
        if len.is_multiple_of(2) {
            format!("b{}", &labels[..len - 1])
        } else {
            format!("{labels}a")
        }
    }

    #[test]
    fn a_name_is_read_in_the_form_the_dns_holds() {
        for (text, read) in [
            ("example.org", "example.org"),
            ("EXAMPLE.Org.", "example.org"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("1.2.3.a4", "1.2.3.a4"),
        ] {
            assert_eq!(name(text).as_str(), read);
        }
        let label = "a".repeat(LABEL_MAX_LEN);
        assert_eq!(
            name(&format!("{label}.org")).as_str().len(),
            label.len() + 4
        );
        assert_eq!(name(&name_of(NAME_MAX_LEN)).as_str().len(), NAME_MAX_LEN);
    }

    #[test]
    fn what_is_not_a_name_is_refused_with_its_rule() {
        use InvalidDomainName::{LabelCharacter, LabelLength, NumericEnd, OneLabel, TooLong};
        let long_label = format!("{}.org", "a".repeat(LABEL_MAX_LEN + 1));
        let long_name = name_of(NAME_MAX_LEN + 1);
        for (text, rule) in [
            ("", LabelLength),
            (".", LabelLength),
            ("example", OneLabel),
            ("example.", OneLabel),
            ("example..org", LabelLength),
            (".example.org", LabelLength),
            ("example.org..", LabelLength),
            (&long_label, LabelLength),
            (&long_name, TooLong),
            ("-a.example", LabelCharacter),
            ("a-.example", LabelCharacter),
            ("a_b.example", LabelCharacter),
            ("a b.example", LabelCharacter),
            ("*.example.org", LabelCharacter),
            ("b\u{fc}cher.example", LabelCharacter),
            ("192.0.2.1", NumericEnd),
        ] {
            assert_eq!(DomainName::parse(text), Err(rule), "{text}");
        }
    }

    #[test]
    fn below_is_by_whole_labels() {
        let parent = name("example.org");
        assert!(name("imap.example.org").is_below(&parent));
        assert!(name("a.b.example.org").is_below(&parent));
        assert!(!parent.is_below(&parent));
        assert!(!name("notexample.org").is_below(&parent));
        assert!(!name("example.org.example").is_below(&parent));
    }

    #[test]
    fn the_set_holds_the_names_of_the_server_and_of_each_domain() {
        let mut hosts = HostSet::new(name("mail.example.com")).expect("short enough");
        let domain = name("example.org");
        hosts
            .add_domain(&domain, &[name("imap.example.org")].into())
            .expect("short enough");
        let of_domain = |role| (role, Some(&domain));
        let read: Vec<_> = hosts
            .iter()
            .map(|(name, host)| (name.as_str(), (host.role, host.domain.as_ref())))
            .collect();
        assert_eq!(
            read,
            [
                ("autoconfig.example.org", of_domain(HostRole::Autoconfig)),
                ("content.mail.example.com", (HostRole::Content, None)),
                ("imap.example.org", of_domain(HostRole::Client)),
                ("mail.example.com", (HostRole::Mail, None)),
                ("mta-sts.example.org", of_domain(HostRole::MtaSts)),
            ]
        );
        assert_eq!(hosts.mail_host(), &name("mail.example.com"));
        assert_eq!(hosts.get(&domain), None);
    }

    #[test]
    fn a_name_the_set_has_keeps_what_it_serves() {
        let mail_host = name("mail.example.com");
        let mut hosts = HostSet::new(mail_host.clone()).expect("short enough");
        hosts
            .add_domain(&name("example.com"), &[mail_host.clone()].into())
            .expect("short enough");
        let host = hosts.get(&mail_host).expect("in the set");
        assert_eq!((host.role, &host.domain), (HostRole::Mail, &None));
    }

    #[test]
    fn a_name_whose_derived_names_are_too_long_is_refused_and_changes_nothing() {
        let room = |label: &str| NAME_MAX_LEN - label.len() - 1;
        assert!(HostSet::new(name(&name_of(room(CONTENT_LABEL)))).is_ok());
        assert_eq!(
            HostSet::new(name(&name_of(room(CONTENT_LABEL) + 1))),
            Err(InvalidDomainName::TooLong)
        );

        let mut hosts = HostSet::new(name("mail.example.com")).expect("short enough");
        let before = hosts.clone();
        let longest = room(AUTOCONFIG_LABEL);
        assert_eq!(
            hosts.add_domain(&name(&name_of(longest + 1)), &[].into()),
            Err(InvalidDomainName::TooLong)
        );
        assert_eq!(hosts, before);
        hosts
            .add_domain(&name(&name_of(longest)), &[].into())
            .expect("short enough");
    }
}

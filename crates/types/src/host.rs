//! The names of the server in the DNS, and the one set of them that routing,
//! certificates and DNS checks share (AD-16).
//!
//! A set is a value: whoever derives it publishes a new one, and a holder
//! compares it with the one it had.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::limits::DOMAIN_NAME_MAX_BYTES;
use crate::mta_sts;

/// Without its final dot.
const NAME_MAX_LEN: usize = DOMAIN_NAME_MAX_BYTES;
pub(crate) const LABEL_MAX_LEN: usize = 63;

/// The most characters a person may type for a name, which bounds the work
/// of the conversion. A letter typed as a base and its marks counts for
/// several here and for one in the name, so this is wider than a name is.
const TYPED_MAX_CHARS: usize = 4 * (NAME_MAX_LEN + 1);

/// How the encoding of a Unicode label starts.
const A_LABEL_PREFIX: &str = "xn--";

const CONTENT_LABEL: &str = "content";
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
    /// It is written with other letters than those of the DNS, or as the
    /// encoding of such letters, and has no valid form in the DNS.
    #[error("an internationalized name converts to the form the DNS holds and back (UTS 46)")]
    Internationalized,
}

impl DomainName {
    /// The longest name, in characters. Its Unicode form has no more of them,
    /// each of up to four bytes.
    pub const MAX_LEN: usize = NAME_MAX_LEN;

    /// Reads `text` as a person types it: like [`DomainName::parse`], and an
    /// internationalized name in its Unicode form or in the one the DNS
    /// holds (A-labels). Both give the same name; an A-label that decodes to
    /// nothing valid is refused, which `parse` does not look at.
    ///
    /// ```
    /// use tabellarius_types::host::DomainName;
    ///
    /// let name = DomainName::parse_typed("B\u{fc}cher.example").expect("a name");
    /// assert_eq!(name.as_str(), "xn--bcher-kva.example");
    /// assert_eq!(name.to_unicode().as_deref(), Some("b\u{fc}cher.example"));
    /// assert!(DomainName::parse_typed("xn--a.example").is_err());
    /// ```
    pub fn parse_typed(text: &str) -> Result<Self, InvalidDomainName> {
        Self::of_dns_form(&dns_form(text)?)
    }

    /// Reads `text` as the domain of an address in an SMTP envelope: like
    /// [`DomainName::parse_typed`], but for a final dot, which RFC 5321,
    /// section 4.1.2 leaves no place for. It is refused in every form
    /// `parse_typed` reads one in.
    ///
    /// ```
    /// use tabellarius_types::host::DomainName;
    ///
    /// assert!(DomainName::parse_envelope("B\u{fc}cher.example").is_ok());
    /// assert!(DomainName::parse_envelope("example.org.").is_err());
    /// ```
    pub fn parse_envelope(text: &str) -> Result<Self, InvalidDomainName> {
        let ascii = dns_form(text)?;
        if ascii.ends_with('.') {
            return Err(InvalidDomainName::LabelLength);
        }
        Self::of_dns_form(&ascii)
    }

    fn of_dns_form(ascii: &str) -> Result<Self, InvalidDomainName> {
        let name = Self::parse(ascii)?;
        if has_a_label(&name.0) && name.to_unicode().is_none() {
            return Err(InvalidDomainName::Internationalized);
        }
        Ok(name)
    }

    /// The name in its Unicode form, when it has one of its own.
    pub fn to_unicode(&self) -> Option<String> {
        if !has_a_label(&self.0) {
            return None;
        }
        let (unicode, valid) = Uts46::new().to_unicode(
            self.0.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
        );
        // An encoding of what starts as an encoding does is no name: UTS 46
        // refuses it, and nobody could type it. `Hyphens` lets it through.
        (valid.is_ok() && !has_a_label(&unicode)).then(|| unicode.into_owned())
    }

    /// Reads `text`, in any case and with or without its final dot.
    pub fn parse(text: &str) -> Result<Self, InvalidDomainName> {
        Self::read(text, is_of_a_host)
    }

    /// Reads the name of a mail server as an MX record of somebody else has it:
    /// like [`DomainName::parse`], but with underscores too. No host should be
    /// called so (RFC 1123, section 2.1), and some are. Nothing of this server
    /// is.
    ///
    /// ```
    /// use tabellarius_types::host::DomainName;
    ///
    /// assert!(DomainName::parse_exchanger("mx_1.example.net.").is_ok());
    /// assert!(DomainName::parse("mx_1.example.net.").is_err());
    /// ```
    pub fn parse_exchanger(text: &str) -> Result<Self, InvalidDomainName> {
        Self::read(text, |byte| is_of_a_host(byte) || byte == b'_')
    }

    fn read(text: &str, allowed: impl Fn(u8) -> bool) -> Result<Self, InvalidDomainName> {
        let name = text.strip_suffix('.').unwrap_or(text);
        if name.len() > NAME_MAX_LEN {
            return Err(InvalidDomainName::TooLong);
        }
        for label in name.split('.') {
            check_label(label, &allowed)?;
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

    /// The name without its first `labels` labels; none when less than two are
    /// left.
    pub fn parent(&self, labels: usize) -> Option<Self> {
        let rest = self.0.splitn(labels + 1, '.').nth(labels)?;
        rest.contains('.').then(|| Self(rest.to_owned()))
    }

    /// The name `label` has below this one.
    pub(crate) fn child(&self, label: &str) -> Result<Self, InvalidDomainName> {
        Self::parse(&format!("{label}.{self}"))
    }
}

/// Refuses what is no label of a name.
pub(crate) fn check_label(
    label: &str,
    allowed: impl Fn(u8) -> bool,
) -> Result<(), InvalidDomainName> {
    if label.is_empty() || label.len() > LABEL_MAX_LEN {
        return Err(InvalidDomainName::LabelLength);
    }
    if !label.bytes().all(allowed) || label.starts_with('-') || label.ends_with('-') {
        return Err(InvalidDomainName::LabelCharacter);
    }
    Ok(())
}

/// Whether a label of the name of a host may have `byte` (RFC 1123, section 2.1).
pub(crate) fn is_of_a_host(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

/// `text` with its Unicode labels as the DNS holds them, its final dot kept.
fn dns_form(text: &str) -> Result<Cow<'_, str>, InvalidDomainName> {
    if text.is_ascii() && !has_a_label(text) {
        return Ok(Cow::Borrowed(text));
    }
    if text.chars().count() > TYPED_MAX_CHARS {
        return Err(InvalidDomainName::TooLong);
    }
    // `DomainName::parse` checks the lengths, and names the rule. It takes
    // hyphens in the third and fourth place of a label, as registries do, so
    // this does too.
    Uts46::new()
        .to_ascii(
            text.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::Ignore,
        )
        .map_err(|_| InvalidDomainName::Internationalized)
}

/// Whether a label of `text` starts as the encoding of a Unicode one does.
fn has_a_label(text: &str) -> bool {
    text.split('.').any(|label| {
        label
            .get(..A_LABEL_PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(A_LABEL_PREFIX))
    })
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
    /// The content of messages, on an origin of its own, so that nothing a
    /// message holds acts with the session of its reader.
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

impl Host {
    fn of_the_server(role: HostRole) -> Self {
        Self { role, domain: None }
    }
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
    content_host: DomainName,
    hosts: BTreeMap<DomainName, Host>,
}

impl HostSet {
    /// The names of a server without a Hosted domain; refused when a name
    /// derived from `mail_host` is too long.
    pub fn new(mail_host: DomainName) -> Result<Self, InvalidDomainName> {
        let content_host = mail_host.child(CONTENT_LABEL)?;
        let hosts = BTreeMap::from([
            (content_host.clone(), Host::of_the_server(HostRole::Content)),
            (mail_host.clone(), Host::of_the_server(HostRole::Mail)),
        ]);
        Ok(Self {
            mail_host,
            content_host,
            hosts,
        })
    }

    /// The same names with `name` as the one the content of messages is
    /// served under. `None` when the set has it for something else: the
    /// content of messages never shares a name.
    ///
    /// ```
    /// use tabellarius_types::host::{DomainName, HostSet};
    ///
    /// let name = |text| DomainName::parse(text).expect("a name");
    /// let hosts = || HostSet::new(name("mail.example.com")).expect("short enough");
    /// let apart = hosts().with_content_host(name("content.example.net"));
    /// let apart = apart.expect("a name of its own");
    /// assert_eq!(apart.content_host(), &name("content.example.net"));
    /// assert!(hosts().with_content_host(name("mail.example.com")).is_none());
    /// ```
    pub fn with_content_host(mut self, name: DomainName) -> Option<Self> {
        self.hosts.remove(&self.content_host);
        if self.hosts.contains_key(&name) {
            return None;
        }
        self.content_host = name.clone();
        self.hosts
            .insert(name, Host::of_the_server(HostRole::Content));
        Some(self)
    }

    /// The name the content of messages is served under unless another one is
    /// set, whatever the set has it for.
    pub fn default_content_host(&self) -> Result<DomainName, InvalidDomainName> {
        self.mail_host.child(CONTENT_LABEL)
    }

    /// The names the server derives from the Hosted domain `domain`, each
    /// with what it serves; refused when one is too long.
    pub fn derived(domain: &DomainName) -> Result<[(DomainName, HostRole); 2], InvalidDomainName> {
        Ok([
            (mta_sts::policy_host(domain)?, HostRole::MtaSts),
            (domain.child(AUTOCONFIG_LABEL)?, HostRole::Autoconfig),
        ])
    }

    /// Adds the names of the Hosted domain `domain`, `clients` among them. A
    /// name the set has already keeps what it serves. Refused, changing
    /// nothing, when a name derived from `domain` is too long.
    pub fn add_domain(
        &mut self,
        domain: &DomainName,
        clients: &BTreeSet<DomainName>,
    ) -> Result<(), InvalidDomainName> {
        let derived = Self::derived(domain)?;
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

    /// The host of the pages of the server, and of the links in the mail it sends:
    /// the mail host, until another one can be set (epic 7).
    pub fn web_host(&self) -> &DomainName {
        &self.mail_host
    }

    /// The host the content of messages is served under, and nothing else.
    pub fn content_host(&self) -> &DomainName {
        &self.content_host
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
    fn an_internationalized_name_has_one_form() {
        let read = |text: &str| DomainName::parse_typed(text);
        let stored = name("xn--bcher-kva.example");
        for text in [
            "b\u{fc}cher.example",
            "B\u{dc}CHER.Example.",
            // The letter as two characters, and the full stop of Chinese and
            // Japanese texts.
            "bu\u{308}cher\u{3002}example",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.example",
        ] {
            assert_eq!(read(text), Ok(stored.clone()), "{text}");
        }
        let unicode = stored.to_unicode().expect("it has one");
        assert_eq!(unicode, "b\u{fc}cher.example");

        // Hyphens where an A-label has them, in another label.
        let hyphens = "b\u{fc}cher.ab--cd.example";
        let stored = name("xn--bcher-kva.ab--cd.example");
        assert_eq!(read(hyphens), Ok(stored.clone()));
        assert_eq!(stored.to_unicode().as_deref(), Some(hyphens));
        assert_eq!(read("Example.org."), Ok(name("example.org")));
        assert_eq!(name("example.org").to_unicode(), None);
    }

    /// Each letter typed as a base and a mark, more characters than a name
    /// has.
    #[test]
    fn a_name_is_measured_in_the_form_the_dns_holds() {
        let typed = format!("{}example", format!("{}.", "u\u{308}".repeat(50)).repeat(4));
        assert!(typed.chars().count() > NAME_MAX_LEN + 1);
        let read = DomainName::parse_typed(&typed).expect("short enough");
        assert!(read.as_str().len() <= NAME_MAX_LEN);
        assert_eq!(
            read.to_unicode().map(|unicode| unicode.chars().count()),
            Some(4 * 51 + "example".len())
        );
    }

    #[test]
    fn what_has_no_valid_internationalized_form_is_refused_with_its_rule() {
        use InvalidDomainName::{Internationalized, LabelLength, NumericEnd, OneLabel, TooLong};
        let long_label = format!("{}.example", "\u{fc}".repeat(LABEL_MAX_LEN));
        let long_name = "\u{fc}.".repeat(NAME_MAX_LEN);
        // Not a letter of any name, which only the conversion would find.
        let long_text = "\u{202e}".repeat(TYPED_MAX_CHARS + 1);
        for (text, rule) in [
            // The encoding of a control character, of nothing and of plain
            // letters.
            ("xn--a.example", Internationalized),
            ("xn--.example", Internationalized),
            ("xn--example-.example", Internationalized),
            // The encoding of `xn--` and a letter: one encoding in another.
            ("xn--xn---3ra.example", Internationalized),
            // No encoding at all.
            ("xn--99999999.example", Internationalized),
            ("xn--bcher-kva\u{308}.example", Internationalized),
            ("b\u{fc}_cher.example", Internationalized),
            ("-b\u{fc}cher.example", Internationalized),
            ("b\u{fc}cher-.example", Internationalized),
            ("b\u{fc} cher.example", Internationalized),
            ("\u{202e}elpmaxe.example", Internationalized),
            ("b\u{fc}cher", OneLabel),
            ("b\u{fc}cher..example", LabelLength),
            (&long_label, LabelLength),
            (&long_name, TooLong),
            (&long_text, TooLong),
            ("\u{661}92.0.2.1", Internationalized),
            ("\u{ff11}92.0.2.1", NumericEnd),
        ] {
            assert_eq!(DomainName::parse_typed(text), Err(rule), "{text}");
        }
        // What the other reader takes, since it does not decode.
        assert_eq!(name("xn--a.example").to_unicode(), None);
        assert_eq!(name("xn--xn---3ra.example").to_unicode(), None);
    }

    #[test]
    fn the_domain_of_an_envelope_has_no_final_dot() {
        for text in [
            "Example.org",
            "b\u{fc}cher.example",
            "XN--bcher-kva.example",
        ] {
            let read = DomainName::parse_envelope(text);
            assert_eq!(read, DomainName::parse_typed(text), "{text}");
            assert!(read.is_ok(), "{text}");
            // A dot, one that is mapped to it, and one before what is mapped
            // to nothing.
            for end in [".", "\u{3002}", ".\u{ad}"] {
                let text = format!("{text}{end}");
                assert!(DomainName::parse_typed(&text).is_ok(), "{text}");
                let refused = DomainName::parse_envelope(&text);
                assert_eq!(refused, Err(InvalidDomainName::LabelLength), "{text}");
            }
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
    fn the_content_of_messages_has_one_name_that_nothing_shares() {
        let mail_host = name("mail.example.com");
        let default = name("content.mail.example.com");
        let mut hosts = HostSet::new(mail_host.clone()).expect("short enough");
        hosts
            .add_domain(&name("example.org"), &[].into())
            .expect("short enough");
        assert_eq!(hosts.content_host(), &default);
        assert_eq!(
            hosts.clone().with_content_host(default.clone()),
            Some(hosts.clone())
        );
        for taken in [mail_host, name("mta-sts.example.org")] {
            assert_eq!(hosts.clone().with_content_host(taken), None);
        }

        let other = name("content.example.net");
        let moved = hosts.with_content_host(other.clone()).expect("free");
        let served: Vec<_> = moved
            .iter()
            .filter(|(_, host)| host.role == HostRole::Content)
            .collect();
        let host = Host::of_the_server(HostRole::Content);
        assert_eq!(served, [(&other, &host)]);
        assert_eq!(moved.get(&default), None);
        assert_eq!(moved.default_content_host(), Ok(default));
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

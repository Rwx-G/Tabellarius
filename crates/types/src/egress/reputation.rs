//! The catalog of the reputation services the server knows (AD-14, AD-29,
//! FR-16): who may ask each of them, what it learns, what its codes mean and
//! how to tell that it answers this host at all.
//!
//! An entry states facts read on the site of the operator, on the date it
//! gives. What the server does with an answer is not said here.
//!
//! ```
//! use tabellarius_types::egress::reputation::{InstallType, Service, Standing, Switch};
//!
//! let zen = Service::named("spamhaus-zen").expect("in the catalog");
//! let standing = |install_type, has_key| zen.standing(install_type, Switch::Auto, has_key);
//! assert_eq!(standing(InstallType::Personal, false), Standing::On);
//! assert_eq!(standing(InstallType::Organization, false), Standing::Off);
//! assert_eq!(standing(InstallType::Organization, true), Standing::On);
//! ```

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use super::Egress;
use crate::host::DomainName;

mod catalog;

/// What the server is used for, which the terms of most services turn on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallType {
    /// A person or a family, without commercial use.
    Personal,
    /// A company, an association or any other body.
    Organization,
}

impl InstallType {
    /// Each of them.
    pub const ALL: [InstallType; 2] = [InstallType::Personal, InstallType::Organization];

    /// Its name in the settings.
    pub const fn as_str(self) -> &'static str {
        match self {
            InstallType::Personal => "personal",
            InstallType::Organization => "organization",
        }
    }
}

/// What the Operator wants of one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    /// What the terms allow for the Install type.
    Auto,
    /// Asked, whatever the catalog says of the terms.
    On,
    /// Never asked.
    Off,
}

impl Switch {
    /// Each of them.
    pub const ALL: [Switch; 3] = [Switch::Auto, Switch::On, Switch::Off];

    /// Its name in the settings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Switch::Auto => "auto",
            Switch::On => "on",
            Switch::Off => "off",
        }
    }
}

/// Who gives a key to the services that take one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provider {
    /// Spamhaus Technology.
    Spamhaus,
    /// Abusix.
    Abusix,
    /// URIBL.
    Uribl,
}

impl Provider {
    /// Each of them.
    pub const ALL: [Provider; 3] = [Provider::Spamhaus, Provider::Abusix, Provider::Uribl];

    /// Its name on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Provider::Spamhaus => "spamhaus",
            Provider::Abusix => "abusix",
            Provider::Uribl => "uribl",
        }
    }

    /// The name its key is stored under.
    pub const fn secret(self) -> &'static str {
        match self {
            Provider::Spamhaus => "reputation.key.spamhaus",
            Provider::Abusix => "reputation.key.abusix",
            Provider::Uribl => "reputation.key.uribl",
        }
    }

    /// The shortest key of a provider, in characters. A shorter text is a key
    /// cut short, and one the log would hold in words that are none: every
    /// line loses what looks like a key.
    pub const KEY_MIN_CHARS: usize = 16;

    /// Whether `text` can be the key of a provider. Each writes its keys as
    /// one label of the names it answers, and a character of another kind
    /// would ask another name.
    pub fn allows_key(text: &str) -> bool {
        (Self::KEY_MIN_CHARS..=LABEL_MAX_BYTES).contains(&text.len())
            && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
    }

    /// The keys [`Provider::allows_key`] allows, in words.
    pub fn describe_key() -> String {
        format!(
            "a key is letters and digits alone, from {} to {LABEL_MAX_BYTES} of them",
            Self::KEY_MIN_CHARS
        )
    }
}

/// The longest label of a DNS name (RFC 1035, section 2.3.4).
const LABEL_MAX_BYTES: usize = 63;

/// No [`InstallType`], [`Switch`] or [`Provider`] has this name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not one of the names there are")]
pub struct UnknownName;

macro_rules! by_name {
    ($($named:ty),*) => {$(
        impl fmt::Display for $named {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl FromStr for $named {
            type Err = UnknownName;

            fn from_str(name: &str) -> Result<Self, UnknownName> {
                Self::ALL
                    .into_iter()
                    .find(|named| named.as_str() == name)
                    .ok_or(UnknownName)
            }
        }
    )*};
}

by_name!(InstallType, Switch, Provider);

/// What the terms of a service allow one Install type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// To ask it, as it is.
    Free,
    /// To ask it with a key, which costs nothing or not.
    WithKey,
    /// To ask it with a key that is always paid for. The server cannot tell
    /// such a key from a free one of the same provider, so it waits for its
    /// switch.
    PaidKey,
    /// Nothing.
    No,
}

/// Whether a service is to be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// It is.
    On,
    /// It is not.
    Off,
    /// It is switched on, and cannot be asked without a key.
    WithoutKey,
}

/// What a service is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Asked {
    /// An IPv4 address.
    Ipv4,
    /// An IPv6 address.
    Ipv6,
    /// A domain.
    Domain,
    /// The SHA-256 digest of a file, in this form.
    File(DigestForm),
}

impl fmt::Display for Asked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Asked::Ipv4 => "IPv4",
            Asked::Ipv6 => "IPv6",
            Asked::Domain => "domain",
            Asked::File(_) => "file digest",
        })
    }
}

/// How a service wants a digest written in the name it is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestForm {
    /// In hexadecimal, half of it in each of two labels.
    HexInTwoLabels,
    /// In Base32 without padding, then the label `_file`.
    Base32,
}

/// Under which names a service holds the domains it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainForm {
    /// The names below a listed domain are listed too, so a name is asked about
    /// as it is.
    WithNamesBelow,
    /// The domain alone, as somebody registered it, and few names of three
    /// labels.
    AsRegistered,
}

impl DomainForm {
    /// The names to ask about for `domain`. Without a list of the domains names
    /// are registered under, its last two labels are asked about, and its last
    /// three: one of them is what was registered, for `example.org` as for
    /// `example.co.uk`, and nobody lists `co.uk`.
    ///
    /// ```
    /// use tabellarius_types::egress::reputation::DomainForm;
    /// use tabellarius_types::host::DomainName;
    ///
    /// let host = DomainName::parse("a.www.example.org").expect("a name");
    /// let names = DomainForm::AsRegistered.names(&host);
    /// let names: Vec<_> = names.iter().map(DomainName::as_str).collect();
    /// assert_eq!(names, ["example.org", "www.example.org"]);
    /// assert_eq!(DomainForm::WithNamesBelow.names(&host), [host]);
    /// ```
    pub fn names(self, domain: &DomainName) -> Vec<DomainName> {
        let labels = match self {
            DomainForm::WithNamesBelow => return vec![domain.clone()],
            DomainForm::AsRegistered => domain.as_str().split('.').count(),
        };
        (2..=labels.min(3))
            .filter_map(|kept| domain.parent(labels - kept))
            .collect()
    }
}

/// What a code says of what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// Something, but nothing bad.
    Note,
    /// Something that counts among other signs.
    Low,
    /// That the operator recommends to refuse it, or, of a file, that it
    /// analyzed it as malware.
    High,
}

impl fmt::Display for Class {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Class::Note => "note",
            Class::Low => "low",
            Class::High => "high",
        })
    }
}

/// A code that means a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code {
    /// The address.
    pub address: Ipv4Addr,
    /// What it says.
    pub class: Class,
    /// What it means, in the words of the operator or close to them.
    pub meaning: &'static str,
}

/// A bit of the last octet that means a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bit {
    /// The bit, alone.
    pub bit: u8,
    /// What it says.
    pub class: Class,
    /// What it means, in the words of the operator or close to them.
    pub meaning: &'static str,
}

/// A code that means that the service does not answer this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The address.
    pub address: Ipv4Addr,
    /// Why, in the words of the operator or close to them.
    pub meaning: &'static str,
}

/// The codes an operator documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Codes<'a> {
    /// Those that are addresses.
    pub listings: &'a [Code],
    /// Those that add up in 127.0.0.0/24.
    pub bits: &'a [Bit],
    /// Those that refuse to answer.
    pub refusals: &'a [Refusal],
}

/// What an address a list answered with is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// A listing of this class.
    Listed(Class),
    /// No answer: a refusal, for this reason.
    Refused(&'static str),
    /// Nothing the operator documents.
    Undocumented,
}

impl Codes<'_> {
    /// What `address` is. One unknown bit makes all of it undocumented: a
    /// list that closed or changed may answer anything.
    pub fn read(&self, address: Ipv4Addr) -> Reading {
        if let Some(refusal) = self.refusals.iter().find(|one| one.address == address) {
            return Reading::Refused(refusal.meaning);
        }
        if let Some(code) = self.listings.iter().find(|one| one.address == address) {
            return Reading::Listed(code.class);
        }
        let [127, 0, 0, octet] = address.octets() else {
            return Reading::Undocumented;
        };
        let known = self.bits.iter().fold(0, |known, one| known | one.bit);
        if octet == 0 || octet & !known != 0 {
            return Reading::Undocumented;
        }
        let set = self.bits.iter().filter(|one| octet & one.bit != 0);
        set.map(|one| one.class)
            .max()
            .map_or(Reading::Undocumented, Reading::Listed)
    }

    /// The highest class a listing can have.
    pub fn highest(&self) -> Option<Class> {
        let listings = self.listings.iter().map(|one| one.class);
        listings.chain(self.bits.iter().map(|one| one.class)).max()
    }
}

/// Where a test entry comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The operator documents it.
    Operator,
    /// The operator documents none, and section 5 of RFC 5782 asks every
    /// list for it.
    Rfc5782,
    /// Neither does: it is one nobody would list.
    Ours,
}

/// An entry that tells whether a list answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestEntry<'a> {
    /// The entry, as the list holds it, without the zone.
    pub text: &'a str,
    /// Where it comes from.
    pub source: Source,
}

/// What a list answers about the test entry it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected<'a> {
    /// These codes, all of them and no other.
    Exactly(&'a [Ipv4Addr]),
    /// One code of 127.0.0.0/24 with these bits of the last octet at least.
    /// A list whose codes are bits gives its test entry every one it has, so
    /// a list that is added to it adds one here.
    Bits(u8),
    /// Any listing: the operator does not say which.
    AnyListing,
}

/// How to tell that a list answers about one kind of thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTest<'a> {
    /// An entry it lists.
    pub listed: TestEntry<'a>,
    /// What it answers about that one.
    pub expected: Expected<'a>,
    /// An entry it does not list.
    pub clean: TestEntry<'a>,
}

/// The zone of a service for those who have a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyedZone {
    /// Who gives the key.
    pub provider: Provider,
    /// What follows the key in the name of the zone.
    pub after_key: &'static str,
}

/// A reputation service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service {
    /// Its contact with the outside, whose name is that of the service.
    pub egress: Egress,
    /// The setting that switches it.
    pub setting: &'static str,
    /// What it is asked about, each with its test: a host may be answered
    /// about one and refused about another.
    pub asked: &'static [(Asked, SelfTest<'static>)],
    /// Under which names it holds domains.
    pub domains: DomainForm,
    /// The zone anyone asks, if there is one.
    pub public_zone: Option<&'static str>,
    /// The zone asked with a key, if there is one.
    pub keyed_zone: Option<KeyedZone>,
    /// What its terms allow a Personal server.
    pub personal: Allowed,
    /// What its terms allow an Organization.
    pub organization: Allowed,
    /// Its terms, in one or two sentences.
    pub terms: &'static str,
    /// Where they are.
    pub terms_url: &'static str,
    /// When they were read, as `YYYY-MM-DD`.
    pub read_on: &'static str,
    /// Its codes.
    pub codes: Codes<'static>,
    /// Why its codes have the class they have.
    pub confidence: &'static str,
    /// Where the holder of an address or a domain asks for its removal.
    pub removal: &'static str,
}

impl Service {
    /// Every service the server knows.
    pub const CATALOG: &'static [Service] = catalog::CATALOG;

    /// The service named `name`.
    pub fn named(name: &str) -> Option<&'static Service> {
        Self::CATALOG.iter().find(|service| service.name() == name)
    }

    /// Its name, which stands for it wherever something is shown or stored:
    /// the name of its zone may hold a key.
    pub const fn name(&self) -> &'static str {
        self.egress.name
    }

    /// Whether it lists addresses it recommends to refuse.
    pub fn refuses_addresses(&self) -> bool {
        let holds_addresses =
            |(asked, _): &(Asked, SelfTest)| matches!(asked, Asked::Ipv4 | Asked::Ipv6);
        let is_high = |class| class == Class::High;
        self.asked.iter().any(holds_addresses)
            && (self.codes.listings.iter().any(|code| is_high(code.class))
                || self.codes.bits.iter().any(|bit| is_high(bit.class)))
    }

    /// What its terms allow `install_type`.
    pub const fn allowed(&self, install_type: InstallType) -> Allowed {
        match install_type {
            InstallType::Personal => self.personal,
            InstallType::Organization => self.organization,
        }
    }

    /// Whether it is to be asked by a server of `install_type`, switched to
    /// `switch`, that has a key for it or not.
    pub const fn standing(
        &self,
        install_type: InstallType,
        switch: Switch,
        has_key: bool,
    ) -> Standing {
        match switch {
            Switch::Off => Standing::Off,
            Switch::On if has_key || self.public_zone.is_some() => Standing::On,
            Switch::On => Standing::WithoutKey,
            Switch::Auto => match self.allowed(install_type) {
                Allowed::Free => Standing::On,
                Allowed::WithKey if has_key => Standing::On,
                Allowed::WithKey | Allowed::PaidKey | Allowed::No => Standing::Off,
            },
        }
    }

    /// The zone to ask with `key`, or without one. None when there is no
    /// such zone. A service that has a zone for keys is asked there as soon
    /// as there is one, never in both.
    ///
    /// The name holds the key: it is asked, and never shown.
    pub fn zone(&self, key: Option<&str>) -> Option<String> {
        match (self.keyed_zone, key) {
            (Some(keyed), Some(key)) => Some(format!("{key}.{}", keyed.after_key)),
            _ => self.public_zone.map(str::to_owned),
        }
    }

    /// How to tell that it answers about `asked`; none when it is not asked
    /// about that.
    pub fn self_test(&self, asked: Asked) -> Option<SelfTest<'static>> {
        let (_, test) = self.asked.iter().find(|(kind, _)| *kind == asked)?;
        Some(*test)
    }
}

#[cfg(test)]
mod tests;

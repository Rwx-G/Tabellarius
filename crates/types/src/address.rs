//! The address of somebody the server knows: a holder of it in a Hosted
//! domain. The addresses of messages, which may take any form RFC 5321 and
//! RFC 6531 allow, are not read here.

use std::fmt;

use crate::host::{DomainName, InvalidDomainName};

/// The longest local part (RFC 5321, section 4.5.3.1.1).
const LOCAL_PART_MAX_LEN: usize = 64;

/// The longest address: a path has 256 characters, two of which are its angle
/// brackets (RFC 5321, section 4.5.3.1.3).
const ADDRESS_MAX_LEN: usize = 254;

/// What starts the tag of a plus-address, which leads to the address without
/// it.
const TAG_SEPARATOR: u8 = b'+';

/// What an atom holds beside letters and digits (RFC 5322, section 3.2.3).
const ATOM_MARKS: &[u8] = b"!#$%&'*+-/=?^_`{|}~";

/// An address of a holder: a local part that is a dot-string of ASCII in
/// lowercase, without the separator of plus-addresses, and a domain. Two
/// that differ by case only are the same. They order by domain first.
///
/// ```
/// use tabellarius_types::address::Address;
///
/// let address = Address::parse_typed("User01@Example.org").expect("an address");
/// assert_eq!(address.to_string(), "user01@example.org");
/// assert!(Address::parse_typed("user01+tag@example.org").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    domain: DomainName,
    local_part: String,
}

/// Why a text is not an [`Address`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAddress {
    /// It has no `@`.
    #[error("an address is a local part and a domain joined by `@`")]
    NoDomain,
    /// Its local part is empty or too long.
    #[error("a local part has 1 to {LOCAL_PART_MAX_LEN} characters")]
    LocalPartLength,
    /// Its local part holds the separator of plus-addresses.
    #[error("`+` separates the tag of a plus-address, so no local part holds it")]
    Tag,
    /// Its local part holds another character than an atom does.
    #[error("a local part holds ASCII letters, digits, dots and the marks of an atom, unquoted")]
    LocalPartCharacter,
    /// A dot of its local part is at an end or beside another.
    #[error("a dot of a local part has a character on both sides that is not a dot")]
    LocalPartDots,
    /// It is longer than an address can be.
    #[error("an address has at most {ADDRESS_MAX_LEN} characters")]
    TooLong,
    /// Its domain is not a name.
    #[error("its domain is refused: {0}")]
    Domain(#[from] InvalidDomainName),
}

impl Address {
    /// The longest address, in characters.
    pub const MAX_LEN: usize = ADDRESS_MAX_LEN;

    /// Reads `text` as a person types it, its domain as
    /// [`DomainName::parse_typed`] does.
    pub fn parse_typed(text: &str) -> Result<Self, InvalidAddress> {
        let (local_part, domain) = text.rsplit_once('@').ok_or(InvalidAddress::NoDomain)?;
        // The local part first: its work is bounded, and it is what a person
        // gets wrong.
        check_local_part(local_part)?;
        Self::new(local_part, DomainName::parse_typed(domain)?)
    }

    /// The address of `local_part` in `domain`.
    pub fn new(local_part: &str, domain: DomainName) -> Result<Self, InvalidAddress> {
        check_local_part(local_part)?;
        if local_part.len() + 1 + domain.as_str().len() > ADDRESS_MAX_LEN {
            return Err(InvalidAddress::TooLong);
        }
        Ok(Self {
            domain,
            local_part: local_part.to_ascii_lowercase(),
        })
    }

    /// The part before the `@`.
    pub fn local_part(&self) -> &str {
        &self.local_part
    }

    /// The part after the `@`.
    pub fn domain(&self) -> &DomainName {
        &self.domain
    }

    /// The address with its domain in its Unicode form, when that has one of
    /// its own.
    pub fn to_unicode(&self) -> Option<String> {
        let domain = self.domain.to_unicode()?;
        Some(format!("{}@{domain}", self.local_part))
    }
}

fn check_local_part(text: &str) -> Result<(), InvalidAddress> {
    if text.is_empty() || text.len() > LOCAL_PART_MAX_LEN {
        return Err(InvalidAddress::LocalPartLength);
    }
    let allowed =
        |byte: u8| byte == b'.' || byte.is_ascii_alphanumeric() || ATOM_MARKS.contains(&byte);
    if !text.bytes().all(allowed) {
        return Err(InvalidAddress::LocalPartCharacter);
    }
    if text.bytes().any(|byte| byte == TAG_SEPARATOR) {
        return Err(InvalidAddress::Tag);
    }
    if text.split('.').any(str::is_empty) {
        return Err(InvalidAddress::LocalPartDots);
    }
    Ok(())
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}@{}", self.local_part, self.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Address {
        Address::parse_typed(text).unwrap_or_else(|error| panic!("{text}: {error}"))
    }

    #[test]
    fn an_address_has_one_form() {
        for (text, form) in [
            ("user01@example.org", "user01@example.org"),
            ("USER01@Example.ORG.", "user01@example.org"),
            ("first.last@example.org", "first.last@example.org"),
            ("user01@B\u{fc}cher.example", "user01@xn--bcher-kva.example"),
        ] {
            assert_eq!(read(text).to_string(), form);
        }
        let marks: String = ATOM_MARKS
            .iter()
            .filter(|&&mark| mark != TAG_SEPARATOR)
            .map(|&mark| char::from(mark))
            .collect();
        assert_eq!(read(&format!("{marks}@example.org")).local_part(), marks);
        let address = read("user01@xn--bcher-kva.example");
        assert_eq!(
            address.to_unicode().as_deref(),
            Some("user01@b\u{fc}cher.example")
        );
        assert_eq!(read("user01@example.org").to_unicode(), None);
    }

    #[test]
    fn what_is_not_an_address_is_refused_with_its_rule() {
        use InvalidAddress::{
            LocalPartCharacter, LocalPartDots, LocalPartLength, NoDomain, Tag, TooLong,
        };
        let long_part = format!("{}@example.org", "a".repeat(LOCAL_PART_MAX_LEN + 1));
        for (text, rule) in [
            ("", NoDomain),
            ("user01", NoDomain),
            ("@example.org", LocalPartLength),
            (&long_part, LocalPartLength),
            ("user01+tag@example.org", Tag),
            ("+@example.org", Tag),
            ("a user@example.org", LocalPartCharacter),
            ("\"user01\"@example.org", LocalPartCharacter),
            ("user01@home@example.org", LocalPartCharacter),
            ("andr\u{e9}@example.org", LocalPartCharacter),
            ("a\0b@example.org", LocalPartCharacter),
            (".user01@example.org", LocalPartDots),
            ("user01.@example.org", LocalPartDots),
            ("user..01@example.org", LocalPartDots),
            (
                "user01@example",
                InvalidAddress::Domain(InvalidDomainName::OneLabel),
            ),
            (
                "user01@[192.0.2.1]",
                InvalidAddress::Domain(InvalidDomainName::LabelCharacter),
            ),
        ] {
            assert_eq!(Address::parse_typed(text), Err(rule), "{text}");
        }

        // The longest local part leaves room for an odd length of domain.
        let part = "a".repeat(LOCAL_PART_MAX_LEN);
        let room = ADDRESS_MAX_LEN - LOCAL_PART_MAX_LEN - 1;
        let domain = |start: &str| {
            let name = format!("{start}{}a", "a.".repeat(room / 2));
            DomainName::parse(&name).expect("a name")
        };
        assert_eq!(domain("").as_str().len(), room);
        let longest = Address::new(&part, domain("")).expect("short enough");
        assert_eq!(longest.to_string().len(), Address::MAX_LEN);
        assert_eq!(Address::new(&part, domain("a")), Err(TooLong));
    }

    #[test]
    fn addresses_order_by_domain_first() {
        let mut addresses = ["b@a.example", "a@b.example", "a@a.example"].map(read);
        addresses.sort();
        assert_eq!(
            addresses.map(|address| address.to_string()),
            ["a@a.example", "b@a.example", "a@b.example"]
        );
    }
}

//! How two addresses of messages are compared.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::address::unquoted;
use crate::host::DomainName;
use crate::limits::PIM_ADDRESS_MAX_BYTES;
use crate::text::is_one_line;

/// What an address is found by: two that have the same key are one.
///
/// The domain is in the form the DNS has it. The local part has no quotes and
/// its ASCII letters are in lowercase: few servers tell them apart, and mail
/// clients change them. Everything else counts, a tag and each dot included,
/// for only the server of the address knows what it does with them. A key that
/// joined too much would have the mail of a stranger protected.
///
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AddressKey(String);

impl AddressKey {
    /// The key of `address`. There is none for a domain that is not a name of
    /// the DNS, such as an address literal, for one of a single label, and for
    /// a text that is no address or a longer one than an envelope has
    /// ([`PIM_ADDRESS_MAX_BYTES`]).
    ///
    /// ```
    /// use tabellarius_types::address_key::AddressKey;
    ///
    /// let key = AddressKey::of("Alice@EXAMPLE.org").expect("a key");
    /// assert_eq!(Some(&key), AddressKey::of("alice@example.org").as_ref());
    /// assert_ne!(Some(key), AddressKey::of("alice+shop@example.org"));
    /// assert_eq!(AddressKey::of("alice@[192.0.2.1]"), None);
    /// ```
    pub fn of(address: &str) -> Option<Self> {
        if address.len() > PIM_ADDRESS_MAX_BYTES || !is_one_line(address) {
            return None;
        }
        let (local_part, domain) = address.rsplit_once('@')?;
        let local_part = unquoted(local_part).to_ascii_lowercase();
        if local_part.is_empty() {
            return None;
        }
        let domain = DomainName::parse_typed(domain).ok()?;
        // A domain in letters of its own is longer in the form the DNS has.
        let key = format!("{local_part}@{domain}");
        (key.len() <= PIM_ADDRESS_MAX_BYTES).then_some(Self(key))
    }

    /// The text of it, for a table of addresses.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The domain, in the form the DNS has it.
    pub fn domain(&self) -> &str {
        self.0.rsplit_once('@').map_or("", |(_, domain)| domain)
    }

    /// What is before the domain.
    pub fn local_part(&self) -> &str {
        self.0
            .rsplit_once('@')
            .map_or("", |(local_part, _)| local_part)
    }
}

impl fmt::Debug for AddressKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("AddressKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(address: &str) -> String {
        let key = AddressKey::of(address).unwrap_or_else(|| panic!("{address} has a key"));
        key.0
    }

    #[test]
    fn one_address_has_one_key_however_it_is_written() {
        for (address, expected) in [
            ("Alice@EXAMPLE.org", "alice@example.org"),
            ("\"Alice\"@example.org", "alice@example.org"),
            ("\"al\\ice\"@example.org", "alice@example.org"),
            ("alice@B\u{fc}cher.example", "alice@xn--bcher-kva.example"),
            ("alice@xn--bcher-kva.example", "alice@xn--bcher-kva.example"),
            ("\"a@b\"@example.org", "a@b@example.org"),
        ] {
            assert_eq!(key(address), expected);
            let key = AddressKey::of(address).expect("a key");
            assert_eq!(format!("{}@{}", key.local_part(), key.domain()), expected);
        }
    }

    #[test]
    fn what_only_the_server_of_an_address_can_join_stays_apart() {
        let plain = key("alice@example.org");
        for other in [
            "alice+tag@example.org",
            "al.ice@example.org",
            "\u{e0}lice@example.org",
            "alice@mail.example.org",
        ] {
            assert_ne!(key(other), plain, "{other}");
        }
        assert_ne!(key("\u{c9}ric@example.org"), key("\u{e9}ric@example.org"));
    }

    #[test]
    fn what_no_address_book_has_has_no_key() {
        let long = format!("{}@example.org", "a".repeat(PIM_ADDRESS_MAX_BYTES));
        let domain = "@b\u{fc}cher.example";
        let local_part = "a".repeat(PIM_ADDRESS_MAX_BYTES - domain.len());
        let longer_in_the_dns = format!("{local_part}{domain}");
        assert_eq!(longer_in_the_dns.len(), PIM_ADDRESS_MAX_BYTES);
        for address in [
            "",
            "alice",
            "@example.org",
            "\"\"@example.org",
            "alice@",
            "alice@localhost",
            "alice@[192.0.2.1]",
            "alice@[IPv6:2001:db8::1]",
            "alice@xn--a.example",
            "al\nice@example.org",
            &long,
            &longer_in_the_dns,
        ] {
            assert_eq!(AddressKey::of(address), None, "{address}");
        }
    }

    #[test]
    fn no_debug_form_shows_an_address() {
        let shown = format!("{:?}", AddressKey::of("alice@example.org"));
        assert!(!shown.contains("alice") && !shown.contains("example"));
    }
}

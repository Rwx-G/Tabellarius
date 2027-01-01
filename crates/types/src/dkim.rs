//! What a DKIM key is named and published by (RFC 6376): its type, its selector
//! and its DNS record.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use crate::host::{DomainName, LABEL_MAX_LEN, check_label, is_of_a_host};
use crate::limits::{DKIM_RECORD_TTL_SECONDS, DNS_STRING_MAX_BYTES};
use crate::utc::civil;

/// The labels between a selector and its domain (RFC 6376, section 3.6.2.1).
const NAMESPACE: &str = "_domainkey";

/// What the selectors made here begin with.
const SELECTOR_PREFIX: &str = "tab";

/// The type of a DKIM key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum DkimKeyType {
    /// `ed25519-sha256` (RFC 8463).
    Ed25519,
    /// `rsa-sha256` (RFC 6376, section 3.3.2).
    Rsa,
}

/// A text names no [`DkimKeyType`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the type of a DKIM key is one of: {}", DkimKeyType::ALL.map(DkimKeyType::name).join(", "))]
pub struct InvalidDkimKeyType;

impl DkimKeyType {
    /// Every type.
    pub const ALL: [Self; 2] = [Self::Ed25519, Self::Rsa];

    /// Its name in the tag `k=` of a record, which selectors and tables have too.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
        }
    }

    /// The type named `name`.
    pub fn from_name(name: &str) -> Result<Self, InvalidDkimKeyType> {
        Self::ALL
            .into_iter()
            .find(|key_type| key_type.name() == name)
            .ok_or(InvalidDkimKeyType)
    }
}

impl fmt::Display for DkimKeyType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<String> for DkimKeyType {
    type Error = InvalidDkimKeyType;

    fn try_from(name: String) -> Result<Self, InvalidDkimKeyType> {
        Self::from_name(&name)
    }
}

impl From<DkimKeyType> for String {
    fn from(key_type: DkimKeyType) -> Self {
        key_type.name().to_owned()
    }
}

/// The selector of a DKIM key: labels of letters, digits and inner hyphens. It
/// is kept as it was written, and compared without its case, as the DNS does.
///
/// ```
/// use tabellarius_types::dkim::Selector;
///
/// let selector = Selector::parse("Modoboa").expect("a selector");
/// assert_eq!(selector.as_str(), "Modoboa");
/// assert_eq!(Selector::parse("modoboa"), Ok(selector));
/// assert!(Selector::parse("a_b").is_err());
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Selector(String);

/// Why a text is no [`Selector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a selector is labels joined by dots, each of 1 to {LABEL_MAX_LEN} letters, digits and hyphens, with no hyphen at either end"
)]
pub struct InvalidSelector;

impl Selector {
    /// Reads `text`. Whether there is room for it in a name depends on the
    /// domain, which [`Selector::record_name`] looks at.
    pub fn parse(text: &str) -> Result<Self, InvalidSelector> {
        if text.len() > DomainName::MAX_LEN
            || text
                .split('.')
                .any(|label| check_label(label, is_of_a_host).is_err())
        {
            return Err(InvalidSelector);
        }
        Ok(Self(text.to_owned()))
    }

    /// The selector of a key of `key_type` made at `at_unix_ms` (UTC Unix
    /// milliseconds), the first of that day that is not `taken`.
    ///
    /// ```
    /// use tabellarius_types::dkim::{DkimKeyType, Selector};
    ///
    /// let first = Selector::of_day(1_796_515_200_000, DkimKeyType::Rsa, |_| false);
    /// assert_eq!(first.as_str(), "tab20261206-rsa");
    /// let second = Selector::of_day(1_796_515_200_000, DkimKeyType::Rsa, |it| *it == first);
    /// assert_eq!(second.as_str(), "tab20261206-2-rsa");
    /// ```
    pub fn of_day(
        at_unix_ms: i64,
        key_type: DkimKeyType,
        taken: impl Fn(&Selector) -> bool,
    ) -> Self {
        let (year, month, day) = civil(at_unix_ms.div_euclid(86_400_000));
        let day = format!("{SELECTOR_PREFIX}{year:04}{month:02}{day:02}");
        let mut selector = Self(format!("{day}-{key_type}"));
        let mut number = 1_u64;
        while taken(&selector) {
            number += 1;
            selector = Self(format!("{day}-{number}-{key_type}"));
        }
        selector
    }

    /// It, as it was written.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of its record in `domain`.
    pub fn record_name(&self, domain: &DomainName) -> Result<String, RecordNameTooLong> {
        let name = format!("{self}.{NAMESPACE}.{domain}");
        if name.len() > DomainName::MAX_LEN {
            return Err(RecordNameTooLong {
                selector: self.clone(),
                domain: domain.clone(),
            });
        }
        Ok(name)
    }

    fn lowercase(&self) -> impl Iterator<Item = u8> {
        self.0.bytes().map(|byte| byte.to_ascii_lowercase())
    }
}

impl PartialEq for Selector {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Selector {}

impl PartialOrd for Selector {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Selector {
    fn cmp(&self, other: &Self) -> Ordering {
        self.lowercase().cmp(other.lowercase())
    }
}

impl Hash for Selector {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_ascii_lowercase().hash(state);
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for Selector {
    type Error = InvalidSelector;

    fn try_from(text: String) -> Result<Self, InvalidSelector> {
        Self::parse(&text)
    }
}

impl From<Selector> for String {
    fn from(selector: Selector) -> Self {
        selector.0
    }
}

/// The DNS has no room for the record of a selector in a domain.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{selector}.{NAMESPACE}.{domain} is longer than a name of the DNS, which has at most {max} characters",
    max = DomainName::MAX_LEN
)]
pub struct RecordNameTooLong {
    /// The selector.
    pub selector: Selector,
    /// The domain.
    pub domain: DomainName,
}

/// The TXT record of a DKIM key.
///
/// ```
/// use tabellarius_types::dkim::{DkimRecord, Selector};
/// use tabellarius_types::host::DomainName;
///
/// let selector = Selector::parse("s1").expect("a selector");
/// let domain = DomainName::parse("example.org").expect("a name");
/// let record = DkimRecord::new(&selector, &domain, "v=DKIM1; p=".to_owned()).expect("short");
/// assert_eq!(
///     record.line(),
///     r#"s1._domainkey.example.org. 3600 IN TXT "v=DKIM1; p=""#
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimRecord {
    name: String,
    value: String,
}

impl DkimRecord {
    /// The record of the key of `selector` in `domain`, whose text is `value`:
    /// ASCII without `"` nor `\`, as `crypto` makes it.
    pub fn new(
        selector: &Selector,
        domain: &DomainName,
        value: String,
    ) -> Result<Self, RecordNameTooLong> {
        Ok(Self {
            name: selector.record_name(domain)?,
            value,
        })
    }

    /// The name it is at, without a final dot.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its text as one value, for the form of a DNS provider.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Its text in the strings the DNS has it in, which join without a space.
    pub fn strings(&self) -> Vec<&str> {
        let mut strings = Vec::new();
        let mut rest = self.value.as_str();
        while !rest.is_empty() {
            let (string, after) = rest.split_at(rest.floor_char_boundary(DNS_STRING_MAX_BYTES));
            strings.push(string);
            rest = after;
        }
        strings
    }

    /// It as the line of a zone file, to paste as it is.
    pub fn line(&self) -> String {
        let strings: Vec<String> = self
            .strings()
            .iter()
            .map(|string| format!("\"{string}\""))
            .collect();
        format!(
            "{}. {DKIM_RECORD_TTL_SECONDS} IN TXT {}",
            self.name,
            strings.join(" ")
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;

    fn selector(text: &str) -> Selector {
        Selector::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
    }

    fn domain(text: &str) -> DomainName {
        DomainName::parse(text).expect("a name")
    }

    #[test]
    fn every_type_is_found_by_its_name() {
        // Stored and published: neither ever changes.
        assert_eq!(DkimKeyType::ALL.map(DkimKeyType::name), ["ed25519", "rsa"]);
        for key_type in DkimKeyType::ALL {
            assert_eq!(DkimKeyType::from_name(key_type.name()), Ok(key_type));
        }
        for other in ["", "RSA", "ecdsa"] {
            assert!(DkimKeyType::from_name(other).is_err(), "{other}");
        }
    }

    #[test]
    fn a_selector_is_labels_of_the_dns() {
        let long = "a".repeat(63);
        for text in ["s", "Modoboa", "2024", "a-b.c", &long] {
            assert_eq!(selector(text).as_str(), text);
        }
        let too_long = "a".repeat(64);
        let labels = ["a"; 128].join(".");
        for text in [
            "", ".", "a.", ".a", "a..b", "-a", "a-", "a_b", "a b", "\u{e9}", "a\"", &too_long,
            &labels,
        ] {
            assert_eq!(Selector::parse(text), Err(InvalidSelector), "{text}");
        }
    }

    #[test]
    fn selectors_are_compared_without_their_case() {
        let (one, other) = (selector("Mail"), selector("mAIL"));
        assert_eq!(one, other);
        assert_eq!(BTreeSet::from([one.clone(), other.clone()]).len(), 1);
        assert_eq!(HashSet::from([one.clone(), other]).len(), 1);
        assert_ne!(one, selector("mail2"));
        assert!(one < selector("mail2") && one > selector("MAIK"));
    }

    #[test]
    fn a_selector_made_here_names_its_day_and_is_not_taken() {
        // The last millisecond of a day, and the first of the next one.
        let midnight = 1_798_761_600_000;
        for (at, day) in [(midnight - 1, "20261231"), (midnight, "20270101")] {
            let mut taken = Vec::new();
            for number in ["", "-2", "-3"] {
                for key_type in DkimKeyType::ALL {
                    let made = Selector::of_day(at, key_type, |it| taken.contains(it));
                    assert_eq!(made.as_str(), format!("tab{day}{number}-{key_type}"));
                    assert_eq!(Selector::parse(made.as_str()), Ok(made.clone()));
                    taken.push(made);
                }
            }
        }
        let upper = selector("TAB20270101-RSA");
        let made = Selector::of_day(midnight, DkimKeyType::Rsa, |it| *it == upper);
        assert_eq!(made.as_str(), "tab20270101-2-rsa");
    }

    #[test]
    fn a_record_whose_name_is_too_long_is_refused() {
        let selector = selector("s");
        let start = "s._domainkey.".len();
        let of_length = |length: usize| {
            let name = vec!["a".repeat(49); 4].join(".");
            let rest = length - start - name.len() - 1;
            domain(&format!("{name}.{}", "b".repeat(rest)))
        };
        let longest = of_length(DomainName::MAX_LEN);
        let name = selector.record_name(&longest).expect("it just fits");
        assert_eq!(name.len(), DomainName::MAX_LEN);
        let longer = of_length(DomainName::MAX_LEN + 1);
        let refused = DkimRecord::new(&selector, &longer, String::new()).expect_err("too long");
        assert_eq!(refused.domain, longer);
        assert!(refused.to_string().contains("253"), "{refused}");
    }

    #[test]
    fn the_strings_of_a_record_join_into_its_value() {
        let max = DNS_STRING_MAX_BYTES;
        for (length, expected) in [
            (1, vec![1]),
            (max, vec![max]),
            (max + 1, vec![max, 1]),
            (2 * max + 7, vec![max, max, 7]),
        ] {
            let value: String = ('a'..='z').cycle().take(length).collect();
            let record = DkimRecord::new(&selector("S1"), &domain("example.org"), value.clone())
                .expect("short");
            let lengths: Vec<_> = record.strings().iter().map(|it| it.len()).collect();
            assert_eq!(lengths, expected);
            assert_eq!(record.strings().concat(), value);
            assert_eq!(record.value(), value);
            let line = record.line();
            let (start, texts) = line.split_once(" TXT ").expect("a TXT record");
            assert_eq!(start, "S1._domainkey.example.org. 3600 IN");
            assert_eq!(texts.replace("\" \"", ""), format!("\"{value}\""));
        }
    }
}

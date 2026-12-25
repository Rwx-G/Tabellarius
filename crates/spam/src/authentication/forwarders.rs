//! The forwarders that are believed.

use std::collections::BTreeSet;

use tabellarius_types::host::DomainName;
use tabellarius_types::limits::TRUSTED_FORWARDERS_MAX;

/// The domains of the forwarders believed when they say that a message
/// passed DMARC before they changed it, as the setting lists them.
///
/// ```
/// use tabellarius_spam::TrustedForwarders;
/// use tabellarius_types::host::DomainName;
///
/// let list = TrustedForwarders::parse("lists.example.org, Example.com").expect("two");
/// let trusts = |name| list.contains(&DomainName::parse(name).expect("a name"));
/// assert!(trusts("example.com"));
/// assert!(!trusts("a.example.com"));
/// assert!(!TrustedForwarders::allows("example.com, example.com"));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedForwarders(BTreeSet<DomainName>);

impl TrustedForwarders {
    /// Reads domains separated by commas; none in a blank text. `None` for
    /// anything else than up to [`TRUSTED_FORWARDERS_MAX`] of them, each
    /// there once. One of a single label is refused: it would be a whole
    /// top-level domain.
    pub fn parse(text: &str) -> Option<Self> {
        let mut forwarders = BTreeSet::new();
        if !text.trim().is_empty() {
            for name in text.split(',') {
                let name = DomainName::parse_typed(name.trim()).ok()?;
                if !name.as_str().contains('.') || !forwarders.insert(name) {
                    return None;
                }
            }
        }
        (forwarders.len() <= TRUSTED_FORWARDERS_MAX).then_some(Self(forwarders))
    }

    /// Whether [`TrustedForwarders::parse`] reads `text`.
    pub fn allows(text: &str) -> bool {
        Self::parse(text).is_some()
    }

    /// What [`TrustedForwarders::allows`] accepts, in words.
    pub fn describe() -> String {
        format!(
            "at most {TRUSTED_FORWARDERS_MAX} domains separated by commas, each once and as it signs, since those below it are others, or nothing"
        )
    }

    /// Whether `domain` is one of them. A domain below one is not.
    pub fn contains(&self, domain: &DomainName) -> bool {
        self.0.contains(domain)
    }

    /// The same, for a domain that may be no name.
    pub(super) fn trusts(&self, domain: &str) -> bool {
        DomainName::parse_envelope(domain).is_ok_and(|domain| self.contains(&domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_holds_so_many_domains() {
        let list = |count: usize| {
            let names: Vec<_> = (0..count).map(|name| format!("d{name}.example")).collect();
            names.join(",")
        };
        assert!(TrustedForwarders::allows(&list(TRUSTED_FORWARDERS_MAX)));
        assert!(!TrustedForwarders::allows(&list(
            TRUSTED_FORWARDERS_MAX + 1
        )));
        assert_eq!(
            TrustedForwarders::parse("  "),
            Some(TrustedForwarders::default())
        );
        for refused in [
            "com",
            "a.example,",
            "a.example;b.example",
            "a@b.example",
            "192.0.2.1",
        ] {
            assert!(!TrustedForwarders::allows(refused), "{refused}");
        }
    }
}

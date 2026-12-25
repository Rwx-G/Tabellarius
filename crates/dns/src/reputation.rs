//! Lookups in the reputation services of the catalog
//! ([`Service::CATALOG`]), each a list the DNS serves.
//!
//! What is asked leaves in the name of the lookup, and so does the key of a
//! service that has one. The name of the service is what alerts and errors
//! hold, never that name.

use std::fmt::Write as _;
use std::net::IpAddr;

use tabellarius_crypto::FileDigest;
use tabellarius_types::egress::reputation::{Asked, DigestForm, Service};
use tabellarius_types::host::DomainName;

use crate::{Blocklist, BlocklistAnswer, Dns, TestResult};

/// What a service is asked about. A file is its digest alone: no lookup
/// takes its content or its name.
#[derive(Clone, Copy)]
pub enum Question<'a> {
    /// An address.
    Address(IpAddr),
    /// A domain.
    Domain(&'a DomainName),
    /// A file.
    File(&'a FileDigest),
}

impl Question<'_> {
    /// The kind of thing it is among those `service` is asked about, and
    /// what stands for it there; none when the service is not asked about it.
    fn entry(&self, service: &Service) -> Option<String> {
        service.asked.iter().find_map(|(asked, _)| {
            Some(match (self, asked) {
                // The address of an IPv4 host is one, however a socket
                // writes it.
                (Question::Address(address), Asked::Ipv4 | Asked::Ipv6) => {
                    let address = address.to_canonical();
                    if address.is_ipv4() != (*asked == Asked::Ipv4) {
                        return None;
                    }
                    reversed(address)
                }
                (Question::Domain(domain), Asked::Domain) => domain.as_str().to_owned(),
                (Question::File(digest), Asked::File(form)) => written(digest, *form),
                _ => return None,
            })
        })
    }
}

/// The labels of `address` in the order the DNS holds them, without the zone
/// they stand in.
pub fn reversed(address: IpAddr) -> String {
    let labels: Vec<String> = match address {
        IpAddr::V4(v4) => v4.octets().iter().rev().map(u8::to_string).collect(),
        IpAddr::V6(v6) => v6
            .octets()
            .iter()
            .rev()
            .flat_map(|byte| [byte & 0xf, byte >> 4])
            .map(|nibble| format!("{nibble:x}"))
            .collect(),
    };
    labels.join(".")
}

/// `digest` in `form`.
fn written(digest: &FileDigest, form: DigestForm) -> String {
    match form {
        DigestForm::HexInTwoLabels => {
            let mut text = String::with_capacity(65);
            for (place, byte) in digest.as_bytes().iter().enumerate() {
                if place == digest.as_bytes().len() / 2 {
                    text.push('.');
                }
                let _ = write!(text, "{byte:02x}");
            }
            text
        }
        DigestForm::Base32 => format!("{}._file", base32(digest.as_bytes())),
    }
}

/// `bytes` in Base32 (RFC 4648, section 6) without padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    bytes
        .chunks(5)
        .flat_map(|chunk| {
            let mut group = [0; 8];
            group[3..3 + chunk.len()].copy_from_slice(chunk);
            let group = u64::from_be_bytes(group);
            let characters = (chunk.len() * 8).div_ceil(5);
            (0..characters).map(move |place| {
                let index = group >> (35 - 5 * place) & 31;
                char::from(ALPHABET[index as usize])
            })
        })
        .collect()
}

impl Dns {
    /// What `service`, asked with `key` or without one, says about
    /// `question`. None when it is not asked about such a thing, or has no
    /// zone to ask without a key.
    pub async fn reputation(
        &self,
        service: &Service,
        key: Option<&str>,
        question: Question<'_>,
    ) -> Option<BlocklistAnswer> {
        let entry = question.entry(service)?;
        let zone = service.zone(key)?;
        Some(self.blocklist(list_of(service, &zone), &entry).await)
    }

    /// Whether `service`, asked with `key` or without one, answers this host
    /// about `asked`. None as for [`Dns::reputation`].
    pub async fn test_reputation(
        &self,
        service: &Service,
        key: Option<&str>,
        asked: Asked,
    ) -> Option<TestResult> {
        let test = service.self_test(asked)?;
        let zone = service.zone(key)?;
        Some(self.self_test(list_of(service, &zone), test).await)
    }

    /// Whether `service`, asked as in [`Dns::test_reputation`], says that it does not
    /// hold what no service may hold. The rest of its test is not made.
    pub async fn test_reputation_clean(
        &self,
        service: &Service,
        key: Option<&str>,
        asked: Asked,
    ) -> Option<TestResult> {
        let test = service.self_test(asked)?;
        let zone = service.zone(key)?;
        Some(self.test_clean(list_of(service, &zone), test).await)
    }
}

/// `service` as the list at `zone`.
fn list_of<'a>(service: &'a Service, zone: &'a str) -> Blocklist<'a> {
    Blocklist {
        name: service.name(),
        zone,
        codes: service.codes,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tabellarius_types::egress::reputation::Source;

    use super::*;

    #[test]
    fn base32_is_that_of_the_rfc_without_its_padding() {
        // RFC 4648, section 10.
        for (bytes, text) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(bytes.as_bytes()), text);
        }
    }

    /// The test file every antivirus product knows, put together here so that
    /// this file is not taken for it.
    fn eicar() -> FileDigest {
        let file = [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ];
        FileDigest::of(file.concat().as_bytes()).expect("not empty")
    }

    #[test]
    fn a_file_is_asked_in_the_form_the_test_entry_of_its_service_has() {
        let hbl = Service::named("spamhaus-hbl").expect("there");
        let asked = Asked::File(DigestForm::Base32);
        let test = hbl.self_test(asked).expect("tested");
        assert_eq!(
            Question::File(&eicar()).entry(hbl).as_deref(),
            Some(test.listed.text)
        );
        let mhr = Service::named("cymru-mhr").expect("there");
        let entry = Question::File(&eicar()).entry(mhr).expect("asked");
        assert!(entry.starts_with("275a021bbfb6489e54d471899f7db9d1."));
        let shape = |text: &str| -> Vec<usize> { text.split('.').map(str::len).collect() };
        let test = mhr.self_test(Asked::File(DigestForm::HexInTwoLabels));
        assert_eq!(shape(&entry), shape(test.expect("tested").listed.text));
    }

    #[test]
    fn the_test_entries_of_addresses_are_the_ones_of_the_rfc() {
        // RFC 5782, section 5.
        let (listed, clean) = (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::LOCALHOST);
        for service in Service::CATALOG {
            for (asked, test) in service.asked {
                let held = |entry: Ipv4Addr| match asked {
                    Asked::Ipv4 => Some(reversed(entry.into())),
                    Asked::Ipv6 => Some(reversed(entry.to_ipv6_mapped().into())),
                    Asked::Domain | Asked::File(_) => None,
                };
                if let (Some(listed), Some(clean)) = (held(listed), held(clean)) {
                    assert_eq!(test.listed.text, listed, "{}", service.name());
                    assert_eq!(test.clean.text, clean, "{}", service.name());
                    assert_ne!(test.clean.source, Source::Ours);
                }
            }
        }
    }

    #[test]
    fn a_service_is_asked_only_about_what_the_catalog_says() {
        let (v4, v6) = (Ipv4Addr::new(192, 0, 2, 1), Ipv6Addr::LOCALHOST);
        let domain = DomainName::parse_typed("example.org").expect("a domain");
        let digest = eicar();
        for service in Service::CATALOG {
            let is_asked =
                |kind: fn(&Asked) -> bool| service.asked.iter().any(|(asked, _)| kind(asked));
            for (question, expected) in [
                (
                    Question::Address(v4.into()),
                    is_asked(|asked| *asked == Asked::Ipv4),
                ),
                (
                    Question::Address(v4.to_ipv6_mapped().into()),
                    is_asked(|asked| *asked == Asked::Ipv4),
                ),
                (
                    Question::Address(v6.into()),
                    is_asked(|asked| *asked == Asked::Ipv6),
                ),
                (
                    Question::Domain(&domain),
                    is_asked(|asked| *asked == Asked::Domain),
                ),
                (
                    Question::File(&digest),
                    is_asked(|asked| matches!(asked, Asked::File(_))),
                ),
            ] {
                assert_eq!(question.entry(service).is_some(), expected);
            }
        }
        let psbl = Service::named("psbl").expect("there");
        for v4 in [IpAddr::from(v4), v4.to_ipv6_mapped().into()] {
            let entry = Question::Address(v4).entry(psbl);
            assert_eq!(entry.as_deref(), Some("1.2.0.192"));
        }
    }
}

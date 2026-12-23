//! Certificates: read and checked, then in use by name.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::client::verify_server_name;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use tabellarius_crypto::SigningKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{CERTIFICATE_CHAIN_LENGTH_MAX, CERTIFICATE_CHAIN_MAX_BYTES};

use crate::signer::HeldKey;
use crate::validity::Validity;

/// Why a chain is not one the server can use.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The text is longer than a chain can be.
    #[error("the certificate chain is longer than {CERTIFICATE_CHAIN_MAX_BYTES} bytes")]
    TooLong,
    /// The text is not PEM.
    #[error("the certificate chain is not PEM")]
    NotPem,
    /// It holds no certificate.
    #[error("the certificate chain is empty")]
    Empty,
    /// It holds more certificates than a chain can have.
    #[error("the certificate chain has more than {CERTIFICATE_CHAIN_LENGTH_MAX} certificates")]
    TooMany,
    /// Its first certificate cannot be read.
    #[error("the certificate cannot be read")]
    Unreadable,
    /// Its first certificate is of another key.
    #[error("the certificate is not for the key it was asked with")]
    OtherKey,
    /// Its first certificate does not have a name it must have.
    #[error("the certificate does not have the name {0}")]
    WithoutName(DomainName),
    /// The dates of its first certificate cannot be read.
    #[error("the certificate has no dates that can be read")]
    NoDates,
}

/// A certificate with its chain and its key.
#[derive(Clone, Debug)]
pub struct Certificate {
    pub(crate) certified: Arc<CertifiedKey>,
    validity: Validity,
}

impl Certificate {
    /// The certificate `pem` holds, its chain after it, as a certification
    /// authority sends them: refused unless it is for `key` and has every
    /// one of `names`. Its issuer is not looked at, and its dates are not
    /// compared with a clock.
    pub fn from_chain(
        pem: &[u8],
        key: Arc<SigningKey>,
        names: &[DomainName],
    ) -> Result<Self, ChainError> {
        if pem.len() > CERTIFICATE_CHAIN_MAX_BYTES {
            return Err(ChainError::TooLong);
        }
        let mut chain = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            if chain.len() == CERTIFICATE_CHAIN_LENGTH_MAX {
                return Err(ChainError::TooMany);
            }
            chain.push(certificate.map_err(|_| ChainError::NotPem)?);
        }
        let certified = certified(chain, key);
        let certificate = certified
            .cert
            .first()
            .ok_or(ChainError::Empty)
            .and_then(|der| ParsedCertificate::try_from(der).map_err(|_| ChainError::Unreadable))?;
        certified.keys_match().map_err(|_| ChainError::OtherKey)?;
        for name in names {
            let asked = ServerName::try_from(name.as_str()).map_err(|_| ChainError::Unreadable)?;
            verify_server_name(&certificate, &asked)
                .map_err(|_| ChainError::WithoutName(name.clone()))?;
        }
        Self::dated(certified)
    }

    /// The certificate `der` of `key` answering a TLS-ALPN-01 challenge, as
    /// it is: its extension is critical, so rustls cannot read it.
    pub fn for_challenge(der: Vec<u8>, key: Arc<SigningKey>) -> Result<Self, ChainError> {
        Self::dated(certified(vec![CertificateDer::from(der)], key))
    }

    fn dated(certified: CertifiedKey) -> Result<Self, ChainError> {
        let first = certified.cert.first().ok_or(ChainError::Empty)?;
        let validity = Validity::read(first).ok_or(ChainError::NoDates)?;
        Ok(Self {
            certified: Arc::new(certified),
            validity,
        })
    }

    /// From when to when it is valid.
    pub fn validity(&self) -> Validity {
        self.validity
    }
}

fn certified(chain: Vec<CertificateDer<'static>>, key: Arc<SigningKey>) -> CertifiedKey {
    CertifiedKey::new(chain, Arc::new(HeldKey::new(key)))
}

/// The certificates in use, by exact name: those of a name in the order they
/// were given.
#[derive(Debug, Default)]
pub struct Certificates(ArcSwap<HashMap<String, Vec<Certificate>>>);

impl Certificates {
    /// Puts `certificates` in use in the place of all those before, from the
    /// next handshake on. Of several for a name, a handshake is answered with
    /// the last one that is valid then, and on SMTP, when there is none,
    /// with the last one of the mail host.
    pub fn replace(&self, certificates: impl IntoIterator<Item = (DomainName, Certificate)>) {
        let mut by_name: HashMap<String, Vec<Certificate>> = HashMap::new();
        for (name, certificate) in certificates {
            let of_name = by_name.entry(name.as_str().to_owned()).or_default();
            of_name.push(certificate);
        }
        self.0.store(Arc::new(by_name));
    }

    /// The last certificate given for `name`, lowercase, be it expired or not
    /// begun.
    pub(crate) fn last(&self, name: &str) -> Option<Certificate> {
        self.0.load().get(name)?.last().cloned()
    }

    /// The certificate in use for `name`, lowercase, at `now_unix_ms`.
    pub(crate) fn get(&self, name: &str, now_unix_ms: i64) -> Option<Certificate> {
        let certificates = self.0.load();
        let mut last_first = certificates.get(name)?.iter().rev();
        let is_valid = |certificate: &&Certificate| {
            let validity = certificate.validity;
            validity.has_begun(now_unix_ms) && !validity.is_over(now_unix_ms)
        };
        last_first.find(is_valid).cloned()
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_crypto::SigningKeyType;
    use tabellarius_types::limits::CERTIFICATE_CLOCK_TOLERANCE;

    use super::*;
    use crate::tests::{issue, key, name};

    #[test]
    fn a_chain_for_the_key_with_the_names_is_accepted() {
        for &key_type in SigningKeyType::ALL {
            let key = key(key_type);
            let names = [name("mail.example.com"), name("content.mail.example.com")];
            let chain = issue(&key, &["mail.example.com", "content.mail.example.com"]);
            Certificate::from_chain(chain.as_bytes(), key, &names).expect("accepted");
        }
    }

    #[test]
    fn of_several_certificates_for_a_name_the_last_valid_one_is_used() {
        let mail = name("mail.example.com");
        let key = key(SigningKeyType::EcdsaP256);
        let chain = issue(&key, &["mail.example.com"]);
        let certificate = Certificate::from_chain(chain.as_bytes(), key, &[]).expect("accepted");
        let tolerance = i64::try_from(CERTIFICATE_CLOCK_TOLERANCE.as_millis()).expect("short");
        let hour = 3_600_000;
        // The first is over an hour after the second begins.
        let dates = [(0, 10 * hour), (9 * hour, 20 * hour)];
        let of = |(not_before_unix_ms, not_after_unix_ms)| Certificate {
            validity: Validity {
                not_before_unix_ms,
                not_after_unix_ms,
            },
            ..certificate.clone()
        };
        let certificates = Certificates::default();
        certificates.replace(dates.map(|dates| (mail.clone(), of(dates))));
        let begins = 9 * hour - tolerance;
        for (now, expected) in [
            (-tolerance - 1, None),
            (-tolerance, Some(0)),
            (begins - 1, Some(0)),
            (begins, Some(1)),
            (20 * hour, Some(1)),
            (20 * hour + 1, None),
        ] {
            let used = certificates.get(mail.as_str(), now);
            let used = used.map(|used| used.validity.not_after_unix_ms);
            assert_eq!(used, expected.map(|at: usize| dates[at].1), "{now}");
        }
        // The other way round, the first one given is used until it is over.
        let (first, second) = (of(dates[0]), of(dates[1]));
        certificates.replace([(mail.clone(), second), (mail.clone(), first)]);
        for (now, expected) in [(10 * hour, 0), (10 * hour + 1, 1)] {
            let used = certificates.get(mail.as_str(), now).expect("one is valid");
            assert_eq!(used.validity.not_after_unix_ms, dates[expected].1, "{now}");
        }
    }

    #[test]
    fn a_wrong_answer_of_a_ca_is_refused_with_its_reason() {
        let ours = key(SigningKeyType::EcdsaP256);
        let chain = issue(&ours, &["mail.example.com"]);
        let mail = [name("mail.example.com")];
        let read = |pem: &[u8], names: &[DomainName]| {
            Certificate::from_chain(pem, Arc::clone(&ours), names).err()
        };
        assert_eq!(read(chain.as_bytes(), &mail), None);

        let other_key = issue(&key(SigningKeyType::EcdsaP256), &["mail.example.com"]);
        assert_eq!(
            read(other_key.as_bytes(), &mail),
            Some(ChainError::OtherKey)
        );
        let content = name("content.mail.example.com");
        assert_eq!(
            read(chain.as_bytes(), &[mail[0].clone(), content.clone()]),
            Some(ChainError::WithoutName(content))
        );
        for empty in ["", "nothing", "<html></html>"] {
            assert_eq!(read(empty.as_bytes(), &mail), Some(ChainError::Empty));
        }
        assert_eq!(
            read(&chain.as_bytes()[..chain.len() / 2], &mail),
            Some(ChainError::NotPem)
        );
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert_eq!(
            read(not_der.as_bytes(), &mail),
            Some(ChainError::Unreadable)
        );
        let many = chain.repeat(CERTIFICATE_CHAIN_LENGTH_MAX + 1);
        assert_eq!(read(many.as_bytes(), &mail), Some(ChainError::TooMany));
        let most = chain.repeat(CERTIFICATE_CHAIN_LENGTH_MAX);
        assert_eq!(read(most.as_bytes(), &mail), None);
        let long = format!("{}{chain}", " ".repeat(CERTIFICATE_CHAIN_MAX_BYTES));
        assert_eq!(read(long.as_bytes(), &mail), Some(ChainError::TooLong));
    }
}

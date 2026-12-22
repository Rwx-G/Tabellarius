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
}

/// A certificate with its chain and its key.
#[derive(Clone, Debug)]
pub struct Certificate(pub(crate) Arc<CertifiedKey>);

impl Certificate {
    /// The certificate `pem` holds, its chain after it, as a certification
    /// authority sends them: refused unless it is for `key` and has every
    /// one of `names`. Neither its issuer nor its dates are looked at.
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
        Ok(Self(Arc::new(certified)))
    }

    /// The certificate `der` of `key` answering a TLS-ALPN-01 challenge, as
    /// it is: its extension is critical, so rustls cannot read it.
    pub fn for_challenge(der: Vec<u8>, key: Arc<SigningKey>) -> Self {
        Self(Arc::new(certified(vec![CertificateDer::from(der)], key)))
    }
}

fn certified(chain: Vec<CertificateDer<'static>>, key: Arc<SigningKey>) -> CertifiedKey {
    CertifiedKey::new(chain, Arc::new(HeldKey::new(key)))
}

/// The certificates in use, by exact name.
#[derive(Debug, Default)]
pub struct Certificates(ArcSwap<HashMap<String, Certificate>>);

impl Certificates {
    /// Puts `certificates` in use in the place of all those before, from the
    /// next handshake on.
    pub fn replace(&self, certificates: impl IntoIterator<Item = (DomainName, Certificate)>) {
        self.0.store(Arc::new(
            certificates
                .into_iter()
                .map(|(name, certificate)| (name.as_str().to_owned(), certificate))
                .collect(),
        ));
    }

    /// The certificate in use for `name`, lowercase.
    pub(crate) fn get(&self, name: &str) -> Option<Certificate> {
        self.0.load().get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_crypto::SigningKeyType;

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

//! The keys of `crypto` as rustls signs with them.

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::{SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{Signer, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use tabellarius_crypto::{SigningKey, SigningKeyType};

/// A key of a certificate. Clones share the handle of `crypto`.
#[derive(Clone)]
pub(crate) struct HeldKey {
    key: Arc<SigningKey>,
    scheme: SignatureScheme,
    public_key: SubjectPublicKeyInfoDer<'static>,
}

impl HeldKey {
    pub(crate) fn new(key: Arc<SigningKey>) -> Self {
        let (scheme, algorithm) = match key.key_type() {
            SigningKeyType::EcdsaP256 => {
                (SignatureScheme::ECDSA_NISTP256_SHA256, &alg_id::ECDSA_P256)
            }
            SigningKeyType::EcdsaP384 => {
                (SignatureScheme::ECDSA_NISTP384_SHA384, &alg_id::ECDSA_P384)
            }
        };
        Self {
            public_key: public_key_to_spki(algorithm, key.public_key()),
            scheme,
            key,
        }
    }
}

impl fmt::Debug for HeldKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldKey")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for HeldKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.public_key.clone())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for HeldKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .sign(message)
            .map_err(|error| Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

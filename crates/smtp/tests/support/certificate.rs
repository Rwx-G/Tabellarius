//! The certificate of the server of the tests.

use std::sync::Arc;

use rcgen::{CertificateParams, PublicKeyData, SignatureAlgorithm};
use tabellarius_crypto::{SigningKey, SigningKeyType};
use tabellarius_tls::Certificate;
use tabellarius_types::host::DomainName;

/// A key of `crypto` as rcgen takes it.
pub struct Held(pub Arc<SigningKey>);

impl PublicKeyData for Held {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for Held {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature = self.0.sign(message);
        signature.map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// A certificate for `name` that vouches for itself, with its PEM form. It is
/// valid for longer than the year 4000.
pub fn issue(name: &DomainName) -> (Certificate, String) {
    issue_with(name, |_| ())
}

/// The same, but for what `change` does.
pub fn issue_with(
    name: &DomainName,
    change: impl FnOnce(&mut CertificateParams),
) -> (Certificate, String) {
    let key = Arc::new(SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated"));
    let mut params = CertificateParams::new(vec![name.as_str().to_owned()]).expect("a name");
    change(&mut params);
    let signed = params.self_signed(&Held(key.clone())).expect("signed");
    let pem = pem(signed.der());
    let certificate = Certificate::from_chain(pem.as_bytes(), key, std::slice::from_ref(name));
    (certificate.expect("accepted"), pem)
}

/// The PEM form of the certificate `der`.
pub fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let bits = part
                .iter()
                .chain(&[0, 0])
                .take(3)
                .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
            for digit in 0..4 {
                text.push(if digit <= part.len() {
                    char::from(DIGITS[bits >> (18 - 6 * digit) & 63])
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

//! A file somebody hands a private key for DKIM in (`crypto`): one that is taken
//! signs what verifies under the record that is published for it, as a receiver
//! reads that (`mail-auth-tab`). A refused one says so in one line.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_auth_tab::crypto::Algorithm;
use mail_auth_tab::dkim::DomainKey;
use mail_auth_tab::dns::TxtRecordParser;
use tabellarius_crypto::DkimKey;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::limits::{DKIM_RSA_BITS_MAX, DKIM_RSA_BITS_MIN};

fuzz_target!(|file: &[u8]| {
    let key = match DkimKey::from_pem(file) {
        Ok(key) => key,
        Err(refused) => {
            let told = refused.to_string();
            assert!(!told.is_empty() && !told.contains(char::is_control));
            return;
        }
    };
    let algorithm = match key.key_type() {
        DkimKeyType::Ed25519 => Algorithm::Ed25519Sha256,
        DkimKeyType::Rsa => {
            assert!((DKIM_RSA_BITS_MIN..=DKIM_RSA_BITS_MAX).contains(&key.bits()));
            Algorithm::RsaSha256
        }
    };
    let record = DomainKey::parse(key.public_key().record_text().as_bytes()).expect("a record");
    // The library may refuse to sign with numbers somebody made up.
    if let Ok(probe) = key.probe() {
        record
            .verify_bytes(probe.signed(), probe.signature(), algorithm)
            .expect("it verifies");
    }
});

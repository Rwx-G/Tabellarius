//! What a certification authority sends that this workspace parses itself
//! (`tls`, `acme`, AD-15): the chain of a certificate, which must be for the
//! key asked for and have the names, and the header `Retry-After`.

#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use tabellarius_acme::retry_after;
use tabellarius_fuzz::{CERTIFICATE_NAME, Keys, RECEIVED_AT_UNIX_MS};
use tabellarius_tls::Certificate;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::ACME_RETRY_AFTER_MAX;

fuzz_target!(|reply: &[u8]| {
    let name = DomainName::parse(CERTIFICATE_NAME).expect("a name");
    let _ = Certificate::from_chain(reply, Arc::clone(&Keys::get().signing), &[name]);
    if let Ok(value) = std::str::from_utf8(reply)
        && let Some(wait) = retry_after(value, RECEIVED_AT_UNIX_MS)
    {
        assert!(wait <= ACME_RETRY_AFTER_MAX);
    }
});

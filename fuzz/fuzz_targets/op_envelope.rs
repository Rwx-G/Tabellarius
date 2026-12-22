//! The op envelope (`store`, AD-5): the postcard form of a logged op, as
//! replay reads it from a backup or another database's log, decoded
//! through the store's `fuzzing` entry point. An envelope that decodes
//! encodes to a canonical form, which decodes to itself.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_store::fuzzing::decode_envelope;

fuzz_target!(|envelope: &[u8]| {
    if let Ok(canonical) = decode_envelope(envelope) {
        assert_eq!(
            decode_envelope(&canonical).ok(),
            Some(canonical.clone()),
            "the canonical form of an envelope decodes to itself"
        );
    }
});

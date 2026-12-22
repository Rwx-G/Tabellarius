//! Wrapped keys (`crypto`, wrapped key format version 1): the decoder and
//! the unwrapping of each kind, on bytes read from `server.keys` or from a
//! keyring row.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::WrappedKey;
use tabellarius_fuzz::{Keys, WRAPPED_KEYS};

fuzz_target!(|bytes: &[u8]| {
    let Ok(wrapped) = WrappedKey::from_bytes(bytes) else {
        return;
    };
    assert_eq!(&wrapped.to_bytes()[..], bytes, "a decoded key encodes back");
    let master = &Keys::get().master;
    for &(_, _, context) in WRAPPED_KEYS {
        let dek = master.unwrap_dek(&wrapped, context).is_ok();
        let blob_id_key = master.unwrap_blob_id_key(&wrapped, context).is_ok();
        let lookup_key = master.unwrap_lookup_key(&wrapped, context).is_ok();
        assert!(
            u8::from(dek) + u8::from(blob_id_key) + u8::from(lookup_key) <= 1,
            "a wrapped key unwraps as one kind only"
        );
    }
});

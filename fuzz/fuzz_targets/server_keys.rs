//! `server.keys` (`store`): the file of wrapped server keys a data
//! directory opens with, decoded under the fixed Master keys through the
//! store's `fuzzing` entry point, as `Store::open` decodes it.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::MasterKeys;
use tabellarius_fuzz::master_keys;
use tabellarius_store::fuzzing::decode_server_keys;

fn keys() -> &'static MasterKeys {
    static KEYS: OnceLock<MasterKeys> = OnceLock::new();
    KEYS.get_or_init(master_keys)
}

fuzz_target!(|bytes: &[u8]| {
    let _ = decode_server_keys(bytes, keys());
});

//! A message that leaves (`mime`, `crypto`, `smtp`), any bytes in lines: what must
//! hold of its signatures is checked by [`verified`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::signed::verified;

fuzz_target!(|bytes: &[u8]| {
    verified(bytes);
});

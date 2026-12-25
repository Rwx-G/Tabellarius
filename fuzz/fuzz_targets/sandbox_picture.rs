//! A picture of a message (`sandbox`), as anyone may send it: what the child
//! makes of it, here in the process of the fuzzer, without its limits.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{pass_the_known_assertion, seen};

fuzz_target!(init: pass_the_known_assertion(), |picture: &[u8]| {
    // A hash that depended on anything but the picture would find no copy.
    assert_eq!(seen(picture), seen(picture));
});

//! ARC chains (`mail-auth-tab` and `spam`, story 4.2): the records of a DNS, then a whole message,
//! its seals included. One forwarder is believed, so what it says is read too. What must hold of
//! any of them is checked by [`judged`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::sent::judged;

fuzz_target!(|bytes: &[u8]| {
    judged(b"", bytes);
});

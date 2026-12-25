//! DKIM signatures and their keys (`mail-auth-tab`, story 4.2): the records of a DNS, then the
//! signatures of a message whose author is known. What must hold of any of them is checked by
//! [`judged`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::sent::judged;

fuzz_target!(|bytes: &[u8]| {
    judged(b"From: ann@example.org\r\n", bytes);
});

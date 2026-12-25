//! DMARC records (`mail-auth-tab`, story 4.2): the records of a DNS, one a line, for an author
//! three labels below the public suffix, then the rest of the message. What must hold of any of
//! them is checked by [`judged`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::sent::judged;

fuzz_target!(|bytes: &[u8]| {
    judged(b"From: ann@a.b.example.org\r\n", bytes);
});

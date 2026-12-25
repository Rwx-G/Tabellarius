//! SPF records (`mail-auth-tab`, story 4.2): the records of a DNS that a stranger wrote, one a
//! line, and what SPF makes of them for one client. What must hold of any of them is checked by
//! [`judged`].

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::sent::judged;

fuzz_target!(|bytes: &[u8]| {
    judged(b"", bytes);
});

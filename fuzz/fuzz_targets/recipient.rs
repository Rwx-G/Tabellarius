//! What an address leads to (`directory`): a recipient as an SMTP peer
//! writes it, resolved on a small directory, against a second
//! implementation that knows no steps.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::recipients::{expected, resolved};

fuzz_target!(|recipient: &str| {
    assert_eq!(resolved(recipient), expected(recipient));
});

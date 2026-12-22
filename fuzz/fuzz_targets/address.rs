//! Addresses of holders (`types`): the text an Administrator types on the
//! command line or in a request. One that reads has one stored form, which
//! every reader gives back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_types::address::Address;

fuzz_target!(|text: &str| {
    let address = match Address::parse_typed(text) {
        Ok(address) => address,
        Err(rule) => return assert!(!rule.to_string().is_empty()),
    };
    let stored = address.to_string();
    assert!(stored.is_ascii() && stored.len() <= Address::MAX_LEN);
    assert_eq!(stored, stored.to_ascii_lowercase());
    assert_eq!(Address::parse_typed(&stored).as_ref(), Ok(&address));
    let joined = Address::new(address.local_part(), address.domain().clone());
    assert_eq!(joined.as_ref(), Ok(&address));
    if let Some(unicode) = address.to_unicode() {
        assert_eq!(Address::parse_typed(&unicode).as_ref(), Ok(&address));
    }
});

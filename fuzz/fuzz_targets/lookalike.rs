//! What a name and a domain look like (`types`): the first line is the name
//! beside an address, the second a domain, the third another. All of it comes
//! with a message. A key is one whoever reads it again gets, and its size
//! follows that of the text.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::lookalike::{
    DomainKey, NameKey, ShownDomain, addresses_in, mixes_scripts, names_before, skeleton,
};
use tabellarius_types::registered::registered;

fuzz_target!(|text: &str| {
    let mut lines = text.splitn(3, '\n');
    let name = lines.next().unwrap_or_default();
    let shown = skeleton(name);
    assert_eq!(skeleton(&shown), shown);
    if let Some(key) = NameKey::of(name) {
        assert!(!key.as_str().is_empty());
        assert_eq!(NameKey::of(name).as_ref(), Some(&key));
        let shouted: String = name.chars().map(|c| c.to_ascii_uppercase()).collect();
        assert_eq!(NameKey::of(&shouted), Some(key), "{name:?}");
    }
    for address in addresses_in(name) {
        assert_eq!(AddressKey::of(address.as_str()), Some(address));
    }
    let mut domains = lines.filter_map(|line| DomainName::parse_typed(line.trim()).ok());
    let Some(one) = domains.next() else {
        return;
    };
    mixes_scripts(&one);
    for before in names_before(&one) {
        // Whole labels of it, not always the first ones: `mail.` may stand before.
        assert!(format!(".{one}.").contains(&format!(".{before}.")));
        assert_ne!(before, one);
    }
    let of_one = DomainKey::of(&one);
    let own = DomainName::parse(registered(one.as_str())).expect("a part of a name");
    assert_eq!(DomainKey::of(&own), of_one);
    let one = ShownDomain::of(&one);
    assert!(!one.is_close_to(&one));
    if let Some(other) = domains.next() {
        let other = ShownDomain::of(&other);
        assert_eq!(one.is_close_to(&other), other.is_close_to(&one));
    }
});

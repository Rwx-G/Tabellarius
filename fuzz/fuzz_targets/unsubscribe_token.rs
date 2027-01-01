//! A token of an unsubscribe as anyone may write it, in the path of a link and as
//! the local part of an address (`types`): one that reads is written back as
//! itself, and none is taken for right under a key nobody has seen (`crypto`).

#![no_main]

use std::num::NonZeroU64;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::MacKey;
use tabellarius_types::address::unquoted;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeToken};

static KEY: LazyLock<MacKey> = LazyLock::new(|| MacKey::ephemeral().expect("a key"));

fuzz_target!(|text: &str| {
    let of_a_link = UnsubscribeToken::read(text);
    if let Some(token) = &of_a_link {
        assert_eq!(token.to_string(), text.to_ascii_lowercase());
    }
    let of_mail = UnsubscribeToken::read_local_part(text);
    if let Some(token) = &of_mail {
        assert_eq!(
            token.local_part().to_string(),
            unquoted(text).to_ascii_lowercase()
        );
    }
    for token in [of_a_link, of_mail].into_iter().flatten() {
        let address = AddressKey::of("user01@example.net").expect("an address");
        let holder = IdHolder {
            identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
            address: &address,
        };
        for holder in [Some(holder), None] {
            let is_right = |signed: &[u8], mac: &_| KEY.verify_short(signed, mac).is_ok();
            assert_eq!(token.verified(holder, is_right), None);
        }
    }
});

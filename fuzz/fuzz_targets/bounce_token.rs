//! A local part as anyone may write it, read as the token of a return path
//! (`types`): one that reads is written back as itself, and none is taken for
//! right under a key nobody has seen (`crypto`).

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::MacKey;
use tabellarius_types::address::unquoted;
use tabellarius_types::bounce::BounceToken;

static KEY: LazyLock<MacKey> = LazyLock::new(|| MacKey::ephemeral().expect("a key"));

fuzz_target!(|local_part: &str| {
    let Some(token) = BounceToken::read(local_part) else {
        return;
    };
    assert_eq!(token.to_string(), unquoted(local_part).to_ascii_lowercase());
    let verified = token.verified(|signed, mac| KEY.verify_short(signed, mac).is_ok());
    assert_eq!(verified, None);
});

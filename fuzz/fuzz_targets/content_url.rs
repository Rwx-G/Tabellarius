//! What a stranger gives the Content origin (`content`): the token of a URL,
//! and the name of a file. A token that opens is the one that is written for
//! what it says, but for its MAC, which is taken for the right one here.

#![no_main]

#[path = "../../crates/content/tests/support/disposition.rs"]
mod disposition;

use std::cell::Cell;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_content::fuzzing::{attachment, clean_name, open, write};
use tabellarius_crypto::MacKey;

/// The characters of a token that have bits of its MAC, at the most.
const MAC_CHARACTERS: usize = 44;

static KEY: LazyLock<MacKey> = LazyLock::new(|| MacKey::ephemeral().expect("a key"));

fuzz_target!(|bytes: &[u8]| {
    let text = String::from_utf8_lossy(bytes);
    // The time of the seeds, which is that of the tests.
    let now = 1_798_156_800_000;
    let named = Cell::new(None);
    let opened = open(&text, now, |generation, _, _| {
        named.set(Some(generation));
        true
    });
    if let Some((object, expires_at)) = opened {
        let generation = named.get().expect("its key was asked for");
        let written = write(&object, expires_at, generation, &KEY);
        let signed = written.len() - MAC_CHARACTERS;
        assert_eq!(written.len(), text.len());
        assert_eq!(written[..signed], text[..signed]);
    }

    let clean = clean_name(&text);
    disposition::check(&attachment(Some(&text)), clean.as_deref());
    if let Some(clean) = clean {
        assert_eq!(clean_name(&clean).as_ref(), Some(&clean));
    }
});

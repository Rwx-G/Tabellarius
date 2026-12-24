//! A session of IMAP over TLS (`tabellarius-imap`) of an account that has mail,
//! once it signed in: whatever it says, every answer is one a client can read,
//! the server does not fail, and nothing it was told to do is said to be lost.
//! What a session changes is there for the next one, so two of them are not
//! compared.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{StreamInput, has_signed_in, runtime};
use tabellarius_imap::Event;
use tokio::runtime::Runtime;

fuzz_target!(|input: StreamInput<'_>| {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(runtime);
    let (_, events) = runtime.block_on(has_signed_in(&input.reads()));
    for event in [
        Event::SessionPanicked,
        Event::MailUnavailable,
        Event::MessageLost,
    ] {
        assert!(!events.contains(&event), "{event:?}");
    }
});

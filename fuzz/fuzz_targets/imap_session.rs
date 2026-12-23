//! A session of port 143 (`tabellarius-imap`) before TLS, from the first word
//! of the peer to its last. The same session is read whole and cut into reads:
//! the answers are the same, each is one a client can read, and nobody signs
//! in nor is asked for a credential. A handshake never starts: whatever
//! follows `STARTTLS` in the input comes before its answer.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::imap_stage::{Over, assert_same};
use tabellarius_fuzz::{StreamInput, runtime};
use tabellarius_imap::{Capability, Event, Stage};
use tokio::runtime::Runtime;

fuzz_target!(|input: StreamInput<'_>| {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(runtime);
    let heard = runtime.block_on(assert_same(Over::Plaintext, input.stream, &input.reads()));
    assert_eq!(heard.asked, []);
    assert!(!heard.events.contains(&Event::SessionPanicked));
    assert!(!heard.is_given_back);
    for line in &heard.lines {
        // The empty one is what asks for the response of `AUTHENTICATE`.
        assert_ne!(line, "+ ");
        for capability in Capability::ALL {
            let is_listed = line
                .strip_prefix("* CAPABILITY ")
                .is_some_and(|list| list.split(' ').any(|name| name == capability.name()));
            assert!(!is_listed || capability.is_served_at(Stage::Plaintext));
        }
    }
});

//! The reply of a child of the sandbox (`sandbox`), which may be in the hands
//! of whoever made its picture: one that reads is written back as it was.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_sandbox::REPLY_BYTES;
use tabellarius_sandbox::fuzzing::Reply;

fuzz_target!(|body: [u8; REPLY_BYTES]| {
    if let Some(reply) = Reply::parse(&body) {
        assert_eq!(reply.to_bytes(), body);
    }
});

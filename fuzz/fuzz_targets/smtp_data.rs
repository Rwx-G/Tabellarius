//! Message data (`smtp-proto-tab`): the input follows `DATA`, then is sent
//! again as chunks after `BDAT`, both twice, so that nothing of a message is
//! left to the next. Each session is read whole, cut into reads, and by a
//! strict reader.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::strict_reader::{assert_read_strictly, divide};
use tabellarius_fuzz::{SMTP_LIMITS, StreamInput};

fuzz_target!(|input: StreamInput<'_>| {
    // The end is added so that the second message is reached.
    let after_data = [b"DATA\r\n", input.stream, b"\r\n.\r\n"].concat().repeat(2);
    assert_read_strictly(
        SMTP_LIMITS,
        &after_data,
        &divide(&after_data, input.division),
    );

    let mut in_chunks = Vec::new();
    for chunk in input.reads() {
        in_chunks.extend_from_slice(format!("BDAT {}\r\n", chunk.len()).as_bytes());
        in_chunks.extend_from_slice(chunk);
    }
    in_chunks.extend_from_slice(b"BDAT 0 LAST\r\n");
    let mut in_chunks = in_chunks.repeat(2);
    in_chunks.extend_from_slice(b"QUIT\r\n");
    // Other cuts than the ends of the chunks.
    let reads = divide(&in_chunks, input.division.wrapping_add(1));
    assert_read_strictly(SMTP_LIMITS, &in_chunks, &reads);
});

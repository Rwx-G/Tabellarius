//! The replies of an SMTP server (`smtp-proto-tab`), up to the first that is
//! an error: the same whole and cut into reads, and the same once written
//! again. Each is read as the reply to `EHLO` too.

#![no_main]

use libfuzzer_sys::fuzz_target;
use smtp_proto_tab::response::parser::{MAX_RESPONSE_LENGTH, ResponseReceiver};
use smtp_proto_tab::{EhloResponse, Error, Response};
use tabellarius_fuzz::StreamInput;
use tabellarius_types::text::is_one_line;

/// The bytes of U+FFFD, which stands for one that is not UTF-8.
const REPLACEMENT_LEN: usize = 3;

fn replies(reads: &[&[u8]]) -> Vec<Result<Response<String>, Error>> {
    let mut receiver = ResponseReceiver::default();
    let mut replies = Vec::new();
    for read in reads {
        let mut bytes = read.iter();
        loop {
            match receiver.parse(&mut bytes) {
                Err(Error::NeedsMoreData) => break,
                Ok(reply) => replies.push(Ok(reply)),
                error => {
                    replies.push(error);
                    return replies;
                }
            }
        }
        assert!(bytes.as_slice().is_empty(), "a read is taken in whole");
    }
    replies
}

fuzz_target!(|input: StreamInput<'_>| {
    let whole = replies(&[input.stream]);
    assert_eq!(replies(&input.reads()), whole);
    for reply in whole.into_iter().flatten() {
        assert!(reply.code <= 999);
        assert!(reply.message.len() <= MAX_RESPONSE_LENGTH * REPLACEMENT_LEN);
        assert!(reply.message.split('\n').all(is_one_line));
        // Not of a code no server may send, nor when U+FFFD made it longer.
        let mut written = Vec::new();
        if reply.write(&mut written).is_ok() && written.len() <= MAX_RESPONSE_LENGTH {
            assert_eq!(replies(&[&written]), [Ok(reply.clone())]);
        }

        let offer = EhloResponse::from_response(&reply);
        assert_eq!(offer.is_ok(), reply.code == 250);
        // A host name such as `2.0.0` would be read as an enhanced code.
        let is_name = |host: &str| host.contains(|ch: char| ch != '.' && !ch.is_ascii_digit());
        let mut written = Vec::new();
        if let Ok(offer) = offer
            && is_name(&offer.hostname)
            && offer.write(&mut written).is_ok()
            && written.len() <= MAX_RESPONSE_LENGTH
        {
            assert_eq!(EhloResponse::parse(&mut written.iter()), Ok(offer));
        }
    }
});

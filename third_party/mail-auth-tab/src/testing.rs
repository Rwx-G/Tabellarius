/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

use crate::{
    AuthenticatedMessage, crypto::HashAlgorithm, dkim::Canonicalization, stream::MessageStream,
};

/// Asserts that `message` fed to a [`MessageStream`] in pieces of `chunk`
/// bytes yields the header fields and body hashes of the buffered parse.
pub fn assert_stream_matches_buffered(message: &[u8], chunk: usize) {
    let extra = [
        (Canonicalization::Relaxed, HashAlgorithm::Sha256),
        (Canonicalization::Simple, HashAlgorithm::Sha256),
    ];
    let mut stream = MessageStream::new().strict(false);
    for (canonicalization, hash) in extra {
        stream = stream.also_hash(canonicalization, hash);
    }
    for piece in message.chunks(chunk.max(1)) {
        stream.write(piece);
    }
    let streamed = stream.finish();
    let Some(buffered) = AuthenticatedMessage::parse_with_opts(message, None, false) else {
        assert!(streamed.is_err(), "streamed a message that does not parse");
        return;
    };
    let streamed = streamed.expect("stream failed on a message that parses");
    let parsed = streamed.message();
    let body = buffered.raw_body();

    assert!(parsed.is_streamed() && parsed.raw_body().is_empty());
    assert_eq!(parsed.headers, buffered.headers);
    assert_eq!(streamed.body.len, body.len() as u64);
    for expected in &buffered.body_hashes {
        assert!(parsed.body_hashes.contains(expected), "{expected:?}");
    }
    for (canonicalization, hash) in extra {
        let digest = hash.hash(canonicalization.canonical_body(body, 0));
        assert!(parsed.body_hashes.contains(&(
            canonicalization,
            hash,
            0,
            digest.as_ref().to_vec()
        )));
    }
}

/// The messages of the tests of DKIM and ARC, which stand after their records.
#[test]
fn a_stream_gives_what_a_whole_message_gives() {
    let resources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
    let mut messages = 0;
    for directory in ["dkim", "arc"] {
        for file in std::fs::read_dir(resources.join(directory)).unwrap() {
            let test = std::fs::read(file.unwrap().path()).unwrap();
            let end = test.windows(2).position(|two| two == b"\n\n").unwrap();
            let message = &test[end + 2..];
            for chunk in [1, 7, 4096, message.len()] {
                assert_stream_matches_buffered(message, chunk);
            }
            messages += 1;
        }
    }
    assert_ne!(messages, 0);
}

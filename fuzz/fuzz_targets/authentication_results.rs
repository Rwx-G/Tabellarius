//! The value of an `Authentication-Results` header (`mime`, RFC 8601), as a
//! stranger sends it. What is read of one that names nothing unusual is read
//! again the same from the plainest way to write it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_mime::{AuthenticationResults, authentication_results};

fuzz_target!(|bytes: &[u8]| {
    let Some(read) = authentication_results(bytes) else {
        return;
    };
    if let Some(written) = written(&read) {
        assert_eq!(
            authentication_results(written.as_bytes()),
            Some(read),
            "{written}"
        );
    }
});

/// `read` without a comment, a quote or a fold; none when a word of it needs
/// one.
fn written(read: &AuthenticationResults) -> Option<String> {
    let plain = |word: &str| {
        let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-');
        (!word.is_empty() && word.bytes().all(is_plain)).then(|| word.to_owned())
    };
    let mut text = plain(&read.authserv_id)?;
    if read.results.is_empty() {
        text.push_str("; none");
    }
    for result in &read.results {
        text += &format!("; {}={}", plain(&result.method)?, plain(&result.result)?);
        for (name, value) in &result.properties {
            text += &format!(" {}={}", plain(name)?, plain(value)?);
        }
    }
    Some(text)
}

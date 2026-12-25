//! What the spam filter keeps beside a message (`spam`): its verdict in an
//! account, and what was found before it was recorded in the queue. Bytes that
//! read as either are written back in the order of the filter and within its
//! bounds, and what is written is written the same from then on.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_spam::{ServerFindings, VerdictRecord};
use tabellarius_types::limits::{SPAM_FINDINGS_RECORD_MAX_BYTES, SPAM_RECORD_MAX_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(verdict) = VerdictRecord::from_bytes(bytes) {
        let written = verdict.to_bytes().expect("a verdict is written");
        assert_bounded(&written, bytes, SPAM_RECORD_MAX_BYTES);
        let read = VerdictRecord::from_bytes(&written).expect("it reads again");
        assert_eq!(read.to_bytes().expect("it is written again"), written);
        assert_eq!(
            (read.score, read.decision),
            (verdict.score, verdict.decision)
        );
    }
    if let Ok(findings) = ServerFindings::from_bytes(bytes) {
        let written = findings.to_bytes().expect("findings are written");
        assert_bounded(&written, bytes, SPAM_FINDINGS_RECORD_MAX_BYTES);
        let read = ServerFindings::from_bytes(&written).expect("it reads again");
        assert_eq!(read.to_bytes().expect("it is written again"), written);
        assert_eq!(
            (read.score(), read.facts()),
            (findings.score(), findings.facts())
        );
    }
});

/// The signals are cut to the bound. The layers are not: the server has few,
/// and bytes that name many are only as long as they came.
fn assert_bounded(written: &[u8], given: &[u8], most: usize) {
    assert!(written.len() <= most.max(given.len()));
}

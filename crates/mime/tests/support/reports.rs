//! What holds of a delivery report read from any bytes, for the tests and for
//! the fuzz target.

use tabellarius_mime::delivery_report;
use tabellarius_types::limits::{
    DELIVERY_REPORT_ANSWER_MAX_BYTES, DELIVERY_REPORT_HOST_MAX_BYTES,
    DELIVERY_REPORT_RECIPIENTS_MAX, DELIVERY_REPORT_SOURCE_MAX_BYTES, MIME_IDENTIFIER_MAX_BYTES,
};
use tabellarius_types::text::is_one_line;

pub fn check(bytes: &[u8]) {
    let read = delivery_report(bytes);
    let start = &bytes[..bytes.len().min(DELIVERY_REPORT_SOURCE_MAX_BYTES)];
    if start.len() < bytes.len() {
        // Whether it is whole may differ: only the longer one is cut.
        let of_start = delivery_report(start).map(|report| report.recipients.len());
        assert!(of_start >= read.as_ref().map(|report| report.recipients.len()));
    }
    let Some(report) = read else {
        return;
    };
    assert!(report.recipients.len() <= DELIVERY_REPORT_RECIPIENTS_MAX);
    let recipients = &report.recipients;
    let hosts = recipients.iter().filter_map(|it| it.remote_mta.as_ref());
    for host in hosts.chain(&report.reporting_mta) {
        holds(host.as_str(), DELIVERY_REPORT_HOST_MAX_BYTES);
    }
    for recipient in recipients {
        for address in [
            &recipient.original,
            &recipient.original_decoded,
            &recipient.address,
        ]
        .into_iter()
        .flatten()
        {
            holds(address.as_str(), MIME_IDENTIFIER_MAX_BYTES);
        }
        if let Some(diagnostic) = &recipient.diagnostic {
            for text in diagnostic.kind.iter().chain([&diagnostic.text]) {
                holds(text.as_str(), DELIVERY_REPORT_ANSWER_MAX_BYTES);
            }
        }
    }
}

fn holds(text: &str, most: usize) {
    assert!(!text.is_empty() && text.len() <= most, "{text:?}");
    assert!(is_one_line(text), "{text:?}");
}

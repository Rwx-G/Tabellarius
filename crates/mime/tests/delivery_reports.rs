//! Delivery reports: what is read of those servers write, and of those made to
//! mislead or to cost.

#![forbid(unsafe_code)]

#[path = "support/choice.rs"]
mod choice;
#[path = "support/processor.rs"]
mod processor;
#[path = "support/reports.rs"]
mod reports;

use std::fs;
use std::path::Path;
use std::time::Duration;

use choice::{Choice, replaced};
use processor::processor_time;
use tabellarius_mime::{
    DeliveryReport, EnhancedCode, ReportSource, ReportText, ReportedAction, ReportedRecipient,
    delivery_report,
};
use tabellarius_types::limits::{
    DELIVERY_REPORT_ANSWER_MAX_BYTES, DELIVERY_REPORT_HOST_MAX_BYTES,
    DELIVERY_REPORT_RECIPIENTS_MAX, DELIVERY_REPORT_SOURCE_MAX_BYTES, DELIVERY_STATUS_MAX_BYTES,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn report_of(name: &str) -> DeliveryReport {
    delivery_report(&fixture(name)).unwrap_or_else(|| panic!("{name} is a report"))
}

/// A report whose part for programs is `status`.
fn with_status(status: &str) -> Vec<u8> {
    format!(
        "Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\n\r\nSorry.\r\n\
         --b\r\nContent-Type: message/delivery-status\r\n\r\n{status}\r\n--b--\r\n"
    )
    .into_bytes()
}

fn read(status: &str) -> DeliveryReport {
    delivery_report(&with_status(status)).expect("a report")
}

fn text(text: Option<&ReportText>) -> &str {
    text.map_or("-", ReportText::as_str)
}

/// A recipient on one line, `-` in the place of what is missing.
fn line(recipient: &ReportedRecipient) -> String {
    let code = |code: Option<EnhancedCode>| code.map_or("-".to_owned(), |it| it.to_string());
    let diagnostic = recipient.diagnostic.as_ref().map_or("-".to_owned(), |it| {
        let basic = it.code.map_or("-".to_owned(), |code| code.to_string());
        let kind = text(it.kind.as_ref());
        format!("{kind} {basic} {}: {}", code(it.enhanced), it.text.as_str())
    });
    let decoded = recipient.original_decoded.as_ref();
    let decoded = decoded.map_or(String::new(), |it| format!("[{}]", it.as_str()));
    format!(
        "{}{decoded} {} {} {} {} | {diagnostic}",
        text(recipient.original.as_ref()),
        text(recipient.address.as_ref()),
        recipient.action.map_or("-", ReportedAction::name),
        code(recipient.status),
        text(recipient.remote_mta.as_ref()),
    )
}

fn lines(report: &DeliveryReport) -> Vec<String> {
    report.recipients.iter().map(line).collect()
}

// ---------------------------------------------------------------------------
// What servers write

#[test]
fn the_reports_of_servers_are_read() {
    for (name, expected) in [
        (
            "report-postfix.eml",
            &[
                "first+last@example.org user@example.org failed 5.1.1 mail.example.org | \
                 smtp 550 5.1.1: 550 5.1.1 <user@example.org>: Recipient address rejected: \
                 User unknown",
            ][..],
        ),
        (
            "report-exim.eml",
            &["- user@example.org failed 5.0.0 mail.example.org | \
               smtp 550 5.7.1: 550 5.7.1 Refused"],
        ),
        (
            "report-exchange.eml",
            &["user@example.org user@example.org failed 5.1.10 - | \
               smtp 550 5.1.10: 550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient not found \
               by SMTP address lookup"],
        ),
        (
            "report-gmail.eml",
            &["- user@example.org failed 5.1.1 mail.example.org | \
               smtp 550 5.1.1: 550-5.1.1 The email account that you tried to reach does not \
               exist. Please try 550-5.1.1 double-checking the recipient's email address for \
               typos or 550 5.1.1 unnecessary spaces."],
        ),
        (
            "report-utf-8.eml",
            &[
                "andr\u{e9}@example.org andr\u{e9}@example.org failed 5.2.2 - | \
               smtp 552 5.2.2: 552 5.2.2 Bo\u{ee}te pleine",
            ],
        ),
    ] {
        let report = report_of(name);
        assert_eq!(lines(&report), expected, "{name}");
        assert_eq!(text(report.reporting_mta.as_ref()), "mx.example.org");
        assert_eq!(report.source, ReportSource::StatusPart);
        assert!(report.is_whole, "{name}");
        reports::check(&fixture(name));
    }
}

#[test]
fn the_failures_of_a_text_are_read_and_nothing_of_the_copy() {
    for (name, expected) in [
        (
            "report-qmail.eml",
            [
                "- user@example.org failed 5.1.1 - | \
                 - - -: Sorry, no mailbox here by that name. (#5.1.1)",
                "- other@example.org failed - - | \
                 smtp 550 5.7.1: 550 5.7.1 Refused Giving up on 192.0.2.10.",
            ],
        ),
        (
            "report-exim-text.eml",
            [
                "alias@example.org user@example.org failed - - | \
                 smtp 550 5.1.1: 550 5.1.1 User unknown",
                "- other@example.org failed - - | - - -: Unrouteable address",
            ],
        ),
    ] {
        let mail = fixture(name);
        for mail in [replaced(&mail, b"\r\n", b"\n"), mail] {
            let report = delivery_report(&mail).expect("a report");
            assert_eq!(lines(&report), expected, "{name}");
            assert_eq!(report.source, ReportSource::Text);
            assert!(report.recipients.iter().all(ReportedRecipient::has_failed));
            assert!(report.is_whole, "{name}");
        }
    }
}

#[test]
fn the_address_an_alias_of_exim_had_is_the_original() {
    let mail = "X-Failed-Recipients: a@example.org\n\n\
                This message was created automatically by mail delivery software.\n\n\
                The following address(es) failed:\n\n\
                \x20 pipe to |/usr/bin/program\n    generated by list@example.org\n    No\n\
                \x20 pipe to |/usr/bin/program\n    generated by list@example.org\n\
                \x20   (ultimately generated from first@example.org)\n    No\n\
                \x20 an undisclosed address\n    (generated from first@example.org)\n    No\n\
                \x20 a@example.org\n    No\n    (generated from other@example.org)\n\n";
    let report = delivery_report(mail.as_bytes()).expect("a report");
    let expected = [
        "list@example.org - failed - - | - - -: No",
        "first@example.org - failed - - | - - -: No",
        "first@example.org - failed - - | - - -: No",
        // What another server answered says nothing of the original.
        "- a@example.org failed - - | - - -: No (generated from other@example.org)",
    ];
    assert_eq!(lines(&report), expected);
}

#[test]
fn a_notice_of_delay_or_of_absence_is_no_report() {
    for name in ["exim-delayed.eml", "out-of-office.eml", "plain.eml"] {
        assert_eq!(delivery_report(&fixture(name)), None, "{name}");
    }
    // Not even when it says that some other recipient failed.
    let mail = [
        &b"X-Failed-Recipients: user@example.org\r\n"[..],
        &fixture("exim-delayed.eml"),
    ]
    .concat();
    assert_eq!(delivery_report(&mail), None);
}

#[test]
fn the_list_of_a_returned_message_is_not_that_of_the_text() {
    let mail = "X-Failed-Recipients: user@example.org\n\n\
                This message was created automatically by mail delivery software.\n\n\
                ------ This is a copy of the message, including all the headers. ------\n\n\
                The following address(es) failed:\n\n  copied@example.org\n    No\n\n";
    assert_eq!(delivery_report(mail.as_bytes()), None);
}

// ---------------------------------------------------------------------------
// Where a report stands

#[test]
fn an_encoded_status_part_is_read() {
    const STATUS: &str = "Reporting-MTA: dns; mx.example.org\r\n\r\n\
                          Final-Recipient: rfc822; user@example.org\r\nAction: failed\r\n";
    let plain = read(STATUS);
    assert_eq!(lines(&plain), ["- user@example.org failed - - | -"]);
    let quoted = STATUS.replace('=', "=3D").replace("user", "=75s=\r\ner");
    let base64 = "UmVwb3J0aW5nLU1UQTogZG5zOyBteC5leGFtcGxlLm9yZw0KDQpGaW5hbC1SZWNp\r\n\
                  cGllbnQ6IHJmYzgyMjsgdXNlckBleGFtcGxlLm9yZw0KQWN0aW9uOiBmYWlsZWQN\r\nCg==";
    for (encoding, body) in [("quoted-printable", quoted.as_str()), ("base64", base64)] {
        let mail = format!(
            "Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\n\
             Content-Type: message/delivery-status\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n{body}\r\n--b--\r\n"
        );
        assert_eq!(
            delivery_report(mail.as_bytes()),
            Some(plain.clone()),
            "{encoding}"
        );
    }
}

#[test]
fn a_report_inside_a_returned_message_is_not_read() {
    let inner = String::from_utf8(fixture("report-postfix.eml")).expect("ASCII");
    for mail in [
        format!("Content-Type: message/rfc822\r\n\r\n{inner}"),
        format!(
            "Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\n\r\nSorry.\r\n--b\r\n\
             Content-Type: message/rfc822\r\n\r\n{inner}\r\n--b--\r\n"
        ),
        format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n{}\r\n--b--\r\n",
            &inner[inner.find("Content-Type").expect("a type")..]
        ),
    ] {
        assert_eq!(delivery_report(mail.as_bytes()), None);
    }
}

#[test]
fn any_multipart_may_hold_a_report_and_the_first_one_counts() {
    let part = |user: &str| {
        format!(
            "--b\r\nContent-Type: message/delivery-status\r\n\r\n\
             Final-Recipient: rfc822; {user}@example.org\r\n\r\n"
        )
    };
    let mail = format!(
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n{}{}--b--\r\n",
        part("one"),
        part("two")
    );
    let report = delivery_report(mail.as_bytes()).expect("a report");
    assert_eq!(lines(&report), ["- one@example.org - - - | -"]);
}

#[test]
fn a_status_part_that_says_nothing_is_a_report_without_recipients() {
    for status in [
        "",
        "\r\n\r\n",
        "no field",
        "Reporting-MTA: dns; mx.example.org\r\n",
    ] {
        let report = read(status);
        assert!(report.recipients.is_empty(), "{status}");
        assert!(report.is_whole, "{status}");
    }
}

// ---------------------------------------------------------------------------
// What a recipient's fields say

const TWO_RECIPIENTS: &str = "Reporting-MTA: dns; mx.example.org\r\n\r\n\
     Original-Recipient: rfc822; first+2Blast@example.org\r\n\
     Final-Recipient: rfc822; user@example.org\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n\
     Final-Recipient: rfc822; slow@example.org\r\nAction: delayed\r\nStatus: 4.4.1\r\n\
     Diagnostic-Code: X-Postfix; connect to slow.example.org:25:\r\n    timed out\r\n";

#[test]
fn a_report_may_have_a_failure_and_a_delay() {
    let report = read(TWO_RECIPIENTS);
    let expected = [
        "first+2Blast@example.org[first+last@example.org] user@example.org failed 5.1.1 - | -",
        "- slow@example.org delayed 4.4.1 - | \
         x-postfix - -: connect to slow.example.org:25: timed out",
    ];
    assert_eq!(lines(&report), expected);
    let failed = report.recipients.iter().map(ReportedRecipient::has_failed);
    assert_eq!(failed.collect::<Vec<_>>(), [true, false]);
    assert!(report.is_whole);
}

/// As an Exim 4.84 built with `EXPERIMENTAL_DSN` writes them.
const WITHOUT_EMPTY_LINES: &str = "Reporting-MTA: dns; mx.example.org\n\n\
     Action: failed\nFinal-Recipient: rfc822;one@example.org\nStatus: 5.0.0\n\
     Remote-MTA: dns; mail.example.org\nDiagnostic-Code: smtp; 550\n\
     Action: delayed\nFinal-Recipient: rfc822;two@example.org\nStatus: 4.0.0\n\
     Action: failed\nFinal-Recipient: rfc822;three@example.org\nStatus: 5.0.0\n";

#[test]
fn a_second_last_address_begins_a_recipient() {
    let expected = [
        "- one@example.org failed 5.0.0 mail.example.org | smtp 550 -: 550",
        "- two@example.org delayed 4.0.0 - | -",
        "- three@example.org failed 5.0.0 - | -",
    ];
    assert_eq!(lines(&read(WITHOUT_EMPTY_LINES)), expected);
    // In the order of RFC 3464.
    let report = read(
        "Original-Recipient: rfc822; a@example.org\r\nFinal-Recipient: rfc822; one@example.org\r\n\
         Action: failed\r\n\
         Original-Recipient: rfc822; b@example.org\r\nFinal-Recipient: rfc822; two@example.org\r\n\
         Action: delayed\r\n",
    );
    let expected = [
        "a@example.org one@example.org failed - - | -",
        "b@example.org two@example.org delayed - - | -",
    ];
    assert_eq!(lines(&report), expected);
}

#[test]
fn a_line_of_blanks_ends_a_recipient() {
    let report = read(
        "Reporting-MTA: dns; mx.example.org\r\n \t\r\n\
         Final-Recipient: rfc822; one@example.org\r\n  \r\n\
         Action: failed\r\nFinal-Recipient: rfc822; two@example.org\r\n",
    );
    let expected = [
        "- one@example.org - - - | -",
        "- two@example.org failed - - | -",
    ];
    assert_eq!(text(report.reporting_mta.as_ref()), "mx.example.org");
    assert_eq!(lines(&report), expected);
}

#[test]
fn a_failure_is_what_the_action_says_and_else_a_status_of_class_five() {
    for action in ReportedAction::ALL {
        for status in ["5.0.0", "4.0.0", "2.0.0"] {
            let name = action.name().to_uppercase();
            let report = read(&format!("Action: {name} (so)\r\nStatus: {status}\r\n"));
            let recipient = &report.recipients[0];
            assert_eq!(recipient.action, Some(action));
            assert_eq!(recipient.has_failed(), action == ReportedAction::Failed);
        }
    }
    for (fields, has_failed) in [
        ("Status: 5.1.1 (gone)\r\n", true),
        ("Action: bounced\r\nStatus: 5.1.1\r\n", true),
        ("Action: bounced\r\nStatus: 4.1.1\r\n", false),
        ("Status: 2.0.0\r\n", false),
        ("Status: 5\r\n", false),
        ("Action: bounced\r\n", false),
        ("Diagnostic-Code: smtp; 550 5.1.1 No\r\n", false),
    ] {
        let report = read(fields);
        assert_eq!(report.recipients[0].has_failed(), has_failed, "{fields}");
    }
}

#[test]
fn the_first_of_a_repeated_field_counts() {
    let report = read(
        "Reporting-MTA: dns; one.example.org\r\nReporting-MTA: dns; two.example.org\r\n\r\n\
         Final-Recipient: rfc822; user@example.org\r\nX-Unknown: a\r\n\
         Remote-MTA: dns; mail.example.org\r\nRemote-MTA: X-ip; [192.0.2.10]\r\n\
         action: delayed\r\nAction: failed\r\n",
    );
    assert_eq!(text(report.reporting_mta.as_ref()), "one.example.org");
    let expected = ["- user@example.org delayed - mail.example.org | -"];
    assert_eq!(lines(&report), expected);
}

#[test]
fn a_folded_answer_is_one_line() {
    let report = read(
        "Final-Recipient: rfc822; user@example.org\r\n\
         Diagnostic-Code: smtp;\r\n 550 5.1.1\r\n\tNo\u{7} such\u{1b}[31m\r\n   user\r\n \u{202e}here\r\n",
    );
    let diagnostic = report.recipients[0].diagnostic.as_ref().expect("an answer");
    assert_eq!(diagnostic.code, Some(550));
    assert_eq!(diagnostic.enhanced, EnhancedCode::parse("5.1.1"));
    let answer = diagnostic.text.as_str();
    assert!(tabellarius_types::text::is_one_line(answer), "{answer:?}");
    assert!(answer.starts_with("550 5.1.1 No"), "{answer:?}");
    assert!(!answer.contains("  "), "{answer:?}");
    assert!(report.is_whole);
}

// ---------------------------------------------------------------------------
// Limits

#[test]
fn a_long_answer_is_cut_at_a_character() {
    for (letter, more) in [("a", 0), ("a", 1), ("\u{e9}", 1), ("\u{1f4e7}", 1)] {
        let count = DELIVERY_REPORT_ANSWER_MAX_BYTES / letter.len() + more;
        let report = read(&format!(
            "Diagnostic-Code: smtp; {}\r\n",
            letter.repeat(count)
        ));
        let diagnostic = report.recipients[0].diagnostic.as_ref().expect("an answer");
        let kept = DELIVERY_REPORT_ANSWER_MAX_BYTES / letter.len();
        assert_eq!(diagnostic.text.as_str(), letter.repeat(kept));
        assert_eq!(report.is_whole, more == 0);
    }
}

#[test]
fn a_long_host_is_left_out() {
    for (length, is_kept) in [
        (DELIVERY_REPORT_HOST_MAX_BYTES, true),
        (DELIVERY_REPORT_HOST_MAX_BYTES + 1, false),
    ] {
        let host = "a".repeat(length);
        let report = read(&format!(
            "Reporting-MTA: dns; {host}\r\n\r\nAction: failed\r\nRemote-MTA: dns; {host}\r\n"
        ));
        assert_eq!(report.reporting_mta.is_some(), is_kept);
        assert_eq!(report.recipients[0].remote_mta.is_some(), is_kept);
        assert_eq!(report.is_whole, is_kept);
    }
}

#[test]
fn the_recipients_past_the_limit_are_left_out() {
    let of = |count: usize, one: &dyn Fn(usize) -> String| (0..count).map(one).collect::<String>();
    let status = |count| {
        let one = |at| format!("Final-Recipient: rfc822; u{at}@example.org\r\n\r\n");
        with_status(&of(count, &one))
    };
    let qmail = |count| {
        let one = |at| format!("<u{at}@example.org>:\nNo. (#5.1.1)\n\n");
        format!(
            "\nHi. This is the program.\n\n{}--- Copy.\n",
            of(count, &one)
        )
        .into_bytes()
    };
    let exim = |count| {
        let one = |at| format!("  u{at}@example.org\n    No\n");
        format!(
            "X-Failed-Recipients: a\n\nThis message was created automatically by mail delivery \
             software.\n\nThe following address(es) failed:\n\n{}\n",
            of(count, &one)
        )
        .into_bytes()
    };
    for mail in [&status as &dyn Fn(usize) -> Vec<u8>, &qmail, &exim] {
        for (more, is_whole) in [(0, true), (1, false), (50, false)] {
            let report = delivery_report(&mail(DELIVERY_REPORT_RECIPIENTS_MAX + more));
            let report = report.expect("a report");
            assert_eq!(report.recipients.len(), DELIVERY_REPORT_RECIPIENTS_MAX);
            assert_eq!(report.is_whole, is_whole, "{more}");
        }
    }
}

#[test]
fn what_is_past_the_limits_of_a_report_is_not_read() {
    let group = "Final-Recipient: rfc822; user@example.org\r\n\r\n";
    let padding = |length: usize| format!("X-Padding: {}\r\n\r\n", "a".repeat(length));
    // The status part.
    let long = format!("{group}{}{group}", padding(DELIVERY_STATUS_MAX_BYTES));
    let report = read(&long);
    assert_eq!((report.recipients.len(), report.is_whole), (1, false));
    // The message.
    let before = "a".repeat(DELIVERY_REPORT_SOURCE_MAX_BYTES);
    let late = replaced(&with_status(group), b"Sorry.", before.as_bytes());
    assert_eq!(delivery_report(&late), None);
    reports::check(&late);
    // What a report returns may be as long as it wants.
    let mut returned = with_status(group);
    returned.truncate(returned.len() - "--\r\n".len());
    returned.extend_from_slice(b"\r\nContent-Type: message/rfc822\r\n\r\n\r\n");
    returned.extend_from_slice(before.as_bytes());
    let report = delivery_report(&returned).expect("a report");
    assert_eq!((report.recipients.len(), report.is_whole), (1, true));
    reports::check(&returned);
}

/// Every start of a report says of each recipient what the whole one does, or
/// nothing, and that it is not whole until all are there.
#[test]
fn a_cut_report_gives_the_recipients_read_whole() {
    for mail in [
        fixture("report-postfix.eml"),
        fixture("report-utf-8.eml"),
        with_status(TWO_RECIPIENTS),
        with_status(WITHOUT_EMPTY_LINES),
        with_status(&TWO_RECIPIENTS.replace("\r\n\r\n", "\r\n \r\n")),
    ] {
        let whole = delivery_report(&mail).expect("a report");
        for length in 0..mail.len() {
            let Some(report) = delivery_report(&mail[..length]) else {
                continue;
            };
            assert!(whole.recipients.starts_with(&report.recipients), "{length}");
            assert!(!report.is_whole || report == whole, "{length}");
        }
        assert_eq!(delivery_report(&mail).as_ref(), Some(&whole));
    }
}

#[test]
fn a_text_cut_at_the_limit_gives_the_recipients_read_whole() {
    let entry = "<user@example.org>:\nNo. (#5.1.1)\n\n";
    let start = "\nHi. This is the program.\n\n";
    let padding = format!("-{}", "a".repeat(DELIVERY_REPORT_SOURCE_MAX_BYTES));
    // The limit falls in the answer of the second recipient.
    let long = format!("{start}{entry}<other@example.org>:\n{padding}");
    let report = delivery_report(long.as_bytes()).expect("a report");
    assert_eq!((report.recipients.len(), report.is_whole), (1, false));
    reports::check(long.as_bytes());
    // It falls in the copy.
    let long = format!("{start}{entry}{padding}");
    let report = delivery_report(long.as_bytes()).expect("a report");
    assert_eq!((report.recipients.len(), report.is_whole), (1, true));
    reports::check(long.as_bytes());
}

// ---------------------------------------------------------------------------
// Any bytes

const PIECES: &[&[u8]] = &[
    b"\r\n",
    b"\n",
    b"\r\n\r\n",
    b" ",
    b"\t",
    b";",
    b"rfc822;",
    b"utf-8;",
    b"smtp;",
    b"dns;",
    b"Final-Recipient:",
    b"Original-Recipient:",
    b"Action: failed",
    b"Status: 5.1.1",
    b"Diagnostic-Code:",
    b"Remote-MTA:",
    b"user@example.org",
    b"+2B",
    b"+C3",
    b"\\x{E9}",
    b"\\x{",
    b"550 5.1.1 ",
    b"<",
    b">:",
    b"  ",
    b"\"",
    b"(#5.1.1)",
    b"Remote host said: ",
    b"SMTP error from remote: ",
    b"--- ",
    b"--b",
    b"\xff\xfe",
    b"\x00\x07",
    "\u{202e}\u{1f4e7}".as_bytes(),
];

/// The start of a report in each format, and what then begins the message it
/// returns.
const REPORTS: &[(&[u8], &[u8])] = &[
    (
        b"Content-Type: multipart/report; boundary=b\r\n\r\n--b\r\n\
      Content-Type: message/delivery-status\r\n\r\n",
        b"\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n",
    ),
    (
        b"\nHi. This is the program.\n\n",
        b"\n\n--- Below is a copy.\n\n",
    ),
    (
        b"X-Failed-Recipients: a\n\nThis message was created automatically by mail delivery \
      software.\n\nThe following address(es) failed:\n\n",
        b"\n\n------ This is a copy of the message. ------\n\n",
    ),
];

const RETURNED: &[u8] =
    b"Reporting-MTA: dns; returned\r\nX-Failed-Recipients: returned@example.org\r\n\
      Content-Type: message/delivery-status\r\n\r\n\
      Final-Recipient: rfc822; returned@example.org\r\nAction: failed\r\n\
      Diagnostic-Code: smtp; 550 returned\r\n\r\n\
      <returned@example.org>:\r\nRemote host said: 550 returned\r\n\r\n\
      The following address(es) failed:\r\n\r\n  returned@example.org\r\n    returned\r\n";

#[test]
fn what_is_read_of_any_bytes_holds() {
    let mut choice = Choice(0x2545_f491_4f6c_dd1d);
    for _ in 0..20_000 {
        let (start, before_copy) = REPORTS[choice.below(REPORTS.len())];
        let mut mail = [start, &choice.row(PIECES, 40)].concat();
        reports::check(&mail);
        mail.extend_from_slice(before_copy);
        mail.extend_from_slice(RETURNED);
        reports::check(&mail);
        if let Some(report) = delivery_report(&mail) {
            let mut read = lines(&report);
            read.extend(report.reporting_mta.map(|host| host.as_str().to_owned()));
            assert!(!read.concat().contains("returned"), "{read:?}");
        }
    }
}

/// Far more than it takes, and far less than work that grows with the square of
/// what is read.
#[test]
fn a_hostile_report_costs_little() {
    const TIME: Duration = Duration::from_secs(2);
    for (start, _) in REPORTS {
        for piece in PIECES {
            let count = DELIVERY_REPORT_SOURCE_MAX_BYTES / piece.len();
            let mail = [start, &piece.repeat(count)[..]].concat();
            let before = processor_time();
            delivery_report(&mail);
            let time = processor_time() - before;
            assert!(
                time < TIME,
                "{:?}: {time:?}",
                String::from_utf8_lossy(piece)
            );
        }
    }
}

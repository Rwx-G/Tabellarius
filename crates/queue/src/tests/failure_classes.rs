//! What a failure is about: every row of both tables at every stage, every
//! code that is registered, and that no word makes an address none.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_identity::SuppressionCause;
use tabellarius_mime::delivery_report;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::limits::{
    POLICY_FAILURE_ALERT_SPAN, POLICY_FAILURE_CHECK_INTERVAL, POLICY_FAILURE_DOMAINS_TOLD,
    POLICY_FAILURE_TOLD_INTERVAL, SUPPRESSED_RECORD_INTERVAL, SUPPRESSION_LIST_RETENTION,
    SUPPRESSION_LIST_RETENTION_MAX, SUPPRESSION_LIST_RETENTION_MIN,
};

use crate::{
    Answer, AnsweredCommand, BounceReport, ClassRow, Codes, EnhancedCode, FAILURE_CLASSES,
    FailureClass, Judgment, KNOWN_ANSWERS, KnownAnswer, KnownCause, OwnCause, Reply,
};

/// The codes of the registry, by their subject and detail.
fn registered() -> Vec<(u16, u16)> {
    let codes = include_str!("../../tests/fixtures/enhanced-status-codes.txt")
        .lines()
        .filter_map(|line| line.strip_prefix("X."))
        .map(|line| {
            let code = line.split(' ').next().expect("a code");
            let (subject, detail) = code.split_once('.').expect("two numbers");
            let number = |text: &str| text.parse().expect("a number");
            (number(subject), number(detail))
        })
        .collect::<Vec<_>>();
    assert!(codes.contains(&(0, 0)) && codes.contains(&(7, 1)));
    codes
}

fn is_before_recipient(command: AnsweredCommand) -> bool {
    !matches!(
        command,
        AnsweredCommand::RcptTo | AnsweredCommand::Data | AnsweredCommand::EndOfData
    )
}

fn enhanced(text: &str) -> EnhancedCode {
    tabellarius_mime::EnhancedCode::parse(text)
        .expect("a code")
        .into()
}

const NOBODY: &str = "mx.example.net";

/// The answer to `command` that starts as `codes` does, such as `550 5.1.1`.
fn answer(command: AnsweredCommand, codes: &str, host: &str, text: &str) -> Answer {
    let (code, more) = codes.split_once(' ').unwrap_or((codes, ""));
    Answer::Reply(Arc::new(Reply {
        host: host.into(),
        command,
        code: code.parse().expect("a number"),
        enhanced: (!more.is_empty()).then(|| enhanced(more)),
        text: text.to_owned(),
        remote_id: None,
    }))
}

fn refusal(command: AnsweredCommand, codes: &str) -> FailureClass {
    Judgment::of_refusal(&answer(command, codes, NOBODY, "No"), true).class
}

/// What a row says of a code, without the code that judges.
fn is_named(row: &ClassRow, (subject, detail): (u16, u16)) -> bool {
    match row.codes {
        Codes::Enhanced {
            subject: of,
            detail: what,
        } => (of, what) == (subject, detail),
        Codes::Subject(of) => of == subject,
        Codes::Basic(_) | Codes::BeforeRecipient => false,
    }
}

#[test]
fn every_row_has_its_class_at_every_stage() {
    for row in FAILURE_CLASSES {
        let codes: Vec<String> = match row.codes {
            Codes::Basic(code) => vec![code.to_string()],
            Codes::BeforeRecipient => vec!["500".to_owned(), "554".to_owned()],
            _ => {
                let named = registered().into_iter().filter(|&code| is_named(row, code));
                let named = named.map(|(subject, detail)| format!("550 5.{subject}.{detail}"));
                named.collect()
            }
        };
        assert!(!codes.is_empty(), "{row:?} names a registered code");
        for code in &codes {
            for &command in AnsweredCommand::ALL {
                let is_before = is_before_recipient(command);
                let expected = match (row.codes, row.class) {
                    // No recipient was named, so none is refused.
                    (Codes::Basic(_), FailureClass::InvalidAddress) if is_before => {
                        FailureClass::Policy
                    }
                    (_, FailureClass::InvalidAddress) if is_before => FailureClass::Other,
                    (Codes::BeforeRecipient, _) if !is_before => FailureClass::Other,
                    (_, class) => class,
                };
                assert_eq!(refusal(command, code), expected, "{code} to {command:?}");
            }
        }
    }
}

#[test]
fn a_registered_code_has_a_class_of_its_own_only_if_a_row_says_so() {
    for code in registered() {
        let rows: Vec<_> = FAILURE_CLASSES
            .iter()
            .filter(|row| is_named(row, code))
            .collect();
        assert!(rows.len() <= 1, "{code:?} has one row at most: {rows:?}");
        let class = rows.first().map_or(FailureClass::Other, |row| row.class);
        let (subject, detail) = code;
        let codes = format!("550 5.{subject}.{detail}");
        assert_eq!(refusal(AnsweredCommand::RcptTo, &codes), class, "{codes}");
        // It may pass: nothing is known of the address.
        let codes = format!("450 4.{subject}.{detail}");
        let passing = refusal(AnsweredCommand::RcptTo, &codes);
        assert_eq!(passing.suppresses(), None, "{codes}");
        assert_eq!(
            passing == FailureClass::Policy,
            class == FailureClass::Policy,
            "{codes}"
        );
    }
}

#[test]
fn what_is_unclear_or_disagrees_only_fails() {
    for codes in [
        "550",
        "553",
        "550 5.2.2",
        "550 5.1.2",
        "550 5.4.1",
        "550 4.2.1",
        "550 4.7.1",
        "550 2.1.1",
        "450 5.1.1",
        "450 5.7.1",
        "450",
        "456",
        // Nothing registered them.
        "550 5.1.999",
        "550 5.9.1",
    ] {
        let class = refusal(AnsweredCommand::RcptTo, codes);
        assert_eq!(class, FailureClass::Other, "{codes}");
    }
    // Without one that agrees, the basic code alone counts.
    let refused = refusal(AnsweredCommand::RcptTo, "556 4.1.10");
    assert_eq!(refused, FailureClass::InvalidAddress);
    let refused = refusal(AnsweredCommand::Connect, "554 4.3.2");
    assert_eq!(refused, FailureClass::Policy);
    // One that agrees wins.
    let refused = refusal(AnsweredCommand::RcptTo, "556 5.3.2");
    assert_eq!(refused, FailureClass::Other);
    let refused = refusal(AnsweredCommand::Connect, "554 5.3.2");
    assert_eq!(refused, FailureClass::Other);
}

#[test]
fn an_answer_to_a_message_suppresses_only_its_one_recipient() {
    for row in FAILURE_CLASSES {
        let codes = match row.codes {
            Codes::Enhanced { subject, detail } => format!("550 5.{subject}.{detail}"),
            Codes::Basic(code) => code.to_string(),
            Codes::Subject(subject) => format!("550 5.{subject}.1"),
            Codes::BeforeRecipient => continue,
        };
        for &command in AnsweredCommand::ALL {
            let told = answer(command, &codes, NOBODY, "No");
            let alone = Judgment::of_refusal(&told, true).class;
            let among_others = Judgment::of_refusal(&told, false).class;
            let is_to_the_message =
                matches!(command, AnsweredCommand::Data | AnsweredCommand::EndOfData);
            let expected = match alone {
                FailureClass::InvalidAddress if is_to_the_message => FailureClass::Other,
                class => class,
            };
            assert_eq!(among_others, expected, "{codes} to {command:?}");
        }
    }
    let told = answer(AnsweredCommand::EndOfData, "550 5.1.1", NOBODY, "No");
    let alone = Judgment::of_refusal(&told, true).class;
    assert_eq!(alone, FailureClass::InvalidAddress);
}

#[test]
fn the_codes_that_counted_are_told() {
    let judged = |codes| {
        let judged =
            Judgment::of_refusal(&answer(AnsweredCommand::RcptTo, codes, NOBODY, ""), true);
        (judged.code, judged.enhanced.map(|code| code.to_string()))
    };
    assert_eq!(judged("550 5.1.10"), (Some(550), Some("5.1.10".to_owned())));
    assert_eq!(judged("550 4.2.1"), (Some(550), None));
}

#[test]
fn of_our_own_causes_a_null_mx_alone_makes_an_address_none() {
    for &cause in OwnCause::ALL {
        let judged = Judgment::of_refusal(&Answer::Own(cause), false);
        if cause == OwnCause::NoMx {
            assert_eq!(judged.class, FailureClass::InvalidAddress);
            assert_eq!(judged.enhanced, Some(enhanced("5.1.10")));
        } else {
            assert_eq!(judged.class, FailureClass::Other, "{cause:?}");
        }
        let expired = Judgment::of_expiry(Some(&Answer::Own(cause)));
        assert_eq!(expired.class, FailureClass::Other, "{cause:?}");
    }
}

#[test]
fn an_expiry_is_a_policy_failure_when_its_last_answer_was_and_never_suppresses() {
    let expired = |command, codes: &str| {
        Judgment::of_expiry(Some(&answer(command, codes, NOBODY, "Later"))).class
    };
    for (subject, detail) in registered() {
        for codes in [
            format!("450 4.{subject}.{detail}"),
            format!("550 5.{subject}.{detail}"),
        ] {
            for &command in AnsweredCommand::ALL {
                let class = expired(command, &codes);
                assert_ne!(class, FailureClass::InvalidAddress, "{codes}");
                let is_policy = refusal(command, &codes) == FailureClass::Policy;
                assert_eq!(class == FailureClass::Policy, is_policy, "{codes}");
            }
        }
    }
    let policy = expired(AnsweredCommand::EndOfData, "451 4.7.0");
    assert_eq!(policy, FailureClass::Policy);
    // A server that refuses this one at once is asked again until the end.
    assert_eq!(
        expired(AnsweredCommand::Connect, "554"),
        FailureClass::Policy
    );
    assert_eq!(
        expired(AnsweredCommand::Connect, "421"),
        FailureClass::Other
    );
    assert_eq!(Judgment::of_expiry(None).class, FailureClass::Other);
}

/// The code of a known answer, with a basic one.
fn codes_of(known: &KnownAnswer) -> String {
    format!("{}50 {}", known.code.class, known.code)
}

#[test]
fn every_known_answer_is_told_by_its_receiver_its_code_and_all_its_words() {
    for known in KNOWN_ANSWERS {
        assert!(!known.receivers.is_empty() && !known.words.is_empty());
        assert!(
            known.source.starts_with("https://"),
            "{} is no page",
            known.source
        );
        // A word in capitals, or with a dot in it, would never be found.
        for word in known.words {
            assert!(word.chars().all(|it| it.is_ascii_lowercase()), "{word}");
        }
        let text = known.words.join(" so ").to_uppercase();
        let cause = |host: &str, code, text: &str| {
            KnownAnswer::find(Some(host), code, text).map(|known| known.cause)
        };
        for name in known.receivers {
            for host in [
                (*name).to_owned(),
                format!("mx1.{name}"),
                format!("a.MX1.{}.", name.to_uppercase()),
            ] {
                assert_eq!(cause(&host, known.code, &text), Some(known.cause), "{host}");
            }
            for host in [
                format!("not{name}"),
                format!("{name}.example.net"),
                name.split_once('.').expect("two labels").1.to_owned(),
                String::new(),
            ] {
                assert_eq!(cause(&host, known.code, &text), None, "{host}");
            }
            for left_out in known.words {
                let others = text.replace(&left_out.to_uppercase(), "x");
                assert_eq!(cause(name, known.code, &others), None, "no {left_out}");
            }
            let other = EnhancedCode {
                detail: known.code.detail + 100,
                ..known.code
            };
            assert_eq!(cause(name, other, &text), None);
        }
        // A report that names no server.
        let unnamed = KnownAnswer::find(None, known.code, &text);
        assert_eq!(unnamed.map(|known| known.cause), Some(known.cause));
        assert_eq!(KnownAnswer::find(None, known.code, ""), None);

        let KnownCause::Rate = known.cause;
        for &command in AnsweredCommand::ALL {
            let host = known.receivers[0];
            let told = answer(command, &codes_of(known), host, &text);
            let judged = Judgment::of_refusal(&told, true);
            assert_eq!(judged.class, FailureClass::Other, "{command:?}");
        }
    }
}

/// The texts of Google's page.
#[test]
fn gmail_tells_a_rate_from_an_account_that_is_inactive() {
    let rate = "The user you are trying to contact is receiving email at a rate that\n5.2.1 prevents additional messages from being delivered. For more\n5.2.1 information, go to";
    let inactive =
        "The email account that you tried to reach is inactive. For more\n5.2.1 information, go to";
    let google = "gmail-smtp-in.l.google.com";
    for (host, text, class) in [
        (google, rate, FailureClass::Other),
        (google, inactive, FailureClass::InvalidAddress),
        (NOBODY, rate, FailureClass::InvalidAddress),
    ] {
        let told = answer(AnsweredCommand::RcptTo, "550 5.2.1", host, text);
        assert_eq!(
            Judgment::of_refusal(&told, true).class,
            class,
            "{host}: {text}"
        );
    }
}

/// Whoever answers names itself and writes as it likes.
#[test]
fn no_host_and_no_text_makes_an_answer_suppress_or_alert() {
    let mut hosts = vec!["", ".", "..", "\u{e9}", NOBODY];
    let mut texts = vec![
        "No such user".to_owned(),
        "550 5.1.1 user unknown".to_owned(),
        "blocked by policy 5.7.1, mailbox disabled 5.2.1".to_owned(),
        "\u{0}\u{202e}\n".to_owned(),
    ];
    for known in KNOWN_ANSWERS {
        hosts.extend(known.receivers);
        texts.push(known.words.join(" "));
        texts.extend(known.words.iter().map(|word| (*word).to_owned()));
    }
    let mut codes: Vec<_> = registered()
        .into_iter()
        .flat_map(|(subject, detail)| {
            ["550 5", "450 4", "550 4", "450 5"].map(|class| format!("{class}.{subject}.{detail}"))
        })
        .collect();
    codes.extend(["421", "450", "550", "554", "556"].map(str::to_owned));
    for codes in &codes {
        for &command in AnsweredCommand::ALL {
            let class = refusal(command, codes);
            for host in &hosts {
                for text in &texts {
                    let told = answer(command, codes, host, text);
                    let found = Judgment::of_refusal(&told, true).class;
                    assert!(
                        found == class || found == FailureClass::Other,
                        "{codes} to {command:?} of {host}: {text}"
                    );
                }
            }
        }
    }
}

/// What a report that has these fields of one recipient says of the address it
/// was written to.
fn of_report(written_to: &str, fields: &str) -> Judgment {
    let mail = format!(
        "Content-Type: multipart/report; boundary=b\r\n\r\n\
         --b\r\nContent-Type: message/delivery-status\r\n\r\n\
         Reporting-MTA: dns; mx.example.org\r\n\r\n{fields}\r\n--b--\r\n"
    );
    let report = delivery_report(mail.as_bytes()).expect("a report");
    let found = report.recipients.first().expect("a recipient");
    assert!(found.has_failed());
    let written_to = AddressKey::of(written_to).expect("an address");
    Judgment::of_report(&BounceReport::of(&report, found, &written_to))
}

#[test]
fn a_report_counts_by_its_status_or_by_the_answer_it_repeats() {
    let to = "Final-Recipient: rfc822; User@example.net\r\n";
    let (invalid, policy, other) = (
        FailureClass::InvalidAddress,
        FailureClass::Policy,
        FailureClass::Other,
    );
    for (fields, class) in [
        ("Action: failed\r\nStatus: 5.1.1\r\n", invalid),
        ("Status: 5.1.1\r\n", invalid),
        ("Action: failed\r\nStatus: 5.0.0\r\n", other),
        // The answer it repeats is better than that.
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 550 5.1.1 No\r\n",
            invalid,
        ),
        (
            "Action: failed\r\nDiagnostic-Code: smtp; 550 5.7.1 No\r\n",
            policy,
        ),
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 556 No mail here\r\n",
            invalid,
        ),
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 556 5.0.0 No mail\r\n",
            invalid,
        ),
        // These are not.
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 550 No\r\n",
            other,
        ),
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: smtp; 450 5.1.1 No\r\n",
            other,
        ),
        (
            "Action: failed\r\nStatus: 5.0.0\r\nDiagnostic-Code: x-other; 550 5.1.1 No\r\n",
            other,
        ),
        // A status that says something counts alone.
        (
            "Action: failed\r\nStatus: 5.2.2\r\nDiagnostic-Code: smtp; 550 5.1.1 No\r\n",
            other,
        ),
        // One that is made up from an answer that says something else does not.
        (
            "Status: 5.1.1\r\nDiagnostic-Code: smtp; 550 Blocked by policy\r\n",
            other,
        ),
        (
            "Status: 5.1.6\r\nDiagnostic-Code: smtp; 551 User not local\r\n",
            other,
        ),
        (
            "Status: 5.1.3\r\nDiagnostic-Code: smtp; 553 Not allowed\r\n",
            other,
        ),
        (
            "Status: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.2.2 Mailbox full\r\n",
            other,
        ),
        (
            "Status: 5.1.1\r\nDiagnostic-Code: smtp; 450 4.1.1 Later\r\n",
            other,
        ),
        (
            "Status: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.7.1 Blocked\r\n",
            policy,
        ),
        (
            "Status: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.10 No mail here\r\n",
            invalid,
        ),
        // What is no answer of SMTP has no code.
        (
            "Status: 5.1.1\r\nDiagnostic-Code: x-unix; 550 Blocked\r\n",
            invalid,
        ),
        // The receiver gave it up after a while.
        ("Action: failed\r\nStatus: 4.1.1\r\n", other),
        ("Action: failed\r\nStatus: 4.7.1\r\n", policy),
    ] {
        let judged = of_report("user@example.net", &format!("{to}{fields}"));
        assert_eq!(judged.class, class, "{fields}");
    }
    let fields = "Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 No\r\n";
    let judged = of_report("user@example.net", &format!("{to}{fields}"));
    assert_eq!(judged.code, Some(550));
    assert_eq!(judged.enhanced, Some(enhanced("5.1.1")));
}

#[test]
fn a_report_about_another_address_does_not_suppress() {
    let fields = |last: &str, status: &str| {
        format!(
            "Original-Recipient: rfc822; user@example.net\r\n{last}Action: failed\r\nStatus: {status}\r\n"
        )
    };
    let same = "Final-Recipient: rfc822; \"User\"@EXAMPLE.net\r\n";
    let another = "Final-Recipient: rfc822; gone@example.com\r\n";
    let tagged = "Final-Recipient: rfc822; user+tag@example.net\r\n";
    let class = |last, status| of_report("user@example.net", &fields(last, status)).class;
    assert_eq!(class(same, "5.1.1"), FailureClass::InvalidAddress);
    for last in [another, tagged, ""] {
        assert_eq!(class(last, "5.1.1"), FailureClass::Other, "{last}");
        // Whom a policy is about does not matter.
        assert_eq!(class(last, "5.7.1"), FailureClass::Policy, "{last}");
    }
}

#[test]
fn a_known_answer_counts_in_a_report_of_the_server_it_names() {
    for known in KNOWN_ANSWERS {
        let fields = |remote: &str| {
            let (code, words) = (codes_of(known), known.words.join(" "));
            format!(
                "Final-Recipient: rfc822; user@example.net\r\nAction: failed\r\n{remote}\
                 Status: {}\r\nDiagnostic-Code: smtp; {code} {words}\r\n",
                known.code
            )
        };
        let class = |remote: &str| of_report("user@example.net", &fields(remote)).class;
        let plain = refusal(AnsweredCommand::RcptTo, &codes_of(known));
        let theirs = format!("Remote-MTA: dns; mx.{}\r\n", known.receivers[0]);
        assert_eq!(class(&theirs), FailureClass::Other);
        assert_eq!(class("Remote-MTA: dns; mx.example.net\r\n"), plain);
        assert_eq!(class(""), FailureClass::Other, "nobody is named");
    }
}

#[test]
fn an_address_that_is_none_alone_suppresses() {
    for class in FailureClass::ALL {
        let expected =
            (class == FailureClass::InvalidAddress).then_some(SuppressionCause::InvalidAddress);
        assert_eq!(class.suppresses(), expected);
    }
}

const GUIDE: &str = include_str!("../../../../docs/operations/bounces.md");

/// The guide of the Operator has both tables as they are, and no other row.
#[test]
fn the_guide_has_the_tables() {
    let mut rows = Vec::new();
    for row in FAILURE_CLASSES {
        let codes = match row.codes {
            Codes::Enhanced { subject, detail } => format!("`5.{subject}.{detail}`"),
            Codes::Subject(subject) => format!("`5.{subject}`, whatever follows"),
            Codes::Basic(code) => format!("`{code}` without an enhanced code"),
            Codes::BeforeRecipient => "`5xx` without an enhanced code, before `RCPT`".to_owned(),
        };
        let class = match row.class {
            FailureClass::InvalidAddress => "invalid address",
            FailureClass::Policy => "policy",
            FailureClass::Other => "other",
        };
        let source = row.source;
        rows.push(format!(
            "| {codes} | {} | {class} | <{source}> |",
            row.meaning
        ));
    }
    for known in KNOWN_ANSWERS {
        let quoted = |texts: &[&str]| {
            let texts: Vec<_> = texts.iter().map(|text| format!("`{text}`")).collect();
            texts.join(" ")
        };
        let KnownCause::Rate = known.cause;
        rows.push(format!(
            "| {} | `{}` | {} | too much mail at once | <{}>, {} |",
            quoted(known.receivers),
            known.code,
            quoted(known.words),
            known.source,
            known.read_on
        ));
    }
    let shown: Vec<_> = GUIDE
        .lines()
        .filter(|line| line.starts_with("| ") && line.contains("<https://"))
        .collect();
    assert_eq!(shown, rows, "the rows are:\n{}", rows.join("\n"));
}

/// The times and the numbers the guide gives are those of the server.
#[test]
fn the_guide_has_the_limits_of_the_records_and_of_the_alert() {
    let minutes = |time: Duration| time.as_secs() / 60;
    for says in [
        format!(
            "one such record in {} minutes at most",
            minutes(SUPPRESSED_RECORD_INTERVAL)
        ),
        format!(
            "for a policy in the last {} hours",
            minutes(POLICY_FAILURE_ALERT_SPAN) / 60
        ),
        format!("the last {POLICY_FAILURE_DOMAINS_TOLD} domains"),
        format!(
            "checked every {} minutes",
            minutes(POLICY_FAILURE_CHECK_INTERVAL)
        ),
        format!(
            "up to date once in {} minutes",
            minutes(POLICY_FAILURE_TOLD_INTERVAL)
        ),
    ] {
        assert!(GUIDE.contains(&says), "{says}");
    }
}

#[test]
fn the_guide_has_the_time_an_entry_counts() {
    let days = |time: Duration| time.as_secs() / 86_400;
    let (min, max) = (
        days(SUPPRESSION_LIST_RETENTION_MIN),
        days(SUPPRESSION_LIST_RETENTION_MAX),
    );
    for says in [
        format!("counts for {} days", days(SUPPRESSION_LIST_RETENTION)),
        format!("sets {min} to {max} days"),
    ] {
        assert!(GUIDE.contains(&says), "{says}");
    }
}

//! What an answer is said to mean: every row by an answer made from it, no row
//! that another hides, and nothing where no row is.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use tabellarius_identity::SuppressionCause;
use tabellarius_types::catalog::CatalogMessage;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use tabellarius_types::limits::TLS_FALLBACK_RETENTION;

use crate::{
    Answer, AnsweredCommand, BounceReport, Downgrade, EnhancedCode, FailureClass, FallbackCause,
    Judgment, KNOWN_ANSWERS, KnownAnswer, KnownCause, OwnCause, Protection, Reply, SuppressedBy,
    TlsWay,
};

use super::attempts::attempt;
use super::failure_classes::strays;

/// The codes at the ends of the range of `known`, in each of its classes.
pub(super) fn codes_of(known: &KnownAnswer) -> Vec<EnhancedCode> {
    let classes = known.codes.classes.iter();
    let codes = classes.flat_map(|&class| {
        [known.codes.first, known.codes.last].map(|detail| EnhancedCode {
            class,
            subject: known.codes.subject,
            detail,
        })
    });
    codes.collect()
}

fn reply(host: &str, enhanced: EnhancedCode, text: &str) -> Reply {
    Reply {
        host: host.into(),
        command: AnsweredCommand::RcptTo,
        code: u16::from(enhanced.class) * 100 + 50,
        enhanced: Some(enhanced),
        text: text.to_owned(),
        remote_id: None,
    }
}

fn code(text: &str) -> EnhancedCode {
    tabellarius_mime::EnhancedCode::parse(text)
        .expect("a code")
        .into()
}

fn cause(host: &str, enhanced: &str, text: &str) -> Option<String> {
    let reply = reply(host, code(enhanced), text);
    reply.cause().map(|message| message.code().to_owned())
}

#[test]
fn every_known_answer_is_told_by_its_receiver_its_code_and_all_its_words() {
    for known in KNOWN_ANSWERS {
        assert!(!known.receivers.is_empty() && !known.codes.details().is_empty());
        assert!(known.source.starts_with("https://"), "{}", known.source);
        // A word in capitals, or with a dot in it, would never be found.
        for word in known.words {
            assert!(word.chars().all(|it| it.is_ascii_lowercase()), "{word}");
        }
        let text = known.words.join(" so ").to_uppercase();
        for code in codes_of(known) {
            let found = |host: Option<&str>, code, text: &str| KnownAnswer::find(host, code, text);
            for name in known.receivers {
                for host in [
                    (*name).to_owned(),
                    format!("mx1.{name}"),
                    format!("a.MX1.{}.", name.to_uppercase()),
                ] {
                    assert_eq!(found(Some(&host), code, &text), Some(known), "{host}");
                    let reply = reply(&host, code, &text);
                    assert_eq!(reply.cause(), Some(known.cause.message(&host)), "{host}");
                }
                for host in [
                    format!("not{name}"),
                    format!("{name}.example.net"),
                    name.split_once('.').expect("two labels").1.to_owned(),
                    String::new(),
                ] {
                    assert_eq!(found(Some(&host), code, &text), None, "{host}");
                }
                for left_out in known.words {
                    let others = text.replace(&left_out.to_uppercase(), "x");
                    assert_ne!(found(Some(name), code, &others), Some(known), "{left_out}");
                }
                let other = EnhancedCode {
                    detail: u16::MAX,
                    ..code
                };
                assert_eq!(found(Some(name), other, &text), None);
            }
            // A report that names no server: a code alone is that of anyone.
            let unnamed = (!known.words.is_empty()).then_some(known);
            assert_eq!(found(None, code, &text), unnamed);
            assert_eq!(found(None, code, ""), None);
        }
    }
}

/// Two rows of one receiver with a code in common both have words, and the first
/// has one the second has not.
#[test]
fn no_row_hides_another() {
    for (place, known) in KNOWN_ANSWERS.iter().enumerate() {
        for earlier in &KNOWN_ANSWERS[..place] {
            let (one, other) = (earlier.codes, known.codes);
            let have_both = one.subject == other.subject
                && one
                    .classes
                    .iter()
                    .any(|class| other.classes.contains(class))
                && one.first <= other.last
                && other.first <= one.last
                && earlier
                    .receivers
                    .iter()
                    .any(|name| known.receivers.contains(name));
            if !have_both {
                continue;
            }
            let words = |known: &KnownAnswer| known.words.iter().copied().collect::<BTreeSet<_>>();
            assert!(!known.words.is_empty(), "{known:?} leaves no other meaning");
            assert!(
                !words(earlier).is_subset(&words(known)),
                "{earlier:?} hides {known:?}"
            );
        }
    }
}

/// What a cause is of, for the table that suppresses.
fn class_of(cause: KnownCause) -> FailureClass {
    match cause {
        KnownCause::MailboxUnknown | KnownCause::MailboxInactive => FailureClass::InvalidAddress,
        KnownCause::Rate
        | KnownCause::SenderRate
        | KnownCause::MailboxFull
        | KnownCause::MailboxDoubtful => FailureClass::Other,
        KnownCause::SendingRate
        | KnownCause::AddressBlocked
        | KnownCause::AddressReputation
        | KnownCause::DomainReputation
        | KnownCause::SenderBlocked
        | KnownCause::SuspiciousActivity
        | KnownCause::TakenForSpam
        | KnownCause::Unauthenticated
        | KnownCause::SpfFailed
        | KnownCause::DkimFailed
        | KnownCause::DmarcFailed
        | KnownCause::DmarcMissing
        | KnownCause::FromNotAligned
        | KnownCause::TlsRequired
        | KnownCause::ReverseDns
        | KnownCause::RecipientRestricted => FailureClass::Policy,
    }
}

/// A cause may say more than the class, never against it. Only a rate changes what
/// the codes alone say.
#[test]
fn a_cause_agrees_with_the_class_of_its_answer() {
    for known in KNOWN_ANSWERS {
        let text = known.words.join(" ");
        for code in codes_of(known) {
            let class = |host| {
                let answer = Answer::from(reply(host, code, &text));
                Judgment::of_refusal(&answer, true).class
            };
            let found = class(known.receivers[0]);
            assert_eq!(found, class_of(known.cause), "{known:?}");
            if known.cause != KnownCause::Rate {
                assert_eq!(found, class("mx.example.net"), "{known:?}");
            }
        }
    }
}

const GMAIL: &str = "gmail-smtp-in.l.google.com";
const EXCHANGE: &str = "example-net.mail.protection.outlook.com";

/// The texts are those of the pages of both.
#[test]
fn a_code_with_several_meanings_has_a_cause_by_its_words_alone() {
    for (host, code, text, expected) in [
        (
            GMAIL,
            "4.7.28",
            "Gmail has detected an unusual rate of email. To protect our users from spam, email has been temporarily rate limited.",
            Some("delivery.cause.sending-rate"),
        ),
        (
            GMAIL,
            "4.7.0",
            "TLS required for RCPT domain, closing connection.",
            Some("delivery.cause.tls-required"),
        ),
        (
            GMAIL,
            "4.7.0",
            "Try again later, closing connection. (EHLO)",
            None,
        ),
        (
            GMAIL,
            "4.7.0",
            "This message is suspicious due to the very low reputation of the sending IP address.",
            Some("delivery.cause.address-reputation"),
        ),
        (
            GMAIL,
            "5.7.1",
            "This message is likely suspicious due to the very low reputation of the sending domain. To best protect our users from spam, the message has been blocked.",
            Some("delivery.cause.domain-reputation"),
        ),
        (
            GMAIL,
            "5.7.1",
            "This message is not RFC 5322 compliant because it has duplicate headers.",
            None,
        ),
        (
            GMAIL,
            "5.7.26",
            "Unauthenticated email from example.com is not accepted due to domain's DMARC policy. Contact the administrator of example.com domain if this was legitimate email.",
            Some("delivery.cause.dmarc-failed"),
        ),
        (
            GMAIL,
            "5.7.26",
            "This email has been blocked because the sender is unauthenticated. Gmail requires all senders to authenticate with either SPF or DKIM.",
            Some("delivery.cause.unauthenticated"),
        ),
        // The DNS failed there, and no policy refuses.
        (
            GMAIL,
            "4.7.26",
            "Unauthenticated email from example.com is not accepted due to domain's DMARC policy, but temporary DNS failures prevent authentication.",
            None,
        ),
        (
            GMAIL,
            "5.2.1",
            "The email account that you tried to reach is inactive.",
            Some("delivery.cause.mailbox-inactive"),
        ),
        (
            EXCHANGE,
            "5.7.511",
            "Access denied, banned sender[192.0.2.1].",
            Some("delivery.cause.address-blocked"),
        ),
        (
            EXCHANGE,
            "5.7.606",
            "Access denied, banned sending IP [192.0.2.1].",
            Some("delivery.cause.address-blocked"),
        ),
        (
            EXCHANGE,
            "5.4.1",
            "Recipient address rejected: Access denied. AS(201806281)",
            Some("delivery.cause.mailbox-doubtful"),
        ),
        (EXCHANGE, "5.4.1", "Relay access denied", None),
        (
            EXCHANGE,
            "5.2.121",
            "Recipient's per hour message receive limit from specific sender exceeded",
            Some("delivery.cause.sender-rate"),
        ),
        (
            EXCHANGE,
            "5.2.122",
            "Recipient's per hour message receive limit exceeded",
            Some("delivery.cause.recipient-rate"),
        ),
        // A quota of who sends, and no full mailbox.
        (EXCHANGE, "5.2.2", "Submission quota exceeded", None),
        (EXCHANGE, "5.7.1", "Unable to relay", None),
        ("mx.example.net", "4.7.28", "unusual rate", None),
        ("mx.notgoogle.com", "4.7.28", "unusual rate", None),
    ] {
        let found = cause(host, code, text);
        assert_eq!(found.as_deref(), expected, "{host} {code} {text}");
    }
}

#[test]
fn a_known_receiver_is_explained_by_its_enhanced_code_whatever_the_basic_one() {
    // As its page gives it.
    let text = "Your email was blocked because the From: header (RFC5322) in this message isn't aligned with either the authenticated SPF or DKIM organizational domain.";
    let mut told = reply(GMAIL, code("5.7.32"), text);
    told.code = 421;
    let expected = CatalogMessage::FromNotAligned { host: GMAIL };
    assert_eq!(told.cause(), Some(expected));
    told.enhanced = None;
    assert_eq!(told.cause(), None);

    // What suppresses asks that both agree.
    let mut told = reply(GMAIL, code("5.1.1"), "");
    told.code = 421;
    let class = Judgment::of_refusal(&Answer::from(told), true).class;
    assert_eq!(class, FailureClass::Other);
}

/// Nothing of an answer is in its cause but the name of the server.
#[test]
fn no_cause_repeats_the_text_of_an_answer() {
    for known in KNOWN_ANSWERS {
        let text = format!("{} SECRETWORD", known.words.join(" "));
        for code in codes_of(known) {
            let reply = reply(known.receivers[0], code, &text);
            let said = reply.cause().expect("a cause").to_string();
            assert!(!said.contains("SECRETWORD"), "{said}");
        }
    }
}

#[test]
fn a_report_has_the_cause_of_the_server_it_names() {
    let blocked = Some("delivery.cause.address-blocked");
    let report = |remote: Option<&str>, reporting: Option<&str>| BounceReport {
        reporting_host: reporting.map(str::to_owned),
        remote_host: remote.map(str::to_owned),
        status: Some(code("5.7.511")),
        ..BounceReport::default()
    };
    let relay = Some("relay.example.net");
    for (remote, reporting, expected) in [
        (Some(EXCHANGE), relay, blocked),
        // It gave up itself.
        (None, Some(EXCHANGE), blocked),
        (relay, Some(EXCHANGE), None),
        (None, relay, None),
        (None, None, None),
    ] {
        let report = report(remote, reporting);
        let found = report.cause().map(|message| message.code());
        assert_eq!(found, expected, "{remote:?} {reporting:?}");
    }

    // The status counts, unless it says nothing and the answer does.
    let answered = |status: Option<&str>, basic, enhanced: &str| {
        let report = BounceReport {
            status: status.map(code),
            code: basic,
            enhanced: Some(code(enhanced)),
            ..report(Some(EXCHANGE), None)
        };
        report.cause().map(|message| message.code())
    };
    assert_eq!(answered(Some("5.0.0"), Some(550), "5.7.511"), blocked);
    assert_eq!(answered(None, Some(550), "5.7.511"), blocked);
    assert_eq!(answered(Some("5.4.4"), Some(550), "5.7.511"), None);
    assert_eq!(answered(None, Some(450), "5.7.511"), None);
    // One that is made up from another answer does not, as for the list.
    assert_eq!(answered(Some("5.1.1"), Some(550), "5.7.511"), blocked);
    assert_eq!(answered(Some("5.1.1"), Some(550), "5.0.0"), None);
    assert_eq!(answered(None, None, "5.7.511"), None);
}

/// What `show` says of a report and what the report did are one.
#[test]
fn the_cause_of_a_report_agrees_with_its_class() {
    for known in KNOWN_ANSWERS {
        for code in codes_of(known) {
            for status in [None, Some(code), Some(self::code("5.1.1"))] {
                let report = BounceReport {
                    remote_host: Some(known.receivers[0].to_owned()),
                    status,
                    code: Some(u16::from(code.class) * 100 + 50),
                    enhanced: Some(code),
                    text: Some(known.words.join(" ")),
                    ..BounceReport::default()
                };
                let expected = known.cause.message(known.receivers[0]);
                assert_eq!(report.cause(), Some(expected), "{known:?} {status:?}");
                let class = Judgment::of_report(&report).class;
                assert_eq!(class, class_of(known.cause), "{known:?} {status:?}");
            }
        }
    }
}

#[test]
fn each_cause_of_a_suppression_has_a_message_named_as_it_is() {
    for cause in SuppressionCause::ALL {
        let by = SuppressedBy {
            cause,
            failure: DeliveryId::from_allocated(NonZeroU64::MIN),
            expires_at_unix_ms: None,
        };
        let expected = format!("delivery.suppressed.{}", cause.name());
        assert_eq!(by.message().code(), expected);
    }
}

#[test]
fn each_of_our_own_causes_has_a_message_of_its_own() {
    let codes: BTreeSet<_> = OwnCause::ALL.iter().map(|it| it.message().code()).collect();
    assert_eq!(codes.len(), OwnCause::ALL.len());
    assert!(codes.iter().all(|code| code.starts_with("delivery.own.")));
}

#[test]
fn each_fallback_has_a_message_that_says_what_it_is_and_why() {
    let (host, mut codes) = ("mx1.example.net", BTreeSet::new());
    let made = |way, protection| {
        let id = DeliveryId::from_allocated(NonZeroU64::MIN);
        let mut detail = attempt(id, 1, 1, None).detail;
        (detail.way, detail.protection) = (way, protection);
        detail
    };
    for &cause in FallbackCause::ALL {
        let why = match cause {
            FallbackCause::Failure => "-after-failure",
            FallbackCause::Memory => "-remembered",
        };
        for (way, what) in [
            (TlsWay::Classical(cause), "delivery.tls.classical"),
            (TlsWay::Plaintext(cause), "delivery.tls.plaintext"),
        ] {
            // No connection was made, for all that is known.
            let detail = made(way, Protection::Undecided);
            let message = detail.fallback().expect("a message");
            assert_eq!(message.code(), format!("{what}{why}"));
            assert!(message.to_string().contains(host));
            assert!(message.to_string().contains("was tried"), "{message}");
            codes.insert(message.code());
            for reason in [Downgrade::NotOffered, Downgrade::NoExtensions] {
                let detail = made(way, Protection::Plaintext(reason));
                assert_eq!(detail.fallback(), None, "{way:?}");
            }
        }
    }
    assert_eq!(codes.len(), 2 * FallbackCause::ALL.len());
    let offered = made(TlsWay::Offered, Protection::Undecided);
    assert_eq!(offered.fallback(), None);
}

#[test]
fn the_guide_says_how_long_a_fallback_is_remembered() {
    let days = TLS_FALLBACK_RETENTION.as_secs() / (24 * 3_600);
    assert!(GUIDE.contains(&format!("remembers that for {days} days")));
}

const GUIDE: &str = include_str!("../../../../docs/operations/delivery-history.md");

/// The codes of a row, as the guides show them.
pub(super) fn shown_codes(known: &KnownAnswer) -> String {
    let codes = known.codes;
    let of = |class, detail| format!("`{class}.{}.{detail}`", codes.subject);
    let shown = codes.classes.iter().map(|class| match codes.first {
        first if first == codes.last => of(class, first),
        first => format!("{} to {}", of(class, first), of(class, codes.last)),
    });
    shown.collect::<Vec<_>>().join(" ")
}

pub(super) fn quoted(texts: &[&str]) -> String {
    let texts: Vec<_> = texts.iter().map(|text| format!("`{text}`")).collect();
    texts.join(" ")
}

/// The guide of the Operator has the table as it is, and no other row.
#[test]
fn the_guide_has_the_table() {
    let rows: Vec<_> = KNOWN_ANSWERS
        .iter()
        .map(|known| {
            format!(
                "| {} | {} | {} | {} | <{}>, {} |",
                quoted(known.receivers),
                shown_codes(known),
                quoted(known.words),
                known.cause.message("the receiver"),
                known.source,
                known.read_on
            )
        })
        .collect();
    let shown: Vec<_> = GUIDE
        .lines()
        .filter(|line| line.starts_with("| ") && line.contains("<https://"))
        .collect();
    assert_eq!(shown, rows, "the rows are:\n{}", rows.join("\n"));
    assert_eq!(strays(GUIDE), Vec::<&str>::new());
}

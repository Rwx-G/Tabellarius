//! What the commands about the Delivery history print. Addresses, hosts and
//! answers are from strangers: every one goes through [`OneLine`].

use std::fmt;

use tabellarius_admin::{
    AnsweredTo, CauseView, DeliveryAnswerView, DeliveryAttemptView, DeliveryEventView,
    DeliveryList, DeliveryPolicyView, DeliveryRecordView, DeliveryReportView, DeliveryStepView,
    DeliveryView, PlaintextReason, ProtectionView, SuppressedByView, SuppressionView,
    TlsFailureView,
};
use tabellarius_types::catalog::{CatalogMessage, sentence};
use tabellarius_types::utc::Utc;

use crate::admin_client::OneLine;
use crate::suppression_reports::Until;

/// Where what belongs to a step begins.
const INDENT: &str = "    ";

/// The name of an identity, or its id when it is gone.
struct Identity<'a>(&'a DeliveryView);

impl fmt::Display for Identity<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.identity_name {
            Some(name) => write!(formatter, "{name}"),
            None => write!(formatter, "{} (deleted)", self.0.identity),
        }
    }
}

/// `text` as one word of a shell.
fn word(text: &str) -> String {
    let quoted = text.replace('\'', r"'\''");
    format!("'{}'", OneLine(&quoted))
}

/// A page of the Delivery history: a line for each record.
pub(crate) struct Deliveries<'a>(pub(crate) &'a DeliveryList);

impl fmt::Display for Deliveries<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let DeliveryList { deliveries, next } = self.0;
        if deliveries.is_empty() && next.is_none() {
            return writeln!(formatter, "no Delivery record found");
        }
        for delivery in deliveries {
            writeln!(
                formatter,
                "{}  {}  {}  {}  {}",
                delivery.id,
                Utc(delivery.submitted_at_unix_ms),
                delivery.status,
                Identity(delivery),
                OneLine(&delivery.recipient)
            )?;
        }
        if let Some(next) = next {
            writeln!(formatter, "there may be more: --after={}", word(next))?;
        }
        Ok(())
    }
}

/// A Delivery record with everything that happened.
pub(crate) struct DeliveryRecord<'a>(pub(crate) &'a DeliveryRecordView);

impl fmt::Display for DeliveryRecord<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let DeliveryRecordView {
            delivery,
            message,
            suppression,
            steps,
            next: _,
        } = self.0;
        writeln!(formatter, "delivery   {}", delivery.id)?;
        writeln!(
            formatter,
            "status     {} since {}",
            delivery.status,
            Utc(delivery.status_at_unix_ms)
        )?;
        writeln!(
            formatter,
            "submitted  {}",
            Utc(delivery.submitted_at_unix_ms)
        )?;
        writeln!(formatter, "identity   {}", Identity(delivery))?;
        if let Some(message) = message {
            let sender = message.sender.as_deref().unwrap_or("<>");
            writeln!(formatter, "sender     {}", OneLine(sender))?;
        }
        writeln!(formatter, "recipient  {}", OneLine(&delivery.recipient))?;
        match message {
            Some(message) => {
                writeln!(formatter, "size       {} bytes", message.size)?;
                writeln!(formatter, "queue id   {}", OneLine(&message.received_id))?;
            }
            None => writeln!(formatter, "message    none was taken for this recipient")?,
        }
        if let Some(suppression) = suppression {
            suppressed(formatter, delivery, suppression)?;
        }
        if !steps.is_empty() {
            writeln!(formatter)?;
        }
        // The answer of an event is that of its last server, which may be above it, as
        // is that of the attempt an expiry was the end of.
        let mut shown = None;
        for step in steps {
            match step {
                DeliveryStepView::Attempt(attempt) => {
                    attempted(formatter, attempt)?;
                    shown = Some((attempt.attempt, &attempt.answer, &attempt.cause));
                }
                DeliveryStepView::Event(event) => {
                    happened(formatter, event, shown)?;
                    if let Some(number) = event.attempt {
                        shown = Some((number, &event.answer, told_of(event)));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Why the recipient gets nothing more of this identity, and what changes that.
fn suppressed(
    formatter: &mut fmt::Formatter<'_>,
    delivery: &DeliveryView,
    suppression: &SuppressionView,
) -> fmt::Result {
    let SuppressionView {
        recipient: _,
        cause,
        delivery: because_of,
        code,
        enhanced,
        answer,
        at_unix_ms,
        expires_at_unix_ms,
    } = suppression;
    writeln!(
        formatter,
        "\nThe recipient is on the Suppression list of this identity: {cause}, since {}, {}",
        Utc(*at_unix_ms),
        Until(*expires_at_unix_ms)
    )?;
    write!(formatter, "{INDENT}because of delivery {because_of}")?;
    if code.is_some() || enhanced.is_some() || answer.is_some() {
        write!(formatter, ":")?;
    }
    if let Some(code) = code {
        write!(formatter, " {code}")?;
    }
    for text in [enhanced, answer].into_iter().flatten() {
        write!(formatter, " {}", OneLine(text))?;
    }
    writeln!(formatter)?;
    // The list of an identity goes with it.
    if let Some(name) = &delivery.identity_name {
        writeln!(
            formatter,
            "{INDENT}to take it off: tabellarius admin sending-identity suppression remove -- {name} {}",
            word(&delivery.recipient)
        )?;
    }
    Ok(())
}

/// What was last shown of an attempt: its number, its answer and its cause.
type Shown<'a> = (u32, &'a Option<DeliveryAnswerView>, &'a Option<CauseView>);

/// What is known of the attempt of an event: its own cause, but for an expiry.
const fn told_of(event: &DeliveryEventView) -> &Option<CauseView> {
    match event.last_cause {
        Some(_) => &event.last_cause,
        None => &event.cause,
    }
}

fn happened(
    formatter: &mut fmt::Formatter<'_>,
    event: &DeliveryEventView,
    shown: Option<Shown<'_>>,
) -> fmt::Result {
    let DeliveryEventView {
        status,
        at_unix_ms,
        attempt,
        misses_details,
        next_attempt_at_unix_ms,
        answer,
        report,
        suppressed_by,
        cause,
        last_cause,
    } = event;
    write!(formatter, "{}  {status}", Utc(*at_unix_ms))?;
    if let Some(attempt) = attempt {
        write!(formatter, " after attempt {attempt}")?;
    }
    if let Some(next) = next_attempt_at_unix_ms {
        write!(formatter, ", next attempt {}", Utc(*next))?;
    }
    writeln!(formatter)?;
    if *misses_details {
        writeln!(
            formatter,
            "{INDENT}the details of this attempt are not on record: they are not written yet, or were lost when the server stopped"
        )?;
    }
    if let Some(report) = report {
        reported(formatter, report)?;
    }
    if let Some(by) = suppressed_by {
        let SuppressedByView {
            cause,
            delivery,
            expires_at_unix_ms,
        } = by;
        writeln!(
            formatter,
            "{INDENT}by the Suppression list: {cause}, because of delivery {delivery}, {}",
            Until(*expires_at_unix_ms)
        )?;
    }
    let is_shown = shown.is_some_and(|(number, above, why)| {
        Some(number) == *attempt && above == answer && (answer.is_some() || why == told_of(event))
    });
    if !is_shown {
        if let Some(answer) = answer {
            answered(formatter, answer)?;
        }
        if let Some(cause) = last_cause {
            because(formatter, "cause of that", cause)?;
        }
    }
    // That of an expiry is never that of an attempt.
    if let Some(cause) = cause
        && (!is_shown || shown.is_some_and(|(_, _, why)| why.as_ref() != Some(cause)))
    {
        because(formatter, "cause", cause)?;
    }
    Ok(())
}

fn attempted(formatter: &mut fmt::Formatter<'_>, attempt: &DeliveryAttemptView) -> fmt::Result {
    let DeliveryAttemptView {
        attempt,
        at_unix_ms,
        host,
        address,
        source,
        fallback,
        protection,
        policy,
        failure,
        policy_failure,
        answer,
        cause,
    } = attempt;
    write!(
        formatter,
        "{}  attempt {attempt}: {}",
        Utc(*at_unix_ms),
        OneLine(host)
    )?;
    match address {
        Some(address) => write!(formatter, " [{}]", OneLine(address))?,
        None => write!(formatter, ", without a connection")?,
    }
    if let Some(source) = source {
        write!(formatter, " from {}", OneLine(source))?;
    }
    writeln!(formatter)?;
    protected(formatter, protection)?;
    if let Some(why) = fallback {
        because(formatter, "fallback", why)?;
    }
    held(formatter, policy)?;
    for (what, failure) in [("TLS", failure), ("policy of the domain", policy_failure)] {
        if let Some(TlsFailureView { kind, reason }) = failure {
            write!(formatter, "{INDENT}failure of the {what}: ")?;
            match kind {
                Some(kind) => write!(formatter, "{}", OneLine(kind))?,
                None => write!(formatter, "a fault of this server")?,
            }
            writeln!(formatter, ", {}", OneLine(reason))?;
        }
    }
    if let Some(answer) = answer {
        answered(formatter, answer)?;
    }
    if let Some(cause) = cause {
        because(formatter, "cause", cause)?;
    }
    Ok(())
}

fn protected(formatter: &mut fmt::Formatter<'_>, protection: &ProtectionView) -> fmt::Result {
    write!(formatter, "{INDENT}connection: ")?;
    match protection {
        ProtectionView::Undecided => writeln!(formatter, "ended before TLS was settled"),
        ProtectionView::Plaintext { reason } => {
            let reason = match reason {
                PlaintextReason::NotOffered => "the server does not offer TLS",
                PlaintextReason::NoExtensions => "the server knows no extension, and so no TLS",
                PlaintextReason::Fallback => "TLS was not tried",
            };
            writeln!(formatter, "plaintext, for {reason}")
        }
        ProtectionView::Tls { version, group } => {
            write!(formatter, "{}", OneLine(version))?;
            if let Some(group) = group {
                write!(formatter, ", group {}", OneLine(group))?;
            }
            writeln!(formatter)
        }
        ProtectionView::Failed { offered } => {
            let offered = offered.join(", ");
            writeln!(
                formatter,
                "TLS failed, and nothing was sent; offered: {}",
                OneLine(&offered)
            )
        }
    }
}

fn held(formatter: &mut fmt::Formatter<'_>, policy: &DeliveryPolicyView) -> fmt::Result {
    write!(formatter, "{INDENT}policy: ")?;
    match policy {
        DeliveryPolicyView::None => writeln!(formatter, "none"),
        DeliveryPolicyView::MtaSts {
            domain,
            id,
            is_enforced,
        } => {
            let mode = if *is_enforced { "enforce" } else { "testing" };
            let (domain, id) = (OneLine(domain), OneLine(id));
            writeln!(formatter, "MTA-STS of {domain}, id {id}, mode {mode}")
        }
        DeliveryPolicyView::Dane { base, records } => {
            writeln!(formatter, "DANE, TLSA records of {}", OneLine(base))?;
            for record in records {
                writeln!(formatter, "{INDENT}{INDENT}{}", OneLine(record))?;
            }
            Ok(())
        }
    }
}

const fn command(answered_to: AnsweredTo) -> &'static str {
    match answered_to {
        AnsweredTo::Connect => "the connection",
        AnsweredTo::Hello => "EHLO",
        AnsweredTo::StartTls => "STARTTLS",
        AnsweredTo::MailFrom => "MAIL FROM",
        AnsweredTo::RcptTo => "RCPT TO",
        AnsweredTo::Data => "DATA",
        AnsweredTo::EndOfData => "the message",
    }
}

fn answered(formatter: &mut fmt::Formatter<'_>, answer: &DeliveryAnswerView) -> fmt::Result {
    let DeliveryAnswerView {
        host,
        command: answered_to,
        code,
        enhanced,
        text,
        remote_id,
    } = answer;
    let (host, to) = (OneLine(host), command(*answered_to));
    write!(formatter, "{INDENT}answer of {host} to {to}: {code}")?;
    for text in enhanced.iter().chain([text]) {
        write!(formatter, " {}", OneLine(text))?;
    }
    writeln!(formatter)?;
    if let Some(id) = remote_id {
        writeln!(formatter, "{INDENT}its id there: {}", OneLine(id))?;
    }
    Ok(())
}

fn reported(formatter: &mut fmt::Formatter<'_>, report: &DeliveryReportView) -> fmt::Result {
    let DeliveryReportView {
        reporting_host,
        remote_host,
        status,
        code,
        enhanced,
        text,
        is_another_address,
    } = report;
    let host = reporting_host
        .as_deref()
        .unwrap_or("a server it does not name");
    write!(formatter, "{INDENT}report of {}", OneLine(host))?;
    if let Some(remote) = remote_host {
        write!(formatter, " about {}", OneLine(remote))?;
    }
    if let Some(status) = status {
        write!(formatter, ", status {}", OneLine(status))?;
    }
    writeln!(formatter)?;
    if code.is_some() || text.is_some() {
        write!(formatter, "{INDENT}answer in it:")?;
        if let Some(code) = code {
            write!(formatter, " {code}")?;
        }
        for text in [enhanced, text].into_iter().flatten() {
            write!(formatter, " {}", OneLine(text))?;
        }
        writeln!(formatter)?;
    }
    if *is_another_address {
        writeln!(
            formatter,
            "{INDENT}the address that failed is another one, to which that server sent it on"
        )?;
    }
    Ok(())
}

/// The sentence of a cause; its code when this command has none for it, which is
/// older than the server then.
fn because(formatter: &mut fmt::Formatter<'_>, what: &str, cause: &CauseView) -> fmt::Result {
    let CauseView {
        code,
        params,
        is_reported,
    } = cause;
    let said = sentence(code, |name| params.get(name).map(String::as_str));
    let mut said = said.unwrap_or_else(|| code.clone());
    if *is_reported {
        said = CatalogMessage::AccordingToReport { cause: &said }.to_string();
    }
    writeln!(formatter, "{INDENT}{what}: {}", OneLine(&said))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clap::Parser;
    use tabellarius_admin::DeliveryMessageView;

    use super::*;

    const AT: i64 = 1_796_515_200_000;

    fn delivery() -> DeliveryView {
        DeliveryView {
            id: "12".to_owned(),
            identity: "3".to_owned(),
            identity_name: Some("shop".to_owned()),
            recipient: "User01@example.net".to_owned(),
            submitted_at_unix_ms: AT,
            status: "bounced-async".to_owned(),
            status_at_unix_ms: AT + 60_000,
        }
    }

    fn cause(message: CatalogMessage<'_>, is_reported: bool) -> CauseView {
        let params = message.params().into_iter();
        CauseView {
            code: message.code().to_owned(),
            params: params
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            is_reported,
        }
    }

    fn answer(code: u16, enhanced: &str, text: &str) -> DeliveryAnswerView {
        DeliveryAnswerView {
            host: "mx.example.net".to_owned(),
            command: AnsweredTo::RcptTo,
            code,
            enhanced: Some(enhanced.to_owned()),
            text: text.to_owned(),
            remote_id: None,
        }
    }

    fn attempt() -> DeliveryAttemptView {
        DeliveryAttemptView {
            attempt: 1,
            at_unix_ms: AT,
            host: "mx.example.net".to_owned(),
            address: Some("192.0.2.1".to_owned()),
            source: Some("192.0.2.200".to_owned()),
            fallback: None,
            protection: ProtectionView::Tls {
                version: "TLSv1.3".to_owned(),
                group: Some("X25519".to_owned()),
            },
            policy: DeliveryPolicyView::None,
            failure: None,
            policy_failure: None,
            answer: Some(answer(450, "4.2.2", "Later\u{1b}[2J\u{202e}\n250 ok")),
            cause: Some(cause(CatalogMessage::MailboxFull, false)),
        }
    }

    fn event(status: &str) -> DeliveryEventView {
        DeliveryEventView {
            status: status.to_owned(),
            at_unix_ms: AT,
            attempt: None,
            misses_details: false,
            next_attempt_at_unix_ms: None,
            answer: None,
            report: None,
            suppressed_by: None,
            cause: None,
            last_cause: None,
        }
    }

    fn record(steps: Vec<DeliveryStepView>) -> DeliveryRecordView {
        DeliveryRecordView {
            delivery: delivery(),
            message: Some(DeliveryMessageView {
                sender: Some("shop@example.org".to_owned()),
                received_id: "a-1".to_owned(),
                size: 1_234,
            }),
            suppression: None,
            steps,
            next: None,
        }
    }

    #[test]
    fn a_list_has_a_line_for_each_record_and_says_how_to_go_on() {
        let deleted = DeliveryView {
            identity_name: None,
            recipient: "a\u{202e}b@example.net".to_owned(),
            ..delivery()
        };
        let mut list = DeliveryList {
            deliveries: vec![delivery(), deleted],
            next: Some("-1.12".to_owned()),
        };
        assert_eq!(
            Deliveries(&list).to_string(),
            "12  2026-12-06 00:00:00 UTC  bounced-async  shop  User01@example.net\n\
             12  2026-12-06 00:00:00 UTC  bounced-async  3 (deleted)  a\\u{202e}b@example.net\n\
             there may be more: --after='-1.12'\n"
        );
        list.deliveries.clear();
        list.next = None;
        assert_eq!(Deliveries(&list).to_string(), "no Delivery record found\n");
    }

    /// Both the attempt and its result have the answer, which is shown once.
    #[test]
    fn a_record_shows_its_steps_in_order_and_an_answer_as_one_line() {
        let deferred = DeliveryEventView {
            attempt: Some(1),
            next_attempt_at_unix_ms: Some(AT + 300_000),
            answer: attempt().answer,
            cause: attempt().cause,
            ..event("deferred")
        };
        let host = "mx.example.com";
        let bounced = DeliveryEventView {
            report: Some(DeliveryReportView {
                reporting_host: Some("mx.example.net".to_owned()),
                remote_host: Some(host.to_owned()),
                status: Some("5.1.1".to_owned()),
                code: Some(550),
                enhanced: Some("5.1.1".to_owned()),
                text: Some("No such user".to_owned()),
                is_another_address: true,
            }),
            cause: Some(cause(CatalogMessage::MailboxUnknown { host }, true)),
            ..event("bounced-async")
        };
        let steps = vec![
            DeliveryStepView::Event(Box::new(event("queued"))),
            DeliveryStepView::Attempt(Box::new(attempt())),
            DeliveryStepView::Event(Box::new(deferred)),
            DeliveryStepView::Event(Box::new(bounced)),
        ];
        assert_eq!(
            DeliveryRecord(&record(steps)).to_string(),
            "delivery   12\n\
             status     bounced-async since 2026-12-06 00:01:00 UTC\n\
             submitted  2026-12-06 00:00:00 UTC\n\
             identity   shop\n\
             sender     shop@example.org\n\
             recipient  User01@example.net\n\
             size       1234 bytes\n\
             queue id   a-1\n\
             \n\
             2026-12-06 00:00:00 UTC  queued\n\
             2026-12-06 00:00:00 UTC  attempt 1: mx.example.net [192.0.2.1] from 192.0.2.200\n    \
             connection: TLSv1.3, group X25519\n    \
             policy: none\n    \
             answer of mx.example.net to RCPT TO: 450 4.2.2 Later\\u{1b}[2J\\u{202e}\\n250 ok\n    \
             cause: The mailbox of the recipient is full.\n\
             2026-12-06 00:00:00 UTC  deferred after attempt 1, next attempt 2026-12-06 00:05:00 UTC\n\
             2026-12-06 00:00:00 UTC  bounced-async\n    \
             report of mx.example.net about mx.example.com, status 5.1.1\n    \
             answer in it: 550 5.1.1 No such user\n    \
             the address that failed is another one, to which that server sent it on\n    \
             cause: According to the report: mx.example.com has no such mailbox.\n"
        );
    }

    /// Above it or not, an answer is there once, and the causes are both said.
    #[test]
    fn an_expiry_says_the_answer_of_its_last_attempt_once() {
        let deferred = || DeliveryEventView {
            attempt: Some(1),
            answer: attempt().answer,
            cause: attempt().cause,
            ..event("deferred")
        };
        let expired = || DeliveryEventView {
            attempt: Some(1),
            answer: attempt().answer,
            cause: Some(cause(CatalogMessage::DeliveryExpired, false)),
            last_cause: attempt().cause,
            ..event("expired")
        };
        let over = CatalogMessage::DeliveryExpired.to_string();
        for steps in [vec![expired()], vec![deferred(), expired()]] {
            let attempted = DeliveryStepView::Attempt(Box::new(attempt()));
            let happened = steps
                .into_iter()
                .map(|event| DeliveryStepView::Event(Box::new(event)));
            let happened: Vec<_> = happened.collect();
            for before in [vec![], vec![attempted]] {
                let steps: Vec<_> = before.into_iter().chain(happened.clone()).collect();
                let shown = DeliveryRecord(&record(steps)).to_string();
                for says in ["answer of ", "The mailbox of the recipient is full.", &over] {
                    assert_eq!(shown.matches(says).count(), 1, "{says}: {shown}");
                }
            }
        }
        // Nobody answered, and this server says why.
        let silent = |event| DeliveryEventView {
            answer: None,
            ..event
        };
        let own = || Some(cause(CatalogMessage::NoDnsAnswer, false));
        let steps = [
            DeliveryEventView {
                cause: own(),
                ..silent(deferred())
            },
            DeliveryEventView {
                last_cause: own(),
                ..silent(expired())
            },
        ];
        let steps = steps.map(|event| DeliveryStepView::Event(Box::new(event)));
        let shown = DeliveryRecord(&record(steps.into())).to_string();
        for says in [&CatalogMessage::NoDnsAnswer.to_string(), &over] {
            assert_eq!(shown.matches(says).count(), 1, "{says}: {shown}");
        }
    }

    /// Two attempts that were answered alike are two.
    #[test]
    fn the_same_answer_to_another_attempt_is_shown_again() {
        let deferred = [1, 2].map(|number| {
            DeliveryStepView::Event(Box::new(DeliveryEventView {
                attempt: Some(number),
                answer: attempt().answer,
                ..event("deferred")
            }))
        });
        let shown = DeliveryRecord(&record(deferred.into())).to_string();
        assert_eq!(shown.matches("answer of ").count(), 2, "{shown}");
    }

    #[test]
    fn the_command_that_takes_a_recipient_off_takes_any_recipient() {
        let line = [
            "tabellarius",
            "admin",
            "sending-identity",
            "suppression",
            "remove",
            "--",
            "shop",
            "-user@example.net",
        ];
        assert!(crate::command_line::CommandLine::try_parse_from(line).is_ok());
        let without = line.into_iter().filter(|part| *part != "--");
        assert!(crate::command_line::CommandLine::try_parse_from(without).is_err());
    }

    #[test]
    fn what_is_missing_or_unknown_is_said() {
        let lost = DeliveryEventView {
            attempt: Some(2),
            misses_details: true,
            answer: Some(answer(250, "2.0.0", "ok")),
            ..event("delivered")
        };
        let newer = DeliveryEventView {
            cause: Some(CauseView {
                code: "delivery.cause.of-tomorrow".to_owned(),
                params: BTreeMap::new(),
                is_reported: false,
            }),
            ..event("expired")
        };
        let steps = [lost, newer].map(|event| DeliveryStepView::Event(Box::new(event)));
        let shown = DeliveryRecord(&record(steps.into())).to_string();
        for says in [
            "delivered after attempt 2\n    the details of this attempt are not on record: ",
            "answer of mx.example.net to RCPT TO: 250 2.0.0 ok\n",
            "cause: delivery.cause.of-tomorrow\n",
        ] {
            assert!(shown.contains(says), "{shown}");
        }
    }

    #[test]
    fn a_record_says_which_policy_and_which_protection_there_was() {
        let shown = |protection, policy| {
            let attempt = DeliveryAttemptView {
                protection,
                policy,
                address: None,
                failure: Some(TlsFailureView {
                    kind: Some("certificate-expired".to_owned()),
                    reason: "it is over".to_owned(),
                }),
                policy_failure: Some(TlsFailureView {
                    kind: None,
                    reason: "no time".to_owned(),
                }),
                ..attempt()
            };
            let steps = vec![DeliveryStepView::Attempt(Box::new(attempt))];
            DeliveryRecord(&record(steps)).to_string()
        };
        let of_mta_sts = |is_enforced| DeliveryPolicyView::MtaSts {
            domain: "example.net".to_owned(),
            id: "1".to_owned(),
            is_enforced,
        };
        for (protection, says) in [
            (ProtectionView::Undecided, "ended before TLS was settled"),
            (
                ProtectionView::Plaintext {
                    reason: PlaintextReason::NotOffered,
                },
                "plaintext, for the server does not offer TLS",
            ),
            (
                ProtectionView::Plaintext {
                    reason: PlaintextReason::NoExtensions,
                },
                "plaintext, for the server knows no extension, and so no TLS",
            ),
            (
                ProtectionView::Failed {
                    offered: vec!["TLSv1.3".to_owned(), "TLSv1.2".to_owned()],
                },
                "TLS failed, and nothing was sent; offered: TLSv1.3, TLSv1.2",
            ),
        ] {
            let shown = shown(protection, of_mta_sts(true));
            assert!(shown.contains(&format!("connection: {says}\n")), "{shown}");
            assert!(shown.contains(": mx.example.net, without a connection from"));
            assert!(shown.contains("failure of the TLS: certificate-expired, it is over\n"));
            let fault = "failure of the policy of the domain: a fault of this server, no time\n";
            assert!(shown.contains(fault), "{shown}");
        }
        for (policy, says) in [
            (
                of_mta_sts(true),
                "MTA-STS of example.net, id 1, mode enforce",
            ),
            (
                of_mta_sts(false),
                "MTA-STS of example.net, id 1, mode testing",
            ),
            (
                DeliveryPolicyView::Dane {
                    base: "mx.example.net".to_owned(),
                    records: vec!["3 1 1 0a".to_owned()],
                },
                "DANE, TLSA records of mx.example.net\n        3 1 1 0a",
            ),
        ] {
            let shown = shown(ProtectionView::Undecided, policy);
            assert!(shown.contains(&format!("policy: {says}\n")), "{shown}");
        }
    }

    /// Mail that got through over classical TLS or in plaintext, each after a
    /// handshake that failed: what failed, what it got instead, and why.
    #[test]
    fn a_record_says_in_words_why_a_connection_had_less() {
        let host = "mx.example.net";
        let failed = || DeliveryAttemptView {
            protection: ProtectionView::Failed {
                offered: vec!["TLSv1.3".to_owned(), "TLSv1.2".to_owned()],
            },
            failure: Some(TlsFailureView {
                kind: Some("validation-failure".to_owned()),
                reason: "the connection was cut".to_owned(),
            }),
            answer: None,
            cause: None,
            ..attempt()
        };
        let in_plaintext = || ProtectionView::Plaintext {
            reason: PlaintextReason::Fallback,
        };
        for (fallback, protection, connection) in [
            (
                CatalogMessage::ClassicalAfterFailure { host },
                attempt().protection,
                "TLSv1.3, group X25519",
            ),
            (
                CatalogMessage::PlaintextAfterFailure { host },
                in_plaintext(),
                "plaintext, for TLS was not tried",
            ),
        ] {
            let second = DeliveryAttemptView {
                fallback: Some(cause(fallback, false)),
                protection,
                ..attempt()
            };
            let steps = [failed(), second].map(|one| DeliveryStepView::Attempt(Box::new(one)));
            let shown = DeliveryRecord(&record(steps.into())).to_string();
            let expected = format!(
                "    connection: TLS failed, and nothing was sent; offered: TLSv1.3, TLSv1.2\n    \
                 policy: none\n    \
                 failure of the TLS: validation-failure, the connection was cut\n\
                 2026-12-06 00:00:00 UTC  attempt 1: mx.example.net [192.0.2.1] from 192.0.2.200\n    \
                 connection: {connection}\n    \
                 fallback: {fallback}\n    \
                 policy: none\n"
            );
            assert!(shown.contains(&expected), "{expected}{shown}");
        }
    }

    #[test]
    fn what_kept_a_recipient_from_being_written_to_is_said() {
        for (expires_at_unix_ms, until) in [
            (Some(AT), "until 2026-12-06 00:00:00 UTC"),
            (None, "without an end"),
        ] {
            let suppressed = DeliveryEventView {
                suppressed_by: Some(SuppressedByView {
                    cause: "invalid-address".to_owned(),
                    delivery: "7".to_owned(),
                    expires_at_unix_ms,
                }),
                cause: Some(cause(CatalogMessage::SuppressedInvalidAddress, false)),
                ..event("suppressed")
            };
            let mut record = record(vec![DeliveryStepView::Event(Box::new(suppressed))]);
            record.message = None;
            let shown = DeliveryRecord(&record).to_string();
            let expected = format!(
                "message    none was taken for this recipient\n\n\
                 2026-12-06 00:00:00 UTC  suppressed\n    \
                 by the Suppression list: invalid-address, because of delivery 7, {until}\n    \
                 cause: {}\n",
                CatalogMessage::SuppressedInvalidAddress
            );
            assert!(shown.ends_with(&expected), "{shown}");
        }
    }

    #[test]
    fn a_suppressed_recipient_is_said_to_be_so_with_the_command_that_changes_it() {
        let mut record = record(Vec::new());
        record.message = None;
        record.delivery.recipient = "o'user@example.net".to_owned();
        record.suppression = Some(SuppressionView {
            recipient: "O'User@example.net".to_owned(),
            cause: "invalid-address".to_owned(),
            delivery: "7".to_owned(),
            code: Some(550),
            enhanced: Some("5.1.1".to_owned()),
            answer: Some("No such user".to_owned()),
            at_unix_ms: AT,
            expires_at_unix_ms: Some(AT + 60_000),
        });
        let shown = DeliveryRecord(&record).to_string();
        let expected = "message    none was taken for this recipient\n\n\
             The recipient is on the Suppression list of this identity: invalid-address, since 2026-12-06 00:00:00 UTC, until 2026-12-06 00:01:00 UTC\n    \
             because of delivery 7: 550 5.1.1 No such user\n    \
             to take it off: tabellarius admin sending-identity suppression remove -- shop 'o'\\''user@example.net'\n";
        assert!(shown.ends_with(expected), "{shown}");
    }

    #[test]
    fn a_recipient_who_unsubscribed_is_said_to_be_so_without_an_end_or_an_answer() {
        let asked = DeliveryEventView {
            cause: Some(cause(CatalogMessage::UnsubscribedByLink, false)),
            ..event("unsubscribed")
        };
        let mut record = record(vec![DeliveryStepView::Event(Box::new(asked))]);
        record.suppression = Some(SuppressionView {
            recipient: "User01@example.net".to_owned(),
            cause: "unsubscribed".to_owned(),
            delivery: "12".to_owned(),
            code: None,
            enhanced: None,
            answer: None,
            at_unix_ms: AT,
            expires_at_unix_ms: None,
        });
        let shown = DeliveryRecord(&record).to_string();
        let expected = format!(
            "The recipient is on the Suppression list of this identity: unsubscribed, since 2026-12-06 00:00:00 UTC, without an end\n    \
             because of delivery 12\n    \
             to take it off: tabellarius admin sending-identity suppression remove -- shop 'User01@example.net'\n\n\
             2026-12-06 00:00:00 UTC  unsubscribed\n    \
             cause: {}\n",
            CatalogMessage::UnsubscribedByLink
        );
        assert!(shown.ends_with(&expected), "{shown}");
    }
}

//! What `tabellarius admin spam` prints.

use std::fmt;

use tabellarius_admin::{
    LearningForgotten, MethodView, RejectionList, RejectionView, RejectionWhat, SignalView,
    SpamTextList, Verdict, VerdictList, VerdictView,
};
use tabellarius_spam::Score;
use tabellarius_types::utc::Utc;

use crate::admin_client::{Mailbox, OneLine};

/// What an account forgot.
pub(crate) struct Forgotten<'a>(pub(crate) &'a LearningForgotten);

impl fmt::Display for Forgotten<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let LearningForgotten { address, messages } = self.0;
        let address = Mailbox(address);
        writeln!(
            formatter,
            "{address} forgot what it learned from {messages} messages.\n\
             What the accounts learned together is made again without it. The address \
             books and the counts of the metrics stay.\n\
             The log of the changes still has the keyed hashes of the words, until it is cut \
             after the next backup that was verified, and each backup until it is deleted."
        )
    }
}

/// The messages found, a block for each.
pub(crate) struct Verdicts<'a>(pub(crate) &'a VerdictList);

impl fmt::Display for Verdicts<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let messages = &self.0.messages;
        messages
            .iter()
            .try_for_each(|message| write_verdict(formatter, message))?;
        if self.0.are_others {
            writeln!(
                formatter,
                "earlier messages have this Message-ID too, which a sender can repeat to cover \
                 one: name the one you mean by its place, with --mailbox and --uid"
            )?;
        }
        Ok(())
    }
}

fn write_verdict(formatter: &mut fmt::Formatter<'_>, message: &VerdictView) -> fmt::Result {
    let received = Utc(message.received_at_unix_ms);
    writeln!(formatter, "message received {received}")?;
    for place in &message.places {
        let mailbox = OneLine(&place.mailbox);
        writeln!(formatter, "    in             {mailbox}, UID {}", place.uid)?;
    }
    if message.places_left_out > 0 {
        let others = message.places_left_out;
        writeln!(formatter, "    in             {others} other Mailboxes")?;
    }
    let (
        score,
        junk,
        refusal,
        decision,
        withheld,
        deferral,
        protected,
        author,
        warnings,
        pictures,
        not_looked_at,
        facts_left_out,
        layers,
        signals,
        left_out,
        found,
        text,
    ) = match &message.verdict {
        Verdict::Judged {
            score,
            junk_threshold,
            refusal_threshold,
            decision,
            withheld,
            withheld_deferral,
            protected,
            author,
            warnings,
            pictures_without_hash,
            not_looked_at,
            facts_left_out,
            layers,
            signals,
            signals_left_out,
            authentication,
            text_hash,
        } => (
            *score,
            *junk_threshold,
            *refusal_threshold,
            decision,
            withheld,
            *withheld_deferral,
            *protected,
            author,
            warnings,
            pictures_without_hash,
            not_looked_at,
            *facts_left_out,
            layers,
            signals,
            *signals_left_out,
            authentication,
            text_hash,
        ),
        Verdict::NotJudged => {
            return writeln!(formatter, "    not judged by the spam filter");
        }
        Verdict::Unreadable { why } => {
            return writeln!(
                formatter,
                "    its verdict cannot be read: {}",
                OneLine(why)
            );
        }
    };
    let points = Score::hundredths;
    writeln!(formatter, "    decision       {}", OneLine(decision))?;
    writeln!(formatter, "    score          {}", points(score))?;
    writeln!(formatter, "    junk from      {}", points(junk))?;
    writeln!(formatter, "    refused from   {}", points(refusal))?;
    if let Some(withheld) = withheld {
        let reason = OneLine(&withheld.reason);
        write!(formatter, "    not refused    though it could be: {reason}")?;
        if withheld.protected {
            write!(formatter, " (an account protects it, or could not say)")?;
        }
        writeln!(formatter)?;
    }
    if deferral {
        writeln!(formatter, "    not deferred   though it could be")?;
    }
    if protected {
        writeln!(
            formatter,
            "    protected      its score alone does not send it to Junk"
        )?;
    }
    match author {
        Some(standing) => writeln!(formatter, "    author         {}", OneLine(standing))?,
        None => writeln!(
            formatter,
            "    author         known or not: the account could not say"
        )?,
    }
    for warning in warnings {
        writeln!(formatter, "    warning        {}", OneLine(warning))?;
    }
    for (kind, count) in pictures {
        let kind = OneLine(kind);
        writeln!(
            formatter,
            "    pictures       {count} without a fingerprint: {kind}"
        )?;
    }
    for cause in not_looked_at {
        let cause = OneLine(cause);
        writeln!(
            formatter,
            "    pictures       not all were looked for: {cause}"
        )?;
    }
    if facts_left_out > 0 {
        writeln!(
            formatter,
            "    facts          {facts_left_out} left out, for want of room"
        )?;
    }
    if layers.is_empty() {
        writeln!(formatter, "    layers         none was in service")?;
    }
    for layer in layers {
        let name = OneLine(&layer.name);
        match &layer.not_evaluated {
            None => writeln!(formatter, "    layer          {name}")?,
            Some(why) => {
                let why = OneLine(why);
                writeln!(formatter, "    layer          {name}, not evaluated: {why}")?;
            }
        }
    }
    for method in found {
        write_method(formatter, method)?;
    }
    if let Some(hash) = text {
        writeln!(formatter, "    text           {}", OneLine(hash))?;
    }
    write_signals(formatter, signals, left_out)
}

fn write_method(formatter: &mut fmt::Formatter<'_>, found: &MethodView) -> fmt::Result {
    let (method, result) = (OneLine(&found.method), OneLine(&found.result));
    write!(formatter, "    sender         {method} {result}")?;
    for (name, value) in &found.properties {
        write!(formatter, " {}={}", OneLine(name), OneLine(value))?;
    }
    writeln!(formatter)
}

fn write_signals(
    formatter: &mut fmt::Formatter<'_>,
    signals: &[SignalView],
    left_out: u32,
) -> fmt::Result {
    for signal in signals {
        let score = Score::hundredths(signal.score).to_string();
        let (layer, name) = (OneLine(&signal.layer), OneLine(&signal.name));
        write!(formatter, "    signal   {score:>8}  {layer}: {name}")?;
        if signal.decisive {
            write!(formatter, ", which decides alone")?;
        }
        if let Some(detail) = &signal.detail {
            write!(formatter, " ({})", OneLine(detail))?;
        }
        writeln!(formatter)?;
    }
    if left_out > 0 {
        writeln!(formatter, "    signals        {left_out} others, not kept")?;
    }
    Ok(())
}

/// The texts the filter knows again, one on a line.
pub(crate) struct Texts<'a>(pub(crate) &'a SpamTextList);

impl fmt::Display for Texts<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.texts.is_empty() {
            writeln!(formatter, "no text is on the list")?;
        }
        self.0.texts.iter().try_for_each(|text| {
            let added = Utc(text.added_at_unix_ms);
            let by = if text.is_by_users { " by Users" } else { "" };
            writeln!(formatter, "{}  added {added}{by}", OneLine(&text.hash))
        })
    }
}

/// A page of the refusals, a block for each row.
pub(crate) struct Rejections<'a>(pub(crate) &'a RejectionList);

impl fmt::Display for Rejections<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let page = self.0;
        if page.rejections.is_empty() {
            writeln!(formatter, "no refusal by the spam filter is in the log")?;
        }
        for row in &page.rejections {
            write_rejection(formatter, row)?;
        }
        if let Some(next) = &page.next {
            writeln!(formatter, "more: add --after {}", OneLine(next))?;
        }
        Ok(())
    }
}

fn write_rejection(formatter: &mut fmt::Formatter<'_>, row: &RejectionView) -> fmt::Result {
    let (at, reason) = (Utc(row.at_unix_ms), OneLine(&row.reason));
    match &row.what {
        RejectionWhat::Others => {
            let count = row.count;
            writeln!(
                formatter,
                "{at}  {reason}: {count} more in the hour from then on"
            )
        }
        RejectionWhat::Unreadable => {
            writeln!(
                formatter,
                "{at}  {reason}: this version cannot read the details"
            )
        }
        RejectionWhat::One {
            client,
            sender,
            recipients,
            recipients_left_out,
            score,
            signals,
            signals_left_out,
        } => {
            writeln!(formatter, "{at}  {reason}")?;
            let client = client.as_deref().unwrap_or("unknown");
            writeln!(formatter, "    client         {}", OneLine(client))?;
            let sender = sender.as_deref().unwrap_or("<>");
            writeln!(formatter, "    from           {}", OneLine(sender))?;
            for recipient in recipients {
                writeln!(formatter, "    to             {}", OneLine(recipient))?;
            }
            if *recipients_left_out > 0 {
                writeln!(formatter, "    to             {recipients_left_out} others")?;
            }
            writeln!(
                formatter,
                "    score          {}",
                Score::hundredths(*score)
            )?;
            write_signals(formatter, signals, *signals_left_out)
        }
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_admin::{
        AddressView, JudgedLayerView, MessagePlace, SpamTextView, WithheldRefusal,
    };

    use super::*;

    fn signal(detail: &str) -> SignalView {
        SignalView {
            layer: "links".to_owned(),
            name: "shortened".to_owned(),
            score: 750,
            detail: Some(detail.to_owned()),
            decisive: false,
        }
    }

    fn shown(verdict: Verdict) -> String {
        listed(verdict, false)
    }

    fn listed(verdict: Verdict, are_others: bool) -> String {
        let message = VerdictView {
            received_at_unix_ms: 0,
            places: vec![MessagePlace {
                mailbox: "INBOX".to_owned(),
                uid: 4,
            }],
            places_left_out: 0,
            verdict,
        };
        let address = AddressView {
            address: "user01@example.org".to_owned(),
            unicode: None,
        };
        let list = VerdictList {
            address,
            messages: vec![message],
            are_others,
        };
        Verdicts(&list).to_string()
    }

    fn judged(layers: Vec<JudgedLayerView>, signals: Vec<SignalView>) -> Verdict {
        Verdict::Judged {
            score: signals.iter().map(|signal| signal.score).sum(),
            junk_threshold: 600,
            refusal_threshold: 1_500,
            decision: "inbox".to_owned(),
            withheld: None,
            withheld_deferral: false,
            protected: false,
            author: Some("not-known".to_owned()),
            warnings: Vec::new(),
            pictures_without_hash: Vec::new(),
            not_looked_at: Vec::new(),
            facts_left_out: 0,
            layers,
            signals,
            signals_left_out: 0,
            authentication: Vec::new(),
            text_hash: None,
        }
    }

    #[test]
    fn a_message_of_a_server_without_a_layer_says_so() {
        assert_eq!(
            shown(judged(Vec::new(), Vec::new())),
            "message received 1970-01-01 00:00:00 UTC\n    \
             in             INBOX, UID 4\n    \
             decision       inbox\n    \
             score          0.00\n    \
             junk from      6.00\n    \
             refused from   15.00\n    \
             author         not-known\n    \
             layers         none was in service\n"
        );
    }

    #[test]
    fn a_verdict_tells_each_layer_each_signal_and_what_was_withheld() {
        let layers = vec![
            JudgedLayerView {
                name: "links".to_owned(),
                not_evaluated: None,
            },
            JudgedLayerView {
                name: "reputation".to_owned(),
                not_evaluated: Some("late".to_owned()),
            },
        ];
        let mut verdict = judged(layers, vec![signal("a\u{1b}[2Jb")]);
        if let Verdict::Judged {
            withheld,
            withheld_deferral,
            protected,
            author,
            warnings,
            pictures_without_hash,
            not_looked_at,
            facts_left_out,
            signals_left_out,
            authentication,
            text_hash,
            ..
        } = &mut verdict
        {
            *withheld = Some(WithheldRefusal {
                reason: "dmarc-reject".to_owned(),
                for_the_score: false,
                protected: false,
            });
            (*protected, *author, *signals_left_out) = (true, None, 3);
            *withheld_deferral = true;
            *text_hash = Some("T12D".to_owned());
            warnings.push("mixed-scripts".to_owned());
            pictures_without_hash.push(("too_many".to_owned(), 2));
            not_looked_at.push("later_frames".to_owned());
            *facts_left_out = 5;
            let property = |name: &str, value: &str| (name.to_owned(), value.to_owned());
            authentication.push(MethodView {
                method: "dkim".to_owned(),
                result: "pass".to_owned(),
                properties: vec![
                    property("header.d", "example.net"),
                    property("header.s", "a\u{1b}"),
                ],
            });
        }
        let shown = shown(verdict);
        for line in [
            "    score          7.50",
            "    not refused    though it could be: dmarc-reject",
            "    protected      its score alone does not send it to Junk",
            "    not deferred   though it could be",
            "    author         known or not: the account could not say",
            "    warning        mixed-scripts",
            "    pictures       2 without a fingerprint: too_many",
            "    pictures       not all were looked for: later_frames",
            "    facts          5 left out, for want of room",
            "    layer          links",
            "    layer          reputation, not evaluated: late",
            "    signal       7.50  links: shortened (a\\u{1b}[2Jb)",
            "    signals        3 others, not kept",
            "    text           T12D",
            "    sender         dkim pass header.d=example.net header.s=a\\u{1b}",
        ] {
            assert!(shown.lines().any(|shown| shown == line), "{line}: {shown}");
        }
    }

    /// It would have been refused to nobody, in any mode of the server.
    #[test]
    fn a_refusal_a_protection_holds_back_says_so() {
        let mut verdict = judged(Vec::new(), Vec::new());
        if let Verdict::Judged { withheld, .. } = &mut verdict {
            *withheld = Some(WithheldRefusal {
                reason: "score-too-high".to_owned(),
                for_the_score: true,
                protected: true,
            });
        }
        let shown = shown(verdict);
        let line =
            "though it could be: score-too-high (an account protects it, or could not say)\n";
        assert!(shown.contains(line), "{shown}");
        assert!(!shown.contains("deferred"), "{shown}");
    }

    #[test]
    fn the_messages_left_out_are_told_of() {
        let said = |are_others| listed(Verdict::NotJudged, are_others).contains("--uid");
        assert!(said(true) && !said(false));
    }

    #[test]
    fn a_message_without_a_verdict_this_build_reads_says_why() {
        assert!(shown(Verdict::NotJudged).contains("not judged"));
        let why = "a later version wrote this record, in format 9".to_owned();
        let shown = shown(Verdict::Unreadable { why });
        assert!(shown.contains("a later version wrote"), "{shown}");
    }

    #[test]
    fn the_texts_are_listed_with_their_day() {
        let list = |texts| Texts(&SpamTextList { texts }).to_string();
        assert_eq!(list(Vec::new()), "no text is on the list\n");
        let text = SpamTextView {
            hash: "T12D".to_owned(),
            added_at_unix_ms: 0,
            is_by_users: false,
        };
        let of_users = SpamTextView {
            is_by_users: true,
            ..text.clone()
        };
        assert_eq!(
            list(vec![text, of_users]),
            "T12D  added 1970-01-01 00:00:00 UTC\n\
             T12D  added 1970-01-01 00:00:00 UTC by Users\n"
        );
    }

    #[test]
    fn the_refusals_are_listed_with_where_to_go_on() {
        let row = |count, what| RejectionView {
            at_unix_ms: 0,
            reason: "score-too-high".to_owned(),
            count,
            what,
        };
        let one = RejectionWhat::One {
            client: None,
            sender: None,
            recipients: vec!["user01@example.org".to_owned()],
            recipients_left_out: 2,
            score: 1_500,
            signals: vec![signal("example.net")],
            signals_left_out: 0,
        };
        let page = RejectionList {
            rejections: vec![
                row(1, one),
                row(1, RejectionWhat::Unreadable),
                row(7, RejectionWhat::Others),
            ],
            next: Some("0.1".to_owned()),
        };
        assert_eq!(
            Rejections(&page).to_string(),
            "1970-01-01 00:00:00 UTC  score-too-high\n    \
             client         unknown\n    \
             from           <>\n    \
             to             user01@example.org\n    \
             to             2 others\n    \
             score          15.00\n    \
             signal       7.50  links: shortened (example.net)\n\
             1970-01-01 00:00:00 UTC  score-too-high: this version cannot read the details\n\
             1970-01-01 00:00:00 UTC  score-too-high: 7 more in the hour from then on\n\
             more: add --after 0.1\n"
        );
        let nothing = RejectionList {
            rejections: Vec::new(),
            next: None,
        };
        let shown = Rejections(&nothing).to_string();
        assert_eq!(shown, "no refusal by the spam filter is in the log\n");
    }

    #[test]
    fn what_an_account_forgot_is_counted() {
        let address = tabellarius_admin::AddressView {
            address: "user01@example.org".to_owned(),
            unicode: None,
        };
        let messages = 7;
        let shown = Forgotten(&LearningForgotten { address, messages }).to_string();
        let first = shown.lines().next();
        let expected = "user01@example.org forgot what it learned from 7 messages.";
        assert_eq!(first, Some(expected));
        // What stays, and for how long.
        for stays in ["address books", "log", "backup"] {
            assert!(shown.contains(stays), "{shown}");
        }
    }
}

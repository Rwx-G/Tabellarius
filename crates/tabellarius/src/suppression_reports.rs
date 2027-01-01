//! What the commands about a Suppression list print.

use std::fmt;

use tabellarius_admin::{SuppressionList, SuppressionView};
use tabellarius_types::utc::Utc;

use crate::admin_client::OneLine;

/// A page of a Suppression list: a line for each recipient, and one below with
/// the answer that put it there, which may hold anything.
pub(crate) struct Suppressions<'a>(pub(crate) &'a SuppressionList);

impl fmt::Display for Suppressions<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SuppressionList {
            identity,
            suppressions,
            next,
        } = self.0;
        if suppressions.is_empty() && next.is_none() {
            return writeln!(
                formatter,
                "nothing found on the Suppression list of Sending identity {identity}"
            );
        }
        for suppression in suppressions {
            let SuppressionView {
                recipient,
                cause,
                delivery,
                code,
                enhanced,
                answer,
                at_unix_ms,
                expires_at_unix_ms,
            } = suppression;
            writeln!(
                formatter,
                "{}  {cause}, since {}, until {}",
                OneLine(recipient),
                Utc(*at_unix_ms),
                Utc(*expires_at_unix_ms)
            )?;
            write!(formatter, "    delivery {delivery}:")?;
            if let Some(code) = code {
                write!(formatter, " {code}")?;
            }
            for text in [enhanced, answer].into_iter().flatten() {
                write!(formatter, " {}", OneLine(text))?;
            }
            writeln!(formatter)?;
        }
        if let Some(next) = next {
            // As one word of a shell, which may begin with a hyphen.
            let after = next.replace('\'', r"'\''");
            writeln!(formatter, "others follow: --after='{}'", OneLine(&after))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_shows_each_recipient_with_its_answer_and_how_to_go_on() {
        let refused = SuppressionView {
            recipient: "User01@example.net".to_owned(),
            cause: "invalid-address".to_owned(),
            delivery: "an-id".to_owned(),
            code: Some(550),
            enhanced: Some("5.1.1".to_owned()),
            answer: Some("No such\u{1b}user".to_owned()),
            at_unix_ms: 1_796_515_200_000,
            expires_at_unix_ms: 1_796_515_260_000,
        };
        let own = SuppressionView {
            recipient: "z@example.net".to_owned(),
            code: None,
            enhanced: Some("5.1.10".to_owned()),
            answer: None,
            ..refused.clone()
        };
        let mut list = SuppressionList {
            identity: "shop".to_owned(),
            suppressions: vec![refused, own],
            next: Some("-o'z@example.net".to_owned()),
        };
        let times = "since 2026-12-06 00:00:00 UTC, until 2026-12-06 00:01:00 UTC";
        assert_eq!(
            Suppressions(&list).to_string(),
            format!(
                "User01@example.net  invalid-address, {times}\n    \
                 delivery an-id: 550 5.1.1 No such\\u{{1b}}user\n\
                 z@example.net  invalid-address, {times}\n    \
                 delivery an-id: 5.1.10\n\
                 others follow: --after='-o'\\''z@example.net'\n"
            )
        );
        list.suppressions.clear();
        list.next = None;
        assert_eq!(
            Suppressions(&list).to_string(),
            "nothing found on the Suppression list of Sending identity shop\n"
        );
    }
}

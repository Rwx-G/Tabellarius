//! What the header of a message says of how it was sent.

use tabellarius_mime::{Message, fields};

/// Fields only the platforms that send the mail of others write.
const OF_PLATFORMS: &[&[u8]] = &[
    b"feedback-id",
    b"x-csa-complaints",
    b"x-mailgun-sid",
    b"x-mc-user",
    b"x-mj-mid",
    b"x-sg-eid",
    b"x-ses-outgoing",
];

/// How a message says it was sent. Anybody can write any of it: nothing here
/// speaks for a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Sending {
    /// To a list, or in bulk.
    pub(super) is_bulk: bool,
    /// By a platform.
    pub(super) is_of_a_platform: bool,
    /// By a program, for one event: a receipt, a code, an answer.
    pub(super) is_automatic: bool,
    /// Its reader can leave the list: an address to write to or a page.
    pub(super) has_unsubscribe: bool,
}

impl Sending {
    /// What the header of `message` says, whose bytes are `bytes`.
    pub(super) fn of(message: &Message, bytes: &[u8]) -> Self {
        let mut sending = Self::default();
        let header = message.parts.first().map(|whole| whole.header.clone());
        let header = header.and_then(|header| bytes.get(header));
        for (name, value) in fields(header.unwrap_or_default()) {
            let is = |wanted: &[u8]| name.eq_ignore_ascii_case(wanted);
            let value = String::from_utf8_lossy(value);
            let word = value.split([';', '(']).next().unwrap_or_default().trim();
            if is(b"list-id") {
                sending.is_bulk = true;
            } else if is(b"precedence") {
                let known = ["bulk", "list", "junk"];
                sending.is_bulk |= known.iter().any(|known| word.eq_ignore_ascii_case(known));
            } else if is(b"auto-submitted") {
                sending.is_automatic |= !word.is_empty() && !word.eq_ignore_ascii_case("no");
            } else if is(b"list-unsubscribe") {
                sending.has_unsubscribe |= has_way_out(&value);
            } else {
                sending.is_of_a_platform |= OF_PLATFORMS.iter().any(|platform| is(platform));
            }
        }
        sending
    }
}

/// Whether `value`, of `List-Unsubscribe`, has an address in brackets a reader
/// can use (RFC 2369).
fn has_way_out(value: &str) -> bool {
    let addresses = value.split('<').skip(1);
    let mut addresses = addresses.filter_map(|rest| rest.split_once('>'));
    addresses.any(|(address, _)| {
        // It may be folded.
        let address: String = address.split_whitespace().collect();
        let after = |scheme: &str| {
            let start = address.get(..scheme.len())?;
            let is_it = start.eq_ignore_ascii_case(scheme);
            is_it.then(|| &address[scheme.len()..])
        };
        let is_mailbox = after("mailto:").is_some_and(|mailbox| mailbox.contains('@'));
        let is_page = || super::Address::read(&address).is_some_and(|page| page.host.contains('.'));
        is_mailbox || after("https://").is_some() && is_page()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sending(header: &str) -> Sending {
        let mail = format!("{header}\n\nList-Id: <in.the.body>\n").replace('\n', "\r\n");
        let bytes = mail.as_bytes();
        Sending::of(&tabellarius_mime::read(bytes), bytes)
    }

    #[test]
    fn a_header_says_how_the_message_was_sent() {
        let none = Sending::default();
        let bulk = Sending {
            is_bulk: true,
            ..none
        };
        let platform = Sending {
            is_of_a_platform: true,
            ..none
        };
        let automatic = Sending {
            is_automatic: true,
            ..none
        };
        for (header, wanted) in [
            ("Subject: a", none),
            ("list-ID: News <news.example.org>", bulk),
            ("Precedence: Bulk", bulk),
            ("Precedence: first-class", none),
            ("Feedback-ID: 1:2:3:x", platform),
            ("Auto-Submitted: auto-generated; owner-email=a", automatic),
            ("Auto-Submitted: no (a person)", none),
        ] {
            assert_eq!(sending(header), wanted, "{header}");
        }
    }

    #[test]
    fn a_way_to_leave_is_one_a_reader_can_use() {
        for (value, wanted) in [
            ("<https://example.org/leave?u=1>", true),
            ("<mailto:leave@example.org?subject=x>", true),
            (
                "(here) <http://example.org/>,\n <HTTPS://example.org/\n leave>",
                true,
            ),
            ("<http://example.org/leave>", false),
            ("https://example.org/leave", false),
            ("<mailto:>", false),
            ("<https://>", false),
            ("<https://leave>", false),
            ("", false),
        ] {
            let header = format!("List-Unsubscribe: {value}");
            assert_eq!(sending(&header).has_unsubscribe, wanted, "{value}");
        }
    }
}

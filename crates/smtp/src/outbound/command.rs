//! The commands that name the sender and the recipients, with their parameters.

use std::fmt::Write;

use tabellarius_queue::{Notify, OriginalRecipient, Returned};

use super::release::Receiver;
use super::signing::Outgoing;

/// The longest `ENVID` and `ORCPT` (RFC 3461, sections 4.4 and 4.2).
const ENVELOPE_ID_MAX_BYTES: usize = 100;
const ORIGINAL_RECIPIENT_MAX_BYTES: usize = 500;

/// Which extensions with parameters the server has.
#[derive(Clone, Copy, Debug)]
pub(super) struct Offers {
    pub(super) size: bool,
    pub(super) eight_bit: bool,
    pub(super) utf8: bool,
    pub(super) dsn: bool,
}

/// `MAIL` for `message` to these recipients.
pub(super) fn mail<'a>(
    message: &Outgoing<'_>,
    mut receivers: impl Iterator<Item = &'a Receiver<'a>>,
    offers: Offers,
) -> String {
    let sender = message.return_path.as_deref().unwrap_or_default();
    let mut line = format!("MAIL FROM:<{sender}>");
    if offers.size {
        line += &format!(" SIZE={}", message.size());
    }
    if offers.eight_bit && message.has_eight_bit {
        line += " BODY=8BITMIME";
    }
    if offers.utf8 && (message.needs_utf8() || receivers.any(Receiver::needs_utf8)) {
        line += " SMTPUTF8";
    }
    if offers.dsn {
        match message.returned {
            Some(Returned::Full) => line += " RET=FULL",
            Some(Returned::Headers) => line += " RET=HDRS",
            None => {}
        }
        if let Some(id) = message.id.and_then(xtext)
            && id.len() <= ENVELOPE_ID_MAX_BYTES
        {
            line += &format!(" ENVID={id}");
        }
    }
    line + "\r\n"
}

/// `RCPT` for `receiver`.
pub(super) fn rcpt(receiver: &Receiver<'_>, offers: Offers) -> String {
    let mut line = format!("RCPT TO:<{}>", receiver.address);
    if offers.dsn {
        if let Some(notify) = receiver.notify {
            line += &format!(" NOTIFY={}", conditions(notify));
        }
        if let Some(original) = receiver.original.and_then(original_recipient) {
            line += &format!(" ORCPT={original}");
        }
    }
    line + "\r\n"
}

fn conditions(notify: Notify) -> String {
    let each = [
        (notify.success, "SUCCESS"),
        (notify.failure, "FAILURE"),
        (notify.delay, "DELAY"),
    ];
    let wanted: Vec<_> = each
        .into_iter()
        .filter_map(|(is_wanted, name)| is_wanted.then_some(name))
        .collect();
    if wanted.is_empty() {
        return "NEVER".to_owned();
    }
    wanted.join(",")
}

/// The value of `ORCPT`, or `None` when it cannot be written: a report does
/// without it then.
fn original_recipient(original: &OriginalRecipient) -> Option<String> {
    let kind = &original.kind;
    let is_atom = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    if kind.is_empty() || !kind.bytes().all(is_atom) {
        return None;
    }
    let address = if kind.eq_ignore_ascii_case("utf-8") {
        utf8_xtext(&original.address)
    } else {
        xtext(&original.address)
    };
    let value = format!("{kind};{}", address?);
    (value.len() <= ORIGINAL_RECIPIENT_MAX_BYTES).then_some(value)
}

/// `text` in the form of RFC 3461, section 4, which has ASCII alone.
fn xtext(text: &str) -> Option<String> {
    let mut encoded = String::new();
    for byte in text.bytes() {
        match byte {
            b'+' | b'=' => write!(encoded, "+{byte:02X}").ok()?,
            b'!'..=b'~' => encoded.push(char::from(byte)),
            0..=0x7f => write!(encoded, "+{byte:02X}").ok()?,
            0x80.. => return None,
        }
    }
    (!encoded.is_empty()).then_some(encoded)
}

/// `text` in the form of RFC 6533, section 3, that a server without `SMTPUTF8`
/// takes too.
fn utf8_xtext(text: &str) -> Option<String> {
    let mut encoded = String::new();
    for character in text.chars() {
        match character {
            '+' | '=' | '\\' => write!(encoded, "\\x{{{:02X}}}", u32::from(character)).ok()?,
            '!'..='~' => encoded.push(character),
            '\0' => return None,
            _ => write!(encoded, "\\x{{{:02X}}}", u32::from(character)).ok()?,
        }
    }
    (!encoded.is_empty()).then_some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Offers = Offers {
        size: true,
        eight_bit: true,
        utf8: true,
        dsn: true,
    };
    const NONE: Offers = Offers {
        size: false,
        eight_bit: false,
        utf8: false,
        dsn: false,
    };

    fn original(kind: &str, address: &str) -> OriginalRecipient {
        OriginalRecipient {
            kind: kind.to_owned(),
            address: address.to_owned(),
        }
    }

    #[test]
    fn the_parameters_of_a_recipient_go_to_who_offers_them() {
        let never = Notify {
            success: false,
            failure: false,
            delay: false,
        };
        let some = Notify {
            success: true,
            delay: true,
            ..never
        };
        let first = original("rfc822", "a+b=c@example.org");
        let mut receiver = Receiver {
            address: "user01@example.net".into(),
            notify: Some(some),
            original: Some(&first),
        };
        assert_eq!(rcpt(&receiver, NONE), "RCPT TO:<user01@example.net>\r\n");
        assert_eq!(
            rcpt(&receiver, ALL),
            "RCPT TO:<user01@example.net> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a+2Bb+3Dc@example.org\r\n"
        );
        (receiver.notify, receiver.original) = (Some(never), None);
        assert_eq!(
            rcpt(&receiver, ALL),
            "RCPT TO:<user01@example.net> NOTIFY=NEVER\r\n"
        );
    }

    #[test]
    fn an_original_recipient_is_written_whole_or_not_at_all() {
        let long = "a".repeat(ORIGINAL_RECIPIENT_MAX_BYTES);
        for (kind, address, written) in [
            (
                "rfc822",
                "a b@example.org",
                Some("rfc822;a+20b@example.org"),
            ),
            ("rfc822", "caf\u{e9}@example.org", None),
            (
                "utf-8",
                "caf\u{e9}+x@example.org",
                Some("utf-8;caf\\x{E9}\\x{2B}x@example.org"),
            ),
            ("utf-8", "a\0b", None),
            ("rfc822", "", None),
            ("rfc822", &long, None),
            ("a b", "c", None),
        ] {
            let found = original_recipient(&original(kind, address));
            assert_eq!(found.as_deref(), written, "{kind} {address:?}");
        }
    }
}

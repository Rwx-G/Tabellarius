//! The commands that name the sender and the recipients, with their parameters.

use std::fmt::Write;

use tabellarius_queue::{Notify, Returned};

use super::release::{Receiver, ReturnPath};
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

/// `MAIL` for `message` to these recipients, whose bounces go to `return_path`.
pub(super) fn mail<'a>(
    message: &Outgoing<'_>,
    return_path: &ReturnPath,
    mut receivers: impl Iterator<Item = &'a Receiver<'a>>,
    offers: Offers,
) -> String {
    let mut line = format!("MAIL FROM:<{return_path}>");
    if offers.size {
        line += &format!(" SIZE={}", message.size());
    }
    if offers.eight_bit && message.has_eight_bit {
        line += " BODY=8BITMIME";
    }
    if offers.utf8 && (message.has_utf8_header || receivers.any(Receiver::needs_utf8)) {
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
    if offers.dsn
        && let Some(notify) = receiver.notify
    {
        line += &format!(" NOTIFY={}", conditions(notify));
        if let Some(original) = original_recipient(&receiver.address) {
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

/// The value of `ORCPT` for `address`, or `None` when it cannot be written: a
/// report does without it then.
fn original_recipient(address: &str) -> Option<String> {
    let value = match address.is_ascii() {
        true => format!("rfc822;{}", xtext(address)?),
        false => format!("utf-8;{}", utf8_xtext(address)?),
    };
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
    use std::num::NonZeroU64;
    use std::sync::Arc;

    use tabellarius_types::bounce::BounceToken;
    use tabellarius_types::host::DomainName;
    use tabellarius_types::id::{AllocatedId, DeliveryId};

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
        let delivery = DeliveryId::from_allocated(NonZeroU64::MIN);
        let mut receiver = Receiver {
            address: "a+b=c@example.net".into(),
            return_path: ReturnPath {
                token: BounceToken::signed(1, delivery, |_| [0; BounceToken::MAC_BYTES]),
                domain: Arc::new(DomainName::parse("example.org").expect("a name")),
            },
            notify: Some(some),
        };
        assert_eq!(rcpt(&receiver, NONE), "RCPT TO:<a+b=c@example.net>\r\n");
        assert_eq!(
            rcpt(&receiver, ALL),
            "RCPT TO:<a+b=c@example.net> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a+2Bb+3Dc@example.net\r\n"
        );
        receiver.notify = Some(never);
        assert_eq!(
            rcpt(&receiver, ALL),
            "RCPT TO:<a+b=c@example.net> NOTIFY=NEVER ORCPT=rfc822;a+2Bb+3Dc@example.net\r\n"
        );
        receiver.notify = None;
        assert_eq!(rcpt(&receiver, ALL), "RCPT TO:<a+b=c@example.net>\r\n");
    }

    #[test]
    fn an_original_recipient_is_written_whole_or_not_at_all() {
        let long = "a".repeat(ORIGINAL_RECIPIENT_MAX_BYTES);
        for (address, written) in [
            ("a b@example.org", Some("rfc822;a+20b@example.org")),
            (
                "caf\u{e9}+x@example.org",
                Some("utf-8;caf\\x{E9}\\x{2B}x@example.org"),
            ),
            ("\u{e9}\0b", None),
            ("", None),
            (&long, None),
        ] {
            let found = original_recipient(address);
            assert_eq!(found.as_deref(), written, "{address:?}");
        }
    }
}

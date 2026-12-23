//! The headers of the message that are kept.

use mail_parser::{HeaderForm, HeaderName};
use tabellarius_types::limits::MIME_HEADER_VALUE_MAX_BYTES;

use crate::addresses::addresses;
use crate::identifiers::{identifier_of, identifiers};
use crate::kept::{self, Stops};
use crate::message::{AddressGroup, Date, Header, Limit, Message};
use crate::scan::Openings;
use crate::subject::base_subject;
use crate::words::readable_text;

impl Header {
    pub(crate) fn of(name: &HeaderName<'_>) -> Option<Self> {
        Some(match name {
            HeaderName::Date => Self::Date,
            HeaderName::From => Self::From,
            HeaderName::Sender => Self::Sender,
            HeaderName::ReplyTo => Self::ReplyTo,
            HeaderName::To => Self::To,
            HeaderName::Cc => Self::Cc,
            HeaderName::Bcc => Self::Bcc,
            HeaderName::MessageId => Self::MessageId,
            HeaderName::InReplyTo => Self::InReplyTo,
            HeaderName::References => Self::References,
            HeaderName::Subject => Self::Subject,
            _ => return None,
        })
    }
}

/// Reads the headers of `message` from the raw values of the fields of its
/// part at the top.
pub(crate) fn read(fields: Vec<(Header, &[u8])>, message: &mut Message, stops: &mut Stops) {
    let mut values: [Option<&[u8]>; Header::ALL.len()] = [None; _];
    for (header, value) in fields {
        // The last occurrence wins: see `Message`.
        if values[header as usize].replace(value).is_some() && !message.repeated.contains(&header) {
            message.repeated.push(header);
        }
    }
    message.repeated.sort_unstable();
    for (header, value) in Header::ALL.into_iter().zip(values) {
        if let Some(value) = value {
            read_value(header, value, message, stops);
        }
    }
}

fn read_value(header: Header, value: &[u8], message: &mut Message, stops: &mut Stops) {
    match header {
        Header::Date => message.date = date(value, stops),
        Header::From => message.from = list(value, stops),
        Header::Sender => message.sender = list(value, stops),
        Header::ReplyTo => message.reply_to = list(value, stops),
        Header::To => message.to = list(value, stops),
        Header::Cc => message.cc = list(value, stops),
        Header::Bcc => message.bcc = list(value, stops),
        Header::MessageId => message.message_id = identifier_of(value, stops),
        Header::InReplyTo => message.in_reply_to = identifiers(value, stops),
        Header::References => message.references = identifiers(value, stops),
        Header::Subject => {
            let (value, _) = within_limit(value, stops);
            let value = readable_text(value);
            let parsed = HeaderForm::Text.parse(&value);
            message.subject = kept::text(parsed.value().as_text().unwrap_or_default(), stops);
            message.base_subject = base_subject(&message.subject);
        }
    }
}

/// The start of `value` that is read, and whether something follows it.
fn within_limit<'x>(value: &'x [u8], stops: &mut Stops) -> (&'x [u8], bool) {
    match value.get(..MIME_HEADER_VALUE_MAX_BYTES) {
        Some(start) if start.len() < value.len() => {
            stops.add(Limit::HeaderValues);
            (start, true)
        }
        _ => (value, false),
    }
}

fn list(value: &[u8], stops: &mut Stops) -> Vec<AddressGroup> {
    let (value, cut) = within_limit(value, stops);
    addresses(value, cut, stops)
}

fn date(value: &[u8], stops: &mut Stops) -> Option<Date> {
    let (value, _) = within_limit(value, stops);
    let mut parsed = HeaderForm::Date.parse(value).value().as_datetime()?;
    // A leap second, which a timestamp has no place for.
    if parsed.second == 60 {
        parsed.second = 59;
    }
    // The parser checks the shape of a date, not its numbers: it gives the
    // zone what is left of a division.
    if !parsed.is_valid() || parsed.day > days_in(parsed.month, parsed.year) || !zone_exists(value)
    {
        return None;
    }
    let offset = i32::from(parsed.tz_hour) * 60 + i32::from(parsed.tz_minute);
    Some(Date {
        timestamp: parsed.to_timestamp(),
        offset_minutes: if parsed.tz_before_gmt {
            -offset
        } else {
            offset
        },
    })
}

fn days_in(month: u8, year: u16) -> u8 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Whether the numeric zone of a raw date, if it has one, is within a day:
/// two digits of hours and two of minutes after the last sign.
fn zone_exists(value: &[u8]) -> bool {
    let mut openings = Openings::default();
    let mut zone: Option<Vec<u8>> = None;
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        if byte == b'('
            && let Some(length) = openings.after_comment(&value[at..])
        {
            at += length;
            continue;
        }
        if matches!(byte, b'+' | b'-') {
            let digits = value[at + 1..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit());
            // The dashes of `1-Jan-1970` are signs of nothing.
            let digits: Vec<u8> = digits.take(5).copied().collect();
            zone = Some(digits).filter(|digits| digits.len() > 2).or(zone);
        }
        at += 1;
    }
    match zone.as_deref() {
        None | Some([_, _, _]) => true,
        Some([hours, more_hours, minutes, _]) => {
            (*hours, *more_hours) <= (b'2', b'3') && *minutes <= b'5'
        }
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::MIME_ADDRESSES_MAX;

    use super::*;
    use crate::message::Mailbox;

    fn read_message(value: &str) -> Message {
        crate::read(value.as_bytes())
    }

    fn mailbox_of(name: Option<&str>, address: &str) -> Mailbox {
        Mailbox {
            name: name.map(str::to_owned),
            address: Some(address.to_owned()),
        }
    }

    #[test]
    fn addresses_keep_their_groups() {
        let message = read_message(
            "To: a@example.com, \"B, C\" <b@example.com>, team: c@example.com, d@example.com;,\r\n \
             e@example.com\r\nCc: undisclosed-recipients:;\r\n\r\n",
        );
        let group = |name: Option<&str>, mailboxes: Vec<Mailbox>| AddressGroup {
            name: name.map(str::to_owned),
            mailboxes,
        };
        assert_eq!(
            message.to,
            [
                group(
                    None,
                    vec![
                        mailbox_of(None, "a@example.com"),
                        mailbox_of(Some("B, C"), "b@example.com"),
                    ]
                ),
                group(
                    Some("team"),
                    vec![
                        mailbox_of(None, "c@example.com"),
                        mailbox_of(None, "d@example.com"),
                    ]
                ),
                group(None, vec![mailbox_of(None, "e@example.com")]),
            ]
        );
        assert_eq!(message.cc, [group(Some("undisclosed-recipients"), vec![])]);
        assert!(message.is_whole());
    }

    fn kept_addresses(message: &Message) -> usize {
        message.to.iter().map(|group| group.mailboxes.len()).sum()
    }

    #[test]
    fn addresses_past_their_number_are_left_out() {
        let mail = |count: usize| {
            let list: Vec<String> = (0..count).map(|n| format!("u{n}@example.com")).collect();
            read_message(&format!("To: {}\n\n", list.join(",\n ")))
        };
        let full = mail(MIME_ADDRESSES_MAX);
        assert_eq!(kept_addresses(&full), MIME_ADDRESSES_MAX);
        assert!(full.is_whole());

        let over = mail(MIME_ADDRESSES_MAX + 1);
        assert_eq!(over.to, full.to);
        assert_eq!(over.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn the_members_of_groups_count_together() {
        let members = |count: usize| "a@example.com,".repeat(count);
        let one = read_message(&format!("To: g:{};\n\n", members(MIME_ADDRESSES_MAX + 1)));
        assert_eq!(kept_addresses(&one), MIME_ADDRESSES_MAX);
        assert_eq!(one.stopped_by, [Limit::HeaderValues]);

        let half = members(MIME_ADDRESSES_MAX / 2);
        let two = |more: &str| read_message(&format!("To: g:{half};h:{half}{more};\n\n"));
        assert!(two("").is_whole());
        let over = two("b@example.com");
        assert_eq!(over.to, two("").to);
        assert_eq!(over.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn a_list_that_is_cut_may_have_no_mailbox() {
        // Empty groups, then the start of something.
        let group = "g:;";
        let groups = MIME_HEADER_VALUE_MAX_BYTES - 2_000;
        let long = format!("{}{}", " ".repeat(groups), group.repeat(1_000));
        let message = read_message(&format!("To: {long}\n\n"));
        assert_eq!(kept_addresses(&message), 0);
        assert!(!message.to.is_empty());
        assert_eq!(message.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn groups_past_their_number_are_left_out() {
        let message = read_message(&format!("To: {}\n\n", "g:;".repeat(MIME_ADDRESSES_MAX + 1)));
        assert_eq!(message.to.len(), MIME_ADDRESSES_MAX);
        assert_eq!(message.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn an_address_cut_with_its_header_is_left_out() {
        // The second address starts within the bytes read and ends after.
        let name = "n".repeat(MIME_HEADER_VALUE_MAX_BYTES - 30);
        let message = read_message(&format!(
            "To: {name} <a@example.com>, somebody@example.com\n\n"
        ));
        assert_eq!(kept_addresses(&message), 1);
        assert_eq!(
            message.to[0].mailboxes[0].address.as_deref(),
            Some("a@example.com")
        );
        assert_eq!(message.stopped_by, [Limit::HeaderValues]);
    }

    #[test]
    fn a_date_gives_an_instant_and_an_offset() {
        let date = |value: &str| read_message(&format!("Date: {value}\r\n\r\n")).date;
        let expected = |timestamp, offset_minutes| {
            Some(Date {
                timestamp,
                offset_minutes,
            })
        };
        assert_eq!(date("Thu, 1 Jan 1970 00:00:00 +0000"), expected(0, 0));
        assert_eq!(
            date("Thu, 1 Jan 1970 01:30:00 +0130 (a comment)"),
            expected(0, 90)
        );
        assert_eq!(date("31 Dec 1969 19:00:00 -0500"), expected(0, -300));
        // Another day in the zone of the sender, a leap day, a leap second
        // and the zones of old.
        assert_eq!(
            date("Thu, 1 Jan 1970 00:00:00 +2359"),
            expected(-86_340, 1_439)
        );
        assert_eq!(date("29 Feb 2000 00:00:00 +0000"), expected(951_782_400, 0));
        assert_eq!(
            date("31 Dec 2016 23:59:60 +0000"),
            expected(1_483_228_799, 0)
        );
        assert_eq!(date("1 Jan 1970 00:00:00 EST"), expected(18_000, -300));
        for wrong in [
            "",
            "yesterday",
            "Thu, 32 Jan 1970 00:00:00 +0000",
            "31 Apr 2026 00:00:00 +0000",
            "29 Feb 1900 00:00:00 +0000",
            "29 Feb 2026 00:00:00 +0000",
            "1 Jan 1970 00:00:61 +0000",
            "1 Jan 1970 24:00:00 +0000",
            "1 Jan 1970 00:00:00 +2400",
            "1 Jan 1970 00:00:00 +0060",
            "1 Jan 1970 00:00:00 -9900",
            "1 Jan 1970 00:00:00 -9900 (+0100)",
        ] {
            assert_eq!(date(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn every_unique_header_is_known_by_its_name() {
        for (place, header) in Header::ALL.into_iter().enumerate() {
            assert_eq!(header as usize, place);
            assert_eq!(Header::of(&HeaderName::from(header.name())), Some(header));
        }
    }

    #[test]
    fn the_last_of_a_repeated_header_wins_and_is_named() {
        for header in Header::ALL {
            let value = |number: u32| match header {
                Header::Date => format!("Thu, {number} Jan 1970 00:00:00 +0000"),
                _ => format!("<v{number}@example.com>"),
            };
            let name = header.name();
            let last = read_message(&format!("{name}: {}\r\n\r\n", value(2)));
            assert!(last.repeated.is_empty());
            let both = read_message(&format!(
                "{name}: {}\r\n{}: {}\r\n\r\n",
                value(1),
                name.to_uppercase(),
                value(2)
            ));
            assert_eq!(both.repeated, [header]);
            let unmarked = Message {
                size: last.size,
                repeated: Vec::new(),
                parts: last.parts.clone(),
                ..both
            };
            assert_eq!(unmarked, last, "{name}");
        }
    }
}

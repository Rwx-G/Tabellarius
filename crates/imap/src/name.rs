//! The names of Mailboxes as clients write and read them: in modified UTF-7
//! (RFC 3501, section 5.1.3), or in UTF-8 once the client enabled it
//! (RFC 6855) or `IMAP4rev2` (RFC 9051, section 5.1).

use base64::Engine;
use base64::alphabet::IMAP_MUTF7;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use tabellarius_store::{MailboxName, MailboxRole};

/// What separates the levels of a name.
pub(crate) const DELIMITER: char = '/';

/// The name of the Inbox to clients: some know no other case of it.
const INBOX: &str = "INBOX";

/// Refuses bits that are left over, so that a text has one form alone.
const BASE64: GeneralPurpose = GeneralPurpose::new(&IMAP_MUTF7, NO_PAD);

/// How the names go between a session and its client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NameForm {
    /// Modified UTF-7, which every client knows.
    #[default]
    ModifiedUtf7,
    /// UTF-8, for a client that asked for it.
    Utf8,
}

impl NameForm {
    /// The text `bytes` are, or nothing when they are not in this form.
    pub fn read(self, bytes: &[u8]) -> Option<String> {
        match self {
            Self::ModifiedUtf7 => decode(bytes),
            Self::Utf8 => std::str::from_utf8(bytes).ok().map(str::to_owned),
        }
    }

    /// `text` in this form.
    pub fn write(self, text: &str) -> String {
        match self {
            Self::ModifiedUtf7 => encode(text),
            Self::Utf8 => text.to_owned(),
        }
    }
}

/// `name` as clients know it, in no form yet: the Inbox and what is below it
/// start with the name they have for it.
pub(crate) fn shown(name: &MailboxName) -> String {
    let name = name.as_str();
    match below_inbox(name) {
        Some(rest) => format!("{INBOX}{rest}"),
        None => name.to_owned(),
    }
}

/// What follows the first level of `name` when it is that of the Inbox, which
/// a client may write in any case.
pub(crate) fn below_inbox(name: &str) -> Option<&str> {
    let first = name.split(DELIMITER).next()?;
    let is_inbox = first.eq_ignore_ascii_case(MailboxRole::Inbox.mailbox_name());
    is_inbox.then(|| &name[first.len()..])
}

/// The names a client gives a use to, each with the attribute registered for it
/// (RFC 9979), without its backslash: a Mailbox has it by its name alone.
const USES_BY_NAME: [(&str, &str); 3] = [
    ("Scheduled", "Scheduled"),
    ("Snoozed", "Snoozed"),
    ("Memos", "Memos"),
];

/// The attribute the Mailbox `name` has by its name.
pub(crate) fn special_use_of_name(name: &MailboxName) -> Option<&'static str> {
    let mut uses = USES_BY_NAME.iter();
    let (_, attribute) = uses.find(|(known, _)| *known == name.as_str())?;
    Some(attribute)
}

/// The attribute that says what a Mailbox is for (RFC 6154), without its
/// backslash. The Inbox has none, for its name says it.
pub(crate) fn special_use(role: Option<MailboxRole>, name: &MailboxName) -> Option<&'static str> {
    match role {
        Some(MailboxRole::Inbox) => None,
        Some(MailboxRole::Junk) => Some("Junk"),
        Some(MailboxRole::Sent) => Some("Sent"),
        Some(MailboxRole::Drafts) => Some("Drafts"),
        Some(MailboxRole::Trash) => Some("Trash"),
        Some(MailboxRole::Archive) => Some("Archive"),
        None => special_use_of_name(name),
    }
}

/// Whether a character stands for itself.
fn is_direct(byte: u8) -> bool {
    matches!(byte, b' '..=b'~') && byte != b'&'
}

fn encode(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let is_shifted = |character: char| !matches!(character, ' '..='~');
        let end = rest.find(|character| is_shifted(character) != is_shifted(first));
        let (run, after) = rest.split_at(end.unwrap_or(rest.len()));
        rest = after;
        if is_shifted(first) {
            let units: Vec<u8> = run.encode_utf16().flat_map(u16::to_be_bytes).collect();
            written.push('&');
            BASE64.encode_string(units, &mut written);
            written.push('-');
        } else {
            written.push_str(&run.replace('&', "&-"));
        }
    }
    written
}

/// Only the one form a text has is taken: two names a client tells apart are
/// never one Mailbox.
fn decode(bytes: &[u8]) -> Option<String> {
    let mut text = String::with_capacity(bytes.len());
    let mut rest = bytes;
    let mut follows_shift = false;
    while let Some((&first, after)) = rest.split_first() {
        if first != b'&' {
            if !is_direct(first) {
                return None;
            }
            text.push(char::from(first));
            rest = after;
            follows_shift = false;
            continue;
        }
        let end = after.iter().position(|&byte| byte == b'-')?;
        let (shifted, after) = after.split_at(end);
        rest = &after[1..];
        if shifted.is_empty() {
            text.push('&');
            follows_shift = false;
            continue;
        }
        // Two in a row would be one.
        if follows_shift {
            return None;
        }
        follows_shift = true;
        let units = BASE64.decode(shifted).ok()?;
        let (units, odd) = units.as_chunks::<2>();
        if !odd.is_empty() {
            return None;
        }
        for character in char::decode_utf16(units.iter().map(|unit| u16::from_be_bytes(*unit))) {
            let character = character.ok()?;
            if matches!(character, ' '..='~') {
                return None;
            }
            text.push(character);
        }
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_one_form_in_modified_utf7() {
        for (text, written) in [
            ("", ""),
            ("Work", "Work"),
            ("a&b", "a&-b"),
            ("&&", "&-&-"),
            ("Entw\u{fc}rfe", "Entw&APw-rfe"),
            // The example of RFC 3501.
            (
                "~peter/mail/\u{53f0}\u{5317}/\u{65e5}\u{672c}\u{8a9e}",
                "~peter/mail/&U,BTFw-/&ZeVnLIqe-",
            ),
            ("\u{1f4e7}", "&2D3c5w-"),
            ("\u{e9}&\u{e9}", "&AOk-&-&AOk-"),
            ("a\tb", "a&AAk-b"),
        ] {
            assert_eq!(NameForm::ModifiedUtf7.write(text), written);
            let read = NameForm::ModifiedUtf7.read(written.as_bytes());
            assert_eq!(read.as_deref(), Some(text));
        }
    }

    #[test]
    fn another_form_of_a_name_is_refused() {
        for bytes in [
            &b"&"[..],
            b"a&b",
            b"&AOk",
            // Not in the alphabet, of an odd length, bits left over.
            b"&A/k-",
            b"&AO-",
            b"&AOl-",
            b"&AOk=-",
            // `a`, and half a character of two.
            b"&AGE-",
            b"&2D0-",
            // Two that should be one.
            b"&AOk-&AOk-",
            b"caf\xc3\xa9",
            b"a\tb",
            b"\x7f",
        ] {
            let read = NameForm::ModifiedUtf7.read(bytes);
            assert_eq!(read, None, "{}", bytes.escape_ascii());
        }
        assert_eq!(NameForm::Utf8.read(b"caf\xe9"), None);
        assert_eq!(NameForm::Utf8.read(b"&AOk-").as_deref(), Some("&AOk-"));
    }

    #[test]
    fn the_inbox_is_shown_as_every_client_knows_it() {
        for (name, expected) in [
            ("inbox", "INBOX"),
            ("Inbox/a", "INBOX/a"),
            ("Inboxes", "Inboxes"),
            ("a/Inbox", "a/Inbox"),
        ] {
            let name = MailboxName::parse(name).expect("a name");
            assert_eq!(shown(&name), expected);
            assert_eq!(MailboxName::parse(expected), Ok(name));
        }
    }
}

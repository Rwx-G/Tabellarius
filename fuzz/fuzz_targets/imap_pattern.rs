//! The names of Mailboxes and the patterns of `LIST` (`tabellarius-imap`): a
//! pattern, a line end and a name, as a client sends them. What reads in
//! modified UTF-7 is the only form of its text, and a pattern finds the names
//! a slow matcher, written from RFC 3501 alone, finds.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{is_like, split_imap_pattern};
use tabellarius_imap::wire::{Cost, NameForm, Pattern};
use tabellarius_store::MailboxName;
use tabellarius_types::limits::MAILBOX_NAME_MAX_BYTES;

fuzz_target!(|input: &[u8]| {
    let (pattern, name) = split_imap_pattern(input);
    for bytes in [pattern, name] {
        if let Some(text) = NameForm::ModifiedUtf7.read(bytes) {
            assert_eq!(NameForm::ModifiedUtf7.write(&text).as_bytes(), bytes);
        }
        if let Some(text) = NameForm::Utf8.read(bytes) {
            let written = NameForm::ModifiedUtf7.write(&text);
            assert!(written.bytes().all(|byte| matches!(byte, b' '..=b'~')));
            let read = NameForm::ModifiedUtf7.read(written.as_bytes());
            assert_eq!(read, Some(text));
        }
    }
    let (Some(pattern), Some(name)) = (NameForm::Utf8.read(pattern), NameForm::Utf8.read(name))
    else {
        return;
    };
    // The slow one takes its time.
    if pattern.len() > MAILBOX_NAME_MAX_BYTES {
        return;
    }
    let Ok(name) = MailboxName::parse(&name) else {
        return;
    };
    let matched = Pattern::new(&pattern).matches(name.as_str(), &mut Cost::default());
    assert_eq!(matched, Some(is_like(&pattern, name.as_str())));
});

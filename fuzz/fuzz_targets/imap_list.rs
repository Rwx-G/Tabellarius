//! The options of `LIST` and of `CREATE` (`tabellarius-imap`), which no codec
//! reads: any bytes after the name of the command. One that reads is written
//! back in one form, which reads to the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{read_imap, write_imap_create, write_imap_list};
use tabellarius_imap::wire::{MailCommand, STATUS_ITEMS, UsedFor};
use tabellarius_types::limits::IMAP_LIST_PATTERNS_MAX;

fuzz_target!(|arguments: &[u8]| {
    if let Some(command) = read_imap(b"LIST", arguments) {
        let MailCommand::List(list) = &command else {
            panic!("{command:?}");
        };
        assert!(list.status.len() <= STATUS_ITEMS.len());
        assert!(!list.with_parents || list.only_subscribed);
        if let Some(patterns) = &list.patterns {
            assert!((1..=IMAP_LIST_PATTERNS_MAX).contains(&patterns.len()));
            assert_eq!(read_imap(b"LIST", &write_imap_list(list)), Some(command));
        }
    }
    if let Some(command) = read_imap(b"CREATE", arguments) {
        let MailCommand::Create { name, used_for } = &command else {
            panic!("{command:?}");
        };
        if *used_for != UsedFor::Several {
            let written = write_imap_create(name, used_for);
            assert_eq!(read_imap(b"CREATE", &written), Some(command));
        }
    }
});

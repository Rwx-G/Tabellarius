//! The commands of an IMAP session (`tabellarius-imap`): where each ends, and
//! what the ones the server knows ask for. The stream is read whole and cut
//! into reads, and every valid command is the one the codec finds, whose
//! grammar is the reference, credentials included.

#![no_main]

use std::num::NonZeroU32;

use imap_codec::CommandCodec;
use imap_codec::decode::Decoder;
use imap_types::IntoStatic;
use imap_types::auth::AuthMechanism;
use imap_types::command::CommandBody;
use imap_types::core::{AString, Vec1};
use imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItemName, Part, Section as CodecSection,
};
use imap_types::flag::{StoreResponse, StoreType};
use imap_types::mailbox::{ListMailbox, Mailbox};
use imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{StreamInput, imap_commands};
use tabellarius_imap::Stage;
use tabellarius_imap::wire::{
    Asked, Authenticate, BodyForm, BodyItem, Command, Fetch, FetchItem, Flags, List, MailCommand,
    NumberSet, Section, SectionText, SignInAttempt, StoreFlags, Transfer, UsedFor,
};
use tabellarius_store::FlagAction;
use tabellarius_types::limits::{
    IMAP_ENABLE_NAMES_MAX, IMAP_FETCH_FIELDS_MAX, IMAP_FETCH_ITEMS_MAX, IMAP_ID_FIELDS_MAX,
    IMAP_TAG_MAX_BYTES, MIME_DEPTH_MAX,
};

/// What the user name and the password a sign-in holds are.
fn credential(attempt: &SignInAttempt) -> Option<(&[u8], &[u8])> {
    match attempt {
        SignInAttempt::With(credential) => Some((
            credential.username.as_bytes(),
            credential.password.as_bytes(),
        )),
        SignInAttempt::Hopeless => None,
    }
}

/// The same, for whoever may be anybody: nothing for what is no text.
fn text<'a>(username: &'a [u8], password: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let is_text = |bytes| std::str::from_utf8(bytes).is_ok();
    (is_text(username) && is_text(password)).then_some((username, password))
}

/// How many fields an `ID` has.
fn fields<T>(parameters: &Option<Vec<T>>) -> usize {
    parameters.as_ref().map_or(0, Vec::len)
}

/// A name as the codec keeps it: the one of the Inbox in one case.
fn name(mailbox: &Mailbox<'_>) -> Vec<u8> {
    match mailbox {
        Mailbox::Inbox => b"INBOX".to_vec(),
        Mailbox::Other(other) => other.as_ref().to_vec(),
    }
}

fn pattern(pattern: &ListMailbox<'_>) -> Vec<u8> {
    match pattern {
        ListMailbox::Token(token) => token.as_ref().to_vec(),
        ListMailbox::String(string) => string.as_ref().to_vec(),
    }
}

/// What a command on Mailboxes asks for, from what the codec makes of it.
fn mail_command(body: CommandBody<'_>) -> MailCommand {
    match body {
        CommandBody::Check => MailCommand::Check,
        CommandBody::Close => MailCommand::Close { expunges: true },
        CommandBody::Unselect => MailCommand::Close { expunges: false },
        CommandBody::Select { mailbox, .. } => MailCommand::Select {
            name: name(&mailbox),
            read_only: false,
        },
        CommandBody::Examine { mailbox, .. } => MailCommand::Select {
            name: name(&mailbox),
            read_only: true,
        },
        CommandBody::Create { mailbox } => MailCommand::Create {
            name: name(&mailbox),
            used_for: UsedFor::Anything,
        },
        CommandBody::Delete { mailbox } => MailCommand::Delete {
            name: name(&mailbox),
        },
        CommandBody::Rename { from, to } => MailCommand::Rename {
            from: name(&from),
            to: name(&to),
        },
        CommandBody::Subscribe { mailbox } => MailCommand::Subscribe {
            name: name(&mailbox),
            subscribed: true,
        },
        CommandBody::Unsubscribe { mailbox } => MailCommand::Subscribe {
            name: name(&mailbox),
            subscribed: false,
        },
        CommandBody::Status {
            mailbox,
            item_names,
        } => {
            let mut items = Vec::new();
            for item in item_names.iter() {
                if !items.contains(item) {
                    items.push(item.clone());
                }
            }
            MailCommand::Status {
                name: name(&mailbox),
                items,
            }
        }
        CommandBody::List {
            reference,
            mailbox_wildcard,
        } => MailCommand::List(List {
            only_subscribed: false,
            only_special_use: false,
            with_parents: false,
            reference: name(&reference),
            patterns: Some(vec![pattern(&mailbox_wildcard)]),
            tells_subscribed: false,
            status: Vec::new(),
        }),
        CommandBody::Lsub {
            reference,
            mailbox_wildcard,
        } => MailCommand::Lsub {
            reference: name(&reference),
            pattern: pattern(&mailbox_wildcard),
        },
        CommandBody::Fetch {
            sequence_set,
            macro_or_item_names,
            uid,
        } => fetch(&sequence_set, &macro_or_item_names, uid)
            .map_or(MailCommand::TooMuch, MailCommand::Fetch),
        CommandBody::Store {
            sequence_set,
            kind,
            response,
            flags,
            uid,
        } => {
            let names: Vec<_> = flags.iter().map(ToString::to_string).collect();
            let flags = Flags::of(names.iter().map(String::as_str));
            match (numbers(&sequence_set), flags) {
                (Some(set), Ok(flags)) => MailCommand::Store(StoreFlags {
                    set,
                    by_uid: uid,
                    action: match kind {
                        StoreType::Replace => FlagAction::Replace,
                        StoreType::Add => FlagAction::Add,
                        StoreType::Remove => FlagAction::Remove,
                    },
                    silent: response == StoreResponse::Silent,
                    flags,
                }),
                _ => MailCommand::TooMuch,
            }
        }
        CommandBody::Copy {
            sequence_set,
            mailbox,
            uid,
        } => transfer(&sequence_set, &mailbox, uid, false),
        CommandBody::Move {
            sequence_set,
            mailbox,
            uid,
        } => transfer(&sequence_set, &mailbox, uid, true),
        CommandBody::Expunge => MailCommand::Expunge { only: None },
        CommandBody::ExpungeUid { sequence_set } => match numbers(&sequence_set) {
            Some(only) => MailCommand::Expunge { only: Some(only) },
            None => MailCommand::TooMuch,
        },
        CommandBody::GetQuota { root } => MailCommand::Quota {
            root: root.as_ref().to_vec(),
        },
        CommandBody::GetQuotaRoot { mailbox } => MailCommand::QuotaRoot {
            name: name(&mailbox),
        },
        CommandBody::SetQuota { .. } => MailCommand::SetQuota,
        other => panic!("{other:?}"),
    }
}

fn transfer(set: &SequenceSet, to: &Mailbox<'_>, by_uid: bool, moves: bool) -> MailCommand {
    match numbers(set) {
        Some(set) => MailCommand::Transfer(Transfer {
            set,
            by_uid,
            moves,
            name: name(to),
        }),
        None => MailCommand::TooMuch,
    }
}

/// The messages, or nothing when there are too many ranges.
fn numbers(set: &SequenceSet) -> Option<NumberSet> {
    let end = |end: &SeqOrUid| match end {
        SeqOrUid::Value(number) => Some(number.get()),
        SeqOrUid::Asterisk => None,
    };
    let ranges = set.0.as_ref().iter().map(|range| match range {
        Sequence::Single(one) => (end(one), end(one)),
        Sequence::Range(first, last) => (end(first), end(last)),
    });
    NumberSet::of(ranges).ok()
}

/// What a `FETCH` asks for, or nothing when that is more than is taken.
fn fetch(
    set: &SequenceSet,
    asked: &MacroOrMessageDataItemNames<'_>,
    by_uid: bool,
) -> Option<Fetch> {
    let names = match asked {
        MacroOrMessageDataItemNames::Macro(of) => of.expand(),
        MacroOrMessageDataItemNames::MessageDataItemNames(names) => names.clone(),
    };
    let mut items: Vec<_> = by_uid.then_some(FetchItem::Uid).into_iter().collect();
    let mut fields = 0;
    for name in &names {
        let item = item(name);
        if let FetchItem::Body(BodyItem { section, .. }) = &item {
            if section.path.len() > MIME_DEPTH_MAX {
                return None;
            }
            if let SectionText::Fields { names, .. } = &section.text {
                fields += names.len();
            }
        }
        if !items.contains(&item) {
            items.push(item);
        }
    }
    let is_taken = items.len() <= IMAP_FETCH_ITEMS_MAX && fields <= IMAP_FETCH_FIELDS_MAX;
    let set = numbers(set).filter(|_| is_taken)?;
    Some(Fetch { set, by_uid, items })
}

fn item(name: &MessageDataItemName<'_>) -> FetchItem {
    let body = |form, section, partial: &Option<(u32, NonZeroU32)>, peek| {
        FetchItem::Body(BodyItem {
            form,
            section,
            partial: partial.map(|(origin, count)| (origin, count.get())),
            peek,
        })
    };
    let of_message = |text| Section {
        path: Vec::new(),
        text,
    };
    match name {
        MessageDataItemName::Body => FetchItem::Structure { extended: false },
        MessageDataItemName::BodyStructure => FetchItem::Structure { extended: true },
        MessageDataItemName::Envelope => FetchItem::Envelope,
        MessageDataItemName::Flags => FetchItem::Flags,
        MessageDataItemName::InternalDate => FetchItem::InternalDate,
        MessageDataItemName::Rfc822Size => FetchItem::Size,
        MessageDataItemName::Uid => FetchItem::Uid,
        MessageDataItemName::Rfc822 => body(
            BodyForm::Rfc822,
            of_message(SectionText::Whole),
            &None,
            false,
        ),
        MessageDataItemName::Rfc822Header => {
            let header = of_message(SectionText::Header);
            body(BodyForm::Rfc822Header, header, &None, true)
        }
        MessageDataItemName::Rfc822Text => body(
            BodyForm::Rfc822Text,
            of_message(SectionText::Text),
            &None,
            false,
        ),
        MessageDataItemName::BodyExt {
            section,
            partial,
            peek,
        } => body(BodyForm::Body, place(section.as_ref()), partial, *peek),
        MessageDataItemName::Binary {
            section,
            partial,
            peek,
        } => body(BodyForm::Binary, part(section), partial, *peek),
        MessageDataItemName::BinarySize { section } => {
            body(BodyForm::BinarySize, part(section), &None, true)
        }
    }
}

/// All of a part.
fn part(path: &[NonZeroU32]) -> Section {
    Section {
        path: path.iter().map(|number| number.get()).collect(),
        text: SectionText::Whole,
    }
}

fn place(section: Option<&CodecSection<'_>>) -> Section {
    let of = |of: Option<&Part>, text| Section {
        text,
        ..part(of.map_or(&[], |part| part.0.as_ref()))
    };
    let fields = |names: &Vec1<AString<'_>>, others| SectionText::Fields {
        names: names
            .as_ref()
            .iter()
            .map(|name| name.as_ref().to_vec())
            .collect(),
        others,
    };
    match section {
        None => of(None, SectionText::Whole),
        Some(CodecSection::Part(part)) => of(Some(part), SectionText::Whole),
        Some(CodecSection::Header(part)) => of(part.as_ref(), SectionText::Header),
        Some(CodecSection::HeaderFields(part, names)) => of(part.as_ref(), fields(names, false)),
        Some(CodecSection::HeaderFieldsNot(part, names)) => of(part.as_ref(), fields(names, true)),
        Some(CodecSection::Text(part)) => of(part.as_ref(), SectionText::Text),
        Some(CodecSection::Mime(part)) => of(Some(part), SectionText::Mime),
    }
}

/// `command` with the name of the Inbox in the case the codec gives it.
fn in_one_case(mut command: MailCommand) -> MailCommand {
    let names = match &mut command {
        MailCommand::Select { name, .. }
        | MailCommand::Create { name, .. }
        | MailCommand::Delete { name }
        | MailCommand::Subscribe { name, .. }
        | MailCommand::Status { name, .. }
        | MailCommand::List(List {
            reference: name, ..
        })
        | MailCommand::Lsub {
            reference: name, ..
        } => vec![name],
        MailCommand::Rename { from, to } => vec![from, to],
        MailCommand::QuotaRoot { name } | MailCommand::Transfer(Transfer { name, .. }) => {
            vec![name]
        }
        MailCommand::Check
        | MailCommand::Close { .. }
        | MailCommand::Fetch(_)
        | MailCommand::Store(_)
        | MailCommand::Expunge { .. }
        | MailCommand::TooMuch
        | MailCommand::Quota { .. }
        | MailCommand::SetQuota => vec![],
    };
    for name in names {
        if name.eq_ignore_ascii_case(b"INBOX") {
            name.make_ascii_uppercase();
        }
    }
    command
}

fn assert_asks_for(asked: &Asked, body: CommandBody<'_>) {
    match (body, asked) {
        (CommandBody::Login { username, password }, Asked::Login(Some(attempt))) => {
            let expected = text(username.as_ref(), password.declassify().as_ref());
            assert_eq!(credential(attempt), expected);
        }
        (
            CommandBody::Authenticate {
                mechanism: AuthMechanism::Plain,
                initial_response,
            },
            Asked::Authenticate(asked),
        ) => match initial_response {
            None => assert_eq!(asked, &Some(Authenticate::Plain(None))),
            Some(response) => {
                let parts = response.declassify().split(|&byte| byte == 0);
                match (&parts.collect::<Vec<_>>()[..], asked) {
                    (&[acts_for, username, password], Some(Authenticate::Plain(Some(attempt)))) => {
                        let acts_for_itself = acts_for.is_empty() || acts_for == username;
                        let expected = text(username, password).filter(|_| acts_for_itself);
                        assert_eq!(credential(attempt), expected);
                    }
                    ([_, _, _], asked) => panic!("{asked:?}"),
                    (_, asked) => assert_eq!(asked, &None),
                }
            }
        },
        (CommandBody::Authenticate { .. }, asked) => {
            assert_eq!(asked, &Asked::Authenticate(Some(Authenticate::Other)));
        }
        (CommandBody::Id { parameters }, asked) if fields(&parameters) > IMAP_ID_FIELDS_MAX => {
            assert_eq!(asked, &Asked::TooMany);
        }
        (CommandBody::Enable { capabilities }, asked)
            if capabilities.as_ref().len() > IMAP_ENABLE_NAMES_MAX =>
        {
            assert_eq!(asked, &Asked::TooMany);
        }
        // One item at least, says the grammar (RFC 3501, section 9).
        (CommandBody::Status { item_names, .. }, asked) if item_names.is_empty() => {
            assert_eq!(asked, &Asked::Mail(None));
        }
        (
            CommandBody::Fetch {
                macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(names),
                ..
            },
            asked,
        ) if names.is_empty() => assert_eq!(asked, &Asked::Mail(None)),
        // `UID` before a command that is not served, and a message that is not
        // taken apart from its command.
        (CommandBody::Search { uid: true, .. } | CommandBody::Append { .. }, asked) => {
            assert_eq!(asked, &Asked::Mail(None));
        }
        (body, Asked::Mail(asked)) => {
            let asked = asked.as_deref().unwrap_or_else(|| panic!("{body:?}"));
            assert_eq!(in_one_case(asked.clone()), mail_command(body));
        }
        (body, Asked::Other(asked)) => {
            assert_eq!(asked.as_deref(), Some(&body.into_static()));
        }
        (body, asked) => {
            assert_eq!(asked, &Asked::Unknown, "{body:?}");
            let is_known = matches!(
                body,
                CommandBody::Login { .. }
                    | CommandBody::Capability
                    | CommandBody::Noop
                    | CommandBody::Logout
                    | CommandBody::StartTLS
                    | CommandBody::Id { .. }
                    | CommandBody::Enable { .. }
                    | CommandBody::Namespace
                    | CommandBody::Select { .. }
                    | CommandBody::Examine { .. }
                    | CommandBody::Close
                    | CommandBody::Unselect
                    | CommandBody::Check
                    | CommandBody::Create { .. }
                    | CommandBody::Delete { .. }
                    | CommandBody::Rename { .. }
                    | CommandBody::Subscribe { .. }
                    | CommandBody::Unsubscribe { .. }
                    | CommandBody::Status { .. }
                    | CommandBody::List { .. }
                    | CommandBody::Lsub { .. }
                    | CommandBody::Fetch { .. }
                    | CommandBody::Store { .. }
                    | CommandBody::Copy { .. }
                    | CommandBody::Move { .. }
                    | CommandBody::Expunge
                    | CommandBody::ExpungeUid { .. }
                    | CommandBody::GetQuota { .. }
                    | CommandBody::GetQuotaRoot { .. }
                    | CommandBody::SetQuota { .. }
            );
            assert!(!is_known, "{body:?}");
        }
    }
}

fuzz_target!(|input: StreamInput<'_>| {
    let (commands, end) = imap_commands(&[input.stream]);
    assert_eq!(imap_commands(&input.reads()), (commands.clone(), end));

    let mut rest = input.stream;
    for command in &commands {
        assert!(command.ends_with(b"\r\n"));
        // Where the credentials are read.
        let asked = Command::read(command, Stage::Encrypted);
        // What is no command for the codec may be one here, which is refused.
        let Ok((after, expected)) = CommandCodec::new().decode(rest) else {
            return;
        };
        assert_eq!(command[..], rest[..rest.len() - after.len()]);
        rest = after;
        if expected.tag.as_ref().len() > IMAP_TAG_MAX_BYTES {
            assert_eq!(asked, None);
            continue;
        }
        let asked = asked.expect("it has a tag");
        assert_eq!(asked.tag, expected.tag.as_ref());
        assert_asks_for(&asked.asked, expected.body);
    }
});

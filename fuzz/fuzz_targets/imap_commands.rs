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
use imap_types::command::{CommandBody, FetchModifier, SelectParameter, StoreModifier};
use imap_types::core::{AString, Charset, Vec1};
use imap_types::datetime::NaiveDate;
use imap_types::extensions::sort::{SortCriterion, SortKey as CodecSortKey};
use imap_types::extensions::thread::ThreadingAlgorithm;
use imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItemName, Part, Section as CodecSection,
};
use imap_types::flag::{StoreResponse, StoreType};
use imap_types::mailbox::{ListMailbox, Mailbox};
use imap_types::search::SearchKey as CodecKey;
use imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{StreamInput, imap_commands};
use tabellarius_imap::Stage;
use tabellarius_imap::wire::{
    Arrange, Asked, Authenticate, BodyForm, BodyItem, Command, Fetch, FetchItem, Flags, List,
    MailCommand, NumberSet, Order, Parameters, Refused, Resync, Sample, Search, SearchKey, Section,
    SectionText, SignInAttempt, StoreFlags, Transfer, UsedFor,
};
use tabellarius_query::{AddressField, Day, Days, Flag, Query};
use tabellarius_search::{SortBy, SortKey};
use tabellarius_store::FlagAction;
use tabellarius_types::limits::{
    IMAP_ENABLE_NAMES_MAX, IMAP_FETCH_FIELDS_MAX, IMAP_FETCH_ITEMS_MAX, IMAP_ID_FIELDS_MAX,
    IMAP_TAG_MAX_BYTES, MIME_DEPTH_MAX, QUERY_KEYS_MAX,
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

/// What the parameters of a `SELECT` say, or nothing for those that are
/// refused though the codec takes them: one that is there twice, and a `*`.
fn parameters(asked: &[SelectParameter]) -> Option<Parameters> {
    let mut found = Parameters::default();
    for parameter in asked {
        match parameter {
            SelectParameter::CondStore if !found.condstore => found.condstore = true,
            SelectParameter::QResync {
                uid_validity,
                mod_sequence_value,
                known_uids,
                seq_match_data,
            } if found.qresync.is_none() => {
                let without_star = |set: &SequenceSet| {
                    ends(set).all(|(first, last)| first.is_some() && last.is_some())
                };
                let sets = known_uids.iter().chain(
                    seq_match_data
                        .iter()
                        .flat_map(|(numbers, uids)| [numbers, uids]),
                );
                if !sets.into_iter().all(without_star) {
                    return None;
                }
                let sample = seq_match_data.as_ref();
                found.qresync = Some(Resync {
                    uid_validity: uid_validity.get(),
                    modseq: mod_sequence_value.get(),
                    known: known_uids.as_ref().and_then(numbers),
                    sample: sample.map_or_else(Sample::default, |(numbers, uids)| Sample {
                        numbers: ascending(numbers),
                        uids: ascending(uids),
                    }),
                });
            }
            _ => return None,
        }
    }
    Some(found)
}

/// The ranges of `set` up to the first that does not go up.
fn ascending(set: &SequenceSet) -> Vec<(u32, u32)> {
    let mut before = 0;
    ends(set)
        .map_while(|(first, last)| {
            let (first, last) = (first?, last?);
            let goes_up = before < first && first <= last;
            before = last;
            goes_up.then_some((first, last))
        })
        .collect()
}

/// Whether the command is refused for modifiers the codec takes: those that
/// are there twice, that say nothing alone, or that go with UIDs only.
fn has_wrong_modifiers(body: &CommandBody<'_>) -> bool {
    match body {
        CommandBody::Select { parameters: of, .. }
        | CommandBody::Examine { parameters: of, .. } => parameters(of).is_none(),
        CommandBody::Fetch { modifiers, uid, .. } => {
            let vanished = modifiers
                .iter()
                .filter(|modifier| **modifier == FetchModifier::Vanished)
                .count();
            let conditions = modifiers.len() - vanished;
            !matches!((conditions, vanished, uid), (0 | 1, 0, _) | (1, 1, true))
        }
        CommandBody::Store { modifiers, .. } => modifiers.len() > 1,
        _ => false,
    }
}

/// What a command on Mailboxes asks for, from what the codec makes of it.
fn mail_command(body: CommandBody<'_>) -> MailCommand {
    let select =
        |mailbox: &Mailbox<'_>, read_only, asked: &[SelectParameter]| MailCommand::Select {
            name: name(mailbox),
            read_only,
            parameters: parameters(asked).expect("they were looked at"),
        };
    match body {
        CommandBody::Check => MailCommand::Check,
        CommandBody::Close => MailCommand::Close { expunges: true },
        CommandBody::Unselect => MailCommand::Close { expunges: false },
        CommandBody::Select {
            mailbox,
            parameters,
        } => select(&mailbox, false, &parameters),
        CommandBody::Examine {
            mailbox,
            parameters,
        } => select(&mailbox, true, &parameters),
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
            modifiers,
        } => fetch(&sequence_set, &macro_or_item_names, uid, &modifiers)
            .map_or(MailCommand::TooMuch, MailCommand::Fetch),
        CommandBody::Store {
            sequence_set,
            kind,
            response,
            flags,
            uid,
            modifiers,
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
                    unchanged_since: modifiers
                        .first()
                        .map(|StoreModifier::UnchangedSince(modseq)| *modseq),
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

/// Why the conditions of a search are read no further.
enum Stop {
    /// A text is not in UTF-8.
    NoText,
    TooMuch,
}

/// What a `SEARCH` asks for, or nothing when one of its texts is none.
fn search(charset: Option<&str>, keys: &[CodecKey<'_>], by_uid: bool) -> Option<Search> {
    let is_known = charset.is_none_or(|charset| {
        ["UTF-8", "US-ASCII"]
            .iter()
            .any(|known| charset.eq_ignore_ascii_case(known))
    });
    let mut counted = Counted::default();
    let key = if is_known {
        match search_keys(keys, &mut counted) {
            Ok(key) => Ok(key),
            Err(Stop::TooMuch) => Err(Refused::TooMuch),
            Err(Stop::NoText) => return None,
        }
    } else {
        Err(Refused::UnknownCharset)
    };
    Some(Search {
        by_uid,
        returns: None,
        names_charset: charset.is_some(),
        tells_modseq: counted.has_modseq,
        text_bytes: if key.is_ok() { counted.text_bytes } else { 0 },
        key,
    })
}

/// The search of a `SORT` or a `THREAD`, whose charset is always there.
fn arrange(
    order: Option<Order>,
    charset: &Charset<'_>,
    keys: &[CodecKey<'_>],
    by_uid: bool,
) -> Option<Box<MailCommand>> {
    let search = search(Some(charset_name(charset)), keys, by_uid)?;
    let order = order?;
    Some(Box::new(MailCommand::Arrange(Arrange { order, search })))
}

/// The keys to sort by, each where it is first, or nothing when one is of an
/// extension that is not offered.
fn sorted_by(criteria: &[SortCriterion]) -> Option<Order> {
    let mut by: Vec<SortBy> = Vec::new();
    for criterion in criteria {
        let key = match criterion.key {
            CodecSortKey::Arrival => SortKey::Arrival,
            CodecSortKey::Cc => SortKey::Cc,
            CodecSortKey::Date => SortKey::Date,
            CodecSortKey::From => SortKey::From,
            CodecSortKey::Size => SortKey::Size,
            CodecSortKey::Subject => SortKey::Subject,
            CodecSortKey::To => SortKey::To,
            CodecSortKey::DisplayFrom | CodecSortKey::DisplayTo => return None,
        };
        if !by.iter().any(|by| by.key == key) {
            by.push(SortBy {
                key,
                is_reversed: criterion.reverse,
            });
        }
    }
    Some(Order::By(by))
}

fn charset_name<'a>(charset: &'a Charset<'_>) -> &'a str {
    match charset {
        Charset::Atom(name) => name.as_ref(),
        Charset::Quoted(name) => name.as_ref(),
    }
}

/// The conditions read that hold no other, and the length of their texts.
#[derive(Default)]
struct Counted {
    keys: usize,
    text_bytes: usize,
    has_modseq: bool,
}

/// All of `keys`, after those that were `counted`.
fn search_keys(keys: &[CodecKey<'_>], counted: &mut Counted) -> Result<SearchKey, Stop> {
    let keys = keys.iter().map(|key| search_key(key, counted));
    Ok(SearchKey::all(keys.collect::<Result<_, _>>()?))
}

fn search_key(key: &CodecKey<'_>, counted: &mut Counted) -> Result<SearchKey, Stop> {
    match key {
        CodecKey::And(keys) => return search_keys(keys.as_ref(), counted),
        CodecKey::Not(key) => return Ok(search_key(key, counted)?.denied()),
        CodecKey::Or(one, other) => {
            let one = search_key(one, counted)?;
            return Ok(SearchKey::Either(Box::new([
                one,
                search_key(other, counted)?,
            ])));
        }
        _ => {}
    }
    counted.keys += 1;
    if counted.keys > QUERY_KEYS_MAX {
        return Err(Stop::TooMuch);
    }
    let mut is_text = |text: &AString<'_>| {
        let text = std::str::from_utf8(text.as_ref()).map_err(|_| Stop::NoText)?;
        counted.text_bytes += text.len();
        Ok(text.to_owned())
    };
    let set = |set, by_uid| {
        let set = numbers(set).ok_or(Stop::TooMuch)?;
        Ok(SearchKey::Numbers { set, by_uid })
    };
    let flag = |flag| SearchKey::Is(Query::flag(flag));
    let mut of = |field, text| Ok(Query::address(field, &is_text(text)?));
    Ok(SearchKey::Is(match key {
        CodecKey::SequenceSet(numbers) => return set(numbers, false),
        CodecKey::Uid(numbers) => return set(numbers, true),
        CodecKey::Answered => return Ok(flag(Flag::Answered)),
        CodecKey::Deleted => return Ok(flag(Flag::Deleted)),
        CodecKey::Draft => return Ok(flag(Flag::Draft)),
        CodecKey::Flagged => return Ok(flag(Flag::Flagged)),
        CodecKey::Seen => return Ok(flag(Flag::Seen)),
        CodecKey::Unanswered => return Ok(flag(Flag::Answered).denied()),
        CodecKey::Undeleted => return Ok(flag(Flag::Deleted).denied()),
        CodecKey::Undraft => return Ok(flag(Flag::Draft).denied()),
        CodecKey::Unflagged => return Ok(flag(Flag::Flagged).denied()),
        CodecKey::Unseen => return Ok(flag(Flag::Seen).denied()),
        CodecKey::Keyword(name) => return Ok(SearchKey::keyword(name.as_ref())),
        CodecKey::Unkeyword(name) => return Ok(SearchKey::keyword(name.as_ref()).denied()),
        CodecKey::Header(name, text) => {
            return Ok(SearchKey::header(name.as_ref(), &is_text(text)?));
        }
        CodecKey::All | CodecKey::Old => Query::all(),
        CodecKey::New | CodecKey::Recent => Query::nothing(),
        CodecKey::Bcc(text) => of(AddressField::Bcc, text)?,
        CodecKey::Cc(text) => of(AddressField::Cc, text)?,
        CodecKey::From(text) => of(AddressField::From, text)?,
        CodecKey::To(text) => of(AddressField::To, text)?,
        CodecKey::Subject(text) => Query::subject(&is_text(text)?),
        CodecKey::Body(text) => Query::body(&is_text(text)?),
        CodecKey::Text(text) => Query::anywhere(&is_text(text)?),
        CodecKey::Before(date) => Query::received(Days::Before(day(date))),
        CodecKey::On(date) => Query::received(Days::On(day(date))),
        CodecKey::Since(date) => Query::received(Days::Since(day(date))),
        CodecKey::SentBefore(date) => Query::sent(Days::Before(day(date))),
        CodecKey::SentOn(date) => Query::sent(Days::On(day(date))),
        CodecKey::SentSince(date) => Query::sent(Days::Since(day(date))),
        CodecKey::Larger(size) => Query::larger(u64::from(*size)),
        CodecKey::ModSequence { modseq, .. } => {
            counted.has_modseq = true;
            Query::changed_since(*modseq)
        }
        CodecKey::Smaller(size) => Query::smaller(u64::from(*size)),
        other => panic!("{other:?}"),
    }))
}

/// The day of a date the codec found to be one, which it writes `2026-12-06`.
fn day(date: &NaiveDate) -> Day {
    let written = format!("{:?}", date.as_ref());
    let mut parts = written
        .split('-')
        .map(|part| part.parse::<u16>().expect("a number"));
    let mut next = || parts.next().expect("three parts");
    let (year, month, day) = (next(), next(), next());
    Day::from_date(year, month as u8, day as u8).expect("a day")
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

/// Both ends of each range, nothing for a `*`.
fn ends(set: &SequenceSet) -> impl Iterator<Item = (Option<u32>, Option<u32>)> {
    let end = |end: &SeqOrUid| match end {
        SeqOrUid::Value(number) => Some(number.get()),
        SeqOrUid::Asterisk => None,
    };
    set.0.as_ref().iter().map(move |range| match range {
        Sequence::Single(one) => (end(one), end(one)),
        Sequence::Range(first, last) => (end(first), end(last)),
    })
}

/// The messages, or nothing when there are too many ranges.
fn numbers(set: &SequenceSet) -> Option<NumberSet> {
    NumberSet::of(ends(set)).ok()
}

/// What a `FETCH` asks for, or nothing when that is more than is taken.
fn fetch(
    set: &SequenceSet,
    asked: &MacroOrMessageDataItemNames<'_>,
    by_uid: bool,
    modifiers: &[FetchModifier],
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
    let changed_since = modifiers.iter().find_map(|modifier| match modifier {
        FetchModifier::ChangedSince(modseq) => Some(modseq.get()),
        FetchModifier::Vanished => None,
    });
    if changed_since.is_some() && !items.contains(&FetchItem::ModSeq) {
        items.push(FetchItem::ModSeq);
    }
    Some(Fetch {
        set,
        by_uid,
        items,
        changed_since,
        tells_vanished: modifiers.contains(&FetchModifier::Vanished),
    })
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
        MessageDataItemName::ModSeq => FetchItem::ModSeq,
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
        | MailCommand::Search(_)
        | MailCommand::Arrange(_)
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
        (body, asked) if has_wrong_modifiers(&body) => assert_eq!(asked, &Asked::Mail(None)),
        // A message is not taken apart from its command.
        (CommandBody::Append { .. }, asked) => {
            assert_eq!(asked, &Asked::Mail(None));
        }
        (
            CommandBody::Search {
                charset,
                criteria,
                uid,
            },
            asked,
        ) => {
            let charset = charset.as_ref().map(charset_name);
            let expected = search(charset, criteria.as_ref(), uid);
            let expected = expected.map(|search| Box::new(MailCommand::Search(search)));
            assert_eq!(asked, &Asked::Mail(expected));
        }
        (
            CommandBody::Sort {
                sort_criteria,
                charset,
                search_criteria,
                uid,
            },
            asked,
        ) => {
            let order = sorted_by(sort_criteria.as_ref());
            let expected = arrange(order, &charset, search_criteria.as_ref(), uid);
            assert_eq!(asked, &Asked::Mail(expected));
        }
        (
            CommandBody::Thread {
                algorithm,
                charset,
                search_criteria,
                uid,
            },
            asked,
        ) => {
            let is_known = algorithm == ThreadingAlgorithm::References;
            let order = is_known.then_some(Order::Conversations);
            let expected = arrange(order, &charset, search_criteria.as_ref(), uid);
            assert_eq!(asked, &Asked::Mail(expected));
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
                    | CommandBody::Idle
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
                    | CommandBody::Search { .. }
                    | CommandBody::Sort { .. }
                    | CommandBody::Thread { .. }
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

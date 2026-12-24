//! Writes what a session tells of Mailboxes and messages. Names and keywords
//! go through the codec, which quotes them or makes literals of them: none can
//! end a line.

use std::num::NonZeroU32;

use imap_codec::ResponseCodec;
use imap_codec::encode::Encoder;
use imap_types::IntoStatic;
use imap_types::core::{AString, Atom, Quoted, QuotedChar, Vec1};
use imap_types::extensions::quota::{QuotaGet, Resource};
use imap_types::fetch::MessageDataItem;
use imap_types::flag::{Flag, FlagFetch, FlagNameAttribute};
use imap_types::mailbox::Mailbox;
use imap_types::response::{Data, Response};
use imap_types::status::{StatusDataItem, StatusDataItemName};
use tabellarius_store::{Asked, Mailbox as StoredMailbox, MessageFlags, StatusCounts, StatusItem};

use crate::name::{DELIMITER, NameForm};
use crate::session::line;
use crate::view::View;

/// The flags of IMAP that are keywords in the store, by their names there.
const SYSTEM_KEYWORDS: [(&str, Flag<'static>); 4] = [
    ("$answered", Flag::Answered),
    ("$flagged", Flag::Flagged),
    ("$draft", Flag::Draft),
    ("$seen", Flag::Seen),
];

fn write(output: &mut Vec<u8>, data: Data<'_>) {
    let encoded = ResponseCodec::new().encode(&Response::Data(data));
    output.extend_from_slice(&encoded.dump());
}

/// The flag the keyword `stored` is to a client. Every keyword the store takes
/// is an atom.
fn flag(stored: &str) -> Option<Flag<'_>> {
    let mut system = SYSTEM_KEYWORDS.iter();
    match system.find(|(keyword, _)| *keyword == stored) {
        Some((_, flag)) => Some(flag.clone()),
        None => Atom::try_from(stored).ok().map(Flag::Keyword),
    }
}

/// Whether `stored` is a flag every client knows.
pub(crate) fn is_system(stored: &str) -> bool {
    SYSTEM_KEYWORDS
        .iter()
        .any(|(keyword, _)| *keyword == stored)
}

/// `FLAGS` and `PERMANENTFLAGS`: the flags there may be, and those the client
/// may change, among which are any it makes up. None where nothing changes.
pub(crate) fn flags(output: &mut Vec<u8>, view: &View) {
    let system = SYSTEM_KEYWORDS.iter().map(|(_, flag)| flag.clone());
    let flags: Vec<Flag<'_>> = system
        .chain([Flag::Deleted])
        .chain(view.keywords.iter().filter_map(flag))
        .collect();
    let mut permanent = String::new();
    if !view.read_only {
        for flag in &flags {
            permanent.push_str(&flag.to_string());
            permanent.push(' ');
        }
        permanent.push_str("\\*");
    }
    write(output, Data::Flags(flags));
    line(
        output,
        &format!("* OK [PERMANENTFLAGS ({permanent})] These are kept"),
    );
}

pub(crate) fn exists(output: &mut Vec<u8>, messages: u32) {
    write(output, Data::Exists(messages));
}

/// None is ever recent: two sessions cannot agree on which are, and RFC 9051
/// has no such flag any more.
pub(crate) fn none_recent(output: &mut Vec<u8>) {
    write(output, Data::Recent(0));
}

pub(crate) fn expunge(output: &mut Vec<u8>, number: NonZeroU32) {
    write(output, Data::Expunge(number));
}

/// The flags of a message nobody asked for, with its UID, which a client that
/// goes by the UIDs needs.
pub(crate) fn changed_flags(output: &mut Vec<u8>, number: NonZeroU32, flags: &MessageFlags) {
    let deleted = flags.deleted.then_some(Flag::Deleted);
    let kept = flags.keywords().filter_map(flag);
    let all = kept.chain(deleted).map(FlagFetch::Flag).collect();
    let mut items = Vec1::from(MessageDataItem::Flags(all));
    if let Some(uid) = NonZeroU32::new(flags.uid) {
        items = Vec1::unvalidated(vec![
            MessageDataItem::Uid(uid),
            items.into_inner().remove(0),
        ]);
    }
    let seq = number;
    write(output, Data::Fetch { seq, items });
}

/// The flags of a message, with a space between two.
pub(crate) fn flag_names(output: &mut Vec<u8>, flags: &MessageFlags) {
    let deleted = flags.deleted.then_some(Flag::Deleted);
    for (place, flag) in flags.keywords().filter_map(flag).chain(deleted).enumerate() {
        if place > 0 {
            output.push(b' ');
        }
        output.extend_from_slice(flag.to_string().as_bytes());
    }
}

/// The usage of an account and its limit, of its one quota root, which has no
/// name.
pub(crate) fn quota(output: &mut Vec<u8>, used: u64, limit: u64) {
    // RFC 9208, section 5.1.
    const UNIT_BYTES: u64 = 1_024;
    let storage = QuotaGet::new(
        Resource::Storage,
        used.div_ceil(UNIT_BYTES),
        limit / UNIT_BYTES,
    );
    if let Ok(root) = AString::try_from("") {
        let quotas = Vec1::from(storage);
        write(output, Data::Quota { root, quotas });
    }
}

/// The quota root of the Mailbox `shown`, if it has one.
pub(crate) fn quota_root(output: &mut Vec<u8>, form: NameForm, shown: &str, has_root: bool) {
    let mailbox = mailbox(shown, form);
    let roots = AString::try_from("").into_iter().filter(|_| has_root);
    let roots = roots.collect();
    write(output, Data::QuotaRoot { mailbox, roots });
}

/// The name of a Mailbox to a client, in the form it reads.
fn mailbox(shown: &str, form: NameForm) -> Mailbox<'static> {
    // The codec takes it for an atom, and a client for no name at all.
    if shown.eq_ignore_ascii_case("NIL")
        && let Ok(quoted) = Quoted::try_from(shown)
    {
        return AString::from(quoted).into_static().into();
    }
    // Neither form has a NUL, the one thing the codec refuses: no name does.
    Mailbox::try_from(form.write(shown)).unwrap_or(Mailbox::Inbox)
}

/// Which command a list answers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListKind {
    List,
    Lsub,
}

/// `LIST` or `LSUB` of the Mailbox `shown`, with `attributes` that have no
/// backslash here. With `has_hidden_children`, there
/// are subscribed Mailboxes below it that are not in the list.
pub(crate) fn listed(
    output: &mut Vec<u8>,
    kind: ListKind,
    form: NameForm,
    attributes: &[&'static str],
    shown: &str,
    has_hidden_children: bool,
) {
    let atoms = attributes
        .iter()
        .filter_map(|name| Atom::try_from(*name).ok());
    let items = atoms.map(FlagNameAttribute::from).collect();
    let delimiter = QuotedChar::try_from(DELIMITER).ok();
    let mailbox = mailbox(shown, form);
    write(
        output,
        match kind {
            ListKind::List => Data::List {
                items,
                delimiter,
                mailbox,
            },
            ListKind::Lsub => Data::Lsub {
                items,
                delimiter,
                mailbox,
            },
        },
    );
    if has_hidden_children {
        // The codec has no extended item: it goes before the end of the line.
        output.truncate(output.len() - 2);
        line(output, " (\"CHILDINFO\" (\"SUBSCRIBED\"))");
    }
}

/// What has to be counted to give `items`.
pub(crate) fn asked(items: &[StatusDataItemName]) -> Asked {
    let mut asked = Asked::default();
    for item in items {
        match item {
            StatusDataItemName::Messages => asked.add(StatusItem::Messages),
            StatusDataItemName::Unseen => asked.add(StatusItem::Unseen),
            StatusDataItemName::Deleted => asked.add(StatusItem::Deleted),
            StatusDataItemName::DeletedStorage => asked.add(StatusItem::DeletedBytes),
            StatusDataItemName::Size => asked.add(StatusItem::Bytes),
            StatusDataItemName::Recent
            | StatusDataItemName::UidNext
            | StatusDataItemName::UidValidity => {}
        }
    }
    asked
}

/// `STATUS` of the Mailbox `shown`, with `items` in the order they were asked
/// for.
pub(crate) fn status(
    output: &mut Vec<u8>,
    form: NameForm,
    shown: &str,
    items: &[StatusDataItemName],
    stored: &StoredMailbox,
    counts: &StatusCounts,
) {
    let count = |item| counts.of(item).unwrap_or_default();
    let number = |item| u32::try_from(count(item)).unwrap_or(u32::MAX);
    let at_least_one = |value| NonZeroU32::new(value).unwrap_or(NonZeroU32::MIN);
    let items: Vec<_> = items
        .iter()
        .map(|item| match item {
            StatusDataItemName::Messages => StatusDataItem::Messages(number(StatusItem::Messages)),
            StatusDataItemName::Recent => StatusDataItem::Recent(0),
            StatusDataItemName::UidNext => StatusDataItem::UidNext(at_least_one(stored.uid_next)),
            StatusDataItemName::UidValidity => {
                StatusDataItem::UidValidity(at_least_one(stored.uid_validity))
            }
            StatusDataItemName::Unseen => StatusDataItem::Unseen(number(StatusItem::Unseen)),
            StatusDataItemName::Deleted => StatusDataItem::Deleted(number(StatusItem::Deleted)),
            // RFC 9208 (section 4.1.4): in bytes, where STORAGE has KiB.
            StatusDataItemName::DeletedStorage => {
                StatusDataItem::DeletedStorage(count(StatusItem::DeletedBytes))
            }
            StatusDataItemName::Size => StatusDataItem::Size(count(StatusItem::Bytes)),
        })
        .collect();
    let mailbox = mailbox(shown, form);
    write(
        output,
        Data::Status {
            mailbox,
            items: items.into(),
        },
    );
}

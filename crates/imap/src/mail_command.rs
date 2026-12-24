//! What the commands on Mailboxes ask for. They are read here and not by the
//! codec, which knows neither the options of `LIST` (RFC 5258, RFC 5819,
//! RFC 6154) nor those of `CREATE` (RFC 6154), nor a name in UTF-8 in quotes.
//! What it does know it reads the same, which the fuzz target `imap_commands`
//! holds both to.

use imap_types::status::StatusDataItemName;
use tabellarius_types::limits::IMAP_LIST_PATTERNS_MAX;

use crate::append::APPEND;
use crate::arrangement::Arrange;
use crate::fetch::{Fetch, FetchItem, Unread};
use crate::message_change::{StoreFlags, Transfer, read_expunged};
use crate::number_set::NumberSet;
use crate::resync::{Awareness, Parameters};
use crate::scanner::{Head, Scanner};
use crate::search::Search;

/// A command on Mailboxes. The names are as they were sent: how to read them
/// depends on the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailCommand {
    /// `NOOP` or `CHECK`, while a Mailbox is selected.
    Check,
    /// `SELECT` or `EXAMINE`.
    Select {
        /// The Mailbox.
        name: Vec<u8>,
        /// Whether nothing may change in it.
        read_only: bool,
        /// What the client wants to hear of it.
        parameters: Parameters,
    },
    /// `CLOSE` or `UNSELECT`.
    Close {
        /// Whether what is marked `\Deleted` goes.
        expunges: bool,
    },
    /// `CREATE`.
    Create {
        /// The Mailbox.
        name: Vec<u8>,
        /// What it is to be for.
        used_for: UsedFor,
    },
    /// `DELETE`.
    Delete {
        /// The Mailbox.
        name: Vec<u8>,
    },
    /// `RENAME`.
    Rename {
        /// The name it has.
        from: Vec<u8>,
        /// The name it gets.
        to: Vec<u8>,
    },
    /// `SUBSCRIBE` or `UNSUBSCRIBE`.
    Subscribe {
        /// The Mailbox.
        name: Vec<u8>,
        /// Whether it is to be in the lists of subscribed Mailboxes.
        subscribed: bool,
    },
    /// `STATUS`.
    Status {
        /// The Mailbox.
        name: Vec<u8>,
        /// What of it, each once.
        items: Vec<StatusDataItemName>,
    },
    /// `LIST`.
    List(List),
    /// `LSUB`.
    Lsub {
        /// What comes before the pattern.
        reference: Vec<u8>,
        /// The pattern.
        pattern: Vec<u8>,
    },
    /// `FETCH` or `UID FETCH`.
    Fetch(Fetch),
    /// `SEARCH` or `UID SEARCH`.
    Search(Search),
    /// `SORT` or `THREAD`, or one of them by UIDs.
    Arrange(Arrange),
    /// `STORE` or `UID STORE`.
    Store(StoreFlags),
    /// `COPY` or `MOVE`, or one of them by UIDs.
    Transfer(Transfer),
    /// `EXPUNGE` or `UID EXPUNGE`.
    Expunge {
        /// The UIDs it is about, unless it is about all.
        only: Option<NumberSet>,
    },
    /// A command on the selected Mailbox that asks for more than is taken.
    TooMuch,
    /// `GETQUOTA`.
    Quota {
        /// The quota root.
        root: Vec<u8>,
    },
    /// `GETQUOTAROOT`.
    QuotaRoot {
        /// The Mailbox.
        name: Vec<u8>,
    },
    /// `SETQUOTA`, which nobody may.
    SetQuota,
}

/// The attributes `CREATE` names for a Mailbox, without their backslash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsedFor {
    /// None.
    Anything,
    /// One.
    One(String),
    /// Several, which no Mailbox here has.
    Several,
}

/// What `LIST` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// Only the subscribed Mailboxes.
    pub only_subscribed: bool,
    /// Only those with a special use.
    pub only_special_use: bool,
    /// Those above one that is asked for too.
    pub with_parents: bool,
    /// What comes before each pattern.
    pub reference: Vec<u8>,
    /// The patterns, or nothing when there are more than
    /// [`IMAP_LIST_PATTERNS_MAX`].
    pub patterns: Option<Vec<Vec<u8>>>,
    /// Whether to say which are subscribed.
    pub tells_subscribed: bool,
    /// The items of `STATUS` to give for each, each once.
    pub status: Vec<StatusDataItemName>,
}

/// The items of `STATUS` and their names (RFC 3501, RFC 7162, RFC 8438,
/// RFC 9051 and RFC 9208).
pub const STATUS_ITEMS: [(&str, StatusDataItemName); 9] = [
    ("MESSAGES", StatusDataItemName::Messages),
    ("RECENT", StatusDataItemName::Recent),
    ("UIDNEXT", StatusDataItemName::UidNext),
    ("UIDVALIDITY", StatusDataItemName::UidValidity),
    ("UNSEEN", StatusDataItemName::Unseen),
    ("DELETED", StatusDataItemName::Deleted),
    ("DELETED-STORAGE", StatusDataItemName::DeletedStorage),
    ("SIZE", StatusDataItemName::Size),
    ("HIGHESTMODSEQ", StatusDataItemName::HighestModSeq),
];

/// Reads what follows the name of a command.
type Read = fn(Scanner<'_>) -> Option<MailCommand>;

const COMMANDS: [(&str, Read); 26] = [
    ("CHECK", |rest| alone(rest, MailCommand::Check)),
    ("SELECT", |rest| select(rest, false)),
    ("EXAMINE", |rest| select(rest, true)),
    ("CLOSE", |rest| {
        alone(rest, MailCommand::Close { expunges: true })
    }),
    ("UNSELECT", |rest| {
        alone(rest, MailCommand::Close { expunges: false })
    }),
    ("CREATE", create),
    ("DELETE", |rest| {
        named(rest, |name| MailCommand::Delete { name })
    }),
    ("RENAME", |rest| {
        let [from, to] = two_names(rest, Scanner::astring_bytes)?;
        Some(MailCommand::Rename { from, to })
    }),
    ("SUBSCRIBE", |rest| {
        let subscribed = true;
        named(rest, |name| MailCommand::Subscribe { name, subscribed })
    }),
    ("UNSUBSCRIBE", |rest| {
        let subscribed = false;
        named(rest, |name| MailCommand::Subscribe { name, subscribed })
    }),
    ("STATUS", status),
    ("LIST", |rest| list(rest).map(MailCommand::List)),
    ("LSUB", |rest| {
        let [reference, pattern] = two_names(rest, Scanner::list_mailbox)?;
        Some(MailCommand::Lsub { reference, pattern })
    }),
    ("FETCH", |rest| fetch(rest, false)),
    ("SEARCH", |rest| search(rest, false)),
    ("SORT", |rest| sort(rest, false)),
    ("THREAD", |rest| thread(rest, false)),
    ("STORE", |rest| store(rest, false)),
    ("COPY", |rest| transfer(rest, false, false)),
    ("MOVE", |rest| transfer(rest, false, true)),
    ("EXPUNGE", |rest| {
        alone(rest, MailCommand::Expunge { only: None })
    }),
    ("UID", |mut rest| {
        rest.space()?;
        match rest.atom()?.to_ascii_uppercase().as_str() {
            "FETCH" => fetch(rest, true),
            "SEARCH" => search(rest, true),
            "SORT" => sort(rest, true),
            "THREAD" => thread(rest, true),
            "STORE" => store(rest, true),
            "COPY" => transfer(rest, true, false),
            "MOVE" => transfer(rest, true, true),
            "EXPUNGE" => taken(read_expunged(rest), |set| MailCommand::Expunge {
                only: Some(set),
            }),
            _ => None,
        }
    }),
    // Its message never comes here: what does has none.
    (APPEND, |_| None),
    ("GETQUOTA", |rest| {
        named(rest, |root| MailCommand::Quota { root })
    }),
    ("GETQUOTAROOT", |rest| {
        named(rest, |name| MailCommand::QuotaRoot { name })
    }),
    ("SETQUOTA", |mut rest| {
        rest.space()?;
        rest.astring_bytes()?;
        rest.space()?;
        rest.list(|rest| {
            rest.atom()?;
            rest.space()?;
            rest.long_number().map(|_| ())
        })?;
        alone(rest, MailCommand::SetQuota)
    }),
];

impl MailCommand {
    /// Whether `head` starts one.
    pub(crate) fn is_named(head: &Head<'_>) -> bool {
        COMMANDS.iter().any(|(name, _)| head.is(name))
    }

    /// What a client that says it hears of from now on.
    pub(crate) fn enables(&self) -> Awareness {
        let has_modseq =
            |items: &[StatusDataItemName]| items.contains(&StatusDataItemName::HighestModSeq);
        let is_aware = match self {
            Self::Select { parameters, .. } => parameters.condstore || parameters.qresync.is_some(),
            Self::Status { items, .. } => has_modseq(items),
            Self::List(list) => has_modseq(&list.status),
            Self::Fetch(fetch) => fetch.items.contains(&FetchItem::ModSeq),
            Self::Search(search) => search.tells_modseq,
            Self::Arrange(arrange) => arrange.search.tells_modseq,
            Self::Store(change) => change.unchanged_since.is_some(),
            _ => false,
        };
        if is_aware {
            Awareness::CondStore
        } else {
            Awareness::None
        }
    }

    /// What a client has to have enabled before.
    pub(crate) fn needs(&self) -> Awareness {
        match self {
            Self::Select { parameters, .. } if parameters.qresync.is_some() => Awareness::QResync,
            Self::Fetch(fetch) if fetch.tells_vanished => Awareness::QResync,
            _ => Awareness::None,
        }
    }

    /// The one `head` starts, or nothing when it is malformed or another
    /// command.
    pub(crate) fn read(head: &Head<'_>) -> Option<Self> {
        let (_, read) = COMMANDS.iter().find(|(name, _)| head.is(name))?;
        read(head.arguments)
    }
}

/// The command that asks for what was read, unless it is malformed.
fn taken<T>(
    read: Result<T, Unread>,
    command: impl FnOnce(T) -> MailCommand,
) -> Option<MailCommand> {
    match read {
        Ok(asked) => Some(command(asked)),
        Err(Unread::TooMuch) => Some(MailCommand::TooMuch),
        Err(Unread::Malformed) => None,
    }
}

fn fetch(rest: Scanner<'_>, by_uid: bool) -> Option<MailCommand> {
    taken(Fetch::read(rest, by_uid), MailCommand::Fetch)
}

fn search(rest: Scanner<'_>, by_uid: bool) -> Option<MailCommand> {
    Search::read(rest, by_uid).map(MailCommand::Search)
}

fn sort(rest: Scanner<'_>, by_uid: bool) -> Option<MailCommand> {
    Arrange::read_sort(rest, by_uid).map(MailCommand::Arrange)
}

fn thread(rest: Scanner<'_>, by_uid: bool) -> Option<MailCommand> {
    Arrange::read_thread(rest, by_uid).map(MailCommand::Arrange)
}

fn store(rest: Scanner<'_>, by_uid: bool) -> Option<MailCommand> {
    taken(StoreFlags::read(rest, by_uid), MailCommand::Store)
}

fn transfer(rest: Scanner<'_>, by_uid: bool, moves: bool) -> Option<MailCommand> {
    let read = Transfer::read(rest, by_uid, moves);
    taken(read, MailCommand::Transfer)
}

fn alone(rest: Scanner<'_>, command: MailCommand) -> Option<MailCommand> {
    rest.end().map(|()| command)
}

fn named(
    mut rest: Scanner<'_>,
    command: impl FnOnce(Vec<u8>) -> MailCommand,
) -> Option<MailCommand> {
    rest.space()?;
    let name = rest.astring_bytes()?;
    rest.end()?;
    Some(command(name))
}

fn select(mut rest: Scanner<'_>, read_only: bool) -> Option<MailCommand> {
    rest.space()?;
    let name = rest.astring_bytes()?;
    let parameters = Parameters::read(rest)?;
    Some(MailCommand::Select {
        name,
        read_only,
        parameters,
    })
}

/// Two names, of which `second` reads the last.
fn two_names<'a>(
    mut rest: Scanner<'a>,
    second: impl FnOnce(&mut Scanner<'a>) -> Option<Vec<u8>>,
) -> Option<[Vec<u8>; 2]> {
    rest.space()?;
    let first = rest.astring_bytes()?;
    rest.space()?;
    let second = second(&mut rest)?;
    rest.end()?;
    Some([first, second])
}

fn create(mut rest: Scanner<'_>) -> Option<MailCommand> {
    rest.space()?;
    let name = rest.astring_bytes()?;
    let mut used_for = UsedFor::Anything;
    if rest.space().is_some() {
        rest.open()?;
        if !rest.atom()?.eq_ignore_ascii_case("USE") {
            return None;
        }
        rest.space()?;
        rest.list(|rest| {
            let attribute = rest.attribute()?;
            used_for = match &used_for {
                UsedFor::Anything => UsedFor::One(attribute.to_owned()),
                UsedFor::One(one) if one.eq_ignore_ascii_case(attribute) => return Some(()),
                UsedFor::One(_) | UsedFor::Several => UsedFor::Several,
            };
            Some(())
        })?;
        rest.close()?;
    }
    rest.end()?;
    Some(MailCommand::Create { name, used_for })
}

/// A list of items of `STATUS` in parentheses, one at least, into `items`.
fn status_items(rest: &mut Scanner<'_>, items: &mut Vec<StatusDataItemName>) -> Option<()> {
    let count = rest.list(|rest| {
        let atom = rest.atom()?;
        let mut known = STATUS_ITEMS.iter();
        let (_, item) = known.find(|(name, _)| atom.eq_ignore_ascii_case(name))?;
        // Asked for twice, it is given once: the answer is bounded by the
        // items there are.
        if !items.contains(item) {
            items.push(item.clone());
        }
        Some(())
    })?;
    (count > 0).then_some(())
}

fn status(mut rest: Scanner<'_>) -> Option<MailCommand> {
    rest.space()?;
    let name = rest.astring_bytes()?;
    rest.space()?;
    let mut items = Vec::new();
    status_items(&mut rest, &mut items)?;
    rest.end()?;
    Some(MailCommand::Status { name, items })
}

fn list(mut rest: Scanner<'_>) -> Option<List> {
    rest.space()?;
    let mut list = List {
        only_subscribed: false,
        only_special_use: false,
        with_parents: false,
        reference: Vec::new(),
        patterns: None,
        tells_subscribed: false,
        status: Vec::new(),
    };
    if rest.is_at_list() {
        rest.list(|rest| {
            match rest.atom()?.to_ascii_uppercase().as_str() {
                "SUBSCRIBED" => list.only_subscribed = true,
                "SPECIAL-USE" => list.only_special_use = true,
                "RECURSIVEMATCH" => list.with_parents = true,
                // Every Mailbox is here.
                "REMOTE" => {}
                _ => return None,
            }
            Some(())
        })?;
        // It says how to select, not what (RFC 5258, section 3.1).
        if list.with_parents && !list.only_subscribed {
            return None;
        }
        rest.space()?;
    }
    list.reference = rest.astring_bytes()?;
    rest.space()?;
    let mut patterns = Vec::new();
    let count = if rest.is_at_list() {
        rest.list(|rest| {
            let pattern = rest.list_mailbox()?;
            if patterns.len() < IMAP_LIST_PATTERNS_MAX {
                patterns.push(pattern);
            }
            Some(())
        })?
    } else {
        patterns.push(rest.list_mailbox()?);
        1
    };
    if count == 0 {
        return None;
    }
    list.patterns = (count <= IMAP_LIST_PATTERNS_MAX).then_some(patterns);
    if rest.space().is_some() {
        if !rest.atom()?.eq_ignore_ascii_case("RETURN") {
            return None;
        }
        rest.space()?;
        rest.list(|rest| {
            match rest.atom()?.to_ascii_uppercase().as_str() {
                "SUBSCRIBED" => list.tells_subscribed = true,
                // Said whether it is asked for or not.
                "CHILDREN" | "SPECIAL-USE" => {}
                "STATUS" => {
                    rest.space()?;
                    status_items(rest, &mut list.status)?;
                }
                _ => return None,
            }
            Some(())
        })?;
    }
    rest.end()?;
    Some(list)
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::IMAP_SET_RANGES_MAX;

    use super::*;

    fn read(command: &str) -> Option<MailCommand> {
        let command = format!("a {command}\r\n");
        let head = Scanner::new(command.as_bytes()).head().expect("a tag");
        assert!(MailCommand::is_named(&head), "{command}");
        MailCommand::read(&head)
    }

    fn listed(command: &str) -> List {
        match read(command) {
            Some(MailCommand::List(list)) => list,
            other => panic!("{command}: {other:?}"),
        }
    }

    #[test]
    fn the_options_of_a_list_are_read_in_every_form() {
        let plain = listed("LIST \"\" *");
        assert_eq!(plain.patterns, Some(vec![b"*".to_vec()]));
        assert_eq!(
            plain,
            listed("list () {0+}\r\n (\"*\") return ()"),
            "nothing is asked for"
        );
        let all = listed(
            "LIST (RECURSIVEMATCH subscribed REMOTE SPECIAL-USE) a (%b {1}\r\nc \"d e\") \
             RETURN (CHILDREN STATUS (messages SIZE Messages) SPECIAL-USE SUBSCRIBED)",
        );
        let expected = List {
            only_subscribed: true,
            only_special_use: true,
            with_parents: true,
            reference: b"a".to_vec(),
            patterns: Some(vec![b"%b".to_vec(), b"c".to_vec(), b"d e".to_vec()]),
            tells_subscribed: true,
            status: vec![StatusDataItemName::Messages, StatusDataItemName::Size],
        };
        assert_eq!(all, expected);
    }

    #[test]
    fn more_patterns_than_are_taken_are_told_apart_from_a_mistake() {
        let of = |count| listed(&format!("LIST \"\" ({})", vec!["a"; count].join(" ")));
        assert!(of(IMAP_LIST_PATTERNS_MAX).patterns.is_some());
        assert_eq!(of(IMAP_LIST_PATTERNS_MAX + 1).patterns, None);
    }

    #[test]
    fn a_mailbox_is_created_for_one_use_at_most() {
        for (options, expected) in [
            ("", UsedFor::Anything),
            (" (USE ())", UsedFor::Anything),
            (" (use (\\Sent))", UsedFor::One("Sent".to_owned())),
            (" (USE (\\Sent \\sent))", UsedFor::One("Sent".to_owned())),
            (" (USE (\\Sent \\Junk \\Sent))", UsedFor::Several),
        ] {
            let name = b"a b".to_vec();
            let used_for = expected;
            let expected = Some(MailCommand::Create { name, used_for });
            assert_eq!(read(&format!("CREATE \"a b\"{options}")), expected);
        }
    }

    #[test]
    fn a_set_of_too_many_ranges_is_told_apart_from_a_mistake() {
        let ranges = |count: usize| {
            let numbers: Vec<_> = (1..=count).map(|number| (2 * number).to_string()).collect();
            numbers.join(",")
        };
        let (most, more) = (ranges(IMAP_SET_RANGES_MAX), ranges(IMAP_SET_RANGES_MAX + 1));
        for (name, after) in [
            ("FETCH", " UID"),
            ("STORE", " FLAGS ()"),
            ("COPY", " a"),
            ("MOVE", " a"),
            ("UID EXPUNGE", ""),
        ] {
            let taken = read(&format!("{name} {most}{after}"));
            assert!(
                !matches!(taken, None | Some(MailCommand::TooMuch)),
                "{name}"
            );
            let refused = read(&format!("{name} {more}{after}"));
            assert_eq!(refused, Some(MailCommand::TooMuch), "{name}");
        }
    }

    #[test]
    fn what_is_malformed_is_no_command() {
        for command in [
            "SELECT",
            "SELECT a b",
            "SELECT a ()",
            "SELECT a (CONDSTORE",
            "EXAMINE a (NEVER)",
            "SELECT \"a",
            "CLOSE x",
            "EXPUNGE 1",
            "UID EXPUNGE",
            "UID EXPUNGE 1 2",
            "UID SEARCH",
            "UID SORT (DATE) ALL",
            "UID THREAD REFERENCES",
            "COPY 1",
            "COPY a b",
            "MOVE 1 a b",
            "UID MOVE 0 a",
            "APPEND a",
            "APPEND a b",
            "RENAME a",
            "RENAME a b c",
            "STATUS a",
            "STATUS a ()",
            "STATUS a (MESSAGES",
            "STATUS a (MESSAGES  UNSEEN)",
            "STATUS a (NEVER)",
            "CREATE a ()",
            "CREATE a (USE)",
            "CREATE a (USE (Sent))",
            "CREATE a (SIZE (\\Sent))",
            "LIST \"\"",
            "LIST \"\" ()",
            "LIST (NEVER) \"\" *",
            "LIST (RECURSIVEMATCH) \"\" *",
            "LIST (RECURSIVEMATCH SPECIAL-USE) \"\" *",
            "LIST (SUBSCRIBED)\"\" *",
            "LIST \"\" * RETURN",
            "LIST \"\" * RETURN (STATUS)",
            "LIST \"\" * RETURN (STATUS ())",
            "LIST \"\" * RETURN (NEVER)",
            "LIST \"\" * (CHILDREN)",
            "LSUB (SUBSCRIBED) \"\" *",
            "LSUB \"\" (a)",
        ] {
            assert_eq!(read(command), None, "{command}");
        }
    }
}

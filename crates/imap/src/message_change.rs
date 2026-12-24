//! What the commands that change messages ask for: `STORE`, `COPY`, `MOVE` and
//! `UID EXPUNGE`, and the flags they share with `APPEND`.

use std::collections::BTreeSet;

use tabellarius_store::{FlagAction, Keyword};
use tabellarius_types::limits::{MESSAGE_KEYWORDS_MAX, MESSAGE_KEYWORDS_MAX_BYTES};

use crate::fetch::Unread;
use crate::number_set::NumberSet;
use crate::response::{DELETED, keyword_of_system};
use crate::scanner::Scanner;

/// The flags a command names, each once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// All of them, but for the next one.
    pub keywords: BTreeSet<Keyword>,
    /// Whether `\Deleted` is one.
    pub deleted: bool,
    bytes: usize,
}

/// The flags are more than one message may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyFlags;

impl Flags {
    /// The flags of `names`, as a client writes them.
    pub fn of<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, TooManyFlags> {
        let mut flags = Self::default();
        for name in names {
            flags.add(name)?;
        }
        Ok(flags)
    }

    fn add(&mut self, name: &str) -> Result<(), TooManyFlags> {
        let keyword = match name.strip_prefix('\\') {
            None => name,
            Some(system) if system.eq_ignore_ascii_case(DELETED) => {
                self.deleted = true;
                return Ok(());
            }
            Some(system) => match keyword_of_system(system) {
                Some(keyword) => keyword,
                // Not among those that can be changed: such a change is
                // ignored (RFC 3501, section 7.1).
                None => return Ok(()),
            },
        };
        // Every atom is a keyword, but for one that is too long.
        let keyword = Keyword::parse(keyword).map_err(|_| TooManyFlags)?;
        let length = keyword.as_str().len();
        if self.keywords.insert(keyword) {
            self.bytes += length;
        }
        if self.keywords.len() > MESSAGE_KEYWORDS_MAX || self.bytes > MESSAGE_KEYWORDS_MAX_BYTES {
            return Err(TooManyFlags);
        }
        Ok(())
    }

    /// The bytes of the names of its keywords.
    pub(crate) fn text_len(&self) -> usize {
        self.bytes
    }

    /// Flags in parentheses, or one at least without any when `may_be_bare`.
    /// They are read to their end when they are too many.
    pub(crate) fn read(
        rest: &mut Scanner<'_>,
        may_be_bare: bool,
    ) -> Option<Result<Self, TooManyFlags>> {
        let mut flags = Self::default();
        let mut is_taken = Ok(());
        let mut take = |rest: &mut Scanner<'_>| {
            let name = rest.flag()?;
            is_taken = is_taken.and_then(|()| flags.add(name));
            Some(())
        };
        if rest.is_at_list() || !may_be_bare {
            rest.list(take)?;
        } else {
            take(rest)?;
            while rest.space().is_some() {
                take(rest)?;
            }
        }
        Some(is_taken.map(|()| flags))
    }
}

/// `STORE` or `UID STORE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreFlags {
    /// The messages.
    pub set: NumberSet,
    /// Whether they are named by their UIDs.
    pub by_uid: bool,
    /// What becomes of the flags.
    pub action: FlagAction,
    /// Whether the client does not want to hear what the flags are then.
    pub silent: bool,
    /// The highest MODSEQ a message may have to be changed, if there is one
    /// (RFC 7162).
    pub unchanged_since: Option<u64>,
    /// The flags.
    pub flags: Flags,
}

impl StoreFlags {
    pub(crate) fn read(mut rest: Scanner<'_>, by_uid: bool) -> Result<Self, Unread> {
        let read = (|| {
            rest.space()?;
            let set = rest.number_set()?;
            rest.space()?;
            let mut unchanged_since = None;
            if rest.is_at_list() {
                rest.open()?;
                if !rest.atom()?.eq_ignore_ascii_case("UNCHANGEDSINCE") {
                    return None;
                }
                rest.space()?;
                unchanged_since = Some(rest.long_number()?);
                rest.close()?;
                rest.space()?;
            }
            let (action, silent) = rest.flag_action()?;
            rest.space()?;
            let flags = Flags::read(&mut rest, true)?;
            rest.end()?;
            Some((set, action, silent, unchanged_since, flags))
        })();
        let (set, action, silent, unchanged_since, flags) = read.ok_or(Unread::Malformed)?;
        Ok(Self {
            set: set.map_err(|_| Unread::TooMuch)?,
            by_uid,
            action,
            silent,
            unchanged_since,
            flags: flags.map_err(|_| Unread::TooMuch)?,
        })
    }
}

/// `COPY`, `MOVE`, or one of them by UIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The messages.
    pub set: NumberSet,
    /// Whether they are named by their UIDs.
    pub by_uid: bool,
    /// Whether they leave the Mailbox they are in.
    pub moves: bool,
    /// The Mailbox they go to, as it was sent.
    pub name: Vec<u8>,
}

impl Transfer {
    pub(crate) fn read(mut rest: Scanner<'_>, by_uid: bool, moves: bool) -> Result<Self, Unread> {
        let read = (|| {
            rest.space()?;
            let set = rest.number_set()?;
            rest.space()?;
            let name = rest.astring_bytes()?;
            rest.end()?;
            Some((set, name))
        })();
        let (set, name) = read.ok_or(Unread::Malformed)?;
        Ok(Self {
            set: set.map_err(|_| Unread::TooMuch)?,
            by_uid,
            moves,
            name,
        })
    }
}

/// Reads the set of `UID EXPUNGE`.
pub(crate) fn read_expunged(mut rest: Scanner<'_>) -> Result<NumberSet, Unread> {
    let read = (|| {
        rest.space()?;
        let set = rest.number_set()?;
        rest.end()?;
        Some(set)
    })();
    read.ok_or(Unread::Malformed)?.map_err(|_| Unread::TooMuch)
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::KEYWORD_MAX_BYTES;

    use super::*;

    fn store(arguments: &str) -> Result<StoreFlags, Unread> {
        StoreFlags::read(Scanner::new(format!(" {arguments}\r\n").as_bytes()), false)
    }

    fn words(flags: &Flags) -> Vec<&str> {
        flags.keywords.iter().map(Keyword::as_str).collect()
    }

    #[test]
    fn a_condition_comes_before_the_flags() {
        let condition = |arguments: &str| store(arguments).map(|read| read.unchanged_since);
        assert_eq!(condition("1 FLAGS ()"), Ok(None));
        for (written, modseq) in [("0", 0), ("18446744073709551615", u64::MAX)] {
            let arguments = format!("1 (unchangedsince {written}) +FLAGS.SILENT \\Seen");
            assert_eq!(condition(&arguments), Ok(Some(modseq)));
        }
        for arguments in [
            "1 () FLAGS ()",
            "1 (UNCHANGEDSINCE) FLAGS ()",
            "1 (UNCHANGEDSINCE -1) FLAGS ()",
            "1 (UNCHANGEDSINCE 1 UNCHANGEDSINCE 1) FLAGS ()",
            "1 (UNCHANGEDSINCE 1)FLAGS ()",
            "1 (CHANGEDSINCE 1) FLAGS ()",
            "1 FLAGS () (UNCHANGEDSINCE 1)",
        ] {
            assert_eq!(condition(arguments), Err(Unread::Malformed), "{arguments}");
        }
    }

    #[test]
    fn the_flags_are_read_in_every_form() {
        for (arguments, action, silent) in [
            ("1 FLAGS", FlagAction::Replace, false),
            ("1 +flags", FlagAction::Add, false),
            ("1 -FLAGS", FlagAction::Remove, false),
            ("1 FLAGS.SILENT", FlagAction::Replace, true),
            ("1 +Flags.Silent", FlagAction::Add, true),
            ("1 -FLAGS.SILENT", FlagAction::Remove, true),
        ] {
            for named in [
                "(\\Seen \\deleted Work work \\Recent \\New)",
                "\\Seen \\deleted Work work \\Recent \\New",
            ] {
                let read = store(&format!("{arguments} {named}")).expect("well formed");
                assert_eq!((read.action, read.silent), (action, silent));
                assert_eq!(words(&read.flags), ["$seen", "work"]);
                assert!(read.flags.deleted);
            }
            let none = store(&format!("{arguments} ()")).expect("well formed");
            assert_eq!(none.flags, Flags::default());
        }
        let all = "\\Answered \\Flagged \\Draft \\Seen";
        let all = store(&format!("1 FLAGS {all}")).expect("well formed");
        assert_eq!(
            words(&all.flags),
            ["$answered", "$draft", "$flagged", "$seen"]
        );
    }

    #[test]
    fn what_is_malformed_is_told_apart_from_what_is_too_much() {
        for arguments in [
            "1",
            "1 FLAGS",
            "1 FLAGS ",
            "1 FLAG \\Seen",
            "1 FLAGS.LOUD \\Seen",
            "1 *FLAGS \\Seen",
            "1 FLAGS (\\Seen",
            "1 FLAGS (\\Seen ) ",
            "1 FLAGS (\\)",
            "0 FLAGS \\Seen",
            "FLAGS \\Seen",
            "1 FLAGS \"a\"",
        ] {
            assert_eq!(store(arguments), Err(Unread::Malformed), "{arguments}");
        }
        let words = |count: usize| {
            let words: Vec<_> = (0..count).map(|word| format!("w{word}")).collect();
            words.join(" ")
        };
        let most = format!("1 FLAGS {0} {0}", words(MESSAGE_KEYWORDS_MAX));
        assert!(store(&most).is_ok(), "each counts once");
        let long = "x".repeat(KEYWORD_MAX_BYTES + 1);
        let longest = |count| {
            let words =
                (0..count).map(|word| format!("{word}{}", "x".repeat(KEYWORD_MAX_BYTES - 1)));
            words.collect::<Vec<_>>().join(" ")
        };
        let fitting = MESSAGE_KEYWORDS_MAX_BYTES / KEYWORD_MAX_BYTES;
        assert!(store(&format!("1 FLAGS {}", longest(fitting))).is_ok());
        for flags in [words(MESSAGE_KEYWORDS_MAX + 1), long, longest(fitting + 1)] {
            let arguments = format!("1 FLAGS ({flags})");
            assert_eq!(store(&arguments), Err(Unread::TooMuch));
            let cut = arguments.trim_end_matches(')');
            assert_eq!(store(cut), Err(Unread::Malformed));
        }
    }
}

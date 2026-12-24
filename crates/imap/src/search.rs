//! What a `SEARCH` asks for. It is read here and not by the codec, which knows
//! neither `RETURN` (RFC 4731) nor `$` (RFC 5182), and makes a value of each
//! number of a set, however often it is written.

use tabellarius_query::{AddressField, Day, Days, Flag, HeaderName, Keyword, Query};
use tabellarius_store::Keyword as StoredKeyword;
use tabellarius_types::limits::{IMAP_SEARCH_DEPTH_MAX, QUERY_KEYS_MAX};

use crate::fetch::Unread;
use crate::number_set::NumberSet;
use crate::response::is_system;
use crate::scanner::Scanner;

/// A `SEARCH` or a `UID SEARCH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    /// Whether the messages are given by their UIDs.
    pub by_uid: bool,
    /// What is told of the messages found, or nothing for all their numbers in
    /// the answer of RFC 3501.
    pub returns: Option<Returns>,
    /// Whether it names the charset of its texts.
    pub names_charset: bool,
    /// Whether one of its conditions is on the MODSEQ of a message, so that the
    /// highest one of those found is told (RFC 7162, section 3.1.5).
    pub tells_modseq: bool,
    /// The length of the texts in `key` together, which are kept until the
    /// search is over: none when it is refused.
    pub text_bytes: usize,
    /// The messages, or why they are not looked for.
    pub key: Result<SearchKey, Refused>,
}

/// What `RETURN` asks for (RFC 4731, RFC 5182).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Returns {
    /// The lowest number.
    pub min: bool,
    /// The highest one.
    pub max: bool,
    /// How many messages there are.
    pub count: bool,
    /// All their numbers.
    pub all: bool,
    /// Nothing, but `$` stands for them from then on.
    pub save: bool,
}

impl Returns {
    /// What `SEARCH` tells without `RETURN` in `IMAP4rev2` (RFC 9051, section
    /// 6.4.4).
    pub const ALL: Self = Self {
        min: false,
        max: false,
        count: false,
        all: true,
        save: false,
    };
}

/// Why a search that is well formed as far as it was read is not made. What
/// comes after is not looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its texts are neither in US-ASCII nor in UTF-8.
    UnknownCharset,
    /// It has more than [`QUERY_KEYS_MAX`] conditions, more than
    /// [`IMAP_SEARCH_DEPTH_MAX`] of them one inside the other, or a set of too
    /// many ranges.
    TooMuch,
}

/// A condition on a message, or several put together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchKey {
    /// What depends on nothing but the message.
    Is(Query),
    /// It is one of these.
    Numbers {
        /// The messages.
        set: NumberSet,
        /// Whether they are named by their UIDs.
        by_uid: bool,
    },
    /// Each of these holds.
    All(Vec<Self>),
    /// One of the two holds.
    Either(Box<[Self; 2]>),
    /// This does not hold.
    Not(Box<Self>),
}

impl SearchKey {
    /// Each of `keys`. One alone is itself.
    pub fn all(mut keys: Vec<Self>) -> Self {
        match keys.pop() {
            Some(alone) if keys.is_empty() => alone,
            last => {
                keys.extend(last);
                Self::All(keys)
            }
        }
    }

    /// Not this. What is denied twice is itself.
    #[must_use]
    pub fn denied(self) -> Self {
        match self {
            Self::Not(key) => *key,
            key => Self::Not(Box::new(key)),
        }
    }

    /// The messages with the keyword `name`, an atom. One the server cannot
    /// keep is on none of them, nor one that stands for a flag in the store:
    /// a client is never told of either.
    pub fn keyword(name: &str) -> Self {
        let is_kept = StoredKeyword::parse(name).is_ok_and(|kept| !is_system(kept.as_str()));
        let keyword = Keyword::new(name).ok().filter(|_| is_kept);
        Self::Is(keyword.map_or_else(Query::nothing, Query::keyword))
    }

    /// The messages with `text` in the header `name`. No message has a header
    /// of a name that none can have.
    pub fn header(name: &[u8], text: &str) -> Self {
        let name = std::str::from_utf8(name).ok();
        let name = name.and_then(|name| HeaderName::new(name).ok());
        Self::Is(name.map_or_else(Query::nothing, |name| Query::header(name, text)))
    }
}

/// Reads the conditions, and counts them.
struct Keys<'a> {
    rest: Scanner<'a>,
    count: usize,
    text_bytes: usize,
    has_modseq: bool,
}

impl Search {
    /// Reads what follows the name of the command.
    pub(crate) fn read(mut rest: Scanner<'_>, by_uid: bool) -> Option<Self> {
        rest.space()?;
        let returns = if skip_word(&mut rest, "RETURN") {
            rest.space()?;
            let returns = Returns::read(&mut rest)?;
            rest.space()?;
            Some(returns)
        } else {
            None
        };
        if skip_word(&mut rest, "CHARSET") {
            rest.space()?;
            let search = Self::read_in_charset(rest, by_uid)?;
            return Some(Self { returns, ..search });
        }
        let search = Self::read_keys(rest, by_uid, true)?;
        Some(Self {
            returns,
            names_charset: false,
            ..search
        })
    }

    /// Reads a charset and the conditions after it.
    pub(crate) fn read_in_charset(mut rest: Scanner<'_>, by_uid: bool) -> Option<Self> {
        let charset = rest.astring_bytes()?;
        let is_known = ["US-ASCII", "UTF-8"]
            .iter()
            .any(|known| charset.eq_ignore_ascii_case(known.as_bytes()));
        rest.space()?;
        Self::read_keys(rest, by_uid, is_known)
    }

    /// Reads the conditions, unless the charset of their texts is not known.
    fn read_keys(rest: Scanner<'_>, by_uid: bool, is_known: bool) -> Option<Self> {
        let mut keys = Keys {
            rest,
            count: 0,
            text_bytes: 0,
            has_modseq: false,
        };
        let key = if is_known {
            match keys.read() {
                Ok(key) => Ok(key),
                Err(Unread::TooMuch) => Err(Refused::TooMuch),
                Err(Unread::Malformed) => return None,
            }
        } else {
            Err(Refused::UnknownCharset)
        };
        Some(Self {
            by_uid,
            returns: None,
            names_charset: true,
            tells_modseq: keys.has_modseq,
            text_bytes: if key.is_ok() { keys.text_bytes } else { 0 },
            key,
        })
    }

    /// Whether `$` stands for what it finds from then on.
    pub(crate) fn saves(&self) -> bool {
        self.returns.is_some_and(|returns| returns.save)
    }
}

impl Returns {
    /// Whether anything is told.
    pub(crate) fn tells(self) -> bool {
        self.min || self.max || self.count || self.all
    }

    fn read(rest: &mut Scanner<'_>) -> Option<Self> {
        let mut returns = Self::default();
        rest.list(|rest| {
            let option = match rest.atom()?.to_ascii_uppercase().as_str() {
                "MIN" => &mut returns.min,
                "MAX" => &mut returns.max,
                "COUNT" => &mut returns.count,
                "ALL" => &mut returns.all,
                "SAVE" => &mut returns.save,
                _ => return None,
            };
            *option = true;
            Some(())
        })?;
        // Asked for nothing, they are all told (RFC 4731, section 3.1).
        returns.all |= returns == Self::default();
        Some(returns)
    }
}

/// Reads `word` if it comes next, in any case.
fn skip_word(rest: &mut Scanner<'_>, word: &str) -> bool {
    let mut after = *rest;
    let is_next = after
        .atom()
        .is_some_and(|atom| atom.eq_ignore_ascii_case(word));
    if is_next {
        *rest = after;
    }
    is_next
}

impl Keys<'_> {
    /// Conditions up to the end of the command.
    fn read(&mut self) -> Result<SearchKey, Unread> {
        let key = self.keys(IMAP_SEARCH_DEPTH_MAX)?;
        self.rest.end().ok_or(Unread::Malformed)?;
        Ok(key)
    }

    /// One condition at least, with a space between two. `depth` is how many
    /// may be one inside the other.
    fn keys(&mut self, depth: usize) -> Result<SearchKey, Unread> {
        let mut keys = vec![self.key(depth)?];
        while self.rest.space().is_some() {
            keys.push(self.key(depth)?);
        }
        Ok(SearchKey::all(keys))
    }

    fn key(&mut self, depth: usize) -> Result<SearchKey, Unread> {
        let below = depth.checked_sub(1).ok_or(Unread::TooMuch)?;
        if self.rest.open().is_some() {
            let keys = self.keys(below)?;
            self.rest.close().ok_or(Unread::Malformed)?;
            return Ok(keys);
        }
        if self.rest.is_at_number_set() {
            return self.numbers(false);
        }
        let name = self.rest.atom().ok_or(Unread::Malformed)?;
        match name.to_ascii_uppercase().as_str() {
            "NOT" => {
                self.space()?;
                Ok(self.key(below)?.denied())
            }
            "OR" => {
                self.space()?;
                let first = self.key(below)?;
                self.space()?;
                Ok(SearchKey::Either(Box::new([first, self.key(below)?])))
            }
            "UID" => {
                self.space()?;
                self.numbers(true)
            }
            name => {
                self.count()?;
                self.alone(name).ok_or(Unread::Malformed)
            }
        }
    }

    /// Counts one more condition that holds no other.
    fn count(&mut self) -> Result<(), Unread> {
        self.count += 1;
        if self.count > QUERY_KEYS_MAX {
            return Err(Unread::TooMuch);
        }
        Ok(())
    }

    fn space(&mut self) -> Result<(), Unread> {
        self.rest.space().ok_or(Unread::Malformed)
    }

    fn numbers(&mut self, by_uid: bool) -> Result<SearchKey, Unread> {
        self.count()?;
        let set = self.rest.number_set().ok_or(Unread::Malformed)?;
        let set = set.map_err(|_| Unread::TooMuch)?;
        Ok(SearchKey::Numbers { set, by_uid })
    }

    /// The condition called `name`, which holds no other.
    fn alone(&mut self, name: &str) -> Option<SearchKey> {
        let flag = |flag| Some(SearchKey::Is(Query::flag(flag)));
        let without = |flag| Some(SearchKey::Is(Query::flag(flag)).denied());
        let query = match name {
            "ANSWERED" => return flag(Flag::Answered),
            "DELETED" => return flag(Flag::Deleted),
            "DRAFT" => return flag(Flag::Draft),
            "FLAGGED" => return flag(Flag::Flagged),
            "SEEN" => return flag(Flag::Seen),
            "UNANSWERED" => return without(Flag::Answered),
            "UNDELETED" => return without(Flag::Deleted),
            "UNDRAFT" => return without(Flag::Draft),
            "UNFLAGGED" => return without(Flag::Flagged),
            "UNSEEN" => return without(Flag::Seen),
            // None is ever recent, as SELECT says.
            "ALL" | "OLD" => Query::all(),
            "NEW" | "RECENT" => Query::nothing(),
            "BCC" => Query::address(AddressField::Bcc, &self.text()?),
            "CC" => Query::address(AddressField::Cc, &self.text()?),
            "FROM" => Query::address(AddressField::From, &self.text()?),
            "TO" => Query::address(AddressField::To, &self.text()?),
            "SUBJECT" => Query::subject(&self.text()?),
            "BODY" => Query::body(&self.text()?),
            "TEXT" => Query::anywhere(&self.text()?),
            "HEADER" => {
                self.rest.space()?;
                let name = self.rest.astring_bytes()?;
                return Some(SearchKey::header(&name, &self.text()?));
            }
            "BEFORE" => Query::received(Days::Before(self.day()?)),
            "ON" => Query::received(Days::On(self.day()?)),
            "SINCE" => Query::received(Days::Since(self.day()?)),
            "SENTBEFORE" => Query::sent(Days::Before(self.day()?)),
            "SENTON" => Query::sent(Days::On(self.day()?)),
            "SENTSINCE" => Query::sent(Days::Since(self.day()?)),
            "LARGER" => Query::larger(self.size()?),
            "SMALLER" => Query::smaller(self.size()?),
            "MODSEQ" => Query::changed_since(self.modseq()?),
            "KEYWORD" => return self.keyword(),
            "UNKEYWORD" => return self.keyword().map(SearchKey::denied),
            _ => return None,
        };
        Some(SearchKey::Is(query))
    }

    /// A text, which is in UTF-8 whatever charset is named: US-ASCII is a part
    /// of it.
    fn text(&mut self) -> Option<String> {
        self.rest.space()?;
        let text = String::from_utf8(self.rest.astring_bytes()?).ok()?;
        self.text_bytes += text.len();
        Some(text)
    }

    fn day(&mut self) -> Option<Day> {
        self.rest.space()?;
        let (day, month, year) = self.rest.date()?;
        Day::from_date(year, month, day)
    }

    fn size(&mut self) -> Option<u64> {
        self.rest.space()?;
        self.rest.long_number()
    }

    /// A MODSEQ, 0 included. What comes before it says which flag it is that of:
    /// a message has one for all of them, so it changes nothing (RFC 7162,
    /// section 3.1.5).
    fn modseq(&mut self) -> Option<u64> {
        self.has_modseq = true;
        self.rest.space()?;
        let mut after = self.rest;
        if after.entry_name().is_some() {
            after.space()?;
            let of = after.atom()?;
            ["PRIV", "SHARED", "ALL"]
                .iter()
                .find(|known| of.eq_ignore_ascii_case(known))?;
            after.space()?;
            self.rest = after;
        }
        self.rest.long_number()
    }

    fn keyword(&mut self) -> Option<SearchKey> {
        self.rest.space()?;
        self.rest.atom().map(SearchKey::keyword)
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{IMAP_SET_RANGES_MAX, KEYWORD_MAX_BYTES};

    use super::*;

    fn read_bytes(arguments: &[u8]) -> Option<Search> {
        let command = [b" ", arguments, b"\r\n"].concat();
        Search::read(Scanner::new(&command), false)
    }

    fn read(arguments: &str) -> Option<Search> {
        read_bytes(arguments.as_bytes())
    }

    fn key(arguments: &str) -> SearchKey {
        let search = read(arguments).unwrap_or_else(|| panic!("{arguments}"));
        search
            .key
            .unwrap_or_else(|why| panic!("{arguments}: {why:?}"))
    }

    fn is(query: Query) -> SearchKey {
        SearchKey::Is(query)
    }

    fn numbers(first: u32, last: Option<u32>, by_uid: bool) -> SearchKey {
        let set = NumberSet::of([(Some(first), last)]).expect("one range");
        SearchKey::Numbers { set, by_uid }
    }

    #[test]
    fn each_condition_is_read_in_any_case() {
        let day = Day::from_date(2026, 2, 1).expect("a day");
        let keyword = Keyword::new("work").expect("an atom");
        let list_id = HeaderName::new("List-Id").expect("a name");
        for (arguments, expected) in [
            ("ALL", is(Query::all())),
            ("old", is(Query::all())),
            ("RECENT", is(Query::nothing())),
            ("New", is(Query::nothing())),
            ("SEEN", is(Query::flag(Flag::Seen))),
            ("UNSEEN", is(Query::flag(Flag::Seen)).denied()),
            ("ANSWERED", is(Query::flag(Flag::Answered))),
            ("UNANSWERED", is(Query::flag(Flag::Answered)).denied()),
            ("DELETED", is(Query::flag(Flag::Deleted))),
            ("UNDELETED", is(Query::flag(Flag::Deleted)).denied()),
            ("DRAFT", is(Query::flag(Flag::Draft))),
            ("UNDRAFT", is(Query::flag(Flag::Draft)).denied()),
            ("FLAGGED", is(Query::flag(Flag::Flagged))),
            ("UNFLAGGED", is(Query::flag(Flag::Flagged)).denied()),
            ("KEYWORD Work", is(Query::keyword(keyword.clone()))),
            ("UNKEYWORD Work", is(Query::keyword(keyword)).denied()),
            ("FROM a", is(Query::address(AddressField::From, "a"))),
            ("to \"a b\"", is(Query::address(AddressField::To, "a b"))),
            (
                "CC {3}\r\na\"b",
                is(Query::address(AddressField::Cc, "a\"b")),
            ),
            ("BCC {0+}\r\n", is(Query::all())),
            (
                "SUBJECT \"\u{e9}t\u{e9}\"",
                is(Query::subject("\u{e9}t\u{e9}")),
            ),
            ("BODY NOT", is(Query::body("NOT"))),
            ("TEXT 1:3", is(Query::anywhere("1:3"))),
            ("HEADER List-ID \"x\"", is(Query::header(list_id, "x"))),
            ("HEADER \"a b\" \"\"", is(Query::nothing())),
            ("HEADER {2}\r\na: b", is(Query::nothing())),
            ("BEFORE 1-Feb-2026", is(Query::received(Days::Before(day)))),
            ("ON 01-feb-2026", is(Query::received(Days::On(day)))),
            (
                "SINCE \"1-FEB-2026\"",
                is(Query::received(Days::Since(day))),
            ),
            ("SENTBEFORE 1-Feb-2026", is(Query::sent(Days::Before(day)))),
            ("SENTON 1-Feb-2026", is(Query::sent(Days::On(day)))),
            ("SENTSINCE 1-Feb-2026", is(Query::sent(Days::Since(day)))),
            ("LARGER 5000000000", is(Query::larger(5_000_000_000))),
            ("SMALLER 0", is(Query::smaller(0))),
            ("MODSEQ 0", is(Query::changed_since(0))),
            (
                "modseq 18446744073709551615",
                is(Query::changed_since(u64::MAX)),
            ),
            (
                "MODSEQ \"/flags/\\\\draft\" all 7",
                is(Query::changed_since(7)),
            ),
            (
                "MODSEQ \"/Flags/$junk\" Priv 7",
                is(Query::changed_since(7)),
            ),
            (
                "MODSEQ \"/flags/\\\\Later\" shared 7",
                is(Query::changed_since(7)),
            ),
            ("7:*", numbers(7, None, false)),
            ("uid 9:7", numbers(7, Some(9), true)),
        ] {
            assert_eq!(key(arguments), expected, "{arguments}");
        }
    }

    #[test]
    fn a_keyword_the_server_cannot_keep_is_on_no_message() {
        for name in ["$seen", "$Flagged", &"x".repeat(KEYWORD_MAX_BYTES + 1)] {
            assert_eq!(key(&format!("KEYWORD {name}")), is(Query::nothing()));
            let denied = key(&format!("UNKEYWORD {name}"));
            assert_eq!(denied, is(Query::nothing()).denied());
        }
        assert_ne!(key("KEYWORD $forwarded"), is(Query::nothing()));
    }

    #[test]
    fn conditions_are_put_together() {
        let (seen, draft) = (is(Query::flag(Flag::Seen)), is(Query::flag(Flag::Draft)));
        let both = SearchKey::All(vec![seen.clone(), draft.clone()]);
        let either = SearchKey::Either(Box::new([seen.clone(), draft.clone()]));
        for (arguments, expected) in [
            ("SEEN DRAFT", both.clone()),
            ("(SEEN DRAFT)", both.clone()),
            ("((SEEN) ((DRAFT)))", both.clone()),
            ("OR SEEN DRAFT", either.clone()),
            ("OR (SEEN) DRAFT", either.clone()),
            ("NOT NOT SEEN", seen),
            ("NOT (SEEN DRAFT)", both.clone().denied()),
            ("NOT SEEN DRAFT", {
                let unseen = is(Query::flag(Flag::Seen)).denied();
                SearchKey::All(vec![unseen, draft.clone()])
            }),
            ("OR OR SEEN DRAFT DRAFT", {
                SearchKey::Either(Box::new([either, draft]))
            }),
        ] {
            assert_eq!(key(arguments), expected, "{arguments}");
        }
    }

    #[test]
    fn what_is_told_is_what_is_asked_for() {
        let none = Returns::default();
        for (options, expected) in [
            ("()", Returns { all: true, ..none }),
            ("(all)", Returns { all: true, ..none }),
            ("(SAVE)", Returns { save: true, ..none }),
            (
                "(MIN max MIN)",
                Returns {
                    min: true,
                    max: true,
                    ..none
                },
            ),
            (
                "(COUNT SAVE)",
                Returns {
                    count: true,
                    save: true,
                    ..none
                },
            ),
        ] {
            let search = read(&format!("RETURN {options} CHARSET utf-8 ALL"));
            let search = search.unwrap_or_else(|| panic!("{options}"));
            assert_eq!(search.returns, Some(expected), "{options}");
            assert!(search.names_charset);
            assert_eq!(search.saves(), expected.save);
        }
        let plain = read("ALL").expect("well formed");
        assert_eq!((plain.returns, plain.names_charset), (None, false));
    }

    #[test]
    fn a_condition_on_the_modseq_is_noticed_wherever_it_is() {
        for (arguments, expected) in [
            ("SEEN LARGER 5", false),
            ("KEYWORD MODSEQ", false),
            ("MODSEQ 5", true),
            ("SEEN (DRAFT NOT MODSEQ 5)", true),
            ("OR SEEN MODSEQ 5", true),
        ] {
            assert_eq!(read(arguments).expect("read").tells_modseq, expected);
        }
    }

    #[test]
    fn the_texts_are_counted_together() {
        for (arguments, length) in [
            ("SEEN 1:3", 0),
            ("OR FROM abc (NOT TEXT {2}\r\n\u{e9})", 5),
            ("HEADER List-Id abcd", 4),
            ("CHARSET x TEXT abc", 0),
        ] {
            assert_eq!(read(arguments).expect("read").text_bytes, length);
        }
    }

    #[test]
    fn a_text_is_read_in_the_two_charsets_there_are() {
        for charset in ["US-ASCII", "\"us-ascii\"", "UTF-8", "{5}\r\nutf-8"] {
            let search = read(&format!("CHARSET {charset} SUBJECT a"));
            assert_eq!(search.expect("read").key, Ok(is(Query::subject("a"))));
        }
        // Whatever its texts are.
        let latin = read_bytes(b"CHARSET ISO-8859-1 SUBJECT {3}\r\n\xe9t\xe9");
        assert_eq!(latin.expect("read").key, Err(Refused::UnknownCharset));
        assert_eq!(read_bytes(b"CHARSET UTF-8 SUBJECT {3}\r\n\xe9t\xe9"), None);
        assert_eq!(read_bytes(b"SUBJECT {3}\r\n\xe9t\xe9"), None);
    }

    #[test]
    fn a_search_that_asks_for_too_much_is_told_apart_from_a_mistake() {
        let refused = |arguments: &str| read(arguments).expect("well formed").key;
        let many = |count: usize| vec!["1"; count].join(" ");
        assert!(refused(&many(QUERY_KEYS_MAX)).is_ok());
        assert_eq!(refused(&many(QUERY_KEYS_MAX + 1)), Err(Refused::TooMuch));
        for (before, after) in [("(", ")"), ("NOT ", ""), ("OR 1 ", "")] {
            let nested = |depth: usize| {
                let (before, after) = (before.repeat(depth - 1), after.repeat(depth - 1));
                refused(&format!("{before}SEEN{after}"))
            };
            assert!(nested(IMAP_SEARCH_DEPTH_MAX).is_ok(), "{before}");
            let too_deep = nested(IMAP_SEARCH_DEPTH_MAX + 1);
            assert_eq!(too_deep, Err(Refused::TooMuch), "{before}");
        }
        // As deep as the longest command goes.
        assert_eq!(refused(&"(".repeat(60_000)), Err(Refused::TooMuch));
        let ranges = |count: usize| {
            let numbers: Vec<_> = (1..=count).map(|number| (2 * number).to_string()).collect();
            refused(&format!("UID {}", numbers.join(",")))
        };
        assert!(ranges(IMAP_SET_RANGES_MAX).is_ok());
        assert_eq!(ranges(IMAP_SET_RANGES_MAX + 1), Err(Refused::TooMuch));
    }

    #[test]
    fn what_is_malformed_is_no_search() {
        for arguments in [
            "",
            "NEVER",
            "SEEN ",
            "SEEN  DRAFT",
            "()",
            "(SEEN",
            "SEEN)",
            "(SEEN )",
            "NOT",
            "OR SEEN",
            "OR (SEEN DRAFT)",
            "FROM",
            "SUBJECT a b",
            "HEADER a",
            "KEYWORD \\Seen",
            "KEYWORD \"a\"",
            "0",
            "1,",
            "$,1",
            "UID",
            "UID SEEN",
            "MODSEQ",
            "MODSEQ x",
            "MODSEQ -1",
            "MODSEQ 18446744073709551616",
            "MODSEQ \"/flags/a\" 5",
            "MODSEQ \"/flags/a\" all",
            "MODSEQ \"/flags/a\" any 5",
            "MODSEQ \"/flags/\" all 5",
            "MODSEQ \"/flags/\\a\" all 5",
            "MODSEQ \"/flags/a b\" all 5",
            "MODSEQ \"/labels/a\" all 5",
            "MODSEQ /flags/a all 5",
            "MODSEQ \"/flags/a\"  all 5",
            "LARGER -1",
            "LARGER 99999999999999999999",
            "BEFORE 30-Feb-2026",
            "BEFORE 29-Feb-2026",
            "BEFORE 31-Apr-2026",
            "BEFORE 0-Jan-2026",
            "BEFORE 001-Jan-2026",
            "BEFORE 1-Jan-26",
            "BEFORE 1-Jan-02026",
            "BEFORE 1-Janu-2026",
            "BEFORE 1-1-2026",
            "BEFORE +1-Jan-2026",
            "BEFORE 1-Jan",
            "BEFORE 1-Jan-2026-1",
            "BEFORE \"1-Jan-2026",
            "BEFORE 2026-01-01",
            "RETURN ALL",
            "RETURN (MIN)",
            "RETURN (MIN)ALL",
            "RETURN (NEVER) ALL",
            "RETURN (PARTIAL 1:5) ALL",
            "RETURN (MIN  MAX) ALL",
            "CHARSET UTF-8",
            "CHARSET UTF-8 RETURN (MIN) ALL",
            "CHARSET",
            "TEXT {1}\r\n\0",
        ] {
            assert_eq!(read(arguments), None, "{arguments}");
        }
        assert!(read("BEFORE 29-Feb-2028").is_some());
    }

    /// `$` alone, or the last of a set.
    #[test]
    fn the_result_that_was_saved_is_a_set() {
        for (arguments, is_number, by_uid) in [
            ("$", false, false),
            ("UID $", false, true),
            ("4,$", true, false),
        ] {
            let mut set = NumberSet::of(is_number.then_some((Some(4), Some(4))));
            set.as_mut().expect("few").add_saved();
            let set = set.expect("few");
            assert_eq!(key(arguments), SearchKey::Numbers { set, by_uid });
        }
    }
}

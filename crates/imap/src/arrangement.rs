//! What a `SORT` or a `THREAD` asks for (RFC 5256): a search, and the order its
//! result is told in.

use tabellarius_search::{SortBy, SortKey};

use crate::scanner::Scanner;
use crate::search::Search;

/// A `SORT` or a `THREAD`, or one of them by UIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrange {
    /// How the messages are told.
    pub order: Order,
    /// Which ones. Its charset is always named, and nothing of it is saved.
    pub search: Search,
}

/// The order of the messages found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Order {
    /// By these keys, each once: one that comes again finds nothing to decide.
    By(Vec<SortBy>),
    /// By Conversation: `REFERENCES`, the one algorithm there is.
    Conversations,
}

impl Arrange {
    /// Reads what follows `SORT`.
    pub(crate) fn read_sort(mut rest: Scanner<'_>, by_uid: bool) -> Option<Self> {
        rest.space()?;
        let mut by: Vec<SortBy> = Vec::new();
        let count = rest.list(|rest| {
            let mut name = rest.atom()?;
            let is_reversed = name.eq_ignore_ascii_case("REVERSE");
            if is_reversed {
                rest.space()?;
                name = rest.atom()?;
            }
            let key = key_named(name)?;
            if by.iter().all(|by| by.key != key) {
                by.push(SortBy { key, is_reversed });
            }
            Some(())
        })?;
        if count == 0 {
            return None;
        }
        Self::read(rest, by_uid, Order::By(by))
    }

    /// Reads what follows `THREAD`.
    pub(crate) fn read_thread(mut rest: Scanner<'_>, by_uid: bool) -> Option<Self> {
        rest.space()?;
        if !rest.atom()?.eq_ignore_ascii_case("REFERENCES") {
            return None;
        }
        Self::read(rest, by_uid, Order::Conversations)
    }

    fn read(mut rest: Scanner<'_>, by_uid: bool, order: Order) -> Option<Self> {
        rest.space()?;
        let search = Search::read_in_charset(rest, by_uid)?;
        Some(Self { order, search })
    }
}

fn key_named(name: &str) -> Option<SortKey> {
    Some(match name.to_ascii_uppercase().as_str() {
        "ARRIVAL" => SortKey::Arrival,
        "CC" => SortKey::Cc,
        "DATE" => SortKey::Date,
        "FROM" => SortKey::From,
        "SIZE" => SortKey::Size,
        "SUBJECT" => SortKey::Subject,
        "TO" => SortKey::To,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use tabellarius_query::Query;

    use super::*;
    use crate::search::{Refused, SearchKey};

    fn sort(arguments: &str) -> Option<Arrange> {
        let command = format!(" {arguments}\r\n");
        Arrange::read_sort(Scanner::new(command.as_bytes()), false)
    }

    fn thread(arguments: &str) -> Option<Arrange> {
        let command = format!(" {arguments}\r\n");
        Arrange::read_thread(Scanner::new(command.as_bytes()), true)
    }

    fn by(keys: &[(SortKey, bool)]) -> Order {
        let by = keys
            .iter()
            .map(|&(key, is_reversed)| SortBy { key, is_reversed });
        Order::By(by.collect())
    }

    #[test]
    fn each_key_is_read_in_any_case_and_once() {
        for (keys, expected) in [
            ("(ARRIVAL)", by(&[(SortKey::Arrival, false)])),
            (
                "(cc Date from)",
                by(&[
                    (SortKey::Cc, false),
                    (SortKey::Date, false),
                    (SortKey::From, false),
                ]),
            ),
            (
                "(REVERSE SIZE subject reverse TO)",
                by(&[
                    (SortKey::Size, true),
                    (SortKey::Subject, false),
                    (SortKey::To, true),
                ]),
            ),
            (
                "(DATE REVERSE DATE TO DATE)",
                by(&[(SortKey::Date, false), (SortKey::To, false)]),
            ),
        ] {
            let read = sort(&format!("{keys} UTF-8 ALL")).expect(keys);
            assert_eq!(read.order, expected, "{keys}");
            assert_eq!(read.search.key, Ok(SearchKey::Is(Query::all())));
            assert!(!read.search.by_uid && read.search.returns.is_none());
        }
    }

    #[test]
    fn the_charset_is_named_before_the_keys() {
        for charset in ["utf-8", "\"US-ASCII\"", "{5+}\r\nUTF-8"] {
            let read = thread(&format!("references {charset} SUBJECT a")).expect(charset);
            assert_eq!(read.order, Order::Conversations);
            assert_eq!(read.search.key, Ok(SearchKey::Is(Query::subject("a"))));
            assert!(read.search.by_uid);
        }
        for read in [sort("(DATE) KOI8-R ALL"), thread("REFERENCES KOI8-R ALL")] {
            let search = read.expect("well formed").search;
            assert_eq!(search.key, Err(Refused::UnknownCharset));
        }
    }

    #[test]
    fn what_is_malformed_is_neither() {
        for arguments in [
            "",
            "DATE UTF-8 ALL",
            "() UTF-8 ALL",
            "(DATE)",
            "(DATE) UTF-8",
            "(DATE)UTF-8 ALL",
            "(DATE UTF-8 ALL",
            "(DATE  TO) UTF-8 ALL",
            "(REVERSE) UTF-8 ALL",
            "(REVERSE REVERSE DATE) UTF-8 ALL",
            "(DISPLAYFROM) UTF-8 ALL",
            "(DATE) UTF-8 RETURN (MIN) ALL",
            "RETURN (MIN) (DATE) UTF-8 ALL",
        ] {
            assert_eq!(sort(arguments), None, "{arguments}");
        }
        for arguments in [
            "",
            "REFERENCES",
            "REFERENCES UTF-8",
            "REFERENCES ALL",
            "ORDEREDSUBJECT UTF-8 ALL",
            "REFS UTF-8 ALL",
            "(REFERENCES) UTF-8 ALL",
        ] {
            assert_eq!(thread(arguments), None, "{arguments}");
        }
    }
}

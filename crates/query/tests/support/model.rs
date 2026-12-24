//! A second reading of searches, without any of the simplifications of the
//! crate: shared by its tests and by its fuzz target.
//!
//! The bytes of an input are a program that builds conditions on a stack, as
//! a parser would. Each is built twice, as a [`Tree`] that is kept as it is
//! written and as a [`Query`], and both are asked about a few messages.

use tabellarius_query::{
    AddressField, Day, Days, Flag, HeaderName, Key, Keyword, LimitPassed, Number, NumberSet, Query,
    TextField, Uid, UidSet,
};
use tabellarius_types::limits::{QUERY_DEPTH_MAX, QUERY_KEYS_MAX, QUERY_TEXT_KEYS_MAX};
use tabellarius_types::text::shows_nothing;

/// Steps past this many are not read: what is built is then far over each
/// limit, and a tree is walked by recursion.
const STEPS_MAX: usize = 1_024;

/// Texts worth searching in [`MAILS`]; others come from the bytes.
pub const TEXTS: &[&str] = &[
    "",
    "-",
    "cœur",
    "coeur",
    "straße",
    "ann@example.com",
    "plan",
    "\" OR *",
    "p\u{200b}la\u{ad}n",
    "\u{200b}",
    "the\u{2800}plan",
];

const HEADERS: &[&str] = &["From", "TO", "cc", "Bcc", "Subject", "List-Id"];
const KEYWORDS: &[&str] = &["$Junk", "$forwarded"];
const FLAGS: &[Flag] = &[
    Flag::Seen,
    Flag::Answered,
    Flag::Flagged,
    Flag::Deleted,
    Flag::Draft,
];

struct Mail {
    uid: u32,
    modseq: u64,
    flags: &'static [Flag],
    keywords: &'static [&'static str],
    received_at: i64,
    /// With the minutes the clock of the sender is east of UTC.
    sent_at: Option<(i64, i32)>,
    size: u64,
    /// In the order of [`HEADERS`].
    headers: [Option<&'static str>; HEADERS.len()],
    body: &'static str,
    attachment: &'static str,
}

const DAY: i64 = 86_400;

/// The Mailbox of the session, by UID.
const MAILS: &[Mail] = &[
    Mail {
        uid: 2,
        modseq: 5,
        flags: &[Flag::Seen, Flag::Draft],
        keywords: &["$junk"],
        received_at: DAY,
        sent_at: Some((DAY - 1, 60)),
        size: 3,
        headers: [
            Some("ann@example.com"),
            Some("bob@example.org"),
            None,
            None,
            Some("The plan"),
            None,
        ],
        body: "the co\u{ad}eur of the plan",
        attachment: "",
    },
    Mail {
        uid: 3,
        modseq: 90,
        flags: &[Flag::Answered, Flag::Deleted],
        keywords: &[],
        received_at: 3 * DAY - 1,
        sent_at: None,
        size: 4,
        headers: [
            Some("bob"),
            None,
            Some("ann@example.com"),
            Some("eve"),
            Some("Straße"),
            Some("plan"),
        ],
        body: "",
        attachment: "cœur.pdf",
    },
    Mail {
        uid: 7,
        modseq: 6,
        flags: &[],
        keywords: &["$forwarded", "$junk"],
        received_at: -1,
        sent_at: Some((2 * DAY, -1)),
        size: 200,
        headers: [None, None, None, Some(""), None, Some("")],
        body: "strasse",
        attachment: "plan.txt",
    },
    Mail {
        uid: 9,
        modseq: 200,
        flags: &[Flag::Flagged],
        keywords: &[],
        received_at: 0,
        sent_at: Some((0, 0)),
        size: 0,
        headers: [Some("-"), Some("\" OR *"), None, None, Some("a"), None],
        body: "\u{e9}t\u{e9} 1",
        attachment: "",
    },
];

/// The text a text field reads, as a client understands it.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// By the place in [`HEADERS`].
    Header(usize),
    Body,
    Anywhere,
    AttachmentName,
}

/// A search as it is written.
#[derive(Debug)]
enum Tree {
    All,
    Flag(Flag),
    Keyword(&'static str),
    Received(Days),
    Sent(Days),
    Larger(u64),
    Smaller(u64),
    ChangedSince(u64),
    /// Zero is `*`.
    Numbers {
        are_uids: bool,
        ranges: Vec<(u32, u32)>,
    },
    Text(Place, String),
    And(Vec<Tree>),
    Or(Vec<Tree>),
    Not(Box<Tree>),
}

fn folded(text: &str) -> String {
    let mut text = text
        .replace(['\u{2800}', '\u{3164}', '\u{ffa0}'], " ")
        .replace(shows_nothing, "")
        .to_lowercase();
    for (letter, two) in [
        ("œ", "oe"),
        ("æ", "ae"),
        ("ǽ", "ae"),
        ("ǣ", "ae"),
        ("ß", "ss"),
    ] {
        text = text.replace(letter, two);
    }
    text
}

/// Whether `text` is in one of `places`: never when nothing of it is seen. The
/// index looks for words; which ones is no matter here, only that both readings
/// do the same.
fn is_in(places: &[&str], text: &str) -> bool {
    let text = folded(text);
    !text.is_empty() && places.iter().any(|place| folded(place).contains(&text))
}

impl Mail {
    fn everything(&self) -> Vec<&'static str> {
        // The last header has no column in the index.
        let known = &self.headers[..HEADERS.len() - 1];
        let headers = known.iter().copied().flatten();
        headers.chain([self.body, self.attachment]).collect()
    }

    /// The day `seconds` are in, on a clock that many minutes east of UTC.
    fn is_on(days: Days, seconds: i64, offset: i32) -> bool {
        let start = |day: Day| day.start_unix_seconds();
        let at = seconds + i64::from(offset) * 60;
        match days {
            Days::Before(day) => at < start(day),
            Days::On(day) => (start(day)..start(day) + DAY).contains(&at),
            Days::Since(day) => at >= start(day),
        }
    }

    fn is_sent_on(&self, days: Days) -> bool {
        self.sent_at
            .is_some_and(|(at, offset)| Self::is_on(days, at, offset))
    }

    fn is_in_tree(&self, tree: &Tree) -> bool {
        match tree {
            Tree::All => true,
            Tree::Flag(flag) => self.flags.contains(flag),
            Tree::Keyword(keyword) => self
                .keywords
                .iter()
                .any(|one| one.eq_ignore_ascii_case(keyword)),
            Tree::Received(days) => Self::is_on(*days, self.received_at, 0),
            Tree::Sent(days) => self.is_sent_on(*days),
            Tree::Larger(size) => self.size > *size,
            Tree::Smaller(size) => self.size < *size,
            Tree::ChangedSince(modseq) => self.modseq >= *modseq,
            Tree::Numbers { are_uids, ranges } => {
                let place = MAILS.iter().position(|mail| mail.uid == self.uid);
                let place = 1 + place.expect("a message of the session") as u32;
                let (number, last) = if *are_uids {
                    (self.uid, MAILS[MAILS.len() - 1].uid)
                } else {
                    (place, MAILS.len() as u32)
                };
                let end = |end: u32| if end == 0 { last } else { end };
                ranges.iter().any(|&(one, other)| {
                    let (one, other) = (end(one), end(other));
                    one <= number && number <= other || other <= number && number <= one
                })
            }
            Tree::Text(Place::Header(header), text) if text.is_empty() => {
                self.headers[*header].is_some()
            }
            Tree::Text(_, text) if text.is_empty() => true,
            Tree::Text(place, text) => match place {
                Place::Header(header) => is_in(self.headers[*header].as_slice(), text),
                Place::Body => is_in(&[self.body, self.attachment], text),
                Place::Anywhere => is_in(&self.everything(), text),
                Place::AttachmentName => is_in(&[self.attachment], text),
            },
            Tree::And(trees) => trees.iter().all(|tree| self.is_in_tree(tree)),
            Tree::Or(trees) => trees.iter().any(|tree| self.is_in_tree(tree)),
            Tree::Not(tree) => !self.is_in_tree(tree),
        }
    }

    fn is_in_query(&self, query: &Query) -> bool {
        let header = |name: &str| {
            let mut names = HEADERS.iter();
            let place = names.position(|header| header.eq_ignore_ascii_case(name));
            self.headers[place.expect("a header of the model")]
        };
        match query.key() {
            Key::All => true,
            Key::Nothing => false,
            Key::Flag(flag) => self.flags.contains(flag),
            Key::Keyword(keyword) => self.keywords.contains(&keyword.as_str()),
            Key::Received(days) => days.contains(Day::at(self.received_at, 0)),
            Key::Sent(days) => self
                .sent_at
                .is_some_and(|(at, offset)| days.contains(Day::at(at, offset))),
            Key::Larger(size) => self.size > *size,
            Key::Smaller(size) => self.size < *size,
            Key::ChangedSince(modseq) => self.modseq >= *modseq,
            Key::Uids(uids) => uids.contains(Uid::new(self.uid).expect("not zero")),
            Key::Text(field, text) => {
                let text = text.as_str();
                match field {
                    TextField::Address(AddressField::From) => {
                        is_in(header("from").as_slice(), text)
                    }
                    TextField::Address(AddressField::To) => is_in(header("to").as_slice(), text),
                    TextField::Address(AddressField::Cc) => is_in(header("cc").as_slice(), text),
                    TextField::Address(AddressField::Bcc) => is_in(header("bcc").as_slice(), text),
                    TextField::Subject => is_in(header("subject").as_slice(), text),
                    TextField::Body => is_in(&[self.body, self.attachment], text),
                    TextField::Anywhere => is_in(&self.everything(), text),
                    TextField::AttachmentName => is_in(&[self.attachment], text),
                    TextField::Header(name) if text.is_empty() => header(name.as_str()).is_some(),
                    TextField::Header(name) => is_in(header(name.as_str()).as_slice(), text),
                }
            }
            Key::And(queries) => queries.iter().all(|query| self.is_in_query(query)),
            Key::Or(queries) => queries.iter().any(|query| self.is_in_query(query)),
            Key::Not(query) => !self.is_in_query(query),
        }
    }
}

/// What the limits count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Size {
    keys: usize,
    text_keys: usize,
    depth: usize,
}

impl Size {
    fn of_list(inner: impl Iterator<Item = Self>) -> Self {
        let none = Self {
            keys: 0,
            text_keys: 0,
            depth: 0,
        };
        let all = inner.fold(none, |all, one| Self {
            keys: all.keys + one.keys,
            text_keys: all.text_keys + one.text_keys,
            depth: all.depth.max(one.depth),
        });
        Self {
            depth: all.depth + 1,
            ..all
        }
    }

    fn of_tree(tree: &Tree) -> Self {
        match tree {
            Tree::And(trees) | Tree::Or(trees) => Self::of_list(trees.iter().map(Self::of_tree)),
            Tree::Not(tree) => Self::of_list(std::iter::once(Self::of_tree(tree))),
            _ => Self {
                keys: 1,
                text_keys: usize::from(matches!(tree, Tree::Text(..))),
                depth: 1,
            },
        }
    }

    /// Checks on the way that nothing is left to simplify.
    fn of_query(query: &Query) -> Self {
        let inner = match query.key() {
            Key::And(queries) | Key::Or(queries) => {
                assert!(queries.len() > 1, "a list of one: {query:?}");
                &queries[..]
            }
            Key::Not(inner) => std::slice::from_ref(&**inner),
            key => {
                return Self {
                    keys: 1,
                    text_keys: usize::from(matches!(key, Key::Text(..))),
                    depth: 1,
                };
            }
        };
        let kind = std::mem::discriminant(query.key());
        for one in inner {
            assert!(!matches!(one.key(), Key::All | Key::Nothing), "{query:?}");
            assert_ne!(kind, std::mem::discriminant(one.key()), "{query:?}");
        }
        Self::of_list(inner.iter().map(Self::of_query))
    }
}

/// The bytes of a program that are not read yet. Zeros follow the last one.
struct Program<'x>(&'x [u8]);

impl Program<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        byte
    }

    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[usize::from(self.byte()) % list.len()]
    }

    fn days(&mut self) -> Days {
        let kind = self.of(&[Days::Before, Days::On, Days::Since]);
        // From two days before the first message on.
        let day = i64::from(self.byte() % 8) - 2;
        kind(Day::at(day * DAY, 0))
    }

    fn text(&mut self) -> String {
        let byte = usize::from(self.byte());
        if let Some(text) = TEXTS.get(byte) {
            return (*text).to_owned();
        }
        let (text, rest) = self.0.split_at(self.0.len().min(byte % 16));
        self.0 = rest;
        String::from_utf8_lossy(text).into_owned()
    }

    fn ranges(&mut self) -> Vec<(u32, u32)> {
        let count = self.byte() % 4;
        let end = |byte: u8| match byte {
            u8::MAX => u32::MAX,
            byte => u32::from(byte % 12),
        };
        (0..count)
            .map(|_| (end(self.byte()), end(self.byte())))
            .collect()
    }

    /// The next condition that holds no other, by its `step`.
    fn condition(&mut self, step: u8) -> (Tree, Query) {
        match step {
            0 => (Tree::All, Query::all()),
            1 => {
                let flag = self.of(FLAGS);
                (Tree::Flag(flag), Query::flag(flag))
            }
            2 => {
                let keyword = self.of(KEYWORDS);
                let query = Query::keyword(Keyword::new(keyword).expect("a keyword"));
                (Tree::Keyword(keyword), query)
            }
            3 => {
                let days = self.days();
                (Tree::Received(days), Query::received(days))
            }
            4 => {
                let days = self.days();
                (Tree::Sent(days), Query::sent(days))
            }
            5 => {
                let size = u64::from(self.byte());
                (Tree::Larger(size), Query::larger(size))
            }
            6 => {
                let size = u64::from(self.byte());
                (Tree::Smaller(size), Query::smaller(size))
            }
            7 | 8 => {
                let are_uids = step == 7;
                let ranges = self.ranges();
                let uids = resolved(&ranges, are_uids);
                (Tree::Numbers { are_uids, ranges }, Query::uids(uids))
            }
            9 => {
                let place = usize::from(self.byte()) % HEADERS.len();
                let text = self.text();
                let name = HeaderName::new(HEADERS[place]).expect("a name");
                let query = Query::header(name, &text);
                (Tree::Text(Place::Header(place), text), query)
            }
            10 => {
                let modseq = u64::from(self.byte());
                (Tree::ChangedSince(modseq), Query::changed_since(modseq))
            }
            _ => {
                type Search = fn(&str) -> Query;
                const PLACES: &[(Place, Search)] = &[
                    (Place::Body, Query::body),
                    (Place::Anywhere, Query::anywhere),
                    (Place::AttachmentName, Query::attachment_name),
                ];
                let (place, search) = self.of(PLACES);
                let text = self.text();
                let query = search(&text);
                (Tree::Text(place, text), query)
            }
        }
    }
}

fn resolved(ranges: &[(u32, u32)], are_uids: bool) -> UidSet {
    let session: Vec<Uid> = MAILS
        .iter()
        .map(|mail| Uid::new(mail.uid).expect("not zero"))
        .collect();
    let end = |end| Uid::new(end).map_or(Number::Last, Number::Is);
    let set: NumberSet = ranges
        .iter()
        .map(|&(one, other)| (end(one), end(other)))
        .collect();
    if are_uids {
        set.uids(&session)
    } else {
        set.sequence_numbers(&session)
    }
}

/// Steps that hold no other condition; those after them do.
const CONDITIONS: u8 = 12;
/// The step that joins as many conditions as its byte says, or fewer.
pub const AND: u8 = CONDITIONS;
/// The same for alternatives.
pub const OR: u8 = CONDITIONS + 1;
/// The step that denies the last condition.
pub const NOT: u8 = CONDITIONS + 2;
/// The step that searches a text in the body and in the attachment names: a
/// byte for the field and one for the text follow.
pub const TEXT: u8 = CONDITIONS - 1;
/// The step that asks for a flag, which a byte names.
pub const FLAG: u8 = 1;

/// Runs a program, and panics when something that must hold does not. All
/// that is left at its end is joined, as the keys of IMAP are.
pub fn check(bytes: &[u8]) -> Result<Query, LimitPassed> {
    let mut program = Program(bytes);
    let mut stack: Vec<(Tree, Result<Query, LimitPassed>)> = Vec::new();
    for _ in 0..STEPS_MAX {
        if program.0.is_empty() {
            break;
        }
        let step = program.byte() % (NOT + 1);
        let next = match step {
            AND | OR => {
                let count = usize::from(program.byte());
                let (trees, queries) = joined(&mut stack, count);
                if step == AND {
                    (Tree::And(trees), queries.and_then(Query::and))
                } else {
                    (Tree::Or(trees), queries.and_then(Query::or))
                }
            }
            NOT => match stack.pop() {
                Some((tree, query)) => (Tree::Not(Box::new(tree)), query.and_then(Query::denied)),
                None => continue,
            },
            step => {
                let (tree, query) = program.condition(step);
                (tree, Ok(query))
            }
        };
        stack.push(next);
    }
    let count = stack.len();
    let (trees, queries) = joined(&mut stack, count);
    let tree = Tree::And(trees);
    let query = queries.and_then(Query::and);
    match &query {
        Ok(query) => check_same(&tree, query),
        Err(limit) => {
            let size = Size::of_tree(&tree);
            let is_over = match limit {
                LimitPassed::Keys => size.keys > QUERY_KEYS_MAX,
                LimitPassed::TextKeys => size.text_keys > QUERY_TEXT_KEYS_MAX,
                LimitPassed::Depth => size.depth > QUERY_DEPTH_MAX,
            };
            assert!(is_over, "refused for {limit:?}: {size:?}");
        }
    }
    query
}

type Built = (Vec<Tree>, Result<Vec<Query>, LimitPassed>);

/// The last `count` conditions of the stack, or all there are.
fn joined(stack: &mut Vec<(Tree, Result<Query, LimitPassed>)>, count: usize) -> Built {
    let last = stack.split_off(stack.len().saturating_sub(count));
    let (trees, queries): (Vec<_>, Vec<_>) = last.into_iter().unzip();
    (trees, queries.into_iter().collect())
}

fn check_same(tree: &Tree, query: &Query) {
    let size = Size::of_query(query);
    assert!(size.keys <= QUERY_KEYS_MAX, "{size:?}");
    assert!(size.text_keys <= QUERY_TEXT_KEYS_MAX, "{size:?}");
    assert!(size.depth <= QUERY_DEPTH_MAX, "{size:?}");
    assert_eq!(query.searches_text(), size.text_keys > 0);
    let denied = query.clone().denied();
    assert_eq!(
        denied.is_err(),
        size.depth == QUERY_DEPTH_MAX && !matches!(query.key(), Key::Not(_))
    );
    for mail in MAILS {
        let is_found = mail.is_in_query(query);
        assert_eq!(
            is_found,
            mail.is_in_tree(tree),
            "{}: {tree:?} {query:?}",
            mail.uid
        );
        if let Ok(denied) = &denied {
            assert_ne!(
                is_found,
                mail.is_in_query(denied),
                "{}: {query:?}",
                mail.uid
            );
        }
    }
    if let Ok(denied) = denied {
        assert_eq!(denied.denied().as_ref(), Ok(query), "denied twice");
    }
}

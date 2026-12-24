//! The tree of conditions.

use tabellarius_types::limits::{QUERY_DEPTH_MAX, QUERY_KEYS_MAX, QUERY_TEXT_KEYS_MAX};

use crate::day::Day;
use crate::names::{HeaderName, Keyword};
use crate::numbers::UidSet;
use crate::text::SearchedText;

/// What a search asks of each message.
///
/// It is within [`QUERY_KEYS_MAX`], [`QUERY_TEXT_KEYS_MAX`] and
/// [`QUERY_DEPTH_MAX`]: nothing else gives one than the functions here, and
/// those that put several together check it.
///
/// It is also kept simple, without changing which messages it finds: a list in
/// a list of the same kind is one list, nothing is denied twice, and
/// [`Key::All`] and [`Key::Nothing`] stand alone or not at all. The limits
/// count what is left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    key: Key,
    cost: Cost,
}

/// One condition, or several put together.
///
/// Anybody may make one, but it is no [`Query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    /// Every message.
    All,
    /// No message.
    Nothing,
    /// The message has this flag.
    Flag(Flag),
    /// The message has this keyword.
    Keyword(Keyword),
    /// The day the message was received, in UTC.
    Received(Days),
    /// The day in the `Date` of the message, on the clock of its sender
    /// ([`Day::at`]). A message without one is on no day.
    Sent(Days),
    /// The message has more bytes than this.
    Larger(u64),
    /// The message has fewer bytes than this.
    Smaller(u64),
    /// The message came to the Mailbox or changed at this MODSEQ or after it
    /// (RFC 7162).
    ChangedSince(u64),
    /// The message is one of these, which are never none.
    Uids(UidSet),
    /// The message has this text there.
    Text(TextField, SearchedText),
    /// Each of these, two at least.
    And(Vec<Query>),
    /// One of these, two at least.
    Or(Vec<Query>),
    /// Not this.
    Not(Box<Query>),
}

/// A flag of the system (RFC 9051, section 2.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flag {
    /// `\Seen`.
    Seen,
    /// `\Answered`.
    Answered,
    /// `\Flagged`.
    Flagged,
    /// `\Deleted`, which belongs to the message in one Mailbox.
    Deleted,
    /// `\Draft`.
    Draft,
}

/// The days a search asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Days {
    /// Those before this one.
    Before(Day),
    /// This one.
    On(Day),
    /// This one and those after it.
    Since(Day),
}

impl Days {
    /// Whether `day` is one of them.
    ///
    /// ```
    /// use tabellarius_query::{Day, Days};
    ///
    /// let day = Day::at(0, 0);
    /// assert!(Days::Since(day).contains(day) && !Days::Before(day).contains(day));
    /// ```
    pub fn contains(self, day: Day) -> bool {
        match self {
            Self::Before(end) => day < end,
            Self::On(one) => day == one,
            Self::Since(start) => day >= start,
        }
    }
}

/// Where a text is searched.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TextField {
    /// The names and addresses of one header.
    Address(AddressField),
    /// The subject.
    Subject,
    /// The text of the message and the names of its attachments.
    Body,
    /// All that is searched: the headers of the other fields, the text and
    /// the names of the attachments.
    Anywhere,
    /// The names of the attachments.
    AttachmentName,
    /// A header that is none of the other fields, or any one with an empty
    /// text: then it is enough that the message has it.
    Header(HeaderName),
}

/// A header with addresses that a search names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressField {
    /// `From`.
    From,
    /// `To`.
    To,
    /// `Cc`.
    Cc,
    /// `Bcc`.
    Bcc,
}

impl TextField {
    /// The field a header has of its own, which the index holds.
    fn of_header(name: &HeaderName) -> Option<Self> {
        Some(match name.as_str() {
            "from" => Self::Address(AddressField::From),
            "to" => Self::Address(AddressField::To),
            "cc" => Self::Address(AddressField::Cc),
            "bcc" => Self::Address(AddressField::Bcc),
            "subject" => Self::Subject,
            _ => return None,
        })
    }
}

/// The limit that a query would pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitPassed {
    /// [`QUERY_KEYS_MAX`].
    #[error("a search has at most {QUERY_KEYS_MAX} conditions")]
    Keys,
    /// [`QUERY_TEXT_KEYS_MAX`].
    #[error("a search has at most {QUERY_TEXT_KEYS_MAX} conditions on a text")]
    TextKeys,
    /// [`QUERY_DEPTH_MAX`].
    #[error("a search has at most {QUERY_DEPTH_MAX} conditions one inside the other")]
    Depth,
}

/// What the limits count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cost {
    /// The conditions that hold no other.
    keys: usize,
    text_keys: usize,
    depth: usize,
}

impl Cost {
    /// One level above `below`.
    fn above(self) -> Result<Self, LimitPassed> {
        let depth = self.depth + 1;
        if depth > QUERY_DEPTH_MAX {
            return Err(LimitPassed::Depth);
        }
        Ok(Self { depth, ..self })
    }

    /// Both, side by side.
    fn beside(self, other: Self) -> Result<Self, LimitPassed> {
        let both = Self {
            keys: self.keys + other.keys,
            text_keys: self.text_keys + other.text_keys,
            depth: self.depth.max(other.depth),
        };
        if both.keys > QUERY_KEYS_MAX {
            return Err(LimitPassed::Keys);
        }
        if both.text_keys > QUERY_TEXT_KEYS_MAX {
            return Err(LimitPassed::TextKeys);
        }
        Ok(both)
    }
}

/// A list of conditions that is one condition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    And,
    Or,
}

impl Query {
    /// `key` alone, which holds no other.
    fn one(key: Key) -> Self {
        let text_keys = usize::from(matches!(key, Key::Text(..)));
        Self {
            key,
            cost: Cost {
                keys: 1,
                text_keys,
                depth: 1,
            },
        }
    }

    /// Every message.
    pub fn all() -> Self {
        Self::one(Key::All)
    }

    /// No message.
    pub fn nothing() -> Self {
        Self::one(Key::Nothing)
    }

    /// The messages with this flag.
    pub fn flag(flag: Flag) -> Self {
        Self::one(Key::Flag(flag))
    }

    /// The messages with this keyword.
    pub fn keyword(keyword: Keyword) -> Self {
        Self::one(Key::Keyword(keyword))
    }

    /// The messages received on these days, in UTC.
    pub fn received(days: Days) -> Self {
        Self::one(Key::Received(days))
    }

    /// The messages sent on these days, by the clock of the sender.
    pub fn sent(days: Days) -> Self {
        Self::one(Key::Sent(days))
    }

    /// The messages of more bytes than this.
    pub fn larger(bytes: u64) -> Self {
        Self::one(Key::Larger(bytes))
    }

    /// The messages of fewer bytes than this.
    pub fn smaller(bytes: u64) -> Self {
        Self::one(Key::Smaller(bytes))
    }

    /// The messages of this MODSEQ or a higher one: that of the last change of
    /// the message, whatever changed.
    pub fn changed_since(modseq: u64) -> Self {
        Self::one(Key::ChangedSince(modseq))
    }

    /// The messages with these UIDs. What a client writes, sequence numbers
    /// above all, is a [`NumberSet`](crate::NumberSet) first.
    pub fn uids(uids: UidSet) -> Self {
        if uids.is_empty() {
            return Self::nothing();
        }
        Self::one(Key::Uids(uids))
    }

    /// The messages with this text in the names and addresses of a header.
    ///
    /// Here as in the other fields, every message has an empty text, and none
    /// has a text without a letter or a digit, one of invisible characters
    /// included.
    pub fn address(field: AddressField, text: &str) -> Self {
        Self::text(TextField::Address(field), text)
    }

    /// The messages with this text in the subject.
    pub fn subject(text: &str) -> Self {
        Self::text(TextField::Subject, text)
    }

    /// The messages with this text in their own or in the name of an
    /// attachment.
    pub fn body(text: &str) -> Self {
        Self::text(TextField::Body, text)
    }

    /// The messages with this text anywhere.
    pub fn anywhere(text: &str) -> Self {
        Self::text(TextField::Anywhere, text)
    }

    /// The messages with this text in the name of an attachment.
    pub fn attachment_name(text: &str) -> Self {
        Self::text(TextField::AttachmentName, text)
    }

    /// The messages with this text in the header called `name`: with an empty
    /// text, those that have the header.
    ///
    /// A header that has a field of its own is searched there.
    ///
    /// ```
    /// use tabellarius_query::{HeaderName, Query};
    ///
    /// let subject = HeaderName::new("Subject")?;
    /// assert_eq!(Query::header(subject.clone(), "lunch"), Query::subject("lunch"));
    /// assert_ne!(Query::header(subject, ""), Query::all());
    /// # Ok::<(), tabellarius_query::NameError>(())
    /// ```
    pub fn header(name: HeaderName, text: &str) -> Self {
        if text.is_empty() {
            let text = SearchedText::new(text);
            return Self::one(Key::Text(TextField::Header(name), text));
        }
        let field = TextField::of_header(&name).unwrap_or(TextField::Header(name));
        Self::text(field, text)
    }

    fn text(field: TextField, text: &str) -> Self {
        if text.is_empty() {
            return Self::all();
        }
        let text = SearchedText::new(text);
        // An empty text asks a header whether it is there, which was not
        // asked: any other field does, for the text is refused in all.
        let field = match field {
            TextField::Header(_) if text.as_str().is_empty() => TextField::Anywhere,
            field => field,
        };
        Self::one(Key::Text(field, text))
    }

    /// The messages each of `queries` finds: all of them without any.
    ///
    /// # Errors
    ///
    /// [`LimitPassed`] as soon as those read so far are too many, whatever
    /// comes after them.
    pub fn and(queries: impl IntoIterator<Item = Self>) -> Result<Self, LimitPassed> {
        Self::list(List::And, queries)
    }

    /// The messages one of `queries` finds: none without any.
    ///
    /// # Errors
    ///
    /// Those of [`Query::and`].
    pub fn or(queries: impl IntoIterator<Item = Self>) -> Result<Self, LimitPassed> {
        Self::list(List::Or, queries)
    }

    fn list(list: List, queries: impl IntoIterator<Item = Self>) -> Result<Self, LimitPassed> {
        // What changes nothing in the list, and what is the whole of it.
        let (neutral, whole) = match list {
            List::And => (Key::All, Key::Nothing),
            List::Or => (Key::Nothing, Key::All),
        };
        let mut items: Vec<Self> = Vec::new();
        let mut cost: Option<Cost> = None;
        for query in queries {
            if query.key == neutral {
                continue;
            }
            if query.key == whole {
                return Ok(query);
            }
            let mut add = |item: Self| {
                cost = Some(match cost {
                    Some(cost) => cost.beside(item.cost)?,
                    None => item.cost,
                });
                items.push(item);
                Ok(())
            };
            match query.key {
                Key::And(inner) if list == List::And => inner.into_iter().try_for_each(add)?,
                Key::Or(inner) if list == List::Or => inner.into_iter().try_for_each(add)?,
                key => add(Self { key, ..query })?,
            }
        }
        let Some(cost) = cost else {
            return Ok(Self::one(neutral));
        };
        if items.len() == 1
            && let Some(alone) = items.pop()
        {
            return Ok(alone);
        }
        Ok(Self {
            cost: cost.above()?,
            key: match list {
                List::And => Key::And(items),
                List::Or => Key::Or(items),
            },
        })
    }

    /// The messages this one does not find.
    ///
    /// # Errors
    ///
    /// [`LimitPassed::Depth`].
    pub fn denied(self) -> Result<Self, LimitPassed> {
        Ok(match self.key {
            Key::All => Self::nothing(),
            Key::Nothing => Self::all(),
            Key::Not(inner) => *inner,
            key => Self {
                cost: self.cost.above()?,
                key: Key::Not(Box::new(Self { key, ..self })),
            },
        })
    }

    /// What it asks.
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// Whether a text is searched, which needs the index to be whole: with a
    /// part of it, a text that is denied would find messages that have it.
    pub fn searches_text(&self) -> bool {
        self.cost.text_keys > 0
    }
}

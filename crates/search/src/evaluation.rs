//! What a query finds in one Mailbox, from one snapshot of the database.
//!
//! The messages of the Mailbox are numbered in the order of their keys, and a
//! condition gives a [`Set`] of these numbers. Each is asked about the messages
//! that are still in doubt alone, and the cheap ones come first: so a
//! condition that has to read each message reads few.

use std::collections::HashMap;

use tabellarius_query::{
    Day, Days, Flag, HeaderName, Key, Query, SearchedText, TextField, Uid, UidSet,
};
use tabellarius_store::{MessageDetails, Snapshot, StoreError};

use crate::terms::Term;

/// Some of the messages of a Mailbox: a bit for each.
#[derive(Clone)]
struct Set(Vec<u64>);

impl Set {
    fn empty(messages: usize) -> Self {
        Self(vec![0; messages.div_ceil(64)])
    }

    fn all(messages: usize) -> Self {
        let mut set = Self::empty(messages);
        (0..messages).for_each(|place| set.insert(place));
        set
    }

    fn insert(&mut self, place: usize) {
        self.0[place / 64] |= 1 << (place % 64);
    }

    fn contains(&self, place: usize) -> bool {
        self.0[place / 64] & 1 << (place % 64) != 0
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(|bits| *bits == 0)
    }

    fn places(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.0.len() * 64).filter(|place| self.contains(*place))
    }

    fn change(&mut self, other: &Self, change: fn(u64, u64) -> u64) {
        for (bits, other) in self.0.iter_mut().zip(&other.0) {
            *bits = change(*bits, *other);
        }
    }

    fn keep(&mut self, other: &Self) {
        self.change(other, |bits, other| bits & other);
    }

    fn add(&mut self, other: &Self) {
        self.change(other, |bits, other| bits | other);
    }

    fn remove(&mut self, other: &Self) {
        self.change(other, |bits, other| bits & !other);
    }
}

/// A condition on a header that is not in the index.
pub(crate) type HeaderKey = (HeaderName, SearchedText);

/// The conditions of a query on headers that are not in the index, once each.
pub(crate) fn header_keys(query: &Query) -> Vec<HeaderKey> {
    fn collect(query: &Query, keys: &mut Vec<HeaderKey>) {
        match query.key() {
            Key::Text(TextField::Header(name), text) => {
                let key = (name.clone(), text.clone());
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            Key::And(queries) | Key::Or(queries) => {
                queries.iter().for_each(|query| collect(query, keys));
            }
            Key::Not(query) => collect(query, keys),
            _ => {}
        }
    }
    let mut keys = Vec::new();
    collect(query, &mut keys);
    keys
}

/// For each message whose header was read, by its key, whether each condition
/// of [`header_keys`] holds.
pub(crate) type HeadersRead = HashMap<i64, Vec<bool>>;

pub(crate) enum Found {
    /// The messages the query finds, their keys in ascending order.
    Messages(Vec<Member>),
    /// The answer needs the headers of the messages with these keys.
    Headers(Vec<i64>),
}

/// Why a condition gives no set.
enum Stop {
    Store(StoreError),
    /// The headers of the messages with these keys are needed.
    Headers(Vec<i64>),
}

impl From<StoreError> for Stop {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// What `query` finds in `mailbox`, which has `room` messages at most.
/// `headers` were read so far.
pub(crate) fn find(
    snapshot: &Snapshot<'_>,
    mailbox: i64,
    room: usize,
    query: &Query,
    headers: &HeadersRead,
) -> Result<Found, StoreError> {
    let mut messages = Vec::with_capacity(room);
    // By the one index that has all of it: a first search waits for each page.
    let mut members = snapshot.statement(
        "SELECT message_id, uid FROM memberships INDEXED BY memberships_by_date
         WHERE mailbox_id = ?1",
    )?;
    members.each_row([mailbox], |row| {
        messages.push(Member {
            key: row.get(0)?,
            uid: row.get(1)?,
        });
        Ok(())
    })?;
    messages.sort_unstable_by_key(|member| member.key);
    let evaluation = Evaluation {
        snapshot,
        mailbox,
        messages,
        header_keys: header_keys(query),
        headers,
    };
    let everything = Set::all(evaluation.messages.len());
    match evaluation.of(query, &everything) {
        Ok(found) => Ok(Found::Messages(evaluation.found(&found))),
        Err(Stop::Headers(messages)) => Ok(Found::Headers(messages)),
        Err(Stop::Store(error)) => Err(error),
    }
}

/// A message of the Mailbox, in twelve bytes: there may be many.
#[derive(Clone, Copy)]
#[repr(Rust, packed(4))]
pub(crate) struct Member {
    pub(crate) key: i64,
    pub(crate) uid: u32,
}

/// The place of the message with this `key` among `messages`, whose keys are
/// in ascending order.
pub(crate) fn place_of(messages: &[Member], key: i64) -> Option<usize> {
    messages
        .binary_search_by_key(&key, |member| member.key)
        .ok()
}

struct Evaluation<'a> {
    snapshot: &'a Snapshot<'a>,
    mailbox: i64,
    /// The messages of the Mailbox, their keys in ascending order.
    messages: Vec<Member>,
    header_keys: Vec<HeaderKey>,
    headers: &'a HeadersRead,
}

/// What a condition costs, the cheapest first: a search of the tables, one of
/// the index, the row of each message, the bytes of each message.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cost {
    Tables,
    Index,
    Rows,
    Blobs,
}

impl Cost {
    fn of(query: &Query) -> Self {
        match query.key() {
            Key::Text(TextField::Header(_), _) => Self::Blobs,
            Key::Sent(_) => Self::Rows,
            Key::Text(..) => Self::Index,
            Key::And(queries) | Key::Or(queries) => {
                let costs = queries.iter().map(Self::of);
                costs.max().unwrap_or(Self::Tables)
            }
            Key::Not(query) => Self::of(query),
            _ => Self::Tables,
        }
    }
}

fn cheapest_first(queries: &[Query]) -> Vec<&Query> {
    let mut queries: Vec<&Query> = queries.iter().collect();
    queries.sort_by_key(|query| Cost::of(query));
    queries
}

/// The condition on a flag every message has once, in all its Mailboxes.
fn keyword_of(flag: Flag) -> Option<&'static str> {
    match flag {
        Flag::Seen => Some("$seen"),
        Flag::Draft => Some("$draft"),
        Flag::Answered => Some("$answered"),
        Flag::Flagged => Some("$flagged"),
        Flag::Deleted => None,
    }
}

impl Evaluation<'_> {
    /// Those of the messages `among` that `query` finds.
    fn of(&self, query: &Query, among: &Set) -> Result<Set, Stop> {
        if among.is_empty() {
            return Ok(among.clone());
        }
        match query.key() {
            Key::All => Ok(among.clone()),
            Key::Nothing => Ok(Set::empty(self.messages.len())),
            Key::And(queries) => {
                let mut left = among.clone();
                for query in cheapest_first(queries) {
                    left = self.of(query, &left)?;
                }
                Ok(left)
            }
            Key::Or(queries) => {
                let mut left = among.clone();
                let mut found = Set::empty(self.messages.len());
                for query in cheapest_first(queries) {
                    let more = self.of(query, &left)?;
                    left.remove(&more);
                    found.add(&more);
                }
                Ok(found)
            }
            Key::Not(query) => {
                let mut left = among.clone();
                left.remove(&self.of(query, among)?);
                Ok(left)
            }
            Key::Sent(days) => self.sent(*days, among),
            Key::Text(field, text) => match Term::of(field, text) {
                Some(term) => Ok(self.with(among, self.indexed(&term)?)),
                None => self.with_header(field, text, among),
            },
            Key::Flag(flag) => Ok(self.with(among, self.flagged(*flag)?)),
            Key::Keyword(keyword) => Ok(self.with(among, self.keyword(keyword.as_str())?)),
            Key::Received(days) => Ok(self.with(among, self.received(*days)?)),
            Key::Larger(size) => Ok(self.with(among, self.sized(">", *size)?)),
            Key::Smaller(size) => Ok(self.with(among, self.sized("<", *size)?)),
            Key::ChangedSince(modseq) => Ok(self.with(among, self.changed(*modseq)?)),
            Key::Uids(uids) => Ok(self.with(among, self.numbered(uids))),
        }
    }

    fn with(&self, among: &Set, mut found: Set) -> Set {
        found.keep(among);
        found
    }

    /// Adds the message with a key to `found`. One that is not in the Mailbox
    /// does not count.
    fn adding_to(&self, found: &mut Set) -> impl FnMut(i64) {
        |key| {
            if let Some(place) = place_of(&self.messages, key) {
                found.insert(place);
            }
        }
    }

    /// The first and the last key of the messages of the Mailbox. A table with
    /// a row for each message is read from the one to the other, in the order
    /// of its pages.
    fn keys(&self) -> (i64, i64) {
        let key = |member: Option<&Member>| member.map_or(0, |member| member.key);
        (key(self.messages.first()), key(self.messages.last()))
    }

    fn flagged(&self, flag: Flag) -> Result<Set, StoreError> {
        match keyword_of(flag) {
            Some(keyword) => self.keyword(keyword),
            None => {
                let mut found = Set::empty(self.messages.len());
                let sql =
                    "SELECT message_id FROM memberships WHERE mailbox_id = ?1 AND deleted = 1";
                let add = self.adding_to(&mut found);
                self.snapshot.each_key(sql, [self.mailbox], add)?;
                Ok(found)
            }
        }
    }

    fn keyword(&self, keyword: &str) -> Result<Set, StoreError> {
        let mut found = Set::empty(self.messages.len());
        let (first, last) = self.keys();
        self.snapshot.each_key(
            "SELECT message_id FROM keywords
             WHERE message_id BETWEEN ?1 AND ?2 AND keyword = ?3",
            (first, last, keyword),
            self.adding_to(&mut found),
        )?;
        Ok(found)
    }

    /// The days are those of UTC, on which the server dates what it receives.
    fn received(&self, days: Days) -> Result<Set, StoreError> {
        const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
        let start = |day: Day| day.start_unix_seconds().saturating_mul(1_000);
        let (from, until) = match days {
            Days::Before(day) => (i64::MIN, start(day)),
            Days::On(day) => (start(day), start(day).saturating_add(DAY_MS)),
            Days::Since(day) => (start(day), i64::MAX),
        };
        let mut found = Set::empty(self.messages.len());
        self.snapshot.each_key(
            "SELECT message_id FROM memberships
             WHERE mailbox_id = ?1 AND received_at >= ?2 AND received_at < ?3",
            (self.mailbox, from, until),
            self.adding_to(&mut found),
        )?;
        Ok(found)
    }

    fn sized(&self, comparison: &str, size: u64) -> Result<Set, StoreError> {
        let mut found = Set::empty(self.messages.len());
        let (first, last) = self.keys();
        self.snapshot.each_key(
            &format!(
                "SELECT id FROM messages
                 WHERE id BETWEEN ?1 AND ?2 AND size {comparison} ?3"
            ),
            (first, last, i64::try_from(size).unwrap_or(i64::MAX)),
            self.adding_to(&mut found),
        )?;
        Ok(found)
    }

    /// The index has the UIDs in the order of the changes. To go from each to
    /// its message would read a page for it.
    fn changed(&self, modseq: u64) -> Result<Set, StoreError> {
        let mut uids = Vec::with_capacity(self.messages.len());
        self.snapshot.each_key(
            "SELECT uid FROM memberships INDEXED BY memberships_by_modseq
             WHERE mailbox_id = ?1 AND modseq >= ?2",
            (self.mailbox, i64::try_from(modseq).unwrap_or(i64::MAX)),
            // A UID has 32 bits.
            |uid| uids.push(uid as u32),
        )?;
        uids.sort_unstable();
        let mut found = Set::empty(self.messages.len());
        for (place, member) in self.messages.iter().enumerate() {
            if uids.binary_search(&{ member.uid }).is_ok() {
                found.insert(place);
            }
        }
        Ok(found)
    }

    /// The UIDs are here: a client may name thousands of ranges of them, each
    /// of which would be a statement.
    fn numbered(&self, uids: &UidSet) -> Set {
        let mut found = Set::empty(self.messages.len());
        for (place, member) in self.messages.iter().enumerate() {
            if Uid::new(member.uid).is_some_and(|uid| uids.contains(uid)) {
                found.insert(place);
            }
        }
        found
    }

    fn indexed(&self, term: &Term) -> Result<Set, StoreError> {
        let (sql, text) = match term {
            Term::Words(text) => (
                "SELECT rowid FROM search_words WHERE search_words MATCH ?1",
                text,
            ),
            Term::Parts(text) => (
                "SELECT rowid FROM search_parts WHERE search_parts MATCH ?1",
                text,
            ),
        };
        let mut found = Set::empty(self.messages.len());
        self.snapshot
            .each_key(sql, [text], self.adding_to(&mut found))?;
        Ok(found)
    }

    /// The day a message was sent on is that of the clock of its sender.
    fn sent(&self, days: Days, among: &Set) -> Result<Set, Stop> {
        let mut found = Set::empty(self.messages.len());
        let mut details = self
            .snapshot
            .statement("SELECT details FROM messages WHERE id = ?1")?;
        for place in among.places() {
            let mut stored: Vec<u8> = Vec::new();
            details.each_row([self.messages[place].key], |row| {
                stored = row.get(0)?;
                Ok(())
            })?;
            let details = MessageDetails::from_stored(&stored).map_err(StoreError::from)?;
            let sent = details.sent;
            if sent
                .is_some_and(|sent| days.contains(Day::at(sent.unix_seconds, sent.offset_minutes)))
            {
                found.insert(place);
            }
        }
        Ok(found)
    }

    fn with_header(
        &self,
        field: &TextField,
        text: &SearchedText,
        among: &Set,
    ) -> Result<Set, Stop> {
        let is_it = |(name, searched): &HeaderKey| {
            matches!(field, TextField::Header(field) if field == name) && searched == text
        };
        let Some(key) = self.header_keys.iter().position(is_it) else {
            return Ok(Set::empty(self.messages.len()));
        };
        let mut found = Set::empty(self.messages.len());
        let mut unread = Vec::new();
        for place in among.places() {
            let key_of_message = self.messages[place].key;
            match self.headers.get(&key_of_message) {
                Some(holds) if holds[key] => found.insert(place),
                Some(_) => {}
                None => unread.push(key_of_message),
            }
        }
        if unread.is_empty() {
            Ok(found)
        } else {
            Err(Stop::Headers(unread))
        }
    }

    /// The messages of `found`, in the memory of all of them.
    fn found(self, found: &Set) -> Vec<Member> {
        let mut messages = self.messages;
        let mut place = 0;
        messages.retain(|_| {
            place += 1;
            found.contains(place - 1)
        });
        messages.shrink_to_fit();
        messages
    }
}

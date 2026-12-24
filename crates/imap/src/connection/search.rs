//! Finds messages of the selected Mailbox, and tells which.
//!
//! What a session waits for, in this order, and what it holds meanwhile:
//!
//! 1. its client, to read the answers before, with nothing taken for this one;
//! 2. the places of its sets and texts when they are long, or of what it finds when it
//!    shows many messages ([`Connection::reserve`]), of the share of its account
//!    and then of all, with nothing;
//! 3. the search (`tabellarius_search::Search::find`): the turn of its
//!    account, then a place among all, then memory, for two seconds at most in
//!    all, with those places;
//! 4. its client, to read this answer, with nothing, or else with the places of
//!    what it found: whoever waits for these does so for a while only, and one
//!    account never has more than its share.
//!
//! The room of a result to save is there or not: nobody waits for it.
//!
//! None of those who hold what is waited for in 3 waits for a place of 2, nor
//! for a client. So no wait goes in a circle, and none depends on how fast
//! another client reads.

use std::io::Write as _;

use tabellarius_query::{LimitPassed, Query, Uid};
use tabellarius_search::{FoundMessage, SearchError};
use tabellarius_store::Departed;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{IMAP_SEARCH_MAX_BYTES, IMAP_SEARCH_RANGE_BYTES};

use super::mail::{Answer, DONE, Halt, WAS_DELETED, last_uid};
use super::*;
use crate::marks::Marks;
use crate::name::NameForm;
use crate::search::{Refused, Returns, Search, SearchKey};
use crate::view::{Saved, View, ViewRoom};

/// What a search of the store gives.
enum Matches {
    Alone(Vec<Uid>),
    WithModSeqs(Vec<FoundMessage>),
}

/// What was found.
struct Found {
    marks: Marks,
    /// The highest MODSEQ of those that are told, when the search was about it.
    modseq: Option<u64>,
    /// Room to save them when they are to be.
    room: Option<ViewRoom>,
}

pub(super) const TOO_MUCH: Answer =
    Answer::Borrowed("NO [LIMIT] The search asks for too much at once");

pub(super) const NO_PLACE: Answer =
    Answer::Borrowed("NO [LIMIT] Too many long commands at once; try again later");

/// The messages of `view` a condition is about: what a client writes, with
/// what it knows.
struct Shown<'a> {
    view: &'a View,
    /// What `$` stands for.
    saved: &'a Arc<Marks>,
    /// What `*` is among the UIDs.
    last: u32,
}

impl Shown<'_> {
    fn query(&self, key: SearchKey) -> Result<Query, LimitPassed> {
        match key {
            SearchKey::Is(query) => Ok(query),
            SearchKey::Numbers { set, by_uid } => {
                let uids = self.view.uids();
                let places = if by_uid {
                    set.places_by_uid(uids, self.last, self.saved)
                } else {
                    set.places_searched(uids, self.saved)
                };
                let uid = |place: usize| Uid::new(*uids.get(place)?);
                let ranges = places.ranges();
                let ranges = ranges.filter_map(|run| Some(uid(run.start)?..=uid(run.end - 1)?));
                Ok(Query::uids(ranges.collect()))
            }
            SearchKey::All(keys) => {
                let queries = keys.into_iter().map(|key| self.query(key));
                Query::and(queries.collect::<Result<Vec<_>, _>>()?)
            }
            SearchKey::Either(keys) => {
                let [one, other] = *keys;
                Query::or([self.query(one)?, self.query(other)?])
            }
            SearchKey::Not(key) => self.query(*key)?.denied(),
        }
    }
}

/// The ranges the sets of `key` may turn into together.
fn ranges_at_most(key: &SearchKey, saved: &Marks) -> usize {
    match key {
        SearchKey::Is(_) => 0,
        SearchKey::Numbers { set, .. } => set.ranges_at_most(saved),
        SearchKey::All(keys) => keys.iter().map(|key| ranges_at_most(key, saved)).sum(),
        SearchKey::Either(keys) => keys.iter().map(|key| ranges_at_most(key, saved)).sum(),
        SearchKey::Not(key) => ranges_at_most(key, saved),
    }
}

/// Whether `key` names the message with the highest UID there is.
fn names_the_last(key: &SearchKey) -> bool {
    match key {
        SearchKey::Is(_) => false,
        SearchKey::Numbers { set, by_uid } => *by_uid && set.has_star(),
        SearchKey::All(keys) => keys.iter().any(names_the_last),
        SearchKey::Either(keys) => keys.iter().any(names_the_last),
        SearchKey::Not(key) => names_the_last(key),
    }
}

/// Which of `found` are saved for `$`, and have their highest MODSEQ told: the
/// lowest and the highest alone when nothing else is asked for (RFC 5182,
/// section 2.4, and RFC 4731, section 3.2).
fn those_meant(found: &Marks, returns: Returns, messages: usize) -> Marks {
    if returns.all || returns.count || !(returns.min || returns.max) {
        return found.clone();
    }
    let mut saved = Marks::among(messages);
    let lowest = found.next(0).filter(|_| returns.min);
    let highest = found.last().filter(|_| returns.max);
    lowest
        .into_iter()
        .chain(highest)
        .for_each(|place| saved.insert(place));
    saved
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    pub(super) async fn search(
        &mut self,
        tag: &str,
        account: AccountId,
        mut search: Search,
    ) -> Result<Answer, Halt> {
        if self.visit.session.is_rev2 {
            search.returns.get_or_insert(Returns::ALL);
        } else if search.names_charset && self.form() == NameForm::Utf8 {
            // RFC 9755, section 3: every text is in UTF-8 then. It does not
            // extend RFC 9051 (abstract), which has a charset (section 6.4.4).
            return Ok(Answer::Borrowed(
                "BAD No CHARSET is named once UTF8=ACCEPT is enabled",
            ));
        }
        let Selected::Open(view) = &mut self.visit.session.selected else {
            self.visit.session.selected = Selected::Nothing;
            return Ok(Answer::Borrowed(WAS_DELETED));
        };
        // From here on the answer is no BAD: if it is a NO, `$` stands for
        // nothing (RFC 5182, section 2.1).
        let replaced = search.saves().then(|| std::mem::take(&mut view.saved));
        let (by_uid, returns) = (search.by_uid, search.returns);
        let found = match self.find_messages(account, search, replaced).await? {
            Ok(found) => found,
            Err(answer) => return Ok(answer),
        };
        let Found {
            marks,
            modseq,
            room,
        } = found;
        if let Selected::Open(view) = &mut self.visit.session.selected {
            if let (Some(room), Some(returns)) = (room, returns) {
                let meant = those_meant(&marks, returns, view.uids().len());
                view.saved = Saved::new(meant, room);
            }
            if let Some(modseq) = modseq.filter(|_| returns.is_none_or(Returns::tells)) {
                view.gave_modseq(modseq);
            }
        }
        match returns {
            None => self.tell_numbers(&marks, modseq, by_uid).await?,
            Some(returns) if returns.tells() => {
                self.tell_result(tag, &marks, modseq, returns, by_uid)
                    .await?;
            }
            Some(_) => {}
        }
        self.end_of_search(account, by_uid).await
    }

    /// The answer to a search that was made. One by numbers cannot tell its
    /// client that messages went, which are not among those found: it says that
    /// there are some (RFC 5530).
    pub(super) async fn end_of_search(
        &mut self,
        account: AccountId,
        by_uid: bool,
    ) -> Result<Answer, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(DONE);
        };
        if by_uid {
            return Ok(DONE);
        }
        let mut after = view.vanished;
        loop {
            let store = &self.server.store;
            let has_gone = match store.departed(account, view.mailbox, after).await? {
                Departed::Recorded(page) => {
                    let Some(last) = page.last() else {
                        return Ok(DONE);
                    };
                    after = last.into();
                    page.iter().any(|gone| view.has(gone.uid))
                }
                // Some messages left so long ago that nothing says which: the
                // client finds out once it may be told.
                Departed::Unknown => true,
                // The Mailbox went, with all the client knows in it.
                Departed::Gone if view.uids().is_empty() => return Ok(DONE),
                Departed::Gone => true,
            };
            if has_gone {
                return Ok(Answer::Borrowed(
                    "OK [EXPUNGEISSUED] Done, without the messages that have been deleted",
                ));
            }
        }
    }

    /// The messages the session shows among those `search` finds, or why there
    /// is no answer. They are to be saved when there is something `replaced`,
    /// which `$` stands for in the search.
    async fn find_messages(
        &mut self,
        account: AccountId,
        search: Search,
        replaced: Option<Saved>,
    ) -> Result<Result<Found, Answer>, Halt> {
        let Search {
            key,
            text_bytes,
            tells_modseq,
            returns,
            ..
        } = search;
        let (key, of_asked) = match self.asked(key, text_bytes, replaced.as_ref()).await? {
            Ok(asked) => asked,
            Err(answer) => return Ok(Err(answer)),
        };
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(Err(Answer::Borrowed(WAS_DELETED)));
        };
        let mailbox = view.mailbox;
        let of_found = Marks::bytes(view.uids().len());
        if !self.reserve(of_found.max(of_asked)).await? {
            return Ok(Err(NO_PLACE));
        }
        let query = match self.query_of(account, key, replaced.as_ref()).await? {
            Ok(query) => query,
            Err(answer) => return Ok(Err(answer)),
        };
        let room = if replaced.is_some() {
            // The room of the one before is free for this one.
            drop(replaced);
            let room = self.room_to_save(of_found);
            if room.is_none() {
                return Ok(Err(Answer::Borrowed(
                    "NO [NOTSAVED] There is no room to save the result",
                )));
            }
            room
        } else {
            None
        };
        let server = self.server;
        let (store, memory) = (&server.store, &*server.delivery);
        let find = async {
            let searches = &server.search;
            Ok(if tells_modseq {
                let found = searches.find_with_modseqs(store, memory, account, mailbox, query);
                Matches::WithModSeqs(found.await?)
            } else {
                let found = searches.find(store, memory, account, mailbox, query);
                Matches::Alone(found.await?)
            })
        };
        let found = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Err(Halt::Stopping),
            () = self.visit.access.over() => return Err(Halt::SignedOut),
            found = find => found,
        };
        if of_found <= WRITE_BUFFER {
            // The sets and the texts are no more, and a session has room for
            // what was found.
            self.long_command = None;
        }
        let found = match found {
            Ok(found) => found,
            Err(error) => return self.not_found(error).map(Err),
        };
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(Err(Answer::Borrowed(WAS_DELETED)));
        };
        Ok(Ok(match found {
            Matches::Alone(found) => Found {
                marks: view.marks_of(found.into_iter().map(Uid::get)),
                modseq: None,
                room,
            },
            Matches::WithModSeqs(found) => {
                let marks = view.marks_of(found.iter().map(|found| found.uid().get()));
                let modseq = match returns {
                    Some(returns) => {
                        let meant = those_meant(&marks, returns, view.uids().len());
                        view.highest_modseq(&found, &meant)
                    }
                    None => view.highest_modseq(&found, &marks),
                };
                Found {
                    marks,
                    modseq,
                    room,
                }
            }
        }))
    }

    /// What is asked for, as [`Self::find_messages`] has it, and the memory its
    /// sets and its texts take. The client was sent all there is to tell.
    pub(super) async fn asked(
        &mut self,
        key: Result<SearchKey, Refused>,
        text_bytes: usize,
        replaced: Option<&Saved>,
    ) -> Result<Result<(SearchKey, usize), Answer>, Halt> {
        let key = match key {
            Ok(key) => key,
            Err(Refused::TooMuch) => return Ok(Err(self.too_costly(TOO_MUCH))),
            Err(Refused::UnknownCharset) => {
                return Ok(Err(Answer::Borrowed(
                    "NO [BADCHARSET (US-ASCII UTF-8)] The texts have to be in UTF-8",
                )));
            }
        };
        // The answers before do not wait with this one.
        self.send().await?;
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(Err(Answer::Borrowed(WAS_DELETED)));
        };
        let saved = replaced.unwrap_or(&view.saved);
        let ranges = ranges_at_most(&key, saved.marks());
        let of_asked = ranges * IMAP_SEARCH_RANGE_BYTES + text_bytes;
        if of_asked > IMAP_SEARCH_MAX_BYTES {
            return Ok(Err(self.too_costly(TOO_MUCH)));
        }
        Ok(Ok((key, of_asked)))
    }

    /// What `key` looks for among the messages the session shows. The caller
    /// has the room of [`Self::asked`].
    pub(super) async fn query_of(
        &mut self,
        account: AccountId,
        key: SearchKey,
        replaced: Option<&Saved>,
    ) -> Result<Result<Query, Answer>, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(Err(Answer::Borrowed(WAS_DELETED)));
        };
        let server = self.server;
        let last = last_uid(&server.store, account, view, names_the_last(&key)).await?;
        let shown = Shown {
            view,
            saved: replaced.unwrap_or(&view.saved).marks(),
            last,
        };
        let query = shown.query(key);
        Ok(query.map_err(|_| self.too_costly(TOO_MUCH)))
    }

    /// Why a search has no answer.
    pub(super) fn not_found(&self, error: SearchError) -> Result<Answer, Halt> {
        Ok(match error {
            SearchError::Store(error) => return Err(error.into()),
            SearchError::Unavailable => {
                Answer::Borrowed("NO [UNAVAILABLE] The mail is being indexed; search a text later")
            }
            SearchError::NoWord => {
                Answer::Borrowed("NO [CANNOT] A text to search needs a letter or a digit")
            }
            SearchError::TooCostly => {
                let why = Answer::Borrowed("NO [LIMIT] The search takes too long; ask for less");
                self.too_costly(why)
            }
            SearchError::TextTooLong => {
                self.too_costly(Answer::Borrowed("NO [LIMIT] A text to search is too long"))
            }
        })
    }

    /// Room for a result of `bytes`, in the share of the account and in all.
    fn room_to_save(&self, bytes: usize) -> Option<ViewRoom> {
        let of_account = &self.visit.session.place.as_ref()?.saved_results;
        let shares = [of_account, &self.server.saved_results].map(Arc::clone);
        ViewRoom::reserve(&shares, bytes)
    }

    pub(super) fn too_costly(&self, answer: Answer) -> Answer {
        self.server.site.count(Event::SearchTooCostly);
        answer
    }

    /// The number a client knows the message at `place` by.
    pub(super) fn number_at(&self, place: usize, by_uid: bool) -> u32 {
        match &self.visit.session.selected {
            Selected::Open(view) if by_uid => view.uids().get(place).copied().unwrap_or(0),
            // A Mailbox has fewer messages than there are UIDs.
            _ => place as u32 + 1,
        }
    }

    /// `SEARCH`, written as its client reads it.
    async fn tell_numbers(
        &mut self,
        found: &Marks,
        modseq: Option<u64>,
        by_uid: bool,
    ) -> Result<(), Halt> {
        self.unfinished = Unfinished::From(self.output.len());
        self.output.extend_from_slice(b"* SEARCH");
        let mut from = 0;
        while let Some(place) = found.next(from) {
            from = place + 1;
            let number = self.number_at(place, by_uid);
            // Nothing fails to be written to memory.
            let _ = write!(self.output, " {number}");
            self.send_full().await?;
        }
        if let Some(modseq) = modseq {
            let _ = write!(self.output, " (MODSEQ {modseq})");
        }
        line(&mut self.output, "");
        self.unfinished = Unfinished::No;
        Ok(())
    }

    /// `ESEARCH`, the same way.
    async fn tell_result(
        &mut self,
        tag: &str,
        found: &Marks,
        modseq: Option<u64>,
        returns: Returns,
        by_uid: bool,
    ) -> Result<(), Halt> {
        let Returns {
            min,
            max,
            count,
            all,
            save: _,
        } = returns;
        self.unfinished = Unfinished::From(self.output.len());
        // No tag has a quote or a backslash.
        let uid = if by_uid { " UID" } else { "" };
        let _ = write!(self.output, "* ESEARCH (TAG \"{tag}\"){uid}");
        // Of no message there is neither a number nor a set.
        for (name, place) in [
            ("MIN", found.next(0).filter(|_| min)),
            ("MAX", found.last().filter(|_| max)),
        ] {
            if let Some(place) = place {
                let number = self.number_at(place, by_uid);
                let _ = write!(self.output, " {name} {number}");
            }
        }
        if count {
            let _ = write!(self.output, " COUNT {}", found.count());
        }
        if all {
            self.tell_set(found, by_uid).await?;
        }
        if let Some(modseq) = modseq {
            let _ = write!(self.output, " MODSEQ {modseq}");
        }
        line(&mut self.output, "");
        self.unfinished = Unfinished::No;
        Ok(())
    }

    /// The numbers of all of `found`, those that follow one another as a range.
    async fn tell_set(&mut self, found: &Marks, by_uid: bool) -> Result<(), Halt> {
        let (mut from, mut before) = (0, " ALL ");
        while let Some(start) = found.next(from) {
            let first = self.number_at(start, by_uid);
            let (mut place, mut last) = (start, first);
            while found.contains(place + 1) && self.number_at(place + 1, by_uid) == last + 1 {
                (place, last) = (place + 1, last + 1);
            }
            from = place + 1;
            let _ = write!(self.output, "{before}{first}");
            if last > first {
                let _ = write!(self.output, ":{last}");
            }
            before = ",";
            self.send_full().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks(places: &[usize]) -> Marks {
        let mut marks = Marks::among(10);
        places.iter().for_each(|place| marks.insert(*place));
        marks
    }

    /// The table of RFC 5182, section 2.4.
    #[test]
    fn what_is_saved_depends_on_what_is_told() {
        let found = [2, 5, 7];
        for (min, max, others, expected) in [
            (false, false, false, &found[..]),
            (true, false, false, &[2]),
            (false, true, false, &[7]),
            (true, true, false, &[2, 7]),
            (true, false, true, &found),
            (true, true, true, &found),
        ] {
            for all in [others, false] {
                let returns = Returns {
                    min,
                    max,
                    all,
                    count: others && !all,
                    save: true,
                };
                let meant = those_meant(&marks(&found), returns, 10);
                assert_eq!(meant, marks(expected), "{returns:?}");
                assert_eq!(those_meant(&marks(&[]), returns, 10), marks(&[]));
            }
        }
    }
}

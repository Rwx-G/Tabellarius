//! Finds messages of the selected Mailbox, and tells them in an order or by
//! Conversation.
//!
//! It is a search, as [`super::search`] makes one: the same is waited for in the
//! same order. But its answer has two bytes or more a message, where that of a
//! search has a bit, and how many messages it has is not known before. So the
//! search is made first, with the places of what is asked for alone, and the
//! answer takes those it needs if they are free. Else all of it is given back,
//! the memory of the search too, since whoever has the places may wait for that;
//! the places are waited for with nothing held, and the search is made again.
//!
//! The orders of an account are searched for one at a time. They would wait for
//! each other in the search, which gives up after two seconds, and many clients
//! that ask at once would be refused. Whoever has the turn waits for the search
//! alone, never for a place nor for a client.
//!
//! The answers of all the accounts have a part of the places together
//! ([`IMAP_ORDERS_PLACES_MAX`]), which is waited for after the share of the
//! account and before the places themselves. Clients that do not read keep the
//! long orders of others waiting, and none of their other commands.
//!
//! [`IMAP_ORDERS_PLACES_MAX`]: tabellarius_types::limits::IMAP_ORDERS_PLACES_MAX

use std::io::Write as _;

use tabellarius_delivery::Delivery;
use tabellarius_query::{Query, Uid};
use tabellarius_search::{Held, Known, SearchMemory};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    IMAP_APPEND_PATIENCE, IMAP_COMMAND_MAX_BYTES, IMAP_ORDER_SEARCHES_MAX, IMAP_SEARCH_MAX_BYTES,
};
use tokio::time::{Instant, timeout_at};

use super::mail::{Answer, Halt, UNAVAILABLE, WAS_DELETED};
use super::search::NO_PLACE;
use super::*;
use crate::arrangement::{Arrange, Order};
use crate::threads::Threads;

const TOO_MANY: Answer =
    Answer::Borrowed("NO [LIMIT] Too many messages to put in order; search for fewer");

/// What was found, in the memory of the search.
type Found = Held<Arranged, <Delivery as SearchMemory>::Taken>;

/// The messages in their order.
struct Arranged {
    threads: Threads,
    /// The highest MODSEQ among them, when a `SORT` is to tell it.
    modseq: Option<u64>,
}

/// How the messages are put in order, and what is told of them.
struct Asked {
    order: Order,
    /// Whether the highest MODSEQ goes with a `SORT` (RFC 7162, section 3.1.9).
    /// Nothing does with a `THREAD`.
    tells_modseq: bool,
}

/// The places so many bytes take: none when a session has room for them.
fn places_of(bytes: usize) -> u32 {
    if bytes <= WRITE_BUFFER {
        return 0;
    }
    u32::try_from(bytes.div_ceil(IMAP_COMMAND_MAX_BYTES)).unwrap_or(u32::MAX)
}

/// The places of an order.
struct Places {
    /// In the share of the account, and among all.
    of_session: [OwnedSemaphorePermit; 2],
    /// Those of its answer, among those of the orders.
    of_orders: OwnedSemaphorePermit,
    /// The turn to search, until the answer is there.
    turn: Option<OwnedSemaphorePermit>,
}

impl Places {
    /// Has as many as an answer takes, if there are, and gives back the others.
    fn fit(&mut self, of_answer: u32) -> bool {
        let [of_account, of_all] = &mut self.of_session;
        [of_account, &mut self.of_orders, of_all]
            .into_iter()
            .all(|places| {
                let held = places.num_permits();
                if let Some(missing) = of_answer.checked_sub(held as u32) {
                    let more = Arc::clone(places.semaphore()).try_acquire_many_owned(missing);
                    return more.map(|more| places.merge(more)).is_ok();
                }
                drop(places.split(held - of_answer as usize));
                true
            })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    pub(super) async fn arrange(
        &mut self,
        account: AccountId,
        Arrange { order, search }: Arrange,
    ) -> Result<Answer, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            self.visit.session.selected = Selected::Nothing;
            return Ok(Answer::Borrowed(WAS_DELETED));
        };
        let last = view.uids().last().copied().and_then(Uid::new);
        let name = match &order {
            Order::By(_) => "* SORT",
            Order::Conversations => "* THREAD",
        };
        let asked_for = Asked {
            order,
            tells_modseq: search.tells_modseq,
        };
        // The texts are there twice: the search may be made again.
        let asked = self.asked(search.key, 2 * search.text_bytes, None);
        let (key, of_asked) = match asked.await? {
            Ok(asked) => asked,
            Err(answer) => return Ok(answer),
        };
        let Some(last) = last else {
            // Whatever came since, the client has no number for it.
            line(&mut self.output, name);
            return self.end_of_search(account, search.by_uid).await;
        };
        // That of the command, which is read: whoever holds one waits for no
        // other.
        self.long_command = None;
        let until = sleep(IMAP_APPEND_PATIENCE).deadline();
        let mut of_answer = 0;
        for _ in 0..IMAP_ORDER_SEARCHES_MAX {
            let places = self.places_for(places_of(of_asked), of_answer, until);
            let Some(mut places) = places.await? else {
                break;
            };
            let query = match self.query_of(account, key.clone(), None).await? {
                Ok(query) => query,
                Err(answer) => return Ok(answer),
            };
            let found = match self.find_arranged(account, last, query, &asked_for).await? {
                Ok(found) => found,
                Err(answer) => return Ok(answer),
            };
            of_answer = places_of(found.threads.bytes());
            let has_places = places.fit(of_answer);
            places.turn = None;
            if has_places {
                let Arranged { threads, modseq } = found.into_answer();
                if let (Some(modseq), Selected::Open(view)) =
                    (modseq, &mut self.visit.session.selected)
                {
                    view.gave_modseq(modseq);
                }
                self.tell_threads(name, &threads, modseq, search.by_uid)
                    .await?;
                // The client is told the rest with nothing held.
                drop((threads, places));
                return self.end_of_search(account, search.by_uid).await;
            }
        }
        Ok(NO_PLACE)
    }

    /// Waits for the places of a search, of which an answer has as many as it
    /// may need already, then for its turn. Nothing when that is not in time.
    async fn places_for(
        &mut self,
        of_search: u32,
        of_answer: u32,
        until: Instant,
    ) -> Result<Option<Places>, Halt> {
        let Some(place) = &self.visit.session.place else {
            return Ok(None);
        };
        let [turn, of_account, of_orders, of_all] = [
            &place.order_search,
            &place.long_commands,
            &self.server.orders,
            &self.server.long_commands,
        ]
        .map(Arc::clone);
        let count = of_search.max(of_answer);
        let places = async {
            let of_account = of_account.acquire_many_owned(count).await?;
            let of_orders = of_orders.acquire_many_owned(of_answer).await?;
            Ok::<_, AcquireError>(Places {
                of_session: [of_account, of_all.acquire_many_owned(count).await?],
                of_orders,
                turn: Some(turn.acquire_owned().await?),
            })
        };
        let places = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Err(Halt::Stopping),
            () = self.visit.access.over() => return Err(Halt::SignedOut),
            places = timeout_at(until, places) => places,
        };
        Ok(places.ok().and_then(Result::ok))
    }

    /// The messages up to `last` that `query` finds. One that came since has a
    /// higher UID than any the client knows, which has no number for it.
    async fn find_arranged(
        &mut self,
        account: AccountId,
        last: Uid,
        query: Query,
        asked: &Asked,
    ) -> Result<Result<Found, Answer>, Halt> {
        let Selected::Open(view) = &self.visit.session.selected else {
            return Ok(Err(Answer::Borrowed(WAS_DELETED)));
        };
        let shown = view.uids().len();
        let known = Known {
            mailbox: view.mailbox,
            last,
        };
        let number_of = |uid: Uid| view.number_of(uid.get());
        let server = self.server;
        let (search, store, memory) = (&server.search, &server.store, &*server.delivery);
        let alone = |threads| {
            Some(Arranged {
                threads,
                modseq: None,
            })
        };
        let found = async {
            Ok(match &asked.order {
                Order::By(by) if asked.tells_modseq => {
                    let sorted = search.sort_with_modseq(store, memory, account, known, query, by);
                    sorted.await?.map(|sorted| {
                        Some(Arranged {
                            threads: Threads::sorted(shown, &sorted.uids, number_of),
                            modseq: sorted.modseq,
                        })
                    })
                }
                Order::By(by) => {
                    let sorted = search.sort(store, memory, account, known, query, by);
                    let of = |uids: &Vec<Uid>| alone(Threads::sorted(shown, uids, number_of));
                    sorted.await?.map(of)
                }
                Order::Conversations => {
                    let threads = search.thread(store, memory, account, known, query);
                    let of =
                        |threads: &Vec<_>| Threads::of(shown, threads, number_of).and_then(alone);
                    threads.await?.map(of)
                }
            })
        };
        let found = tokio::select! {
            biased;
            () = self.visit.stop.goodbye.cancelled() => return Err(Halt::Stopping),
            () = self.visit.access.over() => return Err(Halt::SignedOut),
            found = found => found,
        };
        match found {
            Ok(found) => Ok(match found.transpose() {
                Some(found) if found.threads.bytes() > IMAP_SEARCH_MAX_BYTES => {
                    Err(self.too_costly(TOO_MANY))
                }
                Some(found) => Ok(found),
                None => Err(UNAVAILABLE),
            }),
            Err(error) => self.not_found(error).map(Err),
        }
    }

    /// `SORT` or `THREAD`, written as its client reads it: messages in an order
    /// are Conversations without parentheses. Those match because no message of
    /// a Conversation is left out.
    async fn tell_threads(
        &mut self,
        name: &str,
        threads: &Threads,
        modseq: Option<u64>,
        by_uid: bool,
    ) -> Result<(), Halt> {
        self.unfinished = Unfinished::From(self.output.len());
        self.output.extend_from_slice(name.as_bytes());
        // The first list has a space before it, and so has a message below the
        // one before.
        let mut has_space = true;
        for message in threads.iter() {
            if has_space {
                self.output.push(b' ');
            }
            (0..message.opens).for_each(|_| self.output.push(b'('));
            let number = self.number_at(message.number as usize - 1, by_uid);
            // Nothing fails to be written to memory.
            let _ = write!(self.output, "{number}");
            self.send_full().await?;
            // One message may end as many lists as there are messages.
            for _ in 0..message.closes {
                self.output.push(b')');
                self.send_full().await?;
            }
            has_space = message.closes == 0;
        }
        if let Some(modseq) = modseq {
            let _ = write!(self.output, " (MODSEQ {modseq})");
        }
        line(&mut self.output, "");
        self.unfinished = Unfinished::No;
        Ok(())
    }
}

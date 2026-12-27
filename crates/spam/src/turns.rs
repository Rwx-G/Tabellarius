//! Whose work is next: each client has its share, whatever another one sends.
//!
//! Turns in the order of arrival would go to who sends the most. So the next one
//! goes to the network that had none for the longest time, then to the address in
//! it that had none for the longest, then to who came first: one message of a
//! client waits for about one turn of each other network, however many messages
//! those have.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tabellarius_types::limits::SPAM_TURNS_KEPT_MAX;
use tabellarius_types::peer::{link, source_network, subscriber};
use tokio::sync::oneshot;

use crate::compute::lock;

/// For whom work is done: the client that sent the message, as far as it is known.
/// All the messages without one share the turns of one client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Client {
    /// What is one address where connections are counted.
    address: Option<IpAddr>,
    /// The network of it: that of one subscriber in IPv6, as where connections are
    /// counted, and in IPv4 the least one that is routed.
    network: Option<IpAddr>,
}

impl Client {
    pub(crate) fn at(address: Option<IpAddr>) -> Self {
        Self {
            address: address.map(link),
            network: address.map(|address| subscriber(source_network(address))),
        }
    }
}

/// The right to run one job, until it is dropped.
pub(crate) struct Turn(Arc<Turns>);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.is_back();
    }
}

/// The turns of a lane.
pub(crate) struct Turns(Mutex<Queue>);

struct Queue {
    free: usize,
    /// How many were given.
    given: u64,
    /// In the order they came.
    waiting: Vec<Waiter>,
    networks: Last,
    addresses: Last,
}

struct Waiter {
    client: Client,
    turn: oneshot::Sender<Turn>,
}

/// When each had its last turn, as the count of those given. Nothing is known of who
/// had none for long: that is who is next.
type Last = HashMap<Option<IpAddr>, u64>;

impl Queue {
    /// Takes a free turn for `client`.
    fn give(&mut self, client: Client) {
        self.free -= 1;
        self.given += 1;
        note(&mut self.networks, client.network, self.given);
        note(&mut self.addresses, client.address, self.given);
    }

    /// Who is next.
    fn next(&mut self) -> Option<Waiter> {
        self.waiting.retain(|waiter| !waiter.turn.is_closed());
        if self.free == 0 {
            return None;
        }
        // The first of those that are equal.
        let (place, _) = self.waiting.iter().enumerate().min_by_key(|(_, waiter)| {
            let network = self.networks.get(&waiter.client.network);
            (network, self.addresses.get(&waiter.client.address))
        })?;
        let waiter = self.waiting.remove(place);
        self.give(waiter.client);
        Some(waiter)
    }
}

fn note<K: Eq + Hash>(last: &mut HashMap<K, u64>, key: K, given: u64) {
    last.insert(key, given);
    if last.len() > SPAM_TURNS_KEPT_MAX {
        // One is given at a time, so half of them stay at most.
        let kept = SPAM_TURNS_KEPT_MAX as u64 / 2;
        last.retain(|_, at| given - *at < kept);
    }
}

impl Turns {
    pub(crate) fn new(count: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Queue {
            free: count,
            given: 0,
            waiting: Vec::new(),
            networks: Last::new(),
            addresses: Last::new(),
        })))
    }

    /// The next turn of `client`. Dropped, it waits no more.
    pub(crate) async fn turn(self: &Arc<Self>, client: Client) -> Turn {
        let turn = {
            let mut queue = lock(&self.0);
            // None waits while there is a free one.
            if queue.free > 0 {
                queue.give(client);
                None
            } else {
                let (turn, given) = oneshot::channel();
                queue.waiting.push(Waiter { client, turn });
                Some(given)
            }
        };
        match turn {
            None => Turn(Arc::clone(self)),
            Some(given) => match given.await {
                Ok(turn) => turn,
                // The queue lives as long as this, and lets nobody go who waits.
                Err(_) => std::future::pending().await,
            },
        }
    }

    /// A turn is over: it goes to the next one.
    fn is_back(self: &Arc<Self>) {
        let next = {
            let mut queue = lock(&self.0);
            queue.free += 1;
            queue.next()
        };
        if let Some(waiter) = next {
            // One that waits no more since gives it back, by dropping it.
            let _ = waiter.turn.send(Turn(Arc::clone(self)));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::{Future, poll_fn};
    use std::pin::Pin;
    use std::task::Poll;

    use super::*;

    type Waits = Pin<Box<dyn Future<Output = Turn>>>;

    fn client(address: &str) -> Client {
        Client::at(Some(address.parse().expect("an address")))
    }

    /// The turn, if it has come.
    async fn polled(waits: &mut Waits) -> Option<Turn> {
        poll_fn(|context| match waits.as_mut().poll(context) {
            Poll::Ready(turn) => Poll::Ready(Some(turn)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    /// The clients in the order they have the one turn there is, when they ask for
    /// it in the order of `asked`.
    async fn order(asked: &[&str]) -> Vec<String> {
        let turns = Turns::new(1);
        let mut waiting = Vec::new();
        for address in asked {
            let (turns, client) = (Arc::clone(&turns), client(address));
            let mut waits: Waits = Box::pin(async move { turns.turn(client).await });
            let turn = polled(&mut waits).await;
            waiting.push((*address, waits, turn));
        }
        let mut order = Vec::new();
        while !waiting.is_empty() {
            let mut next = None;
            for (place, (_, waits, turn)) in waiting.iter_mut().enumerate() {
                if turn.is_none() {
                    *turn = polled(waits).await;
                }
                if turn.is_some() {
                    assert_eq!(next.replace(place), None, "two have the turn");
                }
            }
            let (address, _, turn) = waiting.remove(next.expect("one has the turn"));
            order.push(address.to_owned());
            drop(turn);
        }
        order
    }

    #[tokio::test]
    async fn a_client_waits_for_one_turn_of_each_other_network() {
        let (flood, neighbour) = ("192.0.2.1", "192.0.2.2");
        let (one, other) = ("198.51.100.1", "203.0.113.1");
        let asked = [flood, flood, flood, flood, neighbour, one, one, other];
        let expected = [flood, one, other, neighbour, one, flood, flood, flood];
        assert_eq!(order(&asked).await, expected);
        // The addresses of one subscriber are one network, those of one host one address.
        let (flood, host) = ("2001:db8:1::1", "2001:db8:1::2");
        let (neighbour, other) = ("2001:db8:1:1::1", "2001:db8:2::1");
        let asked = [flood, flood, host, neighbour, other];
        let expected = [flood, other, neighbour, flood, host];
        assert_eq!(order(&asked).await, expected);
    }

    #[tokio::test]
    async fn who_waits_no_more_takes_no_turn() {
        let turns = Turns::new(1);
        let of = |address| {
            let (turns, client) = (Arc::clone(&turns), client(address));
            let waits: Waits = Box::pin(async move { turns.turn(client).await });
            waits
        };
        let turn = turns.turn(client("192.0.2.1")).await;
        let (mut gone, mut last) = (of("198.51.100.1"), of("203.0.113.1"));
        assert!(polled(&mut gone).await.is_none());
        assert!(polled(&mut last).await.is_none());
        drop(gone);
        drop(turn);
        let turn = polled(&mut last).await.expect("the next turn");
        // Given, and gone before it was taken.
        let (mut gone, mut last) = (of("198.51.100.1"), of("192.0.2.1"));
        assert!(polled(&mut gone).await.is_none());
        assert!(polled(&mut last).await.is_none());
        drop(turn);
        drop(gone);
        assert!(polled(&mut last).await.is_some());
    }

    /// However those that wait and those that work come and go, a turn is with somebody
    /// or free, and none is free while anybody waits.
    #[tokio::test]
    async fn no_turn_is_lost() {
        const COUNT: usize = 3;
        // A task that never yields is told that nothing is ready.
        tokio::task::unconstrained(async {
            let turns = Turns::new(COUNT);
            let (mut waiting, mut held) = (Vec::<Waits>::new(), Vec::new());
            let mut number = 0x9e37_79b9_u32;
            let mut below = |most: usize| {
                number ^= number << 13;
                number ^= number >> 17;
                number ^= number << 5;
                number as usize % most
            };
            for _ in 0..50_000 {
                match below(5) {
                    0 | 1 if waiting.len() < 20 => {
                        let client = client(&format!("192.0.{}.1", below(8)));
                        let turns = Arc::clone(&turns);
                        let mut waits: Waits = Box::pin(async move { turns.turn(client).await });
                        match polled(&mut waits).await {
                            Some(turn) => held.push(turn),
                            None => waiting.push(waits),
                        }
                    }
                    // It may have been given its turn, and not know.
                    2 if !waiting.is_empty() => {
                        drop(waiting.swap_remove(below(waiting.len())));
                    }
                    3 if !held.is_empty() => drop(held.swap_remove(below(held.len()))),
                    _ => {
                        let mut still = Vec::new();
                        for mut waits in waiting {
                            match polled(&mut waits).await {
                                Some(turn) => held.push(turn),
                                None => still.push(waits),
                            }
                        }
                        waiting = still;
                        assert!(waiting.is_empty() || held.len() == COUNT);
                    }
                }
                assert!(held.len() <= COUNT);
            }
            waiting.clear();
            held.clear();
            assert_eq!(lock(&turns.0).free, COUNT);
        })
        .await;
    }

    #[test]
    fn no_more_clients_are_kept_than_may_be() {
        let mut last = HashMap::new();
        for given in 0..5 * SPAM_TURNS_KEPT_MAX as u64 {
            note(&mut last, given, given);
            assert!(last.len() <= SPAM_TURNS_KEPT_MAX);
            assert!(last.contains_key(&given));
        }
    }
}

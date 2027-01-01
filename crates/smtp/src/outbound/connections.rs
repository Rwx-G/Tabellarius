//! The connections that are open: how many each server has, those that wait for
//! another message, and the domains that wait for a place.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_tls::Groups;
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    OUTBOUND_CONNECTIONS_PER_HOST_MAX, OUTBOUND_DOMAINS_PAUSED_MAX, OUTBOUND_IDLE_CONNECTION_TIME,
    OUTBOUND_IDLE_CONNECTIONS_MAX, OUTBOUND_MESSAGES_PER_CONNECTION_MAX,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

use super::session::ClientSession;
use super::transport::Transport;

/// What a connection is to, and how. A message takes one that is there only if
/// it would make the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Way {
    pub(super) server: DomainName,
    pub(super) address: IpAddr,
    pub(super) source: Option<IpAddr>,
    pub(super) transport: Transport,
    /// The groups it was offered; none for a connection without TLS after one
    /// with TLS that failed.
    pub(super) groups: Option<Groups>,
    /// Whether the server was let be this one.
    pub(super) may_be_ourselves: bool,
}

/// A connection with its place among those of its server.
pub(super) struct Connection<S> {
    pub(super) session: ClientSession<S>,
    pub(super) way: Way,
    /// How many messages it was used for.
    pub(super) used: usize,
    pub(super) place: Place<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Says goodbye, and gives the place to who asked for it.
    pub(super) async fn end(self) -> Place<S> {
        self.session.quit().await;
        self.place
    }
}

/// The right to one connection to a server.
pub(super) struct Place<S> {
    connections: Arc<Connections<S>>,
    server: DomainName,
}

impl<S> Drop for Place<S> {
    fn drop(&mut self) {
        self.connections.table().free(&self.server);
        self.connections.changed.notify_one();
    }
}

/// What there is for a message to a server.
pub(super) enum Found<S> {
    /// A connection that waits.
    Idle(Box<Connection<S>>),
    /// Room for another one.
    Room(Place<S>),
    /// One that waits and is of no use to the message, whose place it can have.
    Instead(Box<Connection<S>>),
    /// Nothing. The domain waits for a place, unless too many do.
    Full { waits: bool },
}

struct Idle<S> {
    connection: Connection<S>,
    /// By the monotonic clock.
    until: Duration,
}

struct Table<S> {
    /// How many places of each server are taken.
    taken: BTreeMap<DomainName, usize>,
    /// The one that waits the longest first.
    idle: VecDeque<Idle<S>>,
    /// The domains that found a server full, in that order, with the server.
    waiting: VecDeque<(DomainName, DomainName)>,
    is_closed: bool,
}

impl<S> Table<S> {
    fn free(&mut self, server: &DomainName) {
        let left = match self.taken.get_mut(server) {
            Some(taken) => {
                *taken = taken.saturating_sub(1);
                *taken
            }
            None => 0,
        };
        if left == 0 {
            self.taken.remove(server);
        }
        self.call(server, left);
    }

    /// Lets some of the domains that wait for `server`, where `taken` places
    /// are, try again. All of them would claim their mail to find it full once
    /// more; the others come when those give their places back, and all once
    /// nobody has one.
    fn call(&mut self, server: &DomainName, taken: usize) {
        let most = match taken {
            0 => usize::MAX,
            _ => OUTBOUND_CONNECTIONS_PER_HOST_MAX,
        };
        let of_server = self.waiting.iter().filter(|(_, full)| full == server);
        let called: BTreeSet<DomainName> = of_server
            .take(most)
            .map(|(domain, _)| domain.clone())
            .collect();
        self.waiting.retain(|(domain, _)| !called.contains(domain));
    }
}

/// The connections of the server to others.
pub(super) struct Connections<S> {
    clock: Arc<dyn Clock>,
    table: Mutex<Table<S>>,
    changed: Notify,
}

impl<S> Connections<S> {
    pub(super) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            table: Mutex::new(Table {
                taken: BTreeMap::new(),
                idle: VecDeque::new(),
                waiting: VecDeque::new(),
                is_closed: false,
            }),
            changed: Notify::new(),
        }
    }

    fn table(&self) -> MutexGuard<'_, Table<S>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What there is for a message of `domain` to the server of `ways`, which
    /// are all to the same one.
    pub(super) fn find(
        self: &Arc<Self>,
        server: &DomainName,
        ways: &[Way],
        domain: &DomainName,
    ) -> Found<S> {
        let mut table = self.table();
        let same = |idle: &Idle<S>| ways.contains(&idle.connection.way);
        if let Some(at) = table.idle.iter().position(same)
            && let Some(idle) = table.idle.remove(at)
        {
            return Found::Idle(Box::new(idle.connection));
        }
        let taken = table.taken.get(server).copied().unwrap_or(0);
        if taken < OUTBOUND_CONNECTIONS_PER_HOST_MAX {
            table.taken.insert(server.clone(), taken + 1);
            return Found::Room(Place {
                connections: Arc::clone(self),
                server: server.clone(),
            });
        }
        let there = |idle: &Idle<S>| idle.connection.way.server == *server;
        if let Some(at) = table.idle.iter().position(there)
            && let Some(idle) = table.idle.remove(at)
        {
            return Found::Instead(Box::new(idle.connection));
        }
        // Under the same lock: a place given back from here on calls it.
        let waits = table.waiting.len() < OUTBOUND_DOMAINS_PAUSED_MAX;
        if waits {
            table.waiting.push_back((domain.clone(), server.clone()));
        }
        Found::Full { waits }
    }

    /// Has `connection` wait for another message. Returns one to end instead,
    /// if there is: this one when it was used enough, or for no message at all,
    /// since one that waited is known by its use; or that which waited the longest.
    pub(super) fn keep(&self, connection: Connection<S>) -> Option<Connection<S>> {
        let server = connection.way.server.clone();
        let mut table = self.table();
        let is_used_enough = connection.used >= OUTBOUND_MESSAGES_PER_CONNECTION_MAX;
        if table.is_closed || connection.used == 0 || is_used_enough {
            return Some(connection);
        }
        let until = self.clock.monotonic() + OUTBOUND_IDLE_CONNECTION_TIME;
        table.idle.push_back(Idle { connection, until });
        // It is there for them as a place is.
        let taken = table.taken.get(&server).copied().unwrap_or(0);
        table.call(&server, taken);
        let oldest = match table.idle.len() > OUTBOUND_IDLE_CONNECTIONS_MAX {
            true => table.idle.pop_front(),
            false => None,
        };
        drop(table);
        self.changed.notify_one();
        oldest.map(|idle| idle.connection)
    }

    /// The connections that waited long enough, and how long until the next
    /// one did.
    pub(super) fn expired(&self) -> (Vec<Connection<S>>, Option<Duration>) {
        let now = self.clock.monotonic();
        let mut table = self.table();
        let count = table.idle.partition_point(|idle| idle.until <= now);
        let expired = table.idle.drain(..count);
        let expired = expired.map(|idle| idle.connection).collect();
        let next = table.idle.front();
        (expired, next.map(|idle| idle.until.saturating_sub(now)))
    }

    /// Keeps none from now on, and returns those that wait.
    pub(super) fn close(&self) -> Vec<Connection<S>> {
        let mut table = self.table();
        table.is_closed = true;
        let idle = table.idle.drain(..);
        idle.map(|idle| idle.connection).collect()
    }

    /// Has `domain` wait no more: another of its servers had room.
    pub(super) fn stop_waiting(&self, domain: &DomainName) {
        self.table().waiting.retain(|(waits, _)| waits != domain);
    }

    /// The domains that wait for a place.
    pub(super) fn waiting(&self) -> Vec<DomainName> {
        let table = self.table();
        table
            .waiting
            .iter()
            .map(|(domain, _)| domain.clone())
            .collect()
    }

    /// How many are open, or about to be.
    pub(super) fn count(&self) -> usize {
        self.table().taken.values().sum()
    }

    /// Waits until a connection ends or waits for a message, or returns at once
    /// when one did since the last time. For one worker.
    pub(super) async fn changed(&self) {
        self.changed.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::SystemClock;
    use tokio::io::DuplexStream;

    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).expect("a name")
    }

    /// A place to `server` for `domain`, unless it is full.
    fn place(
        connections: &Arc<Connections<DuplexStream>>,
        server: &str,
        domain: &str,
    ) -> Option<Place<DuplexStream>> {
        match connections.find(&name(server), &[], &name(domain)) {
            Found::Room(place) => Some(place),
            Found::Full { .. } => None,
            _ => panic!("no connection waits"),
        }
    }

    #[test]
    fn a_place_given_back_calls_as_many_domains_as_there_are_places() {
        let connections = Arc::new(Connections::new(Arc::new(SystemClock)));
        let (server, other) = ("mx.example.net", "mx.example.org");
        let mut places: Vec<_> = (0..OUTBOUND_CONNECTIONS_PER_HOST_MAX)
            .map(|_| place(&connections, server, "first.example").expect("room"))
            .collect();
        assert_eq!(connections.count(), OUTBOUND_CONNECTIONS_PER_HOST_MAX);
        let count = 2 * OUTBOUND_CONNECTIONS_PER_HOST_MAX;
        let domains: Vec<String> = (0..count)
            .map(|number| format!("d{number}.example"))
            .collect();
        for domain in &domains {
            assert!(place(&connections, server, domain).is_none());
        }
        assert!(place(&connections, other, "first.example").is_some());
        assert_eq!(connections.waiting().len(), count, "of another server");

        places.pop();
        // Those that came first.
        let left = domains[OUTBOUND_CONNECTIONS_PER_HOST_MAX..].iter();
        let left: Vec<_> = left.map(|domain| name(domain)).collect();
        assert_eq!(connections.waiting(), left);
        connections.stop_waiting(&left[0]);
        assert_eq!(connections.waiting(), left[1..]);
        drop(places);
        assert!(connections.waiting().is_empty());
        assert_eq!(connections.count(), 0);
    }

    #[test]
    fn a_domain_past_those_that_may_wait_is_told_so() {
        let connections = Arc::new(Connections::new(Arc::new(SystemClock)));
        let server = "mx.example.net";
        let _places: Vec<_> = (0..OUTBOUND_CONNECTIONS_PER_HOST_MAX)
            .map(|_| place(&connections, server, "first.example"))
            .collect();
        for number in 0..=OUTBOUND_DOMAINS_PAUSED_MAX {
            let domain = name(&format!("d{number}.example"));
            let Found::Full { waits } = connections.find(&name(server), &[], &domain) else {
                panic!("it has room");
            };
            assert_eq!(waits, number < OUTBOUND_DOMAINS_PAUSED_MAX);
        }
        assert_eq!(connections.waiting().len(), OUTBOUND_DOMAINS_PAUSED_MAX);
    }
}

//! Counts the unknown recipients each address names, over all its sessions.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_types::Clock;
use tabellarius_types::limits::{
    SMTP_GUESSERS_MAX, SMTP_GUESSES_MAX, SMTP_GUESSES_PER_NETWORK_MAX, SMTP_GUESSES_PERIOD,
};
use tabellarius_types::peer::{Peer, SendingClient, link, subscriber};

/// The addresses that named recipients nobody has here. One for the process:
/// the sessions fill it and ask it, a listener has nothing to do with it.
///
/// - Past the limit, the refusal of each further unknown recipient comes
///   after [`SMTP_GUESS_WAIT`](tabellarius_types::limits::SMTP_GUESS_WAIT).
///   Nothing else changes for the address: many senders may share it.
/// - An IPv6 peer counts by its network of 64 bits. Those of a network of 48
///   bits have a limit together too, which is about the ones counted here.
/// - An address is remembered for [`SMTP_GUESSES_PERIOD`] from its first
///   unknown recipient, whatever it does meanwhile, and dropped by the first
///   session after that. It is in memory alone, and in no log.
/// - The table has a fixed size, and a full one takes no new address: nobody
///   in it is forgotten for another one, and nobody waits for what another
///   one did. So whoever fills it has every address that is not in it go
///   uncounted until there is room, which [`Guesses::counted`] shows. The
///   limit of each session holds all the same.
/// - What a Trusted relay names counts for the client it speaks for, if that
///   has an address, and the relay never waits: it relays what strangers
///   guess, and with it the mail of everybody.
pub struct Guesses {
    clock: Arc<dyn Clock>,
    table: Mutex<Table>,
}

struct Count {
    unknown: usize,
    forgotten_at: Duration,
}

struct Table {
    /// By IPv4 address, or IPv6 network of 64 bits.
    counts: HashMap<IpAddr, Count>,
    /// When the first of them is to be forgotten.
    next: Duration,
}

impl Guesses {
    /// Nobody guessed yet.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            table: Mutex::new(Table {
                counts: HashMap::new(),
                next: Duration::MAX,
            }),
        }
    }

    /// The addresses counted now, for a metric: at [`SMTP_GUESSERS_MAX`] no
    /// other one is.
    pub fn counted(&self) -> usize {
        self.table().counts.len()
    }

    /// Drops the addresses whose time is over.
    pub(crate) fn forget(&self) {
        drop(self.table());
    }

    /// Counts an unknown recipient `peer` named. Says whether its refusal is
    /// to wait: the address of the peer was past the limit before.
    pub(crate) fn note(&self, peer: &Peer) -> bool {
        let mut table = self.table();
        let (address, is_relayed) = match peer.sending_client() {
            SendingClient::Direct(address) => (address, false),
            SendingClient::Relayed { address, .. } => (address, true),
            SendingClient::Unknown { .. } => return false,
        };
        if table.is_past_limit(address) {
            return !is_relayed;
        }
        table.add(address, self.clock.monotonic() + SMTP_GUESSES_PERIOD);
        false
    }

    /// The table, without what is to be forgotten.
    fn table(&self) -> MutexGuard<'_, Table> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.forget(self.clock.monotonic());
        table
    }
}

impl Table {
    fn is_past_limit(&self, address: IpAddr) -> bool {
        let own = self.counts.get(&link(address));
        own.is_some_and(|count| count.unknown >= SMTP_GUESSES_MAX)
            || address.to_canonical().is_ipv6()
                && self.of_subscriber(address) >= SMTP_GUESSES_PER_NETWORK_MAX
    }

    /// What the networks of the subscriber `address` belongs to named
    /// together. Added up each time: a count of its own would go on without
    /// the network that causes it, once the table is full.
    fn of_subscriber(&self, address: IpAddr) -> usize {
        let shared = subscriber(address);
        let counts = self.counts.iter();
        counts
            .filter(|(link, _)| subscriber(**link) == shared)
            .map(|(_, count)| count.unknown)
            .sum()
    }

    fn add(&mut self, address: IpAddr, forgotten_at: Duration) {
        let address = link(address);
        if let Some(count) = self.counts.get_mut(&address) {
            count.unknown += 1;
        } else if self.counts.len() < SMTP_GUESSERS_MAX {
            // All of it at once: a table that grows holds the old one and
            // the new one for a while. The system gives the pages as they
            // are used.
            if self.counts.is_empty() {
                self.counts.reserve(SMTP_GUESSERS_MAX);
            }
            let count = Count {
                unknown: 1,
                forgotten_at,
            };
            self.counts.insert(address, count);
            self.next = self.next.min(forgotten_at);
        }
    }

    fn forget(&mut self, now: Duration) {
        if now < self.next {
            return;
        }
        self.counts.retain(|_, count| count.forgotten_at > now);
        if self.counts.is_empty() {
            self.counts = HashMap::new();
        }
        let ends = self.counts.values().map(|count| count.forgotten_at);
        self.next = ends.min().unwrap_or(Duration::MAX);
    }
}

/// Shows no address: a log may take it.
impl fmt::Debug for Guesses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Guesses").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tabellarius_types::ManualClock;
    use tabellarius_types::limits::SMTP_GUESSERS_BYTES;
    use tabellarius_types::peer::{OriginalClient, TrustedRelays};

    use super::*;
    use crate::scratch::Scratch;
    use crate::support::{PEER, RELAY, Stage};

    fn peer(address: &str) -> Peer {
        Peer::direct(address.parse().expect("an address"))
    }

    fn guesses() -> (Arc<ManualClock>, Guesses) {
        let clock = Arc::new(ManualClock::new(0));
        (clock.clone(), Guesses::new(clock))
    }

    fn note_many(guesses: &Guesses, peer: &Peer, count: usize) {
        for _ in 0..count {
            assert!(!guesses.note(peer));
        }
    }

    /// The bytes the table has, which it never changes but to drop them all.
    fn taken(guesses: &Guesses) -> u64 {
        let table = guesses.table.lock().unwrap();
        // One slot in eight stays free, and each has a byte of its own.
        let slots = (table.counts.capacity() / 7 * 8).next_power_of_two();
        (slots * (size_of::<(IpAddr, Count)>() + 1)) as u64
    }

    #[test]
    fn an_address_waits_past_the_limit_until_its_time_is_over() {
        let (clock, guesses) = guesses();
        let guesser = peer("192.0.2.7");
        note_many(&guesses, &guesser, SMTP_GUESSES_MAX - 1);
        clock.elapse(SMTP_GUESSES_PERIOD / 2);
        note_many(&guesses, &guesser, 1);
        assert!(guesses.note(&guesser));
        assert!(guesses.note(&peer("::ffff:192.0.2.7")));
        for other in ["192.0.2.8", "2001:db8::7"] {
            assert!(!guesses.note(&peer(other)), "{other}");
        }

        // From the first guess: what it tried meanwhile adds nothing.
        clock.elapse(SMTP_GUESSES_PERIOD / 2 - Duration::from_secs(1));
        assert!(guesses.note(&guesser));
        clock.elapse(Duration::from_secs(1));
        note_many(&guesses, &guesser, SMTP_GUESSES_MAX);
        assert!(guesses.note(&guesser));
    }

    #[test]
    fn nothing_is_kept_of_an_address_after_its_time() {
        let relays = TrustedRelays::parse("192.0.2.25").expect("a list");
        let relay = relays.peer("192.0.2.25".parse().expect("an address"));
        let calls: [&dyn Fn(&Guesses); 3] = [
            &Guesses::forget,
            &|guesses| assert!(!guesses.note(&relay)),
            &|guesses| {
                guesses.counted();
            },
        ];
        for call in calls {
            let (clock, guesses) = guesses();
            let guessers = ["192.0.2.7", "192.0.2.8", "192.0.2.9"];
            for guesser in guessers {
                note_many(&guesses, &peer(guesser), 1);
                clock.elapse(SMTP_GUESSES_PERIOD / 4);
            }
            assert_eq!(guesses.counted(), guessers.len());
            for forgotten in guessers {
                clock.elapse(SMTP_GUESSES_PERIOD / 4);
                call(&guesses);
                let forgotten: IpAddr = forgotten.parse().expect("an address");
                let table = guesses.table.lock().unwrap();
                assert!(!table.counts.contains_key(&forgotten), "{forgotten}");
            }
            let table = guesses.table.lock().unwrap();
            assert_eq!((table.counts.len(), table.counts.capacity()), (0, 0));
        }
    }

    #[tokio::test]
    async fn the_next_session_forgets_whoever_had_its_time() {
        let scratch = Scratch::open("forgets").await;
        let stage = Stage::new(scratch.store.spool().clone());
        let guesses = &stage.server.guesses;
        for next in [PEER, RELAY] {
            note_many(guesses, &peer("198.51.100.7"), 1);
            stage.clock.elapse(SMTP_GUESSES_PERIOD);
            stage.hear_from(next, &[], false).await;
            let table = guesses.table.lock().unwrap();
            assert!(table.counts.is_empty(), "{next}");
        }
    }

    #[test]
    fn an_ipv6_peer_counts_by_its_networks() {
        let (_, guesses) = guesses();
        note_many(&guesses, &peer("2001:db8:0:1::7"), SMTP_GUESSES_MAX);
        assert!(guesses.note(&peer("2001:db8:0:1:ffff::1")));
        // One network at its limit does not slow the others, whatever it goes
        // on trying.
        for _ in 0..2 * SMTP_GUESSES_PER_NETWORK_MAX {
            assert!(guesses.note(&peer("2001:db8:0:1::8")));
        }

        // Several do.
        let of_each = SMTP_GUESSES_MAX;
        for link in 2..=SMTP_GUESSES_PER_NETWORK_MAX / of_each {
            note_many(&guesses, &peer(&format!("2001:db8:0:{link}::1")), of_each);
        }
        assert!(guesses.note(&peer("2001:db8:0:ffff::1")));
        assert!(!guesses.note(&peer("2001:db8:1:1::1")));
    }

    /// The network of 48 bits is past its limit before it fills the table.
    #[test]
    fn one_subscriber_does_not_fill_the_table() {
        let (_, guesses) = guesses();
        for link in 0..=u16::MAX {
            let address = Ipv6Addr::new(0x2001, 0xdb8, 0, link, 0, 0, 0, 1);
            guesses.note(&Peer::direct(address.into()));
        }
        assert_eq!(guesses.counted(), SMTP_GUESSES_PER_NETWORK_MAX);
    }

    #[test]
    fn a_full_table_forgets_nobody_and_slows_nobody() {
        let (clock, guesses) = guesses();
        let guesser = peer("192.0.2.7");
        let within = peer("2001:db8:0:1::7");
        note_many(&guesses, &guesser, SMTP_GUESSES_MAX);
        note_many(&guesses, &within, 1);
        let at_first = taken(&guesses);
        for number in 0..2 * SMTP_GUESSERS_MAX as u32 {
            let address = Ipv4Addr::from_bits(Ipv4Addr::new(10, 0, 0, 0).to_bits() + number);
            assert!(!guesses.note(&Peer::direct(address.into())));
            assert_eq!(taken(&guesses), at_first, "it grew");
        }
        assert!(at_first <= SMTP_GUESSERS_BYTES, "{at_first}");
        assert_eq!(guesses.counted(), SMTP_GUESSERS_MAX);
        assert!(guesses.note(&guesser));

        // Who comes late is not counted, for its network of 48 bits either.
        let late = [peer("198.51.100.7"), peer("2001:db8:0:2::7")];
        for late in &late {
            note_many(&guesses, late, 2 * SMTP_GUESSES_PER_NETWORK_MAX);
        }
        // Who is in it is.
        note_many(&guesses, &within, SMTP_GUESSES_MAX - 1);
        assert!(guesses.note(&within));

        // There is room again once they are forgotten.
        clock.elapse(SMTP_GUESSES_PERIOD);
        for late in &late {
            note_many(&guesses, late, SMTP_GUESSES_MAX);
            assert!(guesses.note(late));
        }
    }

    #[test]
    fn a_relay_never_waits_and_its_client_does_when_it_comes_itself() {
        let (_, guesses) = guesses();
        let relays = TrustedRelays::parse("192.0.2.25").expect("a list");
        let mut relay = relays.peer("192.0.2.25".parse().expect("an address"));
        // It says nothing of its client: nobody is counted.
        note_many(&guesses, &relay, 2 * SMTP_GUESSES_MAX);
        assert_eq!(guesses.counted(), 0);

        relay.speak_for(OriginalClient {
            address: Some("198.51.100.7".parse().expect("an address")),
            helo: None,
        });
        note_many(&guesses, &relay, 2 * SMTP_GUESSES_MAX);
        assert!(guesses.note(&peer("198.51.100.7")));

        // Not even for what it did before it was listed.
        let before = peer("192.0.2.25");
        note_many(&guesses, &before, SMTP_GUESSES_MAX);
        assert!(guesses.note(&before));
        assert!(!guesses.note(&relay));
    }

    #[test]
    fn its_debug_form_names_nobody() {
        let (_, guesses) = guesses();
        note_many(&guesses, &peer("192.0.2.7"), 1);
        assert!(!format!("{guesses:?}").contains("192"));
    }
}

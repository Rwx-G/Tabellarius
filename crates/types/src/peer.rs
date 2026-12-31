//! Who a connection comes from (AD-16): the address at its other end and,
//! apart from it, the client a Trusted relay says it speaks for.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::limits::TRUSTED_RELAYS_MAX;

/// The peer of a connection. What limits, logs or traces the connection goes
/// by [`Peer::address`]; what judges the sender of a message goes by
/// [`Peer::sending_client`]. An address mapped into IPv6 is the IPv4 one in
/// both.
///
/// [`TrustedRelays::peer`] alone makes one that may speak for a client.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer {
    address: IpAddr,
    /// Of a Trusted relay alone, even one that said nothing.
    original: Option<OriginalClient>,
}

impl Peer {
    /// A peer that speaks for itself, whatever its address.
    pub fn direct(address: IpAddr) -> Self {
        Self {
            address: address.to_canonical(),
            original: None,
        }
    }

    /// The address the connection comes from: that of the relay, for mail
    /// that comes through one.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Whether the peer is a Trusted relay, believed about its client.
    pub fn is_trusted_relay(&self) -> bool {
        self.original.is_some()
    }

    /// Has a Trusted relay speak for `client` from now on, in the place of
    /// the one before; nothing changes for another peer. An address no client
    /// can have counts as not known: the relay speaks of itself.
    pub fn speak_for(&mut self, client: OriginalClient) {
        if let Some(original) = &mut self.original {
            let address = client.address.map(|address| address.to_canonical());
            *original = OriginalClient {
                address: address
                    .filter(|address| !address.is_loopback() && !is_of_no_host(address)),
                helo: client.helo,
            };
        }
    }

    /// The client a message of this peer came from, to keep with the message:
    /// the peer itself, which called itself `hello`, or the one a Trusted
    /// relay speaks for. What the relay does not know stays unknown.
    pub fn original_client(&self, hello: &str) -> OriginalClient {
        self.original.clone().unwrap_or_else(|| OriginalClient {
            address: Some(self.address),
            helo: Some(hello.to_owned()),
        })
    }

    /// Whom to judge as the sender. The data of a relay never stand for what
    /// is not known of its client.
    pub fn sending_client(&self) -> SendingClient<'_> {
        let Some(original) = &self.original else {
            return SendingClient::Direct(self.address);
        };
        let helo = original.helo.as_deref();
        match original.address {
            Some(address) => SendingClient::Relayed { address, helo },
            None => SendingClient::Unknown { helo },
        }
    }
}

/// Shows no address: a log may take it.
impl fmt::Debug for Peer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Peer")
            .field("original", &self.original)
            .finish_non_exhaustive()
    }
}

/// Who gave the server, or a Trusted relay before it, a message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SendingClient<'a> {
    /// The peer itself, at this address. Its `HELO` name is that of the
    /// session.
    Direct(IpAddr),
    /// The client a Trusted relay speaks for.
    Relayed {
        address: IpAddr,
        /// The name it gave in `HELO` or `EHLO`, unchecked.
        helo: Option<&'a str>,
    },
    /// A client behind a Trusted relay whose address nobody knows, so that
    /// no check of an address can be made.
    Unknown {
        /// The name it gave in `HELO` or `EHLO`, unchecked.
        helo: Option<&'a str>,
    },
}

/// Shows which one it is, and nothing of it.
impl fmt::Debug for SendingClient<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, helo) = match self {
            Self::Direct(_) => return formatter.write_str("Direct"),
            Self::Relayed { helo, .. } => ("Relayed", helo),
            Self::Unknown { helo } => ("Unknown", helo),
        };
        formatter
            .debug_struct(name)
            .field("helo", &helo.is_some())
            .finish_non_exhaustive()
    }
}

/// The client a message comes from, as far as it is known: what a Trusted
/// relay says of its own, or a peer that speaks for itself.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalClient {
    /// Where it connected from.
    pub address: Option<IpAddr>,
    /// The name it gave in `HELO` or `EHLO`, unchecked.
    pub helo: Option<String>,
}

/// Shows which fields are there, and nothing of them.
impl fmt::Debug for OriginalClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OriginalClient")
            .field("address", &self.address.is_some())
            .field("helo", &self.helo.is_some())
            .finish()
    }
}

/// The addresses of the Trusted relays, as the setting lists them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedRelays(BTreeSet<IpAddr>);

impl TrustedRelays {
    /// Reads addresses separated by commas; none in a blank text. `None` for
    /// anything else than up to [`TRUSTED_RELAYS_MAX`] single addresses a
    /// relay can have, each there once. A link-local one is that of another
    /// host on each link, and nothing here says which.
    pub fn parse(text: &str) -> Option<Self> {
        let mut relays = BTreeSet::new();
        if !text.trim().is_empty() {
            for address in text.split(',') {
                let address: IpAddr = address.trim().parse().ok()?;
                let address = address.to_canonical();
                let is_link_local =
                    matches!(address, IpAddr::V6(address) if address.is_unicast_link_local());
                if is_of_no_host(&address) || is_link_local || !relays.insert(address) {
                    return None;
                }
            }
        }
        (relays.len() <= TRUSTED_RELAYS_MAX).then_some(Self(relays))
    }

    /// Whether [`TrustedRelays::parse`] reads `text`.
    pub fn allows(text: &str) -> bool {
        Self::parse(text).is_some()
    }

    /// What [`TrustedRelays::allows`] accepts, in words.
    pub fn describe() -> String {
        format!(
            "at most {TRUSTED_RELAYS_MAX} IPv4 or IPv6 addresses separated by commas, each once, without a network or a name, and none that is unspecified, multicast, broadcast or IPv6 link-local, or nothing"
        )
    }

    /// The peer a connection from `address` has: a Trusted relay that said
    /// nothing yet when it is listed, or one that speaks for itself.
    pub fn peer(&self, address: IpAddr) -> Peer {
        let mut peer = Peer::direct(address);
        if self.0.contains(&peer.address) {
            peer.original = Some(OriginalClient::default());
        }
        peer
    }
}

/// The bits of an IPv6 address that are the least a subscriber gets.
pub const LINK_PREFIX: u32 = 64;
/// Those of the most a subscriber usually gets (RFC 6177).
const SUBSCRIBER_PREFIX: u32 = 48;
/// The bits of an IPv4 address that name the least network routed on its own.
const ROUTED_IPV4_PREFIX: u32 = 24;

/// What counts as one address where peers are limited: an IPv4 address, or
/// the IPv6 network of 64 bits `address` is in, any address of which a host
/// can take.
pub fn link(address: IpAddr) -> IpAddr {
    network(address, Ipv4Addr::BITS, LINK_PREFIX)
}

/// Where sign-ins are counted together: the IPv4 network of 24 bits, or the
/// IPv6 one of 64 bits, `address` is in. A guesser that rents hosts gets IPv4
/// addresses that are neighbours.
///
/// ```
/// use tabellarius_types::peer::source_network;
///
/// let network = |address: &str| source_network(address.parse().expect("an address"));
/// assert_eq!(network("192.0.2.1"), network("192.0.2.254"));
/// assert_ne!(network("192.0.2.1"), network("198.51.100.1"));
/// ```
pub fn source_network(address: IpAddr) -> IpAddr {
    network(address, ROUTED_IPV4_PREFIX, LINK_PREFIX)
}

/// What one subscriber may have at most: an IPv4 address, or the IPv6 network
/// of 48 bits `address` is in.
pub fn subscriber(address: IpAddr) -> IpAddr {
    network(address, Ipv4Addr::BITS, SUBSCRIBER_PREFIX)
}

fn network(address: IpAddr, ipv4_prefix: u32, ipv6_prefix: u32) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from_bits(
            address.to_bits() & (u32::MAX << (Ipv4Addr::BITS - ipv4_prefix)),
        )),
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(
            address.to_bits() & (u128::MAX << (Ipv6Addr::BITS - ipv6_prefix)),
        )),
    }
}

/// Whether no single host has `address`, which is not an IPv4 one mapped into
/// IPv6.
pub(crate) fn is_of_no_host(address: &IpAddr) -> bool {
    let is_broadcast = matches!(address, IpAddr::V4(address) if address.is_broadcast());
    address.is_unspecified() || address.is_multicast() || is_broadcast
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "192.0.2.1";

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn relays(text: &str) -> TrustedRelays {
        TrustedRelays::parse(text).expect(text)
    }

    fn client(address: Option<&str>, helo: Option<&str>) -> OriginalClient {
        OriginalClient {
            address: address.map(ip),
            helo: helo.map(str::to_owned),
        }
    }

    #[test]
    fn an_address_is_counted_by_its_networks() {
        for (address, of_link, of_subscriber, of_source) in [
            ("192.0.2.131", "192.0.2.131", "192.0.2.131", "192.0.2.0"),
            (
                "::ffff:192.0.2.131",
                "192.0.2.131",
                "192.0.2.131",
                "192.0.2.0",
            ),
            (
                "2001:db8:1:8003:8003::6",
                "2001:db8:1:8003::",
                "2001:db8:1::",
                "2001:db8:1:8003::",
            ),
        ] {
            assert_eq!(link(ip(address)), ip(of_link));
            assert_eq!(subscriber(ip(address)), ip(of_subscriber));
            assert_eq!(source_network(ip(address)), ip(of_source));
        }
    }

    #[test]
    fn the_address_of_a_relay_and_that_of_its_client_stay_apart() {
        let mut peer = relays(RELAY).peer(ip("::ffff:192.0.2.1"));
        assert!(peer.is_trusted_relay());
        let helo = Some("client.example.org");
        peer.speak_for(client(Some("::ffff:198.51.100.7"), helo));
        assert_eq!(peer.address(), ip(RELAY));
        let address = ip("198.51.100.7");
        let expected = SendingClient::Relayed { address, helo };
        assert!(peer.sending_client() == expected);

        // The next one takes nothing from it.
        peer.speak_for(client(Some("2001:db8::7"), None));
        let address = ip("2001:db8::7");
        let expected = SendingClient::Relayed {
            address,
            helo: None,
        };
        assert!(peer.sending_client() == expected);
        peer.speak_for(client(None, helo));
        assert!(peer.sending_client() == SendingClient::Unknown { helo });
        assert_eq!(peer.address(), ip(RELAY));
    }

    #[test]
    fn what_is_kept_of_a_client_is_what_is_known_of_it() {
        let hello = "relay.example.net";
        let mut peer = Peer::direct(ip(RELAY));
        let itself = client(Some(RELAY), Some(hello));
        assert!(peer.original_client(hello) == itself);
        // A peer that is no relay speaks for nobody.
        peer.speak_for(client(Some("198.51.100.7"), None));
        assert!(peer.original_client(hello) == itself);

        let mut relay = relays(RELAY).peer(ip(RELAY));
        assert!(relay.original_client(hello) == client(None, None));
        for (address, helo) in [
            (Some("198.51.100.7"), Some("client.example.org")),
            (Some("198.51.100.7"), None),
            (None, Some("client.example.org")),
        ] {
            relay.speak_for(client(address, helo));
            assert!(relay.original_client(hello) == client(address, helo));
        }
    }

    #[test]
    fn a_peer_that_is_not_listed_speaks_for_itself_whatever_it_says() {
        let unlisted = ip("::ffff:192.0.2.2");
        for mut peer in [
            Peer::direct(unlisted),
            relays(RELAY).peer(unlisted),
            TrustedRelays::default().peer(unlisted),
        ] {
            assert!(!peer.is_trusted_relay());
            peer.speak_for(client(Some("198.51.100.7"), Some("client.example.org")));
            assert!(!peer.is_trusted_relay());
            assert_eq!(peer.address(), ip("192.0.2.2"));
            assert!(peer.sending_client() == SendingClient::Direct(ip("192.0.2.2")));
        }
    }

    #[test]
    fn a_relay_that_said_nothing_is_not_taken_for_the_client() {
        let silent = relays(RELAY).peer(ip(RELAY));
        assert!(silent.is_trusted_relay());
        assert!(silent.sending_client() == SendingClient::Unknown { helo: None });
        assert!(silent != Peer::direct(ip(RELAY)));
    }

    #[test]
    fn a_client_at_an_address_no_client_has_is_not_known() {
        let mut peer = relays(RELAY).peer(ip(RELAY));
        let helo = Some("relay.example.com");
        for address in [
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "::ffff:224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            peer.speak_for(client(Some(address), helo));
            let is_unknown = peer.sending_client() == SendingClient::Unknown { helo };
            assert!(is_unknown, "{address}");
        }
        for address in ["10.0.0.1", "192.0.2.255", "fe80::1", "fd00::1"] {
            peer.speak_for(client(Some(address), helo));
            let address = ip(address);
            let is_known = peer.sending_client() == SendingClient::Relayed { address, helo };
            assert!(is_known, "{address}");
        }
    }

    #[test]
    fn nothing_of_a_peer_nor_of_its_client_goes_into_a_log() {
        let original = client(Some("198.51.100.7"), Some("client.example.org"));
        let mut relayed = relays(RELAY).peer(ip(RELAY));
        relayed.speak_for(original.clone());
        let mut unknown = relayed.clone();
        unknown.speak_for(client(None, None));
        let direct = Peer::direct(ip(RELAY));
        for (shown, expected) in [
            (
                format!("{original:?}"),
                "OriginalClient { address: true, helo: true }",
            ),
            (
                format!("{relayed:?}"),
                "Peer { original: Some(OriginalClient { address: true, helo: true }), .. }",
            ),
            (
                format!("{unknown:?}"),
                "Peer { original: Some(OriginalClient { address: false, helo: false }), .. }",
            ),
            (format!("{direct:?}"), "Peer { original: None, .. }"),
            (
                format!("{:?}", relayed.sending_client()),
                "Relayed { helo: true, .. }",
            ),
            (
                format!("{:?}", unknown.sending_client()),
                "Unknown { helo: false, .. }",
            ),
            (format!("{:?}", direct.sending_client()), "Direct"),
        ] {
            assert_eq!(shown, expected);
        }
    }

    #[test]
    fn single_addresses_are_listed_once_each() {
        for (text, trusted) in [
            ("", &[][..]),
            ("  ", &[]),
            ("192.0.2.1", &["192.0.2.1", "::ffff:192.0.2.1"]),
            ("::ffff:192.0.2.1", &["192.0.2.1", "::ffff:192.0.2.1"]),
            (" 192.0.2.1 ,2001:DB8:0:0::1", &["192.0.2.1", "2001:db8::1"]),
            // A relay on the same host, or on its network.
            ("127.0.0.1,::1", &["127.0.0.1", "::1"]),
            ("10.0.0.10,fd00::1", &["10.0.0.10", "fd00::1"]),
        ] {
            assert!(TrustedRelays::allows(text), "{text}");
            let relays = relays(text);
            for address in trusted {
                assert!(
                    relays.peer(ip(address)).is_trusted_relay(),
                    "{address} in {text}"
                );
            }
            for address in ["192.0.2.2", "2001:db8::2"] {
                assert!(!relays.peer(ip(address)).is_trusted_relay(), "{text}");
            }
        }
        assert_eq!(TrustedRelays::parse(""), Some(TrustedRelays::default()));
        for text in [
            "192.0.2.0/24",
            "2001:db8::/32",
            "192.0.2.1-192.0.2.9",
            "relay.example.com",
            "[2001:db8::1]",
            "IPv6:2001:db8::1",
            "192.0.2.1:25",
            "fe80::1%eth0",
            "192.0.2.1 192.0.2.2",
            "192.0.2.1;192.0.2.2",
            "192.0.2.1,",
            ",",
            "192.0.2.1,192.0.2.1",
            "192.0.2.1,::ffff:192.0.2.1",
            "2001:db8::1,2001:DB8:0::1",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "fe80::1",
            "192.0.2.1,febf::1",
        ] {
            assert!(!TrustedRelays::allows(text), "{text}");
        }
    }

    #[test]
    fn the_list_has_a_longest_length() {
        let list = |count: usize| {
            let addresses: Vec<_> = (0..count).map(|last| format!("192.0.2.{last}")).collect();
            addresses.join(",")
        };
        assert!(TrustedRelays::allows(&list(TRUSTED_RELAYS_MAX)));
        assert!(!TrustedRelays::allows(&list(TRUSTED_RELAYS_MAX + 1)));
        assert!(TrustedRelays::describe().contains(&TRUSTED_RELAYS_MAX.to_string()));
    }
}

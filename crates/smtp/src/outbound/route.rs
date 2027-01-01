//! The servers a domain takes its mail at, and the ways to them.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tabellarius_crypto::random_number;
use tabellarius_dns::{Absence, Answer, Found, HostAddresses, RData};
use tabellarius_queue::OwnCause;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::OUTBOUND_SERVERS_PER_TRY_MAX;
use tabellarius_types::reach::unreachable;
use tokio::io::{AsyncRead, AsyncWrite};

/// What the delivery asks of the network.
pub trait Network: Send + Sync + 'static {
    /// A connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Waits until the DNS can be asked. Without an answer a message waits for
    /// its next try, so nothing is claimed before.
    fn ready(&self) -> impl Future<Output = ()> + Send;

    /// The MX records of `domain`.
    fn servers_of(&self, domain: &DomainName) -> impl Future<Output = Answer> + Send;

    /// The addresses of `host`.
    fn addresses_of(&self, host: &DomainName) -> impl Future<Output = HostAddresses> + Send;

    /// Whether `address` is one of this host.
    fn is_own(&self, address: IpAddr) -> bool;

    /// Connects to the mail server at `address`, from `source` if it is given.
    /// The caller bounds the time.
    fn connect(
        &self,
        address: IpAddr,
        source: Option<IpAddr>,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// The addresses of this host that mail leaves from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// That for IPv4, where the host does not choose it.
    pub ipv4: Option<Ipv4Addr>,
    /// That for IPv6. Without one no mail leaves over IPv6.
    pub ipv6: Option<Ipv6Addr>,
}

/// The servers of a domain, in the order they are tried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Whether what says so, the MX records or that there are none, is proven by
    /// DNSSEC.
    pub is_secure: bool,
    /// Whether the domain has no MX record, and is its own server.
    pub is_implicit: bool,
    /// Whether the domain has servers that are not among them: their names
    /// cannot be read, or there are too many.
    pub has_others: bool,
    /// Those of equal preference together.
    groups: VecDeque<Vec<DomainName>>,
}

/// The servers of equal preference, with their addresses.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Group {
    pub(super) servers: Vec<Server>,
    /// Whether one of them is this server.
    pub(super) has_ourselves: bool,
    /// Whether one has no address to go to, and the DNS did not say all of
    /// them.
    pub(super) is_unresolved: bool,
}

/// A server with the addresses that can be reached, maybe none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Server {
    pub(super) name: DomainName,
    pub(super) addresses: Vec<IpAddr>,
    /// Whether it has others.
    pub(super) has_unreachable: bool,
}

impl Route {
    /// Where `domain` takes its mail. An error is the reason it takes none:
    /// for now with [`OwnCause::NoDnsAnswer`], for good with the others.
    pub async fn find<N: Network>(network: &N, domain: &DomainName) -> Result<Self, OwnCause> {
        let (is_secure, found) = match network.servers_of(domain).await {
            Answer::Secure(found) => (true, found),
            Answer::Insecure(found) => (false, found),
            Answer::Bogus | Answer::Unavailable { .. } => return Err(OwnCause::NoDnsAnswer),
        };
        let records = match found {
            Found::Records(records) => records,
            Found::Absent(Absence::Name) => return Err(OwnCause::DomainAbsent),
            Found::Absent(Absence::Records) => {
                return Ok(Self {
                    is_secure,
                    is_implicit: true,
                    has_others: false,
                    groups: VecDeque::from([vec![domain.clone()]]),
                });
            }
        };
        let exchangers: Vec<(u16, String)> = records
            .iter()
            .filter_map(|record| match record {
                RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii())),
                _ => None,
            })
            .collect();
        if let [(_, only)] = exchangers.as_slice()
            && only == "."
        {
            return Err(OwnCause::NoMx);
        }
        let count = exchangers.len();
        let named = exchangers.into_iter().filter_map(|(preference, name)| {
            let name = DomainName::parse_exchanger(&name).ok()?;
            Some((preference, name))
        });
        let mut servers: Vec<_> = named.collect();
        shuffle(&mut servers);
        servers.sort_by_key(|(preference, _)| *preference);
        servers.truncate(OUTBOUND_SERVERS_PER_TRY_MAX);
        let has_others = servers.is_empty() || servers.len() < count;
        let groups = servers.chunk_by(|(one, _), (other, _)| one == other);
        Ok(Self {
            is_secure,
            is_implicit: false,
            has_others,
            groups: groups
                .map(|group| group.iter().map(|(_, name)| name.clone()).collect())
                .collect(),
        })
    }

    /// Whether there is another group.
    pub(super) fn has_next(&self) -> bool {
        !self.groups.is_empty()
    }

    /// The next servers, with the addresses of all of them: one that is
    /// `mail_host` rules the others of its preference out.
    pub(super) async fn next_group<N: Network>(
        &mut self,
        network: &N,
        mail_host: &DomainName,
    ) -> Option<Group> {
        let mut group = Group::default();
        for name in self.groups.pop_front()? {
            group.has_ourselves |= name == *mail_host;
            let HostAddresses { found, missing } = network.addresses_of(&name).await;
            let count = found.len();
            let reachable = found.into_iter().filter(|&to| unreachable(to).is_none());
            let addresses: Vec<IpAddr> = reachable.collect();
            group.is_unresolved |= addresses.is_empty() && missing.is_some();
            group.has_ourselves |= addresses.iter().any(|&address| network.is_own(address));
            group.servers.push(Server {
                name,
                has_unreachable: addresses.len() < count,
                addresses,
            });
        }
        Some(group)
    }
}

impl Server {
    /// The addresses mail can leave to from `sources`, each with its source:
    /// those of IPv6 first.
    pub(super) fn ways(&self, sources: Sources) -> Vec<(IpAddr, Option<IpAddr>)> {
        let of_v6 = self.addresses.iter().filter(|address| address.is_ipv6());
        let of_v4 = self.addresses.iter().filter(|address| address.is_ipv4());
        let of_v6 = of_v6.filter_map(|&to| sources.ipv6.map(|from| (to, Some(from.into()))));
        let of_v4 = of_v4.map(|&to| (to, sources.ipv4.map(IpAddr::from)));
        of_v6.chain(of_v4).collect()
    }
}

/// Puts `items` in any order. Without random numbers they stay in that of the
/// DNS, which most resolvers vary too.
fn shuffle<T>(items: &mut [T]) {
    for last in (1..items.len()).rev() {
        let Ok(number) = random_number() else {
            return;
        };
        let other = number.unsigned_abs() % (last as u64 + 1);
        items.swap(last, other as usize);
    }
}

//! The servers a domain takes its mail at, and the ways to them.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tabellarius_crypto::random_number;
use tabellarius_dns::{Absence, Answer, Dane, Found, HostAddresses, RData, Undecided};
use tabellarius_fetch::KeepError;
use tabellarius_queue::OwnCause;
use tabellarius_tls::{TrustAnchors, TrustAnchorsError};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{OUTBOUND_SERVERS_LEFT_PER_TRY_MAX, OUTBOUND_SERVERS_PER_TRY_MAX};
use tabellarius_types::reach::unreachable;
use tokio::io::{AsyncRead, AsyncWrite};

/// What the delivery asks of the network.
pub trait Network: Send + Sync + 'static {
    /// A connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Waits until the DNS can be asked. Without an answer a message waits for
    /// its next try, so nothing is claimed before.
    fn ready(&self) -> impl Future<Output = ()> + Send;

    /// The MX records of `domain`, and the name they are about when there is an
    /// answer: the domain, or the end of its aliases.
    fn servers_of(&self, domain: &DomainName) -> impl Future<Output = (Answer, String)> + Send;

    /// The addresses of `host`.
    fn addresses_of(&self, host: &DomainName) -> impl Future<Output = HostAddresses> + Send;

    /// Whether DANE applies to the mail server `host`, and with which TLSA
    /// records. The error is no absence of them.
    fn dane(&self, host: &DomainName) -> impl Future<Output = Result<Dane, Undecided>> + Send;

    /// The MTA-STS policy of `domain`. The error is that of one that is kept and
    /// cannot be read, and never stands for none.
    fn policy_of(
        &self,
        domain: &DomainName,
    ) -> impl Future<Output = Result<Arc<tabellarius_fetch::Found>, KeepError>> + Send;

    /// The certification authorities a policy has the certificates checked by.
    fn authorities(&self) -> impl Future<Output = Result<TrustAnchors, TrustAnchorsError>> + Send;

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
    /// The names of the domain that a certificate may have, where that is
    /// proven: its own, and that of the end of its aliases (RFC 7672, section
    /// 3.2.2).
    pub names: Vec<String>,
    /// Whether the domain has no MX record, and is its own server.
    pub is_implicit: bool,
    /// Whether the domain has servers that are not among them: their names
    /// cannot be read, or there are too many.
    pub has_others: bool,
    /// Those of equal preference together.
    groups: VecDeque<Vec<DomainName>>,
}

/// Why a domain takes no mail anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nowhere {
    /// For now with [`OwnCause::NoDnsAnswer`], for good with the others.
    pub cause: OwnCause,
    /// Whether DNSSEC proves it.
    pub is_secure: bool,
}

/// The servers of equal preference, with their addresses.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Group {
    pub(super) servers: Vec<Server>,
    /// Whether one has no address to go to, and the DNS did not say all of
    /// them.
    pub(super) is_unresolved: bool,
}

/// A server with the addresses that can be reached, maybe none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Server {
    pub(super) name: DomainName,
    /// Whether an address of it is one of this host.
    pub(super) is_own: bool,
    pub(super) addresses: Vec<IpAddr>,
    /// Whether it has others.
    pub(super) has_unreachable: bool,
    /// Whether it has none to go to, and the DNS did not say all of them.
    pub(super) is_unresolved: bool,
}

impl Route {
    /// Where `domain` takes its mail.
    pub async fn find<N: Network>(network: &N, domain: &DomainName) -> Result<Self, Nowhere> {
        let (answer, end) = network.servers_of(domain).await;
        let (is_secure, found) = match answer {
            Answer::Secure(found) => (true, found),
            Answer::Insecure(found) => (false, found),
            Answer::Bogus | Answer::Unavailable { .. } => {
                return Err(Nowhere {
                    cause: OwnCause::NoDnsAnswer,
                    is_secure: false,
                });
            }
        };
        let nowhere = |cause| Nowhere { cause, is_secure };
        let mut names = Vec::new();
        if is_secure {
            names.push(domain.to_string());
            if end != domain.as_str() {
                names.push(end);
            }
        }
        let records = match found {
            Found::Records(records) => records,
            Found::Absent(Absence::Name) => return Err(nowhere(OwnCause::DomainAbsent)),
            Found::Absent(Absence::Records) => {
                return Ok(Self {
                    is_secure,
                    names,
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
            return Err(nowhere(OwnCause::NoMx));
        }
        let count = exchangers.len();
        let named = exchangers.into_iter().filter_map(|(preference, name)| {
            let name = DomainName::parse_exchanger(&name).ok()?;
            Some((preference, name))
        });
        let mut servers: Vec<_> = named.collect();
        shuffle(&mut servers);
        servers.sort_by_key(|(preference, _)| *preference);
        let has_others = servers.is_empty() || servers.len() < count;
        let groups = servers.chunk_by(|(one, _), (other, _)| one == other);
        Ok(Self {
            is_secure,
            names,
            is_implicit: false,
            has_others,
            groups: groups
                .map(|group| group.iter().map(|(_, name)| name.clone()).collect())
                .collect(),
        })
    }

    /// Keeps as many servers as one attempt looks for. Those that are left
    /// whatever else is known of them, by `is_left`, take no place of the others:
    /// who names a server that the policy does not would push out those it does.
    /// `mail_host` stays in any case, since it rules out those after it.
    pub(super) fn keep(&mut self, mail_host: &DomainName, is_left: impl Fn(&DomainName) -> bool) {
        let (mut tried, mut left) = (0, 0);
        for group in &mut self.groups {
            group.retain(|name| {
                let (count, most) = match is_left(name) {
                    true => (&mut left, OUTBOUND_SERVERS_LEFT_PER_TRY_MAX),
                    false => (&mut tried, OUTBOUND_SERVERS_PER_TRY_MAX),
                };
                *count += 1;
                *count <= most || name == mail_host
            });
        }
        self.groups.retain(|group| !group.is_empty());
        self.has_others |= tried > OUTBOUND_SERVERS_PER_TRY_MAX;
    }

    /// The servers that are not tried yet.
    pub(super) fn servers(&self) -> impl Iterator<Item = &DomainName> {
        self.groups.iter().flatten()
    }

    /// Whether there is another group.
    pub(super) fn has_next(&self) -> bool {
        !self.groups.is_empty()
    }

    /// The next servers, with the addresses of all of them: this server among
    /// them rules the others of its preference out.
    pub(super) async fn next_group<N: Network>(&mut self, network: &N) -> Option<Group> {
        let mut group = Group::default();
        for name in self.groups.pop_front()? {
            let HostAddresses { found, missing } = network.addresses_of(&name).await;
            let count = found.len();
            let reachable = found.into_iter().filter(|&to| unreachable(to).is_none());
            let addresses: Vec<IpAddr> = reachable.collect();
            let is_unresolved = addresses.is_empty() && missing.is_some();
            group.is_unresolved |= is_unresolved;
            group.servers.push(Server {
                name,
                is_own: addresses.iter().any(|&address| network.is_own(address)),
                has_unreachable: addresses.len() < count,
                is_unresolved,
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

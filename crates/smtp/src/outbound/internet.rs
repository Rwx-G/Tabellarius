//! The network there is.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use tabellarius_dns::{Answer, Dane, Dns, HostAddresses, Undecided};
use tabellarius_fetch::{Found, KeepError, Policies};
use tabellarius_tls::{SharedAnchors, TrustAnchors, TrustAnchorsError};
use tabellarius_types::host::DomainName;
use tokio::net::{TcpSocket, TcpStream};

use super::route::Network;

/// The port mail servers take mail from others at.
const SMTP_PORT: u16 = 25;

/// Addresses no host has: that of a class kept for later, and one of the block
/// that only discards (RFC 6666).
const NOBODY: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1)),
];

/// The mail servers of the Internet, found through the resolver of the server.
pub struct Internet {
    dns: Arc<Dns>,
    policies: Policies,
    authorities: SharedAnchors,
}

impl Internet {
    /// Asks `dns`, and `policies` for what the domains ask of it. Certificates
    /// are checked by `authorities`.
    pub fn new(dns: Arc<Dns>, policies: Policies, authorities: SharedAnchors) -> Self {
        Self {
            dns,
            policies,
            authorities,
        }
    }
}

impl Network for Internet {
    type Stream = TcpStream;

    async fn ready(&self) {
        self.dns.checks_at_start().await;
    }

    async fn servers_of(&self, domain: &DomainName) -> (Answer, String) {
        self.dns.mail_servers(domain.as_str()).await
    }

    async fn addresses_of(&self, host: &DomainName) -> HostAddresses {
        self.dns.host_addresses(host).await
    }

    async fn dane(&self, host: &DomainName) -> Result<Dane, Undecided> {
        self.dns.dane(host.as_str(), SMTP_PORT).await
    }

    async fn policy_of(&self, domain: &DomainName) -> Result<Arc<Found>, KeepError> {
        self.policies.of(domain).await
    }

    async fn authorities(&self) -> Result<TrustAnchors, TrustAnchorsError> {
        self.authorities.get().await
    }

    fn is_own(&self, address: IpAddr) -> bool {
        // A host may let any address be bound (`ip_nonlocal_bind`): that says
        // nothing then, and the greeting still tells.
        let of_family = NOBODY
            .into_iter()
            .filter(|nobody| nobody.is_ipv4() == address.is_ipv4());
        can_bind(address) && !of_family.into_iter().any(can_bind)
    }

    async fn connect(&self, address: IpAddr, source: Option<IpAddr>) -> io::Result<TcpStream> {
        let socket = match address {
            IpAddr::V4(_) => TcpSocket::new_v4()?,
            IpAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if let Some(source) = source {
            socket.bind(SocketAddr::new(source, 0))?;
        }
        let stream = socket.connect(SocketAddr::new(address, SMTP_PORT)).await?;
        // Commands and replies take turns.
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

/// Whether a socket may have `address`; nothing is sent.
fn can_bind(address: IpAddr) -> bool {
    UdpSocket::bind(SocketAddr::new(address, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tabellarius_dns::{Settings, TrustAnchor};
    use tabellarius_fetch::{Fetcher, Keeping, KeptPolicies, KeptPolicy};
    use tabellarius_tls::{ClientTls, PolicyText};
    use tabellarius_types::SystemClock;
    use tabellarius_types::alert::NoAlerts;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn the_dns_is_not_ready_before_it_was_checked_and_again_after_a_failure() {
        let dns = Arc::new(Dns::new(Settings {
            resolv_conf: "/nonexistent/resolv.conf".into(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        }));
        struct Nowhere;
        impl KeptPolicies for Nowhere {
            fn read<'a>(&'a self, _: &'a DomainName) -> Keeping<'a, Option<KeptPolicy>> {
                Box::pin(async { Ok(None) })
            }

            fn write<'a>(&'a self, _: &'a DomainName, _: &'a KeptPolicy) -> Keeping<'a, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let clock = || Arc::new(SystemClock);
        let tls = ClientTls::new(Arc::new(PolicyText::default), clock());
        let fetcher = Fetcher::new(Arc::clone(&dns), tls);
        let policies = Policies::new(Arc::clone(&dns), fetcher, Arc::new(Nowhere), clock());
        let authorities = SharedAnchors::of_system(clock());
        let internet = Internet::new(Arc::clone(&dns), policies, authorities);
        for _ in 0..2 {
            let early = timeout(Duration::from_millis(20), internet.ready()).await;
            assert!(early.is_err());
            // It finds no nameserver.
            dns.check().await;
        }
        let ready = timeout(Duration::from_secs(5), internet.ready()).await;
        assert!(ready.is_ok());
    }

    #[test]
    fn the_addresses_of_the_host_are_told_from_those_of_others() {
        assert!(can_bind(Ipv4Addr::LOCALHOST.into()));
        for other in ["192.0.2.1", "2001:db8::1"] {
            assert!(!can_bind(other.parse().expect("an address")), "{other}");
        }
        assert!(!NOBODY.into_iter().any(can_bind));
    }
}

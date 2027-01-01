//! The network there is.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use tabellarius_dns::{Answer, Dns, HostAddresses, RecordType};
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
#[derive(Clone)]
pub struct Internet {
    dns: Arc<Dns>,
}

impl Internet {
    /// Asks `dns`.
    pub fn new(dns: Arc<Dns>) -> Self {
        Self { dns }
    }
}

impl Network for Internet {
    type Stream = TcpStream;

    async fn ready(&self) {
        self.dns.first_check().await;
    }

    async fn servers_of(&self, domain: &DomainName) -> Answer {
        self.dns.lookup(domain.as_str(), RecordType::MX).await
    }

    async fn addresses_of(&self, host: &DomainName) -> HostAddresses {
        self.dns.host_addresses(host).await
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
    use tabellarius_types::SystemClock;
    use tabellarius_types::alert::NoAlerts;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn the_dns_is_not_ready_before_its_first_check_ended() {
        let dns = Arc::new(Dns::new(Settings {
            resolv_conf: "/nonexistent/resolv.conf".into(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        }));
        let internet = Internet::new(Arc::clone(&dns));
        let early = timeout(Duration::from_millis(20), internet.ready()).await;
        assert!(early.is_err());
        // Whatever it found.
        dns.check().await;
        internet.ready().await;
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

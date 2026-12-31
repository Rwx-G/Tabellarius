//! Which addresses a URL from outside may lead to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tabellarius_types::reach::{is_public, unreachable};

/// The services that tell a virtual machine its secrets on an address which
/// is public by its number: that of Azure.
const METADATA: &[Ipv4Addr] = &[Ipv4Addr::new(168, 63, 129, 16)];

/// An address that was checked: the only kind that is dialed.
///
/// ```
/// use tabellarius_fetch::PublicAddress;
///
/// let check = |text: &str| PublicAddress::check(text.parse().expect("an address"));
/// assert!(check("9.9.9.9").is_ok());
/// assert!(check("169.254.169.254").is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicAddress(IpAddr);

/// An address nothing is asked of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the address {address} is refused: {reason}")]
pub struct RefusedAddress {
    /// The address.
    pub address: IpAddr,
    /// What it is.
    pub reason: &'static str,
}

impl PublicAddress {
    /// `address`, when it can only be that of a host of the Internet.
    pub fn check(address: IpAddr) -> Result<Self, RefusedAddress> {
        let reason = if let Some(kind) = unreachable(address) {
            kind
        } else if !is_public(address) {
            "not one of a host of the Internet"
        } else if carries_ipv4(address) {
            "one that carries an IPv4 address"
        } else if METADATA.iter().any(|&service| address == service) {
            "that of a metadata service"
        } else {
            return Ok(Self(address));
        };
        Err(RefusedAddress { address, reason })
    }

    /// The address.
    pub fn get(self) -> IpAddr {
        self.0
    }
}

/// Whether what is sent to `address` may come out at an IPv4 address written
/// in it: 6to4 (RFC 3056), and the block of the protocols of the IETF, which
/// has Teredo (RFC 4380) and no web host.
fn carries_ipv4(address: IpAddr) -> bool {
    let IpAddr::V6(v6) = address else {
        return false;
    };
    match Ipv6Addr::segments(&v6) {
        [0x2002, ..] => true,
        [0x2001, second, ..] => second < 0x200,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_that_leads_inside_is_refused() {
        let metadata = METADATA.iter().map(ToString::to_string);
        let others = [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "100.100.100.200",
            "192.0.2.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            // Written as IPv6, whatever the IPv4 address is.
            "::ffff:10.0.0.5",
            "::ffff:9.9.9.9",
            "::9.9.9.9",
            // NAT64, both prefixes.
            "64:ff9b::a00:5",
            "64:ff9b:1::a00:5",
            // 6to4, Teredo and the end of their block.
            "2002:a00:5::1",
            "2001::1",
            "2001:1ff:ffff::1",
        ];
        for text in metadata.chain(others.map(str::to_owned)) {
            let address = text.parse().expect("an address");
            let refused = PublicAddress::check(address).expect_err(&text);
            assert_eq!(refused.address, address);
        }
    }

    #[test]
    fn an_address_of_the_internet_is_taken() {
        for text in ["9.9.9.9", "2620:fe::fe", "2001:200::1", "2003::1"] {
            let address = text.parse().expect("an address");
            assert_eq!(
                PublicAddress::check(address).map(PublicAddress::get),
                Ok(address)
            );
        }
    }
}

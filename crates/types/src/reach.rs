//! Which addresses a host on another network can have (RFC 6890).

use std::net::{IpAddr, Ipv4Addr};

/// The kind of `address`, when no host on another network reaches it. The
/// documentation ranges are none of these: the tests stand on them.
pub fn unreachable(address: IpAddr) -> Option<&'static str> {
    const SHARED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);
    const SHARED_MASK: u32 = u32::MAX << 22;
    match address {
        _ if address.is_loopback() => Some("loopback"),
        _ if address.is_unspecified() => Some("unspecified"),
        _ if address.is_multicast() => Some("multicast"),
        IpAddr::V4(v4) if v4.is_link_local() => Some("link-local"),
        IpAddr::V4(v4) if v4.is_private() => Some("private"),
        IpAddr::V4(v4) if v4.is_broadcast() => Some("broadcast"),
        IpAddr::V4(v4) if v4.to_bits() & SHARED_MASK == SHARED.to_bits() => {
            Some("shared by the customers of a provider")
        }
        IpAddr::V6(v6) if v6.is_unicast_link_local() => Some("link-local"),
        IpAddr::V6(v6) if v6.is_unique_local() => Some("private"),
        // On the wire it is an IPv4 address, which belongs in an A record.
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Some("IPv4 written as IPv6"),
        _ => None,
    }
}

/// Whether `address` can be the one of a host of the Internet: neither
/// [`unreachable()`], nor of a range kept for documentation, tests or later. An
/// IPv4 address written as an IPv6 one is the IPv4 address.
///
/// ```
/// use tabellarius_types::reach::is_public;
///
/// let public = |text: &str| is_public(text.parse().expect("an address"));
/// assert!(public("9.9.9.9") && public("::ffff:9.9.9.9") && public("2620:fe::fe"));
/// assert!(!public("::ffff:10.0.0.5") && !public("192.0.2.1") && !public("2001:db8::1"));
/// ```
pub fn is_public(address: IpAddr) -> bool {
    let address = address.to_canonical();
    if unreachable(address).is_some() {
        return false;
    }
    match address {
        IpAddr::V4(v4) => {
            let is_reserved = match v4.octets() {
                // This network, the protocols of the IETF, benchmarks, later.
                [0, ..] | [192, 0, 0, _] | [198, 18 | 19, ..] | [240..=255, ..] => true,
                _ => false,
            };
            !v4.is_documentation() && !is_reserved
        }
        IpAddr::V6(v6) => match v6.segments() {
            [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false,
            // The one block given out to hosts so far, 2000::/3.
            [first, ..] => first >> 13 == 1,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_addresses_no_host_of_the_internet_has_are_not_public() {
        for text in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.5",
            "100.64.0.1",
            "127.0.0.2",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.4",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.5",
            "::ffff:127.0.0.2",
            "64:ff9b::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(text.parse().expect("an address")), "{text}");
        }
        for text in [
            "9.9.9.9",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "2620:fe::fe",
        ] {
            assert!(is_public(text.parse().expect("an address")), "{text}");
        }
    }
}

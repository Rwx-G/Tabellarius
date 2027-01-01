//! Which addresses a host on another network can have (RFC 6890).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The kind of `address`, when no host on another network has it or is reached
/// at it. The documentation ranges are none of these: the tests stand on them.
pub fn unreachable(address: IpAddr) -> Option<&'static str> {
    match address {
        IpAddr::V4(v4) => unreachable_v4(v4),
        IpAddr::V6(v6) => unreachable_v6(v6),
    }
}

fn unreachable_v4(address: Ipv4Addr) -> Option<&'static str> {
    Some(match address.octets() {
        [0, 0, 0, 0] => "unspecified",
        [0, ..] => "of no network",
        [127, ..] => "loopback",
        [169, 254, ..] => "link-local",
        [100, 64..=127, ..] => "shared by the customers of a provider",
        [192, 0, 0, _] => "kept for protocols",
        [198, 18 | 19, ..] => "kept for benchmarks",
        [224..=239, ..] => "multicast",
        [255, 255, 255, 255] => "broadcast",
        [240..=255, ..] => "kept for later",
        _ if address.is_private() => "private",
        _ => return None,
    })
}

fn unreachable_v6(address: Ipv6Addr) -> Option<&'static str> {
    Some(match address.segments() {
        _ if address.is_loopback() => "loopback",
        _ if address.is_unspecified() => "unspecified",
        _ if address.is_multicast() => "multicast",
        _ if address.is_unicast_link_local() => "link-local",
        _ if address.is_unique_local() => "private",
        // On the wire it is an IPv4 address, which belongs in an A record.
        _ if address.to_ipv4_mapped().is_some() => "IPv4 written as IPv6",
        // RFC 6052 and RFC 8215: a translator of the network sends it on to the
        // IPv4 address written in it.
        [0x64, 0xff9b, 0, 0, 0, 0, ..] | [0x64, 0xff9b, 1, ..] => "IPv4 behind a translator",
        // 6to4 (RFC 3056): a router sends it on in the same way.
        [0x2002, high, low, ..] => {
            let [a, b] = high.to_be_bytes();
            let [c, d] = low.to_be_bytes();
            unreachable_v4(Ipv4Addr::new(a, b, c, d))?;
            "6to4 of an IPv4 address nobody outside has"
        }
        // The one block given out to hosts so far, 2000::/3.
        [first, ..] if first >> 13 != 1 => "given out to no host",
        _ => return None,
    })
}

/// Whether `address` can be the one of a host of the Internet: neither
/// [`unreachable()`], nor of a range kept for documentation. An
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
    unreachable(address).is_none() && !is_documentation(address)
}

fn is_documentation(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_documentation(),
        IpAddr::V6(v6) => matches!(v6.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..]),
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
            "64:ff9b::a00:5",
            "64:ff9b:1::a00:5",
            "2002:a00:5::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ] {
            let address: IpAddr = text.parse().expect("an address");
            assert!(!is_public(address), "{text}");
            // Mail may go to those of the documentation, and to no other.
            let goes = unreachable(address.to_canonical()).is_none();
            assert_eq!(goes, is_documentation(address), "{text}");
        }
        for text in [
            "9.9.9.9",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "2620:fe::fe",
            "2002:909:909::1",
        ] {
            assert!(is_public(text.parse().expect("an address")), "{text}");
        }
    }
}

//! Whether the name of an address is one a provider gives to a line and not to
//! a mail server.

use std::net::IpAddr;

use tabellarius_dns::reversed;
use tabellarius_types::host::DomainName;

/// What providers call the lines of their customers. Each is a whole word of a
/// name.
const LINES: &[&str] = &[
    "abo",
    "adsl",
    "broadband",
    "cable",
    "catv",
    "dhcp",
    "dial",
    "dialin",
    "dialup",
    "dip",
    "dsl",
    "dyn",
    "dynamic",
    "dynamicip",
    "dynip",
    "ftth",
    "gprs",
    "hfc",
    "lte",
    "pool",
    "pools",
    "ppp",
    "pppoe",
    "residential",
    "vdsl",
    "xdsl",
];

/// How a word starts that says the address is a fixed one, or that of a mail
/// server.
const SERVERS: &[&str] = &["fixed", "mail", "mta", "mx", "outbound", "smtp", "static"];

/// The octets in a row, of the four of an IPv4 address, that make a name the one
/// of the address.
const OCTETS_IN_A_ROW: usize = 3;

/// Whether `name`, one of `address`, is that of a line whose address changes, as
/// far as a name tells. It is a guess: a provider of servers may name them all by
/// their addresses until they get a name of their own.
///
/// The last two labels are those of the provider, and are not looked at.
pub(super) fn is_dynamic(name: &DomainName, address: IpAddr) -> bool {
    let labels: Vec<&str> = name.as_str().split('.').collect();
    let own = &labels[..labels.len().saturating_sub(2)];
    let own = own.join(".");
    let mut words = own
        .split(|character: char| !character.is_ascii_alphabetic())
        .filter(|word| !word.is_empty());
    let is_server = |word: &str| SERVERS.iter().any(|start| word.starts_with(start));
    if words.clone().any(is_server) {
        return false;
    }
    words.any(|word| LINES.contains(&word)) || holds_address(&own, address.to_canonical())
}

fn holds_address(text: &str, address: IpAddr) -> bool {
    let in_hexadecimal = match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if holds_octets(text, octets) {
                return true;
            }
            let written = |octets: [u8; 4]| format!("{:08x}", u32::from_be_bytes(octets));
            let [a, b, c, d] = octets;
            [written(octets), written([d, c, b, a])]
        }
        IpAddr::V6(v6) => {
            if holds_segments(text, v6.segments()) {
                return true;
            }
            [
                format!("{:032x}", v6.to_bits()),
                reversed(address).replace('.', ""),
            ]
        }
    };
    let joined = match address {
        // Beside a letter it is part of a word: `cafe-...`.
        IpAddr::V4(_) => text.to_owned(),
        IpAddr::V6(_) => text.replace(['-', '.'], ""),
    };
    in_hexadecimal
        .iter()
        .any(|written| joined.contains(written.as_str()))
}

/// Whether `text` has [`OCTETS_IN_A_ROW`] of `octets`, in either order, in the
/// numbers it holds.
fn holds_octets(text: &str, octets: [u8; 4]) -> bool {
    let mut numbers: Vec<u16> = Vec::new();
    for digits in text.split(|character: char| !character.is_ascii_digit()) {
        match digits.len() {
            0 => {}
            // All of it without a mark: `198051100007`.
            12 => numbers.extend((0..4).filter_map(|place| {
                let from = 3 * place;
                digits[from..from + 3].parse::<u16>().ok()
            })),
            // None too long for an octet is one.
            _ => numbers.push(digits.parse().unwrap_or(u16::MAX)),
        }
    }
    let octets = octets.map(u16::from);
    let mut backwards = octets;
    backwards.reverse();
    [octets, backwards].iter().any(|octets| {
        let mut wanted = octets.windows(OCTETS_IN_A_ROW);
        wanted.any(|wanted| {
            numbers
                .windows(OCTETS_IN_A_ROW)
                .any(|found| found == wanted)
        })
    })
}

/// Whether a label of `text` has all of `segments` between hyphens.
fn holds_segments(text: &str, segments: [u16; 8]) -> bool {
    text.split('.').any(|label| {
        let found: Vec<_> = label
            .split('-')
            .filter_map(|segment| u16::from_str_radix(segment, 16).ok())
            .collect();
        found.windows(segments.len()).any(|found| found == segments)
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::connection) const ADDRESS: &str = "198.51.100.7";
    const IPV6: &str = "2001:db8:1:2:3:4:5:6";

    fn is_so(name: &str, address: &str) -> bool {
        let address = address.parse().expect("an address");
        is_dynamic(&DomainName::parse(name).expect(name), address)
    }

    /// In the shapes the large access providers use, with their own names left
    /// out.
    #[test]
    fn the_name_of_a_line_is_dynamic() {
        for (name, address) in [
            ("198-51-100-7.isp.example", ADDRESS),
            ("7.100.51.198.isp.example", ADDRESS),
            ("cpe-198-51-100-7.city.res.isp.example", ADDRESS),
            ("c-198-51-100-7.hsd1.ca.isp.example", ADDRESS),
            ("host7-100-51.range198.isp.example", ADDRESS),
            ("host-198051100007.isp.example", ADDRESS),
            ("h198x51x100x7.isp.example", ADDRESS),
            ("pc6336407.city.isp.example", ADDRESS),
            ("076433C6.city.isp.example", ADDRESS),
            ("lfbn-1-234-7.w198-51.abo.isp.example", ADDRESS),
            ("p1a2b.dip0.isp.example", ADDRESS),
            ("dyn-12.isp.example", ADDRESS),
            ("user.adsl.isp.example", ADDRESS),
            ("12.pool.isp.example", ADDRESS),
            ("20010db8000100020003000400050006.isp.example", IPV6),
            ("2001-0db8-0001-0002-0003-0004-0005-0006.isp.example", IPV6),
            ("2001-db8-1-2-3-4-5-6.isp.example", IPV6),
            (
                "6.0.0.0.5.0.0.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.isp.example",
                IPV6,
            ),
        ] {
            assert!(is_so(name, address), "{name}");
        }
    }

    /// In the shapes the mail providers use.
    #[test]
    fn the_name_of_a_mail_server_is_not() {
        for name in [
            "mail.example.org",
            "mx1.example.org",
            "server.example.org",
            "example.org",
            "mail-ed1-f41.provider.example",
            "mail-db3eur04on2071.outbound.protection.provider.example",
            "a7-31.smtp-out.eu-west-1.provider.example",
            "sonic303-21.consmr.mail.ne1.provider.example",
            "wout1-smtp.provider.example",
            "mta-198-51-100-7.provider.example",
            "o7.ptr100.provider.example",
            "m51-100.provider.example",
            "static-198-51-100-7.isp.example",
            "198-51-100-7.static.isp.example",
            "mail-pool3.example.org",
            // Words that hold one of a line.
            "carpool.provider.example",
            "dynasty.provider.example",
            // The labels of the provider say nothing.
            "host.dynamic.example",
            "198-51-100-7.example",
            // Another address, and part of this one.
            "203-0-113-9.isp.example",
            "51-100.isp.example",
            "1198-51-1007.isp.example",
        ] {
            assert!(!is_so(name, ADDRESS), "{name}");
        }
    }
}

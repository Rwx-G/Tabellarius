//! Every contact the server makes with the outside by itself (AD-14,
//! NFR-22): one entry per class of destination, with what it discloses
//! there. A crate that adds a contact adds its entry in the same change. The
//! reputation services hold theirs in their catalog ([`reputation`]);
//! [`Egress::all`] gives all of them.

pub mod reputation;

use reputation::Service;

/// One class of destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Egress {
    /// Its name, lowercase with hyphens.
    pub name: &'static str,
    /// The crate that makes the contact, by its directory under `crates/`.
    pub owner: &'static str,
    /// Who is contacted.
    pub destination: &'static str,
    /// When the contact is made.
    pub when: &'static str,
    /// What the destination learns, beside the address of the server.
    pub discloses: &'static str,
}

impl Egress {
    /// The queries of the resolver of `dns`.
    pub const DNS: Egress = Egress {
        name: "dns",
        owner: "dns",
        destination: "the DNS resolvers the host is configured with in resolv.conf",
        when: "at the start and at intervals, to check that DNSSEC validation works, at intervals for the reverse DNS of the IPv6 address mail leaves from, and for each name the server looks up",
        discloses: "the names looked up, those of the server among them, and with a blocklist named to `tabellarius preflight` the address of the server",
    };

    /// The nameservers `dns` asks one by one whether a DNS record is
    /// published.
    pub const DNS_AUTHORITATIVE: Egress = Egress {
        name: "dns-authoritative",
        owner: "dns",
        destination: "every authoritative nameserver of the zone that holds the record of a DNS-01 challenge or of a DKIM key, and of the zone an alias of that record leads to",
        when: "again and again while a certificate waits for the record of a name in the setting acme.dns_names, and once when an Administrator has new DKIM keys of a domain sign",
        discloses: "the name of the record, which is that of the name to certify with _acme-challenge before it, or the selector of the key and its domain",
    };

    /// The certification authority `acme` orders certificates from.
    pub const ACME_CA: Egress = Egress {
        name: "acme-ca",
        owner: "acme",
        destination: "the certification authority of the setting acme.directory",
        when: "once the setting acme.contact holds an address: to create the account, to tell it a new contact, and for each certificate ordered",
        discloses: "the contact address, and the names of the server, which the certification authority also publishes in the public logs of certificates",
    };

    /// The web hosts `fetch` reads the policies of MTA-STS from.
    pub const MTA_STS_POLICY: Egress = Egress {
        name: "mta-sts-policy",
        owner: "fetch",
        destination: "the web host mta-sts. of a domain that mail goes to, when the DNS has an MTA-STS record for it",
        when: "with a message for that domain, when its policy is not known, changed, expired or due to be fetched again",
        discloses: "that this server has mail for the domain",
    };

    /// The mail servers the Preflight connects to on port 25.
    pub const PREFLIGHT_PORT_25: Egress = Egress {
        name: "preflight-port-25",
        owner: "dnscheck",
        destination: "the mail exchangers of the large providers shipped in the list of `dnscheck`",
        when: "each time `tabellarius preflight` or `tabellarius admin outbound enable` runs, never by the server itself",
        discloses: "nothing more: the connection ends after their greeting, with QUIT alone",
    };

    /// The mail servers `smtp` delivers to.
    pub const MAIL_DELIVERY: Egress = Egress {
        name: "mail-delivery",
        owner: "smtp",
        destination: "port 25 of the mail exchangers of each domain that mail is sent to, or of the addresses of a domain without one",
        when: "once sending is on, while a message waits for a recipient of another server: when it is submitted, then at growing pauses until it is delivered, refused or expired",
        discloses: "the message with its sender and its recipients in that domain, and the name of the mail host",
    };

    /// Those that are no reputation service.
    const OTHERS: &'static [Egress] = &[
        Egress::DNS,
        Egress::DNS_AUTHORITATIVE,
        Egress::ACME_CA,
        Egress::MTA_STS_POLICY,
        Egress::PREFLIGHT_PORT_25,
        Egress::MAIL_DELIVERY,
    ];

    /// Every class of destination.
    pub fn all() -> impl Iterator<Item = &'static Egress> {
        let services = Service::CATALOG.iter().map(|service| &service.egress);
        Self::OTHERS.iter().chain(services)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn each_class_is_named_once_and_says_what_it_discloses() {
        let mut names = BTreeSet::new();
        for class in Egress::all() {
            assert!(names.insert(class.name), "{} is there twice", class.name);
            for text in [
                class.name,
                class.owner,
                class.destination,
                class.when,
                class.discloses,
            ] {
                assert!(!text.trim().is_empty(), "{} leaves a field out", class.name);
            }
        }
    }
}

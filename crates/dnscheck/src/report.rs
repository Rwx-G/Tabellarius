//! What a verification found, check by check.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};

use tabellarius_dns::{Answer, Found, RData, RecordType, rdata};
use tabellarius_types::host::DomainName;

use crate::{ADDRESS_TYPES, Addresses};

/// The records that bear on the mail of a domain and that no check looks at:
/// a verification that passed says nothing of them.
pub const RECORDS_NOT_VERIFIED: &[&str] = &[
    "SPF",
    "DKIM",
    "DMARC",
    "MTA-STS",
    "TLS-RPT",
    "CAA",
    "TLSA",
    "reverse DNS (PTR)",
];

/// The records or addresses of one answer a report shows as found; a zone
/// may hold thousands. What to publish is never cut: it would be wrong.
const SHOWN_MAX: usize = 8;

/// What the verification of a domain found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Each check: the mail exchanger first, then the mail host, then the
    /// host names of the domain in order.
    pub checks: Vec<Check>,
}

impl Report {
    /// Whether every check passed.
    pub fn passed(&self) -> bool {
        self.checks
            .iter()
            .all(|check| matches!(check.outcome, Outcome::Passed { .. }))
    }
}

/// One thing verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What.
    pub subject: Subject,
    /// The name it is about.
    pub name: DomainName,
    /// What DNSSEC says of the answers.
    pub dnssec: Dnssec,
    /// The result.
    pub outcome: Outcome,
}

/// What a [`Check`] looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// Where mail for the name goes.
    MailExchanger,
    /// The addresses of the mail host, which stand for those of the server.
    MailHost,
    /// Whether the name leads to the addresses of the mail host.
    Address,
}

/// The result of a [`Check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is as it should be.
    Passed {
        /// What the DNS holds.
        found: String,
    },
    /// It is not.
    Failed {
        /// What the DNS holds.
        found: String,
        /// What it should hold.
        publish: String,
    },
    /// The DNS did not answer all of it.
    NotKnown {
        /// Why, with what it did answer.
        reason: String,
    },
}

/// What DNSSEC says of the answers a check rests on: the worst of them, in
/// this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dnssec {
    /// Their signatures hold.
    Secure,
    /// Nothing authenticates them.
    Insecure,
    /// One answer is missing.
    NotKnown,
    /// Their signatures do not hold.
    Bogus,
}

impl Dnssec {
    pub(crate) const fn of(answer: &Answer) -> Self {
        match answer {
            Answer::Secure(_) => Dnssec::Secure,
            Answer::Insecure(_) => Dnssec::Insecure,
            Answer::Bogus => Dnssec::Bogus,
            Answer::Unavailable { .. } => Dnssec::NotKnown,
        }
    }
}

/// The records `answer` found, of whatever type was asked for.
pub(crate) fn records(answer: &Answer) -> &[RData] {
    match answer {
        Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
            records
        }
        _ => &[],
    }
}

/// The addresses `answer` found.
pub(crate) fn addresses(answer: &Answer) -> impl Iterator<Item = IpAddr> {
    records(answer).iter().filter_map(|record| match record {
        RData::A(rdata::A(address)) => Some(IpAddr::V4(*address)),
        RData::AAAA(rdata::AAAA(address)) => Some(IpAddr::V6(*address)),
        _ => None,
    })
}

impl Addresses {
    fn found(&self) -> BTreeSet<IpAddr> {
        self.families.iter().flat_map(addresses).collect()
    }

    fn dnssec(&self) -> Dnssec {
        let states = self.families.iter().map(Dnssec::of);
        states.max().unwrap_or(Dnssec::NotKnown)
    }

    /// Whether each family was answered with signatures that hold, or none.
    fn known(&self) -> bool {
        self.dnssec() < Dnssec::NotKnown
    }

    /// Why each family without an answer has none.
    fn unanswered(&self) -> Vec<String> {
        let families = ADDRESS_TYPES.into_iter().zip(&self.families);
        families
            .filter_map(|(record_type, answer)| unanswered(record_type, answer))
            .collect()
    }
}

/// Why `answer` about the `record_type` records is none, when it is.
fn unanswered(record_type: RecordType, answer: &Answer) -> Option<String> {
    match answer {
        Answer::Unavailable { reason } => Some(format!("{record_type} records: {reason}")),
        _ => None,
    }
}

/// The check that `reasons` leave open, with the addresses `found`
/// nevertheless.
fn not_known(reasons: &[String], found: &BTreeSet<IpAddr>) -> Outcome {
    let mut reason = reasons.join("; ");
    if !found.is_empty() {
        reason.push_str(&format!("; found {}", shown(found)));
    }
    Outcome::NotKnown { reason }
}

/// The kind of `address`, when no host on another network reaches it. The
/// documentation ranges are none of these: the tests stand on them.
pub(crate) fn unreachable(address: IpAddr) -> Option<&'static str> {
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

/// Every one of `items` in one line.
pub(crate) fn listed<T: Display>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    items.join(", ")
}

/// `items` in one line, cut when they are many.
pub(crate) fn shown<T: Display>(items: impl IntoIterator<Item = T>) -> String {
    let mut items = items.into_iter();
    let mut text = listed(items.by_ref().take(SHOWN_MAX));
    let more = items.count();
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// The failure of a check whose answer is bogus, with what repairs the zone.
fn bogus(publish: String) -> Outcome {
    Outcome::Failed {
        found: "signatures that do not hold (bogus)".to_owned(),
        publish,
    }
}

/// What repairs the signatures of the zone `name` is in.
fn repaired_zone(name: &DomainName) -> String {
    format!(
        "the DS and DNSKEY records that match the signatures of the zone of {name}, or no DS record at all"
    )
}

/// Whether the best mail exchanger of `domain` is `mail_host`, and no other
/// host.
pub(crate) fn mx(domain: &DomainName, mail_host: &DomainName, answer: Answer) -> Check {
    let publish = format!("{domain}. MX 10 {mail_host}.");
    // In the order senders try them.
    let mut exchangers: Vec<(u16, String)> = records(&answer)
        .iter()
        .filter_map(|record| match record {
            RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii().to_ascii_lowercase())),
            _ => None,
        })
        .collect();
    exchangers.sort();
    let is_mail_host =
        |exchanger: &str| exchanger.strip_suffix('.').unwrap_or(exchanger) == mail_host.as_str();
    let best = exchangers.first().map(|(preference, _)| *preference);
    let outcome = match &answer {
        Answer::Bogus => bogus(repaired_zone(domain)),
        Answer::Unavailable { reason } => Outcome::NotKnown {
            reason: reason.clone(),
        },
        Answer::Secure(_) | Answer::Insecure(_) => {
            let found = shown(
                exchangers
                    .iter()
                    .map(|(preference, exchanger)| format!("MX {preference} {exchanger}")),
            );
            // Senders pick any of those that share the lowest preference.
            let all_here = exchangers
                .iter()
                .take_while(|(preference, _)| Some(*preference) == best)
                .all(|(_, exchanger)| is_mail_host(exchanger));
            if exchangers.is_empty() {
                Outcome::Failed {
                    found: "no MX record".to_owned(),
                    publish,
                }
            } else if exchangers.iter().any(|(_, exchanger)| exchanger == ".") {
                Outcome::Failed {
                    found: format!("a null MX, which says that {domain} takes no mail ({found})"),
                    publish: format!("{publish} in its place"),
                }
            } else if all_here {
                Outcome::Passed { found }
            } else {
                Outcome::Failed {
                    found,
                    publish: format!(
                        "{publish} and no other MX record with as low a preference value"
                    ),
                }
            }
        }
    };
    Check {
        subject: Subject::MailExchanger,
        name: domain.clone(),
        dnssec: Dnssec::of(&answer),
        outcome,
    }
}

/// Whether the addresses of `mail_host`, which stand for those of the server,
/// can be: its own, not those `alias` leads to, and reached from outside.
pub(crate) fn mail_host(mail_host: &DomainName, alias: &Answer, server: &Addresses) -> Check {
    let found = server.found();
    let dnssec = server.dnssec().max(Dnssec::of(alias));
    let target = records(alias).iter().find_map(|record| match record {
        RData::CNAME(target) => Some(&target.0),
        _ => None,
    });
    let out_of_reach: Vec<String> = found
        .iter()
        .filter_map(|address| unreachable(*address).map(|kind| format!("{address} is {kind}")))
        .collect();
    let mut unanswered_records = server.unanswered();
    unanswered_records.extend(unanswered(RecordType::CNAME, alias));
    let publish =
        format!("A and AAAA records of {mail_host}. with the public addresses of this server");
    let outcome = if let Some(target) = target {
        Outcome::Failed {
            found: format!("an alias, CNAME {target}, which an MX record must not name"),
            publish: format!("{publish}, in place of its CNAME record"),
        }
    } else if dnssec == Dnssec::Bogus {
        bogus(repaired_zone(mail_host))
    } else if !out_of_reach.is_empty() {
        Outcome::Failed {
            found: format!(
                "{}, not all reached from outside: {}",
                shown(&found),
                shown(out_of_reach)
            ),
            publish: format!("{publish} and no other address"),
        }
    } else if !unanswered_records.is_empty() {
        not_known(&unanswered_records, &found)
    } else if found.is_empty() {
        Outcome::Failed {
            found: "no address".to_owned(),
            publish,
        }
    } else {
        Outcome::Passed {
            found: shown(&found),
        }
    };
    Check {
        subject: Subject::MailHost,
        name: mail_host.clone(),
        dnssec,
        outcome,
    }
}

/// Whether every address of `name` is one of `server`, those of `mail_host`.
/// Each family is compared by itself, so that a wrong address is a failure
/// whatever became of the other answers.
pub(crate) fn host_name(
    name: &DomainName,
    own: &Addresses,
    mail_host: &DomainName,
    server: &Addresses,
) -> Check {
    let (found, server_found) = (own.found(), server.found());
    let mut astray = false;
    let mut open = own.unanswered();
    let families = own.families.iter().zip(&server.families);
    for (record_type, (own, server)) in ADDRESS_TYPES.into_iter().zip(families) {
        let expected: BTreeSet<IpAddr> = addresses(server).collect();
        if addresses(own).all(|address| expected.contains(&address)) {
            continue;
        }
        let is_known = matches!(server, Answer::Secure(_) | Answer::Insecure(_));
        // Without any address of the mail host there is nothing to agree
        // with, and its own check says so.
        if is_known && !server_found.is_empty() {
            astray = true;
        } else {
            open.push(format!(
                "the {record_type} records of {mail_host}, the mail host, are not known"
            ));
        }
    }
    let publish = || {
        let alias = format!("{name}. CNAME {mail_host}.");
        let public: Vec<&IpAddr> = server_found
            .iter()
            .filter(|address| unreachable(**address).is_none())
            .collect();
        // With a part of them, records that are right would be taken out.
        if public.is_empty() || !server.known() {
            alias
        } else {
            let addresses = listed(public);
            format!("{alias} or its A and AAAA records with only the addresses {addresses}")
        }
    };
    let outcome = if own.dnssec() == Dnssec::Bogus {
        // An alias to the mail host is as bogus as the mail host.
        bogus(if server.dnssec() == Dnssec::Bogus {
            format!(
                "first {}; then, if {name} is still bogus, the same for its own zone",
                repaired_zone(mail_host)
            )
        } else {
            repaired_zone(name)
        })
    } else if astray {
        Outcome::Failed {
            found: shown(&found),
            publish: publish(),
        }
    } else if !open.is_empty() {
        not_known(&open, &found)
    } else if found.is_empty() {
        Outcome::Failed {
            found: "no address".to_owned(),
            publish: publish(),
        }
    } else {
        Outcome::Passed {
            found: shown(&found),
        }
    };
    Check {
        subject: Subject::Address,
        name: name.clone(),
        dnssec: own.dnssec(),
        outcome,
    }
}

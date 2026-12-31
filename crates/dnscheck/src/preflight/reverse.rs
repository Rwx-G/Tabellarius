//! Whether the name of an address leads back to it. Receivers refuse mail
//! from an address without such a name.

use std::net::IpAddr;

use std::sync::Arc;

use tabellarius_dns::{Answer, RData, RecordType};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::PREFLIGHT_PTR_NAMES_MAX;

use super::{Family, Verdict, all_at_once, reversed, unanswered};
use crate::Lookup;
use crate::report::{addresses, records, shown};

/// The name the DNS holds about `address`.
fn reverse_name(address: IpAddr) -> String {
    let zone = match Family::of(address) {
        Family::Ipv4 => "in-addr.arpa",
        Family::Ipv6 => "ip6.arpa",
    };
    format!("{}.{zone}", reversed(address))
}

/// Where one name of an address leads.
enum Forward {
    Back,
    Elsewhere,
    /// It is a name of the DNS, and not one a host can have.
    NoHostName,
    /// To an answer whose signatures do not hold.
    Bogus,
    Unanswered(String),
}

async fn follow<L: Lookup + ?Sized>(
    dns: Arc<L>,
    name: String,
    address: IpAddr,
) -> (String, Forward) {
    if DomainName::parse(&name).is_err() {
        return (name, Forward::NoHostName);
    }
    let record_type = Family::of(address).record_type();
    let forward = match dns.lookup(&name, record_type).await {
        Answer::Bogus => Forward::Bogus,
        Answer::Unavailable { reason } => Forward::Unanswered(reason),
        answer if addresses(&answer).any(|found| found == address) => Forward::Back,
        _ => Forward::Elsewhere,
    };
    (name, forward)
}

pub(super) async fn check<L: Lookup + ?Sized + 'static>(
    dns: &Arc<L>,
    address: IpAddr,
    mail_host: &DomainName,
) -> Verdict {
    let record_type = Family::of(address).record_type();
    let fix = || {
        format!(
            "ask the hosting provider to set the reverse DNS (PTR record) of {address} to {mail_host}, and publish `{mail_host}. {record_type} {address}`"
        )
    };
    let answer = dns.lookup(&reverse_name(address), RecordType::PTR).await;
    match &answer {
        Answer::Bogus => {
            return Verdict::Failed {
                found: "its PTR record has signatures that do not hold (bogus)".to_owned(),
                fix: format!(
                    "ask the hosting provider to repair the DNSSEC signatures of the reverse zone of {address}"
                ),
            };
        }
        Answer::Unavailable { reason } => return unanswered(reason),
        Answer::Secure(_) | Answer::Insecure(_) => {}
    }
    let mut names: Vec<String> = records(&answer)
        .iter()
        .filter_map(|record| match record {
            RData::PTR(name) => Some(name.0.to_ascii().to_ascii_lowercase()),
            _ => None,
        })
        .map(|name| name.trim_end_matches('.').to_owned())
        .collect();
    if names.is_empty() {
        return Verdict::Failed {
            found: "no PTR record".to_owned(),
            fix: fix(),
        };
    }

    // The one that has to lead back is not among those left out.
    names.sort_by_key(|name| name != mail_host.as_str());
    names.truncate(PREFLIGHT_PTR_NAMES_MAX);
    let followed = names
        .into_iter()
        .map(|name| follow(Arc::clone(dns), name, address));

    let mut back = Vec::new();
    let mut elsewhere = Vec::new();
    let mut bogus = Vec::new();
    let mut open = Vec::new();
    for (name, forward) in all_at_once(followed).await {
        match forward {
            Forward::Back => back.push(name),
            Forward::Elsewhere => elsewhere.push(format!("{name} does not lead back")),
            Forward::NoHostName => elsewhere.push(format!("{name} is no host name")),
            Forward::Bogus => bogus.push(name),
            Forward::Unanswered(reason) => open.push(format!("{name}: {reason}")),
        }
    }
    if back.iter().any(|name| name == mail_host.as_str()) {
        Verdict::Passed {
            found: format!("{mail_host}, which leads back"),
        }
    } else if !back.is_empty() {
        Verdict::Warning {
            found: format!(
                "{}, which leads back, and is not {mail_host}, the mail host",
                shown(back)
            ),
            advice: fix(),
        }
    } else if !open.is_empty() {
        unanswered(shown(open))
    } else if !bogus.is_empty() {
        let is_own = bogus.iter().any(|name| name == mail_host.as_str());
        let bogus = shown(bogus);
        Verdict::Failed {
            found: format!("{bogus}, whose addresses have signatures that do not hold (bogus)"),
            fix: if is_own {
                format!(
                    "repair the DNSSEC signatures of the zone of {mail_host}, or remove its DS record from the zone above it"
                )
            } else {
                format!("{}: the zone of {bogus} is broken", fix())
            },
        }
    } else {
        Verdict::Failed {
            found: shown(elsewhere),
            fix: fix(),
        }
    }
}

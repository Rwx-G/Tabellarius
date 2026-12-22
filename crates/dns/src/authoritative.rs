//! What each authoritative nameserver of a zone says of the TXT records of a
//! name (AD-16, AD-29).
//!
//! The nameservers of the host may keep an answer for as long as its TTL
//! says, and a zone reaches its own nameservers one after the other. Whoever
//! waits for a record to be published everywhere asks each of them by itself:
//! the nameservers of the host only say which they are. What comes back is not
//! validated, and is worth nothing but to know what that server has now. It
//! counts from a server that says it has the zone alone: another one, as a
//! former nameserver is, knows nothing of what is published.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use tabellarius_types::limits::{
    DNS_ALIASES_MAX, DNS_AUTHORITATIVE_DEADLINE, DNS_AUTHORITATIVE_SERVERS_MAX,
    DNS_TXT_CHARACTERS_MAX, DNS_TXT_RECORDS_MAX,
};
use tokio::task::JoinSet;

use crate::answer::{Answer, Found, refusal};
use crate::resolver::authoritative;
use crate::service::{Dns, OwnCaches, complete};

/// The addresses of one nameserver that are asked.
const ADDRESSES_MAX: usize = 4;

/// What the nameservers of a zone say of the TXT records of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedText {
    /// The name the records are at: the one asked, or where its aliases lead
    /// once every nameserver has them.
    pub name: String,
    /// What each nameserver says, in the order of their names. One whose
    /// addresses do not agree is there once for each thing they say.
    pub servers: Vec<ServerText>,
}

/// What one nameserver says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerText {
    /// Its name.
    pub server: String,
    /// It.
    pub says: ServerSays,
}

/// What a nameserver says of the TXT records of a name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerSays {
    /// These, or none: each cut to [`DNS_TXT_CHARACTERS_MAX`], and to
    /// [`DNS_TXT_RECORDS_MAX`] of them, the one looked for among them when the
    /// server has it.
    Values(Vec<String>),
    /// That the name is an alias of another.
    Alias(String),
    /// Nothing, and why.
    Silent(String),
}

impl Dns {
    /// Asks each authoritative nameserver of the zone of `name`, a complete
    /// name in ASCII form, for its TXT records, among which `value` is looked
    /// for, without any cache. An alias all of them have is followed. The
    /// error says why the nameservers are not known.
    pub async fn published_text(
        self: &Arc<Self>,
        name: &str,
        value: &str,
    ) -> Result<PublishedText, String> {
        let asked = self.follow(name, value);
        tokio::time::timeout(DNS_AUTHORITATIVE_DEADLINE, asked)
            .await
            .unwrap_or_else(|_| Err("the nameservers take too long".to_owned()))
    }

    async fn follow(self: &Arc<Self>, name: &str, value: &str) -> Result<PublishedText, String> {
        let mut name = complete(name)?;
        let caches = self.with_own_caches();
        for _ in 0..=DNS_ALIASES_MAX {
            let (zone, servers) = servers_of(&caches, &name).await?;
            let question = Question {
                name: name.clone(),
                zone,
                value: value.to_owned(),
            };
            let question = Arc::new(question);
            let mut asked = JoinSet::new();
            for (server, addresses) in servers {
                let question = Arc::clone(&question);
                asked.spawn(async move { (server, ask(addresses, question).await) });
            }
            let mut said = BTreeMap::new();
            while let Some(answer) = asked.join_next().await {
                let (server, says) = answer.map_err(|_| "a nameserver could not be asked")?;
                said.insert(server, says);
            }
            let mut everything = said.values().flatten();
            let first = everything.next();
            if let Some(ServerSays::Alias(target)) = first
                && everything.all(|says| Some(says) == first)
            {
                name = complete(target)?;
                continue;
            }
            let of_server = |(server, says): (String, BTreeSet<ServerSays>)| {
                says.into_iter().map(move |says| ServerText {
                    server: server.clone(),
                    says,
                })
            };
            return Ok(PublishedText {
                name: shown(&name),
                servers: said.into_iter().flat_map(of_server).collect(),
            });
        }
        Err("the chain of aliases is too long".to_owned())
    }
}

/// What a nameserver is asked.
struct Question {
    name: Name,
    /// The zone that holds the name.
    zone: Name,
    /// The text looked for.
    value: String,
}

/// A nameserver with its addresses, or why it has none.
type Nameserver = (String, Result<Vec<IpAddr>, String>);

/// The zone that holds `name`, and its authoritative nameservers.
async fn servers_of(caches: &OwnCaches, name: &Name) -> Result<(Name, Vec<Nameserver>), String> {
    let mut zone = name.clone();
    let names = loop {
        let (alias, servers) = tokio::join!(
            records(caches, &zone, RecordType::CNAME),
            records(caches, &zone, RecordType::NS)
        );
        // Those of an alias are the nameservers of its target.
        let servers = if alias?.is_empty() {
            servers?
        } else {
            Vec::new()
        };
        let names: BTreeSet<Name> = servers
            .into_iter()
            .filter_map(|record| match record {
                RData::NS(server) => Some(server.0),
                _ => None,
            })
            .collect();
        if !names.is_empty() {
            break names;
        }
        if zone.is_root() {
            return Err(format!("no zone holds {}", shown(name)));
        }
        zone = zone.base_name();
    };
    if names.len() > DNS_AUTHORITATIVE_SERVERS_MAX {
        return Err(format!(
            "the zone {} has more than {DNS_AUTHORITATIVE_SERVERS_MAX} nameservers",
            shown(&zone)
        ));
    }
    let mut servers = Vec::new();
    for name in names {
        let (v4, v6) = tokio::join!(
            records(caches, &name, RecordType::A),
            records(caches, &name, RecordType::AAAA)
        );
        let failed = [&v4, &v6]
            .into_iter()
            .find_map(|found| found.as_ref().err())
            .map_or("it has no address in the DNS", String::as_str)
            .to_owned();
        let found = v4.into_iter().chain(v6).flatten();
        let addresses: Vec<IpAddr> = found
            .filter_map(|record| match record {
                RData::A(address) => Some(address.0.into()),
                RData::AAAA(address) => Some(address.0.into()),
                _ => None,
            })
            .take(ADDRESSES_MAX)
            .collect();
        let addresses = if addresses.is_empty() {
            Err(failed)
        } else {
            Ok(addresses)
        };
        servers.push((shown(&name), addresses));
    }
    Ok((zone, servers))
}

/// The `record_type` records of `name` that the nameservers of the host give;
/// the error says why they give no answer.
async fn records(
    caches: &OwnCaches,
    name: &Name,
    record_type: RecordType,
) -> Result<Vec<RData>, String> {
    match caches.lookup(&name.to_ascii(), record_type).await {
        Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
            Ok(records)
        }
        Answer::Secure(Found::Absent(_)) | Answer::Insecure(Found::Absent(_)) => Ok(Vec::new()),
        Answer::Bogus => Err(format!(
            "the signatures of {} in the DNS do not hold",
            shown(name)
        )),
        Answer::Unavailable { reason } => Err(format!(
            "the DNS gives no answer about {}: {reason}",
            shown(name)
        )),
    }
}

/// What a nameserver answers `question` at each of its `addresses`. One address
/// that gives no answer does not count while another gives one: a host may
/// have no way to the addresses of one family.
async fn ask(
    addresses: Result<Vec<IpAddr>, String>,
    question: Arc<Question>,
) -> BTreeSet<ServerSays> {
    let addresses = match addresses {
        Ok(addresses) => addresses,
        Err(reason) => return BTreeSet::from([ServerSays::Silent(reason)]),
    };
    let mut asked = JoinSet::new();
    for address in addresses {
        let question = Arc::clone(&question);
        asked.spawn(async move { ask_address(address, &question).await });
    }
    let mut said = BTreeSet::new();
    let mut silent = None;
    while let Some(answer) = asked.join_next().await {
        match answer {
            Ok(Ok(says)) => {
                said.insert(says);
            }
            Ok(Err(reason)) => silent = Some(reason),
            Err(_) => silent = Some("it could not be asked".to_owned()),
        }
    }
    if said.is_empty() {
        said.insert(ServerSays::Silent(silent.unwrap_or_default()));
    }
    said
}

async fn ask_address(address: IpAddr, question: &Question) -> Result<ServerSays, String> {
    let Question { name, zone, value } = question;
    let server = authoritative(address).map_err(|error| error.to_string())?;
    // The alias first: the resolver would look for its target at this server,
    // which may know nothing of it.
    let alias = said_by(&server, name, RecordType::CNAME).await?;
    if let Some(RData::CNAME(target)) = alias.first() {
        return Ok(ServerSays::Alias(shown(&target.0)));
    }
    let texts = said_by(&server, name, RecordType::TXT).await?;
    if texts.is_empty() && said_by(&server, zone, RecordType::SOA).await?.is_empty() {
        // Nothing in an empty answer says whether the server has the zone.
        return Err(NOT_OF_THE_ZONE.to_owned());
    }
    let texts = texts.iter().filter_map(|record| match record {
        RData::TXT(text) => Some(text.txt_data.concat()),
        _ => None,
    });
    let mut texts: Vec<Vec<u8>> = texts.collect();
    // The one looked for stays, however many there are.
    texts.sort_by_key(|text| text != value.as_bytes());
    let mut values: Vec<String> = texts
        .iter()
        .take(DNS_TXT_RECORDS_MAX)
        .map(|text| told(text))
        .collect();
    values.sort();
    Ok(ServerSays::Values(values))
}

/// What is said of a server that has nothing of the zone.
const NOT_OF_THE_ZONE: &str = "it answers, but not as a nameserver of the zone";

/// The `record_type` records `server` gives for `name` itself.
async fn said_by(
    server: &TokioResolver,
    name: &Name,
    record_type: RecordType,
) -> Result<Vec<RData>, String> {
    match server.lookup(name.clone(), record_type).await {
        Ok(lookup) if !lookup.message().metadata.authoritative => Err(NOT_OF_THE_ZONE.to_owned()),
        Ok(lookup) => Ok(of_name(&lookup, name, record_type)),
        // A referral to other nameservers.
        Err(NetError::Dns(DnsError::NoRecordsFound(nothing)))
            if nothing.ns.is_some() && nothing.soa.is_none() =>
        {
            Err(NOT_OF_THE_ZONE.to_owned())
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
        Err(NetError::Dns(DnsError::ResponseCode(code))) => Err(refusal(code)),
        Err(NetError::Timeout) => Err("it does not answer in time".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn of_name(lookup: &Lookup, name: &Name, record_type: RecordType) -> Vec<RData> {
    let answers = lookup.answers().iter();
    answers
        .filter(|record| record.name == *name && record.record_type() == record_type)
        .map(|record| record.data.clone())
        .collect()
}

/// A text of a nameserver as it is shown: anybody may have written it.
fn told(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .chars()
        .take(DNS_TXT_CHARACTERS_MAX)
        .flat_map(char::escape_default)
        .collect()
}

/// `name` without the dot at its end.
fn shown(name: &Name) -> String {
    let mut text = name.to_ascii().to_ascii_lowercase();
    if text.len() > 1 {
        text.truncate(text.trim_end_matches('.').len());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_told_on_one_line_and_cut() {
        assert_eq!(told(b"a-b_C9"), "a-b_C9");
        assert_eq!(
            told(b"a\r\n\x1b[31m\"\xff"),
            "a\\r\\n\\u{1b}[31m\\\"\\u{fffd}"
        );
        assert_eq!(told(&[b'a'; 300]).len(), DNS_TXT_CHARACTERS_MAX);
    }

    #[test]
    fn a_name_is_shown_without_its_last_dot() {
        for (name, expected) in [("Ns1.Example.ORG.", "ns1.example.org"), (".", ".")] {
            assert_eq!(shown(&Name::from_ascii(name).expect("a name")), expected);
        }
    }
}

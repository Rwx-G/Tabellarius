//! The addresses of a host the server connects to.

use std::net::IpAddr;

use hickory_resolver::proto::rr::{RData, RecordType};
use tabellarius_types::host::DomainName;

use crate::answer::{Answer, Found};
use crate::service::Dns;

/// Why a host has no address to go to.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    /// The DNS says that it has none.
    #[error("it has no address in the DNS")]
    Absent,
    /// The DNS says nothing of it now, for the reason held.
    #[error("{0}")]
    NoAnswer(String),
}

/// What the DNS says of the addresses of a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostAddresses {
    /// Those it has, maybe none, those of IPv4 first.
    pub found: Vec<IpAddr>,
    /// Why it may have others: a family had no answer.
    pub missing: Option<String>,
}

impl HostAddresses {
    /// One family without an answer does not cost the other its addresses, but
    /// none is only said absent when both answered.
    fn known(self) -> Result<Vec<IpAddr>, LookupError> {
        match self.missing {
            _ if !self.found.is_empty() => Ok(self.found),
            Some(reason) => Err(LookupError::NoAnswer(reason)),
            None => Err(LookupError::Absent),
        }
    }
}

impl Dns {
    /// The addresses of `host`, never none, those of IPv4 first.
    pub async fn addresses(&self, host: &DomainName) -> Result<Vec<IpAddr>, LookupError> {
        self.host_addresses(host).await.known()
    }

    /// The addresses of `host`, and whether the DNS said all of them.
    pub async fn host_addresses(&self, host: &DomainName) -> HostAddresses {
        let (v4, v6) = tokio::join!(
            self.lookup(host.as_str(), RecordType::A),
            self.lookup(host.as_str(), RecordType::AAAA),
        );
        addresses_of([v4, v6])
    }
}

/// The addresses of `answers`, in their order.
fn addresses_of(answers: [Answer; 2]) -> HostAddresses {
    let mut addresses = HostAddresses::default();
    for answer in answers {
        match answer {
            Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
                addresses.found.extend(records.iter().filter_map(address));
            }
            Answer::Secure(Found::Absent(_)) | Answer::Insecure(Found::Absent(_)) => {}
            Answer::Bogus => {
                let reason = "its signatures in the DNS do not hold";
                addresses.missing = Some(reason.to_owned());
            }
            Answer::Unavailable { reason } => {
                addresses.missing = Some(format!("the DNS gives no answer: {reason}"));
            }
        }
    }
    addresses
}

fn address(record: &RData) -> Option<IpAddr> {
    match record {
        RData::A(address) => Some(address.0.into()),
        RData::AAAA(address) => Some(address.0.into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata;

    use super::*;
    use crate::answer::Absence;

    #[test]
    fn the_addresses_are_those_of_every_family_that_answered() {
        let (v4, v6) = ([192, 0, 2, 10], [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let a = || Answer::Insecure(Found::Records(vec![RData::A(rdata::A(v4.into()))]));
        let aaaa = || Answer::Secure(Found::Records(vec![RData::AAAA(rdata::AAAA(v6.into()))]));
        let absent = || Answer::Insecure(Found::Absent(Absence::Records));
        let unavailable = || Answer::Unavailable {
            reason: "timed out".to_owned(),
        };
        let (v4, v6) = (IpAddr::from(v4), IpAddr::from(v6));
        let silent = |reason: &str| Err(LookupError::NoAnswer(reason.to_owned()));
        let (bogus, late) = (
            "its signatures in the DNS do not hold",
            "the DNS gives no answer: timed out",
        );
        for (answers, expected) in [
            ([a(), aaaa()], Ok(vec![v4, v6])),
            ([absent(), aaaa()], Ok(vec![v6])),
            ([a(), absent()], Ok(vec![v4])),
            ([absent(), absent()], Err(LookupError::Absent)),
            // One family is enough, and none is not proven without both.
            ([unavailable(), aaaa()], Ok(vec![v6])),
            ([a(), Answer::Bogus], Ok(vec![v4])),
            ([absent(), unavailable()], silent(late)),
            ([Answer::Bogus, absent()], silent(bogus)),
            ([unavailable(), unavailable()], silent(late)),
        ] {
            let addresses = addresses_of(answers.clone());
            let is_silent =
                |answer: &Answer| matches!(answer, Answer::Bogus | Answer::Unavailable { .. });
            let has_silent = answers.iter().any(is_silent);
            assert_eq!(addresses.missing.is_some(), has_silent, "{answers:?}");
            assert_eq!(addresses.known(), expected, "{answers:?}");
        }
    }
}

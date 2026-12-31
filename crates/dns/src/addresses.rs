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

impl Dns {
    /// The addresses of `host`, never none, those of IPv4 first.
    pub async fn addresses(&self, host: &DomainName) -> Result<Vec<IpAddr>, LookupError> {
        let (v4, v6) = tokio::join!(
            self.lookup(host.as_str(), RecordType::A),
            self.lookup(host.as_str(), RecordType::AAAA),
        );
        addresses_of([v4, v6])
    }
}

/// The addresses of `answers`, in their order. One family without an answer
/// does not cost the other its addresses, but none is only said absent when
/// both answered.
fn addresses_of(answers: [Answer; 2]) -> Result<Vec<IpAddr>, LookupError> {
    let mut addresses = Vec::new();
    let mut error = LookupError::Absent;
    for answer in answers {
        match answer {
            Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
                addresses.extend(records.iter().filter_map(address));
            }
            Answer::Secure(Found::Absent(_)) | Answer::Insecure(Found::Absent(_)) => {}
            Answer::Bogus => {
                let reason = "its signatures in the DNS do not hold";
                error = LookupError::NoAnswer(reason.to_owned());
            }
            Answer::Unavailable { reason } => {
                error = LookupError::NoAnswer(format!("the DNS gives no answer: {reason}"));
            }
        }
    }
    if addresses.is_empty() {
        Err(error)
    } else {
        Ok(addresses)
    }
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
            assert_eq!(addresses_of(answers.clone()), expected, "{answers:?}");
        }
    }
}

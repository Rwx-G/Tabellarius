//! Lookups in DNS blocklists (AD-29).
//!
//! A list answers with addresses that are codes, whose meaning its operator
//! documents. Another address means that the list is not answering the
//! question: some answer one to a resolver they refuse, and a list that
//! closed may answer one to everybody. Reading either as a listing would
//! refuse everyone's mail.

use std::net::Ipv4Addr;

use hickory_resolver::proto::rr::{RData, RecordType};
use tabellarius_types::alert::{Alert, AlertKey};
use tabellarius_types::limits::BLOCKLIST_CODE_QUIET;

use crate::{Absence, Answer, Dns, Found};

/// A blocklist: its zone and the codes its operator documents.
#[derive(Clone, Copy, Debug)]
pub struct Blocklist<'a> {
    /// The zone.
    pub zone: &'a str,
    /// The codes that mean a listing.
    pub codes: &'a [Ipv4Addr],
}

/// What a blocklist says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistAnswer {
    /// Listed, under these documented codes.
    Listed(Vec<Ipv4Addr>),
    /// Not listed.
    NotListed,
    /// The list said nothing usable.
    Unavailable,
}

impl Dns {
    /// Whether `list` lists `entry`: a domain, or an address in the reversed
    /// form the list documents.
    pub async fn blocklist(&self, list: Blocklist<'_>, entry: &str) -> BlocklistAnswer {
        // One list is one alert, however its zone is written.
        let zone = list.zone.trim_end_matches('.').to_ascii_lowercase();
        let name = format!("{}.{zone}", entry.trim_end_matches('.'));
        let listed = match self.lookup(&name, RecordType::A).await {
            Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
                let Some(codes) = plain_addresses(&records) else {
                    return BlocklistAnswer::Unavailable;
                };
                if let Some(&code) = codes.iter().find(|code| !list.codes.contains(code)) {
                    self.undocumented_code(zone, code);
                    return BlocklistAnswer::Unavailable;
                }
                BlocklistAnswer::Listed(codes)
            }
            Answer::Secure(Found::Absent(Absence::Name))
            | Answer::Insecure(Found::Absent(Absence::Name)) => BlocklistAnswer::NotListed,
            _ => return BlocklistAnswer::Unavailable,
        };
        self.documented_answer(zone);
        listed
    }

    fn undocumented_code(&self, zone: String, code: Ipv4Addr) {
        // Held to the end, so an answer that came before this one cannot
        // clear the alert after it.
        let mut lists = self.quiet_lists();
        lists.insert(zone.clone(), self.clock.monotonic());
        self.alerts
            .raise(Alert::UndocumentedBlocklistCode { zone, code });
    }

    /// Clears the alert about `zone` once it went long enough without an
    /// undocumented code. An alert left open by an earlier run counts from
    /// the first answer of this one.
    fn documented_answer(&self, zone: String) {
        let mut lists = self.quiet_lists();
        let now = self.clock.monotonic();
        let key = AlertKey::blocklist_code(&zone);
        let since = *lists.entry(zone).or_insert(now);
        if now.saturating_sub(since) >= BLOCKLIST_CODE_QUIET {
            self.alerts.clear(&key);
        }
    }
}

/// The addresses `records` hold; `None` when one of them holds none.
fn plain_addresses(records: &[RData]) -> Option<Vec<Ipv4Addr>> {
    records
        .iter()
        .map(|record| match record {
            RData::A(address) => Some(address.0),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::A;

    use super::*;

    #[test]
    fn a_record_without_an_address_leaves_no_code() {
        let code = Ipv4Addr::new(127, 0, 0, 2);
        let address = RData::A(A(code));
        assert_eq!(
            plain_addresses(std::slice::from_ref(&address)),
            Some(vec![code])
        );
        let empty = RData::Update0(RecordType::A);
        assert_eq!(plain_addresses(&[address, empty]), None);
    }
}

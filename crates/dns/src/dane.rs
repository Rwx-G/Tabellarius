//! Whether DANE applies to a host, and with which TLSA records (RFC 7672,
//! section 2.2).

use hickory_resolver::proto::ProtoError;
use hickory_resolver::proto::rr::rdata::TLSA;
use hickory_resolver::proto::rr::{Name, RData, RecordType};

use crate::answer::{Answer, Found};
use crate::service::{Dns, complete};

/// What the DNS says of DANE for a host and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dane {
    /// Nothing authenticated asks for it: the host is not signed, or has no
    /// TLSA record.
    DoesNotApply,
    /// These records apply, whether one of them is usable or not.
    Applies(TlsaRecords),
}

/// The authenticated TLSA records of a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsaRecords {
    /// The TLSA base domain, which the server is asked for: the host, or the
    /// end of its aliases. In ASCII and lowercase, without a final dot.
    pub base: String,
    /// The records; at least one.
    pub records: Vec<TLSA>,
}

/// Why it cannot be told whether DANE applies. This is no absence of records:
/// whoever can block an answer can bring it about.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Undecided {
    /// The signatures of an answer do not hold.
    #[error("its signatures in the DNS do not hold")]
    Bogus,
    /// A question had no answer.
    #[error("the DNS gives no answer: {reason}")]
    Unavailable {
        /// Why, for a log.
        reason: String,
    },
}

impl Dns {
    /// Whether DANE applies to `host`, a complete name in ASCII form, on the
    /// TCP port `port`, and with which records.
    pub async fn dane(&self, host: &str, port: u16) -> Result<Dane, Undecided> {
        let host = complete(host).map_err(|reason| Undecided::Unavailable { reason })?;
        for base in self.base_domains(&host).await? {
            // A name too long for one has no TLSA records.
            let Ok(owner) = tlsa_owner(&base, port) else {
                continue;
            };
            let answer = self.lookup_name(&owner, RecordType::TLSA).await;
            if let (Found::Records(records), true) = told(answer)? {
                let of_type = |record| match record {
                    RData::TLSA(record) => Some(record),
                    _ => None,
                };
                return Ok(Dane::Applies(TlsaRecords {
                    base: text(&base),
                    records: records.into_iter().filter_map(of_type).collect(),
                }));
            }
        }
        Ok(Dane::DoesNotApply)
    }

    /// The names whose TLSA records count for `host`, the first to ask first;
    /// none when nothing about it is signed.
    async fn base_domains(&self, host: &Name) -> Result<Vec<Name>, Undecided> {
        let mut failure = None;
        // The end of the aliases, once an unsigned address is known there, or
        // an absence that is not authenticated.
        let (mut unsigned, mut unproven) = (None, None);
        for record_type in [RecordType::A, RecordType::AAAA] {
            let (answer, end) = self.lookup_to_end(host, record_type).await;
            match told(answer) {
                Ok((_, true)) if end == *host => return Ok(vec![end]),
                Ok((_, true)) => return Ok(vec![end, host.clone()]),
                Ok((Found::Records(_), false)) => unsigned = Some(end),
                Ok((Found::Absent(_), false)) => unproven = Some(end),
                Err(cause) => failure = failure.or(Some(cause)),
            }
        }
        // A signed zone has such absences too, so one does not make up for a
        // family without an answer.
        let end = match (unsigned, failure) {
            (Some(end), _) => end,
            (None, Some(cause)) => return Err(cause),
            (None, None) => match unproven {
                Some(end) => end,
                None => return Ok(Vec::new()),
            },
        };
        // The answer is as authenticated as the weakest step to it, so whether
        // the first one is signed has to be asked by itself: at an unsigned
        // end anybody can forge an address, or that there is none.
        if end != *host
            && let (Found::Records(_), true) =
                told(self.lookup_name(host, RecordType::CNAME).await)?
        {
            return Ok(vec![host.clone()]);
        }
        Ok(Vec::new())
    }
}

/// What `answer` found, and whether it is authenticated.
fn told(answer: Answer) -> Result<(Found, bool), Undecided> {
    match answer {
        Answer::Secure(found) => Ok((found, true)),
        Answer::Insecure(found) => Ok((found, false)),
        Answer::Bogus => Err(Undecided::Bogus),
        Answer::Unavailable { reason } => Err(Undecided::Unavailable { reason }),
    }
}

/// The name of the TLSA records of `base` (RFC 6698, section 3).
fn tlsa_owner(base: &Name, port: u16) -> Result<Name, ProtoError> {
    base.prepend_label("_tcp")?
        .prepend_label(format!("_{port}"))
}

/// `name` in ASCII and lowercase, without a final dot.
pub(crate) fn text(name: &Name) -> String {
    let mut name = name.to_lowercase();
    name.set_fqdn(false);
    name.to_ascii()
}

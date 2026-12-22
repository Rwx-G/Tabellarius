//! What a lookup answers, and what one result of `hickory-resolver` is
//! worth.

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError, NoRecords};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, NSEC3};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

/// The answer to a lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Authenticated from the trust anchor down.
    Secure(Found),
    /// Not authenticated: the zone is not signed, or validation is
    /// unavailable.
    Insecure(Found),
    /// The signatures do not hold: what was received is not given.
    Bogus,
    /// No answer was had: a timeout, a refusal, a failure of the
    /// nameservers, or none to ask.
    Unavailable {
        /// Why, for a log.
        reason: String,
    },
}

/// What an answer found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// The records of the type asked for, at the end of any alias; at least
    /// one.
    Records(Vec<RData>),
    /// There is none.
    Absent(Absence),
}

/// What an absence is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Absence {
    /// The name does not exist (NXDOMAIN).
    Name,
    /// The name has no record of the type asked for.
    Records,
}

impl Answer {
    pub(crate) fn unavailable(reason: impl Into<String>) -> Self {
        Answer::Unavailable {
            reason: reason.into(),
        }
    }

    pub(crate) fn found(found: Found, secure: bool) -> Self {
        if secure {
            Answer::Secure(found)
        } else {
            Answer::Insecure(found)
        }
    }
}

/// What the result of one question shows by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    /// This.
    Found {
        /// What.
        found: Found,
        /// Whether it is authenticated.
        secure: bool,
    },
    /// The signatures do not hold for the name asked. `hickory-resolver` says
    /// so of a good absence behind an alias too, since the proof is about
    /// the target.
    Broken,
    /// Nothing, but at the end of an alias, or of a chain that was cut: the
    /// alias has to be looked at by itself.
    Unproven(Absence),
    /// Records, but none that `name` leads to. `hickory-resolver` loses an
    /// alias that a nameserver answers alone when it holds the records of the
    /// target already: the alias has to be looked at by itself. Without an
    /// alias, it is no answer.
    Unlinked,
}

/// Why [`Reading::Unlinked`] is no answer when there is no alias.
pub(crate) fn unlinked() -> String {
    "the nameserver answered without the records asked for".to_owned()
}

impl Reading {
    /// Reads `result`, the answer to the question for the `record_type`
    /// records of `name`. The error says why it is no answer.
    pub(crate) fn new(
        name: &Name,
        record_type: RecordType,
        result: &Result<Lookup, NetError>,
    ) -> Result<Self, String> {
        match result {
            Ok(lookup) => {
                Ok(positive(name, record_type, lookup.answers()).unwrap_or(Reading::Unlinked))
            }
            Err(NetError::Dns(DnsError::NoRecordsFound(absent))) => negative(name, absent),
            Err(NetError::Dns(DnsError::DnssecBogus)) => Ok(Reading::Broken),
            Err(NetError::Dns(DnsError::Nsec {
                response, proof, ..
            })) if *proof != Proof::Bogus => {
                // The proof of absence is of a kind that proves nothing: the
                // answer is what a zone without signatures would have given.
                if let Some(reading) = positive(name, record_type, &response.answers) {
                    return Ok(match reading {
                        Reading::Found { found, .. } => insecure(found),
                        reading => reading,
                    });
                }
                let absence = absence(response.response_code)?;
                let is_alias = |record: &Record| {
                    record.name == *name && record.record_type() == RecordType::CNAME
                };
                if response.answers.iter().any(is_alias) {
                    return Ok(Reading::Unproven(absence));
                }
                // Another zone that uses such proofs says nothing about this
                // name.
                let of_the_zone = response.authorities.iter().any(|record| {
                    nsec3(record).is_some()
                        && record.proof == Proof::Secure
                        && record.name.base_name().zone_of(name)
                });
                Ok(if of_the_zone {
                    insecure(Found::Absent(absence))
                } else {
                    Reading::Broken
                })
            }
            Err(NetError::Dns(DnsError::Nsec { .. })) => Ok(Reading::Broken),
            Err(NetError::Dns(DnsError::ResponseCode(code))) => Err(refusal(*code)),
            Err(error) => Err(error.to_string()),
        }
    }
}

fn insecure(found: Found) -> Reading {
    Reading::Found {
        found,
        secure: false,
    }
}

pub(crate) fn refusal(code: ResponseCode) -> String {
    format!("the nameserver answered {code}")
}

fn absence(code: ResponseCode) -> Result<Absence, String> {
    match code {
        ResponseCode::NXDomain => Ok(Absence::Name),
        ResponseCode::NoError => Ok(Absence::Records),
        _ => Err(refusal(code)),
    }
}

/// The records of `answers` that answer the question, following the aliases
/// from `name`; `None` when there is none. Only they are given and only they
/// count: what else a nameserver put beside them, signed or not, was not
/// asked for.
fn positive(name: &Name, record_type: RecordType, answers: &[Record]) -> Option<Reading> {
    let mut owner = name;
    let mut used: Vec<&Record> = Vec::new();
    // A chain longer than the answer has a loop.
    for _ in 0..=answers.len() {
        let of_type = |wanted: RecordType| {
            answers
                .iter()
                .filter(move |record| record.name == *owner && record.record_type() == wanted)
        };
        let records: Vec<&Record> = of_type(record_type).collect();
        if !records.is_empty() {
            used.extend(&records);
            if used.iter().any(|record| record.proof == Proof::Bogus) {
                return Some(Reading::Broken);
            }
            return Some(Reading::Found {
                found: Found::Records(records.iter().map(|record| record.data.clone()).collect()),
                secure: used.iter().all(|record| record.proof == Proof::Secure),
            });
        }
        let (alias, target) = of_type(RecordType::CNAME).find_map(|record| match &record.data {
            RData::CNAME(target) => Some((record, &target.0)),
            _ => None,
        })?;
        used.push(alias);
        owner = target;
    }
    None
}

/// What it is worth that nothing was found.
fn negative(name: &Name, absent: &NoRecords) -> Result<Reading, String> {
    let absence = absence(absent.response_code)?;
    if absent.soa.is_none() && absent.ns.is_some() {
        return Err("the nameserver referred to others instead of answering".to_owned());
    }
    // At the end of an alias the answer is about the target only, and
    // `hickory-resolver` gives a chain of aliases it cut as an absence
    // without any authority record.
    let Some(authorities) = absent
        .authorities
        .as_deref()
        .filter(|_| *absent.query.name() == *name)
    else {
        return Ok(Reading::Unproven(absence));
    };
    let signed: Vec<&Record> = authorities
        .iter()
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect();
    if signed.iter().any(|record| record.proof == Proof::Bogus) {
        return Ok(Reading::Broken);
    }
    // Without a proof, `hickory-resolver` lets through what is about a name
    // it found to be unsigned, and nothing else.
    let proves =
        |record: &&Record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3);
    Ok(Reading::Found {
        found: Found::Absent(absence),
        secure: signed.iter().any(proves)
            && signed.iter().all(|record| record.proof == Proof::Secure)
            && !rests_on_opt_out(name, &signed),
    })
}

/// Whether the absence `authorities` prove may hide an unsigned delegation:
/// an NSEC3 record with the opt-out flag proves nothing about the names
/// between its two ends (RFC 5155, section 9.2). It does prove which types
/// the name it stands for has. The flag counts on any record but that one,
/// though it matters only on the one covering the next closer name: the
/// price is an absence called insecure that could be called secure.
fn rests_on_opt_out(name: &Name, authorities: &[&Record]) -> bool {
    let mut opt_out = false;
    for record in authorities {
        let Some(nsec3) = nsec3(record) else {
            continue;
        };
        if stands_for(name, record, nsec3) {
            return false;
        }
        opt_out |= nsec3.opt_out();
    }
    opt_out
}

fn nsec3(record: &Record) -> Option<&NSEC3> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => Some(nsec3),
        _ => None,
    }
}

/// Whether `record` is the NSEC3 record of `name` itself.
fn stands_for(name: &Name, record: &Record, nsec3: &NSEC3) -> bool {
    let algorithm = nsec3.hash_algorithm();
    let Ok(hash) = algorithm.hash(nsec3.salt(), name, nsec3.iterations()) else {
        return false;
    };
    // Its owner is the hash in the text form the next hash is given in.
    let Ok(own) = NSEC3::try_new(algorithm, false, 0, Vec::new(), hash.as_ref().to_vec(), [])
    else {
        return false;
    };
    own.next_hashed_owner_name_base32()
        .and_then(|label| record.name.base_name().prepend_label(label).ok())
        .is_some_and(|owner| owner == record.name)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_resolver::proto::op::Query;
    use hickory_resolver::proto::rr::rdata::{A, CNAME};

    use super::*;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).expect("a name")
    }

    fn record(owner: &str, data: RData, proof: Proof) -> Record {
        let mut record = Record::from_rdata(name(owner), 60, data);
        record.proof = proof;
        record
    }

    fn address(owner: &str, last: u8, proof: Proof) -> Record {
        record(owner, address_data(last), proof)
    }

    fn address_data(last: u8) -> RData {
        RData::A(A(Ipv4Addr::new(192, 0, 2, last)))
    }

    fn alias(owner: &str, target: &str, proof: Proof) -> Record {
        record(owner, RData::CNAME(CNAME(name(target))), proof)
    }

    fn answered(answers: Vec<Record>) -> Option<Reading> {
        positive(&name("www.example."), RecordType::A, &answers)
    }

    fn secure(found: Found) -> Reading {
        Reading::Found {
            found,
            secure: true,
        }
    }

    #[test]
    fn records_are_secure_only_when_every_one_used_is() {
        let found = |last: &[u8]| Found::Records(last.iter().copied().map(address_data).collect());
        assert_eq!(
            answered(vec![
                address("www.example.", 1, Proof::Secure),
                address("WWW.example.", 2, Proof::Secure),
            ]),
            Some(secure(found(&[1, 2])))
        );
        for unproven in [Proof::Insecure, Proof::Indeterminate] {
            assert_eq!(
                answered(vec![
                    address("www.example.", 1, Proof::Secure),
                    address("www.example.", 2, unproven),
                ]),
                Some(insecure(found(&[1, 2])))
            );
            assert_eq!(
                answered(vec![
                    alias("www.example.", "host.example.", unproven),
                    address("host.example.", 1, Proof::Secure),
                ]),
                Some(insecure(found(&[1]))),
                "an unsigned alias leads anywhere"
            );
        }
        assert_eq!(
            answered(vec![
                address("www.example.", 1, Proof::Secure),
                address("www.example.", 2, Proof::Bogus),
            ]),
            Some(Reading::Broken)
        );
    }

    #[test]
    fn records_nobody_asked_for_are_left_out() {
        assert_eq!(
            answered(vec![
                address("other.example.", 9, Proof::Secure),
                alias("www.example.", "host.example.", Proof::Secure),
                address("host.example.", 1, Proof::Secure),
            ]),
            Some(secure(Found::Records(vec![address_data(1)])))
        );
        for unusable in [
            vec![address("other.example.", 9, Proof::Secure)],
            vec![alias("www.example.", "www.example.", Proof::Secure)],
            vec![],
        ] {
            assert_eq!(answered(unusable), None);
        }
    }

    #[test]
    fn an_absence_is_secure_only_with_a_proof_about_the_name_asked() {
        use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, NSEC};
        let proof_record = |proof| {
            let nsec = NSEC::new(name("example."), [RecordType::NS]);
            record("example.", RData::DNSSEC(DNSSECRData::NSEC(nsec)), proof)
        };
        let absent = |asked: &str, code, authorities: Vec<Record>| {
            let mut absent = NoRecords::new(Query::query(name(asked), RecordType::A), code);
            absent.authorities = Some(authorities.into());
            negative(&name("www.example."), &absent)
        };
        let nothing = Found::Absent(Absence::Name);
        let code = ResponseCode::NXDomain;
        assert_eq!(
            absent("www.example.", code, vec![proof_record(Proof::Secure)]),
            Ok(secure(nothing.clone()))
        );
        for authorities in [
            vec![proof_record(Proof::Insecure)],
            // A signed record that proves nothing about the name.
            vec![address("example.", 1, Proof::Secure)],
        ] {
            assert_eq!(
                absent("www.example.", code, authorities),
                Ok(insecure(nothing.clone()))
            );
        }
        assert_eq!(
            absent("host.example.", code, vec![proof_record(Proof::Secure)]),
            Ok(Reading::Unproven(Absence::Name)),
            "the proof is about the target of an alias"
        );
        assert_eq!(
            absent("www.example.", code, vec![proof_record(Proof::Bogus)]),
            Ok(Reading::Broken)
        );
        let refused = absent("www.example.", ResponseCode::Refused, vec![]);
        assert!(refused.is_err(), "{refused:?}");
    }
}

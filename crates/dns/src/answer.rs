//! What a lookup answers, and what one result of `hickory-resolver` is
//! worth.

use std::cmp::Ordering;

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError, NoRecords};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, NSEC, NSEC3, RRSIG};
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::{Label, Name, RData, Record, RecordType};

/// The most iterations of an NSEC3 record that is hashed for: those that
/// `hickory-resolver` believes (RFC 9276, section 3.2).
const NSEC3_ITERATIONS_MAX: u16 = 100;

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
        /// The name it is about: the one asked, or the end of its aliases.
        end: Name,
    },
    /// The signatures do not hold for the name asked, or were lost on the way
    /// here: `hickory-resolver` keeps none when it follows an alias with a
    /// question of its own. It says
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
                let reading = proven(name, record_type, lookup.answers(), lookup.authorities());
                Ok(reading.unwrap_or(Reading::Unlinked))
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
                        Reading::Found { found, end, .. } => insecure(found, end),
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
                    insecure(Found::Absent(absence), name.clone())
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

fn insecure(found: Found, end: Name) -> Reading {
    Reading::Found {
        found,
        secure: false,
        end,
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

/// The records of an answer that answer the question, following the aliases
/// from the name asked. Only they are given and only they count: what else a
/// nameserver put beside them, signed or not, was not asked for.
struct Followed<'a> {
    aliases: Vec<&'a Record>,
    /// At least one.
    records: Vec<&'a Record>,
    end: &'a Name,
}

impl<'a> Followed<'a> {
    /// `None` when no record answers the question.
    fn new(name: &'a Name, record_type: RecordType, answers: &'a [Record]) -> Option<Self> {
        let mut end = name;
        let mut aliases: Vec<&Record> = Vec::new();
        // A chain longer than the answer has a loop.
        for _ in 0..=answers.len() {
            let of_type = |wanted: RecordType| {
                answers
                    .iter()
                    .filter(move |record| record.name == *end && record.record_type() == wanted)
            };
            let records: Vec<&Record> = of_type(record_type).collect();
            if !records.is_empty() {
                return Some(Self {
                    aliases,
                    records,
                    end,
                });
            }
            let (alias, target) =
                of_type(RecordType::CNAME).find_map(|record| match &record.data {
                    RData::CNAME(target) => Some((record, &target.0)),
                    _ => None,
                })?;
            aliases.push(alias);
            end = target;
        }
        None
    }

    fn reading(&self) -> Reading {
        let all = |wanted: fn(Proof) -> bool| {
            let mut used = self.aliases.iter().chain(&self.records);
            used.all(|record| wanted(record.proof))
        };
        if !all(|proof| proof != Proof::Bogus) {
            return Reading::Broken;
        }
        let records = self.records.iter().map(|record| record.data.clone());
        Reading::Found {
            found: Found::Records(records.collect()),
            secure: all(|proof| proof == Proof::Secure),
            end: self.end.clone(),
        }
    }
}

/// What `answers` give, whatever was proven beside them.
fn positive(name: &Name, record_type: RecordType, answers: &[Record]) -> Option<Reading> {
    Followed::new(name, record_type, answers).map(|followed| followed.reading())
}

/// What `answers` give, where a record that a wildcard stands for counts only
/// with the proof that no closer name exists (RFC 4035, section 5.3.4).
///
/// `hickory-resolver` looks for that proof too, but takes the absence of a
/// wildcard below the closer name for that of the name itself, and in an answer
/// with aliases it looks at one name alone.
fn proven(
    name: &Name,
    record_type: RecordType,
    answers: &[Record],
    authorities: &[Record],
) -> Option<Reading> {
    let followed = Followed::new(name, record_type, answers)?;
    let mut reading = followed.reading();
    // The records at the end have one signature.
    for record in followed.aliases.iter().chain(followed.records.first()) {
        if record.proof != Proof::Secure {
            continue;
        }
        match (is_of_its_name(record, answers, authorities), &mut reading) {
            (Some(true), _) => {}
            (Some(false), Reading::Found { secure, .. }) => *secure = false,
            _ => return Some(Reading::Broken),
        }
    }
    Some(reading)
}

/// What `response` gives, which the validator refused or not. It refuses the
/// answer of a wildcard whose own NSEC record is the one that covers the name,
/// though its zone has no other to give: `proven` tells whether that is all.
pub(crate) fn judged(
    name: &Name,
    record_type: RecordType,
    response: &Message,
    is_refused: bool,
) -> Option<Reading> {
    if response.response_code != ResponseCode::NoError {
        return None;
    }
    let reading = proven(name, record_type, &response.answers, &response.authorities)?;
    match reading {
        Reading::Found { secure, .. } if secure || !is_refused => Some(reading),
        _ => None,
    }
}

/// Whether `record`, whose signature holds, is one of the name it is given
/// for: `Some(false)` when an unsigned delegation may be there instead, and
/// `None` when nothing shows it.
fn is_of_its_name(record: &Record, answers: &[Record], authorities: &[Record]) -> Option<bool> {
    let record_type = record.record_type();
    // The keys of a zone may rest on its DS record, without a signature.
    if record_type == RecordType::DNSKEY {
        return Some(true);
    }
    let signature = signatures(answers, &record.name, record_type)
        .map(|signature| signature.input())
        .min_by_key(|input| input.num_labels)?;
    match signature.num_labels.cmp(&record.name.num_labels()) {
        Ordering::Greater => None,
        Ordering::Equal => Some(true),
        Ordering::Less => {
            let labels = usize::from(signature.num_labels) + 1;
            let next_closer = record.name.trim_to(labels);
            is_denied(&next_closer, &signature.signer_name, authorities)
        }
    }
}

/// Whether a record of `authorities` signed by `signer` proves that `name` does
/// not exist: `Some(false)` when it leaves room for an unsigned delegation (RFC
/// 5155, section 9.2).
fn is_denied(name: &Name, signer: &Name, authorities: &[Record]) -> Option<bool> {
    let proofs = authorities.iter().filter_map(|record| {
        let is_signed = record.proof == Proof::Secure
            && signatures(authorities, &record.name, record.record_type())
                .any(|signature| signature.input().signer_name == *signer);
        match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) if is_signed => {
                covers(&record.name, nsec, name).then_some(true)
            }
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3))
                if is_signed && record.name.base_name() == *signer =>
            {
                covers_hashed(record, nsec3, name).then(|| !nsec3.opt_out())
            }
            _ => None,
        }
    });
    proofs.max()
}

/// The signatures that hold over the `covered` records of `owner`.
fn signatures<'a>(
    records: &'a [Record],
    owner: &'a Name,
    covered: RecordType,
) -> impl Iterator<Item = &'a RRSIG> {
    records.iter().filter_map(move |record| match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature))
            if record.name == *owner
                && record.proof == Proof::Secure
                && signature.input().type_covered == covered =>
        {
            Some(signature)
        }
        _ => None,
    })
}

/// Whether `nsec`, the record of `owner`, proves that `name` does not exist.
fn covers(owner: &Name, nsec: &NSEC, name: &Name) -> bool {
    let next = nsec.next_domain_name();
    // The last one of a zone leads back to its apex.
    let is_before_next = name < next || next <= owner && next.zone_of(name);
    owner < name
        && is_before_next
        // Otherwise it exists, without records of its own.
        && !(owner < next && name.zone_of(next))
        // What is below a delegation is not of this zone (RFC 6840, section 4.1).
        && !(nsec.is_ancestor_delegation() && owner.zone_of(name))
}

/// Whether the hash of `name` is in the gap after `record`, which holds `nsec3`.
fn covers_hashed(record: &Record, nsec3: &NSEC3, name: &Name) -> bool {
    if nsec3.iterations() > NSEC3_ITERATIONS_MAX {
        return false;
    }
    let own = record.name.iter().next();
    let own = own.and_then(|label| Label::from_raw_bytes(label).ok());
    let next = nsec3.next_hashed_owner_name_base32();
    let (Some(own), Some(next), Some(hash)) = (own, next, hashed(name, nsec3)) else {
        return false;
    };
    if own < *next {
        own < hash && hash < *next
    } else {
        // The last one of a zone leads back to the first.
        own < hash || hash < *next
    }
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
        end: name.clone(),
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
    hashed(name, nsec3)
        .and_then(|label| record.name.base_name().prepend_label(label).ok())
        .is_some_and(|owner| owner == record.name)
}

/// The label that stands for `name` among NSEC3 records like `nsec3`.
fn hashed(name: &Name, nsec3: &NSEC3) -> Option<Label> {
    let algorithm = nsec3.hash_algorithm();
    let hash = algorithm.hash(nsec3.salt(), name, nsec3.iterations());
    // It is the hash in the text form the next hash is given in.
    let hash = hash.ok()?.as_ref().to_vec();
    let own = NSEC3::try_new(algorithm, false, 0, Vec::new(), hash, []).ok()?;
    own.next_hashed_owner_name_base32().cloned()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_resolver::net::DnsHandle;
    use hickory_resolver::net::dnssec::DnssecDnsHandle;
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::net::xfer::{DnsResponseStream, FirstAnswer};
    use hickory_resolver::proto::dnssec::Algorithm;
    use hickory_resolver::proto::dnssec::rdata::sig::SigInput;
    use hickory_resolver::proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, OpCode, Query};
    use hickory_resolver::proto::rr::SerialNumber;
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

    fn secure(found: Found, end: &str) -> Reading {
        Reading::Found {
            found,
            secure: true,
            end: name(end),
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
            Some(secure(found(&[1, 2]), "www.example."))
        );
        for unproven in [Proof::Insecure, Proof::Indeterminate] {
            assert_eq!(
                answered(vec![
                    address("www.example.", 1, Proof::Secure),
                    address("www.example.", 2, unproven),
                ]),
                Some(insecure(found(&[1, 2]), name("www.example.")))
            );
            assert_eq!(
                answered(vec![
                    alias("www.example.", "host.example.", unproven),
                    address("host.example.", 1, Proof::Secure),
                ]),
                Some(insecure(found(&[1]), name("host.example."))),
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
            Some(secure(
                Found::Records(vec![address_data(1)]),
                "host.example."
            ))
        );
        for unusable in [
            vec![address("other.example.", 9, Proof::Secure)],
            vec![alias("www.example.", "www.example.", Proof::Secure)],
            vec![],
        ] {
            assert_eq!(answered(unusable), None);
        }
    }

    /// The answer about `_25._tcp.example.` from a wildcard, signed by
    /// `example.` with `labels` labels, and the NSEC record of `owner`.
    fn from_wildcard(labels: u8, owner: &str, next: &str) -> Message {
        let mut response = Message::query();
        let asked = "_25._tcp.example.";
        response.add_answer(address(asked, 1, Proof::Secure));
        response.add_answer(signature(asked, RecordType::A, labels, "example."));
        let nsec = NSEC::new(name(next), [RecordType::NS]);
        let nsec = RData::DNSSEC(DNSSECRData::NSEC(nsec));
        response.add_authority(record(owner, nsec, Proof::Secure));
        response.add_authority(signature(owner, RecordType::NSEC, 2, "example."));
        response
    }

    fn signature(owner: &str, type_covered: RecordType, num_labels: u8, signer: &str) -> Record {
        let input = SigInput {
            type_covered,
            algorithm: Algorithm::ED25519,
            num_labels,
            original_ttl: 60,
            sig_expiration: SerialNumber::new(1),
            sig_inception: SerialNumber::new(0),
            key_tag: 0,
            signer_name: name(signer),
        };
        let rrsig = RRSIG::from_sig(input, vec![0; 64]);
        record(
            owner,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
            Proof::Secure,
        )
    }

    #[test]
    fn a_wildcard_stands_for_a_name_only_with_the_proof_that_no_closer_one_exists() {
        let read = |asked: &str, response: &Message| {
            let (answers, authorities) = (&response.answers, &response.authorities);
            proven(&name(asked), RecordType::A, answers, authorities)
        };
        let asked = "_25._tcp.example.";
        let found = Some(secure(Found::Records(vec![address_data(1)]), asked));
        let good = || from_wildcard(2, "*._tcp.example.", "a.example.");
        for (why, response) in [
            ("one label up", good()),
            (
                "the last name",
                from_wildcard(2, "*._tcp.example.", "example."),
            ),
            (
                "two labels up",
                from_wildcard(1, "*.example.", "a.example."),
            ),
            ("no wildcard", from_wildcard(3, "a.example.", "b.example.")),
        ] {
            assert_eq!(read(asked, &response), found, "{why}");
        }

        for (why, response) in [
            (
                "a closer name",
                from_wildcard(1, "_tcp.example.", "a.example."),
            ),
            (
                "below a closer name",
                from_wildcard(1, "*._tcp.example.", "a.example."),
            ),
            (
                "a closer name without records",
                from_wildcard(1, "*.example.", "a._tcp.example."),
            ),
            ("after it", from_wildcard(2, "a.example.", "b.example.")),
            (
                "before it",
                from_wildcard(2, "*._tcp.example.", "0._tcp.example."),
            ),
            ("up to it", from_wildcard(2, "*._tcp.example.", asked)),
            ("the name itself", from_wildcard(2, asked, "a.example.")),
            (
                "a name below",
                from_wildcard(2, "*._tcp.example.", "a._25._tcp.example."),
            ),
            (
                "a delegation above",
                from_wildcard(2, "_tcp.example.", "a.example."),
            ),
            (
                "more labels than the name",
                from_wildcard(255, "*._tcp.example.", "a.example."),
            ),
        ] {
            assert_eq!(read(asked, &response), Some(Reading::Broken), "{why}");
        }

        let changed = |change: fn(&mut Message)| {
            let mut response = good();
            change(&mut response);
            read(asked, &response)
        };
        for change in [
            |one: &mut Message| one.authorities[0].proof = Proof::Bogus,
            |one: &mut Message| one.authorities.truncate(1),
            |one: &mut Message| one.answers.truncate(1),
            |one: &mut Message| one.answers[1].proof = Proof::Indeterminate,
            |one: &mut Message| {
                let signer = "_tcp.example.";
                let of_another_zone = signature("*._tcp.example.", RecordType::NSEC, 2, signer);
                one.authorities[1] = of_another_zone;
            },
        ] {
            assert_eq!(changed(change), Some(Reading::Broken));
        }

        let judge = |response: &Message, is_refused| {
            judged(&name(asked), RecordType::A, response, is_refused)
        };
        assert_eq!(judge(&good(), true), found);
        let mut unsigned = good();
        unsigned.answers[0].proof = Proof::Insecure;
        assert_eq!(judge(&unsigned, true), None);
        assert!(judge(&unsigned, false).is_some());
        let mut absent = good();
        absent.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(judge(&absent, true), None);
    }

    /// Answers one question with an alias whose signature is worth nothing, and
    /// fails every other.
    #[derive(Clone)]
    struct JunkAlias;

    impl DnsHandle for JunkAlias {
        type Response = DnsResponseStream;
        type Runtime = TokioRuntimeProvider;

        fn send(&self, request: DnsRequest) -> DnsResponseStream {
            let question = Query::query(name("www.example."), RecordType::A);
            if request.queries.first() != Some(&question) {
                return NetError::from("no answer").into();
            }
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(question);
            response.add_answer(alias("www.example.", "host.example.", Proof::Indeterminate));
            let owner = "www.example.";
            response.add_answer(signature(owner, RecordType::CNAME, 1, "example."));
            let response = DnsResponse::from_message(response).expect("encoded");
            Box::pin(std::future::ready(Ok(response))).into()
        }
    }

    #[tokio::test]
    async fn a_response_the_validator_calls_bogus_is_not_read_as_an_absence() {
        let validator = DnssecDnsHandle::new(JunkAlias);
        let asked = name("www.example.");
        let question = Query::query(asked.clone(), RecordType::A);
        let refused = validator
            .lookup(question, DnsRequestOptions::default())
            .first_answer()
            .await
            .expect_err("refused");
        assert!(matches!(
            refused,
            NetError::Dns(DnsError::Nsec {
                proof: Proof::Bogus,
                ..
            })
        ));
        assert_eq!(
            Reading::new(&asked, RecordType::A, &Err(refused)),
            Ok(Reading::Broken)
        );
    }

    #[test]
    fn an_absence_is_secure_only_with_a_proof_about_the_name_asked() {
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
            Ok(secure(nothing.clone(), "www.example."))
        );
        for authorities in [
            vec![proof_record(Proof::Insecure)],
            // A signed record that proves nothing about the name.
            vec![address("example.", 1, Proof::Secure)],
        ] {
            assert_eq!(
                absent("www.example.", code, authorities),
                Ok(insecure(nothing.clone(), name("www.example.")))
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

//! One lookup, step by step.
//!
//! `hickory-resolver` follows the aliases of a name by itself, but checks
//! the proof of an absence against the name asked. So an absence behind an
//! alias is a broken signature for it, however well signed, and so is a name
//! under a DNAME, whose alias is made up on the way and never signed. It also
//! loses an alias answered alone whose target it holds. Then each alias is
//! looked at by itself here, then its target: the answer is as authenticated
//! as the weakest step.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::rr::rdata::CNAME;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::BinDecodable;
use tabellarius_types::limits::{DNS_ALIASES_MAX, DNS_QUESTIONS_PER_LOOKUP_MAX};

use crate::answer::{Absence, Answer, Found, Reading, unlinked};
use crate::service::{Dns, Serving};

/// Where an alias leads.
struct Alias {
    target: Name,
    /// Whether it is authenticated.
    secure: bool,
}

/// What stands at the place of an alias.
enum Place {
    Alias(Alias),
    /// No alias, and the name is absent or not, authenticated or not.
    Nothing {
        absence: Absence,
        secure: bool,
    },
    /// Nothing whose signatures hold.
    Broken,
}

/// What one lookup asked so far. An error of its methods says why the lookup
/// has no answer.
pub(crate) struct Inquiry<'a> {
    dns: &'a Dns,
    serving: &'a Arc<Serving>,
    /// The highest zone whose signatures can be checked.
    top: &'a Name,
    questions_left: usize,
    /// The names whose links to the anchor were fetched.
    linked: BTreeSet<Name>,
    /// The zones whose keys signed what was received.
    signers: BTreeSet<Name>,
    /// The shortest time a zone lets one of the absences received be kept.
    absent_for: Option<u32>,
}

impl<'a> Inquiry<'a> {
    pub(crate) fn new(dns: &'a Dns, serving: &'a Arc<Serving>, top: &'a Name) -> Self {
        Self {
            dns,
            serving,
            top,
            questions_left: DNS_QUESTIONS_PER_LOOKUP_MAX,
            linked: BTreeSet::new(),
            signers: BTreeSet::new(),
            absent_for: None,
        }
    }

    /// How long the absences received so far may be kept (RFC 2308, section 5);
    /// none when no zone said it.
    pub(crate) fn absent_for(&self) -> Option<Duration> {
        self.absent_for
            .map(|seconds| Duration::from_secs(seconds.into()))
    }

    /// The resolver it asks.
    pub(crate) fn serving(&self) -> &'a Arc<Serving> {
        self.serving
    }

    /// Whether it asked as many questions as one lookup may.
    pub(crate) fn is_exhausted(&self) -> bool {
        self.questions_left == 0
    }

    /// The `record_type` records of `name`.
    pub(crate) async fn answer(
        &mut self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Answer, String> {
        let mut name = name.clone();
        let mut all_secure = true;
        for _ in 0..=DNS_ALIASES_MAX {
            let result = self.ask(&name, record_type).await?;
            let reading = Reading::new(&name, record_type, &result)?;
            if let Reading::Found { found, secure } = reading {
                return Ok(Answer::found(found, all_secure && secure));
            }
            match (self.alias(&name).await?, reading) {
                (Place::Alias(alias), _) => {
                    if record_type == RecordType::CNAME {
                        let alias_record = RData::CNAME(CNAME(alias.target));
                        let found = Found::Records(vec![alias_record]);
                        return Ok(Answer::found(found, all_secure && alias.secure));
                    }
                    all_secure &= alias.secure;
                    name = alias.target;
                }
                // The name is absent, or its zone unsigned.
                (Place::Nothing { absence, secure }, Reading::Unproven(alone))
                    if absence == Absence::Name || !secure =>
                {
                    let absence = if secure { absence } else { alone };
                    return Ok(Answer::found(Found::Absent(absence), all_secure && secure));
                }
                (Place::Nothing { .. }, Reading::Unlinked) => return Err(unlinked()),
                _ => return Ok(Answer::Bogus),
            }
        }
        Err("the chain of aliases is too long".to_owned())
    }

    /// The alias at `name`: its own, or the one a DNAME record above gives
    /// it.
    async fn alias(&mut self, name: &Name) -> Result<Place, String> {
        let result = self.ask(name, RecordType::CNAME).await?;
        match Reading::new(name, RecordType::CNAME, &result)? {
            Reading::Found { found, secure } => match found {
                Found::Records(records) => match records.as_slice() {
                    [RData::CNAME(target)] => Ok(Place::Alias(Alias {
                        target: target.0.clone(),
                        secure,
                    })),
                    _ => Err(format!("{name} has several aliases")),
                },
                Found::Absent(absence) => Ok(Place::Nothing { absence, secure }),
            },
            // Its nameserver gave no authority record.
            Reading::Unproven(absence) => Ok(Place::Nothing {
                absence,
                secure: false,
            }),
            Reading::Unlinked => Err(unlinked()),
            Reading::Broken => {
                // Nothing further holds without its keys either.
                self.fetch_links(name, RecordType::CNAME).await?;
                let moved = self.moved(name).await?;
                Ok(moved.map_or(Place::Broken, |target| {
                    Place::Alias(Alias {
                        target,
                        secure: true,
                    })
                }))
            }
        }
    }

    /// Where an authenticated DNAME record above `name` moves it. The alias a
    /// nameserver makes up from that record carries no signature (RFC 6672,
    /// section 5.3.1), so it is made up again here instead of believed.
    async fn moved(&mut self, name: &Name) -> Result<Option<Name>, String> {
        let mut above = name.clone();
        while above != *self.top && !above.is_root() {
            above = above.base_name();
            let result = self.ask(&above, RecordType::DNAME).await?;
            let targets: Vec<Name> = result
                .iter()
                .flat_map(Lookup::answers)
                .filter(|record| record.name == above && record.proof == Proof::Secure)
                .filter_map(dname_target)
                .collect();
            if let [target] = targets.as_slice() {
                let kept = usize::from(name.num_labels() - above.num_labels());
                return Name::from_labels(name.iter().take(kept))
                    .and_then(|prefix| prefix.append_domain(target))
                    .map(Some)
                    .map_err(|error| format!("{name} moved to a name too long: {error}"));
            }
            match Reading::new(&above, RecordType::DNAME, &result)? {
                // Nothing moves a name that an authenticated proof speaks
                // about.
                Reading::Found { secure: true, .. } => break,
                Reading::Unlinked => return Err(unlinked()),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Finds out whether all that authenticates the `record_type` records of
    /// `name` can be fetched, once they turned out to be bogus: the error
    /// says what cannot. What was fetched before is not again. A key, a
    /// delegation or its proof that got lost reads as a broken signature, but
    /// nothing is known to be wrong then.
    pub(crate) async fn fetch_links(
        &mut self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<(), String> {
        let plain = self
            .serving
            .fresh(None)
            .map_err(|error| error.to_string())?;
        let mut names = BTreeSet::from([name.clone()]);
        for record in self.fetch(&plain, name, record_type).await? {
            if let RData::CNAME(target) = record.data {
                names.insert(target.0);
            }
        }
        for mut zone in names {
            while self.top.zone_of(&zone) && self.linked.insert(zone.clone()) {
                // As the validator finds out where the zones begin.
                let servers = self.fetch(&plain, &zone, RecordType::NS).await?;
                let is_apex = servers
                    .iter()
                    .any(|record| record.name == zone && record.record_type() == RecordType::NS);
                if is_apex {
                    self.fetch(&plain, &zone, RecordType::DNSKEY).await?;
                }
                // The keys of the anchor are known: no DS leads to them.
                if zone == *self.top {
                    break;
                }
                if is_apex {
                    self.fetch(&plain, &zone, RecordType::DS).await?;
                }
                zone = zone.base_name();
            }
        }
        Ok(())
    }

    /// The records `plain`, which does not validate, gives as an answer. They
    /// count as held by the resolver in service, which got the same.
    async fn fetch(
        &mut self,
        plain: &Serving,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Vec<Record>, String> {
        self.spend()?;
        let result = plain.lookup(name, record_type).await;
        self.dns.count(self.serving, name, record_type, &result);
        match result {
            Ok(lookup) => Ok(lookup.answers().to_vec()),
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
            Err(error) => Err(format!("the {record_type} records of {name}: {error}")),
        }
    }

    /// Counts the keys what was received rests on, up to the anchor: the
    /// resolver keeps them without saying so. Asking it costs a query for a
    /// key set it was not asked for before, and none for as long as that
    /// answer is cached.
    pub(crate) async fn count_keys(mut self) {
        let mut counted = BTreeSet::new();
        while let Some(zone) = self.signers.pop_first() {
            if !counted.insert(zone.clone()) {
                continue;
            }
            let mut links = vec![RecordType::DNSKEY];
            if zone != *self.top {
                links.push(RecordType::DS);
            }
            for link in links {
                if self.ask(&zone, link).await.is_err() {
                    return;
                }
            }
        }
    }

    async fn ask(
        &mut self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Result<Lookup, NetError>, String> {
        self.spend()?;
        self.serving.usage.ask(name, record_type);
        let result = self.serving.lookup(name, record_type).await;
        self.dns.count(self.serving, name, record_type, &result);
        let absent = match &result {
            Err(NetError::Dns(DnsError::NoRecordsFound(absent))) => absent.authorities.as_deref(),
            _ => None,
        };
        for record in absent.unwrap_or_default() {
            if let RData::SOA(soa) = &record.data {
                let given = record.ttl.min(soa.minimum);
                self.absent_for = Some(self.absent_for.map_or(given, |least| least.min(given)));
            }
        }
        let answered = result
            .iter()
            .flat_map(|lookup| lookup.message().all_sections());
        for record in answered.chain(absent.unwrap_or_default()) {
            if let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &record.data {
                self.signers.insert(rrsig.input().signer_name.clone());
            }
        }
        Ok(result)
    }

    fn spend(&mut self) -> Result<(), String> {
        self.questions_left = self
            .questions_left
            .checked_sub(1)
            .ok_or("the answer takes too many questions to check")?;
        Ok(())
    }
}

/// The name `record` moves its own to, when it is a DNAME record. The type
/// is one `hickory-proto` keeps as bytes; no name in it is compressed (RFC
/// 6672, section 2.5).
fn dname_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::Unknown {
            code: RecordType::DNAME,
            rdata,
        } => Name::from_bytes(&rdata.anything).ok(),
        _ => None,
    }
}

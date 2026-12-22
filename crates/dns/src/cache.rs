//! How much the caches of one resolver may hold.
//!
//! `hickory-resolver` caches the answers, bounded by their number, and the
//! record sets it verified, bounded by nothing a caller can set; it reports
//! the size of neither. So what it was asked is counted here, and the
//! resolver is replaced as soon as the count passes the budget. The crate
//! documentation says what the count leaves out.

use std::collections::HashMap;
use std::collections::hash_map::{DefaultHasher, Entry};
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, MutexGuard, PoisonError};

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, Record, RecordType};
use hickory_resolver::proto::serialize::binary::BinEncodable;
use tabellarius_types::limits::DNS_CACHE_BYTES_PER_QUESTION;

/// An answered record is held twice: in the answer, and in the entry of the
/// signature verified over it.
const COPIES: u64 = 2;

/// The questions one resolver was asked, and the bytes it may hold for them.
pub(crate) struct Usage {
    /// The most bytes it may hold.
    budget: u64,
    counted: Mutex<Counted>,
}

#[derive(Default)]
struct Counted {
    /// Each question with the mark of the records last counted for it.
    questions: HashMap<(Name, RecordType), u64>,
    bytes: u64,
}

impl Usage {
    pub(crate) fn new(budget: u64) -> Self {
        Self {
            budget,
            counted: Mutex::default(),
        }
    }

    pub(crate) const fn budget(&self) -> u64 {
        self.budget
    }

    /// Whether more is counted than the budget allows: the size of an answer
    /// is known only once it came.
    pub(crate) fn is_over(&self) -> bool {
        self.bytes() > self.budget
    }

    /// Counts the flat charge of a question about to be asked, unless it was
    /// asked before; false when the budget has no room for it.
    pub(crate) fn admit(&self, name: &Name, record_type: RecordType) -> bool {
        let mut counted = self.counted();
        let known = counted.questions.contains_key(&(name.clone(), record_type));
        if !known && counted.bytes.saturating_add(DNS_CACHE_BYTES_PER_QUESTION) > self.budget {
            return false;
        }
        counted.ask(name, record_type);
        true
    }

    /// Counts the flat charge of a question whatever the room left: a lookup
    /// that started goes to its end.
    pub(crate) fn ask(&self, name: &Name, record_type: RecordType) {
        self.counted().ask(name, record_type);
    }

    /// Counts what `result` left in the caches for a question that was
    /// asked, unless these records were counted for it before.
    pub(crate) fn count(
        &self,
        name: &Name,
        record_type: RecordType,
        result: &Result<Lookup, NetError>,
    ) {
        let held = match result {
            Ok(lookup) => Held::of(lookup.message().all_sections()),
            Err(NetError::Dns(DnsError::NoRecordsFound(absent))) => {
                Held::of(absent.authorities.iter().flat_map(|records| records.iter()))
            }
            Err(_) => return,
        };
        let mut counted = self.counted();
        let last = counted
            .questions
            .insert((name.clone(), record_type), held.mark);
        if last == Some(held.mark) {
            return;
        }
        // The signatures verified over earlier records stay cached.
        let renewed = last.is_some_and(|mark| mark != 0);
        let entries = held.aliases + u64::from(renewed);
        counted.bytes = counted
            .bytes
            .saturating_add(entries.saturating_mul(DNS_CACHE_BYTES_PER_QUESTION))
            .saturating_add(held.bytes.saturating_mul(held.aliases + COPIES));
    }

    /// The bytes counted so far.
    pub(crate) fn bytes(&self) -> u64 {
        self.counted().bytes
    }

    fn counted(&self) -> MutexGuard<'_, Counted> {
        self.counted.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Counted {
    fn ask(&mut self, name: &Name, record_type: RecordType) {
        if let Entry::Vacant(question) = self.questions.entry((name.clone(), record_type)) {
            question.insert(0);
            self.bytes = self.bytes.saturating_add(DNS_CACHE_BYTES_PER_QUESTION);
        }
    }
}

/// The records of an answer.
struct Held {
    bytes: u64,
    /// The aliases followed, each cached as a question of its own.
    aliases: u64,
    /// The same for the same records, whatever their order and the time they
    /// have left.
    mark: u64,
}

impl Held {
    fn of<'a>(records: impl Iterator<Item = &'a Record>) -> Self {
        let mut held = Self {
            bytes: 0,
            aliases: 0,
            mark: 1,
        };
        for record in records {
            let data = record.data.to_bytes().unwrap_or_default();
            held.bytes += (size_of::<Record>() + data.len()) as u64;
            held.aliases += u64::from(record.record_type() == RecordType::CNAME);
            let mut hasher = DefaultHasher::new();
            (&record.name, record.record_type(), data).hash(&mut hasher);
            held.mark = held.mark.wrapping_add(hasher.finish());
        }
        held
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_resolver::proto::op::Query;
    use hickory_resolver::proto::rr::RData;
    use hickory_resolver::proto::rr::rdata::A;
    use tabellarius_types::limits::{DNS_CACHE_BYTES, DNS_CACHED_QUESTIONS_MAX};

    use super::*;

    fn name(number: usize) -> Name {
        Name::from_ascii(format!("n{number}.example.")).expect("a name")
    }

    /// An answer of `count` addresses for `name`.
    fn addresses(name: &Name, count: u8, ttl: u32) -> Result<Lookup, NetError> {
        let query = Query::query(name.clone(), RecordType::A);
        let records = (0..count).map(|last| {
            let address = RData::A(A(Ipv4Addr::new(192, 0, 2, last)));
            Record::from_rdata(name.clone(), ttl, address)
        });
        Ok(Lookup::new_with_max_ttl(query, records))
    }

    #[test]
    fn a_question_has_its_place_before_it_is_asked() {
        let usage = Usage::new(DNS_CACHE_BYTES);
        let admitted = (0..DNS_CACHED_QUESTIONS_MAX * 2)
            .filter(|number| usage.admit(&name(*number), RecordType::A))
            .count();
        assert_eq!(admitted, DNS_CACHED_QUESTIONS_MAX);
        assert!(usage.bytes() <= DNS_CACHE_BYTES);
        assert!(
            usage.admit(&name(0), RecordType::A),
            "it has its place already"
        );
        assert!(!usage.admit(&name(0), RecordType::MX));
    }

    #[test]
    fn records_count_once_and_again_when_they_change() {
        let usage = Usage::new(DNS_CACHE_BYTES);
        let name = name(0);
        let count = |result| {
            usage.ask(&name, RecordType::A);
            usage.count(&name, RecordType::A, &result);
            usage.bytes()
        };
        let failed = count(Err(NetError::Timeout));
        assert_eq!(failed, DNS_CACHE_BYTES_PER_QUESTION);
        let one = count(addresses(&name, 1, 60));
        assert!(one > failed);
        assert_eq!(count(addresses(&name, 1, 59)), one, "it only aged");
        assert_eq!(count(Err(NetError::Timeout)), one);
        // The signature verified over the first ones is still held.
        let renewed = count(addresses(&name, 2, 60));
        assert!(renewed > one + DNS_CACHE_BYTES_PER_QUESTION);
        let large = count(addresses(&name, 200, 60));
        assert!(large > renewed + 2 * DNS_CACHE_BYTES_PER_QUESTION);
    }
}

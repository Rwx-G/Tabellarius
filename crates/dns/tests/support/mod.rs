//! A nameserver on loopback, answering for a small signed zone tree of its
//! own as a recursive resolver would. Its root signs its keys with one key,
//! the trust anchor, and the rest with another, as the root of the Internet
//! does. `test.` is signed, `insecure.test.` is delegated without a DS
//! record, and the DS record of `bogus.test.` matches none of its keys, as
//! in the zones of the end-to-end harness. `hashed.test.`, `optout.test.` and
//! `costly.test.` prove absences with NSEC3 records, the second with the
//! opt-out flag, the third with more iterations than a resolver believes.
//! `dane.test.` holds TLSA records, and `wild.test.` wildcards.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_resolver::proto::dnssec::rdata::sig::SigInput;
use hickory_resolver::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_resolver::proto::dnssec::{
    Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm, PublicKeyBuf, SigningKey, TBS,
};
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, CNAME, MX, NS, NULL, PTR, SOA, TLSA, TXT};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use tabellarius_dns::{Dns, Settings, TrustAnchor};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

const TTL: u32 = 300;

/// Its records may be kept for [`SHORT_TTL`] seconds only.
const FLEETING: &str = "*.fleeting.wild.test.";
pub const SHORT_TTL: u32 = 5;

/// The signature of its records is no longer current.
const EXPIRED: &str = "expired.test.";
/// An address added after its records were signed comes with them.
const MIXED: &str = "mixed.test.";

/// The aliases `link-0.test.` to `link-<this>.test.`, which has an address.
pub const LINKS: usize = 30;

/// How many times a query is sent, with the options of
/// [`Nameserver::start`], before the question has no answer.
const SENDINGS: usize = 6;

/// The signature sizes of a 2048 bit RSA key.
const RSA_BYTES: usize = 256;

/// What the lists of the reputation tests hold, by the entry and its list.
/// Each list is a zone of `test.`: `passes`, `refuses`, `other`, `everything`,
/// `unknown`, `beside`, which gives a code nobody documents beside the right
/// one, `hijacked`, which gives one about the clean entry, and `half`, which
/// answers about its test entry and refuses the clean one. `silent` holds
/// nothing.
const REPUTATION: &[(&str, [u8; 4])] = &[
    ("2.0.0.127.passes", [127, 0, 0, 2]),
    ("1.2.0.192.passes", [127, 0, 0, 2]),
    ("2.0.0.127.k3y.passes", [127, 0, 0, 2]),
    ("1.2.0.192.k3y.passes", [127, 255, 255, 254]),
    ("2.0.0.127.refuses", [127, 255, 255, 254]),
    ("1.0.0.127.refuses", [127, 255, 255, 254]),
    ("2.0.0.127.other", [127, 0, 0, 3]),
    ("2.0.0.127.everything", [127, 0, 0, 2]),
    ("1.0.0.127.everything", [127, 0, 0, 2]),
    ("2.0.0.127.unknown", [127, 0, 0, 77]),
    ("2.0.0.127.beside", [127, 0, 0, 2]),
    ("2.0.0.127.beside", [127, 0, 0, 77]),
    ("2.0.0.127.hijacked", [127, 0, 0, 2]),
    ("1.0.0.127.hijacked", [198, 51, 100, 1]),
    ("2.0.0.127.half", [127, 0, 0, 2]),
    ("1.0.0.127.half", [127, 255, 255, 254]),
];

/// The complete name `text`.
pub fn name(text: &str) -> Name {
    let mut name = Name::from_ascii(text).expect("a name");
    name.set_fqdn(true);
    name
}

/// How a signed zone proves an absence.
#[derive(Clone, Copy)]
enum Denial {
    Nsec,
    Nsec3 { opt_out: bool, iterations: u16 },
}

/// One zone: its records and the key that signs them, if any.
struct Zone {
    apex: Name,
    signer: Option<DnssecSigner>,
    /// The key that signs the keys, when it is another.
    key_signer: Option<DnssecSigner>,
    denial: Denial,
    /// Every signature is given twice, the second as large as one of an RSA
    /// key, which the zone publishes too, and worth nothing.
    with_rsa: bool,
    records: BTreeMap<Name, BTreeMap<RecordType, Vec<RData>>>,
    /// A delegation, without a DS record, to nameservers that nobody reaches.
    unserved: Option<Name>,
}

fn new_signer(apex: &Name) -> DnssecSigner {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().expect("a key");
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).expect("a key");
    let dnskey = DNSKEY::from_key(&key.to_public_key().expect("a public key"));
    DnssecSigner::new(
        dnskey,
        Box::new(key),
        apex.clone(),
        Duration::from_secs(3_600),
    )
}

fn nameserver() -> RData {
    RData::NS(NS(name("ns.test.")))
}

fn text(strings: &[&str]) -> RData {
    let strings = strings.iter().map(|text| text.as_bytes());
    RData::TXT(TXT::try_new(strings).expect("short strings"))
}

fn alias(target: &str) -> RData {
    RData::CNAME(CNAME(name(target)))
}

/// The label that stands for `owner` in a chain of NSEC3 records, with the
/// hash it writes out.
fn hashed(owner: &Name, iterations: u16) -> (String, Vec<u8>) {
    let hash = Nsec3HashAlgorithm::SHA1
        .hash(&[], owner, iterations)
        .expect("hashed");
    let hash = hash.as_ref().to_vec();
    let nsec3 = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        false,
        0,
        Vec::new(),
        hash.clone(),
        [],
    )
    .expect("a record");
    let label = nsec3.next_hashed_owner_name_base32().expect("a label");
    (label.to_string(), hash)
}

impl Zone {
    fn new(apex: &str, signed: bool) -> Self {
        let apex = name(apex);
        let signer = signed.then(|| new_signer(&apex));
        let mut zone = Self {
            apex: apex.clone(),
            signer,
            key_signer: None,
            denial: Denial::Nsec,
            with_rsa: false,
            records: BTreeMap::new(),
            unserved: None,
        };
        let soa = SOA::new(name("ns.test."), name("admin.test."), 1, 60, 60, 60, 60);
        zone.add(&apex, RData::SOA(soa));
        zone.add(&apex, nameserver());
        if let Some(signer) = &zone.signer {
            let key = signer.to_dnskey();
            zone.add(&apex, RData::DNSSEC(DNSSECRData::DNSKEY(key)));
        }
        zone
    }

    /// Publishes three keys as large as RSA ones, and signatures to match.
    fn add_rsa(&mut self) {
        self.with_rsa = true;
        for number in 1..=3 {
            let mut key = vec![number; RSA_BYTES + 4];
            key[..4].copy_from_slice(&[3, 1, 0, 1]);
            let key = PublicKeyBuf::new(key, Algorithm::RSASHA256);
            let key = DNSKEY::new(true, false, false, key);
            self.add(&self.apex.clone(), RData::DNSSEC(DNSSECRData::DNSKEY(key)));
        }
    }

    /// Adds a key that signs the keys of this zone in place of its own.
    fn split_keys(&mut self) {
        let signer = new_signer(&self.apex);
        let key = RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey()));
        self.add(&self.apex.clone(), key);
        self.key_signer = Some(signer);
    }

    fn add(&mut self, owner: &Name, data: RData) {
        self.records
            .entry(owner.clone())
            .or_default()
            .entry(data.record_type())
            .or_default()
            .push(data);
    }

    fn address(&mut self, owner: &str, address: [u8; 4]) {
        self.add(&name(owner), RData::A(A(Ipv4Addr::from(address))));
    }

    /// Adds the delegation of `child`, with the DS record of its key if it
    /// has one.
    fn delegate(&mut self, child: &Zone) {
        self.add(&child.apex, nameserver());
        if child.signer.is_some() {
            self.add(&child.apex, child.ds());
        }
    }

    /// The DS record of the key of this zone.
    fn ds(&self) -> RData {
        let key = self.signer.as_ref().expect("signed").to_dnskey();
        let ds = DS::from_key(key.public_key(), &self.apex, DigestType::SHA256);
        RData::DNSSEC(DNSSECRData::DS(ds.expect("a digest")))
    }

    /// The records of `data` at `owner`, with their signature.
    fn signed(&self, owner: &Name, data: &[RData]) -> Vec<Record> {
        let ttl = if *owner == name(FLEETING) {
            SHORT_TTL
        } else {
            TTL
        };
        let mut records: Vec<Record> = data
            .iter()
            .map(|data| Record::from_rdata(owner.clone(), ttl, data.clone()))
            .collect();
        let signer = match &self.key_signer {
            Some(signer) if data[0].record_type() == RecordType::DNSKEY => Some(signer),
            _ => self.signer.as_ref(),
        };
        let Some(signer) = signer else {
            return records;
        };
        let now = u32::try_from(SystemClock.now_unix_ms() / 1_000).expect("fits");
        let expiration = if *owner == name(EXPIRED) {
            now - 60
        } else {
            now + 3_600
        };
        let input = SigInput {
            type_covered: data[0].record_type(),
            algorithm: signer.key().algorithm(),
            num_labels: owner.num_labels(),
            original_ttl: ttl,
            sig_expiration: SerialNumber::new(expiration),
            sig_inception: SerialNumber::new(now - 3_600),
            key_tag: signer.calculate_key_tag().expect("a tag"),
            signer_name: self.apex.clone(),
        };
        let canonical: Vec<Record> = records.iter().map(in_lowercase).collect();
        let tbs = TBS::from_input(owner, DNSClass::IN, &input, canonical.iter()).expect("bytes");
        let signature = signer.sign(&tbs).expect("signed");
        let rrsig = |input, signature| {
            let rrsig = RRSIG::from_sig(input, signature);
            Record::from_rdata(owner.clone(), ttl, RData::DNSSEC(DNSSECRData::RRSIG(rrsig)))
        };
        if self.with_rsa {
            let mut input = input.clone();
            input.algorithm = Algorithm::RSASHA256;
            records.push(rrsig(input, vec![0; RSA_BYTES]));
        }
        records.push(rrsig(input, signature));
        if *owner == name(MIXED) && data[0].record_type() == RecordType::A {
            let added = RData::A(A(Ipv4Addr::new(192, 0, 2, 66)));
            records.push(Record::from_rdata(owner.clone(), TTL, added));
        }
        records
    }

    /// The NSEC record that names `owner`, or whose gap holds it.
    fn nsec(&self, owner: &Name) -> Vec<Record> {
        let (at, types) = self
            .records
            .range(..=owner.clone())
            .next_back()
            .expect("the apex comes first");
        let next = self
            .records
            .keys()
            .find(|name| *name > at)
            .unwrap_or(&self.apex);
        let nsec = NSEC::new_cover_self(next.clone(), types.keys().copied());
        self.signed(at, &[RData::DNSSEC(DNSSECRData::NSEC(nsec))])
    }

    /// The NSEC3 record that stands for `owner`, or whose gap holds it.
    fn nsec3(&self, owner: &Name, opt_out: bool, iterations: u16) -> Vec<Record> {
        let chain: BTreeMap<Vec<u8>, (String, &Name)> = self
            .records
            .keys()
            .map(|owner| {
                let (label, hash) = hashed(owner, iterations);
                (hash, (label, owner))
            })
            .collect();
        let (_, wanted) = hashed(owner, iterations);
        let (at, (label, owner)) = chain
            .range(..=wanted)
            .next_back()
            .or_else(|| chain.last_key_value())
            .expect("the apex at least");
        let next = chain
            .keys()
            .find(|hash| *hash > at)
            .or_else(|| chain.keys().next())
            .expect("the apex at least");
        let nsec3 = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            opt_out,
            iterations,
            Vec::new(),
            next.clone(),
            self.records[*owner].keys().copied(),
        )
        .expect("a record");
        let at = self.apex.prepend_label(label.as_str()).expect("a name");
        self.signed(&at, &[RData::DNSSEC(DNSSECRData::NSEC3(nsec3))])
    }

    /// The record that tells whether `owner` exists.
    fn denied(&self, owner: &Name) -> Vec<Record> {
        match self.denial {
            Denial::Nsec => self.nsec(owner),
            Denial::Nsec3 {
                opt_out,
                iterations,
            } => self.nsec3(owner, opt_out, iterations),
        }
    }

    /// The proof that `owner` does not exist or lacks a type. The names of
    /// the zones with NSEC3 records are one label below the apex.
    fn proof(&self, owner: &Name) -> Vec<Record> {
        if self.signer.is_none() {
            return Vec::new();
        }
        let wildcard = self.apex.prepend_label("*").expect("a name");
        let owners = if self.records.contains_key(owner) {
            vec![owner]
        } else {
            vec![&self.apex, owner, &wildcard]
        };
        let mut proof: Vec<Record> = Vec::new();
        for owner in owners {
            let records = self.denied(owner);
            if !proof.iter().any(|record| record.name == records[0].name) {
                proof.extend(records);
            }
        }
        proof
    }

    /// Adds what this zone says about the `wanted` records of `owner`;
    /// returns the target when that is an alias.
    fn answer(&self, owner: &Name, wanted: RecordType, response: &mut Message) -> Option<Name> {
        if let Some(cut) = &self.unserved
            && cut.zone_of(owner)
            && wanted != RecordType::DS
        {
            // A referral, as an authoritative nameserver gives.
            let servers = &self.records[cut][&RecordType::NS];
            for server in servers {
                response.add_authority(Record::from_rdata(cut.clone(), TTL, server.clone()));
            }
            response.add_authorities(self.proof(cut));
            return None;
        }
        if let Some(types) = self.records.get(owner) {
            if let Some(data) = types.get(&wanted) {
                response.add_answers(self.signed(owner, data));
                return None;
            }
            if let Some([alias @ RData::CNAME(target)]) =
                types.get(&RecordType::CNAME).map(Vec::as_slice)
            {
                response.add_answers(self.signed(owner, std::slice::from_ref(alias)));
                return Some(target.0.clone());
            }
        }
        if !self.records.contains_key(owner)
            && let Some((wildcard, next_closer)) = self.wildcard(owner)
        {
            let types = &self.records[&wildcard];
            let data = types.get(&wanted).or(types.get(&RecordType::CNAME));
            if let Some(data) = data {
                for mut record in self.signed(&wildcard, data) {
                    record.name = owner.clone();
                    response.add_answer(record);
                }
                response.add_authorities(self.denied(&next_closer));
                return match &data[0] {
                    RData::CNAME(target) if wanted != RecordType::CNAME => Some(target.0.clone()),
                    _ => None,
                };
            }
        }
        if let Some((moved, target, data)) = self.moved(owner) {
            response.add_answers(self.signed(moved, data));
            let prefix = owner.num_labels() - moved.num_labels();
            let prefix = Name::from_labels(owner.iter().take(usize::from(prefix)));
            let target = prefix.expect("a name").append_domain(&target);
            let target = target.expect("a name");
            let alias = RData::CNAME(CNAME(target.clone()));
            response.add_answer(Record::from_rdata(owner.clone(), TTL, alias));
            return (wanted != RecordType::CNAME).then_some(target);
        }
        let soa = &self.records[&self.apex][&RecordType::SOA];
        response.add_authorities(self.signed(&self.apex, soa));
        if !self.records.contains_key(owner) {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        response.add_authorities(self.proof(owner));
        None
    }

    /// The closest wildcard above `owner`, and the name below it that should not
    /// exist. Unlike an honest nameserver, this one does not care if it does.
    fn wildcard(&self, owner: &Name) -> Option<(Name, Name)> {
        let labels = owner.iter().count();
        (usize::from(self.apex.num_labels())..labels)
            .rev()
            .find_map(|above| {
                let wildcard = owner.trim_to(above).prepend_label("*").expect("a name");
                let is_there = self.records.contains_key(&wildcard);
                is_there.then(|| (wildcard, owner.trim_to(above + 1)))
            })
    }

    /// The DNAME record above `owner`, with its owner and target.
    fn moved(&self, owner: &Name) -> Option<(&Name, Name, &[RData])> {
        self.records.iter().find_map(|(moved, types)| {
            let data = types.get(&RecordType::DNAME)?;
            let [RData::Unknown { rdata, .. }] = data.as_slice() else {
                return None;
            };
            let target = Name::from_bytes(&rdata.anything).expect("a name");
            (moved.zone_of(owner) && moved != owner).then_some((moved, target, data.as_slice()))
        })
    }
}

/// `record` as signatures cover it: the name in a DNAME record, which
/// `hickory-proto` keeps as bytes, in lowercase (RFC 4034, section 6.2).
fn in_lowercase(record: &Record) -> Record {
    let mut record = record.clone();
    if let RData::Unknown { rdata, .. } = &mut record.data {
        *rdata = NULL::with(rdata.anything.to_ascii_lowercase());
    }
    record
}

/// What the nameserver does with a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Answers.
    Answering,
    /// Answers without any signature or proof, as some home routers do.
    Stripping,
    /// Answers without any proof of absence, signatures kept.
    WithoutDenials,
    /// Answers all but the queries for keys, which it drops.
    WithoutKeys,
    /// Answers one alias at a time.
    LinkByLink,
    /// Answers one alias at a time, but nothing when asked for the alias.
    Contradicting,
    /// Answers that a name does not exist beside an alias it made up.
    Forging,
    /// Answers over UDP that the answer does not fit.
    Truncating,
    /// Never answers.
    Silent,
    /// Answers SERVFAIL.
    Failing,
    /// Answers REFUSED.
    Refusing,
}

struct Shared {
    zones: Arc<Vec<Zone>>,
    mode: Mutex<Mode>,
    asked: Mutex<Vec<(Name, RecordType)>>,
    /// Every query as it came.
    packets: Mutex<Vec<Vec<u8>>>,
    /// The queries to drop, each with how many times more.
    dropped: Mutex<BTreeMap<(Name, RecordType), usize>>,
    /// The question whose answers wait, with who holds them.
    held: Mutex<Option<((Name, RecordType), Held)>>,
    /// The addresses of the names that moved.
    moved: Mutex<BTreeMap<Name, Ipv4Addr>>,
    over_tcp: AtomicU32,
}

/// Holds the answers to a question.
#[derive(Clone)]
pub struct Held {
    asked: Arc<Notify>,
    /// Closed once the answers may go.
    released: Arc<Semaphore>,
}

impl Held {
    /// Waits for the question.
    pub async fn asked(&self) {
        self.asked.notified().await;
    }

    pub fn release(&self) {
        self.released.close();
    }
}

impl Shared {
    /// The zone holding the `wanted` records of `owner`: the closest one
    /// above it, but its parent for the DS records of an apex.
    fn zone_of(&self, owner: &Name, wanted: RecordType) -> Option<&Zone> {
        self.zones
            .iter()
            .filter(|zone| {
                zone.apex.zone_of(owner) && !(wanted == RecordType::DS && zone.apex == *owner)
            })
            .max_by_key(|zone| zone.apex.num_labels())
    }

    fn drops(&self, question: &(Name, RecordType)) -> bool {
        let mut dropped = self.dropped.lock().expect("not poisoned");
        match dropped.get_mut(question) {
            Some(left) if *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }

    fn respond(&self, request: &Message) -> Option<Message> {
        let query = request.queries.first()?;
        let question = (query.name().clone(), query.query_type());
        self.asked
            .lock()
            .expect("not poisoned")
            .push(question.clone());
        if self.drops(&question) {
            return None;
        }
        let mode = *self.mode.lock().expect("not poisoned");
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.add_query(query.clone());
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        match mode {
            Mode::Silent => return None,
            Mode::WithoutKeys if query.query_type() == RecordType::DNSKEY => return None,
            Mode::Failing => response.metadata.response_code = ResponseCode::ServFail,
            Mode::Refusing => response.metadata.response_code = ResponseCode::Refused,
            Mode::Forging if matches!(query.query_type(), RecordType::A | RecordType::TLSA) => {
                response.metadata.response_code = ResponseCode::NXDomain;
                let alias = alias("elsewhere.test.");
                response.add_answer(Record::from_rdata(query.name().clone(), TTL, alias));
            }
            _ => {
                let mut next = Some(query.name().clone());
                // A recursive resolver ends a loop somewhere too.
                for _ in 0..=LINKS {
                    let Some(owner) = next else { break };
                    match self.zone_of(&owner, query.query_type()) {
                        Some(zone) => {
                            next = zone.answer(&owner, query.query_type(), &mut response);
                        }
                        None => {
                            response.metadata.response_code = ResponseCode::Refused;
                            break;
                        }
                    }
                    if matches!(mode, Mode::LinkByLink | Mode::Contradicting) {
                        break;
                    }
                }
            }
        }
        if mode == Mode::Contradicting && query.query_type() == RecordType::CNAME {
            response.answers.clear();
        }
        let moved = self.moved.lock().expect("not poisoned");
        for record in &mut response.answers {
            if let (RData::A(address), Some(to)) = (&mut record.data, moved.get(&record.name)) {
                address.0 = *to;
            }
        }
        let is_denial = |record_type| matches!(record_type, RecordType::NSEC | RecordType::NSEC3);
        let kept = |record: &Record| {
            let covered = match &record.data {
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => rrsig.input().type_covered,
                _ => record.record_type(),
            };
            match mode {
                Mode::Stripping => record.record_type() != RecordType::RRSIG && !is_denial(covered),
                Mode::WithoutDenials => !is_denial(covered),
                _ => true,
            }
        };
        response.answers.retain(kept);
        response.authorities.retain(kept);
        if let Some(edns) = &request.edns {
            response.set_edns(edns.clone());
        }
        Some(response)
    }

    /// Who holds the answers to the question of `request`, if any does.
    fn holder(&self, request: &Message) -> Option<Held> {
        let query = request.queries.first()?;
        let held = self.held.lock().expect("not poisoned");
        let (question, held) = held.as_ref()?;
        (question.0 == *query.name() && question.1 == query.query_type()).then(|| held.clone())
    }

    async fn serve_udp(self: Arc<Self>, socket: UdpSocket) {
        let socket = Arc::new(socket);
        let mut buffer = [0; 4_096];
        loop {
            let (length, peer) = socket.recv_from(&mut buffer).await.expect("received");
            let request = Message::from_vec(&buffer[..length]).expect("a query");
            let packet = buffer[..length].to_vec();
            self.packets.lock().expect("not poisoned").push(packet);
            if let Some(held) = self.holder(&request) {
                held.asked.notify_one();
                let (shared, socket) = (Arc::clone(&self), Arc::clone(&socket));
                tokio::spawn(async move {
                    let _ = held.released.acquire().await;
                    let response = shared.respond(&request).expect("an answer");
                    let bytes = response.to_vec().expect("encoded");
                    socket.send_to(&bytes, peer).await.expect("sent");
                });
                continue;
            }
            let Some(mut response) = self.respond(&request) else {
                continue;
            };
            let truncating = *self.mode.lock().expect("not poisoned") == Mode::Truncating;
            let mut bytes = response.to_vec().expect("encoded");
            if truncating || bytes.len() > usize::from(request.max_payload()) {
                response.answers.clear();
                response.authorities.clear();
                response.metadata.truncation = true;
                bytes = response.to_vec().expect("encoded");
            }
            socket.send_to(&bytes, peer).await.expect("sent");
        }
    }

    async fn serve_tcp(&self, listener: TcpListener) {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accepted");
            self.over_tcp.fetch_add(1, Ordering::Relaxed);
            while let Ok(length) = stream.read_u16().await {
                let mut buffer = vec![0; usize::from(length)];
                stream.read_exact(&mut buffer).await.expect("received");
                let request = Message::from_vec(&buffer).expect("a query");
                self.packets.lock().expect("not poisoned").push(buffer);
                if let Some(response) = self.respond(&request) {
                    let bytes = response.to_vec().expect("encoded");
                    let length = u16::try_from(bytes.len()).expect("fits");
                    // In one write, which nothing delays.
                    let message = [&length.to_be_bytes(), bytes.as_slice()].concat();
                    stream.write_all(&message).await.expect("sent");
                }
            }
        }
    }
}

/// The nameserver, stopped when dropped.
pub struct Nameserver {
    shared: Arc<Shared>,
    _serving: JoinSet<()>,
    directory: PathBuf,
}

impl Drop for Nameserver {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Nameserver {
    pub async fn start() -> Self {
        Self::start_with(Arc::new(zones())).await
    }

    /// Another one with the zones and keys of `server`.
    pub async fn twin_of(server: &Self) -> Self {
        Self::start_with(Arc::clone(&server.shared.zones)).await
    }

    /// One serving also `count` signed zones, `z0.test.` and on, each with
    /// keys and signatures as large as RSA ones and an address at `www`.
    pub async fn start_with_zones(count: usize) -> Self {
        let mut zones = zones();
        for number in 0..count {
            let mut zone = Zone::new(&format!("z{number}.test."), true);
            zone.add_rsa();
            zone.address(&format!("www.z{number}.test."), [192, 0, 2, 1]);
            zones[1].delegate(&zone);
            zones.push(zone);
        }
        Self::start_with(Arc::new(zones)).await
    }

    async fn start_with(zones: Arc<Vec<Zone>>) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        // A `resolv.conf` names no port, so each server has an address of
        // its own; test binaries run at once are told apart by their pid.
        let [_, _, high, low] = std::process::id().to_be_bytes();
        let address = Ipv4Addr::new(
            127,
            u8::try_from(100 + number).expect("few servers"),
            high,
            low,
        );
        let socket = UdpSocket::bind((address, 53))
            .await
            .expect("port 53 is bound by root, which the tests run as in the CI image");
        let listener = TcpListener::bind((address, 53)).await.expect("bound");
        let shared = Arc::new(Shared {
            zones,
            mode: Mutex::new(Mode::Answering),
            asked: Mutex::new(Vec::new()),
            packets: Mutex::new(Vec::new()),
            dropped: Mutex::new(BTreeMap::new()),
            held: Mutex::new(None),
            moved: Mutex::new(BTreeMap::new()),
            over_tcp: AtomicU32::new(0),
        });
        let mut serving = JoinSet::new();
        let over_udp = Arc::clone(&shared);
        serving.spawn(over_udp.serve_udp(socket));
        let over_tcp = Arc::clone(&shared);
        serving.spawn(async move { over_tcp.serve_tcp(listener).await });
        let directory =
            std::env::temp_dir().join(format!("tabellarius-dns-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("created");
        let server = Self {
            shared,
            _serving: serving,
            directory,
        };
        server.write_resolv_conf(&format!(
            "nameserver {address}\noptions timeout:1 attempts:1\n"
        ));
        let apex = &server.shared.zones[0];
        let key = apex.key_signer.as_ref().expect("split").to_dnskey();
        std::fs::write(
            server.directory.join("anchor"),
            format!("{} 300 IN DNSKEY {key}\n", apex.apex),
        )
        .expect("written");
        server
    }

    pub fn set(&self, mode: Mode) {
        *self.shared.mode.lock().expect("not poisoned") = mode;
    }

    /// Holds the answers to the queries for `asked`.
    pub fn hold(&self, asked: &str, record_type: RecordType) -> Held {
        let held = Held {
            asked: Arc::new(Notify::new()),
            released: Arc::new(Semaphore::new(0)),
        };
        let question = (name(asked), record_type);
        *self.shared.held.lock().expect("not poisoned") = Some((question, held.clone()));
        held
    }

    /// Drops every query for the `record_type` records of `lost` from now on.
    pub fn never_answer(&self, lost: &str, record_type: RecordType) {
        let mut dropped = self.shared.dropped.lock().expect("not poisoned");
        dropped.insert((name(lost), record_type), usize::MAX);
    }

    /// Drops the queries for `asked` until the resolver gives up on it once.
    pub fn lose(&self, asked: &str, record_type: RecordType) {
        let mut dropped = self.shared.dropped.lock().expect("not poisoned");
        dropped.insert((name(asked), record_type), SENDINGS);
    }

    /// Gives `moved`, a name of the unsigned zone, the address `to` in place
    /// of its own.
    pub fn move_to(&self, moved: &str, to: Ipv4Addr) {
        let mut addresses = self.shared.moved.lock().expect("not poisoned");
        addresses.insert(name(moved), to);
    }

    /// How many queries for `asked` came.
    pub fn times_asked(&self, asked: &str, record_type: RecordType) -> usize {
        let wanted = (name(asked), record_type);
        let seen = self.shared.asked.lock().expect("not poisoned");
        seen.iter().filter(|query| **query == wanted).count()
    }

    /// The names asked about, and the queries as they came, since the last
    /// call.
    pub fn take_queries(&self) -> (BTreeSet<Name>, Vec<Vec<u8>>) {
        let asked = std::mem::take(&mut *self.shared.asked.lock().expect("not poisoned"));
        let packets = std::mem::take(&mut *self.shared.packets.lock().expect("not poisoned"));
        (asked.into_iter().map(|(name, _)| name).collect(), packets)
    }

    /// How many queries came.
    pub fn queries(&self) -> usize {
        self.shared.asked.lock().expect("not poisoned").len()
    }

    /// How many connections came.
    pub fn connections(&self) -> u32 {
        self.shared.over_tcp.load(Ordering::Relaxed)
    }

    pub fn resolv_conf(&self) -> PathBuf {
        self.directory.join("resolv.conf")
    }

    pub fn write_resolv_conf(&self, text: &str) {
        std::fs::write(self.resolv_conf(), text).expect("written");
    }

    pub fn trust_anchor(&self) -> TrustAnchor {
        TrustAnchor::read(&self.directory.join("anchor")).expect("an anchor")
    }

    /// A resolver asking this nameserver, with its alerts and its clock.
    pub fn resolver(&self) -> (Dns, Arc<OpenAlerts>, Arc<ManualClock>) {
        self.resolver_reporting(Box::new(|_| {}))
    }

    pub fn resolver_reporting(
        &self,
        cache_usage: Box<dyn Fn(u64) + Send + Sync>,
    ) -> (Dns, Arc<OpenAlerts>, Arc<ManualClock>) {
        let alerts = Arc::new(OpenAlerts::default());
        let clock = Arc::new(ManualClock::new(1_796_515_200_000));
        let dns = Dns::new(Settings {
            resolv_conf: self.resolv_conf(),
            trust_anchor: self.trust_anchor(),
            alerts: Arc::clone(&alerts) as Arc<dyn AlertSink>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            cache_usage,
        });
        (dns, alerts, clock)
    }
}

/// The conditions open, as the `alert` crate keeps them, and how many times
/// one opened.
#[derive(Default)]
pub struct OpenAlerts {
    open: Mutex<BTreeSet<AlertKey>>,
    opened: AtomicU32,
    /// The code each alert about one named, in the order they were raised.
    codes: Mutex<Vec<Ipv4Addr>>,
}

impl OpenAlerts {
    pub fn raised_codes(&self) -> Vec<Ipv4Addr> {
        self.codes.lock().expect("not poisoned").clone()
    }

    pub fn open(&self) -> Vec<AlertKey> {
        let open = self.open.lock().expect("not poisoned");
        open.iter().cloned().collect()
    }

    pub fn opened(&self) -> u32 {
        self.opened.load(Ordering::Relaxed)
    }

    /// Opens `key`, as the alert of an earlier run would be.
    pub fn leave_open(&self, key: AlertKey) {
        self.open.lock().expect("not poisoned").insert(key);
    }
}

impl AlertSink for OpenAlerts {
    fn raise(&self, alert: Alert) {
        if let Alert::UnusableBlocklistCode { code, .. } = &alert {
            self.codes.lock().expect("not poisoned").push(*code);
        }
        if self.open.lock().expect("not poisoned").insert(alert.key()) {
            self.opened.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn clear(&self, key: &AlertKey) {
        self.open.lock().expect("not poisoned").remove(key);
    }
}

/// A zone proving absences with NSEC3 records.
fn hashed_zone(apex: &str, opt_out: bool, iterations: u16) -> Zone {
    let mut zone = Zone::new(apex, true);
    zone.denial = Denial::Nsec3 {
        opt_out,
        iterations,
    };
    zone.address(&format!("www.{apex}"), [192, 0, 2, 4]);
    zone.add(
        &name(&format!("nowhere.{apex}")),
        alias(&format!("absent.{apex}")),
    );
    zone.address(&format!("*.any.{apex}"), [192, 0, 2, 7]);
    zone
}

/// The one TLSA record of `owner` on port 25, told from the others by
/// `number`.
pub fn tlsa(number: u8) -> TLSA {
    TLSA::new(3.into(), 1.into(), 1.into(), vec![number; 32])
}

/// Hosts with TLSA records, or with none where one would look for them.
fn wild_zone() -> Zone {
    let mut zone = Zone::new("wild.test.", true);
    for (owner, last) in [
        ("*.wild.test.", 40),
        ("foo.wild.test.", 41),
        ("z.wild.test.", 42),
        (FLEETING, 43),
        ("foo.far.wild.test.", 44),
    ] {
        zone.address(owner, [192, 0, 2, last]);
    }
    for (owner, target) in [
        ("*.alias.wild.test.", "foo.wild.test."),
        ("*.far.wild.test.", "secure.test."),
    ] {
        zone.add(&name(owner), alias(target));
    }
    zone
}

fn dane_zone() -> Zone {
    let mut zone = Zone::new("dane.test.", true);
    for (host, last) in [("mx", 30), ("bare", 31), ("shared", 32), ("leased", 33)] {
        zone.address(&format!("{host}.dane.test."), [192, 0, 2, last]);
    }
    for (host, last) in [("broken", 34), ("lost", 35), ("any", 36)] {
        zone.address(&format!("{host}.dane.test."), [192, 0, 2, last]);
    }
    for (from, to) in [
        ("both", "mx.dane.test."),
        ("own", "bare.dane.test."),
        ("far", "middle.dane.test."),
        ("middle", "bare.dane.test."),
        ("away", "www.insecure.test."),
        ("back", "back.insecure.test."),
        ("gone", "absent.insecure.test."),
        ("unproven", "absent.costly.test."),
        ("_25._tcp.shared", "tlsa.dane.test."),
        ("_25._tcp.leased", "tlsa.insecure.test."),
        ("_25._tcp.broken", "www.bogus.test."),
    ] {
        zone.add(&name(&format!("{from}.dane.test.")), alias(to));
    }
    for (owner, number) in [
        ("_25._tcp.mx", 1),
        ("_25._tcp.both", 2),
        ("_25._tcp.own", 3),
        ("_25._tcp.middle", 4),
        ("_25._tcp.away", 5),
        ("_25._tcp.back", 6),
        ("tlsa", 7),
        ("_465._tcp.mx", 8),
        ("_25._tcp.gone", 10),
        ("*._tcp.any", 11),
    ] {
        zone.add(
            &name(&format!("{owner}.dane.test.")),
            RData::TLSA(tlsa(number)),
        );
    }
    let cut = name("_tcp.lost.dane.test.");
    zone.add(&cut, RData::NS(NS(name("nobody.dane.test."))));
    zone.unserved = Some(cut);
    zone
}

fn zones() -> Vec<Zone> {
    let mut root = Zone::new(".", true);
    root.split_keys();
    let mut apex = Zone::new("test.", true);
    root.delegate(&apex);
    let mut insecure = Zone::new("insecure.test.", false);
    let mut bogus = Zone::new("bogus.test.", true);

    apex.address("secure.test.", [192, 0, 2, 1]);
    apex.address(EXPIRED, [192, 0, 2, 1]);
    apex.address(MIXED, [192, 0, 2, 1]);
    apex.add(&name("alias.test."), alias("secure.test."));
    apex.add(&name("nowhere.test."), alias("absent.test."));
    apex.add(&name("away.test."), alias("www.insecure.test."));
    apex.add(&name("away-nowhere.test."), alias("absent.insecure.test."));
    apex.add(&name("away-bogus.test."), alias("www.bogus.test."));
    apex.add(&name("loop.test."), alias("loop.test."));
    for link in 0..LINKS {
        let next = format!("link-{}.test.", link + 1);
        apex.add(&name(&format!("link-{link}.test.")), alias(&next));
    }
    apex.address(&format!("link-{LINKS}.test."), [192, 0, 2, 5]);
    apex.address("www.new.test.", [192, 0, 2, 6]);
    for (from, to) in [("old.test.", "new.test."), ("capitals.test.", "NEW.test.")] {
        let target = name(to).to_bytes().expect("encoded");
        apex.add(
            &name(from),
            RData::Unknown {
                code: RecordType::DNAME,
                rdata: NULL::with(target),
            },
        );
    }
    apex.address("listed.bl.test.", [127, 0, 0, 2]);
    apex.address("both.bl.test.", [127, 0, 0, 2]);
    apex.address("both.bl.test.", [127, 0, 0, 3]);
    apex.address("refused.bl.test.", [127, 255, 255, 254]);
    apex.address("mixed.bl.test.", [127, 0, 0, 2]);
    apex.address("mixed.bl.test.", [127, 255, 255, 254]);
    for (entry, code) in REPUTATION {
        apex.address(&format!("{entry}.test."), *code);
    }
    // It has a record, and no address.
    apex.add(&name("text.passes.test."), text(&["no code"]));
    // Its zone answers with nothing for the addresses of this name.
    apex.add(&name("empty.bl.test."), nameserver());
    apex.delegate(&insecure);
    apex.add(&name("bogus.test."), nameserver());
    // The digest of a key the zone does not publish.
    apex.add(&name("bogus.test."), Zone::new("bogus.test.", true).ds());

    insecure.address("www.insecure.test.", [192, 0, 2, 2]);
    insecure.add(&name("alias.insecure.test."), alias("secure.test."));
    insecure.add(&name("nowhere.insecure.test."), alias("absent.test."));
    bogus.address("www.bogus.test.", [192, 0, 2, 3]);
    bogus.add(&name("bogus.test."), text(&["v=spf1 +all"]));
    apex.add(
        &name("mail.test."),
        text(&["v=spf1 a:host.ma", "il.test mx -all"]),
    );
    apex.add(
        &name("mail.test."),
        RData::MX(MX::new(5, name("mx.mail.test."))),
    );
    apex.address("mx.mail.test.", [192, 0, 2, 25]);
    apex.add(
        &name("host.mail.test."),
        RData::AAAA("2001:db8::25".parse().expect("an address")),
    );
    apex.add(
        &name("ptr.mail.test."),
        RData::PTR(PTR(name("mx.mail.test."))),
    );
    apex.add(
        &name("local.mail.test."),
        text(&["v=spf1 exists:%{l}.allowed.mail.test -all"]),
    );
    // Not a host name.
    let local = Name::from_labels(["srs0=x+y", "allowed", "mail", "test"].map(str::as_bytes));
    apex.add(&local.expect("a name"), RData::A(A::new(127, 0, 0, 2)));
    let hashed = hashed_zone("hashed.test.", false, 0);
    let opt_out = hashed_zone("optout.test.", true, 0);
    let costly = hashed_zone("costly.test.", false, 200);
    for zone in [&hashed, &opt_out, &costly] {
        apex.delegate(zone);
    }
    let dane = dane_zone();
    apex.delegate(&dane);
    let wild = wild_zone();
    apex.delegate(&wild);
    insecure.add(&name("back.insecure.test."), alias("mx.dane.test."));
    insecure.add(&name("_25._tcp.www.insecure.test."), RData::TLSA(tlsa(9)));
    insecure.add(&name("tlsa.insecure.test."), RData::TLSA(tlsa(9)));
    vec![
        root, apex, insecure, bogus, hashed, opt_out, costly, dane, wild,
    ]
}
